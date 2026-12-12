"""Loopback-only transport and identity fixtures for production SAGA code."""
import base64
import logging
import contextlib
import importlib
import ipaddress
import os
import secrets
import socket
import ssl
import subprocess
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from cryptography import x509
from cryptography.x509.oid import NameOID
from pymongo import MongoClient
from pymongo.errors import ServerSelectionTimeoutError
from werkzeug.serving import make_server

import saga.config as config
import saga.common.crypto as crypto
from saga.agent import Agent
from saga.ca.CA import CA
from saga.local_agent import LocalAgent
from saga.provider.provider import Provider

HOST = "127.0.0.1"


class TestAuthority(CA):
    """Ephemeral Ed25519 CA. Issue real certificates with UTC validity."""
    def __init__(self, directory):
        self.private_key, self.public_key, self.cert = crypto.generate_ca(
            {"COMMON_NAME": "SAGA test root"})
        crypto.save_x509_certificate(str(directory / "ca"), self.cert)

    def sign(self, public_key, config):
        name = config["COMMON_NAME"]
        now = datetime.now(timezone.utc)
        return (x509.CertificateBuilder()
                .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
                .issuer_name(self.cert.subject).public_key(public_key)
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(minutes=1))
                .not_valid_after(now + timedelta(hours=1))
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
                .add_extension(x509.SubjectAlternativeName([
                    x509.DNSName(name), x509.IPAddress(ipaddress.ip_address(HOST))]), False)
                .sign(self.private_key, algorithm=None))


class Counter(LocalAgent):
    task_finished_token = "FINISHED"

    def __init__(self):
        self.calls = 0
        self.lock = threading.Lock()
        self.responses = []
        self.observe = None

    def run(self, query, initiating_agent, agent_instance=None, **kwargs):
        with self.lock:
            if initiating_agent:
                self.responses.append(query)
                return self, self.task_finished_token
            if self.observe:
                self.observe()
            self.calls += 1
            return self, "ack"


def listener():
    sock = socket.socket()
    sock.settimeout(12)
    sock.bind((HOST, 0))
    sock.listen()
    return sock


@contextlib.contextmanager
def disposable_mongo(executable, root):
    db = root / "db"
    db.mkdir()
    with listener() as reservation:
        port = reservation.getsockname()[1]
    uri = f"mongodb://{HOST}:{port}/saga_test?directConnection=true"
    proc = subprocess.Popen([executable, "--dbpath", db, "--bind_ip", HOST,
                             "--port", str(port), "--logpath", root / "mongod.log"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        with MongoClient(uri, serverSelectionTimeoutMS=550) as probe:
            deadline = time.monotonic() + 35
            while time.monotonic() < deadline and proc.poll() is None:
                try:
                    path = probe.admin.command("getCmdLineOpts")["parsed"]["storage"]["dbPath"]
                except ServerSelectionTimeoutError:
                    continue
                if Path(path).resolve() != db.resolve() or proc.poll() is not None:
                    raise RuntimeError("Unexpected MongoDB process")
                yield uri, probe.server_info()["version"]
                return
            raise RuntimeError("Isolated MongoDB did not start")
    finally:
        if proc.poll() is None:
            proc.terminate()
        proc.wait(timeout=15)


def server_context(pair):
    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ctx.load_cert_chain(*pair)
    ctx.load_verify_locations(config.CA_CERT_PATH)
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    return ctx


class Lab:
    def __init__(self, stack, executable):
        self.stack = stack
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.root = root
        stack.enter_context(contextlib.chdir(root))
        stack.enter_context(patch.dict(os.environ, {"NO_PROXY": HOST, "no_proxy": HOST}))
        ca = TestAuthority(root)
        # Keep CA bootstrap in-process. Neither private keys nor test secrets
        # are downloaded from, or transmitted to, a CA server.
        for module in ("saga.ca.CA", "saga.provider.provider", "saga.agent"):
            stack.enter_context(patch(module + ".get_SAGA_CA", return_value=ca))
        for name, value in dict(USER_WORKDIR=str(root), CA_WORKDIR=str(root),
                                CA_CERT_PATH=str(root / "ca.crt"),
                                PROVIDER_CONFIG={"config": {"COMMON_NAME": "localhost"}},
                                USER_DEFAULT_CONFIG={}, AGENT_DEFAULT_CONFIG={}).items():
            stack.enter_context(patch.object(config, name, value))
        uri, self.mongo_version = stack.enter_context(disposable_mongo(executable, root))
        self.provider = Provider(str(root / "provider"), "provider", host=HOST,
                                 mongo_uri=uri, jwt_secret=secrets.token_hex(32))
        stack.callback(self.provider.mongo.cx.close)
        self.http = []

        @self.provider.app.after_request
        def observe(response):
            from flask import request
            self.http.append([request.path, response.status_code,
                              bool(request.environ.get("SSL_CLIENT_CERT"))])
            return response

        stack.enter_context(patch.object(logging.getLogger("werkzeug"), "level", logging.ERROR))
        server = make_server(HOST, 0, self.provider.app,
                             ssl_context=server_context(self.provider.ssl_context))
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        stack.callback(server.server_close)
        stack.callback(worker.join, 5)
        stack.callback(server.shutdown)
        config.PROVIDER_CONFIG["endpoint"] = f"https://{HOST}:{server.server_port}"
        self.client = importlib.import_module("saga.user.user")
        self.material = {}
        # Replace only the post-registration filesystem sink. Windows
        # cannot create the upstream UID:name directory.
        stack.enter_context(patch.object(self.client, "spawn_agent", self.capture))
        self.sockets = {}

    def capture(self, material):
        self.material[material["aid"]] = material

    def register(self, name, rules):
        email = name + "@example.test"
        password = secrets.token_urlsafe(24)
        sock = self.stack.enter_context(listener())
        self.client.register(email, password)
        if not self.client.login(email, password):
            raise RuntimeError("User login failed")
        self.client.register_agent(name, "local", HOST, sock.getsockname()[1], 5, rules)
        aid = email + ":" + name
        self.sockets[aid] = sock
        return self.load(aid)

    def load(self, aid):
        directory = self.root / aid.split(":")[1]
        directory.mkdir(exist_ok=True)
        return Agent(str(directory), self.material[aid], Counter())

    def communicate(self, sender, receiver):
        ctx = server_context((receiver.workdir+"agent.crt", receiver.workdir+"agent.key"))

        def receive():
            sock, address = self.sockets[receiver.aid].accept()
            sock.settimeout(12)
            with ctx.wrap_socket(sock, server_side=True) as conn:
                version = conn.version()
                peer = conn.getpeercert(binary_form=True)
                receiver.handle_i_agent_connection(conn, address)
                return version, peer == sender.cert.public_bytes(crypto.serialization.Encoding.DER)

        with ThreadPoolExecutor(max_workers=1) as pool:
            result = pool.submit(receive)
            sender.connect(receiver.aid, "hello")
            return result.result(timeout=20)


def fresh_act(receiver, peer):
    """Provision one local ACT using the production encoder and decoder."""
    key = os.urandom(32)
    token = base64.b64encode(receiver.generate_token(peer.pac, key)).decode("ascii")
    with receiver.active_tokens_lock:
        receiver.active_tokens[token] = crypto.decrypt_token(token, key)
    return token
