"""Bounded defensive regression for the repaired receiver, using E4's local fixtures."""
import argparse
import base64
import contextlib
import hashlib
import io
import json
import platform
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from proofs.quota_validation.concurrency_scaling import run_scaling as e4
from saga.common.otk_grant import issue_grant

BASE = "7372111bea150e32cee390a616849316d2780bfc"
PATCH = "835920fd8c9fccfcbb80108b78a11008b52a91a4"
FROZEN = "ae4b30f7ba21dc9876ed89a49e71605574895a3b"


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT)


def inputs():
    files = git("ls-tree", "-r", "--name-only", PATCH, "--", "saga", "agent_backend",
                "requirements.txt", "config.yaml").decode().splitlines()
    harness = ["proofs/quota_validation/concurrency_scaling/run_scaling.py",
               "proofs/consumer_validation/fixtures.py", "output/analysis/qmax-20261020/probe_qmax.py"]
    records = {}
    for p in files + harness:
        if not p.endswith((".py", ".yaml", ".txt")):
            continue
        rev = FROZEN if p in harness else PATCH
        content = git("show", rev+":"+p)
        if content.replace(b"\r\n", b"\n") != (ROOT/p).read_bytes().replace(b"\r\n", b"\n"):
            raise RuntimeError("Source differs from regression baseline: " + p)
        records[p] = dict(commit=rev, git_sha256=hashlib.sha256(content).hexdigest(),
                          working_sha256=e4.sha(ROOT/p))
        if p not in harness and p != "saga/common/otk_grant.py":
            records[p]["upstream_sha256"] = hashlib.sha256(git("show", BASE+":"+p)).hexdigest()
    return records


@contextlib.contextmanager
def setup(probe):
    # Same E4 test identities and memory transport. Supply a genuine signature
    # from this disposable fixture's Provider before the original issue helper.
    ca = probe.make_ca()
    secret, public = probe.sc.generate_ed25519_keypair()
    provider = SimpleNamespace(SK_Prov=secret, PK_Prov=public,
                               cert=ca.sign(public, {"COMMON_NAME": "probe-provider"}))
    with tempfile.TemporaryDirectory() as tmp, \
            patch("saga.agent.get_SAGA_CA", return_value=ca), \
            patch.object(probe.Agent, "get_provider_cert", return_value=provider.cert):
        agents, materials = [], []
        for role in ("receiver", "initiator"):
            material, _, _ = probe.make_material(role+"@example.com:agent",
                [{"pattern": "*", "budget": 10}], ca, provider)
            folder = Path(tmp)/role
            folder.mkdir()
            agent = probe.Agent(str(folder), material, probe.CountingAgent())
            for label in ("agent:llm_backend_recv", "agent:llm_backend_init"):
                agent.llm_monitor.start(label)
                agent.llm_monitor.stop(label)
            agents.append(agent)
            materials.append(material)
        a, b = agents
        base = dict(card=b.card, stamp=b.stamp,
                    crt_u=probe.b64(b.crt_u.public_bytes(probe.sc.serialization.Encoding.PEM)))
        peer = b.cert.public_bytes(probe.sc.serialization.Encoding.DER)
        key = base64.b64decode(materials[0]["otks"][0])
        grant = issue_grant(secret, b.aid, b.pac.public_bytes_raw(), a.aid, a.pac.public_bytes_raw(), key)
        if probe.config.Q_MAX != 50:
            raise RuntimeError("Unexpected Q_MAX")
        token, shared = probe.issue(a, b, materials[0], dict(base, otk_grant=grant), peer,
                                    quota=probe.config.Q_MAX)
        decoded = probe.sc.decrypt_token(token, shared)
        if decoded != a.active_tokens[token] or decoded["communication_quota"] != probe.config.Q_MAX:
            raise RuntimeError("Issued ACT differs from decoded ACT")
        yield a, token, base, peer


def trial(probe, count, mode, repeat, folder):
    folder.mkdir()
    out, err = io.StringIO(), io.StringIO()
    events, errors = [], []
    result = dict(connections=count, mode=mode, repeat=repeat, errors=errors, passed=False)
    lock = threading.Lock()

    def record(stage, **values):
        with lock:
            events.append(dict(seq=len(events)+1, stage=stage,
                               worker=threading.current_thread().name, **values))

    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            with setup(probe) as (a, token, base, peer):
                def remaining():
                    return a.active_tokens[token]["communication_quota"]

                result["initial"] = remaining()
                prefix = probe.session(a, token, base, peer, 49)
                result.update(prefix_calls=a.local_agent.calls, prefix_remaining=remaining(),
                              prefix_responses=len(prefix.sent)-1)
                record("prefix", calls=a.local_agent.calls, remaining=remaining())
                if (result["prefix_calls"], remaining(), result["prefix_responses"]) != (49, 1, 49):
                    raise RuntimeError("Prefix did not reach the last credit")
                gate = threading.Barrier(count, timeout=15) if mode == "parallel" else None
                method = probe.Agent._check_active_token.__code__

                def observe(frame, event, arg):
                    if event == "call" and frame.f_code is method and frame.f_locals["debit"]:
                        record("admission_entry")
                        if gate:
                            gate.wait()
                        return observe
                    if frame.f_code is method and event == "return":
                        record("admission_return", admitted=arg)
                    return None

                def worker():
                    try:
                        sys.settrace(observe)
                        conn = probe.session(a, token, base, peer, 1)
                        record("completed", responses=sum("msg" in msg for msg in conn.sent))
                    except BaseException as exc:
                        errors.append(type(exc).__name__)
                    finally:
                        sys.settrace(None)

                threads = [threading.Thread(target=worker, name=f"c{i}") for i in range(count)]
                for thread in threads:
                    thread.start()
                    if not gate:
                        thread.join(25)
                for thread in threads:
                    thread.join(25)
                admitted = sum(e.get("admitted") is True for e in events)
                completed = sum(e["stage"] == "completed" for e in events)
                arrivals = sum(e["stage"] == "admission_entry" for e in events)
                response_count = sum(e.get("responses", 0) for e in events)
                result.update(backend_calls=a.local_agent.calls, final=remaining(),
                              workers_completed=completed, live_workers=sum(t.is_alive() for t in threads),
                              admitted_after_prefix=admitted, responses_after_prefix=response_count,
                              admission_arrivals=arrivals)
                if err.getvalue() or "Error:" in out.getvalue():
                    errors.append("Native handler diagnostic")
                result["passed"] = (not errors and result["live_workers"] == 0 and completed == count
                                    and arrivals == (count if gate else 1)
                                    and admitted == response_count == 1
                                    and result["backend_calls"] == result["initial"] and remaining() == 0)
        except Exception as exc:
            errors.append(type(exc).__name__)
    (folder/"events.jsonl").write_bytes(b"".join((json.dumps(e)+"\n").encode() for e in events))
    # Keep only the original E4 redacted log format. No keys or tokens in the report.
    (folder/"native.stdout.txt").write_bytes(e4.redact(out.getvalue()).encode())
    (folder/"native.stderr.txt").write_bytes(e4.redact(err.getvalue()).encode())
    e4.write_json(folder/"result.json", result)
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("output", type=Path)
    out = parser.parse_args().output
    out.mkdir(parents=True, exist_ok=False)
    start = time.monotonic()
    info = dict(started=datetime.now(timezone.utc).isoformat(), python=platform.python_version(),
                patch=PATCH, upstream=BASE, files=inputs(), runner_sha256=e4.sha(Path(__file__)),
                barrier="entry to receiver atomic admission, before lock acquisition",
                transport="in-memory", trials=[])
    probe = e4.load_original()
    for n in (2, 4, 8):
        for rep in (1, 2, 3):
            for mode in ("parallel", "serial"):
                row = trial(probe, n, mode, rep, out/f"n{n}-{rep}-{mode}")
                info["trials"].append(row)
                print(n, rep, mode, row.get("backend_calls"), row.get("final"),
                      row["passed"], row["errors"], flush=True)
    info["elapsed_s"] = round(time.monotonic()-start, 3)
    info["unchanged"] = info["files"] == inputs()
    e4.write_json(out/"summary.json", info)
    return int(not info["unchanged"] or not all(r["passed"] for r in info["trials"]))


if __name__ == "__main__":
    raise SystemExit(main())
