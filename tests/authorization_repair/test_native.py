"""Production authorization regression on disposable local identities only."""
import base64
import contextlib
import copy
import io
import os
import json
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from lab import Lab, fresh_act

OBSERVATIONS = {}


def rule(who, value):
    return {"pattern": who, "budget": value}


class Native(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        stack = contextlib.ExitStack()
        cls.addClassCleanup(stack.close)
        cls.lab = Lab(stack, Path(os.environ["SAGA_TEST_MONGOD"]).resolve())
        cls.b = cls.lab.register("bob", [rule("*", 1)])
        cls.c = cls.lab.register("carol", [rule("*", 1)])
        cls.a = cls.lab.register("alice", [rule(cls.c.aid, 1), rule("*", 3)])
        cls.denied = cls.lab.register("denied", [rule(cls.c.aid, -1), rule("*", 2)])
        cls.zero = cls.lab.register("zero", [rule(cls.c.aid, 0), rule("*", 2)])
        OBSERVATIONS.update(mongodb=cls.lab.mongo_version, http=cls.lab.http)

    def state(self, receiver):
        doc = self.lab.provider.agents_collection.find_one({"aid": receiver.aid})
        return (doc["counter"], doc["one_time_keys"], set(receiver.otks_dict),
                set(receiver.spent_otks.iterdir()), copy.deepcopy(receiver.active_tokens))

    def test_01_registration(self):
        self.assertEqual(self.lab.provider.users_collection.count_documents({}), 5)
        self.assertEqual(self.lab.provider.agents_collection.count_documents({}), 5)
        for path, status in (("/register", 201), ("/login", 200), ("/register_agent", 201)):
            self.assertEqual(self.lab.http.count([path, status, True]), 5)

    def test_02_authorized_clients(self):
        observations = []
        for sender in (self.b, self.c):
            before = self.state(self.a)
            calls = self.a.local_agent.calls
            observed = []

            def at_backend():
                # At the first backend call, sender accounting may be in flight.
                token = sender.aid_to_token[self.a.aid]
                local = dict(self.a.active_tokens[token])
                remote = dict(sender.received_tokens[token])
                balance = local.pop("communication_quota")
                remote.pop("communication_quota")
                observed.append((balance, local == remote))

            self.a.local_agent.observe = at_backend
            with contextlib.redirect_stderr(io.StringIO()) as errors:
                tls, peer_matches = self.lab.communicate(sender, self.a)
            self.a.local_agent.observe = None
            self.assertEqual(errors.getvalue(), "")
            self.assertEqual(observed, [(49, True)])
            self.assertEqual((tls, peer_matches), ("TLSv1.3", True))
            self.assertEqual(self.a.local_agent.calls - calls, 1)
            self.assertEqual(sender.local_agent.responses, ["ack"])
            self.assertFalse(self.a.active_tokens)  # completion invalidation
            self.assertNotIn(self.a.aid, sender.aid_to_token)
            after = self.state(self.a)
            self.assertEqual(len(before[1]) - len(after[1]), 1)
            self.assertEqual(len(before[2]) - len(after[2]), 1)
            self.assertEqual(len(after[3]) - len(before[3]), 1)
            observations.append(dict(sender=sender.aid.split(":")[1], tls=tls,
                                     peer_certificate_matches=peer_matches,
                                     backend_delta=self.a.local_agent.calls-calls,
                                     first_balance=observed[0][0], metadata_equal=observed[0][1],
                                     responses=sender.local_agent.responses[:],
                                     active_after_completion=len(after[4])))
        OBSERVATIONS["normal"] = observations

    def test_03_provider_policy_and_credit(self):
        status = []
        for receiver, expected in ((self.a, 404), (self.zero, 403), (self.denied, 403)):
            before = self.state(receiver)
            self.assertIsNone(self.c.access(receiver.aid))
            self.assertEqual(self.lab.http[-1], ["/access", expected, True])
            self.assertEqual(before, self.state(receiver))
            status.append(dict(receiver=receiver.aid.split(":")[1],
                               status=self.lab.http[-1][1], state_unchanged=True))
        OBSERVATIONS["provider_rejections"] = status

    def test_04_local_grant_guards(self):
        observations = []
        for receiver in (self.a, self.zero, self.denied):
            allocation = self.b.access(receiver.aid)
            grant = allocation["otk_grant"]
            otk = allocation["one_time_keys"][0]
            before = self.state(receiver)
            pac = self.b.pac.public_bytes_raw()
            invalid = dict(grant, signature=base64.b64encode(bytes(64)).decode())
            # Isolated method checks only. No rejected material is sent over TLS.
            cases = [
                ("different subject", self.c.aid, self.c.pac.public_bytes_raw(), otk, grant),
                ("missing", self.b.aid, pac, otk, None),
                ("different subject, missing", self.c.aid, self.c.pac.public_bytes_raw(), otk, None),
                ("wrong receiver", self.b.aid, pac, otk,
                 dict(grant, body=dict(grant["body"], receiver_aid=self.b.aid))),
                ("signature", self.b.aid, pac, otk, invalid),
                ("public key", self.b.aid, pac, bytes(32), grant),
                ("different PAC", self.b.aid, self.c.pac.public_bytes_raw(), otk, grant),
            ]
            for label, aid, public, key, proof in cases:
                with self.subTest(case=label, receiver=receiver.aid):
                    with self.assertRaises((ValueError, InvalidSignature)):
                        receiver._consume_otk(aid, public, key, proof)
                    self.assertEqual(before, self.state(receiver))
            # A previously rejected allocation remains available to its grantee.
            def claim():
                try:
                    return receiver._consume_otk(self.b.aid, pac, otk, grant).public_key().public_bytes_raw()
                except ValueError:
                    return None
            with ThreadPoolExecutor(max_workers=2) as pool:
                results = [f.result(timeout=8) for f in [pool.submit(claim), pool.submit(claim)]]
            self.assertCountEqual(results, [otk, None])
            after = self.state(receiver)
            self.assertEqual(before[:2], after[:2])
            self.assertEqual(len(after[2]), len(before[2])-1)
            self.assertIsNone(claim())
            self.assertEqual(after, self.state(receiver))
            reloaded = self.lab.load(receiver.aid)
            self.assertNotIn(otk, reloaded.otks_dict)
            observations.append(dict(receiver=receiver.aid.split(":")[1],
                                     denied_without_state_change=[c[0] for c in cases],
                                     successful_claims=results.count(otk), absent_after_restart=True))
        OBSERVATIONS["local_grants"] = observations

    def test_05_token_fail_closed(self):
        token = fresh_act(self.a, self.b)
        entry = self.a.active_tokens[token]
        original = entry.copy()
        for key, value in (("expiration_timestamp", datetime.now(timezone.utc).isoformat()),
                           ("expiration_timestamp", "malformed"), ("communication_quota", 0),
                           ("communication_quota", -1), ("communication_quota", True)):
            entry.update(original)
            entry[key] = value
            before = entry.copy()
            self.assertFalse(self.a._check_active_token(token, self.b.pac, debit=True))
            self.assertEqual(entry, before)
        entry.update(original)
        self.assertFalse(self.a._check_active_token(token, self.c.pac, debit=True))
        self.assertFalse(self.a._check_active_token("absent", self.b.pac, debit=True))
        self.assertTrue(self.a.token_is_valid(token, self.b.pac))
        self.assertEqual(entry, original)
        self.assertTrue(self.a._check_active_token(token, self.b.pac, debit=True))
        self.assertEqual(entry["communication_quota"], original["communication_quota"] - 1)
        del self.a.active_tokens[token]

    def test_06_nonpositive_receiver_policy(self):
        # Inspect only the policy gate before any TLS card or key verification.
        # The frame contains a test label alone. No grant or token is supplied.
        class PolicyInput(io.BytesIO):
            recv = io.BytesIO.read

            def shutdown(self, how):
                pass

        payload = json.dumps({"card": {"aid": self.c.aid}}).encode()
        rejected = []
        for receiver in (self.zero, self.denied):
            before = self.state(receiver)
            with contextlib.redirect_stderr(io.StringIO()) as errors:
                receiver.handle_i_agent_connection(
                    PolicyInput(len(payload).to_bytes(4, "big") + payload), ("127.0.0.1", 0))
            self.assertIn("Access control failed: " + self.c.aid, errors.getvalue())
            self.assertEqual(before, self.state(receiver))
            rejected.append(receiver.aid.split(":")[1])
        OBSERVATIONS["local_policy_rejections"] = rejected
