"""Local signature contract checks on fresh test keys, without a network."""
import base64
import copy
import hashlib
import unittest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from saga.common.otk_grant import issue_grant, verify_grant


class Grant(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.context = ("b@example.test:b", bytes([1])*32, "a@example.test:a",
                        bytes([2])*32, bytes([3])*32)
        self.grant = issue_grant(self.key, *self.context)

    def check(self, grant):
        verify_grant(self.key.public_key(), grant, *self.context)

    def test_schema_signature_digest_unique_id(self):
        self.check(self.grant)
        body = self.grant["body"]
        self.assertEqual(body["otk_sha256"], hashlib.sha256(self.context[-1]).hexdigest())
        self.assertRegex(body["issuance_id"], "^[a-f0-9]{32}$")
        self.assertNotEqual(body["issuance_id"],
                            issue_grant(self.key, *self.context)["body"]["issuance_id"])

    def test_authenticated_context(self):
        for index, item in enumerate(self.context):
            changed = list(self.context)
            changed[index] = "other@example.test:x" if isinstance(item, str) else bytes(32)
            with self.subTest(index=index), self.assertRaises(ValueError):
                verify_grant(self.key.public_key(), self.grant, *changed)

    def test_bad_signature_or_issuer(self):
        with self.assertRaises(InvalidSignature):
            self.check(dict(self.grant, signature=base64.b64encode(bytes(64)).decode()))
        with self.assertRaises(InvalidSignature):
            self.check(issue_grant(Ed25519PrivateKey.generate(), *self.context))

    def test_untrusted_fields(self):
        for key, value in (("issuance_id", "aa"*16), ("version", True),
                           ("purpose", "other"), ("otk_sha256", "ab"*32),
                           ("unexpected", 1), ("issuance_id", None)):
            changed = copy.deepcopy(self.grant)
            changed["body"][key] = value
            with self.subTest(field=key), self.assertRaises((ValueError, InvalidSignature)):
                self.check(changed)

    def test_missing_or_malformed(self):
        for malformed in (None, {}, "legacy", dict(self.grant, signature="*"),
                          dict(self.grant, body=[])):
            with self.assertRaises(ValueError):
                self.check(malformed)
