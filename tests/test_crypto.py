import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import asym, hybrid, sym                                  # noqa: E402
from errors import (BadPasswordError, IntegrityError, InvalidFormatError,      # noqa: E402
                    InvalidKeyError, InvalidParameterError, KeyPolicyError)
from logger import log_event, mask                        # noqa: E402

PW = "Test-Passw0rd"
DATA = "Тестове повідомлення".encode("utf-8") * 50


def flip_last(data):
    b = bytearray(data)
    b[-1] ^= 1
    return bytes(b)


class SymTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = sym.KeyStore(os.path.join(self.tmp.name, "ks.json"), iterations=1000)

    def tearDown(self):
        self.tmp.cleanup()

    def test_roundtrip_all_modes_and_sizes(self):
        for bits in (128, 192, 256):
            for mode in ("gcm", "cbc"):
                key = os.urandom(bits // 8)
                for data in (b"", b"x", DATA, os.urandom(100_000)):
                    self.assertEqual(sym.decrypt(sym.encrypt(data, key, mode), key), data)

    def test_nonce_and_salt_are_random(self):
        key = os.urandom(32)
        self.assertNotEqual(sym.encrypt(DATA, key), sym.encrypt(DATA, key))

    def test_tampering_detected(self):
        key = os.urandom(32)
        for mode in ("gcm", "cbc"):
            with self.assertRaises(IntegrityError):
                sym.decrypt(flip_last(sym.encrypt(DATA, key, mode)), key)

    def test_wrong_key_rejected(self):
        for mode in ("gcm", "cbc"):
            with self.assertRaises(IntegrityError):
                sym.decrypt(sym.encrypt(DATA, os.urandom(32), mode), os.urandom(32))

    def test_bad_container(self):
        key = os.urandom(32)
        for bad in (b"", b"garbage" * 10, sym.MAGIC + b"\xff\xff\xff\xff"):
            with self.assertRaises(InvalidFormatError):
                sym.decrypt(bad, key)

    def test_invalid_parameters(self):
        with self.assertRaises(InvalidKeyError):
            sym.encrypt(DATA, b"short")
        with self.assertRaises(InvalidParameterError):
            sym.encrypt(DATA, os.urandom(32), "ecb")

    def test_keystore_wrap_and_wrong_password(self):
        meta = self.store.create("k", PW)
        self.assertEqual(len(self.store.unwrap(meta["key_id"], PW)), 32)
        with self.assertRaises(BadPasswordError):
            self.store.unwrap(meta["key_id"], "Wrong-Passw0rd")
        with open(self.store.path, encoding="utf-8") as f:
            self.assertNotIn(self.store.unwrap(meta["key_id"], PW).hex(), f.read())

    def test_weak_password_rejected(self):
        with self.assertRaises(InvalidParameterError):
            self.store.create("k", "123")

    def test_usage_limit_and_rotation(self):
        self.store.create("k", PW, max_uses=2)
        first, _ = sym.encrypt_with_store(self.store, "k", PW, DATA)
        sym.encrypt_with_store(self.store, "k", PW, DATA)
        with self.assertRaises(KeyPolicyError):
            sym.encrypt_with_store(self.store, "k", PW, DATA)
        new = self.store.rotate("k", PW)
        self.assertEqual(self.store.active("k")["key_id"], new["key_id"])
        self.assertEqual(self.store.find(sym.parse_container(first)[0]["key_id"])["status"], "retired")
        self.assertEqual(sym.decrypt_with_store(self.store, PW, first)[0], DATA)
        sym.encrypt_with_store(self.store, "k", PW, DATA)

    def test_expired_key(self):
        meta = self.store.create("k", PW)
        meta["expires"] = "2000-01-01T00:00:00Z"
        with self.assertRaises(KeyPolicyError):
            sym.encrypt_with_store(self.store, "k", PW, DATA)

    def test_keystore_persistence(self):
        meta = self.store.create("k", PW)
        again = sym.KeyStore(self.store.path, iterations=1000)
        self.assertEqual(again.find(meta["key_id"])["label"], "k")


class AsymTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rsa = asym.generate("rsa", 2048)
        cls.ec = asym.generate("ec", curve="P-256")
        cls.tmp = tempfile.TemporaryDirectory()

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def path(self, name):
        return os.path.join(self.tmp.name, name)

    def test_pem_roundtrip_and_encryption(self):
        asym.save_private(self.rsa, self.path("p.pem"), PW)
        asym.save_public(self.rsa, self.path("pub.pem"))
        with open(self.path("p.pem"), "rb") as f:
            self.assertIn(b"BEGIN ENCRYPTED PRIVATE KEY", f.read())
        priv = asym.load_private(self.path("p.pem"), PW)
        self.assertEqual(priv.private_numbers(), self.rsa.private_numbers())
        self.assertEqual(asym.fingerprint(asym.load_public(self.path("pub.pem"))),
                         asym.fingerprint(self.rsa.public_key()))

    def test_wrong_pem_password_and_bad_files(self):
        asym.save_private(self.rsa, self.path("p2.pem"), PW)
        with self.assertRaises(BadPasswordError):
            asym.load_private(self.path("p2.pem"), "Wrong-Passw0rd")
        with open(self.path("junk.pem"), "wb") as f:
            f.write(b"not a pem")
        with self.assertRaises(InvalidFormatError):
            asym.load_private(self.path("junk.pem"), PW)
        with self.assertRaises(InvalidFormatError):
            asym.load_public(self.path("junk.pem"))

    def test_rsa_oaep(self):
        ct = asym.rsa_encrypt(self.rsa.public_key(), b"secret")
        self.assertEqual(asym.rsa_decrypt(self.rsa, ct), b"secret")
        with self.assertRaises(IntegrityError):
            asym.rsa_decrypt(self.rsa, flip_last(ct))
        with self.assertRaises(InvalidParameterError):
            asym.rsa_encrypt(self.rsa.public_key(), b"x" * 300)
        with self.assertRaises(InvalidKeyError):
            asym.rsa_encrypt(self.ec.public_key(), b"x")

    def test_signatures(self):
        for key in (self.rsa, self.ec):
            sig = asym.sign(key, DATA)
            self.assertTrue(asym.verify(key.public_key(), DATA, sig))
            self.assertFalse(asym.verify(key.public_key(), DATA + b"!", sig))
            self.assertFalse(asym.verify(key.public_key(), DATA, flip_last(sig)))

    def test_signature_from_other_key(self):
        other = asym.generate("rsa", 2048)
        self.assertFalse(asym.verify(self.rsa.public_key(), DATA, asym.sign(other, DATA)))

    def test_invalid_key_parameters(self):
        with self.assertRaises(InvalidParameterError):
            asym.generate("rsa", 1024)


class HybridTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.alice = asym.generate("rsa", 2048)
        cls.bob = asym.generate("rsa", 2048)

    def test_roundtrip(self):
        for data in (b"", DATA, os.urandom(1_000_000)):
            pkg = hybrid.encrypt(data, self.alice.public_key())
            self.assertEqual(hybrid.decrypt(pkg, self.alice), data)

    def test_unique_session_key_each_time(self):
        a = hybrid.parse_container(hybrid.encrypt(DATA, self.alice.public_key()), hybrid.MAGIC)[0]
        b = hybrid.parse_container(hybrid.encrypt(DATA, self.alice.public_key()), hybrid.MAGIC)[0]
        self.assertNotEqual(a["wrapped_key"], b["wrapped_key"])

    def test_tampering_and_wrong_key(self):
        pkg = hybrid.encrypt(DATA, self.alice.public_key())
        with self.assertRaises(IntegrityError):
            hybrid.decrypt(flip_last(pkg), self.alice)
        with self.assertRaises(InvalidKeyError):
            hybrid.decrypt(pkg, self.bob)
        with self.assertRaises(InvalidFormatError):
            hybrid.decrypt(b"not a package", self.alice)

    def test_ec_key_rejected(self):
        with self.assertRaises(InvalidKeyError):
            hybrid.encrypt(DATA, asym.generate("ec").public_key())


class LoggerTests(unittest.TestCase):
    def test_secrets_masked(self):
        masked = mask({"password": "p", "key": "k", "nonce": "n", "iv": "i", "salt": "s",
                       "user_password": "x", "mode": "gcm", "nested": {"wrapped_key": "w", "ok": 1}})
        self.assertEqual(masked["mode"], "gcm")
        self.assertEqual(masked["nested"], {"wrapped_key": "***", "ok": 1})
        for name in ("password", "key", "nonce", "iv", "salt", "user_password"):
            self.assertEqual(masked[name], "***")

    def test_log_written(self):
        with tempfile.TemporaryDirectory() as d:
            os.environ["CSUITE_LOG"] = os.path.join(d, "e.log")
            try:
                log_event("test", "OK", password="secret", mode="gcm")
                with open(os.environ["CSUITE_LOG"], encoding="utf-8") as f:
                    text = f.read()
            finally:
                del os.environ["CSUITE_LOG"]
        self.assertIn('"op": "test"', text)
        self.assertNotIn("secret", text)


if __name__ == "__main__":
    unittest.main()
