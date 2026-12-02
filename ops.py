"""Операції верхнього рівня: час виконання, відомості про алгоритм і журналювання."""
import time

import asym
import hybrid
import sym
from logger import log_event


class Op:
    """Контекст операції: міряє час і пише в журнал OK або FAIL (без секретів)."""

    def __init__(self, name, **params):
        self.name, self.info = name, dict(params)

    def __enter__(self):
        self.t0 = time.perf_counter()
        return self

    def __exit__(self, exc_type, exc, tb):
        self.seconds = round(time.perf_counter() - self.t0, 4)
        self.info["seconds"] = self.seconds
        if exc_type:
            log_event(self.name, "FAIL", error=exc_type.__name__, detail=str(exc), **self.info)
        else:
            log_event(self.name, "OK", **self.info)
        return False


def sym_new(store, label, password, bits, max_uses, days):
    with Op("sym.new", label=label, key_bits=bits, max_uses=max_uses) as op:
        meta = store.create(label, password, bits, max_uses, days)
        op.info["key_id"] = meta["key_id"]
    return meta, op.info


def sym_rotate(store, label, password):
    with Op("sym.rotate", label=label) as op:
        old = store.active(label)["key_id"]
        new = store.rotate(label, password)
        op.info.update(old_key_id=old, key_id=new["key_id"], key_bits=new["bits"])
    return new, op.info


def sym_encrypt(store, label, password, data, mode):
    with Op("sym.encrypt", label=label, mode=mode, bytes_in=len(data)) as op:
        meta = store.active(label)
        store.check_policy(meta)
        t = time.perf_counter()
        key = store.unwrap(meta["key_id"], password)
        op.info["kdf_seconds"] = round(time.perf_counter() - t, 4)
        t = time.perf_counter()
        container = sym.encrypt(data, key, mode, meta["key_id"])
        op.info["cipher_seconds"] = round(time.perf_counter() - t, 5)
        store.register_use(meta["key_id"])
        op.info.update(algorithm=sym.parse_container(container)[0]["alg"], key_bits=meta["bits"],
                       key_id=meta["key_id"], bytes_out=len(container),
                       uses=f"{meta['uses']}/{meta['max_uses']}")
    return container, op.info


def sym_decrypt(store, password, container):
    with Op("sym.decrypt", bytes_in=len(container)) as op:
        header = sym.parse_container(container)[0]
        meta = store.find(str(header.get("key_id", "")))
        t = time.perf_counter()
        key = store.unwrap(meta["key_id"], password)
        op.info["kdf_seconds"] = round(time.perf_counter() - t, 4)
        t = time.perf_counter()
        data = sym.decrypt(container, key)
        op.info["cipher_seconds"] = round(time.perf_counter() - t, 5)
        op.info.update(algorithm=header["alg"], key_bits=meta["bits"], key_id=meta["key_id"],
                       key_status=meta["status"], bytes_out=len(data))
    return data, op.info


def key_generate(kind, bits, curve, priv_path, pub_path, password):
    with Op("asym.keygen", kind=kind, priv=priv_path, pub=pub_path) as op:
        key = asym.generate(kind, bits, curve)
        asym.save_private(key, priv_path, password)
        asym.save_public(key, pub_path)
        op.info.update(algorithm=asym.describe(key), fingerprint=asym.fingerprint(key.public_key())[:16])
    return key, op.info


def rsa_encrypt(pub_path, data):
    with Op("rsa.encrypt", pub=pub_path, bytes_in=len(data)) as op:
        pub = asym.load_public(pub_path)
        out = asym.rsa_encrypt(pub, data)
        op.info.update(algorithm="RSA-OAEP-SHA256", key_bits=pub.key_size, bytes_out=len(out))
    return out, op.info


def rsa_decrypt(priv_path, password, data):
    with Op("rsa.decrypt", priv=priv_path, bytes_in=len(data)) as op:
        priv = asym.load_private(priv_path, password)
        out = asym.rsa_decrypt(priv, data)
        op.info.update(algorithm="RSA-OAEP-SHA256", key_bits=priv.key_size, bytes_out=len(out))
    return out, op.info


def sign(priv_path, password, data):
    with Op("sign", priv=priv_path, bytes_in=len(data)) as op:
        priv = asym.load_private(priv_path, password)
        sig = asym.sign(priv, data)
        op.info.update(algorithm=asym.describe(priv), signature_bytes=len(sig))
    return sig, op.info


def verify(pub_path, data, signature):
    """Недійсний підпис не є винятком: повертається False, а в журнал іде FAIL."""
    t = time.perf_counter()
    pub = asym.load_public(pub_path)
    ok = asym.verify(pub, data, signature)
    info = {"algorithm": asym.describe(pub), "pub": pub_path, "bytes_in": len(data),
            "valid": ok, "seconds": round(time.perf_counter() - t, 4)}
    log_event("verify", "OK" if ok else "FAIL", **info)
    return ok, info


def hybrid_encrypt(pub_path, data):
    with Op("hybrid.encrypt", pub=pub_path, bytes_in=len(data)) as op:
        pub = asym.load_public(pub_path)
        package = hybrid.encrypt(data, pub)
        op.info.update(algorithm="RSA-OAEP-SHA256 + AES-256-GCM", key_bits=pub.key_size,
                       bytes_out=len(package))
    return package, op.info


def hybrid_decrypt(priv_path, password, package):
    with Op("hybrid.decrypt", priv=priv_path, bytes_in=len(package)) as op:
        priv = asym.load_private(priv_path, password)
        data = hybrid.decrypt(package, priv)
        op.info.update(algorithm="RSA-OAEP-SHA256 + AES-256-GCM", key_bits=priv.key_size,
                       bytes_out=len(data))
    return data, op.info
