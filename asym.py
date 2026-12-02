"""Асиметричні алгоритми: RSA-OAEP, RSA-PSS, ECDSA, ключі в PEM (PKCS#8, пароль)."""
import hashlib
import os

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

from errors import BadPasswordError, InvalidFormatError, InvalidKeyError, InvalidParameterError
from sym import check_password

RSA_BITS = (2048, 3072, 4096)
CURVES = {"P-256": ec.SECP256R1, "P-384": ec.SECP384R1}
_OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
_PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)


def generate(kind="rsa", bits=3072, curve="P-256"):
    if kind == "rsa":
        if bits not in RSA_BITS:
            raise InvalidParameterError("Розмір RSA: 2048, 3072 або 4096 біт")
        return rsa.generate_private_key(65537, bits)
    if kind == "ec":
        if curve not in CURVES:
            raise InvalidParameterError("Крива ECC: P-256 або P-384")
        return ec.generate_private_key(CURVES[curve]())
    raise InvalidParameterError("Тип ключа: rsa або ec")


def describe(key):
    """Короткий опис ключа: 'RSA-3072' або 'ECDSA P-256'."""
    if isinstance(key, (rsa.RSAPrivateKey, rsa.RSAPublicKey)):
        return f"RSA-{key.key_size}"
    if isinstance(key, (ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey)):
        return "ECDSA " + {"secp256r1": "P-256", "secp384r1": "P-384"}.get(key.curve.name, key.curve.name)
    return type(key).__name__


def save_private(key, path, password):
    """Приватний ключ - лише зашифрований PEM (BEGIN ENCRYPTED PRIVATE KEY)."""
    check_password(password)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.BestAvailableEncryption(password.encode("utf-8")))
    _write(path, pem)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def save_public(key, path):
    pub = key.public_key() if hasattr(key, "public_key") else key
    _write(path, pub.public_bytes(serialization.Encoding.PEM,
                                  serialization.PublicFormat.SubjectPublicKeyInfo))


def _write(path, data):
    folder = os.path.dirname(path)
    if folder:
        os.makedirs(folder, exist_ok=True)
    with open(path, "wb") as f:
        f.write(data)


def load_private(path, password):
    with open(path, "rb") as f:
        pem = f.read()
    try:
        return serialization.load_pem_private_key(pem, password.encode("utf-8"))
    except TypeError:
        raise InvalidFormatError("PEM не зашифрований, а пароль заданий")
    except (ValueError, UnsupportedAlgorithm) as e:
        if b"ENCRYPTED" in pem and "decrypt" in str(e).lower():
            raise BadPasswordError("Неправильний пароль до приватного PEM")
        raise InvalidFormatError("Файл не є коректним приватним ключем у форматі PEM")


def load_public(path):
    with open(path, "rb") as f:
        pem = f.read()
    try:
        return serialization.load_pem_public_key(pem)
    except (ValueError, UnsupportedAlgorithm):
        raise InvalidFormatError("Файл не є коректним публічним ключем у форматі PEM")


def fingerprint(pub):
    """SHA-256 від DER (SubjectPublicKeyInfo): ідентифікатор публічного ключа."""
    der = pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(der).hexdigest()


def rsa_encrypt(pub, data):
    if not isinstance(pub, rsa.RSAPublicKey):
        raise InvalidKeyError("Для RSA-OAEP потрібен публічний ключ RSA")
    limit = pub.key_size // 8 - 2 * 32 - 2
    if len(data) > limit:
        raise InvalidParameterError(f"RSA-OAEP-{pub.key_size} шифрує до {limit} байт; "
                                    "для більших даних використайте гібридний режим")
    return pub.encrypt(data, _OAEP)


def rsa_decrypt(priv, ciphertext):
    if not isinstance(priv, rsa.RSAPrivateKey):
        raise InvalidKeyError("Для RSA-OAEP потрібен приватний ключ RSA")
    try:
        return priv.decrypt(ciphertext, _OAEP)
    except ValueError:
        from errors import IntegrityError
        raise IntegrityError("RSA-OAEP: шифртекст пошкоджено або ключ не той")


def sign(priv, data):
    """RSA-PSS-SHA256 для ключів RSA, ECDSA-SHA256 для ключів ECC."""
    if isinstance(priv, rsa.RSAPrivateKey):
        return priv.sign(data, _PSS, hashes.SHA256())
    if isinstance(priv, ec.EllipticCurvePrivateKey):
        return priv.sign(data, ec.ECDSA(hashes.SHA256()))
    raise InvalidKeyError("Непідтримуваний тип приватного ключа")


def verify(pub, data, signature):
    """True, якщо підпис дійсний; False - якщо ні."""
    try:
        if isinstance(pub, rsa.RSAPublicKey):
            pub.verify(signature, data, _PSS, hashes.SHA256())
        elif isinstance(pub, ec.EllipticCurvePublicKey):
            pub.verify(signature, data, ec.ECDSA(hashes.SHA256()))
        else:
            raise InvalidKeyError("Непідтримуваний тип публічного ключа")
        return True
    except InvalidSignature:
        return False
