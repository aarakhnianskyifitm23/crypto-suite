"""Гібридне шифрування: випадковий ключ AES-256-GCM, обгорнутий RSA-OAEP.

Формат пакета:
    MAGIC (8 Б) | довжина заголовка (4 Б) | заголовок JSON | шифртекст + тег GCM (16 Б)
    Заголовок: v, alg, rsa_bits, key_fp, wrapped_key (base64), nonce.
    Увесь заголовок (разом з обгорненим ключем) входить до AAD.
"""
import base64
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import asym
from errors import IntegrityError, InvalidFormatError, InvalidKeyError
from sym import _hex_field, pack_header, parse_container

MAGIC = b"CSUITEH\n"


def encrypt(data, pub):
    if not isinstance(pub, rsa.RSAPublicKey):
        raise InvalidKeyError("Для гібридного шифрування потрібен публічний ключ RSA")
    aes_key = os.urandom(32)                      # новий ключ на кожне повідомлення
    nonce = os.urandom(12)
    header = {"v": 1, "alg": "RSA-OAEP-SHA256+AES-256-GCM", "rsa_bits": pub.key_size,
              "key_fp": asym.fingerprint(pub)[:16], "nonce": nonce.hex(),
              "wrapped_key": base64.b64encode(asym.rsa_encrypt(pub, aes_key)).decode()}
    prefix = pack_header(header, MAGIC)
    return prefix + AESGCM(aes_key).encrypt(nonce, data, prefix)


def decrypt(package, priv):
    header, prefix, body = parse_container(package, MAGIC)
    if not isinstance(priv, rsa.RSAPrivateKey):
        raise InvalidKeyError("Для розшифрування потрібен приватний ключ RSA")
    if header.get("key_fp") != asym.fingerprint(priv.public_key())[:16]:
        raise InvalidKeyError("Пакет призначений для іншого ключа (відбиток не збігається)")
    nonce = _hex_field(header, "nonce", 12)
    try:
        wrapped = base64.b64decode(header["wrapped_key"], validate=True)
    except (KeyError, TypeError, ValueError):
        raise InvalidFormatError("У заголовку немає коректного wrapped_key")
    aes_key = asym.rsa_decrypt(priv, wrapped)
    if len(body) < 16:
        raise InvalidFormatError("Пакет обрізано")
    try:
        return AESGCM(aes_key).decrypt(nonce, body, prefix)
    except InvalidTag:
        raise IntegrityError("Тег GCM не збігся: пакет пошкоджено")
