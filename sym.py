"""Симетричне шифрування: AES-GCM та AES-CBC + HMAC-SHA256, сховище ключів.

Формат контейнера:
    MAGIC (8 Б) | довжина заголовка (4 Б, big-endian) | заголовок JSON | тіло
    GCM: тіло = шифртекст + тег (16 Б); заголовок входить до AAD.
    CBC: тіло = шифртекст + HMAC-SHA256 (32 Б) від заголовка та шифртексту.
"""
import base64
import json
import os
import struct
from datetime import datetime, timedelta, timezone

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, hmac, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from errors import (BadPasswordError, IntegrityError, InvalidFormatError, InvalidKeyError,
                    InvalidParameterError, KeyPolicyError)

MAGIC = b"CSUITE1\n"
VERSION = 1
MODES = ("gcm", "cbc")
KEY_BITS = (128, 192, 256)
PBKDF2_ITERATIONS = 600_000
MIN_PASSWORD = 8
MAX_HEADER = 4096
TIME_FMT = "%Y-%m-%dT%H:%M:%SZ"


def check_password(password):
    if not isinstance(password, str) or len(password) < MIN_PASSWORD:
        raise InvalidParameterError(f"Пароль має містити щонайменше {MIN_PASSWORD} символів")


# ---------- контейнер ----------

def pack_header(header, magic=MAGIC):
    blob = json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return magic + struct.pack(">I", len(blob)) + blob


def parse_container(data, magic=MAGIC):
    """Повертає (заголовок, префікс-байти, тіло). Префікс - це AAD/дані для MAC."""
    if len(data) < len(magic) + 4 or data[:len(magic)] != magic:
        raise InvalidFormatError("Невірний формат контейнера: не збігається сигнатура")
    (hlen,) = struct.unpack(">I", data[len(magic):len(magic) + 4])
    end = len(magic) + 4 + hlen
    if hlen == 0 or hlen > MAX_HEADER or end > len(data):
        raise InvalidFormatError("Невірний формат контейнера: некоректна довжина заголовка")
    try:
        header = json.loads(data[len(magic) + 4:end].decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise InvalidFormatError("Невірний формат контейнера: заголовок не є JSON")
    if not isinstance(header, dict) or header.get("v") != VERSION:
        raise InvalidFormatError("Непідтримувана версія контейнера")
    return header, data[:end], data[end:]


def _hex_field(header, name, size):
    try:
        value = bytes.fromhex(header[name])
    except (KeyError, TypeError, ValueError):
        raise InvalidFormatError(f"У заголовку немає коректного поля {name}")
    if len(value) != size:
        raise InvalidFormatError(f"Поле {name} має неправильну довжину")
    return value


# ---------- ключі ----------

def _derive_subkeys(master, salt, mode):
    """HKDF-SHA256: окремі ключі для кожного повідомлення (salt унікальний)."""
    n = len(master)
    length = n if mode == "gcm" else n + 32
    okm = HKDF(hashes.SHA256(), length, salt, b"csuite/v1/" + mode.encode()).derive(master)
    return okm[:n], okm[n:]


def _password_kdf(password, salt, iterations):
    kdf = PBKDF2HMAC(hashes.SHA256(), 32, salt, iterations)
    return kdf.derive(password.encode("utf-8"))


def _now():
    return datetime.now(timezone.utc)


def _stamp(dt):
    return dt.strftime(TIME_FMT)


def _from_stamp(text):
    return datetime.strptime(text, TIME_FMT).replace(tzinfo=timezone.utc)


class KeyStore:
    """keystore.json: метадані ключів AES і самі ключі лише в зашифрованому вигляді."""

    def __init__(self, path="keystore.json", iterations=PBKDF2_ITERATIONS):
        self.path = path
        self.iterations = iterations
        self.keys = []
        if os.path.exists(path):
            try:
                with open(path, "r", encoding="utf-8") as f:
                    self.keys = json.load(f)["keys"]
            except (ValueError, KeyError, TypeError):
                raise InvalidFormatError("Файл keystore.json пошкоджений")

    def _save(self):
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"keys": self.keys}, f, ensure_ascii=False, indent=2)
        os.replace(tmp, self.path)

    def create(self, label, password, bits=256, max_uses=1000, valid_days=90):
        """Генерує ключ CSPRNG, захищає його паролем (PBKDF2 + salt + AES-GCM)."""
        check_password(password)
        if bits not in KEY_BITS:
            raise InvalidParameterError("Розмір ключа AES: 128, 192 або 256 біт")
        if not label or max_uses < 1 or valid_days < 1:
            raise InvalidParameterError("Потрібні label, max_uses >= 1 і valid_days >= 1")
        key = os.urandom(bits // 8)
        salt, nonce = os.urandom(16), os.urandom(12)
        key_id = os.urandom(6).hex()
        kek = _password_kdf(password, salt, self.iterations)
        wrapped = AESGCM(kek).encrypt(nonce, key, key_id.encode())
        created = _now()
        meta = {
            "key_id": key_id, "label": label, "bits": bits, "status": "active",
            "created": _stamp(created), "expires": _stamp(created + timedelta(days=valid_days)),
            "uses": 0, "max_uses": max_uses,
            "kdf": "PBKDF2-HMAC-SHA256", "iterations": self.iterations,
            "salt": salt.hex(), "nonce": nonce.hex(),
            "wrapped_key": base64.b64encode(wrapped).decode(),
        }
        self.keys.append(meta)
        self._save()
        return meta

    def find(self, key_id):
        for meta in self.keys:
            if meta["key_id"] == key_id:
                return meta
        raise InvalidKeyError(f"Ключ {key_id} не знайдено в keystore")

    def active(self, label):
        for meta in self.keys:
            if meta["label"] == label and meta["status"] == "active":
                return meta
        raise KeyPolicyError(f"Немає активного ключа з міткою «{label}»: створіть його або виконайте ротацію")

    def unwrap(self, key_id, password):
        meta = self.find(key_id)
        kek = _password_kdf(password, bytes.fromhex(meta["salt"]), meta["iterations"])
        try:
            return AESGCM(kek).decrypt(bytes.fromhex(meta["nonce"]),
                                       base64.b64decode(meta["wrapped_key"]), key_id.encode())
        except InvalidTag:
            raise BadPasswordError("Неправильний пароль до ключа AES")

    @staticmethod
    def check_policy(meta):
        """Шифрувати можна лише активним ключем, що не прострочений і не вичерпав ліміт."""
        if meta["status"] != "active":
            raise KeyPolicyError(f"Ключ {meta['key_id']} має статус {meta['status']}: потрібна ротація")
        if _now() >= _from_stamp(meta["expires"]):
            raise KeyPolicyError(f"Строк дії ключа {meta['key_id']} минув: потрібна ротація")
        if meta["uses"] >= meta["max_uses"]:
            raise KeyPolicyError(f"Ключ {meta['key_id']} вичерпав ліміт використань "
                                 f"({meta['uses']}/{meta['max_uses']}): потрібна ротація")

    def register_use(self, key_id):
        self.find(key_id)["uses"] += 1
        self._save()

    def rotate(self, label, password, valid_days=90):
        """Створює новий ключ; старий стає retired (лише розшифрування)."""
        old = self.active(label)
        new = self.create(label, password, old["bits"], old["max_uses"], valid_days)
        old["status"] = "retired"
        old["retired"] = _stamp(_now())
        old["replaced_by"] = new["key_id"]
        self._save()
        return new

    def listing(self):
        hidden = {"salt", "nonce", "wrapped_key"}
        return [{k: v for k, v in m.items() if k not in hidden} for m in self.keys]


# ---------- шифрування ----------

def encrypt(data, key, mode="gcm", key_id=""):
    """Шифрує байти ключем AES і повертає контейнер."""
    bits = len(key) * 8
    if bits not in KEY_BITS:
        raise InvalidKeyError("Ключ AES має бути 16, 24 або 32 байти")
    if mode not in MODES:
        raise InvalidParameterError("Режим AES: gcm або cbc")
    salt = os.urandom(16)
    enc_key, mac_key = _derive_subkeys(key, salt, mode)
    header = {"v": VERSION, "mode": mode, "key_bits": bits, "key_id": key_id, "salt": salt.hex(),
              "alg": f"AES-{bits}-GCM" if mode == "gcm" else f"AES-{bits}-CBC+HMAC-SHA256"}
    if mode == "gcm":
        nonce = os.urandom(12)
        header["nonce"] = nonce.hex()
        prefix = pack_header(header)
        return prefix + AESGCM(enc_key).encrypt(nonce, data, prefix)
    iv = os.urandom(16)
    header["iv"] = iv.hex()
    prefix = pack_header(header)
    padder = padding.PKCS7(128).padder()
    encryptor = Cipher(algorithms.AES(enc_key), modes.CBC(iv)).encryptor()
    ct = encryptor.update(padder.update(data) + padder.finalize()) + encryptor.finalize()
    mac = hmac.HMAC(mac_key, hashes.SHA256())
    mac.update(prefix)
    mac.update(ct)
    return prefix + ct + mac.finalize()


def decrypt(container, key):
    """Перевіряє цілісність і розшифровує контейнер."""
    header, prefix, body = parse_container(container)
    mode = header.get("mode")
    if mode not in MODES:
        raise InvalidFormatError("Невідомий режим у заголовку")
    if header.get("key_bits") != len(key) * 8:
        raise InvalidKeyError("Розмір ключа не відповідає контейнеру")
    salt = _hex_field(header, "salt", 16)
    enc_key, mac_key = _derive_subkeys(key, salt, mode)
    if mode == "gcm":
        nonce = _hex_field(header, "nonce", 12)
        if len(body) < 16:
            raise InvalidFormatError("Контейнер обрізано")
        try:
            return AESGCM(enc_key).decrypt(nonce, body, prefix)
        except InvalidTag:
            raise IntegrityError("Тег GCM не збігся: дані пошкоджено або ключ неправильний")
    iv = _hex_field(header, "iv", 16)
    if len(body) < 48 or (len(body) - 32) % 16:
        raise InvalidFormatError("Контейнер обрізано або має неправильну довжину")
    ct, tag = body[:-32], body[-32:]
    mac = hmac.HMAC(mac_key, hashes.SHA256())
    mac.update(prefix)
    mac.update(ct)
    try:
        mac.verify(tag)            # спочатку MAC, потім розшифрування
    except InvalidSignature:
        raise IntegrityError("HMAC не збігся: дані пошкоджено або ключ неправильний")
    decryptor = Cipher(algorithms.AES(enc_key), modes.CBC(iv)).decryptor()
    unpadder = padding.PKCS7(128).unpadder()
    try:
        return unpadder.update(decryptor.update(ct) + decryptor.finalize()) + unpadder.finalize()
    except ValueError:
        raise IntegrityError("Некоректне доповнення PKCS#7")


def encrypt_with_store(store, label, password, data, mode="gcm"):
    """Шифрування активним ключем з перевіркою політики та лічильником uses."""
    meta = store.active(label)
    store.check_policy(meta)
    key = store.unwrap(meta["key_id"], password)
    container = encrypt(data, key, mode, meta["key_id"])
    store.register_use(meta["key_id"])
    return container, meta


def decrypt_with_store(store, password, container):
    """Ключ вибирається за key_id із заголовка (старі retired-ключі теж підходять)."""
    header = parse_container(container)[0]
    meta = store.find(str(header.get("key_id", "")))
    key = store.unwrap(meta["key_id"], password)
    return decrypt(container, key), meta
