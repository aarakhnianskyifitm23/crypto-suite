"""Автоматична демонстрація всіх можливостей crypto-suite (результат - у demo_out/)."""
import hashlib
import os
import shutil

OUT = "demo_out"
shutil.rmtree(OUT, ignore_errors=True)
os.makedirs(OUT)
os.environ["CSUITE_LOG"] = os.path.join(OUT, "events.log")

import asym, hybrid, ops, sym                      # noqa: E402
from errors import CryptoSuiteError                # noqa: E402

PW = "Demo-Passw0rd!"
TEXT = "Конфіденційне повідомлення: звіт про інцидент №42".encode("utf-8")
store = sym.KeyStore(os.path.join(OUT, "keystore.json"))
p = lambda *a: print(*a)                           # noqa: E731


def title(text):
    p(f"\n=== {text} ===")


def expect_error(label, fn):
    try:
        fn()
        p(f"[!] {label}: помилку не виявлено")
    except CryptoSuiteError as e:
        p(f"{label}: {type(e).__name__} - {e}")


title("1. Симетричне шифрування AES")
meta, _ = ops.sym_new(store, "demo", PW, 256, 3, 90)
p(f"Створено ключ {meta['key_id']}: AES-256, max_uses=3, діє до {meta['expires']}")
containers = {}
for mode in ("gcm", "cbc"):
    cont, info = ops.sym_encrypt(store, "demo", PW, TEXT, mode)
    containers[mode] = cont
    back, _ = ops.sym_decrypt(store, PW, cont)
    p(f"{info['algorithm']}: {len(TEXT)} Б -> контейнер {len(cont)} Б, uses {info['uses']}, "
      f"розшифрування {'успішне' if back == TEXT else 'НЕВДАЛЕ'}")
p("Заголовок контейнера GCM:", {k: v for k, v in sym.parse_container(containers['gcm'])[0].items() if k not in ('salt', 'nonce')})

title("2. Політика ключів і ротація")
ops.sym_encrypt(store, "demo", PW, TEXT, "gcm")
expect_error("Четверте шифрування (ліміт 3)", lambda: ops.sym_encrypt(store, "demo", PW, TEXT, "gcm"))
new, _ = ops.sym_rotate(store, "demo", PW)
for m in store.listing():
    p(f"  {m['key_id']} {m['status']:<8} uses {m['uses']}/{m['max_uses']}")
old_text, info = ops.sym_decrypt(store, PW, containers["gcm"])
p(f"Старий контейнер після ротації розшифровується (статус ключа: {info['key_status']})")
_, info = ops.sym_encrypt(store, "demo", PW, TEXT, "gcm")
p(f"Нове шифрування виконано ключем {info['key_id']}")

title("3. RSA / ECC: ключі, PEM, шифрування, підпис")
priv, info = ops.key_generate("rsa", 3072, "P-256", f"{OUT}/alice_priv.pem", f"{OUT}/alice_pub.pem", PW)
p(f"Згенеровано {info['algorithm']}, відбиток {info['fingerprint']}")
p("Перший рядок приватного PEM:", open(f"{OUT}/alice_priv.pem").readline().strip())
p("Перший рядок публічного PEM: ", open(f"{OUT}/alice_pub.pem").readline().strip())
ct, info = ops.rsa_encrypt(f"{OUT}/alice_pub.pem", b"Pa$$w0rd-for-server")
pt, _ = ops.rsa_decrypt(f"{OUT}/alice_priv.pem", PW, ct)
p(f"RSA-OAEP: 19 Б -> {len(ct)} Б, розшифровано: {pt.decode()}")
sig, info = ops.sign(f"{OUT}/alice_priv.pem", PW, TEXT)
p(f"Підпис RSA-PSS: {len(sig)} Б")
p("Перевірка оригіналу:     ", ops.verify(f"{OUT}/alice_pub.pem", TEXT, sig)[0])
p("Перевірка зміненого тексту:", ops.verify(f"{OUT}/alice_pub.pem", TEXT + b"!", sig)[0])
ops.key_generate("ec", 0, "P-256", f"{OUT}/ec_priv.pem", f"{OUT}/ec_pub.pem", PW)
esig, info = ops.sign(f"{OUT}/ec_priv.pem", PW, TEXT)
p(f"Підпис {info['algorithm']}: {len(esig)} Б, перевірка:", ops.verify(f"{OUT}/ec_pub.pem", TEXT, esig)[0])

title("4. Гібридне шифрування")
big = os.urandom(1_000_000)
pkg, info = ops.hybrid_encrypt(f"{OUT}/alice_pub.pem", big)
back, dinfo = ops.hybrid_decrypt(f"{OUT}/alice_priv.pem", PW, pkg)
p(f"Дані {len(big)} Б -> пакет {len(pkg)} Б (накладні {len(pkg) - len(big)} Б)")
p(f"Шифрування {info['seconds']} с, розшифрування {dinfo['seconds']} с")
p("SHA-256 збігаються:", hashlib.sha256(big).digest() == hashlib.sha256(back).digest())
p("Заголовок пакета:", {k: (v[:20] + '...' if k == 'wrapped_key' else v) for k, v in hybrid.parse_container(pkg, hybrid.MAGIC)[0].items() if k != 'nonce'})

title("5. Виняткові ситуації")
def flip(data, pos):
    b = bytearray(data); b[pos] ^= 1; return bytes(b)
gcm = containers["gcm"]
expect_error("Пошкоджений тег GCM", lambda: ops.sym_decrypt(store, PW, flip(gcm, len(gcm) - 1)))
salt_pos = gcm.index(sym.parse_container(gcm)[0]["salt"].encode())
tampered = bytearray(gcm); tampered[salt_pos] = ord("0") if gcm[salt_pos] != ord("0") else ord("1")
expect_error("Змінений заголовок GCM (salt)", lambda: ops.sym_decrypt(store, PW, bytes(tampered)))
expect_error("Пошкоджений шифртекст CBC (HMAC)", lambda: ops.sym_decrypt(store, PW, flip(containers["cbc"], len(containers["cbc"]) - 40)))
expect_error("Неправильний пароль до ключа AES", lambda: ops.sym_decrypt(store, "Wrong-Passw0rd", gcm))
expect_error("Файл не є контейнером", lambda: ops.sym_decrypt(store, PW, "це просто текст, а не контейнер".encode("utf-8")))
expect_error("Обрізаний контейнер", lambda: ops.sym_decrypt(store, PW, gcm[:30]))
expect_error("Неправильний пароль до приватного PEM", lambda: ops.sign(f"{OUT}/alice_priv.pem", "Wrong-Passw0rd", TEXT))
open(f"{OUT}/bad_pub.pem", "w").write("-----BEGIN PUBLIC KEY-----\nYWJj\n-----END PUBLIC KEY-----\n")
expect_error("Невірний формат публічного ключа", lambda: ops.hybrid_encrypt(f"{OUT}/bad_pub.pem", b"x"))
expect_error("Приватний ключ замість публічного", lambda: ops.rsa_encrypt(f"{OUT}/alice_priv.pem", b"x"))
expect_error("Пошкоджений гібридний пакет", lambda: ops.hybrid_decrypt(f"{OUT}/alice_priv.pem", PW, flip(pkg, len(pkg) - 1)))
ops.key_generate("rsa", 2048, "P-256", f"{OUT}/bob_priv.pem", f"{OUT}/bob_pub.pem", PW)
expect_error("Пакет Alice, ключ Bob", lambda: ops.hybrid_decrypt(f"{OUT}/bob_priv.pem", PW, pkg))
expect_error("Завеликі дані для RSA-OAEP", lambda: ops.rsa_encrypt(f"{OUT}/alice_pub.pem", b"x" * 400))
expect_error("Слабкий пароль", lambda: ops.sym_new(store, "weak", "123", 256, 10, 90))

title("6. Журнал подій (останні рядки; секрети маскуються)")
lines = open(os.environ["CSUITE_LOG"], encoding="utf-8").read().splitlines()
p(f"Усього записів: {len(lines)}; FAIL: {sum('\"FAIL\"' in l for l in lines)}")
for l in lines[-4:]:
    p(l)
log_text = "\n".join(lines)
p("Пароль у журналі:", PW in log_text)
