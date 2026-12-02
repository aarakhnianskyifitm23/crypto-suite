# crypto-suite

Консольний модуль криптографічного захисту (Python, бібліотека `cryptography`):
симетричне шифрування AES (GCM та CBC+HMAC), асиметричні RSA-OAEP / RSA-PSS / ECDSA,
гібридна схема, керування ключами, JSON-журнал і бенчмарки.
Практична робота №3-4 «Реалізація симетричного/асиметричного шифрування».

## Запуск

```bash
pip install -r requirements.txt
python cli.py                 # інтерактивне меню
python demo.py                # автоматична демонстрація всіх можливостей
python -m unittest discover -s tests -v
python benchmark.py           # результати в results/
```

## Команди

```bash
# AES: ключ під паролем, шифрування, розшифрування, ротація
python cli.py sym-new --label default --bits 256
python cli.py sym-enc --label default --in data/sample.txt --out outputs/sample.gcm --mode gcm
python cli.py sym-enc --label default --in data/sample.txt --out outputs/sample.cbc --mode cbc
python cli.py sym-dec --in outputs/sample.gcm --out outputs/sample.dec
python cli.py sym-list
python cli.py sym-rotate --label default

# RSA / ECC: ключі в PEM, підпис і перевірка, RSA-OAEP
python cli.py key-gen --type rsa --bits 3072 --priv keys/alice_priv.pem --pub keys/alice_pub.pem
python cli.py key-gen --type ec --curve P-256 --priv keys/ec_priv.pem --pub keys/ec_pub.pem
python cli.py sign --priv keys/alice_priv.pem --in data/sample.txt --sig outputs/sample.sig
python cli.py verify --pub keys/alice_pub.pem --in data/sample.txt --sig outputs/sample.sig
python cli.py rsa-enc --pub keys/alice_pub.pem --text "короткий текст" --out outputs/msg.rsa
python cli.py rsa-dec --priv keys/alice_priv.pem --in outputs/msg.rsa

# Гібридне шифрування
python cli.py encrypt-hybrid --pub keys/alice_pub.pem --in data/sample.txt --out outputs/sample.hyb
python cli.py decrypt-hybrid --priv keys/alice_priv.pem --in outputs/sample.hyb --out outputs/sample.hyb.dec
```

Пароль запитується приховано; для скриптів його можна передати через `--password` або змінну `CSUITE_PASSWORD`.

## Модулі

| Файл | Призначення |
|---|---|
| `sym.py` | AES-GCM, AES-CBC+HMAC-SHA256, формат контейнера, `KeyStore` (ключі, ротація, ліміти) |
| `asym.py` | RSA 2048/3072/4096, ECDSA P-256/P-384, PEM (приватний ключ під паролем), OAEP, PSS |
| `hybrid.py` | RSA-OAEP + AES-256-GCM, формат пакета |
| `ops.py` | операції з виміром часу та журналюванням |
| `logger.py` | JSON-журнал `logs/events.log`, секрети маскуються |
| `errors.py` | власні винятки |
| `cli.py` | консольний застосунок (меню й команди) |
| `benchmark.py`, `demo.py`, `tests/` | вимірювання, демонстрація, автотести |

## Політика ключів

- Ключ AES генерується `os.urandom` (CSPRNG) і зберігається в `keystore.json` лише зашифрованим: PBKDF2-HMAC-SHA256 (600 000 ітерацій, salt 16 Б) → AES-256-GCM.
- Для кожного повідомлення з майстер-ключа через HKDF і випадковий salt виводиться окремий ключ; nonce (12 Б) та IV (16 Б) випадкові.
- Метадані: `key_id`, розмір, KDF, ітерації, дати створення й закінчення, `uses` / `max_uses`, `status`.
- Шифрування блокується (`KeyPolicyError`), якщо ключ `retired`, прострочений (90 днів) або `uses >= max_uses`. `sym-rotate` створює новий ключ; старий лишається для розшифрування.
- Приватні ключі RSA/ECC зберігаються лише як зашифрований PEM (PKCS#8). У журнал паролі, ключі, nonce, IV, salt не потрапляють.
