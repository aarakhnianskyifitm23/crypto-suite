"""Консольний застосунок crypto-suite: меню (без аргументів) і команди."""
import argparse
import getpass
import os
import sys

import asym
import ops
from errors import CryptoSuiteError, InvalidParameterError
from sym import KEY_BITS, MIN_PASSWORD, KeyStore

LABELS = {"algorithm": "Алгоритм", "key_bits": "Розмір ключа, біт", "key_id": "Ідентифікатор ключа",
          "bytes_in": "Вхідні дані, Б", "bytes_out": "Вихідні дані, Б", "uses": "Використань ключа",
          "cipher_seconds": "Час шифрування/розшифрування, с", "kdf_seconds": "Час виведення ключа з пароля, с",
          "seconds": "Загальний час, с", "fingerprint": "Відбиток відкритого ключа",
          "signature_bytes": "Розмір підпису, Б", "key_status": "Статус ключа"}


def show(info):
    for k, title in LABELS.items():
        if k in info:
            v = info[k]
            print(f"  {title}: {f'{v:.5f}' if isinstance(v, float) else v}")


def password_for(args, confirm=False):
    pw = getattr(args, "password", None) or os.environ.get("CSUITE_PASSWORD")
    if not pw:
        pw = getpass.getpass("Пароль: ")
        if confirm and getpass.getpass("Повторіть пароль: ") != pw:
            raise InvalidParameterError("Паролі не збігаються")
    if len(pw) < MIN_PASSWORD:
        raise InvalidParameterError(f"Пароль має містити щонайменше {MIN_PASSWORD} символів")
    return pw


def read_input(args):
    if getattr(args, "text", None) is not None:
        return args.text.encode("utf-8")
    with open(args.infile, "rb") as f:
        return f.read()


def write_output(path, data):
    folder = os.path.dirname(path)
    if folder:
        os.makedirs(folder, exist_ok=True)
    with open(path, "wb") as f:
        f.write(data)
    print(f"  Збережено: {path}")


def print_plain(data):
    try:
        text = data.decode("utf-8")
        print("  Текст:", text if len(text) <= 500 else text[:500] + "...")
    except UnicodeDecodeError:
        print(f"  (бінарні дані, {len(data)} Б)")


# ---------- команди ----------

def cmd_sym_new(a, store):
    meta, info = ops.sym_new(store, a.label, password_for(a, True), a.bits, a.max_uses, a.days)
    print(f"Ключ створено: {meta['key_id']} (AES-{meta['bits']}, діє до {meta['expires']})")
    show(info)


def cmd_sym_list(a, store):
    if not store.keys:
        print("Ключів ще немає")
    for m in store.listing():
        print(f"{m['key_id']}  {m['label']:<10} AES-{m['bits']}  {m['status']:<8} "
              f"uses {m['uses']}/{m['max_uses']}  до {m['expires']}")


def cmd_sym_rotate(a, store):
    new, info = ops.sym_rotate(store, a.label, password_for(a, True))
    print(f"Ротація виконана: новий ключ {new['key_id']}, попередній позначено retired")
    show(info)


def cmd_sym_enc(a, store):
    container, info = ops.sym_encrypt(store, a.label, password_for(a), read_input(a), a.mode)
    print("Зашифровано.")
    show(info)
    write_output(a.out or (a.infile + ".enc" if a.infile else "outputs/text.enc"), container)


def cmd_sym_dec(a, store):
    with open(a.infile, "rb") as f:
        data, info = ops.sym_decrypt(store, password_for(a), f.read())
    print("Розшифровано.")
    show(info)
    if a.out:
        write_output(a.out, data)
    else:
        print_plain(data)


def cmd_key_gen(a, store):
    key, info = ops.key_generate(a.type, a.bits, a.curve, a.priv, a.pub, password_for(a, True))
    print(f"Ключі збережено: {a.priv} (зашифрований PEM), {a.pub}")
    show(info)


def cmd_rsa_enc(a, store):
    out, info = ops.rsa_encrypt(a.pub, read_input(a))
    print("Зашифровано RSA-OAEP.")
    show(info)
    write_output(a.out, out)


def cmd_rsa_dec(a, store):
    with open(a.infile, "rb") as f:
        data, info = ops.rsa_decrypt(a.priv, password_for(a), f.read())
    print("Розшифровано RSA-OAEP.")
    show(info)
    print_plain(data)


def cmd_sign(a, store):
    sig, info = ops.sign(a.priv, password_for(a), read_input(a))
    print("Підписано.")
    show(info)
    write_output(a.sig, sig)


def cmd_verify(a, store):
    with open(a.sig, "rb") as f:
        sig = f.read()
    ok, info = ops.verify(a.pub, read_input(a), sig)
    print("ПІДПИС ВІРНИЙ" if ok else "ПІДПИС НЕВІРНИЙ")
    show(info)
    return 0 if ok else 1


def cmd_hybrid_enc(a, store):
    package, info = ops.hybrid_encrypt(a.pub, read_input(a))
    print("Зашифровано гібридно.")
    show(info)
    write_output(a.out, package)


def cmd_hybrid_dec(a, store):
    with open(a.infile, "rb") as f:
        data, info = ops.hybrid_decrypt(a.priv, password_for(a), f.read())
    print("Розшифровано гібридно.")
    show(info)
    if a.out:
        write_output(a.out, data)
    else:
        print_plain(data)


def cmd_bench(a, store):
    import benchmark
    benchmark.main(quick=a.quick)


# ---------- інтерактивне меню ----------

def ask(prompt, default=None):
    text = input(f"{prompt}" + (f" [{default}]" if default else "") + ": ").strip()
    return text or default


def ask_data():
    if ask("Джерело даних: 1 - текст, 2 - файл", "1") == "2":
        path = ask("Шлях до файлу")
        with open(path, "rb") as f:
            return f.read(), path
    return ask("Введіть текст").encode("utf-8"), None


def ask_pw(confirm=False):
    pw = getpass.getpass("Пароль: ")
    if len(pw) < MIN_PASSWORD:
        raise InvalidParameterError(f"Пароль має містити щонайменше {MIN_PASSWORD} символів")
    if confirm and getpass.getpass("Повторіть пароль: ") != pw:
        raise InvalidParameterError("Паролі не збігаються")
    return pw


def ask_mode():
    return {"1": "gcm", "2": "cbc"}.get(ask("Режим AES: 1 - GCM, 2 - CBC+HMAC", "1"), "gcm")


def ask_save(data, default):
    write_output(ask("Файл результату", default), data)


def menu_actions(store):
    def m_new():
        label = ask("Мітка ключа", "default")
        bits = int(ask(f"Розмір ключа AES {KEY_BITS}", "256"))
        meta, info = ops.sym_new(store, label, ask_pw(True), bits, 1000, 90)
        print(f"Ключ {meta['key_id']} створено"); show(info)

    def m_enc():
        data, _ = ask_data()
        cont, info = ops.sym_encrypt(store, ask("Мітка ключа", "default"), ask_pw(), data, ask_mode())
        show(info); ask_save(cont, "outputs/message.enc")

    def m_dec():
        with open(ask("Файл контейнера", "outputs/message.enc"), "rb") as f:
            data, info = ops.sym_decrypt(store, ask_pw(), f.read())
        show(info); print_plain(data)

    def m_rotate():
        new, info = ops.sym_rotate(store, ask("Мітка ключа", "default"), ask_pw(True))
        print(f"Новий ключ {new['key_id']}"); show(info)

    def m_keygen():
        kind = "ec" if ask("Тип: 1 - RSA, 2 - ECC (ECDSA)", "1") == "2" else "rsa"
        bits = int(ask("Розмір RSA 2048/3072/4096", "3072")) if kind == "rsa" else 0
        curve = ask("Крива P-256/P-384", "P-256") if kind == "ec" else "P-256"
        name = ask("Ім'я ключа", "alice")
        _, info = ops.key_generate(kind, bits, curve, f"keys/{name}_priv.pem", f"keys/{name}_pub.pem", ask_pw(True))
        print(f"Збережено keys/{name}_priv.pem та keys/{name}_pub.pem"); show(info)

    def m_hyb_enc():
        data, _ = ask_data()
        pkg, info = ops.hybrid_encrypt(ask("Публічний ключ", "keys/alice_pub.pem"), data)
        show(info); ask_save(pkg, "outputs/message.hyb")

    def m_hyb_dec():
        pkg_path = ask("Файл пакета", "outputs/message.hyb")
        priv = ask("Приватний ключ", "keys/alice_priv.pem")
        with open(pkg_path, "rb") as f:
            data, info = ops.hybrid_decrypt(priv, ask_pw(), f.read())
        show(info); print_plain(data)

    def m_sign():
        data, _ = ask_data()
        sig, info = ops.sign(ask("Приватний ключ", "keys/alice_priv.pem"), ask_pw(), data)
        show(info); ask_save(sig, "outputs/message.sig")

    def m_verify():
        data, _ = ask_data()
        pub = ask("Публічний ключ", "keys/alice_pub.pem")
        with open(ask("Файл підпису", "outputs/message.sig"), "rb") as f:
            ok, info = ops.verify(pub, data, f.read())
        print("ПІДПИС ВІРНИЙ" if ok else "ПІДПИС НЕВІРНИЙ"); show(info)

    def m_rsa_enc():
        data, _ = ask_data()
        out, info = ops.rsa_encrypt(ask("Публічний ключ", "keys/alice_pub.pem"), data)
        show(info); ask_save(out, "outputs/message.rsa")

    def m_rsa_dec():
        with open(ask("Файл шифртексту", "outputs/message.rsa"), "rb") as f:
            data, info = ops.rsa_decrypt(ask("Приватний ключ", "keys/alice_priv.pem"), ask_pw(), f.read())
        show(info); print_plain(data)

    def m_bench():
        import benchmark
        benchmark.main(quick=True)

    return [("Створити ключ AES", m_new), ("Зашифрувати AES (GCM / CBC+HMAC)", m_enc),
            ("Розшифрувати AES", m_dec), ("Ротація ключа AES", m_rotate),
            ("Згенерувати пару ключів (RSA / ECC)", m_keygen),
            ("Гібридне шифрування (RSA-OAEP + AES-GCM)", m_hyb_enc), ("Гібридне розшифрування", m_hyb_dec),
            ("Підписати (RSA-PSS / ECDSA)", m_sign), ("Перевірити підпис", m_verify),
            ("Зашифрувати RSA-OAEP (короткий текст)", m_rsa_enc), ("Розшифрувати RSA-OAEP", m_rsa_dec),
            ("Бенчмарк (скорочений)", m_bench)]


def menu(store):
    actions = menu_actions(store)
    while True:
        print("\n=== crypto-suite ===")
        for i, (title, _) in enumerate(actions, 1):
            print(f"{i:>2}. {title}")
        print(" 0. Вихід")
        choice = input("Оберіть пункт: ").strip()
        if choice == "0":
            return
        if not choice.isdigit() or not 1 <= int(choice) <= len(actions):
            print("[ПОМИЛКА] Невірний пункт меню")
            continue
        try:
            actions[int(choice) - 1][1]()
        except (CryptoSuiteError, OSError, ValueError) as e:
            print(f"[ПОМИЛКА] {type(e).__name__}: {e}")


# ---------- розбір аргументів ----------

def build_parser():
    p = argparse.ArgumentParser(prog="cli.py", description="crypto-suite: AES, RSA/ECC, гібрид, підпис")
    p.add_argument("--keystore", default="keystore.json")
    sp = p.add_subparsers(dest="cmd")

    def add(name, func, help_):
        s = sp.add_parser(name, help=help_)
        s.set_defaults(func=func)
        s.add_argument("--password", help="пароль (інакше буде запит; для автоматизації)")
        return s

    def src(s):
        g = s.add_mutually_exclusive_group(required=True)
        g.add_argument("--in", dest="infile")
        g.add_argument("--text")

    s = add("sym-new", cmd_sym_new, "створити ключ AES")
    s.add_argument("--label", required=True); s.add_argument("--bits", type=int, default=256, choices=KEY_BITS)
    s.add_argument("--max-uses", type=int, default=1000); s.add_argument("--days", type=int, default=90)
    add("sym-list", cmd_sym_list, "список ключів AES")
    s = add("sym-rotate", cmd_sym_rotate, "ротація ключа")
    s.add_argument("--label", required=True)
    s = add("sym-enc", cmd_sym_enc, "шифрування AES"); src(s)
    s.add_argument("--label", required=True); s.add_argument("--mode", choices=["gcm", "cbc"], default="gcm")
    s.add_argument("--out")
    s = add("sym-dec", cmd_sym_dec, "розшифрування AES")
    s.add_argument("--in", dest="infile", required=True); s.add_argument("--out")
    s = add("key-gen", cmd_key_gen, "генерація ключів RSA/ECC (PEM)")
    s.add_argument("--type", choices=["rsa", "ec"], default="rsa")
    s.add_argument("--bits", type=int, default=3072, choices=asym.RSA_BITS)
    s.add_argument("--curve", choices=list(asym.CURVES), default="P-256")
    s.add_argument("--priv", required=True); s.add_argument("--pub", required=True)
    s = add("rsa-enc", cmd_rsa_enc, "RSA-OAEP: шифрування"); src(s)
    s.add_argument("--pub", required=True); s.add_argument("--out", required=True)
    s = add("rsa-dec", cmd_rsa_dec, "RSA-OAEP: розшифрування")
    s.add_argument("--priv", required=True); s.add_argument("--in", dest="infile", required=True)
    s = add("sign", cmd_sign, "цифровий підпис"); src(s)
    s.add_argument("--priv", required=True); s.add_argument("--sig", required=True)
    s = add("verify", cmd_verify, "перевірка підпису"); src(s)
    s.add_argument("--pub", required=True); s.add_argument("--sig", required=True)
    s = add("encrypt-hybrid", cmd_hybrid_enc, "гібридне шифрування"); src(s)
    s.add_argument("--pub", required=True); s.add_argument("--out", required=True)
    s = add("decrypt-hybrid", cmd_hybrid_dec, "гібридне розшифрування")
    s.add_argument("--priv", required=True); s.add_argument("--in", dest="infile", required=True)
    s.add_argument("--out")
    s = add("bench", cmd_bench, "бенчмарки")
    s.add_argument("--quick", action="store_true")
    sp.add_parser("menu", help="інтерактивне меню").set_defaults(func=None)
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        store = KeyStore(args.keystore)
        if args.cmd in (None, "menu"):
            menu(store)
            return 0
        return args.func(args, store) or 0
    except (CryptoSuiteError, OSError) as e:
        print(f"[ПОМИЛКА] {type(e).__name__}: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
