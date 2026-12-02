"""Вимірювання продуктивності: режими AES, розміри ключів RSA, ECDSA, гібрид."""
import csv
import os
import statistics
import time

import asym
import hybrid
import sym

SIZES = [("1 КБ", 1024), ("100 КБ", 100 * 1024), ("1 МБ", 1024 * 1024), ("10 МБ", 10 * 1024 * 1024)]
REPEAT = {1024: 200, 100 * 1024: 50, 1024 * 1024: 15, 10 * 1024 * 1024: 7}
OUT_DIR = "results"
KEY_ID = "0123456789ab"


def median_ms(fn, repeat):
    times = []
    for _ in range(repeat):
        t = time.perf_counter()
        fn()
        times.append((time.perf_counter() - t) * 1000)
    return statistics.median(times)


def mean_ms(fn, repeat):
    """Генерація RSA - випадковий пошук простих чисел, тому беремо середнє."""
    t = time.perf_counter()
    for _ in range(repeat):
        fn()
    return (time.perf_counter() - t) * 1000 / repeat


def fmt(x):
    return f"{x:.3f}" if x < 10 else f"{x:.1f}"


def bench_aes(quick):
    rows = []
    for mode in ("gcm", "cbc"):
        for bits in (128, 256):
            key = os.urandom(bits // 8)
            row = {"mode": "AES-GCM" if mode == "gcm" else "AES-CBC+HMAC", "bits": bits}
            for name, size in SIZES:
                data = os.urandom(size)
                rep = max(2, REPEAT[size] // (10 if quick else 1))
                cont = sym.encrypt(data, key, mode, KEY_ID)
                e = median_ms(lambda: sym.encrypt(data, key, mode, KEY_ID), rep)
                d = median_ms(lambda: sym.decrypt(cont, key), rep)
                row[name] = (e, d)
                row[name + "_overhead"] = len(cont) - size
                if size == SIZES[-1][1]:
                    row["mbs"] = (size / 1048576 / (e / 1000), size / 1048576 / (d / 1000))
            rows.append(row)
    return rows


def bench_asym(quick):
    rows = []
    rep = 10 if quick else 100
    msg = os.urandom(1024)
    for bits in asym.RSA_BITS:
        gen = mean_ms(lambda: asym.generate("rsa", bits), (20 if bits < 4096 else 10) if not quick else 1)
        priv = asym.generate("rsa", bits)
        pub = priv.public_key()
        secret = os.urandom(32)
        ct = asym.rsa_encrypt(pub, secret)
        sig = asym.sign(priv, msg)
        rows.append({"name": f"RSA-{bits}", "keygen": gen,
                     "enc": median_ms(lambda: asym.rsa_encrypt(pub, secret), rep),
                     "dec": median_ms(lambda: asym.rsa_decrypt(priv, ct), rep),
                     "sign": median_ms(lambda: asym.sign(priv, msg), rep),
                     "verify": median_ms(lambda: asym.verify(pub, msg, sig), rep), "sig": len(sig)})
    for curve in asym.CURVES:
        gen = median_ms(lambda: asym.generate("ec", curve=curve), 30 if not quick else 5)
        priv = asym.generate("ec", curve=curve)
        pub = priv.public_key()
        sig = asym.sign(priv, msg)
        rows.append({"name": f"ECDSA {curve}", "keygen": gen, "enc": None, "dec": None,
                     "sign": median_ms(lambda: asym.sign(priv, msg), rep),
                     "verify": median_ms(lambda: asym.verify(pub, msg, sig), rep), "sig": len(sig)})
    return rows


def bench_hybrid(quick):
    rows = []
    for bits in asym.RSA_BITS:
        priv = asym.generate("rsa", bits)
        pub = priv.public_key()
        row = {"bits": bits}
        for name, size in SIZES[:3]:
            data = os.urandom(size)
            rep = max(2, REPEAT[size] // (10 if quick else 1))
            pkg = hybrid.encrypt(data, pub)
            row[name] = (median_ms(lambda: hybrid.encrypt(data, pub), rep),
                         median_ms(lambda: hybrid.decrypt(pkg, priv), rep))
            row["overhead"] = len(pkg) - size
        rows.append(row)
    return rows


def md_table(header, rows):
    out = ["| " + " | ".join(header) + " |", "|" + "|".join(["---"] * len(header)) + "|"]
    out += ["| " + " | ".join(str(c) for c in r) + " |" for r in rows]
    return "\n".join(out)


def main(quick=False):
    names = [n for n, _ in SIZES]
    aes, asy, hyb = bench_aes(quick), bench_asym(quick), bench_hybrid(quick)
    t1 = md_table(["Режим", "Ключ, біт"] + [f"{n} (шифр./розшифр., мс)" for n in names] + ["МБ/с (10 МБ)", "Накладні, Б"],
                  [[r["mode"], r["bits"]] + [f"{fmt(r[n][0])} / {fmt(r[n][1])}" for n in names]
                   + [f"{r['mbs'][0]:.0f} / {r['mbs'][1]:.0f}", r[names[0] + "_overhead"] if r["mode"] == "AES-GCM"
                      else r[names[0] + "_overhead"]]
                   for r in aes])
    t2 = md_table(["Алгоритм", "Генерація, мс", "Шифр., мс", "Розшифр., мс", "Підпис, мс", "Перевірка, мс", "Підпис, Б"],
                  [[r["name"], fmt(r["keygen"]), "-" if r["enc"] is None else fmt(r["enc"]),
                    "-" if r["dec"] is None else fmt(r["dec"]), fmt(r["sign"]), fmt(r["verify"]), r["sig"]] for r in asy])
    t3 = md_table(["RSA, біт"] + [f"{n} (шифр./розшифр., мс)" for n in names[:3]] + ["Накладні, Б"],
                  [[r["bits"]] + [f"{fmt(r[n][0])} / {fmt(r[n][1])}" for n in names[:3]] + [r["overhead"]] for r in hyb])
    text = ("# Результати вимірювань\n\n## AES\n\n" + t1 + "\n\n## RSA та ECDSA\n\n" + t2 +
            "\n\n## Гібридна схема (RSA-OAEP + AES-256-GCM)\n\n" + t3 + "\n")
    os.makedirs(OUT_DIR, exist_ok=True)
    with open(os.path.join(OUT_DIR, "benchmark.md"), "w", encoding="utf-8") as f:
        f.write(text)
    with open(os.path.join(OUT_DIR, "benchmark.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["table", "name", "param", "encrypt_or_sign_ms", "decrypt_or_verify_ms"])
        for r in aes:
            for n in names:
                w.writerow(["aes", f"{r['mode']}-{r['bits']}", n, f"{r[n][0]:.4f}", f"{r[n][1]:.4f}"])
        for r in asy:
            w.writerow(["asym_keygen", r["name"], "", f"{r['keygen']:.4f}", ""])
            w.writerow(["asym_sign_verify", r["name"], "", f"{r['sign']:.4f}", f"{r['verify']:.4f}"])
            if r["enc"] is not None:
                w.writerow(["rsa_oaep", r["name"], "32 B", f"{r['enc']:.4f}", f"{r['dec']:.4f}"])
        for r in hyb:
            for n in names[:3]:
                w.writerow(["hybrid", f"RSA-{r['bits']}", n, f"{r[n][0]:.4f}", f"{r[n][1]:.4f}"])
    print(text)
    print(f"Збережено: {OUT_DIR}/benchmark.md, {OUT_DIR}/benchmark.csv")
    return {"aes": aes, "asym": asy, "hybrid": hyb}


if __name__ == "__main__":
    import sys
    main(quick="--quick" in sys.argv)
