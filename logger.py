"""JSON-журнал подій (JSON Lines). Секрети в журнал не потрапляють."""
import json
import os
import time

SECRET_FIELDS = {"key", "nonce", "iv", "salt", "mac_key", "wrapped_key", "token", "secret"}


def _is_secret(name):
    name = name.lower()
    return name in SECRET_FIELDS or "password" in name


def mask(value):
    """Рекурсивно замінює значення секретних полів на ***."""
    if isinstance(value, dict):
        return {k: ("***" if _is_secret(k) else mask(v)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [mask(v) for v in value]
    return value


def log_path():
    return os.environ.get("CSUITE_LOG", os.path.join("logs", "events.log"))


def log_event(op, status="OK", **fields):
    """Дописує один рядок JSON: час, операція, статус (OK/FAIL), параметри."""
    record = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "op": op, "status": status}
    record.update(mask(fields))
    path = log_path()
    folder = os.path.dirname(path)
    if folder:
        os.makedirs(folder, exist_ok=True)
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")
