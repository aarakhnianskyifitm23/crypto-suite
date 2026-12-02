"""Власні винятки модуля: кожна помилка має зрозумілу причину."""


class CryptoSuiteError(Exception):
    """Базовий виняток."""


class InvalidFormatError(CryptoSuiteError):
    """Контейнер, PEM або keystore мають неправильний формат."""


class IntegrityError(CryptoSuiteError):
    """Не збігся тег GCM, HMAC або підпис: дані пошкоджено чи підроблено."""


class BadPasswordError(CryptoSuiteError):
    """Неправильний пароль до ключа AES або до приватного PEM."""


class KeyPolicyError(CryptoSuiteError):
    """Політика ключів забороняє операцію (ліміт, строк, статус retired)."""


class InvalidKeyError(CryptoSuiteError):
    """Ключ не підходить за типом, розміром або не збігається з пакетом."""


class InvalidParameterError(CryptoSuiteError):
    """Некоректний параметр (режим, довжина ключа, розмір даних, пароль)."""
