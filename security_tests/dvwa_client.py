# Мінімальний HTTP-клієнт для локального стенда DVWA (лише 127.0.0.1).
import os
import re

import requests

BASE_URL = os.environ.get("DVWA_URL", "http://127.0.0.1:8080")
_TOKEN_RE = re.compile(r"name=['\"]user_token['\"]\s+value=['\"]([0-9a-f]+)['\"]")

# Guard: дозволяємо запуск лише проти локального ізольованого стенда.
assert BASE_URL.startswith(("http://127.0.0.1", "http://localhost")), \
    "Тести дозволено запускати лише проти локального ізольованого стенда"


def _token(html: str) -> str:
    m = _TOKEN_RE.search(html)
    if not m:
        raise RuntimeError("CSRF token user_token не знайдено")
    return m.group(1)


def reset_database() -> None:
    s = requests.Session()
    r = s.get(f"{BASE_URL}/setup.php", timeout=15)
    s.post(f"{BASE_URL}/setup.php",
           data={"create_db": "Create / Reset Database", "user_token": _token(r.text)},
           timeout=60)


def login(security: str = "low") -> requests.Session:
    s = requests.Session()
    r = s.get(f"{BASE_URL}/login.php", timeout=15)
    r = s.post(f"{BASE_URL}/login.php",
               data={"username": "admin", "password": "password",
                     "Login": "Login", "user_token": _token(r.text)},
               timeout=15)
    if "logout.php" not in r.text:
        raise RuntimeError("Не вдалося увійти в DVWA")
    s.cookies.set("security", security, domain="127.0.0.1")
    return s
