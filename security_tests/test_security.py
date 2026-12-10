# Регресійні тести: кожен експлойт з Етапу 3 має більше не працювати. Запуск: pytest -v
import re

import pytest

import dvwa_client as c


@pytest.fixture(scope="module")
def session():
    c.reset_database()
    return c.login("low")


def _pre(text):
    return "\n".join(b.replace("<br />", "\n") for b in re.findall(r"<pre>(.*?)</pre>", text, re.S))


# CWE-89: SQL Injection
def test_sqli_union_cannot_dump_password_hashes(session):
    r = session.get(c.BASE_URL + "/vulnerabilities/sqli/",
                    params={"id": "' UNION SELECT user, password FROM users -- -",
                            "Submit": "Submit"})
    assert not re.search(r"[0-9a-f]{32}", _pre(r.text)), \
        "SQLi: витягнуто MD5-хеш пароля — ін'єкція все ще можлива"


def test_sqli_legitimate_lookup_still_works(session):
    r = session.get(c.BASE_URL + "/vulnerabilities/sqli/",
                    params={"id": "1", "Submit": "Submit"})
    assert "First name" in r.text and "admin" in r.text


# CWE-89: Blind SQL Injection
def test_blind_sqli_boolean_has_no_observable_difference(session):
    base = c.BASE_URL + "/vulnerabilities/sqli_blind/"
    t = session.get(base, params={"id": "1' AND '1'='1", "Submit": "Submit"})
    f = session.get(base, params={"id": "1' AND '1'='2", "Submit": "Submit"})
    leaked = ("exists in the database" in t.text) and ("MISSING from the database" in f.text)
    assert not leaked, "Blind SQLi: булева умова спостережувана — ін'єкція працює"


# CWE-78: OS Command Injection
def test_command_injection_metacharacters_blocked(session):
    r = session.post(c.BASE_URL + "/vulnerabilities/exec/",
                     data={"ip": "127.0.0.1 & whoami", "Submit": "Submit"})
    out = _pre(r.text)
    injected = [l for l in out.splitlines()
                if "\\" in l and "Reply" not in l and "statistics" not in l and "Packet" not in l]
    assert not injected, f"CMDi: виконано стороню команду whoami → {injected}"


# CWE-79: Reflected XSS
def test_reflected_xss_payload_is_encoded(session):
    r = session.get(c.BASE_URL + "/vulnerabilities/xss_r/",
                    params={"name": "<script>alert(1)</script>"})
    assert "<script>alert(1)</script>" not in r.text, \
        "Reflected XSS: payload повернуто без кодування"


# CWE-79: Stored XSS
def test_stored_xss_payload_is_encoded(session):
    r0 = session.get(c.BASE_URL + "/vulnerabilities/xss_s/")
    tok = c._token(r0.text) if "user_token" in r0.text else ""
    payload = "<script>alert('stored')</script>"
    session.post(c.BASE_URL + "/vulnerabilities/xss_s/",
                 data={"txtName": "t", "mtxMessage": payload,
                       "btnSign": "Sign Guestbook", "user_token": tok})
    r = session.get(c.BASE_URL + "/vulnerabilities/xss_s/")
    assert payload not in r.text, "Stored XSS: збережений payload віддається без кодування"
