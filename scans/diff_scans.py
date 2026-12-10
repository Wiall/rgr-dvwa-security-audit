# Semgrep до/після по 5 виправлених low.php.
import json
from pathlib import Path

TARGETS = ["sqli/source/low.php", "sqli_blind/source/low.php",
           "exec/source/low.php", "xss_r/source/low.php", "xss_s/source/low.php"]


def load(stage):
    d = json.loads(Path(f"scans/{stage}/semgrep.json").read_text(encoding="utf-8"))
    out = {}
    for r in d["results"]:
        p = r["path"].replace("\\", "/")
        if any(t in p for t in TARGETS):
            out.setdefault(p.split("vulnerabilities/")[-1], []).append(
                r["check_id"].split(".")[-1])
    return out


before, after = load("before"), load("after")
print(f'{"Файл":32}{"Правило (до)":40}{"До":>4}{"Після":>7}')
files = sorted(set(before) | set(after))
tot_b = tot_a = 0
for f in files:
    rules = sorted(set(before.get(f, []) + after.get(f, [])))
    for ru in rules:
        b = before.get(f, []).count(ru)
        a = after.get(f, []).count(ru)
        tot_b += b
        tot_a += a
        print(f"{f:32}{ru:40}{b:>4}{a:>7}")
print(f'{"РАЗОМ (5 файлів)":72}{tot_b:>4}{tot_a:>7}')
