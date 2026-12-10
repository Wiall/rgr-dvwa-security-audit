# Зведення Semgrep/Gitleaks/OSV у CSV для тріажу.
import collections
import csv
import json
import sys
from pathlib import Path

stage = Path(sys.argv[1])  # scans/before | scans/after
sg = json.loads((stage / "semgrep.json").read_text(encoding="utf-8"))
rows = []
for r in sg["results"]:
    rows.append({
        "tool": "semgrep",
        "rule": r["check_id"].split(".")[-1],
        "severity": r["extra"]["severity"],
        "cwe": ";".join(r["extra"].get("metadata", {}).get("cwe", []) if isinstance(r["extra"].get("metadata", {}).get("cwe"), list) else [str(r["extra"].get("metadata", {}).get("cwe", ""))]),
        "location": f'{r["path"].replace(chr(92), "/")}:{r["start"]["line"]}',
    })
gl = json.loads((stage / "gitleaks.json").read_text(encoding="utf-8") or "[]")
for x in gl:
    rows.append({"tool": "gitleaks", "rule": x["RuleID"], "severity": "-", "cwe": "CWE-798",
                 "location": f'{x["File"].replace(chr(92), "/")}:{x["StartLine"]}'})
osv = json.loads((stage / "osv.json").read_text(encoding="utf-8"))
for res in osv.get("results", []):
    for p in res["packages"]:
        for v in p.get("vulnerabilities", []):
            rows.append({"tool": "osv-scanner", "rule": v["id"], "severity": "-", "cwe": "",
                         "location": f'{p["package"]["name"]}@{p["package"]["version"]}'})

with open(stage / "findings.csv", "w", newline="", encoding="utf-8") as f:
    w = csv.DictWriter(f, fieldnames=rows[0].keys() if rows else ["tool"])
    w.writeheader()
    w.writerows(rows)

for r in rows:
    print(f'{r["tool"]:10} {r["rule"]:58} {r["severity"]:8} {r["location"]}  {r["cwe"][:40]}')
print("TOTAL", len(rows), collections.Counter(r["tool"] for r in rows))
print("BY RULE", collections.Counter(r["rule"] for r in rows).most_common())
