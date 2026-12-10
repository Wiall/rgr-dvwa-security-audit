# SAST (Semgrep) + секрети (Gitleaks) + SCA (OSV-Scanner). Використання: -Stage before|after
param([Parameter(Mandatory = $true)][ValidateSet('before', 'after')][string]$Stage)

$root = Split-Path -Parent $PSScriptRoot
$out = Join-Path $PSScriptRoot $Stage
$tools = Join-Path $root 'env\tools'
New-Item -ItemType Directory -Force $out | Out-Null
$env:PYTHONUTF8 = '1'
$env:PATH = "$env:APPDATA\Python\Python314\Scripts;$env:PATH"
Set-Location $root

semgrep scan --metrics=off `
  --config p/php --config p/owasp-top-ten --config p/xss `
  --config p/sql-injection --config p/command-injection `
  --config scans/rules/dvwa-custom.yml `
  --json --output "$out\semgrep.json" dvwa

& "$tools\gitleaks\gitleaks.exe" dir dvwa --no-banner `
  --report-format json --report-path "$out\gitleaks.json"

& "$tools\osv-scanner.exe" scan source -r dvwa --format json --output-file "$out\osv.json"

py scans/summarize.py "scans/$Stage"
