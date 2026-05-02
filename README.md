# 🕵️ api-hunter

**OWASP API Top 10 Security Scanner** — automated black-box API penetration testing tool with a rich terminal interface and a built-in intentionally vulnerable target application.

![Python](https://img.shields.io/badge/Python-3.10+-blue?logo=python)
![OWASP](https://img.shields.io/badge/OWASP-API%20Top%2010-red)
![License](https://img.shields.io/badge/License-MIT-green)

---

## Features

| Module | OWASP ID | What it tests |
|---|---|---|
| `bola` | API1:2023 | IDOR / Broken Object Level Authorization |
| `auth` | API2:2023 | Auth bypass, default credentials, token in URL |
| `mass_assign` | API6:2023 | Mass assignment of privileged fields |
| `rate_limit` | API4:2023 | Brute-force protection, missing rate-limit headers |
| `jwt` | API2:2023 | None alg, weak secrets, kid injection |
| `injection` | API8:2023 | SQLi (error-based & blind), XSS reflection, CMDi |
| `ssrf` | API5:2023 | Server-Side Request Forgery (AWS/GCP metadata) |
| `bfla` | API3:2023 | Broken Function Level Authorization |
| `info_leak` | API9:2023 | Sensitive field exposure, debug endpoints, stack traces |

---

## Quick Start

```bash
# 1. Clone & install
git clone https://github.com/demrcfurkan0/api-hunter.git
cd api-hunter
pip install -r requirements.txt

# 2. Start the vulnerable test target (terminal 1)
python target_app/app.py

# 3. Run the scanner against it (terminal 2)
python main.py -u http://localhost:8000 --all
```

---

## Usage

```
python main.py -u <TARGET_URL> [options]

Options:
  -u, --url URL          Target base URL (required)
  -m, --modules M [M..] Specific modules to run
  --all                  Run all modules (default)
  --swagger FILE         OpenAPI/Swagger JSON spec for endpoint discovery
  -H Header:Value        Custom request header (repeatable)
  -t, --token TOKEN      Bearer token for authenticated scan
  --timeout SECS         Request timeout (default: 10)
  --delay SECS           Delay between requests (default: 0.3)
  -v, --verbose          Show evidence, PoC, remediation per finding
```

### Examples

```bash
# Full unauthenticated scan
python main.py -u http://localhost:8000 --all

# Authenticated scan with token
python main.py -u http://api.target.com -t eyJhbGciOiJIUzI1NiJ9... --all

# Specific modules only
python main.py -u http://localhost:8000 -m bola jwt rate_limit

# With Swagger spec for endpoint discovery
python main.py -u http://localhost:8000 --swagger openapi.json --all

# Verbose with PoC curl commands
python main.py -u http://localhost:8000 --all -v

# Custom headers
python main.py -u http://api.target.com -H "X-API-Key: abc123" -H "X-Tenant: corp" --all
```

---

## Sample Output

```
╔═══════════════════════════════════════╗
║   api-hunter  ·  OWASP API Top 10    ║
║   by 7urky (Furkan Demirci)           ║
╚═══════════════════════════════════════╝

[*] Target  : http://localhost:8000
[*] Modules : bola, auth, jwt, rate_limit, injection ...

┌─ [API1:2023] Broken Object Level Authorization
└─ ⚠️  bola: 1 finding(s)
   💀  [CRITICAL] BOLA/IDOR: Unauthenticated object access
      → /api/users/{id}

┌─ [API2:2023] Broken Authentication
└─ ⚠️  auth: 2 finding(s)
   🔴  [CRITICAL] Default credentials accepted: admin:admin
      → /api/login
   🔴  [HIGH] Missing authentication on sensitive endpoint
      → /api/users

...

  SCAN SUMMARY
  ══════════════════════════════════════════════
  Target   : http://localhost:8000
  Duration : 8.3s
  Modules  : 9 run
  
  💀  CRITICAL   4
  🔴  HIGH       3
  🟡  MEDIUM     2
  🔵  LOW        1
  ℹ️  INFO       0
```

---

## Project Structure

```
api-hunter/
├── main.py                        # CLI entry point
├── requirements.txt
├── pyproject.toml                 # Project metadata & dependencies
├── .gitignore
├── api_hunter/
│   ├── __init__.py
│   ├── core/
│   │   ├── __init__.py
│   │   ├── config.py              # ScanConfig dataclass
│   │   ├── finding.py             # Finding & ScanResults dataclasses
│   │   ├── scanner.py             # Module orchestrator
│   │   ├── session.py             # HTTP session manager
│   │   └── swagger_parser.py      # OpenAPI spec parser
│   ├── modules/
│   │   ├── __init__.py
│   │   ├── base.py                # BaseModule ABC
│   │   ├── bola.py                # API1 — IDOR/BOLA
│   │   ├── auth_bypass.py         # API2 — Broken Auth
│   │   ├── mass_assignment.py     # API6 — Mass Assignment
│   │   ├── rate_limit.py          # API4 — Rate Limiting
│   │   ├── jwt_attacks.py         # API2 — JWT
│   │   ├── injection.py           # API8 — SQLi/XSS/CMDi
│   │   ├── ssrf.py                # API5 — SSRF
│   │   ├── bfla.py                # API3 — BFLA
│   │   └── info_leakage.py        # API9 — Info Leak
│   └── reporter/
│       ├── __init__.py
│       └── terminal.py            # Rich colored terminal output
├── target_app/
│   └── app.py                     # Intentionally vulnerable FastAPI app
└── tests/                         # Unit & integration tests
```

---

## Vulnerable Target App

The `target_app/` contains a purpose-built vulnerable FastAPI application covering all 9 tested vulnerability classes. It is designed for:

- Testing and validating scanner modules
- Learning API security in a safe lab environment
- Demonstrating OWASP API Top 10 attack patterns

> ⚠️ **Never expose `target_app/` to the internet. For local lab use only.**

---

## Extending with New Modules

```python
# api_hunter/modules/my_module.py
from api_hunter.modules.base import BaseModule
from api_hunter.core.finding import Finding, Severity

class MyModule(BaseModule):
    name = "my_module"
    owasp_id = "API10:2023"
    description = "Unsafe Consumption of APIs"

    def run(self):
        # your testing logic
        self.add_finding(Finding(
            module=self.name,
            owasp_id=self.owasp_id,
            title="...",
            severity=Severity.HIGH,
            endpoint="/api/...",
            method="GET",
            description="...",
            evidence="...",
            remediation="...",
        ))
        return self.findings
```

Then register it in `api_hunter/core/scanner.py` → `MODULE_REGISTRY`.

---

## Legal & Ethics

This tool is intended for:
- Authorized penetration testing engagements
- Security research on systems you own or have written permission to test
- Learning and CTF environments

**Do not use against systems without explicit written authorization.**

---

## Author

**Yusuf Furkan Demirci** — Offensive Security Engineer  
[GitHub](https://github.com/demrcfurkan0) · [Portfolio](https://7urky.gitbook.io/7urky) · [TryHackMe](https://tryhackme.com/p/7urky)

---

## License

MIT
