# URL Security Scanner

A standalone, multi-layer URL security scanner written in Python for pre-click phishing, malware download, and ClickFix detection — built with strict **SSRF protection**, **no JavaScript execution**, and **cookie-less HTTP inspection**.

## Features

- **Layer 1 — Static URL Heuristics (Offline):**
  - Dangerous URI schemes (`javascript:`, `data:`, `vbscript:`, `file:`, `ms-msdt:`, etc.)
  - Credential `@` spoofing (`https://facebook.com@evil.xyz/login`) and Punycode (`xn--`) detection
  - Brand impersonation via subdomain/keyword stuffing, homoglyph normalization (`0 -> o`, `1 -> l`, `rn -> m`, `cl -> d`), and Levenshtein distance (`typosquatting`)
  - High-risk TLDs, phishing lure keywords, URL shorteners, and direct executable downloads
- **Layer 2 — Safe Redirect Tracing & Static HTML Inspection:**
  - Traces HTTP redirects without cookies or JavaScript execution (200 KB read cap)
  - Blocks SSRF targets on **every hop** (localhost, RFC1918 private IPs, link-local, hex/integer IP encodings, and DNS names resolving to non-public IPs)
  - Detects ClickFix / fake CAPTCHA copy-paste shell lures, cross-domain password forms, crypto seed-phrase lures, and Telegram/Discord webhook exfiltration
- **Layer 3 — Domain Age via RDAP:**
  - Queries `rdap.org` (no API key required) with a 24-hour local cache under `.cache/`
- **Layer 4 — Optional Reputation Checks:**
  - VirusTotal API v3 (only enabled when `VIRUSTOTAL_API_KEY` environment variable is set; 12-hour cache + 4 req/min rate limit)
  - Community verdicts from `urlscan.io` (no API key required)

## Project Structure

```text
url-security-scanner/
├── url_scanner/
│   ├── __init__.py      # Public package exports
│   └── scanner.py       # Multi-layer URL scanner & SSRF guard
├── tests/
│   └── test_scanner.py  # Offline pytest unit test suite
├── cli.py               # Command-line interface
├── requirements.txt
└── README.md
```

## Installation

```bash
pip install -r requirements.txt
```

## Usage

Run offline static heuristics only (fast, no outbound requests):

```bash
python cli.py "https://vietcombank-xacthuc.top/otp" --offline
```

Output full JSON report:

```bash
python cli.py "https://facebook.com@evil.xyz/login" --offline --json
```

Run live checks (redirect tracing, HTML inspection, RDAP, urlscan.io):

```bash
python cli.py "https://example.com"
```

Optional VirusTotal lookup via environment variable (never hardcode keys):

```bash
# PowerShell
$env:VIRUSTOTAL_API_KEY="your_api_key_here"
python cli.py "https://example.com"
```

## Running Tests

All unit tests run completely offline without API keys or external network requests:

```bash
pytest -v
```

## Security Notes

- No API keys, tokens, or personal data are stored in this repository.
- This tool performs **static inspection only** and never executes remote JavaScript or downloaded files.
- Runtime RDAP/VirusTotal caches are written to `.cache/` and excluded via `.gitignore`.
