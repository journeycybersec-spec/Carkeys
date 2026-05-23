# carkeys

Web-page secret scanner. Crawls a URL, a same-origin site, or a sitemap and reports API keys, OAuth client secrets, tokens, and private keys embedded in the HTML, inline JSON, or inline JavaScript.

Single-file Python CLI. Two dependencies. Raw HTML only — no JavaScript execution.

---

## Features

- **50+ detectors** with prefix-anchored regexes (low false-positive rate)
- **Three scan modes**: single URL, same-origin crawl, sitemap sweep
- **Auth passthrough**: cookie string or arbitrary headers (bearer tokens, etc.)
- **HTML report by default** — full unmasked values, line/column/byte offset, ~800 chars of highlighted context per finding
- **JSONL output** for piping into other tools
- **Cross-platform**: Python 3.7+ on Linux, macOS, Windows
- **No JavaScript engine, no browser, no auth bypass, no fuzzing**

---

## Install

**Linux / macOS**
```bash
python3 -m pip install --user requests beautifulsoup4
python3 carkeys.py --help
```

**Windows**
```powershell
py -m pip install requests beautifulsoup4
py carkeys.py --help
```

**PEP 668-managed Python** (Homebrew 3.14+, Ubuntu 23.04+, Fedora 38+) — use a venv:
```bash
python3 -m venv .venv
source .venv/bin/activate           # Linux / macOS
.venv\Scripts\activate              # Windows (cmd)
.venv\Scripts\Activate.ps1          # Windows (PowerShell)
pip install requests beautifulsoup4
```

---

## Usage

```bash
# single page
python3 carkeys.py https://example.com/login

# crawl, depth 2, up to 50 pages
python3 carkeys.py --mode crawl --max-depth 2 --max-pages 50 https://example.com

# sitemap sweep
python3 carkeys.py --mode sitemap https://example.com

# behind auth via session cookie
python3 carkeys.py --cookie "session=...; csrf=..." https://example.com/dashboard

# bearer token via header (repeatable)
python3 carkeys.py --header "Authorization: Bearer eyJ..." https://api.example.com/internal

# JSONL output
python3 carkeys.py --json --mode sitemap https://example.com > findings.jsonl

# override the default HTML report path
python3 carkeys.py --html /tmp/report.html https://example.com/login

# suppress the HTML report
python3 carkeys.py --no-html https://example.com/login
```

On Windows, substitute `py` for `python3` in every example.

---

## CLI flags

| Flag | Default | Description |
|---|---|---|
| `--mode {url,crawl,sitemap}` | `url` | Scan mode |
| `--max-depth N` | `2` | Crawl depth |
| `--max-pages N` | `100` | Cap on pages scanned |
| `--delay SECONDS` | `0.3` | Sleep between requests |
| `--cookie "k=v; ..."` | — | Cookie header for auth passthrough |
| `--header "K: V"` | — | Extra request header (repeatable) |
| `--show-secrets` | off | Print raw values to terminal (default: masked) |
| `--json` | off | Emit JSONL findings to stdout |
| `--html PATH` | auto | Override HTML report path (default: `reports/YYYY-MM-DD/carkeys_<host>_<HHMMSS>.html`) |
| `--no-html` | off | Suppress HTML report |
| `--allow-cross-origin` | off | Follow off-origin links in crawl mode |
| `--insecure` | off | Skip TLS verification |

---

## Detectors

| Category | Detectors |
|---|---|
| **Cloud / Auth** | AWS Access Key, Google API Key, Google OAuth Client Secret, Azure / Entra Client Secret |
| **AI / LLM** | OpenAI (new + legacy), Anthropic, Hugging Face, Groq, Replicate, Perplexity |
| **Source / CI / Registries** | GitHub (classic + fine-grained), GitLab (`glpat-` family), Docker Hub PAT, DigitalOcean, npm, PyPI |
| **Payments** | Stripe (live / test / restricted), Razorpay, Square, Shopify |
| **Comms / Email** | SendGrid, Twilio (SK / AC), Mailgun, Mailchimp, Brevo / SendinBlue, Slack tokens + webhooks, Discord webhooks, Microsoft Teams webhooks |
| **SaaS** | Notion, Linear, Airtable, HubSpot Private App, Heroku |
| **Monitoring / Data** | New Relic, Sentry DSN (cloud + self-hosted), Databricks |
| **Keys / Tokens** | JWT, PEM Private Key, PuTTY Private Key, AGE Secret Key |
| **Catch-all** | Keyword-anchored generic secret assignment (`api_key`, `secret`, `client_secret`, `password`, `access_key`, `auth_token`, `bearer` in JS / JSON) |

```

Color-coded by severity. ANSI escapes are emitted only when stdout is a TTY and the `NO_COLOR` environment variable is unset.

### HTML report

Written by default to `reports/YYYY-MM-DD/carkeys_<host>_<HHMMSS>.html`. Self-contained (no external resources). Contains:

- Summary card with severity breakdown and per-detector counts
- One card per page with hits, URL clickable
- Each finding: severity pill, detector name, line/column/byte offset, **full unmasked secret value**, **~800 chars of highlighted context**

Open it with:

```bash
xdg-open reports/<date>/carkeys_<host>_<time>.html   # Linux
open     reports/<date>/carkeys_<host>_<time>.html   # macOS
start    reports\<date>\carkeys_<host>_<time>.html   # Windows
```

### JSONL

```json
{"url":"...","type":"Stripe Live Secret","severity":"critical","value":"sk_live_...","context":"...","line":14,"col":12,"offset":2461,"note":null}
```

One finding per line. Suitable for piping into `jq`, `csvkit`, a case management system, etc.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | No findings |
| `1` | At least one finding |
| `2` | Missing dependency |

Useful in CI / cron — non-zero exit means something needs eyes.

---

## Implementation notes

- **Dedupe** is per `(detector, value)` per page. The same secret matched by a specific detector and the generic catch-all will appear twice — intentional, since one match is high-confidence and the other provides corroborating context.
- **Severity** is a fixed per-pattern property, not inferred. Twilio Account SID is labeled `low` because it is an identifier, not a secret.
- **Azure / Entra** detector is a length-bounded (34–44 char) regex requiring a tilde. Long opaque IDs containing a tilde can false-positive; verify against the `ctx:` line.
- **Generic secret assignment** detector is keyword-anchored on the left. It does not flag high-entropy blobs that lack a `key=...` label. Placeholder values like `"secret": "REPLACE_ME"` will match.
- **Crawl mode** skips static assets (images, fonts, CSS, woff, etc.) by extension. JavaScript, JSON, XML, and `text/*` responses are scanned.
- **Off-origin links** are skipped in crawl mode unless `--allow-cross-origin` is set.
- **TLS verification** is on by default; `--insecure` disables it and suppresses the urllib3 warning.

---

## Scope

Raw HTML only. carkeys does **not** execute JavaScript. Secrets that only appear after client-side hydration (XHR-injected after page load) will be missed. This is by design — the tool stays fast and dependency-light.

---

## Disclaimer

Only run carkeys against web properties you own or have explicit written authorization to scan.
