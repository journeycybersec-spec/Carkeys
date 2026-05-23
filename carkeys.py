#!/usr/bin/env python3
"""
carkeys - scan web pages for misplaced API keys, OAuth secrets,
tokens, and private keys (raw HTML only, no JS rendering).

Modes:
  url       Single URL
  crawl     BFS within the seed's origin (--max-depth, --max-pages)
  sitemap   Scan URLs from /sitemap.xml (+ robots.txt sitemap entries)

Targets:
  Pass a single URL as the positional arg, or feed a list with
  -f/--input-file PATH (one URL, host, or IP per line; '#' for comments,
  '-' for stdin). Bare hosts/IPs are auto-prefixed with http://.

Auth passthrough (for pages behind a login):
  --cookie "name=val; name2=val2"
  --header "X-Auth: Bearer ..."   (repeatable)

Examples:
  carkeys.py https://example.com/login
  carkeys.py --mode crawl --max-depth 2 --max-pages 50 https://example.com
  carkeys.py --mode sitemap https://example.com
  carkeys.py -f targets.txt
  carkeys.py -f hosts.txt --mode sitemap
  carkeys.py --json https://example.com > findings.jsonl
"""

import argparse
import base64
import datetime as _dt
import html as _html
import json
import os
import re
import sys
import time
import xml.etree.ElementTree as ET
from collections import deque
from urllib.parse import urljoin, urlsplit

try:
    import requests
    from bs4 import BeautifulSoup
except ImportError:
    sys.stderr.write(
        "missing deps. install with:\n"
        "  /usr/local/bin/python3 -m pip install --user requests beautifulsoup4\n"
    )
    sys.exit(2)


UA = "Mozilla/5.0 (compatible; carkeys/1.0)"

# (name, regex, severity, note)
PATTERNS = [
    ("AWS Access Key ID",          r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", "high", None),
    ("Google API Key",             r"\bAIza[0-9A-Za-z_\-]{35}\b", "high", None),
    ("Google OAuth Client Secret", r"\bGOCSPX-[0-9A-Za-z_\-]{20,}\b", "critical", None),
    ("GitHub Token (classic)",     r"\b(?:ghp|gho|ghu|ghs|ghr)_[0-9A-Za-z]{30,}\b", "critical", None),
    ("GitHub Fine-grained PAT",    r"\bgithub_pat_[0-9A-Za-z_]{80,}\b", "critical", None),
    ("Stripe Live Secret",         r"\bsk_live_[0-9a-zA-Z]{20,}\b", "critical", None),
    ("Stripe Test Secret",         r"\bsk_test_[0-9a-zA-Z]{20,}\b", "high", None),
    ("Stripe Restricted",          r"\brk_(?:live|test)_[0-9a-zA-Z]{20,}\b", "critical", None),
    ("Slack Token",                r"\bxox[abprs]-[0-9A-Za-z\-]{10,}\b", "critical", None),
    ("Slack Webhook",              r"https://hooks\.slack\.com/services/[A-Z0-9]+/[A-Z0-9]+/[A-Za-z0-9]+", "high", None),
    ("Discord Webhook",            r"https://discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_\-]+", "high", None),
    ("SendGrid API Key",           r"\bSG\.[0-9A-Za-z_\-]{20,}\.[0-9A-Za-z_\-]{30,}\b", "critical", None),
    ("Twilio API Key SID",         r"\bSK[0-9a-f]{32}\b", "high", None),
    ("Twilio Account SID",         r"\bAC[0-9a-f]{32}\b", "low", "id, not secret"),
    ("Mailgun API Key",            r"\bkey-[0-9a-zA-Z]{32}\b", "high", None),
    ("Square Access Token",        r"\bsq0atp-[0-9A-Za-z_\-]{22}\b", "critical", None),
    ("Square OAuth Secret",        r"\bsq0csp-[0-9A-Za-z_\-]{43}\b", "critical", None),
    ("npm Token",                  r"\bnpm_[A-Za-z0-9]{36}\b", "critical", None),
    ("PyPI Token",                 r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,}\b", "critical", None),
    ("Heroku API Key (UUID)",      r"(?i)heroku[\"'\s:=]{1,10}[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", "high", None),
    ("JWT",                        r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b", "medium", "may be public id_token"),
    ("PEM Private Key",            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----", "critical", None),
    ("PuTTY Private Key",          r"PuTTY-User-Key-File-\d+:", "critical", None),
    # Entra ID / Azure AD client secret: 40-char token containing '~' (no dots — excludes webpack chunk filenames)
    ("Azure/Entra Client Secret",  r"(?<![A-Za-z0-9_~\-])(?=[A-Za-z0-9_~\-]{34,44}(?![A-Za-z0-9_~\-]))(?=[A-Za-z0-9_~\-]*~)[A-Za-z0-9_~\-]{34,44}", "critical", "40-char w/ tilde, no dots"),

    # --- AI / LLM APIs ---
    ("OpenAI API Key (new)",       r"\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{20,}T3BlbkFJ[A-Za-z0-9_\-]{20,}\b", "critical", None),
    ("OpenAI API Key (legacy)",    r"\bsk-[A-Za-z0-9]{48}\b", "critical", None),
    ("Anthropic API Key",          r"\bsk-ant-(?:api|sid|oat|adm)[0-9]{0,3}-[A-Za-z0-9_\-]{40,}\b", "critical", None),
    ("Hugging Face Token",         r"\bhf_[A-Za-z0-9]{34}\b", "critical", None),
    ("Groq API Key",               r"\bgsk_[A-Za-z0-9]{52}\b", "critical", None),
    ("Replicate API Token",        r"\br8_[A-Za-z0-9]{37}\b", "critical", None),
    ("Perplexity API Key",         r"\bpplx-[A-Za-z0-9]{48}\b", "critical", None),

    # --- Source / CI / Registries ---
    ("GitLab Token",               r"\bgl(?:pat|rt|dt|ft|cbt|oas)-[A-Za-z0-9_\-]{20,}\b", "critical", None),
    ("Docker Hub PAT",             r"\bdckr_pat_[A-Za-z0-9_\-]{20,}\b", "critical", None),
    ("DigitalOcean Token",         r"\bdo[opr]_v1_[a-f0-9]{64}\b", "critical", None),

    # --- SaaS / Webhooks ---
    ("Shopify Access Token",       r"\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32,}\b", "critical", None),
    ("Notion Internal Token",      r"\bsecret_[A-Za-z0-9]{43}\b", "critical", None),
    ("Linear API Key",             r"\blin_api_[A-Za-z0-9]{40}\b", "critical", None),
    ("Airtable PAT",               r"\bpat[A-Za-z0-9]{14}\.[A-Za-z0-9]{64}\b", "critical", None),
    ("HubSpot Private App Token",  r"\bpat-(?:na|eu)\d-[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}\b", "critical", None),
    ("Mailchimp API Key",          r"\b[a-f0-9]{32}-us\d{1,2}\b", "high", None),
    ("Brevo / SendinBlue API Key", r"\bxkeysib-[a-f0-9]{64}-[A-Za-z0-9]{16}\b", "critical", None),
    ("Razorpay Key",               r"\brzp_(?:live|test)_[A-Za-z0-9]{14,}\b", "critical", None),
    ("New Relic API Key",          r"\bNR(?:AK|RA|BR|II|JS)-[A-Z0-9]{20,}\b", "high", None),
    ("Sentry DSN",                 r"https://[a-f0-9]{32}@(?:o\d+\.)?(?:[a-z0-9.\-]+\.)?ingest\.(?:[a-z]+\.)?sentry\.io/\d+", "high", "url has secret"),
    ("Sentry DSN (self-hosted)",   r"https://[a-f0-9]{32}@[a-zA-Z0-9.\-]+/\d+", "medium", "may be generic"),
    ("Databricks Token",           r"\bdapi[a-f0-9]{32}(?:-\d+)?\b", "critical", None),
    ("Microsoft Teams Webhook",    r"https://(?:[a-z0-9\-]+\.webhook\.office\.com/webhookb2/[A-Za-z0-9@\-]+/IncomingWebhook/[a-f0-9]+/[a-f0-9\-]+|outlook\.office\.com/webhook/[A-Za-z0-9@\-/]+)", "high", None),
    ("AGE Secret Key",             r"\bAGE-SECRET-KEY-1[0-9A-Z]{58}\b", "critical", None),

    # Keyword-adjacent value (last so more specific patterns win in dedupe)
    ("Generic secret assignment",  r"(?i)\b(?:api[_-]?key|secret|client[_-]?secret|password|passwd|access[_-]?key|auth[_-]?token|bearer)\b[\"']?\s*[:=]\s*[\"']([A-Za-z0-9_\-+/=~.]{16,})[\"']", "medium", "keyword-adjacent"),
]

COMPILED = [(name, re.compile(pat), sev, note) for name, pat, sev, note in PATTERNS]

# Extensions to skip when crawling
SKIP_EXT = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico",
    ".css", ".woff", ".woff2", ".ttf", ".otf", ".eot",
    ".pdf", ".zip", ".tar", ".gz", ".bz2", ".7z",
    ".mp4", ".mp3", ".wav", ".mov", ".avi", ".webm",
}

USE_COLOR = sys.stdout.isatty() and "NO_COLOR" not in os.environ
SEV_COLOR = (
    {"critical": "\033[1;31m", "high": "\033[31m", "medium": "\033[33m", "low": "\033[36m"}
    if USE_COLOR else
    {"critical": "", "high": "", "medium": "", "low": ""}
)
RESET = "\033[0m" if USE_COLOR else ""
BOLD = "\033[1m" if USE_COLOR else ""


def mask(s: str, show: bool = False) -> str:
    if show or len(s) <= 8:
        return s
    return f"{s[:4]}...{s[-4:]} (len={len(s)})"


CONTEXT_RADIUS = 400  # chars on each side of a match

# JWTs from these issuers / audiences are public-by-design tokens served by
# identity provider sign-in pages (FIDO challenges, OIDC nonces, etc.) — not secrets.
PUBLIC_JWT_ISSUERS = {
    "https://login.microsoft.com",
    "https://login.microsoftonline.com",
    "https://login.windows.net",
    "https://sts.windows.net",
    "https://accounts.google.com",
    "https://appleid.apple.com",
}
PUBLIC_JWT_AUDIENCES = {
    "urn:microsoft:fido:challenge",
}


def _is_public_jwt(token: str) -> bool:
    """Decode a JWT's payload and decide if it's a known public/challenge token."""
    try:
        parts = token.split(".")
        if len(parts) < 2:
            return False
        payload_b64 = parts[1]
        payload_b64 += "=" * (-len(payload_b64) % 4)
        payload = json.loads(base64.urlsafe_b64decode(payload_b64))
    except Exception:
        return False
    iss = payload.get("iss")
    if isinstance(iss, str) and iss in PUBLIC_JWT_ISSUERS:
        return True
    aud = payload.get("aud")
    if isinstance(aud, str) and aud in PUBLIC_JWT_AUDIENCES:
        return True
    if isinstance(aud, list) and any(a in PUBLIC_JWT_AUDIENCES for a in aud):
        return True
    return False


def scan_text(text: str):
    findings = []
    for name, rx, sev, note in COMPILED:
        for m in rx.finditer(text):
            val = m.group(1) if m.lastindex else m.group(0)
            if name == "JWT" and _is_public_jwt(val):
                continue
            start = max(0, m.start() - CONTEXT_RADIUS)
            end = min(len(text), m.end() + CONTEXT_RADIUS)
            ctx = text[start:end]
            line = text.count("\n", 0, m.start()) + 1
            col = m.start() - (text.rfind("\n", 0, m.start()) + 1)
            findings.append({
                "type": name,
                "severity": sev,
                "value": val,
                "context": ctx,
                "line": line,
                "col": col,
                "offset": m.start(),
                "note": note,
            })
    return findings


def _trim_ctx_for_terminal(ctx: str, val: str, radius: int = 60) -> str:
    """Slice a wide context down to +/-radius chars around the matched value for terminal display."""
    flat = ctx.replace("\n", " ").replace("\r", " ")
    pos = flat.find(val)
    if pos < 0:
        return flat[: radius * 2].strip()
    s = max(0, pos - radius)
    e = min(len(flat), pos + len(val) + radius)
    return flat[s:e].strip()


def normalize_target(raw: str) -> str | None:
    """Normalize a line from --input-file into a fetchable URL.
    Returns None for blanks/comments. Bare hosts and IPs (with optional :port
    and /path) get http:// prepended."""
    s = raw.strip()
    if not s or s.startswith("#"):
        return None
    if "://" in s:
        return s
    return "http://" + s.lstrip("/")


def load_targets(path: str) -> list:
    """Read targets from a file (or '-' for stdin). One per line; '#' comments and blanks skipped."""
    fh = sys.stdin if path == "-" else open(path, "r", encoding="utf-8")
    try:
        out, seen = [], set()
        for line in fh:
            t = normalize_target(line)
            if t and t not in seen:
                seen.add(t)
                out.append(t)
        return out
    finally:
        if fh is not sys.stdin:
            fh.close()


def fetch(session, url, timeout=20):
    try:
        return session.get(url, timeout=timeout, allow_redirects=True), None
    except requests.RequestException as e:
        return None, str(e)


def is_scannable(resp) -> bool:
    ct = resp.headers.get("Content-Type", "").lower()
    return any(t in ct for t in ("html", "json", "javascript", "xml", "text/"))


def extract_links(resp, base):
    out = []
    try:
        soup = BeautifulSoup(resp.text, "html.parser")
    except Exception:
        return out
    for a in soup.find_all("a", href=True):
        href = a["href"].split("#")[0].strip()
        if not href or href.startswith(("mailto:", "tel:", "javascript:")):
            continue
        out.append(urljoin(base, href))
    return out


def same_origin(a, b):
    pa, pb = urlsplit(a), urlsplit(b)
    return (pa.scheme, pa.netloc) == (pb.scheme, pb.netloc)


def parse_sitemap(session, root):
    urls = []
    seeds = [urljoin(root, "/sitemap.xml"), urljoin(root, "/sitemap_index.xml")]
    rresp, _ = fetch(session, urljoin(root, "/robots.txt"))
    if rresp is not None and rresp.ok:
        for line in rresp.text.splitlines():
            if line.lower().startswith("sitemap:"):
                seeds.append(line.split(":", 1)[1].strip())
    seen, queue = set(), list(dict.fromkeys(seeds))
    while queue:
        sm = queue.pop(0)
        if sm in seen:
            continue
        seen.add(sm)
        resp, _ = fetch(session, sm)
        if resp is None or not resp.ok:
            continue
        try:
            root_el = ET.fromstring(resp.content)
        except ET.ParseError:
            continue
        ns = root_el.tag.split("}")[0][1:] if root_el.tag.startswith("{") else ""
        tag = (lambda n: f"{{{ns}}}{n}") if ns else (lambda n: n)
        for s in root_el.findall(tag("sitemap")):
            loc = s.find(tag("loc"))
            if loc is not None and loc.text:
                queue.append(loc.text.strip())
        for u in root_el.findall(tag("url")):
            loc = u.find(tag("loc"))
            if loc is not None and loc.text:
                urls.append(loc.text.strip())
    return urls


def scan_url(session, url):
    resp, err = fetch(session, url)
    if err:
        return {"url": url, "error": err, "findings": []}, None
    if not is_scannable(resp):
        return {"url": url, "skipped": resp.headers.get("Content-Type", "?"), "findings": []}, resp
    return {
        "url": url,
        "status": resp.status_code,
        "bytes": len(resp.content),
        "findings": scan_text(resp.text),
    }, resp


def dedupe(findings):
    seen, out = set(), []
    for f in findings:
        k = (f["type"], f["value"])
        if k in seen:
            continue
        seen.add(k)
        out.append(f)
    return out


def print_result(res, show_secrets):
    if res.get("error"):
        print(f"[ERR] {res['url']} - {res['error']}")
        return
    if res.get("skipped"):
        return
    finds = dedupe(res["findings"])
    if not finds:
        print(f"  ok  {res['url']}  ({res['status']}, {res['bytes']}B)")
        return
    print(f"{BOLD}[!] {res['url']}{RESET}  ({res['status']}, {res['bytes']}B) - {len(finds)} finding(s)")
    for f in finds:
        color = SEV_COLOR.get(f["severity"], "")
        val = f["value"] if show_secrets else mask(f["value"])
        note = f" - {f['note']}" if f["note"] else ""
        loc = f"line {f.get('line', '?')}"
        print(f"    {color}{f['severity'].upper():8}{RESET} {f['type']:30}  {val}  ({loc}){note}")
        print(f"             ctx: ...{_trim_ctx_for_terminal(f['context'], f['value'])}...")


def emit_jsonl(url, findings, show_secrets):
    for f in dedupe(findings):
        row = {"url": url, **f}
        if not show_secrets:
            row["value"] = mask(row["value"])
        print(json.dumps(row, ensure_ascii=False))


SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}

HTML_CSS = """
* { box-sizing: border-box; }
body { margin: 0; padding: 24px; font: 14px/1.45 -apple-system, system-ui, "Segoe UI", Roboto, sans-serif;
       color: #1c1d22; background: #f5f6f8; }
h1 { margin: 0 0 4px; font-size: 22px; }
h2 { margin: 28px 0 8px; font-size: 16px; word-break: break-all; }
.muted { color: #6b6e76; }
.scan-meta { color: #6b6e76; font-size: 13px; margin-bottom: 16px; }
.summary { background: #fff; border: 1px solid #e3e5ea; border-radius: 8px; padding: 14px 18px; margin-bottom: 22px; }
.summary table { border-collapse: collapse; margin-top: 8px; }
.summary td { padding: 2px 14px 2px 0; font-size: 13px; }
.summary td.num { text-align: right; font-variant-numeric: tabular-nums; }
.page { background: #fff; border: 1px solid #e3e5ea; border-radius: 8px; padding: 16px 18px; margin-bottom: 18px; }
.page-meta { font-size: 12px; color: #6b6e76; margin-bottom: 12px; }
.finding { border-top: 1px solid #eef0f3; padding: 12px 0; }
.finding:first-of-type { border-top: 0; padding-top: 0; }
.row1 { display: flex; flex-wrap: wrap; gap: 10px; align-items: baseline; margin-bottom: 6px; }
.sev { display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 11px; font-weight: 700;
       letter-spacing: .04em; text-transform: uppercase; }
.sev-critical { background: #c62828; color: #fff; }
.sev-high { background: #ef6c00; color: #fff; }
.sev-medium { background: #f9a825; color: #1c1d22; }
.sev-low { background: #1976d2; color: #fff; }
.type { font-weight: 600; }
.loc { font-size: 12px; color: #6b6e76; }
.note { font-size: 12px; color: #6b6e76; font-style: italic; }
.value { font-family: ui-monospace, "SF Mono", Menlo, Consolas, monospace; font-size: 13px;
         background: #fff5f5; border: 1px solid #f3c7c7; color: #8a1f1f; padding: 4px 8px;
         border-radius: 4px; word-break: break-all; user-select: all; }
.ctx-label { font-size: 11px; color: #6b6e76; margin: 8px 0 4px; text-transform: uppercase; letter-spacing: .05em; }
.ctx { font-family: ui-monospace, "SF Mono", Menlo, Consolas, monospace; font-size: 12px;
       background: #0f1115; color: #d4d7df; padding: 10px 12px; border-radius: 6px;
       white-space: pre-wrap; word-break: break-all; max-height: 320px; overflow: auto; }
.ctx mark { background: #ffd54f; color: #1c1d22; padding: 0 2px; border-radius: 2px; }
a { color: #1565c0; text-decoration: none; }
a:hover { text-decoration: underline; }
.toc { columns: 2; column-gap: 24px; font-size: 13px; margin-top: 6px; }
.toc div { break-inside: avoid; margin-bottom: 4px; }
.toc .badge { display: inline-block; min-width: 18px; text-align: center; font-size: 11px; padding: 1px 6px;
              border-radius: 3px; background: #e3e5ea; color: #1c1d22; margin-right: 6px; font-variant-numeric: tabular-nums; }
.empty { color: #6b6e76; font-style: italic; padding: 8px 0; }
"""


def _ctx_with_highlight(ctx: str, val: str) -> str:
    """HTML-escape ctx and wrap the matched value in <mark>. Handles multiple occurrences."""
    parts = ctx.split(val)
    if len(parts) == 1:
        return _html.escape(ctx)
    escaped_val = _html.escape(val)
    return ("<mark>" + escaped_val + "</mark>").join(_html.escape(p) for p in parts)


def write_html_report(report_rows, path: str, scan_started_iso: str, cmdline: str) -> None:
    """report_rows: list of dicts with keys url, status, bytes, error, skipped, findings (raw, not deduped)."""
    pages_with = [r for r in report_rows if r.get("findings")]
    pages_clean = [r for r in report_rows if not r.get("findings") and not r.get("error") and not r.get("skipped")]
    pages_err = [r for r in report_rows if r.get("error")]
    pages_skip = [r for r in report_rows if r.get("skipped")]

    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    type_counts: dict = {}
    total_findings = 0
    for r in pages_with:
        for f in dedupe(r["findings"]):
            sev_counts[f["severity"]] = sev_counts.get(f["severity"], 0) + 1
            type_counts[f["type"]] = type_counts.get(f["type"], 0) + 1
            total_findings += 1

    out = []
    out.append("<!doctype html><html><head><meta charset='utf-8'>")
    out.append("<title>carkeys report</title>")
    out.append(f"<style>{HTML_CSS}</style>")
    out.append("</head><body>")
    out.append("<h1>carkeys report</h1>")
    out.append(f"<div class='scan-meta'>scanned {scan_started_iso} &middot; <code>{_html.escape(cmdline)}</code></div>")

    # summary
    out.append("<div class='summary'>")
    out.append(f"<div><strong>{total_findings}</strong> finding(s) across <strong>{len(pages_with)}</strong> page(s) with hits "
               f"(plus {len(pages_clean)} clean, {len(pages_skip)} skipped, {len(pages_err)} errored)</div>")
    out.append("<table>")
    for sev in ("critical", "high", "medium", "low"):
        out.append(f"<tr><td><span class='sev sev-{sev}'>{sev}</span></td><td class='num'>{sev_counts.get(sev, 0)}</td></tr>")
    out.append("</table>")
    if type_counts:
        out.append("<div class='ctx-label' style='margin-top:14px'>by type</div>")
        out.append("<div class='toc'>")
        for t, n in sorted(type_counts.items(), key=lambda kv: (-kv[1], kv[0])):
            out.append(f"<div><span class='badge'>{n}</span>{_html.escape(t)}</div>")
        out.append("</div>")
    out.append("</div>")

    if not pages_with:
        out.append("<div class='empty'>No findings.</div>")

    # per-page sections
    for idx, r in enumerate(pages_with, 1):
        finds = sorted(dedupe(r["findings"]), key=lambda f: (SEV_RANK.get(f["severity"], 9), f["type"]))
        anchor = f"p{idx}"
        out.append(f"<div class='page' id='{anchor}'>")
        out.append(f"<h2><a href='{_html.escape(r['url'])}' rel='noopener noreferrer'>{_html.escape(r['url'])}</a></h2>")
        meta = f"HTTP {r.get('status', '?')} &middot; {r.get('bytes', 0):,} bytes &middot; {len(finds)} finding(s)"
        out.append(f"<div class='page-meta'>{meta}</div>")
        for f in finds:
            sev = f["severity"]
            note_html = f" <span class='note'>— {_html.escape(f['note'])}</span>" if f.get("note") else ""
            loc = f"line {f.get('line', '?')}, col {f.get('col', '?')}, byte offset {f.get('offset', '?')}"
            out.append("<div class='finding'>")
            out.append("<div class='row1'>")
            out.append(f"<span class='sev sev-{sev}'>{sev}</span>")
            out.append(f"<span class='type'>{_html.escape(f['type'])}</span>")
            out.append(f"<span class='loc'>{loc}</span>")
            out.append(note_html)
            out.append("</div>")
            out.append(f"<div class='value'>{_html.escape(f['value'])}</div>")
            out.append("<div class='ctx-label'>context</div>")
            out.append(f"<div class='ctx'>{_ctx_with_highlight(f['context'], f['value'])}</div>")
            out.append("</div>")
        out.append("</div>")

    # errors
    if pages_err:
        out.append("<h2>Errors</h2><div class='page'>")
        for r in pages_err:
            out.append(f"<div class='finding'><div class='loc'>{_html.escape(r['url'])}</div>"
                       f"<div class='value'>{_html.escape(str(r['error']))}</div></div>")
        out.append("</div>")

    out.append("</body></html>")

    with open(path, "w", encoding="utf-8") as fh:
        fh.write("".join(out))


def main():
    ap = argparse.ArgumentParser(description="Scan web pages for exposed secrets.", formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    ap.add_argument("url", nargs="?", help="seed URL (omit when using -f/--input-file)")
    ap.add_argument("-f", "--input-file", help="file with one URL/host/IP per line ('-' for stdin)")
    ap.add_argument("--mode", choices=["url", "crawl", "sitemap"], default="url")
    ap.add_argument("--max-depth", type=int, default=2)
    ap.add_argument("--max-pages", type=int, default=100)
    ap.add_argument("--delay", type=float, default=0.3, help="seconds between requests")
    ap.add_argument("--cookie", help="Cookie header value, e.g. 'sid=abc; other=1'")
    ap.add_argument("--header", action="append", default=[], help="extra header 'K: V' (repeatable)")
    ap.add_argument("--show-secrets", action="store_true", help="print full secret values (default: masked)")
    ap.add_argument("--json", action="store_true", help="emit JSONL findings to stdout")
    ap.add_argument("--html", metavar="PATH", help="write HTML report to PATH (default: reports/YYYY-MM-DD/carkeys_<host>_<HHMMSS>.html)")
    ap.add_argument("--no-html", action="store_true", help="suppress the default HTML report")
    ap.add_argument("--allow-cross-origin", action="store_true", help="follow off-origin links (crawl mode)")
    ap.add_argument("--insecure", action="store_true", help="skip TLS verification")
    args = ap.parse_args()

    if not args.url and not args.input_file:
        ap.error("provide a URL or -f/--input-file")
    if args.url and args.input_file:
        ap.error("use either a positional URL or -f/--input-file, not both")

    if args.input_file:
        seeds = load_targets(args.input_file)
        if not seeds:
            print("[!] input file had no usable targets", file=sys.stderr)
            sys.exit(2)
        print(f"[i] loaded {len(seeds)} target(s) from {args.input_file}", file=sys.stderr)
    else:
        seeds = [args.url]

    # Resolve default HTML report path unless suppressed
    html_path = args.html
    if not args.no_html and not html_path:
        now = _dt.datetime.now()
        if len(seeds) == 1:
            host = urlsplit(seeds[0]).netloc or "scan"
            label = re.sub(r"[^A-Za-z0-9._\-]", "_", host)
        else:
            label = "batch"
        html_path = os.path.join(
            "reports",
            now.strftime("%Y-%m-%d"),
            f"carkeys_{label}_{now.strftime('%H%M%S')}.html",
        )
    if args.no_html:
        html_path = None

    session = requests.Session()
    session.headers["User-Agent"] = UA
    session.verify = not args.insecure
    if args.insecure:
        try:
            requests.packages.urllib3.disable_warnings()  # type: ignore
        except Exception:
            pass
    if args.cookie:
        session.headers["Cookie"] = args.cookie
    for h in args.header:
        if ":" in h:
            k, v = h.split(":", 1)
            session.headers[k.strip()] = v.strip()

    total_pages = 0
    total_finds = 0
    report_rows = [] if html_path else None
    scan_started = _dt.datetime.now().isoformat(timespec="seconds")

    def handle(res):
        nonlocal total_pages, total_finds
        total_pages += 1
        total_finds += len(dedupe(res.get("findings", [])))
        if report_rows is not None:
            report_rows.append(res)
        if args.json:
            emit_jsonl(res["url"], res.get("findings", []), args.show_secrets)
        else:
            print_result(res, args.show_secrets)

    for seed in seeds:
        if args.mode == "url":
            res, _ = scan_url(session, seed)
            handle(res)
            if len(seeds) > 1:
                time.sleep(args.delay)

        elif args.mode == "sitemap":
            root = f"{urlsplit(seed).scheme}://{urlsplit(seed).netloc}"
            targets = parse_sitemap(session, root)
            print(f"[i] sitemap discovered {len(targets)} URL(s) for {root}", file=sys.stderr)
            for u in targets[: args.max_pages]:
                if total_pages >= args.max_pages:
                    break
                res, _ = scan_url(session, u)
                handle(res)
                time.sleep(args.delay)

        else:  # crawl
            q = deque([(seed, 0)])
            seen = {seed}
            while q and total_pages < args.max_pages:
                url, depth = q.popleft()
                res, resp = scan_url(session, url)
                handle(res)
                time.sleep(args.delay)
                if depth >= args.max_depth or resp is None or not is_scannable(resp):
                    continue
                for link in extract_links(resp, url):
                    if not args.allow_cross_origin and not same_origin(seed, link):
                        continue
                    p = urlsplit(link)
                    if any(p.path.lower().endswith(ext) for ext in SKIP_EXT):
                        continue
                    if link in seen:
                        continue
                    seen.add(link)
                    q.append((link, depth + 1))

        if args.mode in ("sitemap", "crawl") and total_pages >= args.max_pages:
            print(f"[i] --max-pages {args.max_pages} reached, stopping", file=sys.stderr)
            break

    if report_rows is not None:
        os.makedirs(os.path.dirname(html_path) or ".", exist_ok=True)
        cmdline = " ".join(sys.argv)
        write_html_report(report_rows, html_path, scan_started, cmdline)
        print(f"[i] HTML report written to {html_path}", file=sys.stderr)

    print(f"\n[done] {total_pages} page(s) scanned, {total_finds} finding(s)", file=sys.stderr)
    sys.exit(1 if total_finds else 0)


if __name__ == "__main__":
    main()
