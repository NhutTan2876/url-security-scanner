"""Multi-layer URL security scanner (no JS execution, cookie-less, anti-SSRF)."""

from __future__ import annotations

import base64
from contextlib import contextmanager
import ipaddress
import json
import os
import re
import socket
import threading
import time
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urljoin, urlsplit

import requests

CACHE_DIR = os.path.join(os.getcwd(), ".cache")
RDAP_CACHE_FILE = os.path.join(CACHE_DIR, "rdap_cache.json")
VT_URL_CACHE_FILE = os.path.join(CACHE_DIR, "vt_url_cache.json")

_PROXY_ENV_KEYS = (
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
)


@contextmanager
def without_proxy_env():
    """Temporarily clear proxy env vars when making direct outbound checks."""
    saved = {k: os.environ.pop(k) for k in _PROXY_ENV_KEYS if k in os.environ}
    try:
        yield
    finally:
        os.environ.update(saved)


DANGEROUS_SCHEMES = (
    "javascript:",
    "data:",
    "vbscript:",
    "file:",
    "ms-msdt:",
    "search-ms:",
    "ms-appinstaller:",
    "ms-officecmd:",
)

MULTI_PART_TLDS = {
    "com.vn",
    "net.vn",
    "org.vn",
    "edu.vn",
    "gov.vn",
    "info.vn",
    "biz.vn",
    "co.uk",
    "org.uk",
    "com.au",
    "co.jp",
    "com.sg",
    "co.kr",
    "com.br",
    "com.cn",
    "co.in",
}

KNOWN_BRANDS: dict[str, set[str]] = {
    "facebook": {"facebook.com", "fb.com", "messenger.com", "meta.com"},
    "google": {"google.com", "google.com.vn", "googleapis.com", "gstatic.com", "youtube.com", "gmail.com"},
    "steam": {"steampowered.com", "steamcommunity.com", "steamstatic.com"},
    "discord": {"discord.com", "discord.gg", "discordapp.com"},
    "microsoft": {"microsoft.com", "live.com", "outlook.com", "office.com", "windows.com"},
    "apple": {"apple.com", "icloud.com"},
    "paypal": {"paypal.com"},
    "binance": {"binance.com"},
    "telegram": {"telegram.org", "t.me"},
    "github": {"github.com", "githubusercontent.com"},
    "tiktok": {"tiktok.com"},
    "instagram": {"instagram.com"},
    "roblox": {"roblox.com"},
    "garena": {"garena.vn", "garena.com"},
    "vietcombank": {"vietcombank.com.vn"},
    "techcombank": {"techcombank.com", "techcombank.com.vn"},
    "mbbank": {"mbbank.com.vn"},
    "bidv": {"bidv.com.vn"},
    "acb": {"acb.com.vn"},
    "vpbank": {"vpbank.com.vn"},
    "momo": {"momo.vn"},
    "zalopay": {"zalopay.vn"},
    "zalo": {"zalo.me", "zalo.vn", "zaloapp.com"},
    "vneid": {"vneid.gov.vn"},
    "dichvucong": {"dichvucong.gov.vn"},
    "viettel": {"viettel.vn", "vietteltelecom.vn"},
    "shopee": {"shopee.vn", "shopee.com"},
}

HIGH_RISK_TLDS = {
    "tk",
    "ml",
    "ga",
    "cf",
    "gq",
    "top",
    "xyz",
    "cfd",
    "sbs",
    "icu",
    "buzz",
    "click",
    "work",
    "zip",
    "mov",
    "loan",
    "rest",
}

PHISHING_LURE_WORDS = {
    "login",
    "signin",
    "verify",
    "xacthuc",
    "update",
    "security",
    "wallet",
    "nitro",
    "gift",
    "free",
    "claim",
    "otp",
    "banking",
    "unlock",
    "account",
    "prize",
    "reward",
    "download",
    "crack",
}

ABUSED_DROP_HOSTS = (
    "cdn.discordapp.com",
    "discord.com",
    "gofile.io",
    "catbox.moe",
    "transfer.sh",
    "anonfiles",
    "pixeldrain",
)

SHORTENER_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "rb.gy",
    "cutt.ly",
    "is.gd",
    "shorturl.at",
    "rebrand.ly",
    "s.id",
    "tiny.cc",
    "ow.ly",
}

DIRECT_EXEC_EXTS = (
    ".exe",
    ".msi",
    ".scr",
    ".bat",
    ".cmd",
    ".ps1",
    ".vbs",
    ".hta",
    ".lnk",
    ".apk",
    ".iso",
    ".jar",
    ".com",
    ".pif",
)

ARCHIVE_OR_EXEC_EXTS = DIRECT_EXEC_EXTS + (".zip", ".rar", ".7z")

_BRAND_TYPOSQUAT_STEMS: list[tuple[str, str]] = [
    ("steampowered", "steam"),
    ("steamcommunity", "steam"),
    ("facebook", "facebook"),
    ("discord", "discord"),
    ("google", "google"),
    ("microsoft", "microsoft"),
    ("vietcombank", "vietcombank"),
    ("techcombank", "techcombank"),
    ("mbbank", "mbbank"),
    ("vpbank", "vpbank"),
    ("paypal", "paypal"),
    ("binance", "binance"),
    ("telegram", "telegram"),
    ("shopee", "shopee"),
    ("garena", "garena"),
    ("zalopay", "zalopay"),
    ("tiktok", "tiktok"),
    ("instagram", "instagram"),
    ("roblox", "roblox"),
    ("github", "github"),
    ("viettel", "viettel"),
    ("apple", "apple"),
    ("icloud", "apple"),
    ("vneid", "vneid"),
    ("dichvucong", "dichvucong"),
]

_VT_URL_LOCK = threading.Lock()
_VT_URL_REQ_TIMES: list[float] = []
_RDAP_LOCK = threading.Lock()

_DANGEROUS_SCHEME_RE = re.compile(
    r"(?:javascript|data|vbscript|file|ms-msdt|search-ms|ms-appinstaller|ms-officecmd):[^\s<>\"']+",
    re.IGNORECASE,
)
_HTTP_URL_RE = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)
_BARE_DOMAIN_RE = re.compile(r"^(?:[a-z0-9-]+\.)+[a-z]{2,}(?::\d+)?(?:/[^\s]*)?$", re.IGNORECASE)


def extract_first_url(text: str) -> str:
    """Extract the first URL or dangerous URI scheme from user input."""
    cleaned = (text or "").strip().strip("<>\"'()[]{}")
    if not cleaned:
        return ""

    m_danger = _DANGEROUS_SCHEME_RE.search(cleaned)
    if m_danger:
        return m_danger.group(0)

    m_http = _HTTP_URL_RE.search(cleaned)
    if m_http:
        return m_http.group(0).rstrip(".,;!?)")

    first_token = cleaned.split()[0].strip("<>\"'()[]{}.,;")
    if _BARE_DOMAIN_RE.match(first_token):
        return f"https://{first_token}"

    return ""


def normalize_url(raw_url: str) -> tuple[str, str | None]:
    extracted = extract_first_url(raw_url)
    if not extracted:
        return "", None
    low = extracted.lower()
    for scheme in DANGEROUS_SCHEMES:
        if low.startswith(scheme):
            return extracted, scheme
    return extracted, None


def _is_non_public_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def is_private_or_local_host(hostname: str) -> tuple[bool, list[str]]:
    """SSRF guard: reject localhost, private/loopback/link-local IPs, hex/int IPs, and DNS resolving to them."""
    host = (hostname or "").strip().rstrip(".").lower()
    if not host:
        return True, ["empty_host"]

    if host in ("localhost", "localhost.localdomain") or host.endswith(".local"):
        return True, [host]

    try:
        ip_obj = ipaddress.ip_address(host)
        return _is_non_public_ip(ip_obj), [str(ip_obj)]
    except ValueError:
        pass

    if host.startswith("0x") or host.isdigit():
        try:
            int_val = int(host, 0)
            ip_obj = ipaddress.ip_address(int_val)
            if _is_non_public_ip(ip_obj):
                return True, [str(ip_obj)]
        except Exception:
            pass

    resolved: list[str] = []
    try:
        infos = socket.getaddrinfo(host, None)
        for info in infos:
            addr = info[4][0]
            if "%" in addr:
                addr = addr.split("%", 1)[0]
            resolved.append(addr)
            ip_obj = ipaddress.ip_address(addr)
            if _is_non_public_ip(ip_obj):
                return True, resolved
    except Exception:
        pass

    return False, resolved


def extract_registrable_domain(hostname: str) -> str:
    host = (hostname or "").strip().rstrip(".").lower()
    if not host:
        return ""
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass

    parts = [p for p in host.split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    tail2 = f"{parts[-2]}.{parts[-1]}"
    if tail2 in MULTI_PART_TLDS and len(parts) >= 3:
        return f"{parts[-3]}.{tail2}"
    return tail2


def _extract_sld_label(reg_domain: str) -> str:
    if not reg_domain:
        return ""
    parts = reg_domain.split(".")
    return parts[0] if parts else ""


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a):
        curr = [i + 1]
        for j, cb in enumerate(b):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[j] + 1, prev[j + 1] + 1, prev[j] + cost))
        prev = curr
    return prev[-1]


def _normalize_homoglyph(s: str) -> str:
    out = s.lower()
    out = out.replace("rn", "m").replace("vv", "w").replace("cl", "d")
    trans = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "@": "a", "$": "s"})
    return out.translate(trans)


def _is_official_domain(reg_domain: str) -> str | None:
    for brand, domains in KNOWN_BRANDS.items():
        if reg_domain in domains:
            return brand
    return None


def detect_brand_spoof(hostname: str, reg_domain: str) -> tuple[bool, str | None, str | None]:
    """Detect brand impersonation via subdomain/keyword stuffing or typosquatting."""
    host = (hostname or "").lower()
    reg = (reg_domain or "").lower()

    if _is_official_domain(reg) is not None:
        return True, None, None

    sld = _extract_sld_label(reg)
    norm_sld = _normalize_homoglyph(sld)
    for stem, brand in _BRAND_TYPOSQUAT_STEMS:
        if sld == stem or norm_sld == stem:
            return False, brand, "typosquat"
        if len(stem) >= 5 and len(sld) >= 5:
            if _levenshtein(sld, stem) == 1 or _levenshtein(norm_sld, stem) == 1:
                return False, brand, "typosquat"

    for brand in KNOWN_BRANDS:
        if len(brand) >= 6:
            if brand in host:
                return False, brand, "subdomain_or_keyword"
        elif len(brand) >= 4:
            if re.search(rf"(?:^|[^a-z]){re.escape(brand)}(?:[^a-z]|$)", host):
                return False, brand, "subdomain_or_keyword"
            if brand == "steam" and any(k in host for k in ("steamgift", "steamcommunity", "steampowered", "steamlogin")):
                return False, brand, "subdomain_or_keyword"

    return False, None, None


def inspect_url_heuristics(url: str) -> tuple[int, list[str], dict[str, Any], bool]:
    """Layer 1: Static URL heuristic analysis (no network access required)."""
    score = 0
    reasons: list[str] = []
    strong = False

    parsed = urlsplit(url)
    scheme = (parsed.scheme or "").lower()
    hostname = (parsed.hostname or "").lower()
    path_query = f"{parsed.path or ''}?{parsed.query or ''}".lower()

    if parsed.username:
        score += 75
        strong = True
        reasons.append(f"URL contains '@' tricking displayed host (actual destination: {hostname})")

    if "xn--" in hostname or any(ord(ch) > 127 for ch in hostname):
        score += 45
        reasons.append(f"Domain uses internationalized/Punycode characters ({hostname})")

    is_raw_ip = False
    try:
        ipaddress.ip_address(hostname)
        is_raw_ip = True
    except ValueError:
        if hostname.startswith("0x") or hostname.isdigit():
            is_raw_ip = True

    if is_raw_ip:
        score += 45
        reasons.append(f"Direct access via IP address ({hostname}) instead of a domain name")

    reg_domain = extract_registrable_domain(hostname)
    is_official, spoofed_brand, spoof_type = detect_brand_spoof(hostname, reg_domain)
    has_lure_kw = any(kw in path_query or kw in hostname for kw in PHISHING_LURE_WORDS)

    if spoof_type == "typosquat" and spoofed_brand:
        score += 70
        strong = True
        reasons.append(f"Domain impersonates brand {spoofed_brand.title()} (typosquatting / homoglyph)")
    elif spoof_type == "subdomain_or_keyword" and spoofed_brand:
        score += 65
        strong = True
        reasons.append(f"Untrusted domain contains brand keyword {spoofed_brand.title()}")
        if has_lure_kw:
            score += 15

    tld = reg_domain.rsplit(".", 1)[-1] if "." in reg_domain else ""
    is_high_risk_tld = tld in HIGH_RISK_TLDS
    if is_high_risk_tld and not is_official:
        score += 15
        reasons.append(f"Domain uses high-abuse TLD .{tld}")
        if has_lure_kw:
            score += 20
            reasons.append("URL contains phishing/malware lure keywords")

    path_low = (parsed.path or "").lower()
    if any(h in hostname for h in ABUSED_DROP_HOSTS) and path_low.endswith(ARCHIVE_OR_EXEC_EXTS):
        score += 30
        reasons.append(f"Link points to executable/archive on commonly abused file-sharing host ({hostname})")

    if not is_official and path_low.endswith(DIRECT_EXEC_EXTS):
        score += 55
        reasons.append(f"Link points directly to an executable/installer ({os.path.basename(path_low)})")
        if is_high_risk_tld or is_raw_ip:
            score += 20
            strong = True

    is_shortener = reg_domain in SHORTENER_DOMAINS
    if is_shortener:
        reasons.append(f"URL shortener ({reg_domain}) hides final destination")

    if scheme == "http" and not is_official and has_lure_kw:
        score += 25
        reasons.append("Unencrypted HTTP URL with login/account-related keywords")

    meta = {
        "hostname": hostname,
        "reg_domain": reg_domain,
        "is_official": is_official,
        "spoofed_brand": spoofed_brand,
        "is_shortener": is_shortener,
        "is_high_risk_tld": is_high_risk_tld,
    }
    return score, reasons, meta, strong


def _extract_attachment_filename(content_disp: str) -> str:
    if not content_disp:
        return ""
    m = re.search(r"filename\*?=(?:UTF-8'')?\"?([^\";\r\n]+)", content_disp, re.IGNORECASE)
    return m.group(1).strip().strip('"') if m else ""


def fetch_url_safely(url: str, max_hops: int = 8) -> dict[str, Any]:
    """Layer 2a: Safe redirect tracer (no JS, no cookies, SSRF guard on every hop)."""
    result: dict[str, Any] = {
        "fetched": False,
        "final_url": url,
        "redirect_chain": [url],
        "status_code": 0,
        "content_type": "",
        "attachment_filename": "",
        "forces_download": False,
        "html_text": "",
        "ssl_invalid": False,
        "ssrf_blocked": False,
        "error": "",
    }

    session = requests.Session()
    session.headers.update(
        {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) URLSecurityScanner/1.0",
            "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8",
        }
    )

    current = url
    try:
        for _ in range(max_hops + 1):
            parsed = urlsplit(current)
            scheme = (parsed.scheme or "").lower()
            if scheme not in ("http", "https"):
                result["error"] = f"Disallowed scheme: {scheme}"
                return result

            blocked, _ = is_private_or_local_host(parsed.hostname or "")
            if blocked:
                result["ssrf_blocked"] = True
                result["error"] = f"Blocked private/local host: {parsed.hostname}"
                return result

            session.cookies.clear()
            resp = None
            try:
                with without_proxy_env():
                    resp = session.get(current, allow_redirects=False, stream=True, timeout=6, verify=True)
            except requests.exceptions.SSLError as exc:
                result["ssl_invalid"] = True
                result["error"] = f"SSL certificate error: {exc}"
                return result
            except requests.RequestException:
                try:
                    resp = session.get(current, allow_redirects=False, stream=True, timeout=6, verify=True)
                except requests.exceptions.SSLError as exc:
                    result["ssl_invalid"] = True
                    result["error"] = f"SSL certificate error: {exc}"
                    return result
                except requests.RequestException as exc:
                    result["error"] = str(exc)
                    return result

            try:
                result["status_code"] = resp.status_code
                if resp.status_code in (301, 302, 303, 307, 308):
                    loc = resp.headers.get("Location", "").strip()
                    if not loc:
                        break
                    next_url = urljoin(current, loc)
                    result["redirect_chain"].append(next_url)
                    current = next_url
                    result["final_url"] = current
                    continue

                result["fetched"] = True
                result["final_url"] = current
                ctype = (resp.headers.get("Content-Type") or "").lower()
                cdisp = resp.headers.get("Content-Disposition") or ""
                att_name = _extract_attachment_filename(cdisp)
                result["content_type"] = ctype
                result["attachment_filename"] = att_name

                exec_ctypes = (
                    "application/x-msdownload",
                    "application/x-dosexec",
                    "application/vnd.android.package-archive",
                    "application/x-msdos-program",
                )
                if any(ct in ctype for ct in exec_ctypes) or (
                    att_name and att_name.lower().endswith(DIRECT_EXEC_EXTS)
                ):
                    result["forces_download"] = True
                    return result

                if "text/html" in ctype or "application/xhtml" in ctype:
                    chunks: list[bytes] = []
                    read_bytes = 0
                    max_bytes = 204800
                    for chunk in resp.iter_content(chunk_size=16384):
                        if not chunk:
                            break
                        remain = max_bytes - read_bytes
                        if remain <= 0:
                            break
                        chunks.append(chunk[:remain])
                        read_bytes += min(len(chunk), remain)
                        if read_bytes >= max_bytes:
                            break
                    raw_html = b"".join(chunks)
                    enc = resp.encoding or "utf-8"
                    result["html_text"] = raw_html.decode(enc, errors="replace")
                return result
            finally:
                if resp is not None:
                    try:
                        resp.close()
                    except Exception:
                        pass
    finally:
        session.close()

    return result


def inspect_html_content(
    html_text: str,
    final_url: str,
    is_official_brand: bool = False,
) -> tuple[int, list[str], dict[str, Any], bool]:
    """Layer 2b: Static HTML inspection for ClickFix lures, phishing forms, and webhook exfiltration."""
    score = 0
    reasons: list[str] = []
    meta: dict[str, Any] = {
        "page_title": "",
        "has_password_form": False,
        "meta_refresh_url": "",
    }
    strong = False

    if not html_text:
        return score, reasons, meta, strong

    lower = html_text.lower()
    final_host = (urlsplit(final_url).hostname or "").lower()
    final_reg = extract_registrable_domain(final_host)

    m_title = re.search(r"<title[^>]*>(.*?)</title>", html_text, re.IGNORECASE | re.DOTALL)
    if m_title:
        title_clean = re.sub(r"\s+", " ", m_title.group(1)).strip()[:140]
        meta["page_title"] = title_clean
        title_low = title_clean.lower()
        if not is_official_brand:
            for brand, official_domains in KNOWN_BRANDS.items():
                if final_reg in official_domains:
                    continue
                if len(brand) >= 5 and brand in title_low:
                    score += 65
                    strong = True
                    reasons.append(f"Page title impersonates {brand.title()} on untrusted domain ({final_reg})")
                    break

    has_clip_or_run = any(
        k in lower
        for k in (
            "clipboard.writetext",
            "execcommand('copy')",
            'execcommand("copy")',
            "win + r",
            "win+r",
            "windows + r",
            "ctrl + v",
            "ctrl+v",
        )
    )
    has_shell_payload = any(
        k in lower
        for k in (
            "powershell",
            "mshta",
            "cmd /c",
            "cmd.exe",
            "curl ",
            "iwr ",
            "irm ",
            "certutil",
            "wscript",
        )
    )
    if has_clip_or_run and has_shell_payload:
        score += 85
        strong = True
        reasons.append("Detected ClickFix / fake CAPTCHA lure attempting clipboard/Run shell execution")

    if any(k in lower for k in ("api.telegram.org/bot", "discord.com/api/webhooks/", "discordapp.com/api/webhooks/")):
        score += 80
        strong = True
        reasons.append("HTML contains Telegram bot / Discord webhook endpoint for credential exfiltration")

    has_pwd = bool(re.search(r"<input[^>]+type\s*=\s*['\"]?password", html_text, re.IGNORECASE))
    if has_pwd and not is_official_brand:
        meta["has_password_form"] = True
        action_matches = re.findall(r"<form[^>]+action\s*=\s*['\"]?(https?://[^'\"\s>]+)", html_text, re.IGNORECASE)
        posts_cross_domain = False
        for act_url in action_matches:
            act_reg = extract_registrable_domain(urlsplit(act_url).hostname or "")
            if act_reg and act_reg != final_reg:
                posts_cross_domain = True
                break
        if posts_cross_domain:
            score += 45
            reasons.append("Password form submits credentials to a different domain")
        elif final_url.lower().startswith("http://"):
            score += 35
            reasons.append("Password form served over unencrypted HTTP")

    has_seed_lure = any(k in lower for k in ("seed phrase", "recovery phrase", "12 words", "24 words", "mnemonic"))
    has_text_input = "<textarea" in lower or "<input" in lower
    if has_seed_lure and has_text_input and not is_official_brand:
        score += 60
        strong = True
        reasons.append("Untrusted page requests crypto wallet recovery phrase (Seed Phrase)")

    m_refresh = re.search(
        r"<meta[^>]+http-equiv\s*=\s*['\"]?refresh['\"][^>]+content\s*=\s*['\"][^'\"]*url=([^'\">\s]+)",
        html_text,
        re.IGNORECASE,
    )
    if m_refresh:
        target = urljoin(final_url, m_refresh.group(1).strip())
        target_reg = extract_registrable_domain(urlsplit(target).hostname or "")
        if target_reg and target_reg != final_reg:
            meta["meta_refresh_url"] = target

    return score, reasons, meta, strong


def _json_cache_load(path: str) -> dict[str, Any]:
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _json_cache_save(path: str, data: dict[str, Any]) -> None:
    try:
        folder = os.path.dirname(os.path.abspath(path))
        if folder:
            os.makedirs(folder, exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
    except Exception:
        pass


def _get_json_resilient(url: str, headers: dict[str, str] | None = None, timeout: int = 6) -> requests.Response:
    try:
        with without_proxy_env():
            return requests.get(url, headers=headers or {}, timeout=timeout)
    except requests.RequestException:
        return requests.get(url, headers=headers or {}, timeout=timeout)


def query_domain_age_rdap(reg_domain: str, cache_path: str | None = None) -> dict[str, Any]:
    """Layer 3: Free domain registration age lookup via RDAP (24h local cache)."""
    if not reg_domain or "." not in reg_domain:
        return {"checked": False}
    try:
        ipaddress.ip_address(reg_domain)
        return {"checked": False}
    except ValueError:
        pass

    cpath = cache_path or RDAP_CACHE_FILE
    now = time.time()
    key = reg_domain.lower()

    with _RDAP_LOCK:
        cache = _json_cache_load(cpath)
        cached = cache.get(key)
        if isinstance(cached, dict) and now - float(cached.get("ts", 0)) < 86400:
            res = dict(cached.get("result", {}))
            res["cached"] = True
            return res

    out: dict[str, Any] = {"checked": False, "age_days": None, "registered_at": ""}
    try:
        resp = _get_json_resilient(f"https://rdap.org/domain/{key}", timeout=5)
        if resp.status_code == 200:
            data = resp.json()
            events = data.get("events") or []
            for ev in events:
                if str(ev.get("eventAction", "")).lower() == "registration" and ev.get("eventDate"):
                    date_str = str(ev["eventDate"]).replace("Z", "+00:00")
                    dt = datetime.fromisoformat(date_str)
                    if dt.tzinfo is None:
                        dt = dt.replace(tzinfo=timezone.utc)
                    age_days = max(0, int((datetime.now(timezone.utc) - dt).total_seconds() // 86400))
                    out = {"checked": True, "age_days": age_days, "registered_at": str(ev["eventDate"])}
                    break
    except Exception:
        return out

    if out["checked"]:
        with _RDAP_LOCK:
            cache = _json_cache_load(cpath)
            cache[key] = {"ts": time.time(), "result": out}
            _json_cache_save(cpath, cache)
    return out


def query_virustotal_url(url: str, api_key: str, cache_path: str | None = None) -> dict[str, Any]:
    """Layer 4a: Optional VirusTotal API v3 URL reputation lookup (12h cache, 4 req/min limit)."""
    if not url or not api_key:
        return {"checked": False, "error": "no_key"}

    url_id = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")
    cpath = cache_path or VT_URL_CACHE_FILE
    now = time.time()

    with _VT_URL_LOCK:
        cache = _json_cache_load(cpath)
        cached = cache.get(url_id)
        if isinstance(cached, dict) and now - float(cached.get("ts", 0)) < 43200:
            res = dict(cached.get("result", {}))
            res["cached"] = True
            return res

        global _VT_URL_REQ_TIMES
        _VT_URL_REQ_TIMES = [t for t in _VT_URL_REQ_TIMES if now - t < 60.0]
        if len(_VT_URL_REQ_TIMES) >= 4:
            return {"checked": False, "error": "rate_limit"}
        _VT_URL_REQ_TIMES.append(now)

    try:
        resp = _get_json_resilient(
            f"https://www.virustotal.com/api/v3/urls/{url_id}",
            headers={"x-apikey": api_key.strip()},
            timeout=10,
        )
    except requests.RequestException as exc:
        return {"checked": False, "error": str(exc)}

    out: dict[str, Any] = {"checked": True, "malicious": 0, "suspicious": 0, "total": 0, "unknown": False}
    if resp.status_code == 404:
        out["unknown"] = True
    elif resp.status_code == 200:
        try:
            stats = resp.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
            mal = int(stats.get("malicious", 0))
            susp = int(stats.get("suspicious", 0))
            harmless = int(stats.get("harmless", 0))
            undetected = int(stats.get("undetected", 0))
            out["malicious"] = mal
            out["suspicious"] = susp
            out["total"] = mal + susp + harmless + undetected
        except Exception as exc:
            return {"checked": False, "error": str(exc)}
    elif resp.status_code == 429:
        return {"checked": False, "error": "rate_limit"}
    else:
        return {"checked": False, "error": f"HTTP {resp.status_code}"}

    with _VT_URL_LOCK:
        cache = _json_cache_load(cpath)
        cache[url_id] = {"ts": time.time(), "result": out}
        _json_cache_save(cpath, cache)
    return out


def query_urlscan_domain(domain: str) -> dict[str, Any]:
    """Layer 4b: Community reputation lookup on urlscan.io (no API key required)."""
    if not domain or "." not in domain:
        return {"checked": False}
    try:
        resp = _get_json_resilient(f"https://urlscan.io/api/v1/search/?q=domain:{domain}&size=5", timeout=6)
        if resp.status_code != 200:
            return {"checked": False, "error": f"HTTP {resp.status_code}"}
        results = resp.json().get("results") or []
        malicious_hits = 0
        for item in results:
            verdict = (item.get("verdicts") or {}).get("overall") or {}
            if verdict.get("malicious"):
                malicious_hits += 1
        return {"checked": True, "malicious": malicious_hits > 0, "malicious_hits": malicious_hits, "total": len(results)}
    except Exception as exc:
        return {"checked": False, "error": str(exc)}


def scan_url(
    raw_url: str,
    *,
    fetch_live: bool = True,
    use_rdap: bool = True,
    use_vt: bool = True,
    use_urlscan: bool = True,
    vt_api_key: str | None = None,
) -> dict[str, Any]:
    """Run multi-layer security scan on a URL and return a structured report dict."""
    normalized, danger_scheme = normalize_url(raw_url)
    if not normalized:
        raise ValueError("No valid URL found in input.")

    if danger_scheme is not None:
        return {
            "target_type": "url",
            "input_url": raw_url.strip(),
            "final_url": normalized,
            "domain": "",
            "redirect_chain": [normalized],
            "verdict": "DANGEROUS",
            "score": 95,
            "reasons": [f"Dangerous URI scheme ({danger_scheme}) can execute untrusted code"],
            "domain_age_days": None,
            "page_title": "",
            "ssl_invalid": False,
            "forces_download": False,
            "virustotal": {"checked": False},
            "urlscan": {"checked": False},
            "ssrf_blocked": False,
            "timestamp": time.time(),
        }

    score = 0
    reasons: list[str] = []
    strong_signal = False

    h_score, h_reasons, h_meta, h_strong = inspect_url_heuristics(normalized)
    score += h_score
    reasons.extend(h_reasons)
    strong_signal = strong_signal or h_strong

    final_url = normalized
    redirect_chain = [normalized]
    ssl_invalid = False
    forces_download = False
    ssrf_blocked = False
    page_title = ""
    has_password_form = False
    final_meta = dict(h_meta)

    parsed_init = urlsplit(normalized)
    blocked_init, _ = is_private_or_local_host(parsed_init.hostname or "")
    if blocked_init:
        ssrf_blocked = True
        reasons.append(f"URL targets private/local host ({parsed_init.hostname}) — blocked by SSRF guard")

    if fetch_live and not ssrf_blocked:
        live = fetch_url_safely(normalized)
        redirect_chain = live.get("redirect_chain") or [normalized]
        final_url = live.get("final_url") or normalized
        ssl_invalid = bool(live.get("ssl_invalid"))
        forces_download = bool(live.get("forces_download"))
        ssrf_blocked = bool(live.get("ssrf_blocked"))

        if ssrf_blocked:
            reasons.append("Redirect targeted private/local host — blocked by SSRF guard")
        if ssl_invalid:
            score += 35
            reasons.append("Invalid or expired HTTPS (SSL/TLS) certificate")
        if forces_download:
            att = live.get("attachment_filename") or os.path.basename(urlsplit(final_url).path)
            score += 75
            strong_signal = True
            reasons.append(f"Link forces download of executable/installer ({att or 'executable'})")

        if final_url != normalized:
            f_score, f_reasons, final_meta, f_strong = inspect_url_heuristics(final_url)
            score = max(score, f_score) if h_meta.get("is_shortener") else (score + f_score)
            strong_signal = strong_signal or f_strong
            for r in f_reasons:
                if r not in reasons:
                    reasons.append(f"[Redirect target] {r}")

        if live.get("html_text"):
            html_score, html_reasons, html_meta, html_strong = inspect_html_content(
                live["html_text"],
                final_url,
                is_official_brand=bool(final_meta.get("is_official")),
            )
            score += html_score
            strong_signal = strong_signal or html_strong
            page_title = html_meta.get("page_title", "")
            has_password_form = bool(html_meta.get("has_password_form"))
            for r in html_reasons:
                if r not in reasons:
                    reasons.append(r)

    final_domain = final_meta.get("reg_domain") or extract_registrable_domain(urlsplit(final_url).hostname or "")
    is_official_final = bool(final_meta.get("is_official"))

    domain_age_days = None
    if use_rdap and final_domain and not ssrf_blocked and not is_official_final:
        rdap = query_domain_age_rdap(final_domain)
        if rdap.get("checked") and rdap.get("age_days") is not None:
            domain_age_days = int(rdap["age_days"])
            if domain_age_days <= 14:
                score += 35
                reasons.append(f"Very newly registered domain ({domain_age_days} days old)")
                if has_password_form:
                    score += 25
                    strong_signal = True
                    reasons.append("Newly registered domain with password input (high phishing risk)")
            elif domain_age_days <= 60:
                score += 15
                reasons.append(f"Recently registered domain ({domain_age_days} days old)")

    vt_res: dict[str, Any] = {"checked": False}
    if use_vt and not ssrf_blocked:
        resolved_vt_key = vt_api_key if vt_api_key is not None else os.getenv("VIRUSTOTAL_API_KEY", "")
        if resolved_vt_key:
            vt_res = query_virustotal_url(final_url, resolved_vt_key)
            if vt_res.get("checked"):
                mal = int(vt_res.get("malicious", 0))
                susp = int(vt_res.get("suspicious", 0))
                tot = int(vt_res.get("total", 0))
                if mal >= 2:
                    score += 95
                    strong_signal = True
                    reasons.insert(0, f"VirusTotal: {mal}/{tot} engines flagged malicious/phishing")
                elif mal == 1 or susp >= 2:
                    score += 40
                    reasons.append(f"VirusTotal: {mal} malicious, {susp} suspicious")
                elif mal == 0 and tot >= 50 and not strong_signal:
                    score -= 15

    urlscan_res: dict[str, Any] = {"checked": False}
    if use_urlscan and final_domain and not ssrf_blocked and not is_official_final:
        urlscan_res = query_urlscan_domain(final_domain)
        if urlscan_res.get("checked") and urlscan_res.get("malicious"):
            score += 75
            strong_signal = True
            reasons.insert(0, f"urlscan.io reported malicious verdicts for {final_domain}")

    score = max(0, min(100, int(score)))
    if score >= 70:
        verdict = "DANGEROUS"
    elif score >= 30:
        verdict = "SUSPICIOUS"
    else:
        verdict = "SAFE"

    dedup_reasons: list[str] = []
    for r in reasons:
        if r not in dedup_reasons:
            dedup_reasons.append(r)

    return {
        "target_type": "url",
        "input_url": normalized,
        "final_url": final_url,
        "domain": final_domain,
        "redirect_chain": redirect_chain,
        "verdict": verdict,
        "score": score,
        "reasons": dedup_reasons,
        "domain_age_days": domain_age_days,
        "page_title": page_title,
        "ssl_invalid": ssl_invalid,
        "forces_download": forces_download,
        "virustotal": vt_res,
        "urlscan": urlscan_res,
        "ssrf_blocked": ssrf_blocked,
        "timestamp": time.time(),
    }


def format_link_report_text(report: dict[str, Any]) -> str:
    verdict = report.get("verdict", "SAFE")
    badge = {
        "DANGEROUS": "[DANGEROUS] Do not open",
        "SUSPICIOUS": "[SUSPICIOUS] Proceed with caution",
        "SAFE": "[SAFE] No phishing/malware signs detected",
    }.get(verdict, verdict)

    lines = [
        f"{badge} | Risk score: {report.get('score', 0)}/100",
        f"Input URL: {report.get('input_url', '')}",
    ]
    if report.get("final_url") and report.get("final_url") != report.get("input_url"):
        lines.append(f"Final URL: {report['final_url']}")
    if report.get("domain"):
        age = report.get("domain_age_days")
        age_str = f" | Domain age: {age} days" if age is not None else ""
        lines.append(f"Domain: {report['domain']}{age_str}")
    if report.get("page_title"):
        lines.append(f"Page title: {report['page_title']}")

    vt = report.get("virustotal") or {}
    if vt.get("checked"):
        vt_txt = "Not yet indexed on VT" if vt.get("unknown") else f"{vt.get('malicious', 0)}/{vt.get('total', 0)} flagged"
        lines.append(f"VirusTotal: {vt_txt}")

    reasons = report.get("reasons") or []
    if reasons:
        lines.append("Findings:")
        for r in reasons[:6]:
            lines.append(f"  - {r}")

    return "\n".join(lines)


def scan_link_summary(url: str, *, offline: bool = False) -> str:
    try:
        rep = scan_url(
            url,
            fetch_live=not offline,
            use_rdap=not offline,
            use_vt=not offline,
            use_urlscan=not offline,
        )
        return format_link_report_text(rep)
    except ValueError as exc:
        return f"[ERROR] {exc}"
    except Exception as exc:
        return f"[ERROR] Scan failed: {exc}"
