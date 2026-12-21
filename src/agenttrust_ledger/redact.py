from __future__ import annotations

import hashlib
import re
from urllib.parse import urlsplit

_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----.*?"
    r"(?:-----END [A-Z0-9 ]{0,40}PRIVATE KEY-----|$)",
    re.DOTALL,
)
_HEADER_RE = re.compile(
    r"(?i)\b(authorization|proxy-authorization|cookie|set-cookie|x-api-key)"
    r"\s*[:=]\s*(?:bearer\s+|basic\s+)?[^\r\n,;\"']{1,512}"
)
_TOKEN_RE = re.compile(
    r"\b("
    r"gh[pousr]_[A-Za-z0-9_]{20,255}|"
    r"github_pat_[A-Za-z0-9_]{20,255}|"
    r"sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{16,255}|"
    r"AKIA[0-9A-Z]{16}|"
    r"AIza[0-9A-Za-z_-]{35}|"
    r"xox[baprs]-[A-Za-z0-9-]{16,255}"
    r")\b"
)
_URL_RE = re.compile(r"https?://[^\s'\"<>)]{1,1024}")
_WIN_PATH_RE = re.compile(r"(?<![A-Za-z0-9])[A-Za-z]:\\(?:[^\s'\"<>|*?:\\]{1,120}\\?)+")
_UNIX_ABS_RE = re.compile(
    r"(?<![A-Za-z0-9:/])/(?:Users|home|root|etc|var|opt|tmp|mnt)/[^\s'\"<>]{1,256}"
)


def fingerprint_value(rule_id: str, rel_path: str, marker: str) -> str:
    digest = hashlib.sha256(f"{rule_id}|{rel_path}|{marker}".encode("utf-8")).hexdigest()
    return digest[:24]


def sanitize_url(url: str) -> str:
    try:
        parsed = urlsplit(url)
        host = parsed.hostname
        port = parsed.port
    except ValueError:
        return "[REDACTED_URL]"
    if not parsed.scheme or not host:
        return "[REDACTED_URL]"
    display_host = f"[{host}]" if ":" in host else host
    if port is not None:
        display_host = f"{display_host}:{port}"
    prefix = "[REDACTED_USERINFO]@" if (parsed.username or parsed.password) else ""
    suffix = ""
    if parsed.query:
        suffix += "?[REDACTED_QUERY]"
    if parsed.fragment:
        suffix += "#[REDACTED_FRAGMENT]"
    return f"{parsed.scheme.lower()}://{prefix}{display_host}{suffix}"


def extract_safe_host(url: str) -> str | None:
    try:
        parsed = urlsplit(url)
        return parsed.hostname.lower() if parsed.hostname else None
    except ValueError:
        return None


def sanitize_excerpt(text: str, max_len: int = 160) -> str:
    cleaned = _PRIVATE_KEY_RE.sub("[REDACTED_PRIVATE_KEY]", text)
    cleaned = _HEADER_RE.sub(lambda m: f"{m.group(1)}: [REDACTED]", cleaned)
    cleaned = _TOKEN_RE.sub("[REDACTED_TOKEN]", cleaned)
    cleaned = _URL_RE.sub(lambda m: sanitize_url(m.group(0)), cleaned)
    cleaned = _WIN_PATH_RE.sub("[LOCAL_PATH]", cleaned)
    cleaned = _UNIX_ABS_RE.sub("[LOCAL_PATH]", cleaned)
    cleaned = " ".join(cleaned.split())
    if len(cleaned) > max_len:
        return cleaned[: max_len - 3] + "..."
    return cleaned

