"""Masking secrets before they reach a log, a record, a report or a transcript.

A session token in a log is a session token for anyone who reads the file. The
gateway masks secret-bearing headers before anything is written or printed, and
every free-text record is scanned so a cookie or key pasted into a fact is
refused instead of kept.
"""

from __future__ import annotations

import hashlib
import re

SENSITIVE_HEADERS = frozenset(
    {
        "cookie",
        "authorization",
        "proxy-authorization",
        "x-csrf-token",
        "x-xsrf-token",
        "x-api-key",
        "api-key",
        "x-auth-token",
        "x-amz-security-token",
        "x-mstr-authtoken",
    }
)

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("jwt", re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    ("bearer/basic credential", re.compile(r"(?i)\b(?:bearer|basic)\s+[A-Za-z0-9._~+/=-]{16,}")),
    ("aws access key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("stripe live key", re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{16,}\b")),
    ("slack token", re.compile(r"\bxox[abprs]-[0-9A-Za-z-]{10,}\b")),
    ("github token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b")),
    ("google api key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("private key", re.compile(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----")),
    (
        "cookie header value",
        re.compile(r"(?im)^\s*cookie\s*:[^\r\n]*?(?:(?<=:)|(?<=[\s;]))[^\s=;:]+=(?!<redacted)[^;\s<>]{12,}"),
    ),
    (
        "set-cookie value",
        re.compile(r"(?im)^\s*set-cookie\s*:\s*[^\s=;]+=(?!<redacted)[^;\s<>]{12,}"),
    ),
]


def mask(value: str) -> str:
    """The one redaction format: length plus a sha256 prefix, never the value."""
    digest = hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:12]
    return f"<redacted len={len(value)} sha256={digest}>"


def redact_set_cookie(value: str) -> str:
    """Keep the cookie name and attributes; mask only the value.

    `sid=abc; Path=/; HttpOnly` -> `sid=<redacted ...>; Path=/; HttpOnly`. The
    attributes are what cookie analysis needs and none of them is a secret.
    """
    first, sep, rest = value.partition(";")
    name, eq, val = first.partition("=")
    if not eq:
        return mask(value)
    return f"{name.strip()}={mask(val.strip())}{sep}{rest}"


def redact_headers(pairs: list[tuple[str, str]] | list[list[str]],
                   also_mask: frozenset[str] = frozenset()) -> list[list[str]]:
    out: list[list[str]] = []
    for k, v in pairs:
        kl = k.lower()
        if kl == "set-cookie":
            out.append([k, redact_set_cookie(v)])
        elif kl in SENSITIVE_HEADERS or kl in also_mask:
            out.append([k, mask(v)])
        else:
            out.append([k, v])
    return out


_MARKER = re.compile(r"<redacted[^>]*>")


def find_secrets(text: str) -> list[tuple[str, int]]:
    hits: list[tuple[str, int]] = []
    if not text:
        return hits
    # A redaction marker carries `sha256=<12 hex>`, which would itself look like a value.
    text = _MARKER.sub("<redacted>", text)
    for name, rx in SECRET_PATTERNS:
        m = rx.search(text)
        if m:
            hits.append((name, m.start()))
    return hits


def mask_secrets(text: str) -> str:
    if not text:
        return text
    for _name, rx in SECRET_PATTERNS:
        text = rx.sub(lambda m: m.group(0) if "<redacted" in m.group(0) else mask(m.group(0)), text)
    return text
