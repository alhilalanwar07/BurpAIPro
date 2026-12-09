"""Secret masking utilities for HTTP traffic and logs (preserves CRLF/LF)."""
from __future__ import annotations

import re

_SENSITIVE_HEADER_RE = re.compile(
    r"(?im)^((?:proxy-)?authorization|cookie|set-cookie|x-api-key|x-auth-token|x-csrf-token|x-session-token)\s*:\s*([^\r\n]+)"
)
_SENSITIVE_JSON_RE = re.compile(
    r'(?i)("(?:password|passwd|pwd|secret|token|access_token|refresh_token|api_key|apikey|client_secret|private_key|session_id|sessionid)"\s*:\s*")([^"]*)(")'
)
_SENSITIVE_KV_RE = re.compile(
    r"(?i)(\b(?:password|passwd|pwd|secret|token|access_token|refresh_token|api_key|apikey|client_secret|session_id|sessionid)=)([^&\s\r\n]+)"
)


def mask_secret(value: str) -> str:
    """Mask nilai sensitif agar tidak pernah muncul full di log."""
    if not value:
        return ""
    clean = value.strip()
    if len(clean) <= 6:
        return "***[MASKED]"
    return f"{clean[:3]}***{clean[-2:]}[MASKED]"


def sanitize_http_text(text: str) -> str:
    """Mask header & parameter sensitif sebelum diproses atau dicatat di log."""
    if not text:
        return ""
    masked = _SENSITIVE_HEADER_RE.sub(
        lambda m: f"{m.group(1)}: {mask_secret(m.group(2))}", text
    )
    masked = _SENSITIVE_JSON_RE.sub(
        lambda m: f"{m.group(1)}{mask_secret(m.group(2))}{m.group(3)}", masked
    )
    masked = _SENSITIVE_KV_RE.sub(
        lambda m: f"{m.group(1)}{mask_secret(m.group(2))}", masked
    )
    return masked
