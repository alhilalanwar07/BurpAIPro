"""Local server token authentication and strict CORS configuration (§3.2 v2.1.1)."""
from __future__ import annotations

import hmac
import logging
import os
from pathlib import Path
from typing import Optional

logger = logging.getLogger("burpai")

TOKEN_HEADER = "X-BurpAI-Token"
ALLOWED_CORS_ORIGINS = [
    "http://127.0.0.1",
    "http://127.0.0.1:5000",
    "http://localhost",
    "null",
]
DEFAULT_TOKEN_FILE = Path.home() / ".burpai-pro" / "server.token"

_dev_warning_logged = False


def resolve_server_token(token_file: Optional[Path] = None) -> str:
    """Resolve token priority: 1) BURPAI_SERVER_TOKEN env var, 2) ~/.burpai-pro/server.token, 3) empty (dev mode)."""
    env_token = os.getenv("BURPAI_SERVER_TOKEN", "").strip()
    if env_token:
        return env_token

    path = token_file or DEFAULT_TOKEN_FILE
    try:
        if path.exists() and path.is_file():
            file_token = path.read_text(encoding="utf-8").strip()
            if file_token:
                return file_token
    except OSError as exc:
        logger.warning("Gagal membaca file token lokal %s: %s", path, exc)

    return ""


def verify_server_token(
    provided_token: Optional[str],
    expected_token: Optional[str] = None,
    token_file: Optional[Path] = None,
) -> tuple[bool, str]:
    """Constant-time token verification. Returns (allowed, reason)."""
    global _dev_warning_logged
    expected = expected_token if expected_token is not None else resolve_server_token(token_file)
    if not expected:
        if not _dev_warning_logged:
            logger.warning(
                "BURPAI_SERVER_TOKEN tidak diset & ~/.burpai-pro/server.token kosong — "
                "berjalan dalam DEV MODE localhost tanpa autentikasi token."
            )
            _dev_warning_logged = True
        return True, "dev_mode"

    provided = (provided_token or "").strip()
    if not provided:
        return False, "Header X-BurpAI-Token wajib disertakan."

    if hmac.compare_digest(provided, expected):
        return True, "ok"

    return False, "Token X-BurpAI-Token tidak valid."


def reset_dev_warning_state() -> None:
    """Helper untuk unit test."""
    global _dev_warning_logged
    _dev_warning_logged = False
