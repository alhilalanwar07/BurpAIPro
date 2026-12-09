"""Environment configuration loader, contract constants & multi-provider config resolver."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

from dotenv import load_dotenv

_PYTHON_DIR = Path(__file__).resolve().parent.parent
load_dotenv(_PYTHON_DIR / ".env")
load_dotenv(_PYTHON_DIR.parent / ".env")

SERVER_VERSION = "2.1.0"
SUPPORTED_SCHEMA_VERSION = 2
PROMPT_VERSION = "v2.2"
SERVER_CAPABILITIES = [
    "analyze",
    "autoscan",
    "remediation",
    "context",
    "nvidia_thinking",
    "repair_pass",
    "circuit_breaker",
]

DEFAULT_MODE = os.getenv("BURPAI_MODE", "NVIDIA_NIM").upper()
DEFAULT_OPENAI_MODEL = os.getenv("OPENAI_MODEL", "gpt-5-mini")
DEFAULT_NVIDIA_BASE_URL = os.getenv("NVIDIA_BASE_URL", "https://integrate.api.nvidia.com/v1").rstrip("/")
DEFAULT_NVIDIA_MODEL = os.getenv("NVIDIA_MODEL", "nvidia/nemotron-3-ultra-550b-a55b")
DEFAULT_NVIDIA_THINKING = os.getenv("NVIDIA_ENABLE_THINKING", "false").strip().lower() in ("1", "true", "yes", "on")
DEFAULT_OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "qwen3")
DEFAULT_OLLAMA_BASE_URL = os.getenv("OLLAMA_BASE_URL", "http://127.0.0.1:11434").rstrip("/")
DEFAULT_CUSTOM_BASE_URL = os.getenv("CUSTOM_BASE_URL", "https://openrouter.ai/api/v1").rstrip("/")
DEFAULT_CUSTOM_MODEL = os.getenv("CUSTOM_MODEL", "google/gemini-2.5-flash")

REQUEST_TIMEOUT = int(os.getenv("BURPAI_TIMEOUT", "45"))
THINKING_TIMEOUT = int(os.getenv("BURPAI_THINKING_TIMEOUT", "120"))
MAX_ATTEMPTS = 2
MAX_SERVER_CONCURRENCY = int(os.getenv("BURPAI_MAX_CONCURRENCY", "6"))
DAILY_TOKEN_CAP = int(os.getenv("BURPAI_DAILY_TOKEN_CAP", "0"))  # 0 = unlimited
BREAKER_FAILURE_THRESHOLD = int(os.getenv("BURPAI_BREAKER_THRESHOLD", "5"))
BREAKER_RECOVERY_SECONDS = float(os.getenv("BURPAI_BREAKER_RECOVERY_SECONDS", "60"))
MAX_CONTEXT_CHARS = int(os.getenv("BURPAI_MAX_CONTEXT", "12000"))
MAX_REASONING_PREVIEW_CHARS = 2500

VALID_MODES = ("OPENAI", "NVIDIA_NIM", "OLLAMA", "OPENAI_COMPATIBLE")


def validate_http_url(url: str, label: str = "URL") -> str:
    clean = (url or "").strip().rstrip("/")
    parsed = urlparse(clean)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"{label} tidak valid (harus http:// atau https://): {clean}")
    return clean


def is_local_url(url: str) -> bool:
    host = (urlparse(url).hostname or "").lower()
    return host in ("127.0.0.1", "localhost", "::1")


def resolve_config(
    req_mode: Optional[str],
    req_model: Optional[str],
    req_base_url: Optional[str],
    header_api_key: Optional[str],
) -> tuple[str, str, str, str]:
    mode = (req_mode or DEFAULT_MODE).strip().upper()
    if mode not in VALID_MODES:
        mode = DEFAULT_MODE if DEFAULT_MODE in VALID_MODES else "OPENAI"

    if mode == "NVIDIA_NIM":
        model = (req_model or "").strip() or DEFAULT_NVIDIA_MODEL
        base_url = validate_http_url(
            (req_base_url or "").strip() or DEFAULT_NVIDIA_BASE_URL, "NVIDIA_BASE_URL"
        )
        api_key = (header_api_key or "").strip() or os.getenv("NVIDIA_API_KEY", "").strip()
    elif mode == "OLLAMA":
        model = (req_model or "").strip() or DEFAULT_OLLAMA_MODEL
        base_url = validate_http_url(
            (req_base_url or "").strip() or DEFAULT_OLLAMA_BASE_URL, "OLLAMA_BASE_URL"
        )
        api_key = ""
    elif mode == "OPENAI_COMPATIBLE":
        model = (req_model or "").strip() or DEFAULT_CUSTOM_MODEL
        base_url = validate_http_url(
            (req_base_url or "").strip() or DEFAULT_CUSTOM_BASE_URL, "CUSTOM_BASE_URL"
        )
        api_key = (header_api_key or "").strip() or os.getenv("CUSTOM_API_KEY", "").strip()
    else:
        model = (req_model or "").strip() or DEFAULT_OPENAI_MODEL
        base_url = "https://api.openai.com/v1"
        api_key = (header_api_key or "").strip() or os.getenv("OPENAI_API_KEY", "").strip()

    return mode, model, base_url, api_key
