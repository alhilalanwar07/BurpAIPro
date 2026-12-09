# BurpAI Pro v2.1 - Hardened Async FastAPI Server
# Run: uvicorn python.server:app --host 127.0.0.1 --port 5000
from __future__ import annotations

import asyncio
import logging
import os
import time
import uuid
from contextlib import asynccontextmanager
from typing import Optional

import httpx
from fastapi import FastAPI, Header, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

if __package__:
    from .app.auth import (
        ALLOWED_CORS_ORIGINS,
        TOKEN_HEADER,
        resolve_server_token,
        verify_server_token,
    )
    from .app.config import (
        BREAKER_FAILURE_THRESHOLD,
        BREAKER_RECOVERY_SECONDS,
        DAILY_TOKEN_CAP,
        DEFAULT_CUSTOM_MODEL,
        DEFAULT_MODE,
        DEFAULT_NVIDIA_MODEL,
        DEFAULT_NVIDIA_THINKING,
        DEFAULT_OLLAMA_MODEL,
        DEFAULT_OPENAI_MODEL,
        MAX_CONTEXT_CHARS,
        MAX_REASONING_PREVIEW_CHARS,
        MAX_SERVER_CONCURRENCY,
        PROMPT_VERSION,
        REQUEST_TIMEOUT,
        SERVER_CAPABILITIES,
        SERVER_VERSION,
        SUPPORTED_SCHEMA_VERSION,
        THINKING_TIMEOUT,
        is_local_url,
        resolve_config,
        validate_http_url,
    )
    from .app.prompts import (
        PROMPT_INJECTION_GUARD,
        SYSTEM_PROMPT,
        build_safe_user_prompt,
        format_analysis,
        parse_analysis_fallback,
        parse_analysis_strict,
        wrap_untrusted,
    )
    from .app.providers import call_ai_structured
    from .app.resilience import CircuitBreaker, DailyTokenBudget, ProviderError
    from .app.sanitizer import mask_secret, sanitize_http_text
    from .app.schemas import AnalyzeReq, ContextTurn, RiskLevel, SecurityAnalysis, TestConnectionReq
else:
    from app.auth import (
        ALLOWED_CORS_ORIGINS,
        TOKEN_HEADER,
        resolve_server_token,
        verify_server_token,
    )
    from app.config import (
        BREAKER_FAILURE_THRESHOLD,
        BREAKER_RECOVERY_SECONDS,
        DAILY_TOKEN_CAP,
        DEFAULT_CUSTOM_MODEL,
        DEFAULT_MODE,
        DEFAULT_NVIDIA_MODEL,
        DEFAULT_NVIDIA_THINKING,
        DEFAULT_OLLAMA_MODEL,
        DEFAULT_OPENAI_MODEL,
        MAX_CONTEXT_CHARS,
        MAX_REASONING_PREVIEW_CHARS,
        MAX_SERVER_CONCURRENCY,
        PROMPT_VERSION,
        REQUEST_TIMEOUT,
        SERVER_CAPABILITIES,
        SERVER_VERSION,
        SUPPORTED_SCHEMA_VERSION,
        THINKING_TIMEOUT,
        is_local_url,
        resolve_config,
        validate_http_url,
    )
    from app.prompts import (
        PROMPT_INJECTION_GUARD,
        SYSTEM_PROMPT,
        build_safe_user_prompt,
        format_analysis,
        parse_analysis_fallback,
        parse_analysis_strict,
        wrap_untrusted,
    )
    from app.providers import call_ai_structured
    from app.resilience import CircuitBreaker, DailyTokenBudget, ProviderError
    from app.sanitizer import mask_secret, sanitize_http_text
    from app.schemas import AnalyzeReq, ContextTurn, RiskLevel, SecurityAnalysis, TestConnectionReq

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] [BurpAI-Server] %(message)s",
)
logger = logging.getLogger("burpai")

# Shared runtime resilience state
circuit_breaker = CircuitBreaker(
    failure_threshold=BREAKER_FAILURE_THRESHOLD,
    recovery_seconds=BREAKER_RECOVERY_SECONDS,
)
token_budget = DailyTokenBudget(daily_cap=DAILY_TOKEN_CAP)
_server_concurrency = asyncio.Semaphore(max(1, MAX_SERVER_CONCURRENCY))


@asynccontextmanager
async def lifespan(application: FastAPI):
    timeout = httpx.Timeout(float(REQUEST_TIMEOUT), connect=5.0)
    # Trigger startup token check (logs 1x warning if dev mode)
    verify_server_token("")
    async with httpx.AsyncClient(timeout=timeout) as client:
        application.state.http_client = client
        logger.info(
            "BurpAI Pro v%s Async Server started | schema=%d | default_mode=%s | auth=%s",
            SERVER_VERSION,
            SUPPORTED_SCHEMA_VERSION,
            DEFAULT_MODE,
            "enabled" if bool(resolve_server_token()) else "dev_mode",
        )
        yield
    logger.info("BurpAI Pro Server shutdown complete.")


app = FastAPI(title="BurpAI Pro v2.1 Server", version=SERVER_VERSION, lifespan=lifespan)

# Strict CORS (§3.2): hanya izinkan localhost & origin null
app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_CORS_ORIGINS,
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type", "X-API-Key", TOKEN_HEADER, "X-BurpAI-Correlation"],
)


def _resolve_correlation_id(header_value: Optional[str]) -> str:
    clean = (header_value or "").strip()
    return clean[:64] if clean else str(uuid.uuid4())


def _json_response(
    status_code: int,
    content: dict,
    correlation_id: str,
) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content=content,
        headers={"X-BurpAI-Correlation": correlation_id},
    )


def _check_auth_and_schema(
    provided_token: Optional[str],
    schema_version: int,
    correlation_id: str,
) -> Optional[JSONResponse]:
    allowed, reason = verify_server_token(provided_token)
    if not allowed:
        logger.warning("correlation=%s | outcome=auth_rejected | reason=%s", correlation_id, reason)
        return _json_response(
            401,
            {"status": "error", "error": reason, "result": "", "correlation": correlation_id},
            correlation_id,
        )

    if schema_version > SUPPORTED_SCHEMA_VERSION:
        msg = (
            f"schema_version {schema_version} tidak didukung "
            f"(server mendukung <= {SUPPORTED_SCHEMA_VERSION}). Update Python server."
        )
        logger.warning("correlation=%s | outcome=schema_mismatch | requested=%d", correlation_id, schema_version)
        return _json_response(
            426,
            {
                "status": "error",
                "error": msg,
                "supported_schema_version": SUPPORTED_SCHEMA_VERSION,
                "result": "",
                "correlation": correlation_id,
            },
            correlation_id,
        )
    return None


async def _get_http_client(request: Optional[Request]) -> tuple[httpx.AsyncClient, bool]:
    if request is not None and hasattr(request.app.state, "http_client"):
        return request.app.state.http_client, False
    return httpx.AsyncClient(timeout=httpx.Timeout(float(REQUEST_TIMEOUT), connect=5.0)), True


async def _handle_ai_request(
    request: Optional[Request],
    req: AnalyzeReq,
    task_instruction: str,
    header_api_key: Optional[str],
    header_server_token: Optional[str],
    header_correlation: Optional[str],
    max_chars: int = MAX_CONTEXT_CHARS,
    force_disable_thinking: bool = False,
    max_tokens: int = 4096,
):
    correlation_id = _resolve_correlation_id(header_correlation)
    fp_short = (req.fingerprint or "-")[:8]

    guard_resp = _check_auth_and_schema(header_server_token, req.schema_version, correlation_id)
    if guard_resp is not None:
        return guard_resp

    # Circuit Breaker check (§3.4)
    if not circuit_breaker.allow_request():
        retry_after = circuit_breaker.retry_after_seconds
        logger.warning(
            "correlation=%s | fp=%s | outcome=breaker_open | retry_after=%ds",
            correlation_id, fp_short, retry_after,
        )
        return _json_response(
            503,
            {
                "status": "error",
                "reason": "breaker_open",
                "breaker": "open",
                "retry_after_s": retry_after,
                "error": f"Circuit breaker OPEN setelah gagal beruntun. Coba lagi dalam {retry_after} detik.",
                "result": "",
                "correlation": correlation_id,
            },
            correlation_id,
        )

    # Daily Token Budget check (§3.6)
    if token_budget.is_exhausted():
        logger.warning(
            "correlation=%s | fp=%s | outcome=budget_exhausted | used=%d | cap=%d",
            correlation_id, fp_short, token_budget.tokens_used, token_budget.daily_cap,
        )
        return _json_response(
            429,
            {
                "status": "error",
                "reason": "budget_exhausted",
                "daily_tokens_used": token_budget.tokens_used,
                "daily_token_cap": token_budget.daily_cap,
                "error": f"Batas anggaran token harian tercapai ({token_budget.tokens_used}/{token_budget.daily_cap}).",
                "result": "",
                "correlation": correlation_id,
            },
            correlation_id,
        )

    try:
        mode, model, base_url, api_key = resolve_config(
            req.mode, req.model, req.base_url, header_api_key
        )
    except ValueError as exc:
        return _json_response(
            400,
            {"status": "error", "error": str(exc), "result": "", "correlation": correlation_id},
            correlation_id,
        )

    safe_context = sanitize_http_text(req.context)[:max_chars]
    if not safe_context.strip():
        return _json_response(
            400,
            {"status": "error", "error": "Context request/response kosong.", "result": "", "correlation": correlation_id},
            correlation_id,
        )

    if force_disable_thinking:
        effective_thinking = False
    elif req.enable_thinking is not None:
        effective_thinking = bool(req.enable_thinking)
    else:
        effective_thinking = DEFAULT_NVIDIA_THINKING if mode == "NVIDIA_NIM" else False

    safe_history: list[ContextTurn] = []
    for turn in (req.history_context or [])[:2]:
        safe_history.append(
            ContextTurn(
                method=turn.method[:16],
                url=turn.url[:2048],
                status_code=turn.status_code,
                request_summary=sanitize_http_text(turn.request_summary)[:4096],
                response_summary=sanitize_http_text(turn.response_summary)[:4096],
                cookie_flags=[f[:256] for f in turn.cookie_flags[:10]],
            )
        )

    safe_param_hints = sanitize_http_text(req.parameter_hints or "")[:2000]

    started = time.perf_counter()
    http_client, should_close = await _get_http_client(request)
    try:
        user_text = build_safe_user_prompt(
            task_instruction,
            safe_context,
            history_turns=safe_history,
            parameter_hints=safe_param_hints,
        )
        async with _server_concurrency:
            ai_out = await call_ai_structured(
                user_text=user_text,
                mode=mode,
                model=model,
                base_url=base_url,
                api_key=api_key,
                http_client=http_client,
                enable_thinking=effective_thinking,
                max_tokens=max_tokens,
            )

        # Support both 3-tuple (analysis, reasoning, tokens) and legacy 2-tuple mocks
        if len(ai_out) == 3:
            analysis, reasoning, tokens_used = ai_out
        else:
            analysis, reasoning = ai_out
            tokens_used = max(1, (len(user_text) + len(analysis.evidence)) // 4)

        circuit_breaker.record_success()
        token_budget.record_usage(tokens_used)
        elapsed_ms = int((time.perf_counter() - started) * 1000)

        logger.info(
            "correlation=%s | fp=%s | provider=%s | model=%s | ctx_turns=%d | thinking=%s | risk=%s | conf=%d%% | tokens=%d | latency_ms=%d | outcome=ok",
            correlation_id, fp_short, mode, model, len(safe_history), effective_thinking,
            analysis.risk, analysis.confidence, tokens_used, elapsed_ms,
        )
        return _json_response(
            200,
            {
                "status": "ok",
                "schema_version": SUPPORTED_SCHEMA_VERSION,
                "prompt_version": PROMPT_VERSION,
                "correlation": correlation_id,
                "mode": mode,
                "model": model,
                "context_turns_used": len(safe_history),
                "thinking": effective_thinking,
                "latency_ms": elapsed_ms,
                "tokens_used": tokens_used,
                "risk": analysis.risk,
                "confidence": analysis.confidence,
                "vuln": analysis.vuln,
                "analysis": analysis.model_dump(),
                "reasoning": reasoning[:MAX_REASONING_PREVIEW_CHARS] if reasoning else "",
                "result": format_analysis(analysis, reasoning=reasoning),
            },
            correlation_id,
        )
    except ValueError as exc:
        logger.warning("correlation=%s | fp=%s | outcome=config_error | error=%s", correlation_id, fp_short, exc)
        return _json_response(
            400,
            {"status": "error", "error": str(exc), "result": "", "correlation": correlation_id},
            correlation_id,
        )
    except ProviderError as exc:
        circuit_breaker.record_failure()
        elapsed_ms = int((time.perf_counter() - started) * 1000)
        http_status = 429 if exc.status == 429 else 502
        logger.error(
            "correlation=%s | fp=%s | provider=%s | latency_ms=%d | outcome=provider_error | status=%s | breaker=%s",
            correlation_id, fp_short, mode, elapsed_ms, exc.status, circuit_breaker.state,
        )
        return _json_response(
            http_status,
            {
                "status": "error",
                "error": exc.message,
                "breaker": circuit_breaker.state,
                "result": "",
                "correlation": correlation_id,
            },
            correlation_id,
        )
    except Exception as exc:
        circuit_breaker.record_failure()
        elapsed_ms = int((time.perf_counter() - started) * 1000)
        logger.error(
            "correlation=%s | fp=%s | provider=%s | latency_ms=%d | outcome=unexpected_error | error=%s",
            correlation_id, fp_short, mode, elapsed_ms, type(exc).__name__,
        )
        return _json_response(
            502,
            {"status": "error", "error": str(exc), "result": "", "correlation": correlation_id},
            correlation_id,
        )
    finally:
        if should_close:
            await http_client.aclose()


@app.post("/analyze")
async def analyze(
    request: Request,
    req: AnalyzeReq,
    x_api_key: Optional[str] = Header(default=None, alias="X-API-Key"),
    x_burpai_token: Optional[str] = Header(default=None, alias=TOKEN_HEADER),
    x_correlation: Optional[str] = Header(default=None, alias="X-BurpAI-Correlation"),
):
    instruction = f"ANALISIS KEAMANAN PASIF:\nTugas: {req.prompt}"
    return await _handle_ai_request(
        request, req, instruction, x_api_key, x_burpai_token, x_correlation, max_tokens=4096
    )


@app.post("/autoscan")
async def autoscan(
    request: Request,
    req: AnalyzeReq,
    x_api_key: Optional[str] = Header(default=None, alias="X-API-Key"),
    x_burpai_token: Optional[str] = Header(default=None, alias=TOKEN_HEADER),
    x_correlation: Optional[str] = Header(default=None, alias="X-BurpAI-Correlation"),
):
    instruction = (
        "QUICK PASSIVE SCAN (ringkas, fokus temuan nyata saja; isi risk='CLEAN' jika aman):"
    )
    return await _handle_ai_request(
        request,
        req,
        instruction,
        x_api_key,
        x_burpai_token,
        x_correlation,
        max_chars=6000,
        force_disable_thinking=True,
        max_tokens=1024,
    )


@app.post("/remediation")
async def remediation(
    request: Request,
    req: AnalyzeReq,
    x_api_key: Optional[str] = Header(default=None, alias="X-API-Key"),
    x_burpai_token: Optional[str] = Header(default=None, alias=TOKEN_HEADER),
    x_correlation: Optional[str] = Header(default=None, alias="X-BurpAI-Correlation"),
):
    instruction = (
        "BERIKAN CHECKLIST HARDENING & REMEDIATION:\n"
        "Analisis konfigurasi, header keamanan, autentikasi, dan validasi input pada HTTP traffic ini. "
        "Berikan saran perbaikan kode/konfigurasi konkret dan langkah verifikasi aman (tanpa payload eksploitasi)."
    )
    return await _handle_ai_request(
        request, req, instruction, x_api_key, x_burpai_token, x_correlation, max_tokens=4096
    )


@app.post("/test-connection")
async def test_connection(
    request: Request,
    req: TestConnectionReq,
    x_api_key: Optional[str] = Header(default=None, alias="X-API-Key"),
    x_burpai_token: Optional[str] = Header(default=None, alias=TOKEN_HEADER),
    x_correlation: Optional[str] = Header(default=None, alias="X-BurpAI-Correlation"),
):
    correlation_id = _resolve_correlation_id(x_correlation)
    guard_resp = _check_auth_and_schema(x_burpai_token, req.schema_version, correlation_id)
    if guard_resp is not None:
        return guard_resp

    started = time.perf_counter()
    try:
        mode, model, base_url, api_key = resolve_config(
            req.mode, req.model, req.base_url, x_api_key
        )
    except ValueError as exc:
        return _json_response(400, {"status": "error", "message": str(exc)}, correlation_id)

    http_client, should_close = await _get_http_client(request)
    try:
        if mode == "OLLAMA":
            r = await http_client.get(f"{base_url}/api/tags", timeout=5.0)
            r.raise_for_status()
            models = [m.get("name", "") for m in r.json().get("models", [])]
            has_model = any(model == m or m.startswith(f"{model}:") for m in models)
            latency_ms = int((time.perf_counter() - started) * 1000)
            msg = (
                f"Ollama terhubung & model '{model}' tersedia."
                if has_model
                else f"Ollama terhubung, tetapi model '{model}' belum terpasang (jalankan: ollama pull {model})."
            )
            return _json_response(
                200,
                {
                    "status": "ok" if has_model else "warning",
                    "schema_version": SUPPORTED_SCHEMA_VERSION,
                    "mode": mode,
                    "model": model,
                    "latency_ms": latency_ms,
                    "breaker": circuit_breaker.state,
                    "message": msg,
                },
                correlation_id,
            )

        if mode == "NVIDIA_NIM" and not api_key:
            return _json_response(
                400,
                {
                    "status": "error",
                    "mode": mode,
                    "model": model,
                    "message": "NVIDIA_API_KEY kosong. Set di python/.env atau isi di Settings Tab.",
                },
                correlation_id,
            )

        if mode == "OPENAI" and not api_key:
            return _json_response(
                400,
                {
                    "status": "error",
                    "mode": mode,
                    "model": model,
                    "message": "OPENAI_API_KEY kosong. Set di python/.env atau isi di Settings Tab.",
                },
                correlation_id,
            )

        if mode == "OPENAI_COMPATIBLE" and not api_key and not is_local_url(base_url):
            return _json_response(
                400,
                {
                    "status": "error",
                    "mode": mode,
                    "model": model,
                    "message": "CUSTOM_API_KEY kosong untuk endpoint remote. Set di python/.env atau Settings Tab.",
                },
                correlation_id,
            )

        headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}
        r = await http_client.get(f"{base_url}/models", headers=headers, timeout=10.0)
        latency_ms = int((time.perf_counter() - started) * 1000)

        if r.status_code == 200:
            key_info = f" ({mask_secret(api_key)})" if api_key else " (local no-auth)"
            status_val = "ok"
            msg = f"Server & provider {mode} terhubung{key_info}."
            if mode == "NVIDIA_NIM":
                try:
                    ids = {item.get("id", "") for item in r.json().get("data", []) if isinstance(item, dict)}
                    if ids and model not in ids:
                        status_val = "warning"
                        msg = (
                            f"NVIDIA NIM terhubung{key_info}, tetapi model '{model}' tidak muncul di daftar /models "
                            "(cek ejaan model di build.nvidia.com)."
                        )
                    else:
                        msg = f"NVIDIA NIM terhubung{key_info} & model '{model}' siap digunakan."
                except Exception:
                    pass
            return _json_response(
                200,
                {
                    "status": status_val,
                    "schema_version": SUPPORTED_SCHEMA_VERSION,
                    "mode": mode,
                    "model": model,
                    "latency_ms": latency_ms,
                    "breaker": circuit_breaker.state,
                    "message": msg,
                },
                correlation_id,
            )
        return _json_response(
            401 if r.status_code in (401, 403) else 502,
            {
                "status": "error",
                "mode": mode,
                "model": model,
                "latency_ms": latency_ms,
                "message": f"Provider {mode} menolak koneksi (HTTP {r.status_code}). Cek Base URL & API Key.",
            },
            correlation_id,
        )
    except Exception as exc:
        return _json_response(
            503 if mode == "OLLAMA" else 502,
            {
                "status": "error",
                "mode": mode,
                "model": model,
                "message": f"Gagal terhubung ke {mode} ({base_url}): {exc}",
            },
            correlation_id,
        )
    finally:
        if should_close:
            await http_client.aclose()


@app.get("/health")
async def health():
    """Health & contract capability discovery endpoint (exempt from X-BurpAI-Token)."""
    default_model_map = {
        "NVIDIA_NIM": DEFAULT_NVIDIA_MODEL,
        "OLLAMA": DEFAULT_OLLAMA_MODEL,
        "OPENAI_COMPATIBLE": DEFAULT_CUSTOM_MODEL,
    }
    return {
        "status": "ok",
        "version": SERVER_VERSION,
        "schema_version": SUPPORTED_SCHEMA_VERSION,
        "prompt_version": PROMPT_VERSION,
        "capabilities": SERVER_CAPABILITIES,
        "breaker": circuit_breaker.state,
        "breaker_retry_after_s": circuit_breaker.retry_after_seconds,
        "auth_required": bool(resolve_server_token()),
        "daily_tokens_used": token_budget.tokens_used,
        "daily_token_cap": token_budget.daily_cap,
        "stack": "fastapi-async+httpx+pydantic-v2",
        "default_mode": DEFAULT_MODE,
        "default_model": default_model_map.get(DEFAULT_MODE, DEFAULT_OPENAI_MODEL),
        "env_openai_key_configured": bool(os.getenv("OPENAI_API_KEY", "").strip()),
        "env_nvidia_key_configured": bool(os.getenv("NVIDIA_API_KEY", "").strip()),
        "env_custom_key_configured": bool(os.getenv("CUSTOM_API_KEY", "").strip()),
    }


__all__ = [
    "app",
    "circuit_breaker",
    "token_budget",
    "AnalyzeReq",
    "TestConnectionReq",
    "SecurityAnalysis",
    "RiskLevel",
    "SYSTEM_PROMPT",
    "PROMPT_INJECTION_GUARD",
    "SUPPORTED_SCHEMA_VERSION",
    "SERVER_CAPABILITIES",
    "mask_secret",
    "sanitize_http_text",
    "resolve_config",
    "validate_http_url",
    "is_local_url",
    "wrap_untrusted",
    "build_safe_user_prompt",
    "format_analysis",
    "parse_analysis_strict",
    "parse_analysis_fallback",
    "call_ai_structured",
]


if __name__ == "__main__":
    import uvicorn

    host = os.getenv("BURPAI_HOST", "127.0.0.1")
    port = int(os.getenv("BURPAI_PORT", "5000"))
    uvicorn.run(app, host=host, port=port)
