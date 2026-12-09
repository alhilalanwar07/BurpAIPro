"""Async LLM provider adapters with smart retry, circuit breaker hooks, token accounting, and 1x JSON repair pass."""
from __future__ import annotations

import logging
from typing import Optional

import httpx

from .config import MAX_ATTEMPTS, REQUEST_TIMEOUT, THINKING_TIMEOUT, is_local_url
from .prompts import (
    REPAIR_SYSTEM_PROMPT,
    SYSTEM_PROMPT,
    build_repair_prompt,
    make_parse_error_fallback,
    parse_analysis_strict,
    strip_thinking_blocks,
)
from .resilience import ProviderError, parse_retry_after, with_retry
from .schemas import SecurityAnalysis

logger = logging.getLogger("burpai")


def _classify_exception(exc: Exception) -> ProviderError:
    """Translate httpx / OpenAI SDK exceptions into ProviderError for retry & breaker decisions."""
    if isinstance(exc, ProviderError):
        return exc

    if isinstance(exc, httpx.TimeoutException):
        return ProviderError(f"Timeout menghubungi provider: {exc}", is_timeout=True)

    if isinstance(exc, httpx.HTTPStatusError):
        status = exc.response.status_code if exc.response is not None else None
        retry_after = (
            parse_retry_after(exc.response.headers.get("Retry-After"))
            if exc.response is not None
            else None
        )
        return ProviderError(f"HTTP {status} dari provider", status=status, retry_after=retry_after)

    if isinstance(exc, httpx.RequestError):
        return ProviderError(f"Koneksi provider gagal: {exc}", is_timeout=True)

    # OpenAI SDK exceptions expose status_code & response.headers
    status_code = getattr(exc, "status_code", None)
    resp = getattr(exc, "response", None)
    retry_after = None
    if resp is not None and hasattr(resp, "headers"):
        retry_after = parse_retry_after(resp.headers.get("Retry-After"))
    is_timeout = "timeout" in type(exc).__name__.lower() or "connection" in type(exc).__name__.lower()
    return ProviderError(str(exc), status=status_code, is_timeout=is_timeout, retry_after=retry_after)


def _estimate_tokens(text_in: str, text_out: str, usage_obj: object = None) -> int:
    total = getattr(usage_obj, "total_tokens", None) if usage_obj is not None else None
    if isinstance(total, int) and total > 0:
        return total
    return max(1, (len(text_in) + len(text_out)) // 4)


async def _raw_provider_call(
    *,
    system_prompt: str,
    user_text: str,
    mode: str,
    model: str,
    base_url: str,
    api_key: str,
    http_client: httpx.AsyncClient,
    enable_thinking: bool,
    max_tokens: int,
    structured: bool = True,
) -> tuple[Optional[SecurityAnalysis], str, str, int]:
    """Execute one provider call -> (parsed_or_none, raw_content, reasoning_text, tokens_used)."""
    try:
        if mode == "OLLAMA":
            payload: dict = {
                "model": model,
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_text},
                ],
                "stream": False,
            }
            if structured:
                payload["format"] = SecurityAnalysis.model_json_schema()
            resp = await http_client.post(f"{base_url}/api/chat", json=payload)
            resp.raise_for_status()
            data = resp.json()
            raw_content = data.get("message", {}).get("content", "") or ""
            tokens = int(data.get("prompt_eval_count", 0)) + int(data.get("eval_count", 0))
            if tokens <= 0:
                tokens = _estimate_tokens(user_text, raw_content)
            return parse_analysis_strict(raw_content), raw_content, "", tokens

        if mode == "NVIDIA_NIM":
            if not api_key:
                raise ValueError(
                    "NVIDIA_API_KEY belum diset. Isi di python/.env atau di Settings Tab BurpAI Pro."
                )
            from openai import AsyncOpenAI

            call_timeout = float(THINKING_TIMEOUT if enable_thinking else REQUEST_TIMEOUT)
            async with AsyncOpenAI(
                base_url=base_url,
                api_key=api_key,
                timeout=call_timeout,
                max_retries=0,
            ) as client:
                completion = await client.chat.completions.create(
                    model=model,
                    messages=[
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": user_text},
                    ],
                    temperature=0.6 if enable_thinking else 0.2,
                    top_p=0.95,
                    max_tokens=max_tokens,
                    extra_body={"chat_template_kwargs": {"enable_thinking": enable_thinking}},
                )
                msg = completion.choices[0].message
                reasoning_text = getattr(msg, "reasoning_content", None) or ""
                content_text = msg.content or ""
                cleaned_content, inline_think = strip_thinking_blocks(content_text)
                if inline_think and not reasoning_text:
                    reasoning_text = inline_think
                tokens = _estimate_tokens(user_text, content_text + reasoning_text, getattr(completion, "usage", None))
                return parse_analysis_strict(cleaned_content), cleaned_content, reasoning_text, tokens

        if mode == "OPENAI":
            if not api_key:
                raise ValueError(
                    "OPENAI_API_KEY belum diset. Isi di python/.env atau di Settings Tab BurpAI Pro."
                )
            from openai import AsyncOpenAI

            async with AsyncOpenAI(
                api_key=api_key,
                timeout=float(REQUEST_TIMEOUT),
                max_retries=0,
            ) as client:
                if structured:
                    response = await client.responses.parse(
                        model=model,
                        instructions=system_prompt,
                        input=user_text,
                        text_format=SecurityAnalysis,
                    )
                    raw_out = getattr(response, "output_text", "") or ""
                    tokens = _estimate_tokens(user_text, raw_out, getattr(response, "usage", None))
                    parsed = response.output_parsed or parse_analysis_strict(raw_out)
                    return parsed, raw_out, "", tokens
                response = await client.responses.create(
                    model=model,
                    instructions=system_prompt,
                    input=user_text,
                )
                raw_out = getattr(response, "output_text", "") or ""
                tokens = _estimate_tokens(user_text, raw_out, getattr(response, "usage", None))
                return parse_analysis_strict(raw_out), raw_out, "", tokens

        # Mode OPENAI_COMPATIBLE
        effective_key = api_key
        if not effective_key:
            if is_local_url(base_url):
                effective_key = "local-no-key"
            else:
                raise ValueError(
                    "CUSTOM_API_KEY kosong untuk endpoint remote. Isi di python/.env atau Settings Tab."
                )

        from openai import AsyncOpenAI

        async with AsyncOpenAI(
            base_url=base_url,
            api_key=effective_key,
            timeout=float(REQUEST_TIMEOUT),
            max_retries=0,
        ) as client:
            if structured:
                try:
                    completion = await client.chat.completions.parse(
                        model=model,
                        messages=[
                            {"role": "system", "content": system_prompt},
                            {"role": "user", "content": user_text},
                        ],
                        response_format=SecurityAnalysis,
                    )
                    msg = completion.choices[0].message
                    raw_out = msg.content or ""
                    tokens = _estimate_tokens(user_text, raw_out, getattr(completion, "usage", None))
                    parsed = msg.parsed or parse_analysis_strict(raw_out)
                    return parsed, raw_out, "", tokens
                except Exception as parse_exc:
                    err = _classify_exception(parse_exc)
                    if err.status in (401, 403, 429) or err.is_timeout:
                        raise err
                    logger.info("Fallback ke plain chat.completions (%s): %s", model, type(parse_exc).__name__)

            completion = await client.chat.completions.create(
                model=model,
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_text},
                ],
                max_tokens=max_tokens,
            )
            msg = completion.choices[0].message
            raw_out = msg.content or ""
            reasoning_text = getattr(msg, "reasoning_content", None) or ""
            cleaned, inline_think = strip_thinking_blocks(raw_out)
            if inline_think and not reasoning_text:
                reasoning_text = inline_think
            tokens = _estimate_tokens(user_text, raw_out, getattr(completion, "usage", None))
            return parse_analysis_strict(cleaned), cleaned, reasoning_text, tokens

    except ValueError:
        raise
    except Exception as exc:
        raise _classify_exception(exc) from exc


async def call_ai_structured(
    user_text: str,
    mode: str,
    model: str,
    base_url: str,
    api_key: str,
    http_client: httpx.AsyncClient,
    enable_thinking: bool = False,
    max_tokens: int = 4096,
) -> tuple[SecurityAnalysis, str, int]:
    """
    Execute provider call with smart retry (§3.4) + 1x JSON repair pass (§3.5).
    Returns: (SecurityAnalysis, reasoning_text, total_tokens_used).
    """
    parsed, raw_content, reasoning, tokens = await with_retry(
        lambda: _raw_provider_call(
            system_prompt=SYSTEM_PROMPT,
            user_text=user_text,
            mode=mode,
            model=model,
            base_url=base_url,
            api_key=api_key,
            http_client=http_client,
            enable_thinking=enable_thinking,
            max_tokens=max_tokens,
            structured=True,
        ),
        attempts=MAX_ATTEMPTS,
    )

    if parsed is not None:
        return parsed, reasoning, tokens

    # 1x JSON Repair Pass (§3.5): paksa enable_thinking=False, max_tokens=1024, hanya kirim JSON rusak
    logger.warning("Structured output gagal divalidasi (%s/%s) — menjalankan 1x JSON repair pass.", mode, model)
    try:
        repair_prompt = build_repair_prompt(raw_content)
        repaired, _, _, repair_tokens = await _raw_provider_call(
            system_prompt=REPAIR_SYSTEM_PROMPT,
            user_text=repair_prompt,
            mode=mode,
            model=model,
            base_url=base_url,
            api_key=api_key,
            http_client=http_client,
            enable_thinking=False,
            max_tokens=1024,
            structured=False,
        )
        tokens += repair_tokens
        if repaired is not None:
            return repaired, reasoning, tokens
    except Exception as repair_exc:
        logger.warning("JSON repair pass gagal: %s", repair_exc)

    fallback_analysis, raw_trace = make_parse_error_fallback(raw_content)
    combined_trace = (reasoning + "\n\n[RAW OUTPUT]\n" + raw_trace).strip() if reasoning else raw_trace
    return fallback_analysis, combined_trace, tokens
