"""Automated unit tests for BurpAI Pro v2 Async FastAPI Server (+ NVIDIA NIM)."""
from __future__ import annotations

from unittest.mock import AsyncMock, patch

import httpx
import pytest

import server


def test_mask_secret_variants():
    assert server.mask_secret("") == ""
    assert server.mask_secret("abc") == "***[MASKED]"
    assert server.mask_secret("nvapi-1234567890abcdef") == "nva***ef[MASKED]"


def test_sanitize_http_text_preserves_crlf_and_masks_all_secrets():
    raw = (
        "POST /api/login HTTP/1.1\r\n"
        "Host: lab.local\r\n"
        "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9\r\n"
        "Cookie: PHPSESSID=secret_session_value_99\r\n"
        "X-API-Key: nvapi-live-secret-key-88\r\n"
        "\r\n"
        '{"username":"hilal","password":"SuperSecretPassword!","token":"tok_abc12345"}\n'
        "user=hilal&password=FormSecret99&api_key=ak_hidden_77"
    )
    sanitized = server.sanitize_http_text(raw)

    assert "\r\nAuthorization: Bea***J9[MASKED]\r\n" in sanitized
    assert "\r\nCookie: PHP***99[MASKED]\r\n" in sanitized
    assert "\r\nX-API-Key: nva***88[MASKED]\r\n" in sanitized
    assert "SuperSecretPassword!" not in sanitized
    assert "tok_abc12345" not in sanitized
    assert "FormSecret99" not in sanitized
    assert "ak_hidden_77" not in sanitized
    assert '"username":"hilal"' in sanitized


def test_resolve_config_providers_including_nvidia_nim(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "sk-env-test-12345")
    monkeypatch.setenv("NVIDIA_API_KEY", "nvapi-env-test-67890")

    mode, model, base_url, api_key = server.resolve_config("NVIDIA_NIM", None, None, None)
    assert mode == "NVIDIA_NIM"
    assert model == "nvidia/nemotron-3-ultra-550b-a55b"
    assert base_url == "https://integrate.api.nvidia.com/v1"
    assert api_key == "nvapi-env-test-67890"

    mode, model, base_url, api_key = server.resolve_config("OPENAI", None, None, None)
    assert mode == "OPENAI"
    assert model == server.DEFAULT_OPENAI_MODEL
    assert api_key == "sk-env-test-12345"

    mode, model, base_url, api_key = server.resolve_config("OLLAMA", "qwen3-coder", None, "ignored")
    assert (mode, model, api_key) == ("OLLAMA", "qwen3-coder", "")

    mode, model, base_url, api_key = server.resolve_config(
        "OPENAI_COMPATIBLE",
        "gemini-2.5-flash",
        "https://generativelanguage.googleapis.com/v1beta/openai/",
        "header-key-999",
    )
    assert mode == "OPENAI_COMPATIBLE"
    assert base_url == "https://generativelanguage.googleapis.com/v1beta/openai"

    with pytest.raises(ValueError):
        server.resolve_config("OPENAI_COMPATIBLE", "m", "ftp://invalid.local", "k")


def test_format_analysis_includes_optional_nvidia_reasoning():
    analysis = server.SecurityAnalysis(
        risk="Medium",
        confidence=85,
        vuln="Missing Security Headers",
        evidence="No CSP header",
        remediation="Add strict CSP header",
        verification="Verify response headers in Burp",
    )
    with_trace = server.format_analysis(analysis, reasoning="Checked response headers step by step.")
    assert "- RISK: Medium" in with_trace
    assert "--- NVIDIA THINKING TRACE ---" in with_trace
    assert "Checked response headers step by step." in with_trace


@pytest.mark.asyncio
async def test_health_endpoint_does_not_leak_nvidia_or_openai_keys(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "sk-super-secret-value-9999")
    monkeypatch.setenv("NVIDIA_API_KEY", "nvapi-super-secret-8888")
    transport = httpx.ASGITransport(app=server.app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.get("/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert body["env_openai_key_configured"] is True
    assert body["env_nvidia_key_configured"] is True
    assert "sk-super-secret-value-9999" not in resp.text
    assert "nvapi-super-secret-8888" not in resp.text


@pytest.mark.asyncio
async def test_analyze_and_autoscan_nvidia_thinking_behavior():
    calls = []

    async def fake_call_ai(**kwargs):
        calls.append(kwargs)
        return (
            server.SecurityAnalysis(
                risk="Low",
                confidence=78,
                vuln="Weak Cookie Flags",
                evidence="Set-Cookie missing HttpOnly",
                remediation="Set HttpOnly, Secure, SameSite=Lax.",
                verification="Inspect Set-Cookie header.",
            ),
            "Analyzed cookie flags carefully." if kwargs["enable_thinking"] else "",
        )

    transport = httpx.ASGITransport(app=server.app)
    with patch.object(server, "call_ai_structured", new=AsyncMock(side_effect=fake_call_ai)):
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            # 1. Manual /analyze dengan enable_thinking=True
            r1 = await client.post(
                "/analyze",
                json={
                    "prompt": "Audit response",
                    "context": "HTTP/1.1 200 OK\r\nSet-Cookie: sid=myVerySecretCookie99\r\n\r\nok",
                    "mode": "NVIDIA_NIM",
                    "model": "nvidia/nemotron-3-ultra-550b-a55b",
                    "enable_thinking": True,
                },
                headers={"X-API-Key": "nvapi-header-key-123456"},
            )
            # 2. /autoscan harus tetap mematikan thinking meskipun dikirim True
            r2 = await client.post(
                "/autoscan",
                json={
                    "prompt": "Quick scan",
                    "context": "GET /api/profile HTTP/1.1\r\nHost: lab.local\r\n\r\n",
                    "mode": "NVIDIA_NIM",
                    "model": "nvidia/nemotron-3-ultra-550b-a55b",
                    "enable_thinking": True,
                },
                headers={"X-API-Key": "nvapi-header-key-123456"},
            )

    assert r1.status_code == 200
    assert r1.json()["thinking"] is True
    assert "NVIDIA THINKING TRACE" in r1.json()["result"]
    assert "myVerySecretCookie99" not in calls[0]["user_text"]

    assert r2.status_code == 200
    assert r2.json()["thinking"] is False
    assert calls[1]["enable_thinking"] is False
    assert calls[1]["max_tokens"] == 1024


@pytest.mark.asyncio
async def test_connection_rejects_empty_nvidia_key(monkeypatch):
    monkeypatch.delenv("NVIDIA_API_KEY", raising=False)
    transport = httpx.ASGITransport(app=server.app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.post(
            "/test-connection",
            json={"mode": "NVIDIA_NIM", "model": "nvidia/nemotron-3-ultra-550b-a55b"},
        )
    assert resp.status_code == 400
    assert resp.json()["status"] == "error"
