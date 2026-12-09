"""Tests for Feature #6: Context-Aware Passive Analyze (history_context + nonce wrapping + sanitization)."""
from __future__ import annotations

import asyncio
import json
from unittest.mock import patch

import pydantic
import pytest

import server
from app.schemas import AnalyzeReq, ContextTurn, SecurityAnalysis


def test_context_aware_flow_wraps_history_inside_nonce_and_masks_secrets(monkeypatch):
    monkeypatch.delenv("BURPAI_SERVER_TOKEN", raising=False)
    server.circuit_breaker.reset()
    server.token_budget.reset()

    captured = {}

    async def fake_provider(**kwargs):
        captured["user_text"] = kwargs["user_text"]
        return (
            SecurityAnalysis(
                risk="Medium",
                confidence=84,
                vuln="Weak Cookie Flags",
                evidence="Login step issued session_id without Secure flag before /api/profile request.",
                remediation="Add Secure and HttpOnly flags to session_id on /login response.",
                verification="Inspect Set-Cookie on POST /login.",
            ),
            "",
            210,
        )

    req = AnalyzeReq(
        schema_version=2,
        prompt="Analisis keamanan pasif",
        context="GET /api/profile HTTP/1.1\r\nHost: lab.local\r\nCookie: sid=cur_secret_val\r\n\r\n",
        mode="NVIDIA_NIM",
        history_context=[
            ContextTurn(
                method="GET",
                url="https://lab.local/login",
                status_code=200,
                request_summary="GET /login HTTP/1.1\r\nHost: lab.local",
                response_summary="HTTP/1.1 200 OK\r\n\r\n<form>login</form>",
                cookie_flags=[],
            ),
            ContextTurn(
                method="POST",
                url="https://lab.local/login",
                status_code=302,
                request_summary='POST /login HTTP/1.1\r\n\r\n{"password":"LeakedHistoryPassword!"}',
                response_summary="HTTP/1.1 302 Found\r\nLocation: /api/profile",
                cookie_flags=["session_id=[REDACTED] (flags: HttpOnly, SameSite=Lax; missing: Secure)"],
            ),
        ],
    )

    with patch.object(server, "call_ai_structured", side_effect=fake_provider):
        resp = asyncio.run(server.analyze(None, req, "nvapi-k", None, "corr-ctx-1"))

    assert resp.status_code == 200
    body = resp.content if hasattr(resp, "content") else json.loads(resp.body)
    assert body["context_turns_used"] == 2

    prompt = captured["user_text"]
    assert "SESSION FLOW CONTEXT (2 request/response sebelumnya" in prompt
    assert "[Step -2] GET https://lab.local/login -> HTTP 200" in prompt
    assert "[Step -1] POST https://lab.local/login -> HTTP 302" in prompt
    assert "session_id=[REDACTED] (flags: HttpOnly, SameSite=Lax; missing: Secure)" in prompt
    assert "LeakedHistoryPassword!" not in prompt
    assert "cur_secret_val" not in prompt

    # Pastikan SELURUH history_context + current target berada DI DALAM delimiter nonce yang sama
    start_pos = prompt.index("<<<HTTP_DATA:")
    end_pos = prompt.index("<<<END:HTTP_DATA:")
    assert start_pos < prompt.index("[Step -2]") < prompt.index("=== CURRENT HTTP TARGET ===") < end_pos


def test_history_context_caps_at_max_three_turns_in_pydantic():
    too_many = [ContextTurn(method="GET", url=f"https://lab.local/{i}", status_code=200) for i in range(4)]
    with pytest.raises(pydantic.ValidationError):
        AnalyzeReq(context="GET / HTTP/1.1", history_context=too_many)
