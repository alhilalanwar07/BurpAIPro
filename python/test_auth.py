"""Tests for X-BurpAI-Token authentication, local token file sync, and /health exemption (§3.2 v2.1.1)."""
from __future__ import annotations

import asyncio

import server
from app.auth import ALLOWED_CORS_ORIGINS, reset_dev_warning_state, resolve_server_token, verify_server_token
from app.schemas import AnalyzeReq


def test_verify_server_token_missing_wrong_and_valid():
    ok, reason = verify_server_token(None, expected_token="secret-32-byte-token")
    assert ok is False and "wajib" in reason.lower()

    ok, reason = verify_server_token("wrong-token", expected_token="secret-32-byte-token")
    assert ok is False and "tidak valid" in reason.lower()

    ok, reason = verify_server_token("secret-32-byte-token", expected_token="secret-32-byte-token")
    assert ok is True and reason == "ok"


def test_verify_server_token_dev_mode_and_file_fallback(tmp_path, monkeypatch):
    monkeypatch.delenv("BURPAI_SERVER_TOKEN", raising=False)
    reset_dev_warning_state()

    missing_file = tmp_path / "nonexistent.token"
    ok, reason = verify_server_token(None, token_file=missing_file)
    assert ok is True and reason == "dev_mode"

    token_file = tmp_path / "server.token"
    token_file.write_text("file-synced-token-abc123", encoding="utf-8")
    assert resolve_server_token(token_file) == "file-synced-token-abc123"
    ok, _ = verify_server_token("file-synced-token-abc123", token_file=token_file)
    assert ok is True


def test_endpoints_return_401_without_or_wrong_token_while_health_is_200(monkeypatch):
    monkeypatch.setenv("BURPAI_SERVER_TOKEN", "expected-local-token-xyz")
    server.circuit_breaker.reset()

    req = AnalyzeReq(schema_version=2, context="GET / HTTP/1.1\r\nHost: lab.local\r\n\r\n")

    # Tanpa token -> 401
    r_missing = asyncio.run(server.analyze(None, req, "nvapi-k", None, "corr-auth-1"))
    assert r_missing.status_code == 401

    # Token salah -> 401
    r_wrong = asyncio.run(server.analyze(None, req, "nvapi-k", "bad-token", "corr-auth-2"))
    assert r_wrong.status_code == 401

    # /health tetap 200 (dikecualikan dari token) dan melaporkan auth_required=True
    h = asyncio.run(server.health())
    assert h["status"] == "ok"
    assert h["auth_required"] is True
    assert "http://127.0.0.1" in ALLOWED_CORS_ORIGINS
    assert "null" in ALLOWED_CORS_ORIGINS
    assert "*" not in ALLOWED_CORS_ORIGINS
