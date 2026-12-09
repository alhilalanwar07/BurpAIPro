"""Tests for contract schema_version negotiation (426 Upgrade Required) and /health capabilities (§3.3)."""
from __future__ import annotations

import asyncio
import json

import server
from app.schemas import AnalyzeReq, TestConnectionReq


def test_schema_version_3_returns_426_upgrade_required(monkeypatch):
    monkeypatch.delenv("BURPAI_SERVER_TOKEN", raising=False)
    server.circuit_breaker.reset()

    req = AnalyzeReq(schema_version=3, context="GET / HTTP/1.1\r\nHost: lab.local\r\n\r\n")
    resp = asyncio.run(server.analyze(None, req, "nvapi-k", None, "corr-ver-1"))
    assert resp.status_code == 426
    body = resp.content if hasattr(resp, "content") else json.loads(resp.body)
    assert body["supported_schema_version"] == 2

    test_req = TestConnectionReq(schema_version=99, mode="OLLAMA")
    resp2 = asyncio.run(server.test_connection(None, test_req, None, None, "corr-ver-2"))
    assert resp2.status_code == 426


def test_health_exposes_schema_version_and_capabilities():
    h = asyncio.run(server.health())
    assert h["status"] == "ok"
    assert h["schema_version"] == 2
    assert "analyze" in h["capabilities"]
    assert "remediation" in h["capabilities"]
    assert "context" in h["capabilities"]
    assert "repair_pass" in h["capabilities"]
    assert "circuit_breaker" in h["capabilities"]
