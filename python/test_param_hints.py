"""Tests for Feature #7: parameter_hints enrichment inside nonce delimiters."""
from __future__ import annotations

import asyncio
import json
from unittest.mock import patch

import server
from app.schemas import AnalyzeReq, SecurityAnalysis


def test_parameter_hints_are_included_inside_nonce_delimiters(monkeypatch):
    monkeypatch.delenv("BURPAI_SERVER_TOKEN", raising=False)
    server.circuit_breaker.reset()
    server.token_budget.reset()

    captured = {}

    async def fake_ai(**kwargs):
        captured["user_text"] = kwargs["user_text"]
        return (
            SecurityAnalysis(
                risk="High",
                confidence=86,
                vuln="IDOR / BOLA Indicator",
                evidence="Numeric order_id parameter flagged by static profiler & HTTP context.",
                remediation="Enforce server-side ownership validation & parameterized query.",
                verification="Test cross-account access returns 403.",
            ),
            "",
            180,
        )

    req = AnalyzeReq(
        schema_version=2,
        prompt="Analisis keamanan pasif",
        context="GET /api/orders/101?q=test HTTP/1.1\r\nHost: lab.local\r\n\r\n",
        mode="NVIDIA_NIM",
        parameter_hints="- [PATH] param='orders/{id:num}' (type=NUM) -> BURPAI-IDOR (CWE-639 / WSTG-ATHZ-04)",
    )

    with patch.object(server, "call_ai_structured", side_effect=fake_ai):
        resp = asyncio.run(server.analyze(None, req, "nvapi-k", None, "corr-param-1"))

    assert resp.status_code == 200
    body = resp.content if hasattr(resp, "content") else json.loads(resp.body)
    assert body["risk"] == "High"

    prompt = captured["user_text"]
    assert "STATIC PARAMETER RISK PROFILE" in prompt
    assert "BURPAI-IDOR (CWE-639" in prompt
    start_pos = prompt.index("<<<HTTP_DATA:")
    end_pos = prompt.index("<<<END:HTTP_DATA:")
    assert start_pos < prompt.index("=== STATIC PARAMETER RISK PROFILE") < prompt.index("BURPAI-IDOR (CWE-639") < end_pos
