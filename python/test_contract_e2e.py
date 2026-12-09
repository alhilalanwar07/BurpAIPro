"""End-to-end Java <-> Python contract round-trip tests (§5 v2.1.1)."""
from __future__ import annotations

import asyncio
import json
from unittest.mock import patch

import server
from app.schemas import AnalyzeReq, SecurityAnalysis


def test_java_contract_round_trip_with_token_correlation_budget_and_breaker(monkeypatch):
    monkeypatch.setenv("BURPAI_SERVER_TOKEN", "java-synced-32byte-token")
    server.circuit_breaker.reset()
    server.token_budget.daily_cap = 500
    server.token_budget.reset()

    # Simulasi payload tepat seperti yang dikirim burp.client.AiHttpClient.sendAnalysis()
    java_payload = {
        "schema_version": 2,
        "prompt": "Analisis keamanan pasif HTTP request ini",
        "context": "GET /api/orders/101 HTTP/1.1\r\nHost: lab.local\r\nAuthorization: Bearer secret_jwt_9999\r\n\r\n",
        "mode": "NVIDIA_NIM",
        "model": "nvidia/nemotron-3-ultra-550b-a55b",
        "base_url": "https://integrate.api.nvidia.com/v1",
        "enable_thinking": True,
        "fingerprint": "abcdef123456",
    }
    req = AnalyzeReq.model_validate(java_payload)

    async def stub_ai(**kwargs):
        assert "secret_jwt_9999" not in kwargs["user_text"]
        return (
            SecurityAnalysis(
                risk="High",
                confidence=87,
                vuln="IDOR / BOLA Indicator",
                evidence="Numeric order ID in URL path",
                remediation="Enforce object ownership validation server-side",
                verification="Verify cross-account access returns 403",
            ),
            "Analyzed path & authorization boundary.",
            350,
        )

    with patch.object(server, "call_ai_structured", side_effect=stub_ai):
        resp = asyncio.run(
            server.analyze(None, req, "nvapi-key-12345", "java-synced-32byte-token", "11111111-2222-3333-4444-555555555555")
        )

    assert resp.status_code == 200
    assert resp.headers.get("X-BurpAI-Correlation") == "11111111-2222-3333-4444-555555555555"
    body = resp.content if hasattr(resp, "content") else json.loads(resp.body)
    assert body["status"] == "ok"
    assert body["schema_version"] == 2
    assert body["risk"] == "High"
    assert body["confidence"] == 87
    assert body["analysis"]["remediation"].startswith("Enforce")
    assert "NVIDIA THINKING TRACE" in body["result"]

    # Budget tersisa 150 -> panggilan ke-2 pakai 350 -> panggilan ke-3 ditolak 429 budget_exhausted
    with patch.object(server, "call_ai_structured", side_effect=stub_ai):
        resp2 = asyncio.run(
            server.analyze(None, req, "nvapi-key-12345", "java-synced-32byte-token", "corr-2")
        )
        assert resp2.status_code == 200

        resp3 = asyncio.run(
            server.analyze(None, req, "nvapi-key-12345", "java-synced-32byte-token", "corr-3")
        )
        assert resp3.status_code == 429
        body3 = resp3.content if hasattr(resp3, "content") else json.loads(resp3.body)
        assert body3["reason"] == "budget_exhausted"

    # Reset cap agar tidak mempengaruhi test lain
    server.token_budget.daily_cap = 0
    server.token_budget.reset()
