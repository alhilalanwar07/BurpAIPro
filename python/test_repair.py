"""Tests for 1x JSON repair pass and safe Info/Parse-error fallback (§3.5 v2.1.1)."""
from __future__ import annotations

import asyncio
from unittest.mock import patch

import httpx

from app import providers
from app.schemas import SecurityAnalysis


def test_broken_json_is_repaired_on_single_repair_pass():
    calls = []

    async def fake_raw_call(**kwargs):
        calls.append(kwargs)
        if len(calls) == 1:
            # Panggilan pertama menghasilkan JSON rusak (kurung hilang)
            return None, '{"risk":"High","confidence":88,"vuln":"IDOR"', "initial thought", 200
        # Repair pass berhasil menghasilkan SecurityAnalysis valid
        repaired = SecurityAnalysis(
            risk="High",
            confidence=88,
            vuln="IDOR",
            evidence="Order ID predictable",
            remediation="Enforce ownership check",
            verification="Test cross-account 403",
        )
        return repaired, repaired.model_dump_json(), "", 90

    async def run():
        async with httpx.AsyncClient() as hc:
            with patch.object(providers, "_raw_provider_call", side_effect=fake_raw_call):
                return await providers.call_ai_structured(
                    user_text="Audit HTTP",
                    mode="NVIDIA_NIM",
                    model="nvidia/nemotron-3-ultra-550b-a55b",
                    base_url="https://integrate.api.nvidia.com/v1",
                    api_key="nvapi-test",
                    http_client=hc,
                    enable_thinking=True,
                    max_tokens=4096,
                )

    analysis, reasoning, tokens = asyncio.run(run())
    assert len(calls) == 2
    assert calls[1]["enable_thinking"] is False, "Repair pass wajib mematikan enable_thinking"
    assert calls[1]["max_tokens"] == 1024, "Repair pass wajib membatasi max_tokens=1024"
    assert "<<<BROKEN_JSON:" in calls[1]["user_text"]
    assert analysis.risk == "High" and analysis.vuln == "IDOR"
    assert reasoning == "initial thought"
    assert tokens == 290  # 200 + 90 repair tokens


def test_totally_corrupted_json_falls_back_to_info_parse_error_without_exception():
    async def always_garbage(**kwargs):
        return None, "NOT JSON AT ALL %%% GARBAGE OUTPUT", "", 50

    async def run():
        async with httpx.AsyncClient() as hc:
            with patch.object(providers, "_raw_provider_call", side_effect=always_garbage):
                return await providers.call_ai_structured(
                    user_text="Audit HTTP",
                    mode="OLLAMA",
                    model="qwen3",
                    base_url="http://127.0.0.1:11434",
                    api_key="",
                    http_client=hc,
                )

    analysis, trace, tokens = asyncio.run(run())
    assert analysis.risk == "Info"
    assert analysis.confidence == 0
    assert analysis.vuln == "Parse error"
    assert "NOT JSON AT ALL" in trace
    assert tokens == 100  # 50 + 50 repair attempt
