"""Tests for Feature #9: confidence calibration rubric, prompt_version v2.2, and Pydantic score bounds."""
from __future__ import annotations

import asyncio
import pydantic
import pytest

import server
from app.config import PROMPT_VERSION
from app.prompts import CONFIDENCE_CALIBRATION_RUBRIC, SYSTEM_PROMPT
from app.schemas import SecurityAnalysis


def test_prompt_version_bumped_to_v2_2_and_includes_calibration_rubric():
    assert PROMPT_VERSION == "v2.2"
    assert CONFIDENCE_CALIBRATION_RUBRIC in SYSTEM_PROMPT
    assert "90-100" in SYSTEM_PROMPT
    assert "60-89" in SYSTEM_PROMPT
    assert "30-59" in SYSTEM_PROMPT
    assert "0-29" in SYSTEM_PROMPT

    health = asyncio.run(server.health())
    assert health["prompt_version"] == "v2.2"


def test_security_analysis_enforces_confidence_0_to_100_bounds():
    valid = SecurityAnalysis(risk="Medium", confidence=60, vuln="Missing CSP")
    assert valid.confidence == 60

    with pytest.raises(pydantic.ValidationError):
        SecurityAnalysis(risk="High", confidence=101, vuln="Invalid High")

    with pytest.raises(pydantic.ValidationError):
        SecurityAnalysis(risk="High", confidence=-1, vuln="Invalid Negative")
