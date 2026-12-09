"""Pydantic v2 request and structured output schemas with contract versioning (§3.3)."""
from __future__ import annotations

from typing import Literal, Optional

from pydantic import BaseModel, Field

from .config import SUPPORTED_SCHEMA_VERSION

# Defense-in-depth payload cap: 64 KB req + 256 KB resp + separator overhead = 320 KB
MAX_API_CONTEXT_CHARS = 327_680

RiskLevel = Literal["CLEAN", "Info", "Low", "Medium", "High", "Critical"]


class SecurityAnalysis(BaseModel):
    """Structured Output schema (Pydantic v2) untuk hasil analisis keamanan pasif."""

    risk: RiskLevel = Field(default="CLEAN", description="Tingkat risiko pasif")
    confidence: int = Field(default=0, ge=0, le=100, description="Skor keyakinan 0-100%")
    vuln: str = Field(default="None", description="Kategori kelemahan atau None")
    evidence: str = Field(default="", description="Indikasi spesifik pada header/parameter/response")
    remediation: str = Field(default="", description="Rekomendasi perbaikan defensif")
    verification: str = Field(default="", description="Cara verifikasi perbaikan secara aman")


class ContextTurn(BaseModel):
    """Satu langkah sebelumnya (request + response ter-sanitasi) untuk Context-Aware Analyze (#6)."""

    method: str = Field(default="GET", max_length=16)
    url: str = Field(default="", max_length=2_048)
    status_code: int = Field(default=0, ge=0, le=999)
    request_summary: str = Field(default="", max_length=4_500)
    response_summary: str = Field(default="", max_length=4_500)
    cookie_flags: list[str] = Field(default_factory=list, max_length=20)


class AnalyzeReq(BaseModel):
    schema_version: int = Field(default=SUPPORTED_SCHEMA_VERSION, ge=1)
    prompt: str = Field(default="Analisis keamanan pasif HTTP request/response", max_length=2_000)
    context: str = Field(default="", max_length=MAX_API_CONTEXT_CHARS)
    mode: Optional[str] = Field(default=None, max_length=32)
    model: Optional[str] = Field(default=None, max_length=128)
    base_url: Optional[str] = Field(default=None, max_length=512)
    enable_thinking: Optional[bool] = Field(default=None)
    fingerprint: Optional[str] = Field(default=None, max_length=64)
    history_context: list[ContextTurn] = Field(default_factory=list, max_length=3)
    parameter_hints: str = Field(default="", max_length=2_000)


class TestConnectionReq(BaseModel):
    __test__ = False  # Hindari PytestCollectionWarning karena prefix nama "Test"

    schema_version: int = Field(default=SUPPORTED_SCHEMA_VERSION, ge=1)
    mode: Optional[str] = Field(default=None, max_length=32)
    model: Optional[str] = Field(default=None, max_length=128)
    base_url: Optional[str] = Field(default=None, max_length=512)
