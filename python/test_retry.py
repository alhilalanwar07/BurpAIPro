"""Tests for smart retry (429/5xx/timeout + Retry-After), circuit breaker, and daily token budget (§3.4 & §3.6)."""
from __future__ import annotations

import asyncio

import pytest

from app.resilience import CircuitBreaker, DailyTokenBudget, ProviderError, with_retry


def test_retry_500_twice_raises_provider_error():
    calls = {"n": 0}
    sleeps = []

    async def fake_sleep(sec: float):
        sleeps.append(sec)

    async def always_500():
        calls["n"] += 1
        raise ProviderError("Server error", status=500)

    with pytest.raises(ProviderError) as exc_info:
        asyncio.run(with_retry(always_500, attempts=2, base_ms=250, sleep_fn=fake_sleep))

    assert exc_info.value.status == 500
    assert calls["n"] == 2
    assert len(sleeps) == 1
    assert 0.25 <= sleeps[0] <= 0.40


def test_400_is_not_retried():
    calls = {"n": 0}

    async def bad_request():
        calls["n"] += 1
        raise ProviderError("Bad request", status=400)

    with pytest.raises(ProviderError):
        asyncio.run(with_retry(bad_request, attempts=3))

    assert calls["n"] == 1


def test_retry_after_header_is_respected():
    calls = {"n": 0}
    sleeps = []

    async def fake_sleep(sec: float):
        sleeps.append(sec)

    async def rate_limited_once():
        calls["n"] += 1
        if calls["n"] == 1:
            raise ProviderError("Too many requests", status=429, retry_after=2.0)
        return "OK"

    res = asyncio.run(with_retry(rate_limited_once, attempts=2, base_ms=100, sleep_fn=fake_sleep))
    assert res == "OK"
    assert calls["n"] == 2
    assert sleeps[0] >= 2.0


def test_circuit_breaker_opens_after_five_failures_and_recovers():
    now = {"t": 100.0}
    breaker = CircuitBreaker(failure_threshold=5, recovery_seconds=60.0, clock=lambda: now["t"])

    for _ in range(4):
        breaker.record_failure()
        assert breaker.state == "closed"
        assert breaker.allow_request() is True

    breaker.record_failure()
    assert breaker.state == "open"
    assert breaker.allow_request() is False
    assert breaker.retry_after_seconds == 60

    now["t"] += 61.0
    assert breaker.state == "half_open"
    assert breaker.allow_request() is True

    breaker.record_success()
    assert breaker.state == "closed"


def test_daily_token_budget_enforces_cap_and_rolls_over_daily():
    day = {"d": "2026-12-09"}
    budget = DailyTokenBudget(daily_cap=1000, date_fn=lambda: day["d"])
    assert budget.is_exhausted() is False

    budget.record_usage(600)
    assert budget.is_exhausted() is False
    budget.record_usage(450)
    assert budget.is_exhausted() is True

    # Rollover hari berikutnya -> reset 0
    day["d"] = "2026-12-10"
    assert budget.is_exhausted() is False
    assert budget.tokens_used == 0
