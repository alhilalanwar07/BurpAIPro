"""Smart retry (429/5xx/timeout + jitter + Retry-After), circuit breaker, and daily token budget (§3.4 & §3.6)."""
from __future__ import annotations

import asyncio
import logging
import random
import time
from datetime import datetime, timezone
from typing import Awaitable, Callable, Optional, TypeVar

logger = logging.getLogger("burpai")

T = TypeVar("T")

RETRYABLE_STATUSES = frozenset({429, 500, 502, 503, 504})
MAX_RETRY_AFTER_SECONDS = 30.0


class ProviderError(Exception):
    """Classified upstream provider error for deterministic retry & circuit-breaker decisions."""

    def __init__(
        self,
        message: str,
        *,
        status: Optional[int] = None,
        is_timeout: bool = False,
        retry_after: Optional[float] = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.status = status
        self.is_timeout = is_timeout
        self.retry_after = retry_after

    @property
    def is_retryable(self) -> bool:
        return self.is_timeout or (self.status in RETRYABLE_STATUSES)


def parse_retry_after(header_value: Optional[str]) -> Optional[float]:
    """Parse numeric Retry-After header safely, capped to MAX_RETRY_AFTER_SECONDS."""
    if not header_value:
        return None
    try:
        seconds = float(header_value.strip())
        if seconds < 0:
            return None
        return min(seconds, MAX_RETRY_AFTER_SECONDS)
    except ValueError:
        return None


async def with_retry(
    fn: Callable[[], Awaitable[T]],
    *,
    attempts: int = 2,
    base_ms: int = 250,
    jitter_ms: int = 120,
    sleep_fn: Callable[[float], Awaitable[None]] = asyncio.sleep,
) -> T:
    """Retry only on 429/5xx/timeout with exponential backoff + jitter + Retry-After respect."""
    if attempts < 1:
        attempts = 1

    for i in range(attempts):
        try:
            return await fn()
        except ProviderError as err:
            if not err.is_retryable or i == attempts - 1:
                raise
            delay_ms = base_ms * (2 ** i) + random.uniform(0.0, float(jitter_ms))
            if err.retry_after is not None:
                delay_ms = max(delay_ms, err.retry_after * 1000.0)
            logger.warning(
                "Retryable provider error (attempt %d/%d, status=%s, timeout=%s) — retry in %.0fms",
                i + 1,
                attempts,
                err.status,
                err.is_timeout,
                delay_ms,
            )
            await sleep_fn(delay_ms / 1000.0)

    raise ProviderError("Retry loop berakhir tanpa hasil.")


class CircuitBreaker:
    """Simple 3-state circuit breaker: CLOSED -> OPEN (after N consecutive fails) -> HALF_OPEN after cooldown."""

    def __init__(
        self,
        *,
        failure_threshold: int = 5,
        recovery_seconds: float = 60.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.failure_threshold = max(1, failure_threshold)
        self.recovery_seconds = max(1.0, recovery_seconds)
        self._clock = clock
        self._consecutive_failures = 0
        self._opened_at: Optional[float] = None

    @property
    def state(self) -> str:
        if self._opened_at is None:
            return "closed"
        elapsed = self._clock() - self._opened_at
        if elapsed >= self.recovery_seconds:
            return "half_open"
        return "open"

    @property
    def retry_after_seconds(self) -> int:
        if self._opened_at is None:
            return 0
        remaining = self.recovery_seconds - (self._clock() - self._opened_at)
        return max(0, int(remaining + 0.999))

    def allow_request(self) -> bool:
        return self.state != "open"

    def record_success(self) -> None:
        self._consecutive_failures = 0
        self._opened_at = None

    def record_failure(self) -> None:
        self._consecutive_failures += 1
        if self._consecutive_failures >= self.failure_threshold:
            self._opened_at = self._clock()

    def reset(self) -> None:
        self._consecutive_failures = 0
        self._opened_at = None


class DailyTokenBudget:
    """Tracks daily token consumption (UTC day rollover). cap=0 means unlimited."""

    def __init__(
        self,
        daily_cap: int = 0,
        date_fn: Callable[[], str] = lambda: datetime.now(timezone.utc).strftime("%Y-%m-%d"),
    ) -> None:
        self.daily_cap = max(0, daily_cap)
        self._date_fn = date_fn
        self._current_day = self._date_fn()
        self._tokens_used = 0

    def _rollover_if_needed(self) -> None:
        today = self._date_fn()
        if today != self._current_day:
            self._current_day = today
            self._tokens_used = 0

    def is_exhausted(self) -> bool:
        self._rollover_if_needed()
        return self.daily_cap > 0 and self._tokens_used >= self.daily_cap

    def record_usage(self, tokens: int) -> None:
        self._rollover_if_needed()
        if tokens > 0:
            self._tokens_used += int(tokens)

    @property
    def tokens_used(self) -> int:
        self._rollover_if_needed()
        return self._tokens_used

    def reset(self) -> None:
        self._current_day = self._date_fn()
        self._tokens_used = 0
