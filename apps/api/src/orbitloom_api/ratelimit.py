"""Small in-process sliding-window rate limiter.

Requests arrive through `tailscale serve`, so every client appears as 127.0.0.1;
limits are therefore per endpoint, not per client. Good enough for a single-user
tailnet: it bounds guessing of enrolment codes and login attempts.
"""

from __future__ import annotations

import threading
from collections import deque
from collections.abc import Callable
from datetime import UTC, datetime, timedelta


def _utcnow() -> datetime:
    return datetime.now(UTC)


class RateLimiter:
    def __init__(
        self, *, limit: int, window: timedelta, clock: Callable[[], datetime] = _utcnow
    ) -> None:
        if limit <= 0 or window <= timedelta(0):
            raise ValueError("limit and window must be positive")
        self._limit = limit
        self._window = window
        self._clock = clock
        self._hits: deque[datetime] = deque()
        self._lock = threading.Lock()

    def allow(self) -> bool:
        now = self._clock()
        with self._lock:
            while self._hits and now - self._hits[0] >= self._window:
                self._hits.popleft()
            if len(self._hits) >= self._limit:
                return False
            self._hits.append(now)
            return True
