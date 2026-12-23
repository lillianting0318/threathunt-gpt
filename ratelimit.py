"""
ratelimit.py — call limits for POST /hunt, the only endpoint that spends LLM quota.

Two limits, checked together:
  per key    TH_HUNT_PER_MINUTE  (default 5)    one leaked key cannot flood the service
  all keys   TH_HUNT_PER_DAY     (default 100)  caps LLM use whichever keys are used

State is in memory. That is enough for one container with one uvicorn worker.
With more workers or instances each would count separately, so the counters
would have to move to a shared store such as Redis. A restart resets them.
"""

import math
import os
import threading
import time
from collections import defaultdict, deque
from typing import Callable, Deque, Dict, Optional

MINUTE = 60
DAY = 24 * 60 * 60


class HuntLimiter:
    def __init__(self, per_minute: int, per_day: int,
                 clock: Callable[[], float] = time.monotonic):
        if per_minute < 1 or per_day < 1:
            raise ValueError("hunt limits must be at least 1")
        self.per_minute = per_minute
        self.per_day = per_day
        self._clock = clock
        # /hunt runs in a threadpool, so check-then-record must be atomic.
        self._lock = threading.Lock()
        self._by_key: Dict[Optional[str], Deque[float]] = defaultdict(deque)
        self._all: Deque[float] = deque()

    @classmethod
    def from_env(cls) -> "HuntLimiter":
        return cls(per_minute=int(os.environ.get("TH_HUNT_PER_MINUTE", "5")),
                   per_day=int(os.environ.get("TH_HUNT_PER_DAY", "100")))

    @staticmethod
    def _wait(calls: Deque[float], limit: int, window: int, now: float) -> int:
        """Drop expired calls; return the seconds until a slot frees up, or 0."""
        while calls and now - calls[0] >= window:
            calls.popleft()
        if len(calls) < limit:
            return 0
        return max(1, math.ceil(window - (now - calls[0])))

    def acquire(self, key_name: Optional[str]) -> int:
        """Record one call and return 0, or return the seconds to wait.

        A refused call is not recorded, so retrying early does not extend the wait.
        """
        with self._lock:
            now = self._clock()
            mine = self._by_key[key_name]
            wait = max(self._wait(mine, self.per_minute, MINUTE, now),
                       self._wait(self._all, self.per_day, DAY, now))
            if wait == 0:
                mine.append(now)
                self._all.append(now)
            return wait
