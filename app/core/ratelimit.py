"""Tiny in-memory sliding-window limiter (single-process; fits the free tier)."""

import threading
import time
from collections import deque


class RateLimiter:
    def __init__(self, max_requests: int, window_seconds: int = 60, max_keys: int = 10_000) -> None:
        self.max_requests = max_requests
        self.window = window_seconds
        self.max_keys = max_keys
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        with self._lock:
            if len(self._hits) >= self.max_keys and key not in self._hits:
                self._prune(now)
                if len(self._hits) >= self.max_keys:
                    self._hits.clear()  # bound memory under key-flooding
            bucket = self._hits.setdefault(key, deque())
            while bucket and now - bucket[0] >= self.window:
                bucket.popleft()
            if len(bucket) >= self.max_requests:
                return False
            bucket.append(now)
            return True

    def _prune(self, now: float) -> None:
        for k in [k for k, b in self._hits.items() if not b or now - b[-1] >= self.window]:
            del self._hits[k]
