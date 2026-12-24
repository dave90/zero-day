"""Host-owned union of blocked child waits for one bound lead turn."""
from __future__ import annotations

import time
from contextlib import contextmanager
from typing import Callable, Iterator


class NativeWaitClock:
    def __init__(self, actor_id: str, turn_id: str, *, monotonic: Callable[[], float] = time.monotonic) -> None:
        self.actor_id = actor_id
        self.turn_id = turn_id
        self._now = monotonic
        self._depth = 0
        self._since = 0.0
        self._total = 0.0

    def credited(self) -> float:
        return self._total + (self._now() - self._since if self._depth else 0.0)

    @contextmanager
    def blocked(self) -> Iterator[None]:
        if self._depth == 0:
            self._since = self._now()
        self._depth += 1
        try:
            yield
        finally:
            self._depth -= 1
            if self._depth == 0:
                self._total += self._now() - self._since
