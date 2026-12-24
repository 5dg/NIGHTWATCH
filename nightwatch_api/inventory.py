from collections import deque
from dataclasses import dataclass
from datetime import UTC, datetime
from threading import Lock
from uuid import uuid4

from nightwatch_api.changes import describe_change


class InventoryFull(Exception):
    pass


@dataclass(frozen=True)
class InventorySnapshot:
    current: list[dict]
    history: list[dict]
    dropped: int


class Inventory:
    def __init__(self, max_assets: int, max_history: int) -> None:
        self.max_assets = max_assets
        self._lock = Lock()
        self._current: dict[str, dict] = {}
        self._history: deque[dict] = deque(maxlen=max_history)
        self._accepted = 0

    def clear(self) -> None:
        with self._lock:
            self._current.clear()
            self._history.clear()
            self._accepted = 0

    def record(self, observation: dict) -> dict:
        hostname = observation["asset"]
        with self._lock:
            previous = self._current.get(hostname)
            if previous is None and len(self._current) >= self.max_assets:
                raise InventoryFull
            record = {
                "id": str(uuid4()),
                **observation,
                "change": describe_change(previous, observation),
                "observed_at": datetime.now(UTC).isoformat(),
            }
            self._current.pop(hostname, None)
            self._current[hostname] = record
            self._history.appendleft(record)
            self._accepted += 1
        return record

    def snapshot(self) -> InventorySnapshot:
        with self._lock:
            return InventorySnapshot(
                current=list(reversed(self._current.values())),
                history=list(self._history),
                dropped=self._accepted - len(self._history),
            )
