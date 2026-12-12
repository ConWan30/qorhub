"""Deterministic virtual clock for offline tests (pure stdlib)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import threading


def _coerce_utc(value: datetime | str | float | int) -> datetime:
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)
    if isinstance(value, str):
        normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
        parsed = datetime.fromisoformat(normalized)
        if parsed.tzinfo is None:
            return parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(float(value), tz=timezone.utc)
    raise TypeError(f"Unsupported start time type: {type(value).__name__}")


class VirtualClock:
    """Thread-safe deterministic UTC clock for offline test harnesses."""

    DEFAULT_START = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)

    def __init__(self, start: datetime | str | float | int | None = None) -> None:
        self._lock = threading.Lock()
        self._now = self.DEFAULT_START if start is None else _coerce_utc(start)

    def now_utc(self) -> datetime:
        """Return the current virtual UTC datetime."""
        with self._lock:
            return self._now

    def now_iso(self) -> str:
        """Return the current virtual UTC time as an ISO-8601 ``Z`` string."""
        current = self.now_utc()
        if current.microsecond:
            return current.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        return current.strftime("%Y-%m-%dT%H:%M:%SZ")

    def timestamp(self) -> float:
        """Return the current virtual UTC time as a Unix timestamp."""
        return self.now_utc().timestamp()

    def advance(self, seconds: float | int) -> datetime:
        """Advance the virtual clock forward by ``seconds`` and return the new UTC datetime."""
        if seconds < 0:
            raise ValueError(f"seconds must be non-negative, got {seconds}")
        with self._lock:
            self._now = self._now + timedelta(seconds=float(seconds))
            return self._now

    def set_utc(self, value: datetime | str | float | int) -> datetime:
        """Set the virtual clock to an explicit UTC timestamp."""
        coerced = _coerce_utc(value)
        with self._lock:
            self._now = coerced
            return self._now
