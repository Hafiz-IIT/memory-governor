from __future__ import annotations

from dataclasses import dataclass
import math

from memory_governor import MemoryGovernor, MemoryRecord


@dataclass(frozen=True)
class RetentionPolicy:
    allowed_provenances: frozenset[str] | None = None
    allowed_sensitivities: tuple[str, ...] = ("normal",)
    max_age_seconds: float | None = None

    def __post_init__(self) -> None:
        if self.allowed_provenances is not None:
            if not isinstance(self.allowed_provenances, frozenset) or any(
                not isinstance(value, str) or not value.strip()
                for value in self.allowed_provenances
            ):
                raise ValueError("allowed_provenances must be a frozenset of non-empty strings")
        if not isinstance(self.allowed_sensitivities, tuple) or any(
            not isinstance(value, str) or not value.strip()
            for value in self.allowed_sensitivities
        ):
            raise ValueError("allowed_sensitivities must be a tuple of non-empty strings")
        if self.max_age_seconds is not None:
            if (
                isinstance(self.max_age_seconds, bool)
                or not isinstance(self.max_age_seconds, (int, float))
                or not math.isfinite(self.max_age_seconds)
                or self.max_age_seconds < 0
            ):
                raise ValueError("max_age_seconds must be a finite non-negative number")

    def allows(self, record: MemoryRecord, *, now: float) -> bool:
        if isinstance(now, bool) or not isinstance(now, (int, float)) or not math.isfinite(now):
            raise ValueError("now must be a finite number")
        if self.allowed_provenances is not None and record.provenance not in self.allowed_provenances:
            return False
        if record.sensitivity not in self.allowed_sensitivities:
            return False
        if self.max_age_seconds is not None:
            age = now - record.created_at
            if age < 0 or age > self.max_age_seconds:
                return False
        return record.valid


def governed_retrieve(
    governor: MemoryGovernor,
    *,
    scope: str,
    policy: RetentionPolicy,
    now: float,
) -> list[MemoryRecord]:
    records = governor.retrieve(
        scope=scope,
        allowed_sensitivities=policy.allowed_sensitivities,
        now=now,
    )
    return [record for record in records if policy.allows(record, now=now)]
