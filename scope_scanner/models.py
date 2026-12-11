from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import Any


def utc_now() -> str:
    return datetime.now(UTC).isoformat()


@dataclass(slots=True)
class ModuleResult:
    name: str
    status: str = "running"
    command: list[str] = field(default_factory=list)
    started_at: str = field(default_factory=utc_now)
    duration_seconds: float = 0.0
    return_code: int | None = None
    stdout_file: str | None = None
    stderr_file: str | None = None
    summary: str = ""
    error: str | None = None
    data: Any = None
    discoveries: list[dict[str, Any]] = field(default_factory=list)

    def finish(self, status: str, summary: str = "", error: str | None = None) -> None:
        self.status = status
        self.summary = summary
        self.error = error

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
