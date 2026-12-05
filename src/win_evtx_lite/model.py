"""Normalized event and finding model shared by parsers, detections and reports."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

# Fields that live in the System block rather than EventData. Rule field names map onto these.
SYSTEM_FIELDS = {
    "eventid": "event_id",
    "channel": "channel",
    "provider": "provider",
    "computer": "computer",
    "eventrecordid": "record_id",
    "recordid": "record_id",
}

# Logon-style events where the account of interest is the target, not the subject (the subject is
# usually the machine account or SYSTEM that reported the logon).
TARGET_USER_EVENTS = {4624, 4625, 4634, 4647, 4720, 4722, 4725, 4726}

EMPTY_VALUES = {"", "-", "null", "none", "n/a"}

EVENT_LABELS = {
    104: "System log cleared",
    1102: "Security audit log cleared",
    4104: "PowerShell script block",
    4624: "Logon",
    4625: "Failed logon",
    4634: "Logoff",
    4648: "Explicit credential logon",
    4672: "Special privileges assigned",
    4688: "Process created",
    4697: "Service installed (Security)",
    4698: "Scheduled task created",
    4720: "User account created",
    4722: "User account enabled",
    4728: "Added to global security group",
    4732: "Added to local security group",
    4756: "Added to universal security group",
    7045: "Service installed (System)",
}

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def is_empty(value: Any) -> bool:
    return value is None or str(value).strip().lower() in EMPTY_VALUES


@dataclass(eq=False)
class Event:
    time: datetime
    event_id: int
    channel: str = ""
    provider: str = ""
    computer: str = ""
    record_id: int | None = None
    data: dict[str, str] = field(default_factory=dict)
    source: str = ""

    def __post_init__(self) -> None:
        if self.time.tzinfo is None:
            self.time = self.time.replace(tzinfo=UTC)
        else:
            self.time = self.time.astimezone(UTC)
        self._lower = {k.lower(): k for k in self.data}

    def get(self, name: str, default: str = "") -> str:
        """Look up a System field or EventData field by name, case-insensitively."""
        key = name.lower()
        attr = SYSTEM_FIELDS.get(key)
        if attr:
            value = getattr(self, attr)
            return "" if value is None else str(value)
        real = self._lower.get(key)
        if real is None:
            return default
        return self.data[real]

    def has(self, name: str) -> bool:
        return name.lower() in SYSTEM_FIELDS or name.lower() in self._lower

    @property
    def label(self) -> str:
        base = EVENT_LABELS.get(self.event_id, f"Event {self.event_id}")
        if self.event_id in (4624, 4625) and not is_empty(self.get("LogonType")):
            return f"{base} (type {self.get('LogonType')})"
        return base

    @property
    def user(self) -> str:
        """Best single account name for swimlanes and pivots."""
        order = ["TargetUserName", "SubjectUserName"]
        if self.event_id not in TARGET_USER_EVENTS:
            order.reverse()
        order += ["AccountName", "UserName", "User", "UserID"]
        for name in order:
            value = self.get(name)
            if not is_empty(value):
                return value
        return ""

    @property
    def ip(self) -> str:
        for name in ("IpAddress", "SourceAddress", "ClientAddress", "SourceIp"):
            value = self.get(name)
            if not is_empty(value):
                return value
        return ""

    def values(self) -> list[str]:
        return [self.computer, *self.data.values()]

    def key(self) -> tuple[str, int | None]:
        return (self.computer.lower(), self.record_id)

    def to_dict(self) -> dict[str, Any]:
        return {
            "time": iso(self.time),
            "event_id": self.event_id,
            "channel": self.channel,
            "provider": self.provider,
            "computer": self.computer,
            "record_id": self.record_id,
            "user": self.user,
            "ip": self.ip,
            "label": self.label,
            "data": dict(self.data),
        }


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    attack: str
    explanation: str
    false_positives: list[str]
    events: list[Event]

    @property
    def first(self) -> datetime:
        return min(e.time for e in self.events)

    @property
    def last(self) -> datetime:
        return max(e.time for e in self.events)

    @property
    def hosts(self) -> list[str]:
        return sorted({e.computer for e in self.events if e.computer})

    @property
    def users(self) -> list[str]:
        return sorted({e.user for e in self.events if e.user})

    @property
    def ips(self) -> list[str]:
        return sorted({e.ip for e in self.events if e.ip})

    @property
    def record_ids(self) -> list[int]:
        return sorted({e.record_id for e in self.events if e.record_id is not None})

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "attack": self.attack,
            "explanation": self.explanation,
            "false_positives": list(self.false_positives),
            "first": iso(self.first),
            "last": iso(self.last),
            "hosts": self.hosts,
            "users": self.users,
            "ips": self.ips,
            "event_count": len(self.events),
            "record_ids": self.record_ids,
        }


def iso(dt: datetime) -> str:
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
