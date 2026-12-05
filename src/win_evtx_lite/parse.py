"""Tolerant parsers for exported Windows event data.

Supported inputs:
- Event XML as written by ``wevtutil qe <log> /f:xml`` (a run of <Event> elements with no root) or
  by Event Viewer "Save as XML" (an <Events> root). EventData and UserData are both read.
- JSON: an array or JSON lines, as from ``Get-WinEvent | ConvertTo-Json`` (Id, LogName,
  ProviderName, MachineName, RecordId, TimeCreated, Properties) or flatter exports with common
  field names (EventID, Channel, Computer, EventData, ...).

Binary .evtx parsing is out of scope. The stdlib has no defusedxml, so XML input containing a
DOCTYPE or ENTITY declaration is refused before it reaches the parser.
"""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from .model import Event

MAX_BYTES = 200 * 1024 * 1024


class ParseError(ValueError):
    """Raised when input cannot be read safely."""


_DTD_RE = re.compile(rb"<!\s*(DOCTYPE|ENTITY)", re.IGNORECASE)
_XML_DECL_RE = re.compile(r"^\s*<\?xml[^>]*\?>", re.IGNORECASE)

# Positional EventData names for Get-WinEvent "Properties" arrays, taken from the example
# Event XML on the Microsoft Learn page for each event. Other IDs fall back to Data0, Data1, ...
POSITIONAL_NAMES: dict[int, list[str]] = {
    4624: [
        "SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId",
        "TargetUserSid", "TargetUserName", "TargetDomainName", "TargetLogonId", "LogonType",
        "LogonProcessName", "AuthenticationPackageName", "WorkstationName", "LogonGuid",
        "TransmittedServices", "LmPackageName", "KeyLength", "ProcessId", "ProcessName",
        "IpAddress", "IpPort", "ImpersonationLevel", "RestrictedAdminMode",
        "TargetOutboundUserName", "TargetOutboundDomainName", "VirtualAccount",
        "TargetLinkedLogonId", "ElevatedToken",
    ],
    4625: [
        "SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId",
        "TargetUserSid", "TargetUserName", "TargetDomainName", "Status", "FailureReason",
        "SubStatus", "LogonType", "LogonProcessName", "AuthenticationPackageName",
        "WorkstationName", "TransmittedServices", "LmPackageName", "KeyLength", "ProcessId",
        "ProcessName", "IpAddress", "IpPort",
    ],
    4648: [
        "SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId", "LogonGuid",
        "TargetUserName", "TargetDomainName", "TargetLogonGuid", "TargetServerName",
        "TargetInfo", "ProcessId", "ProcessName", "IpAddress", "IpPort",
    ],
    4672: ["SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId",
           "PrivilegeList"],
    4688: [
        "SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId",
        "NewProcessId", "NewProcessName", "TokenElevationType", "ProcessId", "CommandLine",
        "TargetUserSid", "TargetUserName", "TargetDomainName", "TargetLogonId",
        "ParentProcessName", "MandatoryLabel",
    ],
    4697: [
        "SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId",
        "ServiceName", "ServiceFileName", "ServiceType", "ServiceStartType", "ServiceAccount",
    ],
    4698: ["SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId",
           "TaskName", "TaskContent"],
    4732: [
        "MemberName", "MemberSid", "TargetUserName", "TargetDomainName", "TargetSid",
        "SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId",
        "PrivilegeList",
    ],
}


# ---------------------------------------------------------------- time


def parse_time(value: Any) -> datetime:
    """Parse ISO 8601 (with 7-digit fractions), /Date(ms)/, or epoch seconds/ms into UTC."""
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    if isinstance(value, dict):
        for key in ("DateTime", "value", "SystemTime", "UtcTime"):
            if key in value:
                return parse_time(value[key])
        raise ParseError(f"unrecognised time object: {value!r}")
    if isinstance(value, int | float) and not isinstance(value, bool):
        seconds = value / 1000 if value > 1e11 else value
        return datetime(1970, 1, 1, tzinfo=UTC) + timedelta(seconds=seconds)
    text = str(value).strip()
    m = re.fullmatch(r"/Date\((-?\d+)([+-]\d{4})?\)/", text)
    if m:
        return datetime(1970, 1, 1, tzinfo=UTC) + timedelta(milliseconds=int(m.group(1)))
    if re.fullmatch(r"-?\d+(\.\d+)?", text):
        return parse_time(float(text))
    text = text.replace(" ", "T", 1) if re.match(r"\d{4}-\d\d-\d\d \d", text) else text
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    m = re.match(r"^(.*T\d\d:\d\d:\d\d)\.(\d+)(.*)$", text)
    if m:
        text = f"{m.group(1)}.{m.group(2)[:6].ljust(6, '0')}{m.group(3)}"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ParseError(f"unrecognised time: {value!r}") from exc
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def _int(value: Any) -> int | None:
    if value is None:
        return None
    try:
        return int(str(value).strip(), 0) if str(value).strip().lower().startswith("0x") \
            else int(str(value).strip())
    except ValueError:
        return None


# ---------------------------------------------------------------- XML


def check_xml_safe(raw: bytes | str) -> None:
    data = raw.encode("utf-8", "replace") if isinstance(raw, str) else raw
    if _DTD_RE.search(data):
        raise ParseError("XML with DOCTYPE or ENTITY declarations is refused")


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _child(elem: ET.Element, name: str) -> ET.Element | None:
    for c in elem:
        if _local(c.tag) == name:
            return c
    return None


def _event_from_xml(elem: ET.Element, source: str) -> Event:
    system = _child(elem, "System")
    if system is None:
        raise ParseError("Event element without System block")
    values: dict[str, Any] = {}
    sec_user = ""
    for c in system:
        name = _local(c.tag)
        if name == "Provider":
            values["provider"] = c.get("Name") or c.get("EventSourceName") or ""
        elif name == "TimeCreated":
            values["time"] = c.get("SystemTime") or (c.text or "")
        elif name == "Security":
            sec_user = c.get("UserID") or ""
        elif name in ("EventID", "EventRecordID", "Channel", "Computer"):
            values[name] = (c.text or "").strip()
    if "time" not in values or not values.get("EventID"):
        raise ParseError("Event missing EventID or TimeCreated")
    data: dict[str, str] = {}
    event_data = _child(elem, "EventData")
    if event_data is not None:
        unnamed = 0
        for d in event_data:
            if _local(d.tag) != "Data":
                continue
            key = d.get("Name")
            if not key:
                key = f"Data{unnamed}"
                unnamed += 1
            data[key] = (d.text or "").strip()
    user_data = _child(elem, "UserData")
    if user_data is not None:
        for wrapper in user_data:
            for d in wrapper:
                data[_local(d.tag)] = (d.text or "").strip()
    if sec_user and "UserID" not in data:
        data["UserID"] = sec_user
    return Event(
        time=parse_time(values["time"]),
        event_id=_int(values["EventID"]) or 0,
        channel=values.get("Channel", ""),
        provider=values.get("provider", ""),
        computer=values.get("Computer", ""),
        record_id=_int(values.get("EventRecordID")),
        data=data,
        source=source,
    )


def parse_xml(text: str | bytes, source: str = "") -> list[Event]:
    check_xml_safe(text)
    if isinstance(text, bytes):
        text = text.decode("utf-8-sig", errors="replace")
    body = _XML_DECL_RE.sub("", text.lstrip("\ufeff"), count=1).strip()
    if not body:
        return []
    try:
        root = ET.fromstring(f"<wel-root>{body}</wel-root>")
    except ET.ParseError as exc:
        raise ParseError(f"{source or 'input'}: malformed XML: {exc}") from exc
    events = []
    for elem in root.iter():
        if _local(elem.tag) == "Event" and _child(elem, "System") is not None:
            events.append(_event_from_xml(elem, source))
    return events


# ---------------------------------------------------------------- JSON

_ID_KEYS = ("EventID", "EventId", "Id", "event_id", "eventid", "event.code")
_TIME_KEYS = ("TimeCreated", "SystemTime", "TimeGenerated", "@timestamp", "timestamp", "time",
              "UtcTime", "Date")
_CHANNEL_KEYS = ("Channel", "LogName", "channel", "log_name")
_PROVIDER_KEYS = ("ProviderName", "Provider", "provider", "SourceName", "Source")
_COMPUTER_KEYS = ("Computer", "MachineName", "computer", "Hostname", "hostname", "host")
_RECORD_KEYS = ("EventRecordID", "RecordId", "RecordID", "record_id", "RecordNumber")
_SKIP_KEYS = {"Message", "Properties", "EventData", "Data", "UserData", "System", "Keywords",
              "KeywordsDisplayNames", "LevelDisplayName", "OpcodeDisplayName",
              "TaskDisplayName", "Bookmark", "ContainerLog", "MatchedQueryIds", "Qualifiers",
              "ActivityId", "RelatedActivityId", "ProviderId", "Version", "Level", "Opcode",
              "Task", "ProcessId", "ThreadId", "UserId"}


def _first(obj: dict[str, Any], keys: tuple[str, ...]) -> Any:
    for k in keys:
        if k in obj and obj[k] not in (None, ""):
            return obj[k]
    return None


def _scalar(value: Any) -> str:
    if isinstance(value, dict) and "Value" in value:
        value = value["Value"]
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, list | dict):
        return json.dumps(value, sort_keys=True)
    return str(value)


def _event_from_obj(obj: dict[str, Any], source: str) -> Event:
    if not isinstance(obj, dict):
        raise ParseError("JSON event must be an object")
    system = obj.get("System") if isinstance(obj.get("System"), dict) else {}
    merged = {**obj, **system}
    eid = _int(_scalar(_first(merged, _ID_KEYS)))
    when = _first(merged, _TIME_KEYS)
    if eid is None or when is None:
        raise ParseError("JSON event missing an event id or time field")
    provider = _first(merged, _PROVIDER_KEYS)
    if isinstance(provider, dict):
        provider = provider.get("Name", "")
    data: dict[str, str] = {}
    for block in ("EventData", "Data", "UserData"):
        value = obj.get(block)
        if isinstance(value, dict):
            data.update({k: _scalar(v) for k, v in value.items()})
        elif isinstance(value, list) and block != "UserData":
            for i, item in enumerate(value):
                if isinstance(item, dict) and "Name" in item:
                    data[str(item["Name"])] = _scalar(item.get("Value", item.get("#text")))
                else:
                    data[f"Data{i}"] = _scalar(item)
    props = obj.get("Properties")
    if isinstance(props, list) and not data:
        names = POSITIONAL_NAMES.get(eid, [])
        for i, item in enumerate(props):
            data[names[i] if i < len(names) else f"Data{i}"] = _scalar(item)
    used = set(_ID_KEYS + _TIME_KEYS + _CHANNEL_KEYS + _PROVIDER_KEYS + _COMPUTER_KEYS
               + _RECORD_KEYS)
    for k, v in obj.items():
        if k in used or k in _SKIP_KEYS or isinstance(v, dict | list):
            continue
        data.setdefault(k, _scalar(v))
    return Event(
        time=parse_time(when),
        event_id=eid,
        channel=_scalar(_first(merged, _CHANNEL_KEYS)),
        provider=_scalar(provider),
        computer=_scalar(_first(merged, _COMPUTER_KEYS)),
        record_id=_int(_scalar(_first(merged, _RECORD_KEYS))),
        data=data,
        source=source,
    )


def parse_json(text: str | bytes, source: str = "") -> list[Event]:
    if isinstance(text, bytes):
        text = text.decode("utf-8-sig", errors="replace")
    text = text.lstrip("\ufeff").strip()
    if not text:
        return []
    objs: list[Any]
    if text.startswith("["):
        try:
            objs = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ParseError(f"{source or 'input'}: malformed JSON: {exc}") from exc
    else:
        objs = []
        for n, line in enumerate(text.splitlines(), 1):
            line = line.strip()
            if not line:
                continue
            try:
                objs.append(json.loads(line))
            except json.JSONDecodeError as exc:
                raise ParseError(f"{source or 'input'}:{n}: malformed JSON line: {exc}") from exc
    if isinstance(objs, dict):
        objs = [objs]
    return [_event_from_obj(o, source) for o in objs]


# ---------------------------------------------------------------- dispatch


def parse_text(text: str | bytes, source: str = "") -> list[Event]:
    head = (text[:64] if isinstance(text, str) else text[:64].decode("utf-8", "replace"))
    head = head.lstrip("\ufeff \t\r\n")
    if head.startswith("<"):
        return parse_xml(text, source)
    if head.startswith(("{", "[")):
        return parse_json(text, source)
    raise ParseError(f"{source or 'input'}: not XML or JSON event data")


def load_paths(paths: list[str | Path]) -> list[Event]:
    """Load and merge events from files (or directories of .xml/.json/.jsonl files)."""
    events: list[Event] = []
    files: list[Path] = []
    for p in map(Path, paths):
        if p.is_dir():
            files += sorted(f for f in p.rglob("*") if f.suffix.lower() in
                            (".xml", ".json", ".jsonl", ".ndjson"))
        else:
            files.append(p)
    for f in files:
        if f.suffix.lower() == ".evtx":
            raise ParseError(f"{f}: binary .evtx is not supported; export to XML or JSON first")
        if f.stat().st_size > MAX_BYTES:
            raise ParseError(f"{f}: larger than {MAX_BYTES} bytes")
        events += parse_text(f.read_bytes(), source=str(f))
    return sort_events(events)


def sort_events(events: list[Event]) -> list[Event]:
    return sorted(events, key=lambda e: (e.time, e.computer, e.record_id or 0))


def resolve_sids(events: list[Event]) -> dict[str, str]:
    """Map SIDs to account names seen alongside them, so SID-only events get a readable user."""
    sids: dict[str, str] = {}
    for e in events:
        for prefix in ("Target", "Subject"):
            sid, name = e.get(f"{prefix}UserSid"), e.get(f"{prefix}UserName")
            if sid.startswith("S-1-") and name and name != "-":
                sids.setdefault(sid, name)
    for e in events:
        sid = e.get("UserID")
        if sid in sids and not e.has("UserName"):
            e.data["UserName"] = sids[sid]
            e._lower["username"] = "UserName"
    return sids
