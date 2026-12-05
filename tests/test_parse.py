from __future__ import annotations

import json
from datetime import UTC, datetime

import pytest

from win_evtx_lite.parse import (
    ParseError,
    load_paths,
    parse_json,
    parse_text,
    parse_time,
    parse_xml,
    resolve_sids,
)
from win_evtx_lite.synth import to_jsonl, to_xml

NS = "http://schemas.microsoft.com/win/2004/08/events/event"

ONE = f"""<Event xmlns="{NS}"><System><Provider Name="Microsoft-Windows-Security-Auditing"/>
<EventID>4625</EventID><TimeCreated SystemTime="2026-03-02T10:00:01.1234567Z"/>
<EventRecordID>500</EventRecordID><Channel>Security</Channel>
<Computer>WS-0142.corp.example</Computer><Security/></System>
<EventData><Data Name="TargetUserName">alice.ng</Data><Data Name="IpAddress">203.0.113.5</Data>
<Data Name="LogonType">3</Data></EventData></Event>"""


def test_wevtutil_fragment_without_root():
    events = parse_xml(ONE + "\n" + ONE.replace("<EventRecordID>500", "<EventRecordID>501"))
    assert [e.record_id for e in events] == [500, 501]
    e = events[0]
    assert e.event_id == 4625 and e.channel == "Security"
    assert e.computer == "WS-0142.corp.example"
    assert e.get("targetusername") == "alice.ng"
    assert e.ip == "203.0.113.5"


def test_seven_digit_fraction_and_utc():
    e = parse_xml(ONE)[0]
    assert e.time == datetime(2026, 3, 2, 10, 0, 1, 123456, tzinfo=UTC)


def test_event_viewer_save_as_xml_with_root_and_decl():
    text = f'<?xml version="1.0" encoding="utf-8"?>\n<Events>{ONE}</Events>'
    assert len(parse_xml(text)) == 1


def test_bom_and_bytes_input():
    assert len(parse_xml(("﻿" + ONE).encode("utf-8"))) == 1


def test_userdata_log_cleared():
    xml = f"""<Event xmlns="{NS}"><System><Provider Name="Microsoft-Windows-Eventlog"/>
    <EventID>1102</EventID><TimeCreated SystemTime="2026-03-02T10:00:00Z"/>
    <EventRecordID>9</EventRecordID><Channel>Security</Channel><Computer>DC01</Computer>
    </System><UserData><LogFileCleared xmlns="http://manifests.microsoft.com/win/2004/08/windows/eventlog">
    <SubjectUserName>carol.kim</SubjectUserName></LogFileCleared></UserData></Event>"""
    e = parse_xml(xml)[0]
    assert e.event_id == 1102 and e.user == "carol.kim"


def test_unnamed_data_and_security_userid():
    xml = f"""<Event xmlns="{NS}"><System><Provider Name="P"/><EventID>7</EventID>
    <TimeCreated SystemTime="2026-03-02T10:00:00Z"/><Computer>H</Computer>
    <Security UserID="S-1-5-21-1-2-3-1001"/></System>
    <EventData><Data>first</Data><Data>second</Data></EventData></Event>"""
    e = parse_xml(xml)[0]
    assert e.get("Data0") == "first" and e.get("Data1") == "second"
    assert e.get("UserID") == "S-1-5-21-1-2-3-1001"


@pytest.mark.parametrize("payload", [
    '<!DOCTYPE foo [<!ENTITY x "y">]><Event/>',
    '<!ENTITY x SYSTEM "file:///nowhere">',
    "<!doctype lol>",
    "<! DOCTYPE spaced>",
])
def test_dtd_and_entity_refused(payload):
    with pytest.raises(ParseError, match="DOCTYPE or ENTITY"):
        parse_xml(payload + ONE)


def test_dtd_refused_in_bytes_and_via_dispatch():
    with pytest.raises(ParseError):
        parse_text(b'<?xml version="1.0"?><!DOCTYPE x><Events/>')


def test_malformed_xml_raises_parse_error():
    with pytest.raises(ParseError, match="malformed"):
        parse_xml("<Event><System>")


def test_event_without_eventid_raises():
    with pytest.raises(ParseError):
        parse_xml(f'<Event xmlns="{NS}"><System><Computer>H</Computer></System></Event>')


def test_json_lines_with_eventdata():
    lines = [
        {"TimeCreated": "2026-03-02T10:00:00Z", "Id": 4624, "LogName": "Security",
         "ProviderName": "Microsoft-Windows-Security-Auditing", "MachineName": "SRV",
         "RecordId": 7, "EventData": {"TargetUserName": "bob", "LogonType": 10}},
        {"@timestamp": "2026-03-02T10:00:05+00:00", "EventID": "4625", "Channel": "Security",
         "Computer": "SRV", "TargetUserName": "bob", "IpAddress": "203.0.113.9"},
    ]
    events = parse_json("\n".join(json.dumps(x) for x in lines) + "\n\n")
    assert [e.event_id for e in events] == [4624, 4625]
    assert events[0].get("LogonType") == "10" and events[0].record_id == 7
    assert events[1].get("IpAddress") == "203.0.113.9" and events[1].computer == "SRV"


def test_json_array_get_winevent_properties_positional():
    obj = [{"Id": 4672, "TimeCreated": "/Date(1772445600000)/", "LogName": "Security",
            "MachineName": "DC01", "RecordId": 3,
            "Properties": [{"Value": "S-1-5-21-1"}, {"Value": "dave"}, {"Value": "CORP"},
                           {"Value": "0x1"}, {"Value": "SeDebugPrivilege"}]}]
    e = parse_json(json.dumps(obj))[0]
    assert e.get("SubjectUserName") == "dave"
    assert e.get("PrivilegeList") == "SeDebugPrivilege"
    assert e.time.year == 2026


def test_json_unknown_event_properties_fall_back_to_dataN():
    obj = {"Id": 9999, "TimeCreated": 1772445600, "Properties": ["a", "b"]}
    e = parse_json(json.dumps(obj))[0]
    assert e.get("Data0") == "a" and e.get("Data1") == "b"


def test_json_missing_id_raises():
    with pytest.raises(ParseError):
        parse_json('{"TimeCreated": "2026-03-02T10:00:00Z"}')


def test_json_malformed_line_reports_line():
    with pytest.raises(ParseError, match=":2:"):
        parse_json('{"Id": 1, "TimeCreated": 0}\n{oops')


@pytest.mark.parametrize("value,expected", [
    ("2026-03-02T10:00:00Z", datetime(2026, 3, 2, 10, tzinfo=UTC)),
    ("2026-03-02 10:00:00", datetime(2026, 3, 2, 10, tzinfo=UTC)),
    ("2026-03-02T12:00:00+02:00", datetime(2026, 3, 2, 10, tzinfo=UTC)),
    (1772445600, datetime(2026, 3, 2, 10, tzinfo=UTC)),
    (1772445600000, datetime(2026, 3, 2, 10, tzinfo=UTC)),
    ("/Date(1772445600000)/", datetime(2026, 3, 2, 10, tzinfo=UTC)),
    ({"DateTime": "2026-03-02T10:00:00Z"}, datetime(2026, 3, 2, 10, tzinfo=UTC)),
])
def test_parse_time_variants(value, expected):
    assert parse_time(value) == expected


def test_parse_time_rejects_garbage():
    with pytest.raises(ParseError):
        parse_time("yesterday-ish")


def test_parse_text_rejects_non_event_data():
    with pytest.raises(ParseError, match="not XML or JSON"):
        parse_text("hello world")


def test_roundtrip_xml_and_jsonl_preserve_fields(dataset):
    sample = dataset.events[:60]
    for text in (to_xml(sample), to_jsonl(sample)):
        back = parse_text(text)
        assert len(back) == len(sample)
        for a, b in zip(sample, back, strict=True):
            assert (a.event_id, a.computer, a.record_id, a.time) == \
                   (b.event_id, b.computer, b.record_id, b.time)
            for k, v in a.data.items():
                if k != "UserName":
                    assert b.get(k) == v


def test_load_paths_directory_and_evtx_refused(tmp_path, dataset):
    (tmp_path / "a.xml").write_text(to_xml(dataset.events[:10]), encoding="utf-8")
    (tmp_path / "b.jsonl").write_text(to_jsonl(dataset.events[10:20]), encoding="utf-8")
    (tmp_path / "notes.txt").write_text("ignored", encoding="utf-8")
    events = load_paths([tmp_path])
    assert len(events) == 20
    assert events == sorted(events, key=lambda e: (e.time, e.computer, e.record_id))
    bad = tmp_path / "x.evtx"
    bad.write_bytes(b"ElfFile\x00")
    with pytest.raises(ParseError, match="evtx"):
        load_paths([bad])


def test_resolve_sids_gives_4104_a_username(dataset):
    events = parse_text(to_xml(dataset.events))
    mapping = resolve_sids(events)
    assert mapping
    ps = [e for e in events if e.event_id == 4104]
    assert ps and all(e.get("UserName") for e in ps)
