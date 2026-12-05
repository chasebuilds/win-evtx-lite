from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from win_evtx_lite.model import Event
from win_evtx_lite.synth import generate

T0 = datetime(2026, 3, 2, 0, 0, tzinfo=UTC)


def ev(eid: int, minutes: float = 0, host: str = "WS-0001.corp.example", channel="Security",
       provider="Microsoft-Windows-Security-Auditing", rec: int | None = None, **data) -> Event:
    return Event(time=T0 + timedelta(minutes=minutes), event_id=eid, channel=channel,
                 provider=provider, computer=host, record_id=rec,
                 data={k: str(v) for k, v in data.items()})


@pytest.fixture(scope="session")
def dataset():
    return generate(7)


@pytest.fixture
def make():
    return ev
