"""proton_wait_for_message: poll for a message that arrived after a given instant."""

from __future__ import annotations

from datetime import UTC, date, datetime, timedelta, timezone
from typing import Any

import pytest

from comlink.bridge.parsing import UNTRUSTED_SUMMARY_BANNER
from comlink.errors import ComlinkError
from comlink.server import (
    WAIT_MIN_POLL_SECONDS,
    WAIT_POLL_SECONDS,
    create_server,
    wait_for_message_impl,
)

from ..conftest import make_settings
from .conftest import FakeBridgeState, make_manager

AFTER = datetime(2026, 12, 1, 9, 30, tzinfo=UTC)
AFTER_ISO = AFTER.isoformat()


class FakeTime:
    """Fake clock + sleeper: sleeping advances the clock, nothing really waits."""

    def __init__(self) -> None:
        self.now = 1000.0
        self.sleeps: list[float] = []

    def clock(self) -> float:
        return self.now

    async def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


async def _wait(bridge: FakeBridgeState, fake: FakeTime, **kwargs: Any) -> dict[str, Any]:
    kwargs.setdefault("after", AFTER_ISO)
    return await wait_for_message_impl(make_manager(), sleep=fake.sleep, clock=fake.clock, **kwargs)


def _naive_local(moment: datetime) -> datetime:
    return moment.astimezone().replace(tzinfo=None)


def _arrive(bridge: FakeBridgeState, uid: int, when: datetime, folder: str = "INBOX") -> None:
    bridge.search_uids.setdefault(folder, []).append(uid)
    bridge.internaldates[(folder, uid)] = when


class TestWaiting:
    async def test_matches_immediately(self, bridge: FakeBridgeState) -> None:
        _arrive(bridge, 7, AFTER + timedelta(minutes=1))
        fake = FakeTime()
        result = await _wait(bridge, fake)
        assert result["found"] is True
        assert result["message"]["uid"] == 7
        assert fake.sleeps == []

    async def test_summary_carries_uidvalidity_and_banner(self, bridge: FakeBridgeState) -> None:
        bridge.uidvalidity["INBOX"] = 42
        _arrive(bridge, 7, AFTER + timedelta(minutes=1))
        result = await _wait(bridge, FakeTime())
        assert result["message"]["uidvalidity"] == 42
        assert result["message"]["folder"] == "INBOX"
        assert result["untrusted_content"] == UNTRUSTED_SUMMARY_BANNER

    async def test_matches_after_n_polls(self, bridge: FakeBridgeState) -> None:
        fake = FakeTime()
        original = fake.sleep

        async def arriving_sleep(seconds: float) -> None:
            await original(seconds)
            if len(fake.sleeps) == 3:
                _arrive(bridge, 9, AFTER + timedelta(minutes=1))

        result = await wait_for_message_impl(
            make_manager(), after=AFTER_ISO, sleep=arriving_sleep, clock=fake.clock
        )
        assert result["found"] is True
        assert result["message"]["uid"] == 9
        assert fake.sleeps == [WAIT_POLL_SECONDS] * 3
        assert result["waited_seconds"] == 9.0

    async def test_times_out_with_found_false(self, bridge: FakeBridgeState) -> None:
        fake = FakeTime()
        result = await _wait(bridge, fake, timeout_seconds=10)
        assert result == {"found": False, "waited_seconds": 9.0}
        assert fake.sleeps == [3.0, 3.0, 3.0]

    @pytest.mark.parametrize("timeout", [0, 1, 2, 4, 5.5, 10, 17, 60])
    async def test_polls_never_closer_than_two_seconds(
        self, bridge: FakeBridgeState, timeout: float
    ) -> None:
        fake = FakeTime()
        result = await _wait(bridge, fake, timeout_seconds=timeout)
        assert result["found"] is False
        assert all(s >= WAIT_MIN_POLL_SECONDS for s in fake.sleeps)
        assert result["waited_seconds"] <= timeout

    async def test_summary_fetched_only_for_the_match(self, bridge: FakeBridgeState) -> None:
        _arrive(bridge, 1, AFTER - timedelta(days=1))
        _arrive(bridge, 2, AFTER + timedelta(minutes=1))
        await _wait(bridge, FakeTime())
        assert bridge.fetches == [
            [b"INTERNALDATE"],
            [b"ENVELOPE", b"FLAGS", b"RFC822.SIZE", b"BODYSTRUCTURE"],
        ]

    async def test_naive_internaldate_is_local_time(self, bridge: FakeBridgeState) -> None:
        # imapclient's default (normalise_times) returns naive *local* datetimes.
        _arrive(bridge, 3, _naive_local(AFTER - timedelta(minutes=5)))
        _arrive(bridge, 4, _naive_local(AFTER + timedelta(minutes=5)))
        result = await _wait(bridge, FakeTime())
        assert result["found"] is True
        assert result["message"]["uid"] == 4

    async def test_search_hits_are_capped(self, bridge: FakeBridgeState) -> None:
        for uid in range(1, 401):
            _arrive(bridge, uid, AFTER - timedelta(minutes=1))
        await _wait(bridge, FakeTime(), timeout_seconds=0)
        assert bridge.fetch_uid_counts[0] == 250

    async def test_filters_same_day_message_older_than_after(self, bridge: FakeBridgeState) -> None:
        _arrive(bridge, 3, AFTER - timedelta(minutes=5))
        _arrive(bridge, 4, AFTER)  # not strictly after
        result = await _wait(bridge, FakeTime(), timeout_seconds=3)
        assert result["found"] is False

    async def test_returns_earliest_arrival_after(self, bridge: FakeBridgeState) -> None:
        _arrive(bridge, 5, AFTER + timedelta(minutes=9))
        _arrive(bridge, 6, AFTER + timedelta(minutes=2))
        result = await _wait(bridge, FakeTime())
        assert result["message"]["uid"] == 6

    async def test_after_timezone_is_honoured(self, bridge: FakeBridgeState) -> None:
        # 09:40Z arrival vs an `after` of 10:00+02:00 (= 08:00Z): after it.
        _arrive(bridge, 8, datetime(2026, 12, 1, 9, 40, tzinfo=UTC))
        plus2 = timezone(timedelta(hours=2))
        result = await _wait(
            bridge, FakeTime(), after=datetime(2026, 12, 1, 10, 0, tzinfo=plus2).isoformat()
        )
        assert result["found"] is True

    async def test_search_since_is_day_before_plus_criteria(self, bridge: FakeBridgeState) -> None:
        await _wait(bridge, FakeTime(), timeout_seconds=0, from_="alerts@x.dev", subject="digest")
        assert bridge.searches == [
            ["FROM", "alerts@x.dev", "SUBJECT", "digest", "SINCE", date(2026, 11, 30)]
        ]

    async def test_dropped_connection_reconnects_once(self, bridge: FakeBridgeState) -> None:
        _arrive(bridge, 7, AFTER + timedelta(minutes=1))
        bridge.drop_ops = 1
        result = await _wait(bridge, FakeTime())
        assert result["found"] is True
        assert len(bridge.clients) == 2

    async def test_repeated_failure_does_not_loop(self, bridge: FakeBridgeState) -> None:
        bridge.drop_ops = 100
        fake = FakeTime()
        with pytest.raises(OSError):
            await _wait(bridge, fake)
        assert fake.sleeps == []

    async def test_read_only_and_no_expunge(self, bridge: FakeBridgeState) -> None:
        _arrive(bridge, 7, AFTER + timedelta(minutes=1))
        await _wait(bridge, FakeTime())
        assert bridge.clients[0].selects == [("INBOX", True)]
        assert bridge.expunges == 0
        assert bridge.added_flags == [] and bridge.copies == []


class TestRefusals:
    async def test_naive_datetime(self, bridge: FakeBridgeState) -> None:
        with pytest.raises(ComlinkError, match="no timezone"):
            await _wait(bridge, FakeTime(), after="2026-12-01T09:30:00")

    @pytest.mark.parametrize("bad", ["yesterday", "2026-13-45T00:00:00Z", ""])
    async def test_non_iso(self, bridge: FakeBridgeState, bad: str) -> None:
        with pytest.raises(ComlinkError, match="ISO 8601"):
            await _wait(bridge, FakeTime(), after=bad)

    async def test_year_one_after(self, bridge: FakeBridgeState) -> None:
        with pytest.raises(ComlinkError, match="out of range"):
            await _wait(bridge, FakeTime(), after="0001-01-01T00:00:00+00:00")

    @pytest.mark.parametrize("bad", [61, 3600, -1])
    async def test_timeout_out_of_range(self, bridge: FakeBridgeState, bad: float) -> None:
        with pytest.raises(ComlinkError, match="timeout_seconds"):
            await _wait(bridge, FakeTime(), timeout_seconds=bad)
        assert bridge.clients == []


class TestRegistration:
    async def test_registered_read_only_with_annotation(self) -> None:
        server = create_server(make_settings(read_only=True))
        tools = {t.name: t for t in await server.list_tools()}
        tool = tools["proton_wait_for_message"]
        assert tool.annotations is not None
        assert tool.annotations.read_only_hint is True
