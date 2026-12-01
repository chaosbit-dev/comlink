"""proton_tally_messages: counts by sender / domain / list-id in one call."""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path
from typing import Any

import pytest
from imapclient.response_types import Address, Envelope
from mcp import Client

from comlink.accounts import AccountPool
from comlink.bridge.parsing import UNTRUSTED_SUMMARY_BANNER
from comlink.config import password_filename
from comlink.errors import ComlinkError
from comlink.server import (
    MAX_TALLY_MESSAGES,
    create_server,
    tally_messages_fanout_impl,
    tally_messages_impl,
)

from ..conftest import make_settings
from .conftest import FakeBridgeState, make_manager


def envelope(mailbox: str | None, host: str | None, name: str | None = None) -> Envelope:
    sender = (
        [Address(name.encode() if name else None, None, mailbox.encode(), host.encode())]
        if mailbox and host
        else None
    )
    return Envelope(None, b"subject", sender, sender, sender, None, None, None, None, None)


def add(
    bridge: FakeBridgeState, uid: int, sender: str | None, list_id: bytes | None = None
) -> None:
    bridge.search_uids.setdefault("INBOX", []).append(uid)
    if sender is None:
        bridge.envelopes[("INBOX", uid)] = envelope(None, None)
    else:
        mailbox, _, host = sender.partition("@")
        bridge.envelopes[("INBOX", uid)] = envelope(mailbox, host, "Some Name")
    if list_id is not None:
        bridge.list_id_headers[("INBOX", uid)] = list_id


def pairs(result: dict[str, Any]) -> list[tuple[str, int]]:
    return [(g["key"], g["count"]) for g in result["groups"]]


class TestGrouping:
    async def test_sender_merges_case_and_drops_display_name(self, bridge: FakeBridgeState) -> None:
        add(bridge, 1, "News@Example.com")
        add(bridge, 2, "news@example.com")
        add(bridge, 3, "b@example.com")
        add(bridge, 4, None)
        result = await tally_messages_impl(make_manager())
        assert pairs(result) == [("news@example.com", 2), ("(unknown)", 1), ("b@example.com", 1)]
        assert result["untrusted_content"] == UNTRUSTED_SUMMARY_BANNER
        assert result["total_matched"] == result["scanned"] == 4
        assert result["capped"] is False and result["tally_cap"] == 5000
        assert result["folder"] == "INBOX" and result["group_by"] == "sender"
        json.dumps(result)

    async def test_domain(self, bridge: FakeBridgeState) -> None:
        add(bridge, 1, "a@Example.com")
        add(bridge, 2, "b@example.com")
        add(bridge, 3, "c@other.org")
        add(bridge, 4, None)
        result = await tally_messages_impl(make_manager(), group_by="domain")
        assert pairs(result) == [("example.com", 2), ("(unknown)", 1), ("other.org", 1)]

    async def test_list_id_folded_encoded_missing(self, bridge: FakeBridgeState) -> None:
        add(bridge, 1, "a@x.dev", b"List-Id: Dev News <dev.lists.example.com>\r\n\r\n")
        add(bridge, 2, "a@x.dev", b"list-id: Dev News\r\n <dev.lists.example.com>\r\n\r\n")
        add(bridge, 3, "a@x.dev", b"List-Id: bare.value.example\r\n\r\n")
        add(bridge, 4, "a@x.dev", b"List-Id: =?utf-8?q?Caf=C3=A9?= <cafe.example>\r\n\r\n")
        add(bridge, 5, "a@x.dev", b"\r\n")  # header absent
        add(bridge, 6, "a@x.dev", b"List-Id:\r\n\r\n")  # empty
        add(bridge, 7, "a@x.dev")  # no header response at all for this UID
        result = await tally_messages_impl(make_manager(), group_by="list_id")
        assert pairs(result) == [
            ("(none)", 3),
            ("dev.lists.example.com", 2),
            ("bare.value.example", 1),
            ("cafe.example", 1),
        ]

    async def test_long_local_part_keeps_domain(self, bridge: FakeBridgeState) -> None:
        add(bridge, 1, "a" * 300 + "@Example.com")
        result = await tally_messages_impl(make_manager(), group_by="domain")
        assert pairs(result) == [("example.com", 1)]

    async def test_keys_truncated(self, bridge: FakeBridgeState) -> None:
        add(bridge, 1, "a" * 500 + "@x.dev")
        result = await tally_messages_impl(make_manager())
        assert len(result["groups"][0]["key"]) == 200

    async def test_invalid_group_by(self, bridge: FakeBridgeState) -> None:
        with pytest.raises(ComlinkError, match="group_by"):
            await tally_messages_impl(make_manager(), group_by="subject")


class TestTopAndCap:
    async def test_top_and_other_count(self, bridge: FakeBridgeState) -> None:
        uid = 0
        for sender, n in [("a@x.dev", 3), ("b@x.dev", 2), ("c@x.dev", 1), ("d@x.dev", 1)]:
            for _ in range(n):
                uid += 1
                add(bridge, uid, sender)
        result = await tally_messages_impl(make_manager(), top=2)
        assert pairs(result) == [("a@x.dev", 3), ("b@x.dev", 2)]
        assert result["other_count"] == 2
        assert sum(c for _, c in pairs(result)) + result["other_count"] == result["scanned"]

    async def test_top_ties_by_key(self, bridge: FakeBridgeState) -> None:
        add(bridge, 1, "z@x.dev")
        add(bridge, 2, "a@x.dev")
        assert pairs(await tally_messages_impl(make_manager())) == [("a@x.dev", 1), ("z@x.dev", 1)]

    @pytest.mark.parametrize(("top", "expected"), [(0, 1), (-5, 1), (1, 1), (500, 200)])
    async def test_top_clamped(self, bridge: FakeBridgeState, top: int, expected: int) -> None:
        for uid in range(1, 301):
            add(bridge, uid, f"s{uid:03}@x.dev")
        result = await tally_messages_impl(make_manager(), top=top)
        assert len(result["groups"]) == expected
        assert result["other_count"] == 300 - expected

    async def test_empty_folder(self, bridge: FakeBridgeState) -> None:
        result = await tally_messages_impl(make_manager())
        assert result["total_matched"] == 0 and result["groups"] == []
        assert result["other_count"] == 0 and result["capped"] is False

    @pytest.mark.parametrize(
        ("n", "capped"), [(MAX_TALLY_MESSAGES, False), (MAX_TALLY_MESSAGES + 1, True)]
    )
    async def test_cap_boundary(self, bridge: FakeBridgeState, n: int, capped: bool) -> None:
        bridge.search_uids["INBOX"] = list(range(1, n + 1))
        for uid in range(1, n + 1):
            bridge.envelopes[("INBOX", uid)] = envelope("a", "x.dev")
        result = await tally_messages_impl(make_manager())
        assert result["capped"] is capped
        assert result["total_matched"] == n
        assert result["scanned"] == MAX_TALLY_MESSAGES
        # the highest UIDs are scanned: UID 1 is the one dropped when capped
        assert max(bridge.fetch_uid_counts) <= 500
        assert sum(bridge.fetch_uid_counts) == MAX_TALLY_MESSAGES

    async def test_cap_scans_highest_uids(self, bridge: FakeBridgeState) -> None:
        n = MAX_TALLY_MESSAGES + 1
        bridge.search_uids["INBOX"] = list(range(1, n + 1))
        for uid in range(2, n + 1):
            bridge.envelopes[("INBOX", uid)] = envelope("a", "x.dev")
        # UID 1 has no envelope: were it scanned it would show up as (unknown).
        result = await tally_messages_impl(make_manager())
        assert pairs(result) == [("a@x.dev", MAX_TALLY_MESSAGES)]

    async def test_vanished_uid_is_unknown(self, bridge: FakeBridgeState) -> None:
        add(bridge, 1, "a@x.dev")
        add(bridge, 2, "a@x.dev")
        bridge.absent_uids.add(2)
        result = await tally_messages_impl(make_manager())
        assert pairs(result) == [("(unknown)", 1), ("a@x.dev", 1)]


class TestSelectionAndSafety:
    async def test_filters_become_search_criteria(self, bridge: FakeBridgeState) -> None:
        add(bridge, 1, "a@x.dev")
        await tally_messages_impl(
            make_manager(), unread_only=True, since="2026-11-01", before="2026-12-01"
        )
        assert bridge.searches[-1] == [
            "UNSEEN",
            "SINCE",
            date(2026, 11, 1),
            "BEFORE",
            date(2026, 12, 1),
        ]

    @pytest.mark.parametrize("field", ["since", "before"])
    async def test_invalid_dates(self, bridge: FakeBridgeState, field: str) -> None:
        kwargs: dict[str, Any] = {field: "yesterday"}
        with pytest.raises(ComlinkError, match="ISO date"):
            await tally_messages_impl(make_manager(), **kwargs)

    async def test_peek_only_readonly_no_flag_writes(self, bridge: FakeBridgeState) -> None:
        add(bridge, 1, "a@x.dev", b"List-Id: <l.example>\r\n\r\n")
        await tally_messages_impl(make_manager())
        await tally_messages_impl(make_manager(), group_by="list_id")
        assert bridge.fetches == [[b"ENVELOPE"], [b"BODY.PEEK[HEADER.FIELDS (LIST-ID)]"]]
        assert all(readonly for client in bridge.clients for _, readonly in client.selects)
        assert bridge.added_flags == [] and bridge.removed_flags == []
        assert bridge.expunges == 0

    async def test_fetches_in_chunks_of_500(self, bridge: FakeBridgeState) -> None:
        for uid in range(1, 1202):
            add(bridge, uid, "a@x.dev")
        await tally_messages_impl(make_manager())
        assert bridge.fetch_uid_counts == [500, 500, 201]


class FakeTallyManager:
    def __init__(
        self, rows: list[dict[bytes, Any]], total: int | None = None, fail: Exception | None = None
    ) -> None:
        self.rows, self.total, self.fail = rows, total, fail

    async def fetch_tally_data(
        self, folder: str, criteria: list[Any], *, keys: list[bytes], cap: int
    ) -> Any:
        if self.fail:
            raise self.fail
        return folder, self.total if self.total is not None else len(self.rows), self.rows


def row(sender: str) -> dict[bytes, Any]:
    mailbox, _, host = sender.partition("@")
    return {b"ENVELOPE": envelope(mailbox, host)}


ADDRS = ["a@chaosbit.dev", "b@chaosbit.dev", "c@chaosbit.dev"]


def fake_pool(managers: dict[str, FakeTallyManager]) -> tuple[Any, AccountPool]:
    settings = make_settings(username="", password=None, accounts=",".join(managers))
    return settings, AccountPool(settings, managers=managers)  # type: ignore[arg-type]


class TestMultiAddress:
    async def test_merge_with_failing_address_and_top_after_merge(self) -> None:
        settings, pool = fake_pool(
            {
                ADDRS[0]: FakeTallyManager([row("x@s.dev"), row("y@s.dev"), row("y@s.dev")]),
                ADDRS[1]: FakeTallyManager(
                    [row("x@s.dev"), row("z@s.dev"), row("z@s.dev")], total=6000
                ),
                ADDRS[2]: FakeTallyManager([], fail=ComlinkError("boom")),
            }
        )
        result = await tally_messages_fanout_impl(settings, pool, top=1)
        # x=2, y=2, z=2 after merging; per-address top-N merging would lose counts.
        assert pairs(result) == [("x@s.dev", 2)]
        assert result["other_count"] == 4
        assert result["total_matched"] == 6003 and result["scanned"] == 6
        assert result["capped"] is True
        assert result["errors"] == [{"address": ADDRS[2], "error": "boom"}]
        assert result["addresses"] == ADDRS

    async def test_invalid_group_by(self) -> None:
        settings, pool = fake_pool({ADDRS[0]: FakeTallyManager([]), ADDRS[1]: FakeTallyManager([])})
        with pytest.raises(ComlinkError, match="group_by"):
            await tally_messages_fanout_impl(settings, pool, group_by="nope")


async def _call_tool(settings: Any, args: dict[str, Any]) -> dict[str, Any]:
    async with Client(create_server(settings)) as client:
        result = await client.call_tool("proton_tally_messages", args)
    assert not result.is_error
    text = "".join(getattr(block, "text", "") for block in result.content)
    parsed: dict[str, Any] = json.loads(text)
    return parsed


class TestToolWrapper:
    async def test_single_address_has_no_address_field(self, bridge: FakeBridgeState) -> None:
        add(bridge, 1, "a@x.dev")
        out = await _call_tool(make_settings(), {})
        assert out["total_matched"] == 1 and "address" not in out and "errors" not in out

    async def test_multi_without_address_fans_out(
        self, bridge: FakeBridgeState, tmp_path: Path
    ) -> None:
        add(bridge, 1, "a@x.dev")
        settings = multi_password_dir_settings(tmp_path)
        out = await _call_tool(settings, {})
        assert out["addresses"] == ADDRS[:2] and out["errors"] == []
        assert out["total_matched"] == 2 and "address" not in out  # one per address
        assert pairs(out) == [("a@x.dev", 2)]

    async def test_multi_with_address_uses_one_account(
        self, bridge: FakeBridgeState, tmp_path: Path
    ) -> None:
        add(bridge, 1, "a@x.dev")
        settings = multi_password_dir_settings(tmp_path)
        out = await _call_tool(settings, {"address": ADDRS[1]})
        assert out["address"] == ADDRS[1] and out["total_matched"] == 1
        assert "addresses" not in out

    async def test_fanout_reports_resolved_folder(
        self, bridge: FakeBridgeState, tmp_path: Path
    ) -> None:
        bridge.folders.append(((), "INBOX"))  # unchanged name: resolved == requested
        add(bridge, 1, "a@x.dev")
        settings = multi_password_dir_settings(tmp_path)
        out = await _call_tool(settings, {"folder": "inbox"})
        single = await _call_tool(settings, {"folder": "inbox", "address": ADDRS[0]})
        assert out["folder"] == single["folder"]


def multi_password_dir_settings(tmp_path: Path) -> Any:
    for addr in ADDRS[:2]:
        (tmp_path / password_filename(addr)).write_text("pw\n")
    return make_settings(
        username="", password=None, accounts=",".join(ADDRS[:2]), password_dir=tmp_path
    )


class TestInvalidDatesRefuse:
    @pytest.mark.parametrize("field", ["since", "before"])
    async def test_fanout_impl_raises(self, field: str) -> None:
        settings, pool = fake_pool({ADDRS[0]: FakeTallyManager([]), ADDRS[1]: FakeTallyManager([])})
        kwargs: dict[str, Any] = {field: "yesterday"}
        with pytest.raises(ComlinkError, match="ISO date"):
            await tally_messages_fanout_impl(settings, pool, **kwargs)

    async def test_wrapper_multi_is_an_error(self, bridge: FakeBridgeState, tmp_path: Path) -> None:
        settings = multi_password_dir_settings(tmp_path)
        async with Client(create_server(settings)) as client:
            result = await client.call_tool("proton_tally_messages", {"since": "yesterday"})
        assert result.is_error
        assert "ISO date" in "".join(getattr(b, "text", "") for b in result.content)
