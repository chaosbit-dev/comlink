"""include_labels: labels and real folders on list/search summaries, joined on X-Pm-Internal-Id."""

from __future__ import annotations

from typing import Any

import pytest

from comlink.accounts import AccountPool
from comlink.bridge.imap import MAX_OR_CHAIN, ImapConnectionManager, or_chain_criteria
from comlink.server import (
    list_messages_fanout_impl,
    list_messages_impl,
    search_messages_fanout_impl,
    search_messages_impl,
)

from .conftest import FakeBridgeState, FakeIMAPClient, make_manager
from .test_split_address import ADDRS, multi_settings

FOLDERS: list[tuple[tuple[bytes, ...], str]] = [
    ((), "INBOX"),
    ((), "Sent"),
    ((), "All Mail"),
    ((), "Folders/receipts"),
    ((), "Labels/news"),
    ((), "Labels/work"),
    ((), "Labels/empty"),
]


def populate(bridge: FakeBridgeState) -> None:
    """P1: INBOX + news + work. P2: receipts + work. P3: INBOX only. P4: no header."""
    bridge.folders = list(FOLDERS)
    bridge.counts = {"Labels/news": (1, 0), "Labels/work": (2, 0), "Labels/empty": (0, 0)}
    # UIDs deliberately differ between mailboxes: only the header ties the copies together.
    bridge.pm_ids = {
        ("All Mail", 10): "P1",
        ("All Mail", 11): "P2",
        ("All Mail", 12): "P3",
        ("All Mail", 13): "",  # replaced below: no header at all
        ("INBOX", 5): "P1",
        ("INBOX", 6): "P3",
        ("Folders/receipts", 7): "P2",
        ("Labels/news", 3): "P1",
        ("Labels/work", 4): "P1",
        ("Labels/work", 9): "P2",
    }
    del bridge.pm_ids[("All Mail", 13)]
    bridge.search_uids["All Mail"] = [10, 11, 12, 13]
    bridge.search_uids["INBOX"] = [5, 6]
    bridge.search_uids["Folders/receipts"] = [7]


def by_uid(result: dict[str, Any]) -> dict[int, dict[str, Any]]:
    return {m["uid"]: m for m in result["messages"]}


def assert_read_only(bridge: FakeBridgeState) -> None:
    assert not (bridge.copies or bridge.moves or bridge.added_flags or bridge.removed_flags)
    assert not (bridge.appended or bridge.created_folders or bridge.uid_expunges)
    assert bridge.expunges == 0
    assert all(readonly for client in bridge.clients for _, readonly in client.selects)
    for keys in bridge.fetches:
        assert not any(b"\\Seen" in key for key in keys)
        assert not any(key.startswith(b"BODY[") for key in keys)


class TestDefault:
    async def test_default_listing_has_null_labels_and_no_extra_calls(
        self, bridge: FakeBridgeState
    ) -> None:
        populate(bridge)
        out = await list_messages_impl(make_manager(), folder="All Mail")
        assert all(m["labels"] is None for m in out["messages"])
        assert {m["folder"] for m in out["messages"]} == {"All Mail"}
        assert [name for client in bridge.clients for name, _ in client.selects] == ["All Mail"]
        assert not any(b"BODY.PEEK[HEADER.FIELDS (X-PM-INTERNAL-ID)]" in k for k in bridge.fetches)


class TestListAllMail:
    async def test_labels_and_real_folder(self, bridge: FakeBridgeState) -> None:
        populate(bridge)
        out = await list_messages_impl(make_manager(), folder="All Mail", include_labels=True)
        msgs = by_uid(out)
        assert msgs[5]["labels"] == ["news", "work"] and msgs[5]["folder"] == "INBOX"
        assert msgs[7]["labels"] == ["work"] and msgs[7]["folder"] == "receipts"
        assert msgs[6]["labels"] == [] and msgs[6]["folder"] == "INBOX"
        assert_read_only(bridge)

    async def test_real_folder_comes_with_its_own_uid_and_uidvalidity(
        self, bridge: FakeBridgeState
    ) -> None:
        populate(bridge)
        bridge.uidvalidity.update({"All Mail": 7, "INBOX": 8, "Folders/receipts": 9})
        out = await list_messages_impl(make_manager(), folder="All Mail", include_labels=True)
        triples = {(m["folder"], m["uid"], m["uidvalidity"]) for m in out["messages"]}
        assert ("INBOX", 5, 8) in triples  # P1
        assert ("receipts", 7, 9) in triples  # P2
        assert ("INBOX", 6, 8) in triples  # P3
        assert ("All Mail", 13, 7) in triples  # no header: unchanged

    async def test_missing_header_gets_no_resolution(self, bridge: FakeBridgeState) -> None:
        populate(bridge)
        out = await list_messages_impl(make_manager(), folder="All Mail", include_labels=True)
        assert by_uid(out)[13]["labels"] == [] and by_uid(out)[13]["folder"] == "All Mail"

    async def test_no_real_folder_found_keeps_all_mail(self, bridge: FakeBridgeState) -> None:
        populate(bridge)
        del bridge.pm_ids[("INBOX", 6)]
        out = await list_messages_impl(make_manager(), folder="All Mail", include_labels=True)
        assert by_uid(out)[12]["folder"] == "All Mail" and by_uid(out)[12]["labels"] == []

    async def test_empty_label_mailboxes_not_selected_or_searched(
        self, bridge: FakeBridgeState
    ) -> None:
        populate(bridge)
        await list_messages_impl(make_manager(), folder="All Mail", include_labels=True)
        selected = [name for client in bridge.clients for name, _ in client.selects]
        assert "Labels/empty" not in selected
        assert "Labels/news" in selected and "Labels/work" in selected

    async def test_failing_mailbox_is_skipped(self, bridge: FakeBridgeState) -> None:
        populate(bridge)
        bridge.search_error_mailboxes = {"Labels/news"}
        out = await list_messages_impl(make_manager(), folder="All Mail", include_labels=True)
        assert by_uid(out)[5]["labels"] == ["work"]

    async def test_failing_select_is_skipped(self, bridge: FakeBridgeState) -> None:
        populate(bridge)
        bridge.select_error_mailboxes = {"Labels/news", "INBOX"}
        out = await list_messages_impl(make_manager(), folder="All Mail", include_labels=True)
        assert by_uid(out)[10]["labels"] == ["work"]
        assert by_uid(out)[10]["folder"] == "All Mail"

    async def test_starred_is_never_the_real_folder(self, bridge: FakeBridgeState) -> None:
        populate(bridge)
        bridge.folders.insert(0, ((), "Starred"))
        bridge.pm_ids[("Starred", 1)] = "P1"
        out = await list_messages_impl(make_manager(), folder="All Mail", include_labels=True)
        assert by_uid(out)[5]["folder"] == "INBOX"
        selected = [name for client in bridge.clients for name, _ in client.selects]
        assert "Starred" not in selected

    async def test_stale_uidvalidity_leaves_labels_null_in_tool_output(
        self, bridge: FakeBridgeState
    ) -> None:
        populate(bridge)
        manager = make_manager()
        original = manager.fetch_summary_page

        async def fetch_then_go_stale(*args: Any, **kwargs: Any) -> Any:
            page = await original(*args, **kwargs)
            bridge.uidvalidity["All Mail"] = 99
            return page

        manager.fetch_summary_page = fetch_then_go_stale  # type: ignore[method-assign]
        out = await list_messages_impl(manager, folder="All Mail", include_labels=True)
        assert out["messages"]
        assert all(m["labels"] is None and m["folder"] == "All Mail" for m in out["messages"])

    async def test_stale_uidvalidity_resolves_nothing(self, bridge: FakeBridgeState) -> None:
        populate(bridge)
        manager = make_manager()
        out = await list_messages_impl(manager, folder="All Mail")
        bridge.uidvalidity["All Mail"] = 99
        placements = await manager.resolve_placements(
            [("All Mail", m["uid"], m["uidvalidity"]) for m in out["messages"]], real_folders=True
        )
        assert placements == {}


HOSTILE_IDS = ["abc)", "x{5}", "a b", '"q"', "", "a" * 201]


class TestHostileIds:
    """X-Pm-Internal-Id is sender-controllable: only Proton's id alphabet reaches SEARCH."""

    def seed(self, bridge: FakeBridgeState) -> dict[int, str]:
        populate(bridge)
        hostile = {20 + i: value for i, value in enumerate(HOSTILE_IDS)}
        for uid, value in hostile.items():
            bridge.pm_ids[("All Mail", uid)] = value
            # A real-folder and a label copy carry the same value, so a value that
            # slipped through would visibly resolve.
            bridge.pm_ids[("INBOX", 40 + uid)] = value
            bridge.pm_ids[("Labels/news", 40 + uid)] = value
        bridge.search_uids["All Mail"] = [10, 11, 12, 13, *hostile]
        return hostile

    async def test_hostile_ids_never_reach_search(self, bridge: FakeBridgeState) -> None:
        hostile = self.seed(bridge)
        out = await list_messages_impl(
            make_manager(), folder="All Mail", limit=100, include_labels=True
        )
        searched = [
            s[i + 2]
            for s in bridge.searches
            if "X-Pm-Internal-Id" in s
            for i, token in enumerate(s)
            if token == "HEADER" and s[i + 1] == "X-Pm-Internal-Id"
        ]
        assert searched and set(searched) == {"P1", "P2", "P3"}
        msgs = by_uid(out)
        for uid in hostile:
            # Exactly like a missing header: no labels, folder and uid unchanged.
            assert msgs[uid]["labels"] == [] and msgs[uid]["folder"] == "All Mail"
        # The rest of the chunk still resolves.
        assert msgs[5]["labels"] == ["news", "work"] and msgs[5]["folder"] == "INBOX"
        assert msgs[7]["labels"] == ["work"] and msgs[7]["folder"] == "receipts"
        assert msgs[6]["folder"] == "INBOX"
        assert_read_only(bridge)

    async def test_longest_valid_id_resolves(self, bridge: FakeBridgeState) -> None:
        populate(bridge)
        longest = "Az09_-=" + "b" * 193
        assert len(longest) == 200
        bridge.pm_ids[("All Mail", 30)] = longest
        bridge.pm_ids[("Folders/receipts", 31)] = longest
        bridge.search_uids["All Mail"] = [10, 11, 12, 13, 30]
        out = await list_messages_impl(make_manager(), folder="All Mail", include_labels=True)
        assert by_uid(out)[31]["folder"] == "receipts"


class TestDuplicateIds:
    async def test_id_in_two_real_folders_gets_no_folder(self, bridge: FakeBridgeState) -> None:
        populate(bridge)
        # A forged copy of P1 in a second real folder: neither copy can be picked.
        bridge.pm_ids[("Folders/receipts", 8)] = "P1"
        out = await list_messages_impl(make_manager(), folder="All Mail", include_labels=True)
        msgs = by_uid(out)
        assert msgs[10]["folder"] == "All Mail" and msgs[10]["labels"] == ["news", "work"]
        assert msgs[7]["folder"] == "receipts" and msgs[6]["folder"] == "INBOX"


class TestOtherFolders:
    async def test_other_folder_gets_labels_only(self, bridge: FakeBridgeState) -> None:
        populate(bridge)
        out = await list_messages_impl(make_manager(), folder="INBOX", include_labels=True)
        msgs = by_uid(out)
        assert msgs[5]["labels"] == ["news", "work"] and msgs[5]["folder"] == "INBOX"
        assert msgs[6]["labels"] == []
        # Real folders are never scanned when listing a real folder.
        selected = [name for client in bridge.clients for name, _ in client.selects]
        assert "Folders/receipts" not in selected and "Sent" not in selected

    async def test_search_returns_labels(self, bridge: FakeBridgeState) -> None:
        populate(bridge)
        out = await search_messages_impl(
            make_manager(), query="x", folder="INBOX", include_labels=True
        )
        assert {m["uid"]: m["labels"] for m in out["messages"]} == {5: ["news", "work"], 6: []}
        assert {m["folder"] for m in out["messages"]} == {"INBOX"}
        assert_read_only(bridge)

    async def test_search_default_is_null(self, bridge: FakeBridgeState) -> None:
        populate(bridge)
        out = await search_messages_impl(make_manager(), query="x", folder="INBOX")
        assert all(m["labels"] is None for m in out["messages"])


class TestChunking:
    def test_or_chain_shape(self) -> None:
        assert or_chain_criteria(["a"]) == ["HEADER", "X-Pm-Internal-Id", "a"]
        assert or_chain_criteria(["a", "b", "c"]) == [
            "OR", "HEADER", "X-Pm-Internal-Id", "a",
            "OR", "HEADER", "X-Pm-Internal-Id", "b",
            "HEADER", "X-Pm-Internal-Id", "c",
        ]  # fmt: skip

    async def test_page_over_fifty_ids_is_chunked(self, bridge: FakeBridgeState) -> None:
        populate(bridge)
        count = MAX_OR_CHAIN + 20
        bridge.pm_ids = {("All Mail", 100 + i): f"M{i}" for i in range(count)}
        bridge.pm_ids[("Labels/news", 900)] = f"M{count - 1}"
        bridge.search_uids["All Mail"] = [100 + i for i in range(count)]
        out = await list_messages_impl(
            make_manager(), folder="All Mail", limit=100, include_labels=True
        )
        assert by_uid(out)[100 + count - 1]["labels"] == ["news"]
        terms = [
            sum(1 for t in s if t == "X-Pm-Internal-Id")
            for s in bridge.searches
            if "X-Pm-Internal-Id" in s
        ]
        assert max(terms) == MAX_OR_CHAIN
        # 70 ids -> 50 + 20 in each of the five scanned mailboxes (3 folders, 2 non-empty labels).
        assert sorted(terms) == [20] * 5 + [50] * 5


class TestFanOut:
    def pool(self, states: list[FakeBridgeState]) -> tuple[Any, AccountPool]:
        settings = multi_settings(accounts=",".join(ADDRS[:2]))
        managers = {}
        for address, state in zip(ADDRS[:2], states, strict=True):
            manager = ImapConnectionManager(settings, address=address)
            manager._client = FakeIMAPClient(state)
            managers[address] = manager
        return settings, AccountPool(settings, managers=managers)

    async def test_each_address_resolves_against_its_own_mailbox(self) -> None:
        first, second = FakeBridgeState(), FakeBridgeState()
        populate(first)
        populate(second)
        # The second address has other labels: P1 carries only "work" there.
        del second.pm_ids[("Labels/news", 3)]
        settings, pool = self.pool([first, second])
        out = await list_messages_fanout_impl(
            settings, pool, folder="All Mail", include_labels=True
        )
        labels = {(m["address"], m["uid"]): m["labels"] for m in out["messages"]}
        assert labels[(ADDRS[0], 5)] == ["news", "work"]
        assert labels[(ADDRS[1], 5)] == ["work"]
        folders = {(m["address"], m["uid"]): m["folder"] for m in out["messages"]}
        assert folders[(ADDRS[0], 7)] == "receipts"
        assert out["errors"] == []

    async def test_fanout_default_is_null(self) -> None:
        state = FakeBridgeState()
        populate(state)
        settings, pool = self.pool([state, FakeBridgeState()])
        out = await list_messages_fanout_impl(settings, pool, folder="All Mail")
        assert all(m["labels"] is None for m in out["messages"])

    async def test_fanout_search_labels(self) -> None:
        first, second = FakeBridgeState(), FakeBridgeState()
        populate(first)
        populate(second)
        settings, pool = self.pool([first, second])
        out = await search_messages_fanout_impl(
            settings, pool, query="x", folder="INBOX", include_labels=True
        )
        assert {m["labels"] is not None for m in out["messages"]} == {True}
        assert {(m["address"], m["uid"]): m["labels"] for m in out["messages"]}[(ADDRS[1], 5)] == [
            "news",
            "work",
        ]


@pytest.mark.parametrize("include", [False, True])
async def test_output_serializes_null_labels(bridge: FakeBridgeState, include: bool) -> None:
    populate(bridge)
    out = await list_messages_impl(make_manager(), folder="INBOX", include_labels=include)
    assert all(("labels" in m) for m in out["messages"])
