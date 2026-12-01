"""UIDVALIDITY echo: writes refuse when the caller's token is not the folder's now.

The presence check alone cannot detect a stale UID that still exists and now names a
different message after Bridge reassigns UIDs (§3.5). The token returned by list /
search / get and echoed on move / mark / delete closes that gap.
"""

from __future__ import annotations

import pytest

from comlink.bridge.imap import _uidvalidity
from comlink.errors import ComlinkError, UidStale
from comlink.server import (
    get_message_impl,
    list_messages_impl,
    mark_messages_impl,
    move_messages_impl,
    search_messages_impl,
)

from .conftest import FakeBridgeState, make_manager

STALE = "UIDVALIDITY changed from 1 to 2"


def _assert_nothing_mutated(bridge: FakeBridgeState) -> None:
    assert bridge.copies == []
    assert bridge.moves == []
    assert bridge.added_flags == []
    assert bridge.removed_flags == []
    assert bridge.expunges == 0


class TestMismatchRefusesWholeCall:
    async def test_move_refused_with_zero_mutations(self, bridge: FakeBridgeState) -> None:
        # UID 5 is NOT absent: the old presence check would have moved it.
        bridge.uidvalidity["INBOX"] = 2
        manager = make_manager()
        with pytest.raises(UidStale, match=STALE):
            await manager.move_messages("INBOX", "receipts", [5], uidvalidity=1)
        _assert_nothing_mutated(bridge)

    async def test_mark_refused_with_zero_mutations(self, bridge: FakeBridgeState) -> None:
        bridge.uidvalidity["INBOX"] = 2
        manager = make_manager()
        with pytest.raises(UidStale, match=STALE):
            await manager.mark_messages("INBOX", [5], "read", uidvalidity=1)
        _assert_nothing_mutated(bridge)

    async def test_delete_refused_with_zero_mutations(self, bridge: FakeBridgeState) -> None:
        bridge.folders.append(((), "Trash"))
        bridge.uidvalidity["INBOX"] = 2
        manager = make_manager()
        with pytest.raises(UidStale, match=STALE):
            await manager.move_to_trash("INBOX", [5], uidvalidity=1)
        _assert_nothing_mutated(bridge)

    async def test_refusal_names_the_remedy(self, bridge: FakeBridgeState) -> None:
        bridge.uidvalidity["INBOX"] = 9
        manager = make_manager()
        with pytest.raises(UidStale, match="proton_list_messages / proton_search_messages"):
            await manager.mark_messages("INBOX", [5], "read", uidvalidity=1)

    async def test_refusal_happens_before_the_presence_fetch(self, bridge: FakeBridgeState) -> None:
        # A drop on the presence FETCH would raise OSError if reached; the token
        # check must fire first.
        bridge.uidvalidity["INBOX"] = 2
        bridge.present_fetch_drops = 5
        manager = make_manager()
        with pytest.raises(UidStale):
            await manager.mark_messages("INBOX", [5], "read", uidvalidity=1)
        assert bridge.present_fetch_drops == 5

    async def test_token_is_per_folder(self, bridge: FakeBridgeState) -> None:
        # The destination's UIDVALIDITY is irrelevant; only the source's is echoed.
        bridge.uidvalidity["Folders/receipts"] = 77
        manager = make_manager()
        result = await manager.move_messages("INBOX", "receipts", [5], uidvalidity=1)
        assert result.succeeded == [5]


class TestMatchingTokenWorks:
    async def test_move_mark_delete_with_matching_token(self, bridge: FakeBridgeState) -> None:
        bridge.folders.append(((), "Trash"))
        bridge.uidvalidity["INBOX"] = 42
        manager = make_manager()
        moved = await manager.move_messages("INBOX", "receipts", [1], uidvalidity=42)
        marked = await manager.mark_messages("INBOX", [2], "read", uidvalidity=42)
        deleted = await manager.move_to_trash("INBOX", [3], uidvalidity=42)
        assert moved.succeeded == [1]
        assert marked.succeeded == [2]
        assert deleted.succeeded == [3]

    async def test_impls_pass_the_token_through(self, bridge: FakeBridgeState) -> None:
        bridge.uidvalidity["INBOX"] = 2
        manager = make_manager()
        with pytest.raises(UidStale):
            await move_messages_impl(
                manager,
                uids=[1],
                source_folder="INBOX",
                destination_folder="receipts",
                uidvalidity=1,
            )
        with pytest.raises(UidStale):
            await mark_messages_impl(manager, uids=[1], folder="INBOX", mark="read", uidvalidity=1)
        _assert_nothing_mutated(bridge)


class TestTokenOnReadResults:
    async def test_list_carries_token_at_folder_and_message_level(
        self, bridge: FakeBridgeState
    ) -> None:
        bridge.uidvalidity["INBOX"] = 1234
        bridge.search_uids["INBOX"] = [1, 2]
        payload = await list_messages_impl(make_manager(), folder="INBOX")
        assert payload["uidvalidity"] == 1234
        assert [m["uidvalidity"] for m in payload["messages"]] == [1234, 1234]

    async def test_empty_list_still_carries_token(self, bridge: FakeBridgeState) -> None:
        bridge.uidvalidity["INBOX"] = 1234
        payload = await list_messages_impl(make_manager(), folder="INBOX")
        assert payload["messages"] == []
        assert payload["uidvalidity"] == 1234

    async def test_search_carries_per_folder_token(self, bridge: FakeBridgeState) -> None:
        bridge.uidvalidity["INBOX"] = 11
        bridge.uidvalidity["Sent"] = 22
        bridge.search_uids["INBOX"] = [1]
        bridge.search_uids["Sent"] = [1]
        payload = await search_messages_impl(make_manager(), query="x")
        tokens = {m["folder"]: m["uidvalidity"] for m in payload["messages"]}
        assert tokens == {"INBOX": 11, "Sent": 22}

    async def test_get_message_carries_token(self, bridge: FakeBridgeState) -> None:
        bridge.uidvalidity["INBOX"] = 555
        bridge.raw_messages[("INBOX", 42)] = b"From: a@b.c\r\nSubject: s\r\n\r\nhello"
        payload = await get_message_impl(make_manager(), uid=42, folder="INBOX")
        assert payload["uidvalidity"] == 555


class TestServerWithoutUidvalidity:
    def test_missing_token_from_server_fails_closed(self) -> None:
        # A SELECT reply without UIDVALIDITY cannot validate anything.
        with pytest.raises(ComlinkError, match="did not report UIDVALIDITY"):
            _uidvalidity({})
