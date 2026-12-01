"""UIDVALIDITY echo: writes refuse when the caller's token is not the folder's now.

The presence check alone cannot detect a stale UID that still exists and now names a
different message after Bridge reassigns UIDs (§3.5). The token returned by list /
search / get and echoed on move / mark / delete closes that gap.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from mcp import Client

from comlink import server as server_module
from comlink.bridge.imap import _uidvalidity
from comlink.errors import ComlinkError, UidStale
from comlink.server import (
    create_server,
    delete_messages_impl,
    get_message_impl,
    list_messages_impl,
    mark_messages_impl,
    move_messages_impl,
    search_messages_impl,
)

from ..conftest import make_settings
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

    async def test_move_and_delete_refuse_before_the_presence_fetch(
        self, bridge: FakeBridgeState
    ) -> None:
        # Move and delete reach _present_uids via _copy_and_mark_deleted; the token
        # check must fire first, so the (droppable) presence FETCH is never reached.
        bridge.folders.append(((), "Trash"))
        bridge.uidvalidity["INBOX"] = 2
        bridge.present_fetch_drops = 5
        manager = make_manager()
        with pytest.raises(UidStale, match=STALE):
            await manager.move_messages("INBOX", "receipts", [5], uidvalidity=1)
        with pytest.raises(UidStale, match=STALE):
            await manager.move_to_trash("INBOX", [5], uidvalidity=1)
        assert bridge.present_fetch_drops == 5
        _assert_nothing_mutated(bridge)

    async def test_delete_impl_refusal_mutates_nothing_and_writes_no_audit(
        self, bridge: FakeBridgeState, tmp_path: Path
    ) -> None:
        bridge.folders.append(((), "Trash"))
        bridge.uidvalidity["INBOX"] = 2
        audit = tmp_path / "audit.jsonl"
        settings = make_settings(audit_log=audit)
        with pytest.raises(UidStale, match=STALE):
            await delete_messages_impl(
                settings, make_manager(), uids=[5], folder="INBOX", uidvalidity=1
            )
        _assert_nothing_mutated(bridge)
        assert not audit.exists() or audit.read_text() == ""

    async def test_delete_impl_with_matching_token_deletes_and_audits(
        self, bridge: FakeBridgeState, tmp_path: Path
    ) -> None:
        bridge.folders.append(((), "Trash"))
        bridge.uidvalidity["INBOX"] = 2
        audit = tmp_path / "audit.jsonl"
        payload = await delete_messages_impl(
            make_settings(audit_log=audit),
            make_manager(),
            uids=[5],
            folder="INBOX",
            uidvalidity=2,
        )
        assert payload["succeeded"] == [5]
        assert len(audit.read_text().splitlines()) == 1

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


class TestToolsForwardTheToken:
    """The registered tools hand the caller's ``uidvalidity`` to the impl unchanged."""

    @pytest.mark.parametrize(
        ("tool", "impl", "args"),
        [
            (
                "proton_move_messages",
                "move_messages_impl",
                {
                    "source_folder": "INBOX",
                    "destination_folder": "receipts",
                },
            ),
            ("proton_mark_messages", "mark_messages_impl", {"folder": "INBOX", "mark": "read"}),
            ("proton_delete_messages", "delete_messages_impl", {"folder": "INBOX"}),
        ],
    )
    async def test_tool_forwards_uidvalidity(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tool: str,
        impl: str,
        args: dict[str, Any],
    ) -> None:
        seen: list[dict[str, Any]] = []

        async def fake(*_a: Any, **kwargs: Any) -> dict[str, Any]:
            seen.append(kwargs)
            return {"succeeded": [1]}

        monkeypatch.setattr(server_module, impl, fake)
        async with Client(create_server(make_settings())) as client:
            await client.call_tool(tool, {"uids": [1], "uidvalidity": 7, **args})
        assert [call["uidvalidity"] for call in seen] == [7]

    async def test_tools_require_uidvalidity(self) -> None:
        async with Client(create_server(make_settings())) as client:
            tools = {t.name: t for t in (await client.list_tools()).tools}
        for name in ("proton_move_messages", "proton_mark_messages", "proton_delete_messages"):
            assert "uidvalidity" in tools[name].input_schema["required"], name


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
