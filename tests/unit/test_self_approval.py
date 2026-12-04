"""Claude must never be able to approve its own draft (§7).

Approval is a message sitting in the top-level ``Approved`` folder. Every tool that could
put one there (move, create, copy, flag, append) is refused or absent, whatever the case,
whitespace, prefix, parent path or kind.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, ClassVar

import pytest
from mcp import Client

from comlink.bridge.imap import ImapConnectionManager, is_approved_name
from comlink.server import create_server

from ..conftest import make_settings
from .conftest import FakeBridgeState, make_manager

APPROVED_VARIANTS = [
    "Approved",
    "approved",
    "APPROVED",
    " Approved ",
    "\tApproved\n",
    "Folders/Approved",
    "folders/approved",
    "Folders/ Approved ",
    "X/Approved",
    "Folders/X/Approved",
    "Approved/",
    "/Approved",
    "\uff21pproved",  # fullwidth A
]


async def _call(settings: Any, name: str, args: dict[str, Any]) -> tuple[bool, str]:
    async with Client(create_server(settings)) as client:
        result = await client.call_tool(name, args)
    return result.is_error, "".join(getattr(block, "text", "") for block in result.content)


@pytest.fixture
def with_approved(bridge: FakeBridgeState) -> FakeBridgeState:
    # The real top-level folder, a nested look-alike, a label of the same name, and
    # Drafts holding a message to move.
    for raw in ("Folders/Approved", "Folders/X/Approved", "Labels/Approved", "Drafts", "Trash"):
        bridge.folders.append(((), raw))
    bridge.raw_messages[("Drafts", 5)] = b"Message-ID: <a@b>\r\n\r\nbody\r\n"
    bridge.search_uids["Drafts"] = [5]
    return bridge


class TestNameGuard:
    @pytest.mark.parametrize("name", APPROVED_VARIANTS)
    def test_variants_are_recognised(self, name: str) -> None:
        assert is_approved_name(name)

    @pytest.mark.parametrize("name", ["receipts", "Approvals", "Not Approved", "", "/", "Folders/"])
    def test_other_names_are_not(self, name: str) -> None:
        assert not is_approved_name(name)


class TestMoveRefused:
    @pytest.mark.parametrize("destination", APPROVED_VARIANTS)
    async def test_move_into_approved_is_refused(
        self, with_approved: FakeBridgeState, destination: str
    ) -> None:
        is_error, text = await _call(
            make_settings(),
            "proton_move_messages",
            {
                "uids": [5],
                "source_folder": "Drafts",
                "destination_folder": destination,
                "uidvalidity": 1,
            },
        )
        assert is_error
        assert "must not approve its own draft" in text
        assert with_approved.copies == []
        assert with_approved.added_flags == []

    async def test_manager_level_refusal_needs_no_server_round_trip(
        self, with_approved: FakeBridgeState
    ) -> None:
        manager = make_manager()
        with pytest.raises(Exception, match="approve its own draft"):
            await manager.move_messages("Drafts", "approved", [5], uidvalidity=1)
        assert with_approved.copies == []

    async def test_other_destinations_and_moving_out_still_work(
        self, with_approved: FakeBridgeState
    ) -> None:
        manager = make_manager()
        ok = await manager.move_messages("Drafts", "receipts", [5], uidvalidity=1)
        assert ok.succeeded == [5]
        # Moving or copying OUT of Approved stays allowed.
        out = await manager.move_messages("Approved", "Drafts", [5], uidvalidity=1)
        assert out.succeeded == [5]
        assert [dest for _uids, dest in with_approved.copies] == ["Folders/receipts", "Drafts"]

    async def test_delete_goes_to_trash_not_approved(self, with_approved: FakeBridgeState) -> None:
        manager = make_manager()
        await manager.move_to_trash("Drafts", [5], uidvalidity=1)
        assert [dest for _uids, dest in with_approved.copies] == ["Trash"]


class TestCreateRefused:
    @pytest.mark.parametrize("name", APPROVED_VARIANTS)
    @pytest.mark.parametrize("kind", ["folder", "label"])
    @pytest.mark.parametrize("parent", [None, "receipts"])
    async def test_create_approved_is_refused(
        self, bridge: FakeBridgeState, name: str, kind: str, parent: str | None
    ) -> None:
        args: dict[str, Any] = {"name": name, "kind": kind}
        if parent is not None and kind == "folder":
            args["parent"] = parent
        is_error, text = await _call(make_settings(), "proton_create_folder", args)
        assert is_error
        assert "reserved" in text
        assert bridge.created_folders == []

    @pytest.mark.parametrize(
        "name",
        [
            "Approved/Sub",
            "approved/x",
            " Approved /Sub/Deeper",
            "Sub/Approved/Deeper",
            "Folders/Approved/Sub",
        ],
    )
    async def test_approved_as_an_intermediate_segment_is_refused(
        self, bridge: FakeBridgeState, name: str
    ) -> None:
        # The server creates every missing superior, so 'Approved/Sub' would create
        # the trusted top-level folder itself.
        is_error, text = await _call(
            make_settings(), "proton_create_folder", {"name": name, "kind": "folder"}
        )
        assert is_error and "reserved" in text
        assert bridge.created_folders == []

    @pytest.mark.parametrize("parent", ["Approved", "approved", "Folders/Approved", " Approved "])
    async def test_parent_resolving_to_approved_is_refused(
        self, with_approved: FakeBridgeState, parent: str
    ) -> None:
        is_error, text = await _call(
            make_settings(),
            "proton_create_folder",
            {"name": "Sub", "kind": "folder", "parent": parent},
        )
        assert is_error and "reserved" in text
        assert with_approved.created_folders == []

    async def test_other_names_still_create(self, bridge: FakeBridgeState) -> None:
        is_error, _text = await _call(
            make_settings(), "proton_create_folder", {"name": "Approvals", "kind": "folder"}
        )
        assert not is_error
        assert bridge.created_folders == ["Folders/Approvals"]


class TestMarkIsNotASignal:
    async def test_flagging_changes_nothing_about_approval(
        self, with_approved: FakeBridgeState
    ) -> None:
        # mark_messages can only add/remove \Seen and \Flagged on a message in place;
        # it never selects another folder or copies, so it cannot place a message in Approved.
        manager = make_manager()
        await manager.mark_messages("Drafts", [5], "flagged", uidvalidity=1)
        assert with_approved.copies == [] and with_approved.moves == []
        selected = [name for c in with_approved.clients for name, _ro in c.selects]
        assert set(selected) == {"Drafts"}


class TestTrustedFolderIsExact:
    async def test_nested_or_label_approved_is_never_trusted(self, bridge: FakeBridgeState) -> None:
        for raw in (
            "Folders/X/Approved",
            "Labels/Approved",
            "Folders/approved",
            "Folders/Approved2",
        ):
            bridge.folders.append(((), raw))
            bridge.raw_messages[(raw, 1)] = b"Message-ID: <a@b>\r\n\r\nbody\r\n"
            bridge.search_uids[raw] = [1]
        assert await make_manager().fetch_raw_messages("approved") is None

    async def test_top_level_approved_is_read_only_and_exact(self, bridge: FakeBridgeState) -> None:
        bridge.folders.append(((), "Folders/Approved"))
        bridge.raw_messages[("Folders/Approved", 3)] = b"Message-ID: <a@b>\r\n\r\nbody\r\n"
        bridge.search_uids["Folders/Approved"] = [3]
        rows = await make_manager().fetch_raw_messages("approved")
        assert rows == [(3, b"Message-ID: <a@b>\r\n\r\nbody\r\n")]
        assert [ro for c in bridge.clients for _n, ro in c.selects] == [True]
        assert bridge.appended == [] and bridge.copies == [] and bridge.created_folders == []


class TestWriteSurface:
    EXPECTED_WRITE_TOOLS: ClassVar[set[str]] = {
        "proton_move_messages",
        "proton_mark_messages",
        "proton_label_messages",
        "proton_unlabel_messages",
        "proton_delete_messages",
        "proton_create_folder",
        "proton_save_draft",
        "proton_send_message",
        "proton_send_draft",
    }

    async def test_registered_write_tools_are_exactly_the_known_set(self) -> None:
        # Any new tool that can write must be added here deliberately, after checking it
        # cannot copy, rename or append into Approved. The label tools copy only into a
        # mailbox resolved as a label (tests/unit/test_labels.py), never a folder.
        server = create_server(make_settings(allow_send=True))
        tools = await server.list_tools()
        write = {t.name for t in tools if not (t.annotations and t.annotations.read_only_hint)}
        assert write == self.EXPECTED_WRITE_TOOLS
        for name in write:
            assert not re.search(r"copy|rename|append", name), name

    def test_imap_writes_exist_only_where_audited(self) -> None:
        src = Path(ImapConnectionManager.__module__.replace(".", "/") + ".py")
        text = (Path(__file__).parents[2] / "src" / src).read_text()
        assert text.count("client.append(") == 1  # append_draft: Drafts only
        assert text.count("client.copy(") == 2  # _copy_and_mark_deleted + label_messages
        label = text.split("async def label_messages", 1)[1].split("async def unlabel_messages", 1)[
            0
        ]
        # The label COPY sits behind a label-kind check and the Approved refusal.
        before_copy = label.split("client.copy(", 1)[0]
        assert 'kind != "label"' in before_copy and "is_approved_name(" in before_copy
        assert not re.search(r"(?<!\w)client\.(move|rename_folder|rename|subscribe_folder)\(", text)
        assert text.count("client.create_folder(") == 1  # create_mailbox: refuses Approved
        body = text.split("async def append_draft", 1)[1].split("def _resolve_in", 1)[0]
        assert "DRAFTS" in body.split("client.append(", 1)[0]
