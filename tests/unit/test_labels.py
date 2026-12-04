"""Labels: apply and remove a label without moving the message (design §3.3, §6, §7.3).

Bridge semantics these tests encode: apply = UID COPY into ``Labels/<name>``;
remove = STORE \\Deleted then UID EXPUNGE of that UID in ``Labels/<name>``.
The UID EXPUNGE is the codebase's only expunge, so most tests here pin its fence:
label mailboxes only, one UID at a time, UIDPLUS required, never a plain EXPUNGE.

Synthetic addresses and IDs only (the repository is public).
"""

from __future__ import annotations

import imaplib
import json
from pathlib import Path
from typing import Any

import pytest

from comlink.bridge.imap import DELETED_FLAG
from comlink.errors import ComlinkError, InvalidTarget, UidStale
from comlink.server import (
    MAX_BATCH_UIDS,
    create_server,
    label_messages_impl,
    unlabel_messages_impl,
)

from ..conftest import make_settings
from .conftest import FakeBridgeState, FakeIMAPClient, make_manager

NEWS = "Labels/news"


def _writes(bridge: FakeBridgeState) -> tuple[int, int, int, int, int]:
    return (
        len(bridge.copies),
        len(bridge.added_flags),
        len(bridge.removed_flags),
        len(bridge.uid_expunges),
        bridge.expunges,
    )


NO_WRITES = (0, 0, 0, 0, 0)


class TestLabelMessages:
    async def test_copies_into_the_label_and_leaves_the_source_alone(
        self, bridge: FakeBridgeState
    ) -> None:
        result = await make_manager().label_messages("INBOX", "news", [1, 2], uidvalidity=1)
        assert result.succeeded == [1, 2]
        assert result.folder == "INBOX"
        assert bridge.copies == [([1], NEWS), ([2], NEWS)]
        # No \Deleted on the source: the message stays where it is.
        assert bridge.added_flags == []
        assert bridge.uid_expunges == [] and bridge.expunges == 0
        assert bridge.clients[-1].selects[-1] == ("INBOX", False)

    async def test_accepts_the_raw_label_name(self, bridge: FakeBridgeState) -> None:
        await make_manager().label_messages("INBOX", NEWS, [1], uidvalidity=1)
        assert bridge.copies == [([1], NEWS)]

    @pytest.mark.parametrize("target", ["receipts", "Folders/receipts", "INBOX", "Sent"])
    async def test_non_label_target_is_refused_with_no_write(
        self, bridge: FakeBridgeState, target: str
    ) -> None:
        with pytest.raises(InvalidTarget, match="proton_move_messages"):
            await make_manager().label_messages("INBOX", target, [1], uidvalidity=1)
        assert _writes(bridge) == NO_WRITES

    @pytest.mark.parametrize("name", ["Approved", " approved ", "Labels/Approved"])
    async def test_a_label_named_approved_is_refused(
        self, bridge: FakeBridgeState, name: str
    ) -> None:
        bridge.folders.append(((), "Labels/Approved"))
        with pytest.raises(InvalidTarget, match="Approved"):
            await make_manager().label_messages("INBOX", name, [1], uidvalidity=1)
        assert _writes(bridge) == NO_WRITES

    async def test_stale_uidvalidity_refuses_the_whole_call(self, bridge: FakeBridgeState) -> None:
        bridge.uidvalidity["INBOX"] = 7
        with pytest.raises(UidStale):
            await make_manager().label_messages("INBOX", "news", [1, 2], uidvalidity=6)
        assert _writes(bridge) == NO_WRITES

    async def test_absent_uid_fails_alone(self, bridge: FakeBridgeState) -> None:
        bridge.absent_uids = {2}
        result = await make_manager().label_messages("INBOX", "news", [1, 2, 3], uidvalidity=1)
        assert result.succeeded == [1, 3]
        assert [f.uid for f in result.failed] == [2]
        assert bridge.copies == [([1], NEWS), ([3], NEWS)]

    async def test_copy_error_is_a_per_uid_failure(self, bridge: FakeBridgeState) -> None:
        bridge.fail_copy_uids = {1}
        result = await make_manager().label_messages("INBOX", "news", [1, 2], uidvalidity=1)
        assert result.succeeded == [2]
        assert [f.uid for f in result.failed] == [1]

    async def test_connection_drop_mid_batch_is_not_replayed(self, bridge: FakeBridgeState) -> None:
        bridge.drop_on_copy_uids = {2}
        result = await make_manager().label_messages("INBOX", "news", [1, 2], uidvalidity=1)
        assert result.succeeded == [1]
        assert [f.uid for f in result.failed] == [2]
        # UID 1 was copied once; the drop did not replay the batch.
        assert bridge.copies == [([1], NEWS)]


class TestUnlabelMessages:
    async def test_flags_then_uid_expunges_each_uid_in_the_label(
        self, bridge: FakeBridgeState
    ) -> None:
        result = await make_manager().unlabel_messages("news", [4, 5], uidvalidity=1)
        assert result.succeeded == [4, 5]
        assert result.folder == "news"
        assert bridge.added_flags == [([4], [DELETED_FLAG]), ([5], [DELETED_FLAG])]
        assert bridge.uid_expunges == [(NEWS, [4]), (NEWS, [5])]
        assert bridge.expunges == 0  # never a plain EXPUNGE
        assert bridge.copies == []
        assert bridge.clients[-1].selects[-1] == (NEWS, False)

    @pytest.mark.parametrize(
        "target", ["receipts", "Folders/receipts", "INBOX", "Sent", "All Mail"]
    )
    async def test_non_label_mailbox_is_refused_with_no_write(
        self, bridge: FakeBridgeState, target: str
    ) -> None:
        with pytest.raises(InvalidTarget, match="not a label"):
            await make_manager().unlabel_messages(target, [1], uidvalidity=1)
        assert _writes(bridge) == NO_WRITES

    async def test_without_uidplus_nothing_is_written(self, bridge: FakeBridgeState) -> None:
        bridge.capabilities.discard("UIDPLUS")
        with pytest.raises(ComlinkError, match="UIDPLUS"):
            await make_manager().unlabel_messages("news", [1], uidvalidity=1)
        assert _writes(bridge) == NO_WRITES

    async def test_stale_uidvalidity_refuses_the_whole_call(self, bridge: FakeBridgeState) -> None:
        bridge.uidvalidity[NEWS] = 3
        with pytest.raises(UidStale):
            await make_manager().unlabel_messages("news", [1], uidvalidity=2)
        assert _writes(bridge) == NO_WRITES

    async def test_absent_uid_is_neither_flagged_nor_expunged(
        self, bridge: FakeBridgeState
    ) -> None:
        bridge.absent_uids = {5}
        result = await make_manager().unlabel_messages("news", [4, 5], uidvalidity=1)
        assert result.succeeded == [4]
        assert [f.uid for f in result.failed] == [5]
        assert bridge.added_flags == [([4], [DELETED_FLAG])]
        assert bridge.uid_expunges == [(NEWS, [4])]

    async def test_store_failure_skips_the_expunge(self, bridge: FakeBridgeState) -> None:
        bridge.store_error_text = {4: "STORE failed"}
        result = await make_manager().unlabel_messages("news", [4, 5], uidvalidity=1)
        assert result.succeeded == [5]
        assert [f.uid for f in result.failed] == [4]
        assert bridge.uid_expunges == [(NEWS, [5])]

    async def test_expunge_failure_unflags_and_reports_failed(
        self, bridge: FakeBridgeState
    ) -> None:
        bridge.uid_expunge_error_text = {4: "EXPUNGE failed"}
        result = await make_manager().unlabel_messages("news", [4, 5], uidvalidity=1)
        assert result.succeeded == [5]
        assert [f.uid for f in result.failed] == [4]
        assert bridge.removed_flags == [([4], [DELETED_FLAG])]

    async def test_drop_before_expunge_is_a_failure_and_not_replayed(
        self, bridge: FakeBridgeState
    ) -> None:
        bridge.drop_on_uid_expunge_uids = {4}
        result = await make_manager().unlabel_messages("news", [4, 5], uidvalidity=1)
        assert result.succeeded == []
        assert [f.uid for f in result.failed] == [4, 5]
        # One STORE for UID 4, no replay of the batch, and nothing further on the dead client.
        assert bridge.added_flags == [([4], [DELETED_FLAG])]
        assert bridge.uid_expunges == []


class TestSharedNamesAndLeftovers:
    async def test_shared_clean_name_reaches_the_label_by_raw_name(
        self, bridge: FakeBridgeState
    ) -> None:
        bridge.folders.insert(0, ((), "Folders/news"))
        manager = make_manager()
        with pytest.raises(InvalidTarget, match="Labels/<name>"):
            await manager.label_messages("INBOX", "news", [1], uidvalidity=1)
        with pytest.raises(InvalidTarget, match="Labels/<name>"):
            await manager.unlabel_messages("news", [1], uidvalidity=1)
        assert _writes(bridge) == NO_WRITES
        await manager.label_messages("INBOX", NEWS, [1], uidvalidity=1)
        await manager.unlabel_messages(NEWS, [2], uidvalidity=1)
        assert bridge.copies == [([1], NEWS)]
        assert bridge.uid_expunges == [(NEWS, [2])]

    async def test_failed_rollback_says_the_flag_may_remain(
        self, bridge: FakeBridgeState, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        bridge.uid_expunge_error_text = {4: "EXPUNGE failed"}

        def boom(
            self: FakeIMAPClient, uids: list[int], flags: list[bytes], silent: bool = False
        ) -> None:
            raise imaplib.IMAP4.error("STORE failed")

        monkeypatch.setattr(FakeIMAPClient, "remove_flags", boom)
        result = await make_manager().unlabel_messages("news", [4], uidvalidity=1)
        (failure,) = result.failed
        assert failure.error is not None and "may remain" in failure.error

    async def test_drop_says_the_flag_may_remain(self, bridge: FakeBridgeState) -> None:
        bridge.drop_on_uid_expunge_uids = {4}
        result = await make_manager().unlabel_messages("news", [4], uidvalidity=1)
        (failure,) = result.failed
        assert failure.error is not None and "may remain" in failure.error


def _audit(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines()]


class TestServerImpl:
    async def test_label_writes_one_audit_line(
        self, bridge: FakeBridgeState, tmp_path: Path
    ) -> None:
        log = tmp_path / "audit.jsonl"
        payload = await label_messages_impl(
            make_manager(),
            uids=[1],
            folder="INBOX",
            label="news",
            uidvalidity=1,
            settings=make_settings(audit_log=log),
        )
        assert payload["succeeded"] == [1] and payload["label"] == "news"
        (entry,) = _audit(log)
        assert entry["action"] == "label"
        assert entry["folder"] == "INBOX"
        assert entry["label"] == "news"
        assert entry["succeeded"] == [1]

    async def test_unlabel_writes_one_audit_line(
        self, bridge: FakeBridgeState, tmp_path: Path
    ) -> None:
        log = tmp_path / "audit.jsonl"
        payload = await unlabel_messages_impl(
            make_manager(),
            uids=[4],
            label="news",
            uidvalidity=1,
            settings=make_settings(audit_log=log),
        )
        assert payload["succeeded"] == [4] and payload["label"] == "news"
        (entry,) = _audit(log)
        assert entry["action"] == "unlabel"
        assert entry["folder"] == "news"
        assert entry["succeeded"] == [4]

    async def test_refusals_write_no_audit_line(
        self, bridge: FakeBridgeState, tmp_path: Path
    ) -> None:
        log = tmp_path / "audit.jsonl"
        settings = make_settings(audit_log=log)
        with pytest.raises(InvalidTarget):
            await label_messages_impl(
                make_manager(),
                uids=[1],
                folder="INBOX",
                label="receipts",
                uidvalidity=1,
                settings=settings,
            )
        with pytest.raises(InvalidTarget):
            await unlabel_messages_impl(
                make_manager(), uids=[1], label="INBOX", uidvalidity=1, settings=settings
            )
        assert _audit(log) == []

    @pytest.mark.parametrize("uids", [[], list(range(1, MAX_BATCH_UIDS + 2))])
    async def test_batch_limits(self, bridge: FakeBridgeState, uids: list[int]) -> None:
        with pytest.raises(ComlinkError):
            await label_messages_impl(
                make_manager(), uids=uids, folder="INBOX", label="news", uidvalidity=1
            )
        with pytest.raises(ComlinkError):
            await unlabel_messages_impl(make_manager(), uids=uids, label="news", uidvalidity=1)
        assert _writes(bridge) == NO_WRITES

    async def test_tools_registered_only_when_writable(self) -> None:
        writable = {t.name for t in await create_server(make_settings()).list_tools()}
        assert {"proton_label_messages", "proton_unlabel_messages"} <= writable
        read_only = {
            t.name for t in await create_server(make_settings(read_only=True)).list_tools()
        }
        assert not {"proton_label_messages", "proton_unlabel_messages"} & read_only
