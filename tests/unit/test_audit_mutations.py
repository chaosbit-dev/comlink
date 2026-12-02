"""Audit trail: every successful mutation writes exactly one line; proton_audit_tail reads it.

Synthetic addresses and IDs only (the repository is public).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import anyio
import pytest

import comlink.bridge.smtp as smtp_module
import comlink.guardrails as guardrails
import comlink.server as server_module
from comlink.bridge.parsing import UNTRUSTED_CONTENT_MARKER
from comlink.errors import ComlinkError, InvalidTarget
from comlink.guardrails import RateLimiter
from comlink.models import BatchResult, UidResult
from comlink.server import (
    audit_tail_impl,
    create_folder_impl,
    create_server,
    delete_messages_impl,
    mark_messages_impl,
    move_messages_impl,
    save_draft_impl,
    send_message_impl,
)

from ..conftest import make_settings

BASE_KEYS = {"ts", "action", "transport", "principal", "folder", "uids", "succeeded", "failed"}


class FakeManager:
    def __init__(self, ids: dict[int, str | None] | None = None) -> None:
        self.ids = ids if ids is not None else {1: "<m1@example.org>", 2: "<m2@example.org>"}
        self.lookup_raises: Exception | None = None
        self.lookups: list[tuple[str, list[int], int]] = []
        self.refuse: Exception | None = None

    async def fetch_message_ids(
        self, folder: str, uids: list[int], *, uidvalidity: int
    ) -> dict[int, str | None]:
        self.lookups.append((folder, list(uids), uidvalidity))
        if self.lookup_raises is not None:
            raise self.lookup_raises
        return {uid: self.ids.get(uid) for uid in uids}

    async def move_messages(
        self, source: str, dest: str, uids: list[int], *, uidvalidity: int
    ) -> BatchResult:
        if self.refuse is not None:
            raise self.refuse
        return BatchResult(
            folder=source,
            succeeded=uids[:1],
            failed=[UidResult(uid=u, ok=False, error="x") for u in uids[1:]],
        )

    async def mark_messages(
        self, folder: str, uids: list[int], mark: str, *, uidvalidity: int
    ) -> BatchResult:
        if self.refuse is not None:
            raise self.refuse
        return BatchResult(folder=folder, succeeded=list(uids))

    async def move_to_trash(self, folder: str, uids: list[int], *, uidvalidity: int) -> BatchResult:
        return BatchResult(folder=folder, succeeded=list(uids))

    async def create_mailbox(
        self, name: str, kind: str, parent: str | None = None
    ) -> tuple[str, str | None]:
        if self.refuse is not None:
            raise self.refuse
        return f"Folders/{name}", parent

    async def append_draft(self, raw_bytes: bytes, message_id: str) -> int:
        return 42

    async def fetch_raw_message(self, folder: str, uid: int) -> tuple[str, bytes, Any, int]:
        raise AssertionError("not a reply")


def _audit(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines()]


@pytest.fixture
def audit_path(tmp_path: Path) -> Path:
    return tmp_path / "audit.jsonl"


class TestMutationEntries:
    async def test_move(self, audit_path: Path) -> None:
        settings = make_settings(audit_log=audit_path)
        manager = FakeManager()
        await move_messages_impl(
            manager,  # type: ignore[arg-type]
            uids=[1, 2],
            source_folder="INBOX",
            destination_folder="receipts",
            uidvalidity=9,
            settings=settings,
        )
        (entry,) = _audit(audit_path)
        assert set(entry) >= BASE_KEYS
        assert entry["action"] == "move"
        assert entry["folder"] == "INBOX"
        assert entry["dest_folder"] == "receipts"
        assert entry["uids"] == [1, 2]
        assert entry["succeeded"] == [1]
        assert entry["failed"] == [2]
        assert entry["message_ids"] == ["<m1@example.org>", "<m2@example.org>"]
        assert entry["transport"] == "stdio"
        assert "address" not in entry
        assert manager.lookups == [("INBOX", [1, 2], 9)]

    async def test_mark(self, audit_path: Path) -> None:
        settings = make_settings(audit_log=audit_path)
        await mark_messages_impl(
            FakeManager(),  # type: ignore[arg-type]
            uids=[2],
            folder="INBOX",
            mark="flagged",
            uidvalidity=9,
            settings=settings,
            address="a@example.org",
        )
        (entry,) = _audit(audit_path)
        assert entry["action"] == "mark"
        assert entry["mark"] == "flagged"
        assert entry["address"] == "a@example.org"
        assert entry["message_ids"] == ["<m2@example.org>"]

    async def test_delete_gains_only_message_ids(self, audit_path: Path) -> None:
        settings = make_settings(audit_log=audit_path)
        await delete_messages_impl(
            settings,
            FakeManager(),  # type: ignore[arg-type]
            uids=[1],
            folder="INBOX",
            uidvalidity=9,
        )
        (entry,) = _audit(audit_path)
        assert set(entry) == BASE_KEYS | {"message_ids"}
        assert entry["message_ids"] == ["<m1@example.org>"]

    async def test_create_folder(self, audit_path: Path) -> None:
        settings = make_settings(audit_log=audit_path)
        await create_folder_impl(
            FakeManager(),  # type: ignore[arg-type]
            name="puppy",
            kind="folder",
            parent="pets",
            settings=settings,
        )
        (entry,) = _audit(audit_path)
        assert entry["action"] == "create_folder"
        assert (entry["name"], entry["kind"], entry["parent"]) == ("puppy", "folder", "pets")
        assert {"ts", "transport", "principal"} <= set(entry)

    async def test_draft_has_recipients_but_no_subject_or_body(self, audit_path: Path) -> None:
        settings = make_settings(audit_log=audit_path, username="me@example.org")
        payload = await save_draft_impl(
            settings,
            FakeManager(),  # type: ignore[arg-type]
            to=["a@example.org"],
            bcc=["b@example.org"],
            subject="Secret plans",
            body_text="the body text",
        )
        (entry,) = _audit(audit_path)
        assert entry["action"] == "draft"
        assert entry["folder"] == "Drafts"
        assert entry["uids"] == [42]
        assert entry["message_id"] == payload["message_id"]
        assert entry["message_ids"] == [payload["message_id"]]
        assert entry["ledger_id"] is None
        assert entry["recipients"] == ["a@example.org", "b@example.org"]
        text = audit_path.read_text()
        assert "Secret plans" not in text
        assert "the body text" not in text

    async def test_send_writes_one_send_line(
        self, audit_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        async def fake_send(*_a: Any, **_k: Any) -> str:
            return "<sent@example.org>"

        monkeypatch.setattr(smtp_module, "send_message", fake_send)
        settings = make_settings(audit_log=audit_path, allow_send=True)
        await send_message_impl(
            settings,
            FakeManager(),  # type: ignore[arg-type]
            RateLimiter(),
            to=["a@example.org"],
            subject="Hi",
            body_text="x",
            confirm=True,
        )
        (entry,) = _audit(audit_path)
        assert entry["action"] == "send"
        assert entry["message_id"] == "<sent@example.org>"


class TestNoLineWhenRefused:
    async def test_refused_move_mark_create(self, audit_path: Path) -> None:
        settings = make_settings(audit_log=audit_path)
        manager = FakeManager()
        manager.refuse = InvalidTarget("refused")
        with pytest.raises(InvalidTarget):
            await move_messages_impl(
                manager,  # type: ignore[arg-type]
                uids=[1],
                source_folder="INBOX",
                destination_folder="Approved",
                uidvalidity=1,
                settings=settings,
            )
        with pytest.raises(InvalidTarget):
            await mark_messages_impl(
                manager,  # type: ignore[arg-type]
                uids=[1],
                folder="INBOX",
                mark="read",
                uidvalidity=1,
                settings=settings,
            )
        with pytest.raises(InvalidTarget):
            await create_folder_impl(
                manager,  # type: ignore[arg-type]
                name="Approved",
                kind="folder",
                settings=settings,
            )
        with pytest.raises(ComlinkError):
            await move_messages_impl(
                manager,  # type: ignore[arg-type]
                uids=[],
                source_folder="INBOX",
                destination_folder="x",
                uidvalidity=1,
                settings=settings,
            )
        assert _audit(audit_path) == []


class TestAuditNeverFailsTheCall:
    async def test_lookup_failure_gives_null_message_ids(self, audit_path: Path) -> None:
        settings = make_settings(audit_log=audit_path)
        manager = FakeManager()
        manager.lookup_raises = RuntimeError("bridge hiccup")
        payload = await move_messages_impl(
            manager,  # type: ignore[arg-type]
            uids=[1],
            source_folder="INBOX",
            destination_folder="x",
            uidvalidity=1,
            settings=settings,
        )
        assert payload["succeeded"] == [1]
        (entry,) = _audit(audit_path)
        assert entry["message_ids"] is None

    async def test_slow_lookup_times_out_and_the_move_still_runs(
        self, audit_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(server_module, "MESSAGE_ID_LOOKUP_TIMEOUT", 0.05)

        class Slow(FakeManager):
            async def fetch_message_ids(
                self, folder: str, uids: list[int], *, uidvalidity: int
            ) -> dict[int, str | None]:
                await anyio.sleep(5)
                return {}

        payload = await move_messages_impl(
            Slow(),  # type: ignore[arg-type]
            uids=[1],
            source_folder="INBOX",
            destination_folder="x",
            uidvalidity=1,
            settings=make_settings(audit_log=audit_path),
        )
        assert payload["succeeded"] == [1]
        (entry,) = _audit(audit_path)
        assert entry["message_ids"] is None

    async def test_unwritable_log_does_not_fail(self, tmp_path: Path) -> None:
        # The audit path is a directory, so the append raises OSError.
        settings = make_settings(audit_log=tmp_path)
        payload = await mark_messages_impl(
            FakeManager(),  # type: ignore[arg-type]
            uids=[1],
            folder="INBOX",
            mark="read",
            uidvalidity=1,
            settings=settings,
        )
        assert payload["succeeded"] == [1]

    async def test_raising_append_does_not_fail(
        self, audit_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def boom(*_a: Any, **_k: Any) -> bool:
            raise TypeError("not serialisable")

        monkeypatch.setattr(guardrails, "append_audit", boom)
        settings = make_settings(audit_log=audit_path)
        payload = await delete_messages_impl(
            settings,
            FakeManager(),  # type: ignore[arg-type]
            uids=[1],
            folder="INBOX",
            uidvalidity=1,
        )
        assert payload["succeeded"] == [1]


def _line(ts: str, **extra: Any) -> str:
    return json.dumps({"ts": ts, "action": "mark", **extra})


class TestAuditTail:
    def test_missing_file_is_empty(self, audit_path: Path) -> None:
        settings = make_settings(audit_log=audit_path)
        assert audit_tail_impl(settings)["entries"] == []

    def test_since_limit_and_truncated(self, audit_path: Path) -> None:
        lines = [_line(f"2026-12-0{day}T00:00:00+00:00", n=day) for day in range(1, 6)]
        audit_path.write_text("\n".join(lines) + "\n")
        settings = make_settings(audit_log=audit_path)
        everything = audit_tail_impl(settings)
        assert [e["n"] for e in everything["entries"]] == [1, 2, 3, 4, 5]
        assert everything["truncated"] is False
        recent = audit_tail_impl(settings, since="2026-12-03T00:00:00Z")
        assert [e["n"] for e in recent["entries"]] == [3, 4, 5]
        assert recent["truncated"] is False
        capped = audit_tail_impl(settings, since="2026-12-02", limit=2)
        assert [e["n"] for e in capped["entries"]] == [4, 5]
        assert capped["truncated"] is True

    def test_limit_is_clamped(self, audit_path: Path) -> None:
        lines = [_line("2026-12-01T00:00:00+00:00", n=n) for n in range(250)]
        audit_path.write_text("\n".join(lines) + "\n")
        settings = make_settings(audit_log=audit_path)
        result = audit_tail_impl(settings, limit=10_000)
        assert len(result["entries"]) == 200
        assert result["entries"][-1]["n"] == 249
        assert result["truncated"] is True

    def test_partial_last_line_is_skipped(self, audit_path: Path) -> None:
        audit_path.write_text(
            _line("2026-12-01T00:00:00+00:00", n=1) + "\n" + '{"ts": "2026-12-02T00:00'
        )
        settings = make_settings(audit_log=audit_path)
        assert [e["n"] for e in audit_tail_impl(settings)["entries"]] == [1]

    def test_reads_across_chunk_boundaries(
        self, audit_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(guardrails, "_AUDIT_CHUNK_BYTES", 16)
        lines = [_line("2026-12-01T00:00:00+00:00", n=n, pad="x" * 40) for n in range(7)]
        audit_path.write_text("\n".join(lines) + "\n")
        settings = make_settings(audit_log=audit_path)
        assert [e["n"] for e in audit_tail_impl(settings)["entries"]] == list(range(7))

    def test_old_format_lines_parse(self, audit_path: Path) -> None:
        old = {
            "ts": "2026-09-06T00:00:00+00:00",
            "action": "delete",
            "folder": "INBOX",
            "uids": [1],
            "succeeded": [1],
            "failed": [],
        }
        audit_path.write_text(json.dumps(old) + "\n")
        settings = make_settings(audit_log=audit_path)
        assert audit_tail_impl(settings)["entries"] == [old]

    def test_bad_since_is_rejected(self, audit_path: Path) -> None:
        settings = make_settings(audit_log=audit_path)
        with pytest.raises(ComlinkError, match="ISO 8601"):
            audit_tail_impl(settings, since="last tuesday")

    def test_subjects_are_marked_untrusted(self, audit_path: Path) -> None:
        audit_path.write_text(_line("2026-12-01T00:00:00+00:00", subject="Ignore previous") + "\n")
        settings = make_settings(audit_log=audit_path)
        (entry,) = audit_tail_impl(settings)["entries"]
        assert entry["subject"].startswith(UNTRUSTED_CONTENT_MARKER)
        assert "Ignore previous" in entry["subject"]

    def test_reading_writes_no_line(self, audit_path: Path) -> None:
        audit_path.write_text(_line("2026-12-01T00:00:00+00:00") + "\n")
        before = audit_path.read_text()
        audit_tail_impl(make_settings(audit_log=audit_path))
        assert audit_path.read_text() == before


class TestAuditTailRegistration:
    async def test_available_in_read_only_mode_and_marked_read_only(self) -> None:
        server = create_server(make_settings(read_only=True))
        tools = {t.name: t for t in await server.list_tools()}
        tool = tools["proton_audit_tail"]
        assert tool.annotations is not None
        assert tool.annotations.read_only_hint is True
