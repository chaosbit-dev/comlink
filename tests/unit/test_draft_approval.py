"""Draft-then-approve (§6, §7): ledger, proton_list_drafts, proton_send_draft.

Impl-layer tests drive the real pipeline against a fake mailbox that models Drafts and
the Approved folder (Brandon's move happens "in Proton", outside any Comlink tool) and
explodes on any IMAP write. The tool-level tests drive the in-process MCP client.
"""

from __future__ import annotations

import asyncio
import json
import time
from collections.abc import Callable
from email import message_from_bytes
from email.message import EmailMessage
from email.policy import default as default_policy
from pathlib import Path
from typing import Any

import pytest
from mcp import Client

import comlink.bridge.smtp as smtp_module
from comlink.accounts import AccountPool
from comlink.config import ComlinkSettings
from comlink.drafts import DraftLedger, content_fingerprint
from comlink.errors import SendBlocked
from comlink.guardrails import RateLimiter
from comlink.server import (
    create_server,
    list_drafts_impl,
    save_draft_impl,
    send_draft_impl,
)

from ..conftest import make_settings
from .conftest import FakeBridgeState

BRANDON = "brandon@chaosbit.dev"
KAMINO = "kamino@chaosbit.dev"
OUTSIDER = "someone@example.org"


class FakeMailbox:
    """Drafts + Approved for one address. Any IMAP write besides APPEND-to-Drafts detonates."""

    def __init__(self, *, strip_bcc: bool = False, rewrite_id: bool = False) -> None:
        self.drafts: dict[int, bytes] = {}
        self.approved: dict[int, bytes] | None = {}
        self.strip_bcc = strip_bcc
        self.rewrite_id = rewrite_id
        self._uid = 100
        self.reads: list[str] = []

    async def append_draft(self, raw: bytes, message_id: str) -> int:
        msg = message_from_bytes(raw, policy=default_policy)
        if self.strip_bcc:
            del msg["Bcc"]
        if self.rewrite_id:
            del msg["Message-ID"]
            msg["Message-ID"] = f"<internal{self._uid}@protonmail.internalid>"
        self._uid += 1
        self.drafts[self._uid] = msg.as_bytes()
        return self._uid

    async def fetch_raw_messages(
        self,
        where: str,
        *,
        uids: list[int] | None = None,
        headers_only: bool = False,
        cap: int = 50,
    ) -> list[tuple[int, bytes]] | None:
        self.reads.append(where)
        store = self.drafts if where == "drafts" else self.approved
        if store is None:
            return None
        rows = [(uid, raw) for uid, raw in sorted(store.items()) if uids is None or uid in uids]
        if headers_only:
            rows = [(uid, raw.split(b"\n\n", 1)[0] + b"\n\n") for uid, raw in rows]
        return rows[-cap:]

    def approve(self, uid: int, edit: Callable[[EmailMessage], None] | None = None) -> int:
        """What Brandon does in a Proton client: move a draft into Approved."""
        raw = self.drafts.pop(uid)
        if edit is not None:
            msg = message_from_bytes(raw, policy=default_policy)
            edit(msg)
            raw = msg.as_bytes()
        assert self.approved is not None
        self.approved[uid] = raw
        return uid

    def __getattr__(self, name: str) -> Any:
        raise AssertionError(f"send_draft path must not use IMAP.{name} (§3.6)")


class Env:
    def __init__(self, tmp_path: Path, box: FakeMailbox, **overrides: object) -> None:
        values: dict[str, object] = {
            "username": BRANDON,
            "send_allowlist": BRANDON,  # an outsider is NOT allowlisted
            "audit_log": tmp_path / "audit.jsonl",
        }
        values.update(overrides)
        self.settings: ComlinkSettings = make_settings(**values)
        self.box = box
        self.pool = AccountPool(self.settings, managers={BRANDON: box})  # type: ignore[dict-item]
        self.ledger = DraftLedger.from_settings(self.settings)
        self.limiter = RateLimiter()
        self.audit_path = tmp_path / "audit.jsonl"

    async def save(self, **kwargs: Any) -> dict[str, Any]:
        kwargs.setdefault("to", [OUTSIDER])
        kwargs.setdefault("subject", "Hello")
        kwargs.setdefault("body_text", "Body text")
        return await save_draft_impl(
            self.settings,
            self.box,  # type: ignore[arg-type]
            pool=self.pool,
            ledger=self.ledger,
            **kwargs,
        )

    async def send(self, key: str, *, confirm: bool = True, **kwargs: Any) -> dict[str, Any]:
        return await send_draft_impl(
            self.settings,
            self.pool,
            self.limiter,
            self.ledger,
            message_id=key,
            confirm=confirm,
            **kwargs,
        )

    async def listing(self, **kwargs: Any) -> list[dict[str, Any]]:
        out = await list_drafts_impl(self.settings, self.pool, self.ledger, **kwargs)
        return out["drafts"]  # type: ignore[no-any-return]

    def audit(self, action: str | None = "send") -> list[dict[str, Any]]:
        """Audit lines of one action (saving a draft also writes a ``draft`` line)."""
        if not self.audit_path.exists():
            return []
        lines = [json.loads(line) for line in self.audit_path.read_text().splitlines()]
        return [line for line in lines if action is None or line["action"] == action]


@pytest.fixture
def smtp_calls(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    calls: list[dict[str, Any]] = []

    async def fake_send(
        settings: ComlinkSettings,
        password: str,
        message: EmailMessage,
        *,
        envelope_recipients: list[str],
        username: str | None = None,
    ) -> str:
        calls.append(
            {"message": message, "raw": message.as_bytes(), "envelope": envelope_recipients}
        )
        return str(message["Message-ID"])

    monkeypatch.setattr(smtp_module, "send_message", fake_send)
    return calls


def _uid_of(env: Env) -> int:
    (uid,) = env.box.drafts
    return uid


class TestSaveRecordsLedger:
    async def test_record_has_fields_and_no_body(self, tmp_path: Path) -> None:
        env = Env(tmp_path, FakeMailbox())
        saved = await env.save(
            cc=["c@example.org"], bcc=["hidden@example.org"], body_text="SECRET-BODY"
        )
        (record,) = env.ledger.records()
        assert record["ledger_id"] == saved["ledger_id"]
        assert record["message_id"] == saved["message_id"]
        assert record["from_address"] == BRANDON
        assert record["state"] == "pending"
        assert record["to"] == [OUTSIDER] and record["bcc"] == ["hidden@example.org"]
        assert record["subject"] == "Hello"
        assert record["bridge_uid"] == saved["uid"]
        assert record["bcc_persisted"] is True
        assert record["fingerprint"] == content_fingerprint(
            BRANDON, [OUTSIDER, "c@example.org", "hidden@example.org"], "Hello", "SECRET-BODY"
        )
        assert "SECRET-BODY" not in env.ledger.path.read_text()
        assert env.ledger.path.parent == tmp_path

    async def test_draft_carries_bcc_header_when_bridge_keeps_it(self, tmp_path: Path) -> None:
        env = Env(tmp_path, FakeMailbox())
        saved = await env.save(bcc=["hidden@example.org"])
        assert saved["bcc_dropped"] == []
        assert b"Bcc: hidden@example.org" in env.box.drafts[saved["uid"]]

    async def test_bridge_dropping_bcc_keeps_the_warning(self, tmp_path: Path) -> None:
        env = Env(tmp_path, FakeMailbox(strip_bcc=True))
        saved = await env.save(bcc=["hidden@example.org"])
        assert saved["bcc_dropped"] == ["hidden@example.org"]
        assert env.ledger.records()[0]["bcc_persisted"] is False

    async def test_unwritable_ledger_warns_and_draft_is_not_sendable(self, tmp_path: Path) -> None:
        env = Env(tmp_path, FakeMailbox())
        env.ledger.path.mkdir()  # a directory where the ledger file should be
        saved = await env.save()
        assert saved["ledger_id"] is None
        assert "ledger" in saved["warning"]

    async def test_principal_is_recorded(self, tmp_path: Path) -> None:
        from comlink.audit_context import reset_principal, set_principal

        env = Env(tmp_path, FakeMailbox())
        token = set_principal("brandon@example.com")
        try:
            await env.save()
        finally:
            reset_principal(token)
        assert env.ledger.records()[0]["principal"] == "brandon@example.com"


class TestSendApprovedDraft:
    async def test_save_approve_send_happy_path(
        self, tmp_path: Path, smtp_calls: list[dict[str, Any]]
    ) -> None:
        env = Env(tmp_path, FakeMailbox())
        saved = await env.save(bcc=["hidden@example.org"])
        (entry,) = await env.listing()
        assert (entry["state"], entry["location"]) == ("pending", "Drafts")
        env.box.approve(_uid_of(env))
        (entry,) = await env.listing()
        assert (entry["state"], entry["location"]) == ("approved", "Approved")

        result = await env.send(saved["message_id"])

        (call,) = smtp_calls
        # Allowlist bypassed (the outsider is not allowlisted), Bcc only in the envelope.
        assert call["envelope"] == [OUTSIDER, "hidden@example.org"]
        assert b"bcc" not in call["raw"].lower()
        assert b"hidden@example.org" not in call["raw"]
        sent = message_from_bytes(call["raw"], policy=default_policy)
        assert str(sent["Message-ID"]) != saved["message_id"]
        assert str(sent["Message-ID"]).endswith("@chaosbit.dev>")
        assert sent.get_body(("plain",)).get_content().strip() == "Body text"  # type: ignore[union-attr]
        assert result["message_id"] == str(sent["Message-ID"])
        assert result["recipients_edited"] is False
        (entry,) = await env.listing()
        assert entry["state"] == "sent"
        # Audited, with the draft linkage.
        # Exactly one line per mutation: the draft save, then the send-draft.
        assert [line["action"] for line in env.audit(None)] == ["draft", "send"]
        (audit,) = env.audit()
        assert audit["action"] == "send"
        assert audit["approved_draft"] is True
        assert audit["draft_message_id"] == saved["message_id"]
        assert audit["ledger_id"] == saved["ledger_id"]
        assert audit["recipients_edited"] is False
        assert audit["recipients"] == [OUTSIDER, "hidden@example.org"]
        assert "Body text" not in json.dumps(audit)
        # The draft stays where it is: nothing was written to IMAP (the fake would explode).
        assert env.box.approved and not env.box.drafts

    async def test_second_send_is_refused(
        self, tmp_path: Path, smtp_calls: list[dict[str, Any]]
    ) -> None:
        env = Env(tmp_path, FakeMailbox())
        saved = await env.save()
        env.box.approve(_uid_of(env))
        await env.send(saved["message_id"])
        with pytest.raises(SendBlocked, match="already sent"):
            await env.send(saved["message_id"])
        assert len(smtp_calls) == 1

    async def test_lookup_by_ledger_id(
        self, tmp_path: Path, smtp_calls: list[dict[str, Any]]
    ) -> None:
        env = Env(tmp_path, FakeMailbox())
        saved = await env.save()
        env.box.approve(_uid_of(env))
        await env.send(saved["ledger_id"])
        assert len(smtp_calls) == 1

    async def test_confirm_required(self, tmp_path: Path, smtp_calls: list[dict[str, Any]]) -> None:
        env = Env(tmp_path, FakeMailbox())
        saved = await env.save()
        env.box.approve(_uid_of(env))
        with pytest.raises(SendBlocked, match="confirm must be set to true"):
            await env.send(saved["message_id"], confirm=False)
        assert not smtp_calls

    async def test_attachments_and_threading_headers_survive(
        self, tmp_path: Path, smtp_calls: list[dict[str, Any]]
    ) -> None:
        env = Env(tmp_path, FakeMailbox())
        saved = await env.save()

        def edit(msg: EmailMessage) -> None:
            msg["In-Reply-To"] = "<parent@example.org>"
            msg["References"] = "<root@example.org> <parent@example.org>"
            msg.add_attachment(b"PDFDATA", maintype="application", subtype="pdf", filename="a.pdf")

        env.box.approve(_uid_of(env), edit)
        await env.send(saved["message_id"])
        sent = message_from_bytes(smtp_calls[0]["raw"], policy=default_policy)
        assert str(sent["In-Reply-To"]) == "<parent@example.org>"
        assert "<root@example.org>" in str(sent["References"])
        assert [p.get_filename() for p in sent.iter_attachments()] == ["a.pdf"]


class TestRefusals:
    async def test_not_in_ledger(self, tmp_path: Path, smtp_calls: list[dict[str, Any]]) -> None:
        env = Env(tmp_path, FakeMailbox())
        await env.save()
        env.box.approve(_uid_of(env))
        with pytest.raises(SendBlocked, match="not a draft saved by Comlink"):
            await env.send("<never-saved@chaosbit.dev>")
        assert not smtp_calls

    async def test_missing_ledger_means_nothing_sendable(
        self, tmp_path: Path, smtp_calls: list[dict[str, Any]]
    ) -> None:
        env = Env(tmp_path, FakeMailbox())
        saved = await env.save()
        env.box.approve(_uid_of(env))
        env.ledger.path.unlink()
        with pytest.raises(SendBlocked, match="not a draft saved by Comlink"):
            await env.send(saved["message_id"])
        assert await env.listing() == []
        assert not smtp_calls

    async def test_corrupt_ledger_lines_are_skipped_and_kept(
        self, tmp_path: Path, smtp_calls: list[dict[str, Any]]
    ) -> None:
        env = Env(tmp_path, FakeMailbox())
        env.ledger.path.write_text("{not json\n[1,2]\n")
        saved = await env.save()
        env.box.approve(_uid_of(env))
        await env.send(saved["message_id"])
        lines = env.ledger.path.read_text().splitlines()
        assert lines[:2] == ["{not json", "[1,2]"]
        assert json.loads(lines[2])["state"] == "sent"

    async def test_still_in_drafts(self, tmp_path: Path, smtp_calls: list[dict[str, Any]]) -> None:
        env = Env(tmp_path, FakeMailbox())
        saved = await env.save()
        with pytest.raises(SendBlocked, match=r"Ask Brandon to approve.*wait about two minutes"):
            await env.send(saved["message_id"])
        assert not smtp_calls
        assert env.ledger.records()[0]["state"] == "pending"

    async def test_no_approved_folder(
        self, tmp_path: Path, smtp_calls: list[dict[str, Any]]
    ) -> None:
        box = FakeMailbox()
        box.approved = None
        env = Env(tmp_path, box)
        saved = await env.save()
        with pytest.raises(SendBlocked, match="no top-level 'Approved' folder"):
            await env.send(saved["message_id"])

    async def test_wrong_address(self, tmp_path: Path, smtp_calls: list[dict[str, Any]]) -> None:
        env = Env(
            tmp_path,
            FakeMailbox(),
            accounts=f"{BRANDON},{KAMINO}",
            username="",
            password=None,
            password_command='printf "%s" "$COMLINK_ACCOUNT"',
        )
        other = FakeMailbox()
        env.pool = AccountPool(env.settings, managers={BRANDON: env.box, KAMINO: other})  # type: ignore[dict-item]
        saved = await env.save(from_address=BRANDON)
        env.box.approve(_uid_of(env))
        with pytest.raises(SendBlocked, match=f"belongs to {BRANDON}, not {KAMINO}"):
            await env.send(saved["message_id"], from_address=KAMINO)
        assert not smtp_calls

    async def test_read_only_address(
        self, tmp_path: Path, smtp_calls: list[dict[str, Any]]
    ) -> None:
        env = Env(tmp_path, FakeMailbox(), no_send_addresses=BRANDON)
        saved = await env.save()
        env.box.approve(_uid_of(env))
        with pytest.raises(SendBlocked, match="read-only"):
            await env.send(saved["message_id"])

    async def test_sending_state_is_never_resent(
        self, tmp_path: Path, smtp_calls: list[dict[str, Any]]
    ) -> None:
        env = Env(tmp_path, FakeMailbox())
        saved = await env.save()
        env.box.approve(_uid_of(env))
        assert env.ledger.transition(saved["ledger_id"], "pending", "sending")
        with pytest.raises(SendBlocked, match="may already have gone out"):
            await env.send(saved["message_id"])
        assert not smtp_calls
        (entry,) = await env.listing()
        assert entry["state"] == "sending"

    async def test_content_only_match_with_a_twin_draft_is_ambiguous(
        self, tmp_path: Path, smtp_calls: list[dict[str, Any]]
    ) -> None:
        # Bridge rewrote the id, and two saved drafts have identical content: one
        # approval must not be claimable by (or re-used for) the other.
        env = Env(tmp_path, FakeMailbox())
        first = await env.save()
        await env.save()
        uid = min(env.box.drafts)

        def new_id(msg: EmailMessage) -> None:
            del msg["Message-ID"]
            msg["Message-ID"] = "<unrelated@protonmail.internalid>"

        env.box.approve(uid, new_id)
        with pytest.raises(SendBlocked, match="identical content"):
            await env.send(first["message_id"])
        assert not smtp_calls


class TestOutgoingHeaders:
    async def test_bridge_and_client_headers_are_not_forwarded(
        self, tmp_path: Path, smtp_calls: list[dict[str, Any]]
    ) -> None:
        env = Env(tmp_path, FakeMailbox())
        saved = await env.save()

        def edit(msg: EmailMessage) -> None:
            msg["X-Pm-Internal-Id"] = "secret-internal"
            msg["X-Pm-Draft-Id"] = "d1"
            msg["Received"] = "from internal"
            msg["Reply-To"] = "reply@example.org"

        env.box.approve(_uid_of(env), edit)
        await env.send(saved["message_id"])
        sent = message_from_bytes(smtp_calls[0]["raw"], policy=default_policy)
        assert b"secret-internal" not in smtp_calls[0]["raw"]
        assert "X-Pm-Draft-Id" not in sent and "Received" not in sent
        assert str(sent["Reply-To"]) == "reply@example.org"
        assert str(sent["Subject"]) == "Hello"


class TestApprovalReplay:
    """An approval is used once: a new draft must not re-use an approved message."""

    @staticmethod
    def _edit_body(msg: EmailMessage) -> None:
        msg.set_content("Body Brandon edited in the app")

    async def test_copy_of_edited_sent_message_cannot_replay_the_approval(
        self, tmp_path: Path, smtp_calls: list[dict[str, Any]]
    ) -> None:
        env = Env(tmp_path, FakeMailbox())
        a = await env.save()
        env.box.approve(_uid_of(env), self._edit_body)  # id kept, content now differs
        await env.send(a["message_id"])
        # The agent reads the approved message and saves a draft with exactly that content.
        b = await env.save(body_text="Body Brandon edited in the app")
        with pytest.raises(SendBlocked, match="Ask Brandon to approve"):
            await env.send(b["message_id"])
        assert len(smtp_calls) == 1
        assert env.ledger.records()[1]["state"] == "pending"

    async def test_copy_of_edited_approval_before_the_original_is_sent(
        self, tmp_path: Path, smtp_calls: list[dict[str, Any]]
    ) -> None:
        env = Env(tmp_path, FakeMailbox())
        a = await env.save()
        env.box.approve(_uid_of(env), self._edit_body)
        b = await env.save(body_text="Body Brandon edited in the app")
        with pytest.raises(SendBlocked):
            await env.send(b["message_id"])
        await env.send(a["message_id"])  # the original owner still gets it
        assert len(smtp_calls) == 1

    async def test_fingerprint_matched_approval_is_claimed_when_sent(
        self, tmp_path: Path, smtp_calls: list[dict[str, Any]]
    ) -> None:
        env = Env(tmp_path, FakeMailbox())
        a = await env.save()

        def new_id(msg: EmailMessage) -> None:
            del msg["Message-ID"]
            msg["Message-ID"] = "<rewritten@protonmail.internalid>"

        env.box.approve(_uid_of(env), new_id)
        await env.send(a["message_id"])
        await env.save()  # identical content again
        (_a, b) = env.ledger.records()
        with pytest.raises(SendBlocked):
            await env.send(b["message_id"])
        assert len(smtp_calls) == 1

    async def test_ledger_line_missing_from_address_is_skipped_not_fatal(
        self, tmp_path: Path
    ) -> None:
        env = Env(tmp_path, FakeMailbox())
        env.ledger.path.write_text('{"ledger_id": "x", "message_id": "<x>", "state": "pending"}\n')
        await env.save()
        assert len(await env.listing()) == 1


class TestMatchChain:
    async def test_matches_by_bridge_id(
        self, tmp_path: Path, smtp_calls: list[dict[str, Any]]
    ) -> None:
        env = Env(tmp_path, FakeMailbox(rewrite_id=True))
        saved = await env.save()
        record = env.ledger.records()[0]
        assert record["bridge_message_id"].endswith("@protonmail.internalid>")
        assert record["bridge_message_id"] != saved["message_id"]
        env.box.approve(_uid_of(env))
        await env.send(saved["message_id"])
        sent = message_from_bytes(smtp_calls[0]["raw"], policy=default_policy)
        # A fresh RFC id is assigned, never the internal one.
        assert "internalid" not in str(sent["Message-ID"])

    async def test_matches_by_fingerprint_when_id_changes(
        self, tmp_path: Path, smtp_calls: list[dict[str, Any]]
    ) -> None:
        env = Env(tmp_path, FakeMailbox())
        saved = await env.save()

        def new_id(msg: EmailMessage) -> None:
            del msg["Message-ID"]
            msg["Message-ID"] = "<after-edit@protonmail.internalid>"

        env.box.approve(_uid_of(env), new_id)
        await env.send(saved["message_id"])
        assert len(smtp_calls) == 1

    async def test_edited_recipients_send_as_edited_and_are_audited(
        self, tmp_path: Path, smtp_calls: list[dict[str, Any]]
    ) -> None:
        env = Env(tmp_path, FakeMailbox())
        saved = await env.save()

        def edit(msg: EmailMessage) -> None:
            del msg["To"]
            msg["To"] = "edited@example.org"

        env.box.approve(_uid_of(env), edit)
        result = await env.send(saved["message_id"])
        assert smtp_calls[0]["envelope"] == ["edited@example.org"]
        assert result["recipients_edited"] is True
        assert env.audit()[0]["recipients_edited"] is True


class TestBccDraft:
    async def test_bcc_only_draft_sends_via_envelope(
        self, tmp_path: Path, smtp_calls: list[dict[str, Any]]
    ) -> None:
        env = Env(tmp_path, FakeMailbox())
        saved = await env.save(to=[], bcc=["only@example.org"])
        env.box.approve(_uid_of(env))
        await env.send(saved["message_id"])
        assert smtp_calls[0]["envelope"] == ["only@example.org"]
        assert b"only@example.org" not in smtp_calls[0]["raw"]

    async def test_bcc_only_draft_refused_when_bridge_dropped_bcc(
        self, tmp_path: Path, smtp_calls: list[dict[str, Any]]
    ) -> None:
        env = Env(tmp_path, FakeMailbox(strip_bcc=True))
        saved = await env.save(to=[], bcc=["only@example.org"])
        assert saved["bcc_dropped"] == ["only@example.org"]
        env.box.approve(_uid_of(env))
        with pytest.raises(SendBlocked, match="Bridge dropped the Bcc header"):
            await env.send(saved["message_id"])
        assert not smtp_calls
        assert env.ledger.records()[0]["state"] == "pending"


class TestRateLimitAndFailure:
    async def test_rate_limit_applies_to_approved_drafts(
        self, tmp_path: Path, smtp_calls: list[dict[str, Any]]
    ) -> None:
        env = Env(tmp_path, FakeMailbox(), send_max_per_hour=1)
        a = await env.save(subject="A", body_text="a")
        b = await env.save(subject="B", body_text="b")
        for uid in list(env.box.drafts):
            env.box.approve(uid)
        await env.send(a["message_id"])
        with pytest.raises(SendBlocked, match="rate limit"):
            await env.send(b["message_id"])
        assert len(smtp_calls) == 1
        # The refused draft is still pending: no state change without a slot.
        assert [r["state"] for r in env.ledger.records()] == ["sent", "pending"]

    async def test_failed_smtp_releases_slot_and_leaves_pending(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        env = Env(tmp_path, FakeMailbox(), send_max_per_hour=1)
        saved = await env.save()
        env.box.approve(_uid_of(env))

        async def boom(*_a: Any, **_k: Any) -> str:
            raise SendBlocked("smtp down")

        monkeypatch.setattr(smtp_module, "send_message", boom)
        with pytest.raises(SendBlocked, match="smtp down"):
            await env.send(saved["message_id"])
        assert env.ledger.records()[0]["state"] == "pending"
        assert env.limiter.remaining_budget(time.monotonic(), 1) == 1
        assert env.audit() == []

        calls: list[Any] = []

        async def ok(settings: Any, password: Any, message: Any, **_k: Any) -> str:
            calls.append(message)
            return str(message["Message-ID"])

        monkeypatch.setattr(smtp_module, "send_message", ok)
        await env.send(saved["message_id"])
        assert len(calls) == 1

    async def test_crash_between_sending_and_sent_is_never_resent(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        env = Env(tmp_path, FakeMailbox())
        saved = await env.save()
        env.box.approve(_uid_of(env))

        async def cancelled(*_a: Any, **_k: Any) -> str:
            raise asyncio.CancelledError

        monkeypatch.setattr(smtp_module, "send_message", cancelled)
        with pytest.raises(asyncio.CancelledError):
            await env.send(saved["message_id"])
        assert env.ledger.records()[0]["state"] == "sending"
        # Whether it went out is unknown, so the rate slot stays spent (fail closed).
        assert env.limiter.remaining_budget(time.monotonic(), 5) == 4
        # A restarted process reads the same ledger and still refuses.
        restarted = DraftLedger(env.ledger.path)
        assert restarted.records()[0]["state"] == "sending"
        with pytest.raises(SendBlocked, match="may already have gone out"):
            await env.send(saved["message_id"])


class TestLedgerFile:
    def test_transition_is_atomic_and_leaves_no_temp_file(self, tmp_path: Path) -> None:
        ledger = DraftLedger(tmp_path / "drafts.jsonl")
        ledger.add(
            {"ledger_id": "a", "message_id": "<a>", "from_address": BRANDON, "state": "pending"}
        )
        assert ledger.transition("a", "pending", "sending")
        assert not ledger.transition("a", "pending", "sending")  # only one claimant wins
        assert [p.name for p in tmp_path.iterdir()] == ["drafts.jsonl"]
        assert ledger.records()[0]["state"] == "sending"

    def test_survives_restart(self, tmp_path: Path) -> None:
        DraftLedger(tmp_path / "drafts.jsonl").add(
            {"ledger_id": "a", "message_id": "<a>", "from_address": BRANDON}
        )
        assert DraftLedger(tmp_path / "drafts.jsonl").find("<a>") is not None

    def test_unreadable_file_yields_nothing(self, tmp_path: Path) -> None:
        path = tmp_path / "drafts.jsonl"
        path.write_bytes(b"\xff\xfe\x00bad")
        ledger = DraftLedger(path)
        assert ledger.records() == []
        assert ledger.find("<a>") is None


class TestListDrafts:
    async def test_missing_and_filtering(self, tmp_path: Path) -> None:
        env = Env(tmp_path, FakeMailbox())
        await env.save(subject="one")
        env.box.drafts.clear()  # gone from Drafts and never approved
        (entry,) = await env.listing()
        assert (entry["state"], entry["location"]) == ("missing", "gone")
        assert await env.listing(address="nobody@example.org") == []

    async def test_never_returns_bodies(self, tmp_path: Path) -> None:
        env = Env(tmp_path, FakeMailbox())
        await env.save(body_text="TOP-SECRET-BODY")
        assert "TOP-SECRET-BODY" not in json.dumps(await env.listing())


class TestClientVisible:
    """Through the in-process MCP client, as test_client_visible_errors.py does."""

    async def test_send_draft_refusal_text_arrives(self, tmp_path: Path) -> None:
        settings = make_settings(allow_send=True, audit_log=tmp_path / "audit.jsonl")
        async with Client(create_server(settings)) as client:
            result = await client.call_tool(
                "proton_send_draft", {"message_id": "<x@y>", "confirm": True}
            )
        assert result.is_error
        text = "".join(getattr(block, "text", "") for block in result.content)
        assert "not a draft saved by Comlink" in text

    async def test_list_drafts_works_through_the_client(self, tmp_path: Path) -> None:
        settings = make_settings(read_only=True, audit_log=tmp_path / "audit.jsonl")
        async with Client(create_server(settings)) as client:
            result = await client.call_tool("proton_list_drafts", {})
        assert not result.is_error
        assert json.loads(getattr(result.content[0], "text", ""))["drafts"] == []


class TestThroughTheToolsAndRealManager:
    """The registered tools over the real ImapConnectionManager and the fake Bridge.

    Folder names matter here (unlike FakeMailbox): the real exact-raw-name lookup of
    ``Folders/Approved`` is what decides whether a draft counts as approved.
    """

    @staticmethod
    def _settings(tmp_path: Path) -> ComlinkSettings:
        return make_settings(
            username=BRANDON,
            allow_send=True,
            send_allowlist=BRANDON,
            audit_log=tmp_path / "audit.jsonl",
        )

    @staticmethod
    async def _tool(client: Client, name: str, args: dict[str, Any]) -> tuple[bool, str]:
        result = await client.call_tool(name, args)
        return result.is_error, "".join(getattr(b, "text", "") for b in result.content)

    @staticmethod
    def _brandon_moves(bridge: FakeBridgeState, uid: int, raw_folder: str) -> None:
        """What Brandon does in a Proton client, outside any Comlink tool."""
        raw = bridge.raw_messages.pop(("Drafts", uid))
        bridge.search_uids["Drafts"].remove(uid)
        bridge.raw_messages[(raw_folder, uid)] = raw
        bridge.search_uids.setdefault(raw_folder, []).append(uid)

    async def test_save_approve_send_then_second_send_refused(
        self,
        tmp_path: Path,
        bridge: FakeBridgeState,
        smtp_calls: list[dict[str, Any]],
    ) -> None:
        bridge.stateful_append = True
        bridge.folders += [((), "Drafts"), ((), "Folders/Approved")]
        settings = self._settings(tmp_path)
        async with Client(create_server(settings)) as client:
            err, text = await self._tool(
                client,
                "proton_save_draft",
                {
                    "to": [OUTSIDER],
                    "bcc": ["hidden@example.org"],
                    "subject": "Hi",
                    "body_text": "B",
                },
            )
            assert not err, text
            saved = json.loads(text)
            assert saved["ledger_id"] and saved["bcc_dropped"] == []
            # Registered tool wrote the ledger beside the audit log.
            assert DraftLedger(tmp_path / "drafts.jsonl").find(saved["message_id"]) is not None

            err, text = await self._tool(
                client, "proton_send_draft", {"message_id": saved["message_id"], "confirm": True}
            )
            assert err and "Ask Brandon to approve" in text

            self._brandon_moves(bridge, saved["uid"], "Folders/Approved")
            err, text = await self._tool(client, "proton_list_drafts", {})
            assert json.loads(text)["drafts"][0]["state"] == "approved"

            err, text = await self._tool(
                client, "proton_send_draft", {"message_id": saved["message_id"], "confirm": True}
            )
            assert not err, text
            assert smtp_calls[0]["envelope"] == [OUTSIDER, "hidden@example.org"]
            assert b"hidden@example.org" not in smtp_calls[0]["raw"]

            err, text = await self._tool(
                client, "proton_send_draft", {"message_id": saved["message_id"], "confirm": True}
            )
            assert err and "already sent" in text
            assert len(smtp_calls) == 1
        # Read-only against IMAP: nothing was appended to Sent/Approved or copied.
        assert [m for m, _r, _f in bridge.appended] == ["Drafts"]
        assert bridge.copies == [] and bridge.expunges == 0
        assert len(env_audit(tmp_path)) == 1

    @pytest.mark.parametrize("where", ["Folders/X/Approved", "Labels/Approved", "Folders/approved"])
    async def test_nested_label_or_wrong_case_approved_is_not_approval(
        self,
        tmp_path: Path,
        bridge: FakeBridgeState,
        smtp_calls: list[dict[str, Any]],
        where: str,
    ) -> None:
        bridge.stateful_append = True
        bridge.folders += [((), "Drafts"), ((), where)]
        async with Client(create_server(self._settings(tmp_path))) as client:
            _e, text = await self._tool(
                client, "proton_save_draft", {"to": [OUTSIDER], "body_text": "B"}
            )
            saved = json.loads(text)
            self._brandon_moves(bridge, saved["uid"], where)
            err, text = await self._tool(
                client, "proton_send_draft", {"message_id": saved["message_id"], "confirm": True}
            )
            assert err and "'Approved' folder" in text
            _e, text = await self._tool(client, "proton_list_drafts", {})
            assert json.loads(text)["drafts"][0]["state"] != "approved"
        assert smtp_calls == []

    async def test_approved_folder_exists_but_message_is_nested(
        self, tmp_path: Path, bridge: FakeBridgeState, smtp_calls: list[dict[str, Any]]
    ) -> None:
        bridge.stateful_append = True
        bridge.folders += [((), "Drafts"), ((), "Folders/Approved"), ((), "Folders/X/Approved")]
        async with Client(create_server(self._settings(tmp_path))) as client:
            _e, text = await self._tool(
                client, "proton_save_draft", {"to": [OUTSIDER], "body_text": "B"}
            )
            saved = json.loads(text)
            self._brandon_moves(bridge, saved["uid"], "Folders/X/Approved")
            err, text = await self._tool(
                client, "proton_send_draft", {"message_id": saved["message_id"], "confirm": True}
            )
            assert err and "not in the Approved folder" in text
        assert smtp_calls == []


def env_audit(tmp_path: Path) -> list[dict[str, Any]]:
    path = tmp_path / "audit.jsonl"
    if not path.exists():
        return []
    lines = [json.loads(line) for line in path.read_text().splitlines()]
    return [line for line in lines if line["action"] == "send"]
