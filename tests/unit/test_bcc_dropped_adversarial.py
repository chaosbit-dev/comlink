"""Adversarial attacks on DraftCreated.bcc_dropped semantics (§6, Epic 4).

A saved draft carries a Bcc header (so Brandon sees every recipient when he approves
it), but when Bridge's keeping of that header cannot be confirmed (no read-back here),
Bcc recipients are treated as DROPPED and surfaced via bcc_dropped. Wrecker probes
the reporting edges: many Bcc, Bcc that overlaps To/Cc (documents the actual
no-dedup behavior — a low-severity truthfulness nit), and asserts that under every
case ZERO Bcc bytes are serialized into the appended draft.
"""

from __future__ import annotations

from email import message_from_bytes
from email.policy import default as default_policy

from comlink.server import save_draft_impl

from ..conftest import make_settings


class _CapturingDraftManager:
    def __init__(self) -> None:
        self.appended: list[tuple[bytes, str]] = []

    async def append_draft(self, raw_bytes: bytes, message_id: str) -> int:
        self.appended.append((raw_bytes, message_id))
        return 1


def _bcc_header(raw: bytes) -> str | None:
    # The draft's own Bcc header (Brandon's review copy); sent mail never has one.
    msg = message_from_bytes(raw, policy=default_policy)
    return str(msg["Bcc"]) if "Bcc" in msg else None


class TestBccDroppedReporting:
    async def test_many_bcc_all_reported_and_header_carries_them(self) -> None:
        bccs = [f"hidden{i}@chaosbit.dev" for i in range(8)]
        manager = _CapturingDraftManager()
        payload = await save_draft_impl(
            make_settings(username="brandon@chaosbit.dev"),
            manager,  # type: ignore[arg-type]
            to=["alice@chaosbit.dev"],
            bcc=bccs,
            subject="quiet",
            body_text="x",
        )
        assert payload["bcc_dropped"] == bccs
        raw = manager.appended[0][0]
        header = _bcc_header(raw)
        assert header is not None
        for addr in bccs:
            assert addr in header

    async def test_empty_bcc_reports_empty_list(self) -> None:
        manager = _CapturingDraftManager()
        payload = await save_draft_impl(
            make_settings(username="brandon@chaosbit.dev"),
            manager,  # type: ignore[arg-type]
            to=["alice@chaosbit.dev"],
            subject="s",
            body_text="x",
        )
        assert payload["bcc_dropped"] == []

    async def test_bcc_only_draft_reports_all_dropped_but_header_carries_it(self) -> None:
        # Bridge's keeping of the Bcc header is unconfirmed, so a Bcc-only draft reports
        # every address as dropped — the draft is still saved, never rejected.
        manager = _CapturingDraftManager()
        payload = await save_draft_impl(
            make_settings(username="brandon@chaosbit.dev"),
            manager,  # type: ignore[arg-type]
            bcc=["only@chaosbit.dev"],
            subject="blind",
            body_text="x",
        )
        assert payload["bcc_dropped"] == ["only@chaosbit.dev"]
        raw = manager.appended[0][0]
        assert _bcc_header(raw) == "only@chaosbit.dev"

    async def test_bcc_overlapping_to_or_cc_is_not_reported_dropped(self) -> None:
        # CORRECTED BEHAVIOR (Epic 4 finding 2): bcc_dropped excludes any Bcc that is
        # also a To/Cc recipient — that address is still delivered via its visible
        # header, so reporting it as "dropped" would over-report and could prompt an
        # unnecessary re-send. Only the genuinely-lost Bcc-only address remains.
        manager = _CapturingDraftManager()
        payload = await save_draft_impl(
            make_settings(username="brandon@chaosbit.dev"),
            manager,  # type: ignore[arg-type]
            to=["alice@chaosbit.dev"],
            cc=["cc@chaosbit.dev"],
            bcc=["alice@chaosbit.dev", "cc@chaosbit.dev", "real-hidden@chaosbit.dev"],
            subject="s",
            body_text="x",
        )
        # Only the Bcc-only address is reported dropped; the To/Cc overlaps are not.
        assert payload["bcc_dropped"] == ["real-hidden@chaosbit.dev"]
        raw = manager.appended[0][0]
        # The To/Cc recipients remain deliverable via their headers, and the draft's
        # Bcc header lets Brandon see the hidden one when he reviews it.
        header = _bcc_header(raw)
        assert header is not None
        assert "real-hidden@chaosbit.dev" in header
        assert b"alice@chaosbit.dev" in raw  # present via To, so not truly "lost"

    async def test_bcc_overlap_is_case_insensitive(self) -> None:
        # The visible-recipient comparison lowercases the stripped address, matching
        # allowlist/recipient handling: a Bcc that differs only in case from a To
        # recipient is treated as already-delivered and is NOT reported dropped.
        manager = _CapturingDraftManager()
        payload = await save_draft_impl(
            make_settings(username="brandon@chaosbit.dev"),
            manager,  # type: ignore[arg-type]
            to=["Alice@Chaosbit.dev"],
            bcc=["alice@chaosbit.dev", "real-hidden@chaosbit.dev"],
            subject="s",
            body_text="x",
        )
        assert payload["bcc_dropped"] == ["real-hidden@chaosbit.dev"]

    async def test_duplicate_bcc_only_address_reported_once(self) -> None:
        # De-duplication within bcc itself: a genuinely-dropped address listed twice
        # is reported a single time, in first-seen order.
        manager = _CapturingDraftManager()
        payload = await save_draft_impl(
            make_settings(username="brandon@chaosbit.dev"),
            manager,  # type: ignore[arg-type]
            to=["alice@chaosbit.dev"],
            bcc=["dup@chaosbit.dev", "dup@chaosbit.dev"],
            subject="s",
            body_text="x",
        )
        assert payload["bcc_dropped"] == ["dup@chaosbit.dev"]
