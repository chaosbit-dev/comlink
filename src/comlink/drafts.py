"""Draft ledger and approved-draft matching (design doc §6 draft-then-approve, §7).

``proton_save_draft`` records every draft it writes in ``drafts.jsonl`` (beside the
audit log, on the same writable volume). ``proton_send_draft`` only ever sends a
draft that is in this ledger AND that Brandon has moved into the top-level
``Approved`` folder of the From address's mailbox. The ledger holds the fingerprint of
the content, never the body.

State changes rewrite the whole file through a temp file and ``os.replace`` under a
lock, so a reader never sees a half-written ledger. A missing or corrupt ledger
means "nothing sendable", never "everything sendable": unreadable lines are skipped
for lookups and kept verbatim on rewrite.
"""

from __future__ import annotations

import contextlib
import email
import email.policy
import hashlib
import json
import logging
import os
import threading
import uuid
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from email.message import EmailMessage
from email.utils import getaddresses, parseaddr
from pathlib import Path
from typing import Any

from comlink.config import ComlinkSettings, normalize_address

logger = logging.getLogger("comlink.drafts")

LEDGER_NAME = "drafts.jsonl"

PENDING = "pending"
SENDING = "sending"
SENT = "sent"


def ledger_timestamp() -> str:
    return datetime.now(UTC).isoformat()


def address_only(value: str) -> str:
    """``Name <A@B>`` → ``a@b`` (the comparison form used for recipients)."""
    _name, addr = parseaddr(value)
    return (addr or value).strip().lower()


def content_fingerprint(
    from_addr: str, recipients: Iterable[str], subject: str, body_text: str
) -> str:
    """sha256 over From, sorted recipients, Subject and body text (line-ending normalised)."""
    body = body_text.replace("\r\n", "\n").replace("\r", "\n").strip()
    payload = json.dumps(
        [
            address_only(from_addr),
            sorted({address_only(r) for r in recipients if r.strip()}),
            subject.strip(),
            body,
        ],
        ensure_ascii=False,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _header_addresses(msg: EmailMessage, name: str) -> list[str]:
    return [addr for _n, addr in getaddresses([str(h) for h in msg.get_all(name, [])]) if addr]


def message_recipients(msg: EmailMessage) -> dict[str, list[str]]:
    return {key: _header_addresses(msg, key.capitalize()) for key in ("to", "cc", "bcc")}


def message_body_text(msg: EmailMessage) -> str:
    part = msg.get_body(preferencelist=("plain",))
    if part is None:
        return ""
    try:
        return str(part.get_content())
    except (LookupError, ValueError):
        return ""


def message_fingerprint(msg: EmailMessage) -> str:
    recipients = message_recipients(msg)
    return content_fingerprint(
        str(msg.get("From", "")),
        [*recipients["to"], *recipients["cc"], *recipients["bcc"]],
        str(msg.get("Subject", "")),
        message_body_text(msg),
    )


def header_message_id(msg: EmailMessage) -> str:
    return str(msg.get("Message-ID", "")).strip()


class DraftLedger:
    """Append-and-update JSONL ledger of Comlink-made drafts."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._lock = threading.Lock()

    @classmethod
    def from_settings(cls, settings: ComlinkSettings) -> DraftLedger:
        return cls(settings.audit_log.expanduser().parent / LEDGER_NAME)

    # -- file plumbing ---------------------------------------------------------

    def _read_lines(self) -> list[str]:
        try:
            text = self.path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return []
        return [line for line in text.splitlines() if line.strip()]

    @staticmethod
    def _parse(line: str) -> dict[str, Any] | None:
        try:
            value = json.loads(line)
        except ValueError:
            return None
        # A record missing any field the code indexes is as good as unreadable.
        required = ("ledger_id", "message_id", "from_address")
        if isinstance(value, dict) and all(isinstance(value.get(k), str) for k in required):
            return value
        return None

    def _write_lines(self, lines: list[str]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_name(self.path.name + ".tmp")
        try:
            with tmp.open("w", encoding="utf-8") as handle:
                handle.write("".join(line + "\n" for line in lines))
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp, self.path)
        except BaseException:
            with contextlib.suppress(OSError):
                tmp.unlink()
            raise

    # -- operations ------------------------------------------------------------

    def records(self) -> list[dict[str, Any]]:
        """Every readable record, oldest first. Unreadable file or lines yield nothing."""
        with self._lock:
            try:
                lines = self._read_lines()
            except (OSError, UnicodeDecodeError) as exc:
                logger.warning("Draft ledger %s unreadable: %s", self.path, exc)
                return []
        records = [rec for line in lines if (rec := self._parse(line)) is not None]
        if len(records) != len(lines):
            logger.warning(
                "Draft ledger %s has %d unreadable line(s)", self.path, len(lines) - len(records)
            )
        return records

    def add(self, record: dict[str, Any]) -> None:
        """Append *record*. Raises OSError when the ledger cannot be written."""
        with self._lock:
            try:
                lines = self._read_lines()
            except UnicodeDecodeError:
                raise OSError(f"draft ledger {self.path} is not valid UTF-8") from None
            lines.append(json.dumps(record, ensure_ascii=False))
            self._write_lines(lines)

    def find(self, key: str) -> dict[str, Any] | None:
        """The record whose RFC Message-ID, Bridge id or ledger id is *key*, in that order."""
        key = key.strip()
        if not key:
            return None
        records = self.records()
        for field in ("message_id", "bridge_message_id", "ledger_id"):
            for record in records:
                if record.get(field) == key:
                    return record
        return None

    def transition(self, ledger_id: str, expected: str, new: str, **extra: Any) -> bool:
        """Atomically move a record from *expected* to *new*. False if it was not in *expected*.

        Raises OSError when the ledger cannot be written (nothing changed).
        """
        with self._lock:
            lines = self._read_lines()
            for index, line in enumerate(lines):
                record = self._parse(line)
                if record is None or record["ledger_id"] != ledger_id:
                    continue
                if record.get("state") != expected:
                    return False
                record.update(extra)
                record["state"] = new
                record["updated"] = ledger_timestamp()
                lines[index] = json.dumps(record, ensure_ascii=False)
                self._write_lines(lines)
                return True
        return False


@dataclass(slots=True)
class FolderMessage:
    """One message read from Approved or Drafts, reduced to what matching needs."""

    uid: int
    message: EmailMessage
    header_id: str
    fingerprint: str | None


def folder_message(uid: int, msg: EmailMessage, *, full: bool) -> FolderMessage:
    return FolderMessage(
        uid=uid,
        message=msg,
        header_id=header_message_id(msg),
        fingerprint=message_fingerprint(msg) if full else None,
    )


def match_record(
    record: dict[str, Any],
    messages: list[FolderMessage],
    all_records: list[dict[str, Any]],
) -> tuple[FolderMessage | None, bool]:
    """Find the message for *record*: RFC Message-ID, then Bridge id, then fingerprint.

    Returns (message, ambiguous). The fingerprint step never hands out an approval that
    is already spoken for: a message whose id belongs to another ledger record (an
    edited-in-place approval of that draft) or that another record already claimed when
    it sent is skipped, and so is one whose content another record shares. Sent drafts
    stay in Approved, so without this a new draft copying an approved (edited) message
    would replay the approval.
    """
    for field in ("message_id", "bridge_message_id"):
        wanted = record.get(field)
        if wanted:
            for msg in messages:
                if msg.header_id == wanted:
                    return msg, False
    fp = record.get("fingerprint")
    if not fp:
        return None, False
    others = [r for r in all_records if r.get("ledger_id") != record.get("ledger_id")]
    claimed_ids = {
        r[k]
        for r in others
        for k in ("message_id", "bridge_message_id", "claimed_header_id")
        if r.get(k)
    }
    claimed_fps = {r["claimed_fingerprint"] for r in others if r.get("claimed_fingerprint")}
    hits = [
        m
        for m in messages
        if m.fingerprint == fp
        and m.header_id not in claimed_ids
        and m.fingerprint not in claimed_fps
    ]
    if not hits:
        return None, False
    owner = normalize_address(str(record["from_address"]))
    twins = sum(
        1
        for r in all_records
        if r.get("fingerprint") == fp and normalize_address(str(r["from_address"])) == owner
    )
    if twins > 1:
        return None, True
    return hits[0], False


def recipients_differ(record: dict[str, Any], current: dict[str, list[str]]) -> bool:
    """Whether the recipients now in the message differ from those the ledger recorded."""
    saved = {address_only(a) for key in ("to", "cc", "bcc") for a in record.get(key, [])}
    now = {address_only(a) for key in ("to", "cc", "bcc") for a in current[key]}
    return saved != now


def new_ledger_id() -> str:

    return uuid.uuid4().hex


def parse_raw(raw: bytes) -> EmailMessage:
    """Parse stored message bytes with ``email.policy.default`` (bodies and attachments kept)."""
    return email.message_from_bytes(raw, policy=email.policy.default)
