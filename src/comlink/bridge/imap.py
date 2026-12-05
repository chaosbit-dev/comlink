"""IMAP connection manager and mailbox-name mapping (design doc §3, §4).

- ``imapclient`` is synchronous; every operation is offloaded with
  ``anyio.to_thread.run_sync`` and serialized behind a lock (IMAP connections
  are not concurrency-safe).
- Connects lazily, reconnects once on dropped connections.
- STARTTLS with ``verify`` (pinned cert via ``COMLINK_TLS_CERT_PATH``) or
  ``no-verify`` (localhost only, enforced at config validation).
- UIDVALIDITY rule (§3.5): UIDs are never cached across calls — every
  operation re-selects its mailbox within a single locked call.
"""

from __future__ import annotations

import contextlib
import email
import imaplib
import re
import ssl
import unicodedata
from collections.abc import Callable
from dataclasses import dataclass
from datetime import date, datetime
from typing import Any, Literal, TypeVar

import anyio
import anyio.to_thread
from imapclient import IMAPClient
from imapclient.exceptions import LoginError

from comlink.config import ComlinkSettings
from comlink.errors import (
    AuthFailed,
    BridgeUnavailable,
    ComlinkError,
    ConfigError,
    FolderNotFound,
    InvalidTarget,
    UidStale,
    redact,
)
from comlink.models import BatchResult, MailboxKind, UidResult

T = TypeVar("T")

FOLDER_PREFIX = "Folders/"
LABEL_PREFIX = "Labels/"
ALL_MAIL = "All Mail"
TRASH = "Trash"
SPAM = "Spam"

# System mailboxes that proton_delete_messages refuses to delete *from* (§7.3):
# delete already means "move to Trash", so these have no safe further destination.
PROTECTED_FROM_DELETE = frozenset({TRASH, SPAM})

PM_ID_FETCH_KEY = b"BODY.PEEK[HEADER.FIELDS (X-PM-INTERNAL-ID)]"
PM_ID_HEADER = "X-Pm-Internal-Id"
# Proton's id alphabet (base64url plus '='). The header is sender-controllable and
# imapclient sends a value without a space, quote or backslash as a bare atom, so anything
# outside this ("abc)", "x{5}") could break or stall the OR-chained SEARCH. A value
# that does not match is treated exactly like a missing header.
PM_ID_PATTERN = re.compile(r"[A-Za-z0-9_=-]{1,200}")
# System mailboxes that are views over other mail, never a message's real folder.
VIRTUAL_MAILBOXES = frozenset({ALL_MAIL, "Starred"})
# Verified live (2026-12-05 spike): one OR-chained SEARCH of 50 ids. Larger is untested.
MAX_OR_CHAIN = 50

SUMMARY_FETCH_KEYS = [b"ENVELOPE", b"FLAGS", b"RFC822.SIZE", b"BODYSTRUCTURE"]

# Mark → (flag, add?) mapping for proton_mark_messages (§6 Organize).
SEEN_FLAG = b"\\Seen"
FLAGGED_FLAG = b"\\Flagged"
DELETED_FLAG = b"\\Deleted"
DRAFT_FLAG = b"\\Draft"
DRAFTS = "Drafts"
# Brandon's approval signal for drafts (design doc §7): a top-level folder with exactly
# this name. No tool here may move into it or create it, so an agent can't self-approve.
APPROVED = "Approved"
APPROVED_RAW = FOLDER_PREFIX + APPROVED
DraftFolder = Literal["drafts", "approved"]
MarkAction = Literal["read", "unread", "flagged", "unflagged"]
_MARK_OPS: dict[MarkAction, tuple[bytes, bool]] = {
    "read": (SEEN_FLAG, True),
    "unread": (SEEN_FLAG, False),
    "flagged": (FLAGGED_FLAG, True),
    "unflagged": (FLAGGED_FLAG, False),
}


def is_approved_name(name: str) -> bool:
    """Whether *name* could name (or create) the ``Approved`` folder, loosely.

    Deliberately wider than the trusted folder itself: any case, surrounding
    whitespace, ``Folders/`` prefix or parent path (``X/Approved``) counts, so a
    refusal never depends on how a destination happens to resolve.
    """
    segments = [seg.strip() for seg in unicodedata.normalize("NFKC", name).split("/")]
    segments = [seg for seg in segments if seg]
    return bool(segments) and segments[-1].casefold() == APPROVED.casefold()


def has_approved_segment(name: str) -> bool:
    """Whether ANY path segment of *name* is ``Approved`` (same normalisation as above).

    For creation: the server creates every missing superior of a hierarchical name
    (``Approved/Sub`` makes ``Folders/Approved`` too), so only the last segment is not
    enough there.
    """
    segments = [seg.strip().casefold() for seg in unicodedata.normalize("NFKC", name).split("/")]
    return APPROVED.casefold() in segments


@dataclass(slots=True)
class Placement:
    """Where a message's other copies live: its labels and (optionally) its real folder."""

    labels: list[str]
    # The real folder and this copy's UID and UIDVALIDITY there (UIDs are per mailbox).
    folder: str | None = None
    folder_uid: int | None = None
    folder_uidvalidity: int | None = None


def or_chain_criteria(ids: list[str]) -> list[Any]:
    """SEARCH criteria matching any of *ids* by X-Pm-Internal-Id (prefix OR, built iteratively)."""
    terms = [["HEADER", PM_ID_HEADER, value] for value in ids]
    criteria: list[Any] = []
    for term in terms[:-1]:
        criteria.append("OR")
        criteria.extend(term)
    criteria.extend(terms[-1])
    return criteria


def _pm_ids(fetched: dict[int, dict[bytes, Any]]) -> dict[int, str]:
    """UID → X-Pm-Internal-Id from a BODY.PEEK header fetch; UIDs without one are omitted."""
    found: dict[int, str] = {}
    for uid, data in fetched.items():
        raw = next(
            (v for k, v in data.items() if k.startswith(b"BODY[") and isinstance(v, bytes)), None
        )
        if raw is None:
            continue
        header = email.message_from_bytes(raw).get(PM_ID_HEADER)
        value = str(header).strip() if header is not None else ""
        if PM_ID_PATTERN.fullmatch(value):
            found[uid] = value
    return found


def _uidvalidity(select_info: Any) -> int:
    """Read UIDVALIDITY from an imapclient ``select_folder`` response (§3.5)."""
    value = select_info.get(b"UIDVALIDITY") if isinstance(select_info, dict) else None
    if not isinstance(value, int):
        raise ComlinkError(
            "The IMAP server did not report UIDVALIDITY for the selected mailbox, so "
            "UIDs cannot be validated. No message was touched."
        )
    return value


# ---------------------------------------------------------------------------
# Mailbox-name mapping (§3.1)
# ---------------------------------------------------------------------------


def clean_mailbox_name(raw: str) -> tuple[str, MailboxKind]:
    """Bridge raw name → (clean name, kind). ``Folders/receipts`` → ``receipts``."""
    if raw.startswith(FOLDER_PREFIX):
        return raw[len(FOLDER_PREFIX) :], "folder"
    if raw.startswith(LABEL_PREFIX):
        return raw[len(LABEL_PREFIX) :], "label"
    return raw, "system"


def raw_mailbox_name(clean: str, kind: MailboxKind) -> str:
    """(clean name, kind) → Bridge raw name. Inverse of :func:`clean_mailbox_name`."""
    if kind == "folder":
        return FOLDER_PREFIX + clean
    if kind == "label":
        return LABEL_PREFIX + clean
    return clean


@dataclass(slots=True)
class MailboxEntry:
    raw: str
    name: str
    kind: MailboxKind
    delimiter: str = "/"  # hierarchy separator from LIST, used for nesting


@dataclass(slots=True)
class MailboxStatus:
    raw: str
    name: str
    kind: MailboxKind
    message_count: int
    unread_count: int


# ---------------------------------------------------------------------------
# Search criteria (§6)
# ---------------------------------------------------------------------------


def _parse_iso_date(value: str, param: str) -> date:
    try:
        return date.fromisoformat(value)
    except ValueError as exc:
        raise ComlinkError(
            f"Invalid {param!r} value {value!r}: expected an ISO date like 2026-06-01."
        ) from exc


def build_search_criteria(
    *,
    query: str | None = None,
    from_: str | None = None,
    to: str | None = None,
    subject: str | None = None,
    since: str | None = None,
    before: str | None = None,
    unread_only: bool = False,
    flagged_only: bool = False,
) -> list[Any]:
    """Translate tool parameters into IMAP SEARCH criteria."""
    criteria: list[Any] = []
    if unread_only:
        criteria.append("UNSEEN")
    if flagged_only:
        criteria.append("FLAGGED")
    if query:
        criteria.extend(["TEXT", query])
    if from_:
        criteria.extend(["FROM", from_])
    if to:
        criteria.extend(["TO", to])
    if subject:
        criteria.extend(["SUBJECT", subject])
    if since:
        criteria.extend(["SINCE", _parse_iso_date(since, "since")])
    if before:
        criteria.extend(["BEFORE", _parse_iso_date(before, "before")])
    if not criteria:
        criteria.append("ALL")
    return criteria


# ---------------------------------------------------------------------------
# Connection manager
# ---------------------------------------------------------------------------


MAX_AUDIT_MESSAGE_ID = 255


def _clean_message_id(value: str) -> str:
    """A sender-controlled Message-ID, made safe to log: no control characters, bounded."""
    printable = "".join(ch for ch in value if ch.isprintable())
    return printable.strip()[:MAX_AUDIT_MESSAGE_ID]


class ImapConnectionManager:
    """Lazy, lock-serialized, thread-offloaded IMAP connection to the Bridge."""

    def __init__(self, settings: ComlinkSettings, address: str | None = None) -> None:
        self._settings = settings
        # The Bridge login (split address mode: one manager, one login per address).
        self._address = address if address is not None else settings.username
        self._lock = anyio.Lock()
        self._client: Any | None = None
        self._password: str | None = None

    # -- plumbing -----------------------------------------------------------

    async def _call(self, func: Callable[[Any], T]) -> T:
        """Run *func(client)* in a worker thread, holding the connection lock."""
        async with self._lock:
            return await anyio.to_thread.run_sync(self._call_sync, func)

    def _call_sync(self, func: Callable[[Any], T]) -> T:
        client = self._ensure_connected()
        try:
            return func(client)
        except (OSError, imaplib.IMAP4.abort):
            # Connection dropped — reconnect once and retry (§ Epic 0).
            self._drop()
            client = self._ensure_connected()
            return func(client)

    def _secrets(self) -> list[str | None]:
        raw = self._settings.password.get_secret_value() if self._settings.password else None
        return [self._password, raw]

    def _ensure_connected(self) -> Any:
        if self._client is not None:
            return self._client
        settings = self._settings
        if not self._address:
            raise ConfigError(
                "COMLINK_USERNAME is not set. Set it to the Bridge username shown in "
                "Bridge → Mailbox details."
            )
        # Resolved on every (re)login so a Bridge re-auth that rotated the password is
        # picked up, and the redaction set follows it.
        self._password = settings.resolve_password(self._address)
        try:
            client = IMAPClient(settings.imap_host, port=settings.imap_port, ssl=False, timeout=15)
        except OSError as exc:
            raise BridgeUnavailable.for_endpoint(
                settings.imap_host, settings.imap_port, "IMAP"
            ) from exc
        try:
            client.starttls(settings.build_ssl_context())
            client.login(self._address, self._password)
        except LoginError as exc:
            self._shutdown_quietly(client)
            raise AuthFailed.imap() from exc
        except ssl.SSLError as exc:
            self._shutdown_quietly(client)
            raise ComlinkError(
                "TLS handshake with the Bridge failed: "
                f"{redact(str(exc), self._secrets())}. If the Bridge certificate rotated, "
                "update COMLINK_TLS_CERT_PATH (Bridge → Settings → Advanced → Export TLS "
                "certificates)."
            ) from exc
        except OSError as exc:
            self._shutdown_quietly(client)
            raise BridgeUnavailable.for_endpoint(
                settings.imap_host, settings.imap_port, "IMAP"
            ) from exc
        except imaplib.IMAP4.error as exc:
            self._shutdown_quietly(client)
            raise ComlinkError(f"IMAP setup failed: {redact(str(exc), self._secrets())}") from exc
        self._client = client
        return client

    @staticmethod
    def _shutdown_quietly(client: Any) -> None:
        # Best-effort cleanup; the socket may already be gone.
        with contextlib.suppress(Exception):
            client.shutdown()

    def _drop(self) -> None:
        if self._client is not None:
            self._shutdown_quietly(self._client)
            self._client = None

    async def aclose(self) -> None:
        async with self._lock:
            await anyio.to_thread.run_sync(self._drop)

    # -- sync helpers (run inside the worker thread) -------------------------

    @staticmethod
    def _list_entries_sync(client: Any) -> list[MailboxEntry]:
        entries: list[MailboxEntry] = []
        for flags, delimiter, raw in client.list_folders():
            if any(_flag_text(flag) == "\\noselect" for flag in flags):
                continue
            raw_name = raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else raw
            delim = (
                delimiter.decode("ascii", errors="replace")
                if isinstance(delimiter, bytes)
                else (delimiter or "/")
            )
            name, kind = clean_mailbox_name(raw_name)
            entries.append(MailboxEntry(raw=raw_name, name=name, kind=kind, delimiter=delim))
        return entries

    @classmethod
    def _resolve_sync(cls, client: Any, name: str) -> MailboxEntry:
        """Resolve a clean (or raw) mailbox name against a fresh server LIST."""
        return cls._resolve_in(cls._list_entries_sync(client), name)

    # -- operations ----------------------------------------------------------

    async def verify_connectivity(self) -> int:
        """Connect + LIST. Returns mailbox count (health check)."""

        def op(client: Any) -> int:
            return len(self._list_entries_sync(client))

        return await self._call(op)

    async def list_mailboxes(self) -> list[MailboxStatus]:
        """All selectable mailboxes with clean names, kinds, and counts."""

        def op(client: Any) -> list[MailboxStatus]:
            statuses: list[MailboxStatus] = []
            for entry in self._list_entries_sync(client):
                try:
                    status = client.folder_status(entry.raw, [b"MESSAGES", b"UNSEEN"])
                except imaplib.IMAP4.error:
                    status = {}
                statuses.append(
                    MailboxStatus(
                        raw=entry.raw,
                        name=entry.name,
                        kind=entry.kind,
                        message_count=int(status.get(b"MESSAGES", 0)),
                        unread_count=int(status.get(b"UNSEEN", 0)),
                    )
                )
            return statuses

        return await self._call(op)

    async def fetch_summary_page(
        self, folder: str, criteria: list[Any], *, limit: int, offset: int
    ) -> tuple[str, int, list[tuple[int, dict[bytes, Any]]], int]:
        """Search one mailbox and fetch one page of summaries, newest-first.

        Resolution, SELECT, SEARCH, and FETCH all happen within a single locked
        call so UIDs are only ever used inside the selection that produced them
        (§3.5). Returns (clean folder name, total matches, page of fetch data,
        the folder's UIDVALIDITY — the caller echoes it back on write ops).
        """

        def op(client: Any) -> tuple[str, int, list[tuple[int, dict[bytes, Any]]], int]:
            entry = self._resolve_sync(client, folder)
            uidvalidity = _uidvalidity(client.select_folder(entry.raw, readonly=True))
            uids = sorted(client.search(criteria), reverse=True)
            total = len(uids)
            page_uids = uids[offset : offset + limit]
            fetched: dict[int, dict[bytes, Any]] = (
                client.fetch(page_uids, SUMMARY_FETCH_KEYS) if page_uids else {}
            )
            page = [(uid, fetched.get(uid, {})) for uid in page_uids]
            return entry.name, total, page, uidvalidity

        return await self._call(op)

    async def resolve_placements(
        self, items: list[tuple[str, int, int]], *, real_folders: bool
    ) -> dict[tuple[str, int], Placement]:
        """Resolve labels (and optionally the real folder) of a page of messages. Read-only.

        *items* are (clean folder name, uid, uidvalidity) as returned with the summaries.
        Per source folder: SELECT readonly, FETCH BODY.PEEK of X-PM-INTERNAL-ID for the
        UIDs, then in every non-empty label mailbox (and, with *real_folders*, every real
        folder and system mailbox but All Mail) one OR-chained SEARCH per chunk of ids and
        a header FETCH of the hits. The join is on X-Pm-Internal-Id only. A source folder
        whose UIDVALIDITY is not the caller's is left out of the result, never guessed.
        A message with no X-Pm-Internal-Id, or one outside Proton's id alphabet
        (PM_ID_PATTERN), resolves to no labels and no folder; an id found on more than
        one real-folder copy resolves to no folder.
        """

        def op(client: Any) -> dict[tuple[str, int], Placement]:
            entries = self._list_entries_sync(client)
            by_folder: dict[str, dict[int, int]] = {}
            for name, uid, validity in items:
                by_folder.setdefault(name, {})[uid] = validity
            result: dict[tuple[str, int], Placement] = {}
            sources: dict[tuple[str, int], str] = {}
            for name, uids in by_folder.items():
                entry = self._resolve_in(entries, name)
                info = client.select_folder(entry.raw, readonly=True)
                current = _uidvalidity(info)
                valid = sorted(uid for uid, validity in uids.items() if validity == current)
                fetched: dict[int, dict[bytes, Any]] = (
                    client.fetch(valid, [PM_ID_FETCH_KEY]) if valid else {}
                )
                ids = _pm_ids(fetched)
                for uid in valid:
                    result[(name, uid)] = Placement(labels=[])
                    if uid in ids:
                        sources[(name, uid)] = ids[uid]
            wanted = sorted(set(sources.values()))
            if not wanted:
                return result
            label_hits: dict[str, list[str]] = {}
            folder_hits: dict[str, tuple[str, int, int]] = {}
            # Ids seen on more than one real-folder copy (a forged duplicate header):
            # which copy is "the" message is unknowable, so none is reported.
            ambiguous: set[str] = set()
            for entry in entries:
                is_label = entry.kind == "label"
                if not is_label and not (
                    real_folders
                    and (
                        entry.kind == "folder"
                        or (entry.kind == "system" and entry.name not in VIRTUAL_MAILBOXES)
                    )
                ):
                    continue
                try:
                    if is_label:
                        status = client.folder_status(entry.raw, [b"MESSAGES"])
                        if int(status.get(b"MESSAGES", 0)) <= 0:
                            continue
                    validity = _uidvalidity(client.select_folder(entry.raw, readonly=True))
                    hits: list[int] = []
                    for start in range(0, len(wanted), MAX_OR_CHAIN):
                        chunk = wanted[start : start + MAX_OR_CHAIN]
                        hits.extend(client.search(or_chain_criteria(chunk)))
                    hit_ids = _pm_ids(client.fetch(hits, [PM_ID_FETCH_KEY]) if hits else {})
                except imaplib.IMAP4.error:
                    continue
                for uid, pm_id in sorted(hit_ids.items()):
                    if is_label:
                        if entry.name not in label_hits.setdefault(pm_id, []):
                            label_hits[pm_id].append(entry.name)
                    else:
                        hit = (entry.name, uid, validity)
                        if folder_hits.setdefault(pm_id, hit) != hit:
                            ambiguous.add(pm_id)
            for key, pm_id in sources.items():
                found = None if pm_id in ambiguous else folder_hits.get(pm_id)
                result[key] = Placement(
                    labels=label_hits.get(pm_id, []),
                    folder=found[0] if found else None,
                    folder_uid=found[1] if found else None,
                    folder_uidvalidity=found[2] if found else None,
                )
            return result

        return await self._call(op)

    async def fetch_tally_data(
        self,
        folder: str,
        criteria: list[Any],
        *,
        keys: list[bytes],
        cap: int,
        chunk_size: int = 500,
    ) -> tuple[str, int, list[dict[bytes, Any]]]:
        """Search one mailbox and fetch *keys* for its newest *cap* matches (proton_tally_messages).

        SELECT (readonly), SEARCH and the chunked FETCH share one locked call. The
        caller passes only ENVELOPE or a BODY.PEEK header-fields key, so no body is
        pulled and \\Seen is never set. Returns (clean folder name, total matches,
        one fetch dict per scanned UID — empty if the UID vanished before the FETCH).
        """

        def op(client: Any) -> tuple[str, int, list[dict[bytes, Any]]]:
            entry = self._resolve_sync(client, folder)
            client.select_folder(entry.raw, readonly=True)
            uids = sorted(client.search(criteria), reverse=True)
            total = len(uids)
            scanned = uids[:cap]
            rows: list[dict[bytes, Any]] = []
            for start in range(0, len(scanned), chunk_size):
                chunk = scanned[start : start + chunk_size]
                fetched: dict[int, dict[bytes, Any]] = client.fetch(chunk, keys)
                rows.extend(fetched.get(uid, {}) for uid in chunk)
            return entry.name, total, rows

        return await self._call(op)

    async def fetch_arrivals_after(
        self, folder: str, criteria: list[Any], after: datetime, *, cap: int = 250
    ) -> tuple[str, int, list[tuple[int, dict[bytes, Any]]]]:
        """One poll of proton_wait_for_message: the earliest hit with INTERNALDATE after *after*.

        IMAP SEARCH SINCE is date-only (RFC 3501), so the caller's criteria only
        narrow to the day; the time-of-day cut is made here on FETCH INTERNALDATE.
        To keep the locked call cheap, only INTERNALDATE is fetched for (at most the
        *cap* newest) hits, and the summary keys only for the one match returned.
        One locked call per poll (the lock is never held across the caller's sleeps).
        Returns (clean folder name, the folder's UIDVALIDITY, a list holding the
        earliest-arrival match as (uid, fetch data), empty if none).
        """

        def op(client: Any) -> tuple[str, int, list[tuple[int, dict[bytes, Any]]]]:
            entry = self._resolve_sync(client, folder)
            uidvalidity = _uidvalidity(client.select_folder(entry.raw, readonly=True))
            uids = sorted(client.search(criteria))[-cap:]
            dates: dict[int, dict[bytes, Any]] = (
                client.fetch(uids, [b"INTERNALDATE"]) if uids else {}
            )
            arrivals: list[tuple[datetime, int]] = []
            for uid in uids:
                arrived = dates.get(uid, {}).get(b"INTERNALDATE")
                if not isinstance(arrived, datetime):
                    continue
                if arrived.tzinfo is None:
                    # imapclient's default normalise_times yields naive local time.
                    arrived = arrived.astimezone()
                if arrived > after:
                    arrivals.append((arrived, uid))
            if not arrivals:
                return entry.name, uidvalidity, []
            _, first = min(arrivals)
            fetched: dict[int, dict[bytes, Any]] = client.fetch([first], SUMMARY_FETCH_KEYS)
            return entry.name, uidvalidity, [(first, fetched.get(first, {}))]

        return await self._call(op)

    async def search_mailboxes(
        self, criteria: list[Any], *, folder: str | None, cap: int
    ) -> list[tuple[str, int, dict[bytes, Any], int]]:
        """Search sequentially across mailboxes, returning fetch data per hit.

        Default scope is every real folder and system mailbox, **excluding All
        Mail** (§3.2 — it is a virtual view that would duplicate every hit) and
        excluding labels (labelled messages already live in a real folder).
        Each hit is (folder name, uid, fetch data, that folder's UIDVALIDITY).
        """

        def op(client: Any) -> list[tuple[str, int, dict[bytes, Any], int]]:
            if folder is not None:
                targets = [self._resolve_sync(client, folder)]
            else:
                targets = [
                    entry
                    for entry in self._list_entries_sync(client)
                    if entry.kind == "folder" or (entry.kind == "system" and entry.name != ALL_MAIL)
                ]
            results: list[tuple[str, int, dict[bytes, Any], int]] = []
            for entry in targets:
                if len(results) >= cap:
                    break
                try:
                    uidvalidity = _uidvalidity(client.select_folder(entry.raw, readonly=True))
                    uids = sorted(client.search(criteria), reverse=True)
                except imaplib.IMAP4.error:
                    continue
                budget = cap - len(results)
                page_uids = uids[:budget]
                if not page_uids:
                    continue
                fetched: dict[int, dict[bytes, Any]] = client.fetch(page_uids, SUMMARY_FETCH_KEYS)
                results.extend(
                    (entry.name, uid, fetched.get(uid, {}), uidvalidity) for uid in page_uids
                )
            return results

        return await self._call(op)

    async def fetch_raw_message(self, folder: str, uid: int) -> tuple[str, bytes, Any, int]:
        """Fetch one full message body (BODY.PEEK — never sets ``\\Seen``).

        Returns (folder name, raw body, flags, the folder's UIDVALIDITY).
        """

        def op(client: Any) -> tuple[str, bytes, Any, int]:
            entry = self._resolve_sync(client, folder)
            uidvalidity = _uidvalidity(client.select_folder(entry.raw, readonly=True))
            fetched: dict[int, dict[bytes, Any]] = client.fetch([uid], [b"BODY.PEEK[]", b"FLAGS"])
            data = fetched.get(uid)
            body = data.get(b"BODY[]") if data else None
            if not isinstance(body, bytes):
                # The freshly re-selected mailbox has no such message: the caller's
                # UID is stale (UIDVALIDITY changed, §3.5) rather than merely a bad
                # number. Map to UidStale guidance — §8 canonical message.
                raise UidStale.for_folder(entry.name)
            return entry.name, body, (data or {}).get(b"FLAGS", ()), uidvalidity

        return await self._call(op)

    async def fetch_message_ids(
        self, folder: str, uids: list[int], *, uidvalidity: int
    ) -> dict[int, str | None]:
        """RFC Message-IDs of *uids*, in one batched header fetch (audit trail only).

        Read-only (SELECT readonly, BODY.PEEK of the Message-ID header only, so no body
        is pulled and ``\\Seen`` is never set). Returns ``{}`` when the folder's UIDVALIDITY
        is not the caller's, since the UIDs would then name other messages. A UID that is
        gone or has no Message-ID maps to None.
        """

        def op(client: Any) -> dict[int, str | None]:
            entry = self._resolve_sync(client, folder)
            info = client.select_folder(entry.raw, readonly=True)
            if _uidvalidity(info) != uidvalidity:
                return {}
            fetched: dict[int, dict[bytes, Any]] = (
                client.fetch(uids, [b"BODY.PEEK[HEADER.FIELDS (MESSAGE-ID)]"]) if uids else {}
            )
            found: dict[int, str | None] = {}
            for uid in uids:
                data = fetched.get(uid, {})
                raw = next(
                    (v for k, v in data.items() if k.startswith(b"BODY[") and isinstance(v, bytes)),
                    None,
                )
                value = None
                if raw is not None:
                    header = email.message_from_bytes(raw).get("Message-ID")
                    value = _clean_message_id(str(header)) if header else None
                found[uid] = value or None
            return found

        return await self._call(op)

    # -- write operations (§6 Organize) -------------------------------------
    #
    # COPY/move strategy (Open Question 1): imapclient.move() issues an RFC 6851
    # MOVE, which is defined as COPY + STORE \Deleted + EXPUNGE of the moved
    # messages — i.e. it expunges the source. Since I could not positively
    # confirm Bridge's MOVE avoids touching the source mailbox, and no-EXPUNGE
    # is the load-bearing safety invariant of this epic (§3, §7.3), we use
    # explicit COPY + STORE \Deleted and rely on Bridge/Proton to reconcile the
    # \Deleted source copies. expunge() is never called anywhere in this codebase.

    @staticmethod
    def _check_uidvalidity(source: MailboxEntry, select_info: Any, echoed: int) -> None:
        """Refuse the whole call if the caller's UIDVALIDITY is not the folder's now.

        UIDs are only meaningful under the UIDVALIDITY they were read with (§3.5).
        Runs straight after SELECT and before any FETCH, COPY or STORE, so a stale
        token touches no message — including when a stale UID still exists and now
        names a different message, which the presence check cannot detect.
        """
        current = _uidvalidity(select_info)
        if current != echoed:
            raise UidStale.for_folder(source.name, echoed=echoed, current=current)

    @staticmethod
    def _present_uids(client: Any, uids: list[int]) -> set[int]:
        """Return the subset of *uids* that exist in the currently selected mailbox.

        This is a presence check only. It cannot tell that a UID now names a
        *different* message after a UIDVALIDITY change; that is closed by
        ``_check_uidvalidity``, which every write op calls on the freshly selected
        mailbox before reaching here. A UID absent from this FETCH is mapped by the
        calling write op to UidStale guidance, with no mutation against any other
        UID. The FETCH precedes every mutation, so a connection drop here replays
        safely via _call_sync.
        """
        if not uids:
            return set()
        fetched: dict[int, dict[bytes, Any]] = client.fetch(uids, [b"FLAGS"])
        return set(fetched)

    def _copy_and_mark_deleted(
        self, client: Any, source: MailboxEntry, destination_raw: str, uids: list[int]
    ) -> BatchResult:
        """COPY uids from the (selected) source into *destination_raw*, then flag
        the source copies \\Deleted. Per-UID so partial failures are reported.

        A UID absent from the freshly re-selected source is reported as a per-UID
        UidStale failure (§3.5) and skipped — no COPY, no \\Deleted STORE, no mutation
        of any other message. Consistent with the partial-success model: an absent
        UID in a batch never aborts the whole batch; the present UIDs still move.

        Four subtleties, each load-bearing:

        - A stale/absent UID must not act on the wrong message. Presence is verified
          up front (one FETCH on the freshly selected mailbox) before any COPY, so a
          UID the caller carried over from a stale selection is rejected, not acted on.

        - COPY and the \\Deleted STORE are caught separately (§6 truthfulness). A
          *failed COPY* is a real failure (the message did not move) and leaves
          NO \\Deleted on the source — no orphaned delete. A *succeeded COPY*
          means the message DID move; if the follow-up \\Deleted STORE then
          fails, the redundant un-deleted source copy is harmless (Bridge
          reconciles \\Deleted lazily and we never expunge), so the UID is
          reported ok=True with a warning rather than failed. Reporting it failed
          would invite a retry → a second copy in the destination.
        - ``OSError``/``IMAP4.abort`` (a dropped/aborted connection) is caught
          *inside the loop* (§3.5). If it escaped, ``_call_sync`` would reconnect
          and replay the entire op, re-COPYing UIDs already moved in attempt 1 →
          duplicate messages. The reconnect-replay is safe only for idempotent
          reads, not partial mutations; a mid-batch drop is recorded as a per-UID
          failure so the dropped UIDs are reported truthfully and never replayed.
        - On a connection drop the cached client is now stale, so subsequent
          UIDs in the same batch will also fail. We drop it once detected so the
          next *tool call* reconnects cleanly.
        """
        result = BatchResult(folder=source.name)
        present = self._present_uids(client, uids)
        for uid in uids:
            if uid not in present:
                # Stale/absent UID (§3.5): re-selected mailbox has no such message.
                # Per-UID failure with UidStale guidance; NO COPY/STORE is issued, so
                # no other message is mutated. The batch continues for present UIDs.
                result.failed.append(
                    UidResult(uid=uid, ok=False, error=str(UidStale.for_uid(uid, source.name)))
                )
                continue
            try:
                client.copy([uid], destination_raw)
            except imaplib.IMAP4.error as exc:
                # COPY failed: the message did NOT move and the source has no
                # \Deleted flag set. A true per-UID failure.
                result.failed.append(
                    UidResult(uid=uid, ok=False, error=redact(str(exc), self._secrets()))
                )
                continue
            except (OSError, imaplib.IMAP4.abort) as exc:
                # Connection dropped on COPY: do NOT let this escape to the
                # reconnect-replay path (would duplicate already-moved UIDs).
                self._drop()
                result.failed.append(
                    UidResult(uid=uid, ok=False, error=redact(str(exc), self._secrets()))
                )
                continue
            # COPY succeeded — the message moved. The \Deleted STORE is best-effort.
            try:
                client.add_flags([uid], [DELETED_FLAG], silent=True)
            except imaplib.IMAP4.error as exc:
                result.succeeded.append(uid)
                result.warnings.append(
                    UidResult(
                        uid=uid,
                        ok=True,
                        warning=(
                            "Message was copied to the destination but the source could not "
                            f"be flagged \\Deleted: {redact(str(exc), self._secrets())}. The "
                            "move succeeded; the leftover source copy is harmless and reconciles "
                            "server-side. Do NOT retry — retrying would create a duplicate."
                        ),
                    )
                )
            except (OSError, imaplib.IMAP4.abort) as exc:
                self._drop()
                result.succeeded.append(uid)
                result.warnings.append(
                    UidResult(
                        uid=uid,
                        ok=True,
                        warning=(
                            "Message was copied to the destination but the connection dropped "
                            f"before the source could be flagged \\Deleted: "
                            f"{redact(str(exc), self._secrets())}. The move succeeded; the "
                            "leftover source copy is harmless. Do NOT retry — retrying would "
                            "create a duplicate."
                        ),
                    )
                )
            else:
                result.succeeded.append(uid)
        return result

    async def move_messages(
        self, source: str, destination: str, uids: list[int], *, uidvalidity: int
    ) -> BatchResult:
        """Move messages from *source* into *destination* (a folder, never a label).

        Rejects label destinations before any server call (§3.3): "moving" into a
        label is really applying it, which is a different operation.
        """

        if is_approved_name(destination):
            raise InvalidTarget.approved_move()

        def op(client: Any) -> BatchResult:
            entries = self._list_entries_sync(client)
            source_entry = self._resolve_in(entries, source)
            dest_entry = self._resolve_in(entries, destination)
            if dest_entry.raw == APPROVED_RAW or is_approved_name(dest_entry.name):
                raise InvalidTarget.approved_move()
            if dest_entry.kind == "label":
                raise InvalidTarget.label_move(dest_entry.name)
            info = client.select_folder(source_entry.raw, readonly=False)
            self._check_uidvalidity(source_entry, info, uidvalidity)
            return self._copy_and_mark_deleted(client, source_entry, dest_entry.raw, uids)

        return await self._call(op)

    async def mark_messages(
        self, folder: str, uids: list[int], mark: MarkAction, *, uidvalidity: int
    ) -> BatchResult:
        """Add or remove the \\Seen / \\Flagged flag on *uids*. Idempotent.

        A UID absent from the freshly re-selected mailbox is reported as a per-UID
        UidStale failure (§3.5) and its flag is never touched — consistent with the
        partial-success model: an absent UID never aborts the batch, the present
        UIDs are still flagged.
        """
        flag, add = _MARK_OPS[mark]

        def op(client: Any) -> BatchResult:
            entry = self._resolve_sync(client, folder)
            info = client.select_folder(entry.raw, readonly=False)
            self._check_uidvalidity(entry, info, uidvalidity)
            result = BatchResult(folder=entry.name)
            present = self._present_uids(client, uids)
            for uid in uids:
                if uid not in present:
                    # Stale/absent UID (§3.5): no STORE issued against any UID.
                    result.failed.append(
                        UidResult(uid=uid, ok=False, error=str(UidStale.for_uid(uid, entry.name)))
                    )
                    continue
                try:
                    if add:
                        client.add_flags([uid], [flag], silent=True)
                    else:
                        client.remove_flags([uid], [flag], silent=True)
                except imaplib.IMAP4.error as exc:
                    result.failed.append(
                        UidResult(uid=uid, ok=False, error=redact(str(exc), self._secrets()))
                    )
                else:
                    result.succeeded.append(uid)
            return result

        return await self._call(op)

    async def label_messages(
        self, folder: str, label: str, uids: list[int], *, uidvalidity: int
    ) -> BatchResult:
        """Apply *label* to *uids* (read from *folder*) without moving them (§3.3).

        Bridge applies a label on UID COPY into ``Labels/<name>``; the source copy is
        left untouched, so the message stays in its folder. The target must resolve to
        a label, which keeps every folder, ``Approved`` included, out of reach (§7.7).
        Per-UID with the same truthfulness rules as a move: an absent UID fails alone,
        and a connection drop is recorded, never replayed.
        """

        if is_approved_name(label):
            raise InvalidTarget.approved_label()

        def op(client: Any) -> BatchResult:
            entries = self._list_entries_sync(client)
            source_entry = self._resolve_in(entries, folder)
            target = self._resolve_in(entries, label)
            if target.kind != "label":
                raise InvalidTarget.label_target_not_label(target.name)
            if is_approved_name(target.name) or has_approved_segment(target.name):
                raise InvalidTarget.approved_label()
            info = client.select_folder(source_entry.raw, readonly=False)
            self._check_uidvalidity(source_entry, info, uidvalidity)
            result = BatchResult(folder=source_entry.name)
            present = self._present_uids(client, uids)
            for uid in uids:
                if uid not in present:
                    result.failed.append(
                        UidResult(
                            uid=uid, ok=False, error=str(UidStale.for_uid(uid, source_entry.name))
                        )
                    )
                    continue
                try:
                    client.copy([uid], target.raw)
                except imaplib.IMAP4.error as exc:
                    result.failed.append(
                        UidResult(uid=uid, ok=False, error=redact(str(exc), self._secrets()))
                    )
                except (OSError, imaplib.IMAP4.abort) as exc:
                    self._drop()
                    result.failed.append(
                        UidResult(uid=uid, ok=False, error=redact(str(exc), self._secrets()))
                    )
                else:
                    result.succeeded.append(uid)
            return result

        return await self._call(op)

    async def unlabel_messages(
        self, label: str, uids: list[int], *, uidvalidity: int
    ) -> BatchResult:
        """Remove *label* from *uids*, which are UIDs in the label's own mailbox (§3.3).

        Bridge drops a label only when the message is expunged from the label mailbox;
        a \\Deleted flag on its own changes nothing. This is the codebase's one expunge
        (§7.3), fenced three ways, all checked before any write:

        - the mailbox must resolve to a label, so a folder or system mailbox, where an
          expunge would destroy mail, is refused;
        - the server must advertise UIDPLUS, so the expunge names exactly the UIDs given
          (a plain expunge would sweep every \\Deleted message in the mailbox);
        - one UID per STORE + UID expunge pair, so a failure never strands a batch.

        If the expunge fails, the \\Deleted flag is removed again and the UID reported
        failed. A connection drop stops the batch: the rest are reported not attempted,
        and nothing is replayed.
        """

        def op(client: Any) -> BatchResult:
            entry = self._resolve_sync(client, label)
            if entry.kind != "label":
                raise InvalidTarget.unlabel_not_label(entry.name)
            if not client.has_capability("UIDPLUS"):
                raise ComlinkError(
                    "Proton Mail Bridge does not advertise UIDPLUS, which removing a label "
                    "needs. Nothing was changed; remove the label in a Proton client."
                )
            info = client.select_folder(entry.raw, readonly=False)
            self._check_uidvalidity(entry, info, uidvalidity)
            result = BatchResult(folder=entry.name)
            present = self._present_uids(client, uids)
            dropped: str | None = None
            for uid in uids:
                if dropped is not None:
                    result.failed.append(UidResult(uid=uid, ok=False, error=dropped))
                    continue
                if uid not in present:
                    result.failed.append(
                        UidResult(uid=uid, ok=False, error=str(UidStale.for_uid(uid, entry.name)))
                    )
                    continue
                try:
                    client.add_flags([uid], [DELETED_FLAG], silent=True)
                except imaplib.IMAP4.error as exc:
                    result.failed.append(
                        UidResult(uid=uid, ok=False, error=redact(str(exc), self._secrets()))
                    )
                    continue
                except (OSError, imaplib.IMAP4.abort) as exc:
                    self._drop()
                    detail = redact(str(exc), self._secrets())
                    dropped = _not_attempted(detail)
                    result.failed.append(
                        UidResult(uid=uid, ok=False, error=f"{detail}. {_FLAG_MAY_REMAIN}")
                    )
                    continue
                try:
                    client.uid_expunge([uid])
                except imaplib.IMAP4.error as exc:
                    error = redact(str(exc), self._secrets())
                    try:
                        client.remove_flags([uid], [DELETED_FLAG], silent=True)
                    except Exception:  # best-effort rollback; say so instead of failing
                        error = f"{error}. {_FLAG_MAY_REMAIN}"
                    result.failed.append(UidResult(uid=uid, ok=False, error=error))
                except (OSError, imaplib.IMAP4.abort) as exc:
                    self._drop()
                    detail = redact(str(exc), self._secrets())
                    dropped = _not_attempted(detail)
                    result.failed.append(
                        UidResult(
                            uid=uid,
                            ok=False,
                            error=(
                                f"Connection dropped before the label could be removed: {detail}. "
                                f"The message may still carry the label. {_FLAG_MAY_REMAIN}"
                            ),
                        )
                    )
                else:
                    result.succeeded.append(uid)
            return result

        return await self._call(op)

    async def move_to_trash(self, folder: str, uids: list[int], *, uidvalidity: int) -> BatchResult:
        """Delete = move to Trash (§7.3). Refuses to delete from Trash or Spam."""

        def op(client: Any) -> BatchResult:
            entries = self._list_entries_sync(client)
            source_entry = self._resolve_in(entries, folder)
            if source_entry.kind == "system" and source_entry.name in PROTECTED_FROM_DELETE:
                raise InvalidTarget.delete_from_protected(source_entry.name)
            trash_entry = self._resolve_in(entries, TRASH)
            info = client.select_folder(source_entry.raw, readonly=False)
            self._check_uidvalidity(source_entry, info, uidvalidity)
            return self._copy_and_mark_deleted(client, source_entry, trash_entry.raw, uids)

        return await self._call(op)

    async def create_mailbox(
        self, name: str, kind: MailboxKind, parent: str | None = None
    ) -> tuple[str, str | None]:
        """Create a folder or label under the correct namespace (§3.1).

        Returns (raw mailbox name created, clean parent name or None). Labels
        cannot be nested. Folder nesting under *parent* uses the server's LIST
        delimiter captured per entry.
        """
        if has_approved_segment(name) or (parent is not None and has_approved_segment(parent)):
            raise InvalidTarget.approved_create(name)

        def op(client: Any) -> tuple[str, str | None]:
            entries = self._list_entries_sync(client)
            parent_clean: str | None = None
            if parent is not None:
                parent_entry = self._resolve_in(entries, parent)
                if has_approved_segment(parent_entry.name) or parent_entry.raw.startswith(
                    APPROVED_RAW
                ):
                    raise InvalidTarget.approved_create(name)
                if parent_entry.kind != "folder":
                    raise InvalidTarget(
                        f"'{parent_entry.name}' is a {parent_entry.kind}, not a folder — "
                        "only folders can have subfolders. Pass a folder as parent or omit it."
                    )
                # DESIGN-GAP (Open Question 2): nest using the server LIST delimiter
                # on the parent's raw name (already namespaced). The flat path is
                # the verified one; this branch is gated behind the server-side
                # delimiter rather than guessing.
                raw = f"{parent_entry.raw}{parent_entry.delimiter}{name}"
                parent_clean = parent_entry.name
            else:
                raw = raw_mailbox_name(name, kind)
            existing = {entry.raw for entry in entries} | {entry.name for entry in entries}
            if raw in existing:
                raise InvalidTarget(
                    f"A {kind} named '{name}' already exists. Pick a different name or use "
                    "the existing one (see proton_list_folders)."
                )
            try:
                client.create_folder(raw)
            except imaplib.IMAP4.error as exc:
                message = redact(str(exc), self._secrets())
                if "exist" in message.lower():
                    raise InvalidTarget(
                        f"A {kind} named '{name}' already exists. Pick a different name or "
                        "use the existing one (see proton_list_folders)."
                    ) from exc
                raise ComlinkError(
                    f"Bridge refused to create {kind} '{name}': {message}. Folder/label names "
                    "must be valid Proton mailbox names."
                ) from exc
            return raw, parent_clean

        return await self._call(op)

    async def append_draft(self, raw_bytes: bytes, message_id: str) -> int:
        """APPEND *raw_bytes* to Drafts with the \\Draft flag; return its UID.

        UID recovery does NOT rely on APPENDUID (Echo intel: Bridge's APPEND
        response is not a reliable source for the new UID). Instead the message
        already carries a unique Message-ID (set at build time in
        :func:`build_message`); within the SAME locked op we SELECT Drafts and
        SEARCH ``HEADER Message-ID <id>``, returning the highest matching UID.
        The Drafts mailbox is resolved via LIST rather than hardcoded so the
        Bridge's actual raw name is used.
        """

        def op(client: Any) -> int:
            entry = self._resolve_in(self._list_entries_sync(client), DRAFTS)
            client.append(entry.raw, raw_bytes, flags=[DRAFT_FLAG])
            client.select_folder(entry.raw, readonly=True)
            uids = client.search(["HEADER", "Message-ID", message_id])
            if not uids:
                raise ComlinkError(
                    "Draft was appended to Drafts but could not be located by its "
                    "Message-ID afterwards. Check the Drafts mailbox in a Proton client; "
                    "do not retry blindly (a retry may create a duplicate draft)."
                )
            return max(int(uid) for uid in uids)

        return await self._call(op)

    async def fetch_raw_messages(
        self,
        where: DraftFolder,
        *,
        uids: list[int] | None = None,
        headers_only: bool = False,
        cap: int = 50,
    ) -> list[tuple[int, bytes]] | None:
        """Read the newest *cap* messages of Drafts, or of the trusted ``Approved`` folder.

        Read-only (SELECT readonly, BODY.PEEK): this is the only IMAP access the
        send-draft path makes, and it writes nothing (§3.6). ``Approved`` is located by
        its exact raw name ``Folders/Approved`` — never by the fuzzy resolution the
        other tools use, so a nested ``X/Approved`` or a label of that name is never
        trusted. Returns None when that folder does not exist. *headers_only* fetches
        just the header block. *uids* restricts the read to those UIDs.
        """
        key = b"BODY.PEEK[HEADER]" if headers_only else b"BODY.PEEK[]"

        def op(client: Any) -> list[tuple[int, bytes]] | None:
            entries = self._list_entries_sync(client)
            if where == "approved":
                approved = [e for e in entries if e.raw == APPROVED_RAW and e.kind == "folder"]
                if not approved:
                    return None
                raw_name = approved[0].raw
            else:
                raw_name = self._resolve_in(entries, DRAFTS).raw
            client.select_folder(raw_name, readonly=True)
            found = sorted(int(uid) for uid in client.search(["ALL"]))
            chosen = [uid for uid in found if uids is None or uid in uids][-cap:]
            fetched: dict[int, dict[bytes, Any]] = client.fetch(chosen, [key]) if chosen else {}
            rows: list[tuple[int, bytes]] = []
            for uid in chosen:
                data = fetched.get(uid, {})
                body = next(
                    (v for k, v in data.items() if k.startswith(b"BODY[") and isinstance(v, bytes)),
                    None,
                )
                if body is not None:
                    rows.append((uid, body))
            return rows

        return await self._call(op)

    @classmethod
    def _resolve_in(cls, entries: list[MailboxEntry], name: str) -> MailboxEntry:
        """Resolve a clean (or raw) name against an already-fetched LIST."""
        for entry in entries:
            if name in (entry.name, entry.raw):
                return entry
        lowered = name.lower()
        for entry in entries:
            if lowered in (entry.name.lower(), entry.raw.lower()):
                return entry
        raise FolderNotFound.for_name(name, [entry.name for entry in entries])


_FLAG_MAY_REMAIN = (
    "A \\Deleted flag may remain on this message's copy in the label; it does not touch "
    "the message's folder. List the label and retry to finish removing it."
)


def _not_attempted(detail: str) -> str:
    return f"Not attempted: the connection dropped earlier in this call ({detail}). Retry it."


def _flag_text(flag: object) -> str:
    if isinstance(flag, bytes):
        return flag.decode("ascii", errors="replace").lower()
    return str(flag).lower()
