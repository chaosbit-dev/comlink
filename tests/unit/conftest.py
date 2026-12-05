"""Shared unit-test fakes and fixtures.

These behavioral fakes (`FakeBridgeState`, `FakeIMAPClient`), the `bridge`
fixture, and the `make_manager` factory are used by more than one unit-test
module (the manager tests and the Epic 2 organize/adversarial tests). They live
here so the `bridge` fixture is discovered by pytest rather than imported into
each module — importing a fixture and then using it as a test parameter trips
Ruff's F811 (redefinition) in the consuming module.
"""

from __future__ import annotations

import imaplib
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

import pytest
from imapclient.exceptions import LoginError

import comlink.bridge.imap as imap_module
from comlink.bridge.imap import ImapConnectionManager

from ..conftest import make_settings

DEFAULT_FOLDERS: list[tuple[tuple[bytes, ...], str]] = [
    ((), "INBOX"),
    ((), "Sent"),
    ((), "All Mail"),
    ((), "Folders/receipts"),
    ((), "Labels/news"),
    ((b"\\Noselect",), "Folders"),
]


@dataclass
class FakeBridgeState:
    folders: list[tuple[tuple[bytes, ...], str]] = field(
        default_factory=lambda: list(DEFAULT_FOLDERS)
    )
    counts: dict[str, tuple[int, int]] = field(default_factory=dict)
    search_uids: dict[str, list[int]] = field(default_factory=dict)
    raw_messages: dict[tuple[str, int], bytes] = field(default_factory=dict)
    refuse_connection: bool = False
    fail_login: bool = False
    drop_ops: int = 0  # raise OSError on this many subsequent operations
    clients: list[FakeIMAPClient] = field(default_factory=list)
    # Write-op recorders + fault injection (Epic 2).
    copies: list[tuple[list[int], str]] = field(default_factory=list)
    moves: list[tuple[list[int], str]] = field(default_factory=list)
    expunges: int = 0
    added_flags: list[tuple[list[int], list[bytes]]] = field(default_factory=list)
    removed_flags: list[tuple[list[int], list[bytes]]] = field(default_factory=list)
    created_folders: list[str] = field(default_factory=list)
    fail_copy_uids: set[int] = field(default_factory=set)
    # UIDs the mailbox no longer contains — a freshly re-selected SELECT/FETCH won't
    # return them, modelling a stale UID after a UIDVALIDITY change (§3.5).
    absent_uids: set[int] = field(default_factory=set)
    # Raw mailbox name → UIDVALIDITY the server reports on SELECT (default 1).
    uidvalidity: dict[str, int] = field(default_factory=dict)
    create_error: str | None = None
    # APPEND recorder (Epic 3 drafts): (mailbox, raw_bytes, flags).
    appended: list[tuple[str, bytes, list[bytes]]] = field(default_factory=list)
    # Message-ID → UIDs the next HEADER Message-ID search should return.
    message_id_uids: dict[str, list[int]] = field(default_factory=dict)
    # UIDs whose COPY raises an IMAP error carrying this text (redaction probe).
    copy_error_text: dict[int, str] = field(default_factory=dict)
    # UIDs whose COPY raises OSError mid-loop (connection-drop probe, §3.5).
    drop_on_copy_uids: set[int] = field(default_factory=set)
    # UIDs whose \Deleted add_flags raises this IMAP error text (COPY-ok/STORE-fail).
    store_error_text: dict[int, str] = field(default_factory=dict)
    # Raise OSError this many times on the _present_uids presence FETCH (keys==[FLAGS])
    # before succeeding — models a connection drop on the pre-mutation presence check
    # (§3.5). The reconnect-replay in _call_sync must re-run the whole op without
    # double-mutating, because the drop happens before any COPY/STORE.
    present_fetch_drops: int = 0
    # (raw mailbox, uid) → INTERNALDATE the server reports on FETCH.
    internaldates: dict[tuple[str, int], datetime] = field(default_factory=dict)
    # Every SEARCH criteria list issued, in order.
    searches: list[list[Any]] = field(default_factory=list)
    # Every FETCH's keys and UID count, in order.
    fetches: list[list[bytes]] = field(default_factory=list)
    fetch_uid_counts: list[int] = field(default_factory=list)
    # (raw mailbox, uid) → ENVELOPE / raw List-Id header block the server reports.
    envelopes: dict[tuple[str, int], Any] = field(default_factory=dict)
    list_id_headers: dict[tuple[str, int], bytes] = field(default_factory=dict)
    # When true, APPEND stores the message so it can be searched (by Message-ID), read
    # back and moved like a real mailbox would allow (draft-then-approve tests).
    stateful_append: bool = False
    # Capabilities the server advertises (the live Bridge advertises UIDPLUS).
    capabilities: set[str] = field(default_factory=lambda: {"IMAP4REV1", "UIDPLUS", "MOVE"})
    # UID EXPUNGE recorder: (selected mailbox, uids) per call.
    uid_expunges: list[tuple[str, list[int]]] = field(default_factory=list)
    # UIDs whose UID EXPUNGE raises this IMAP error text.
    uid_expunge_error_text: dict[int, str] = field(default_factory=dict)
    # UIDs whose UID EXPUNGE raises OSError (connection drop between STORE and EXPUNGE).
    drop_on_uid_expunge_uids: set[int] = field(default_factory=set)
    # (raw mailbox, uid) → X-Pm-Internal-Id of that copy (absent: the copy has no header).
    pm_ids: dict[tuple[str, int], str] = field(default_factory=dict)
    # Raw mailboxes whose SEARCH raises an IMAP error.
    search_error_mailboxes: set[str] = field(default_factory=set)
    # Raw mailboxes whose SELECT raises an IMAP error.
    select_error_mailboxes: set[str] = field(default_factory=set)


class FakeIMAPClient:
    def __init__(self, state: FakeBridgeState) -> None:
        self.state = state
        self.selected: str | None = None
        self.selects: list[tuple[str, bool]] = []
        self.starttls_called = False
        self.logged_in = False
        self.shutdown_called = False

    def _maybe_drop(self) -> None:
        if self.state.drop_ops > 0:
            self.state.drop_ops -= 1
            raise OSError("connection dropped")

    def starttls(self, ssl_context: object) -> None:
        self.starttls_called = True

    def login(self, username: str, password: str) -> None:
        if self.state.fail_login:
            raise LoginError("LOGIN command error: BAD credentials")
        self.logged_in = True

    def list_folders(self) -> list[tuple[tuple[bytes, ...], bytes, str]]:
        self._maybe_drop()
        return [(flags, b"/", name) for flags, name in self.state.folders]

    def folder_status(self, name: str, what: list[bytes]) -> dict[bytes, int]:
        messages, unseen = self.state.counts.get(name, (0, 0))
        return {b"MESSAGES": messages, b"UNSEEN": unseen}

    def select_folder(self, name: str, readonly: bool = False) -> dict[bytes, Any]:
        self._maybe_drop()
        if name in self.state.select_error_mailboxes:
            raise imaplib.IMAP4.error("SELECT failed")
        self.selected = name
        self.selects.append((name, readonly))
        return {b"UIDVALIDITY": self.state.uidvalidity.get(name, 1)}

    def search(self, criteria: list[Any]) -> list[int]:
        assert self.selected is not None
        self.state.searches.append(list(criteria))
        if self.selected in self.state.search_error_mailboxes:
            raise imaplib.IMAP4.error("SEARCH failed")
        if "X-Pm-Internal-Id" in criteria:
            # Prefix OR chain of HEADER X-Pm-Internal-Id <id> terms.
            wanted = {
                criteria[i + 2]
                for i, token in enumerate(criteria)
                if token == "HEADER" and criteria[i + 1] == "X-Pm-Internal-Id"
            }
            return sorted(
                uid
                for (mailbox, uid), pm_id in self.state.pm_ids.items()
                if mailbox == self.selected and pm_id in wanted
            )
        if len(criteria) == 3 and criteria[0] == "HEADER" and criteria[1] == "Message-ID":
            return list(self.state.message_id_uids.get(criteria[2], []))
        return list(self.state.search_uids.get(self.selected, []))

    def append(self, mailbox: str, raw_bytes: bytes, flags: list[bytes] | None = None) -> str:
        self.state.appended.append((mailbox, raw_bytes, list(flags or [])))
        if self.state.stateful_append:
            from email import message_from_bytes

            uid = 1000 + len(self.state.appended)
            self.state.raw_messages[(mailbox, uid)] = raw_bytes
            self.state.search_uids.setdefault(mailbox, []).append(uid)
            message_id = str(message_from_bytes(raw_bytes)["Message-ID"])
            self.state.message_id_uids.setdefault(message_id, []).append(uid)
        return "OK"

    def fetch(self, uids: list[int], keys: list[bytes]) -> dict[int, dict[bytes, Any]]:
        assert self.selected is not None
        self.state.fetches.append(list(keys))
        self.state.fetch_uid_counts.append(len(uids))
        if keys == [b"FLAGS"] and self.state.present_fetch_drops > 0:
            # Drop on the _present_uids presence check, before any mutation (§3.5).
            self.state.present_fetch_drops -= 1
            raise OSError("connection dropped during presence FETCH")
        result: dict[int, dict[bytes, Any]] = {}
        for uid in uids:
            if uid in self.state.absent_uids:
                # Stale UID: absent from the freshly re-selected mailbox (§3.5).
                continue
            if b"BODY.PEEK[]" in keys:
                raw = self.state.raw_messages.get((self.selected, uid))
                if raw is not None:
                    result[uid] = {b"BODY[]": raw, b"FLAGS": (b"\\Seen",)}
            elif b"BODY.PEEK[HEADER]" in keys:
                raw = self.state.raw_messages.get((self.selected, uid))
                if raw is not None:
                    head = raw.split(b"\r\n\r\n", 1)[0].split(b"\n\n", 1)[0]
                    result[uid] = {b"BODY[HEADER]": head + b"\r\n\r\n"}
            elif b"ENVELOPE" in keys:
                envelope = self.state.envelopes.get((self.selected, uid))
                if envelope is not None:
                    result[uid] = {b"ENVELOPE": envelope}
            elif b"BODY.PEEK[HEADER.FIELDS (MESSAGE-ID)]" in keys:
                raw = self.state.raw_messages.get((self.selected, uid))
                if raw is not None:
                    found = [
                        line
                        for line in raw.split(b"\r\n")
                        if line.lower().startswith(b"message-id:")
                    ]
                    result[uid] = {
                        b"BODY[HEADER.FIELDS (MESSAGE-ID)]": b"\r\n".join(found) + b"\r\n\r\n"
                    }
            elif b"BODY.PEEK[HEADER.FIELDS (X-PM-INTERNAL-ID)]" in keys:
                pm_id = self.state.pm_ids.get((self.selected, uid))
                pm_header = f"X-Pm-Internal-Id: {pm_id}\r\n" if pm_id is not None else ""
                result[uid] = {
                    b"BODY[HEADER.FIELDS (X-PM-INTERNAL-ID)]": (pm_header + "\r\n").encode()
                }
            elif b"BODY.PEEK[HEADER.FIELDS (LIST-ID)]" in keys:
                header = self.state.list_id_headers.get((self.selected, uid))
                if header is not None:
                    result[uid] = {b"BODY[HEADER.FIELDS (LIST-ID)]": header}
            else:
                result[uid] = {b"FLAGS": (), b"RFC822.SIZE": 100 + uid}
                arrived = self.state.internaldates.get((self.selected, uid))
                if b"INTERNALDATE" in keys and arrived is not None:
                    result[uid][b"INTERNALDATE"] = arrived
        return result

    def copy(self, uids: list[int], destination: str) -> None:
        assert self.selected is not None
        if any(uid in self.state.drop_on_copy_uids for uid in uids):
            raise OSError("connection dropped during COPY")
        for uid in uids:
            text = self.state.copy_error_text.get(uid)
            if text is not None:
                raise imaplib.IMAP4.error(text)
        if any(uid in self.state.fail_copy_uids for uid in uids):
            raise imaplib.IMAP4.error("COPY failed: over quota")
        self.state.copies.append((list(uids), destination))

    def move(self, uids: list[int], destination: str) -> None:
        # Recorded only so the no-EXPUNGE guard test can assert move() is unused.
        self.state.moves.append((list(uids), destination))

    def expunge(self, *args: Any, **kwargs: Any) -> None:
        # No-EXPUNGE is the load-bearing invariant of Epic 2 (§3, §7.3). This must
        # never be called; if production code ever invokes it, fail loudly.
        self.state.expunges += 1
        raise AssertionError("expunge() must never be called (no-EXPUNGE invariant)")

    def has_capability(self, capability: str) -> bool:
        return capability.upper() in self.state.capabilities

    def uid_expunge(self, uids: list[int]) -> list[Any]:
        assert self.selected is not None
        if any(uid in self.state.drop_on_uid_expunge_uids for uid in uids):
            raise OSError("connection dropped during UID EXPUNGE")
        for uid in uids:
            text = self.state.uid_expunge_error_text.get(uid)
            if text is not None:
                raise imaplib.IMAP4.error(text)
        self.state.uid_expunges.append((self.selected, list(uids)))
        return []

    def add_flags(self, uids: list[int], flags: list[bytes], silent: bool = False) -> None:
        assert self.selected is not None
        for uid in uids:
            text = self.state.store_error_text.get(uid)
            if text is not None:
                raise imaplib.IMAP4.error(text)
        self.state.added_flags.append((list(uids), list(flags)))

    def remove_flags(self, uids: list[int], flags: list[bytes], silent: bool = False) -> None:
        assert self.selected is not None
        self.state.removed_flags.append((list(uids), list(flags)))

    def create_folder(self, name: str) -> str:
        if self.state.create_error is not None:
            raise imaplib.IMAP4.error(self.state.create_error)
        self.state.created_folders.append(name)
        self.state.folders.append(((), name))
        return "OK"

    def shutdown(self) -> None:
        self.shutdown_called = True

    def logout(self) -> None:
        self.shutdown_called = True


@pytest.fixture
def bridge(monkeypatch: pytest.MonkeyPatch) -> FakeBridgeState:
    state = FakeBridgeState()

    def factory(host: str, port: int = 143, ssl: bool = True, timeout: int | None = None) -> Any:
        if state.refuse_connection:
            raise ConnectionRefusedError("connection refused")
        client = FakeIMAPClient(state)
        state.clients.append(client)
        return client

    monkeypatch.setattr(imap_module, "IMAPClient", factory)
    return state


def make_manager() -> ImapConnectionManager:
    return ImapConnectionManager(make_settings())
