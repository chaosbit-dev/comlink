"""Guardrails: audit log, send gate / allowlist / rate limit (§5, §7).

Two slices:

- Audit-append (Epic 2): every successful mutation (move, mark, delete, create
  folder, save draft, send, send-draft) writes one JSONL line so an agent's actions
  are reconstructable (§5, §7.5). ``proton_audit_tail`` reads the log back.
- Send guardrails (Epic 3): recipient allowlist + sliding-window rate limit.
  The master env gate (``COMLINK_ALLOW_SEND``) is enforced at *registration*
  time in server.py — when off, ``proton_send_message`` is not even registered
  (§7.1), so this module only covers the second and third layers.
"""

from __future__ import annotations

import contextlib
import json
import logging
from collections import deque
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from comlink.audit_context import current_principal
from comlink.config import ComlinkSettings
from comlink.errors import SendBlocked

logger = logging.getLogger("comlink.guardrails")

_SECONDS_PER_HOUR = 3600.0
# Far above the audit lines an hour can hold, so seeding never undercounts.
_SEED_AUDIT_LIMIT = 10000

# Default requesting-context transport tag (§6) when no real transport is threaded in
# — i.e. the local stdio case. Call sites in server.py pass ``settings.transport``
# explicitly so the remote deployment records ``"streamable-http"`` instead. Never
# carries a secret or the body.
DEFAULT_TRANSPORT = "stdio"


def audit_timestamp() -> str:
    """ISO 8601 UTC timestamp for audit entries."""
    return datetime.now(UTC).isoformat()


def delete_audit_entry(
    folder: str,
    succeeded: list[int],
    failed: list[int],
    transport: str = DEFAULT_TRANSPORT,
    address: str | None = None,
) -> dict[str, Any]:
    """Build the delete audit entry. No secrets ever go in audit entries (§7.4).

    ``transport`` and ``principal`` are the design-§6 "requesting context": the
    channel the delete arrived on and the authenticated identity that drove it (read
    from :func:`comlink.audit_context.current_principal`). Both are non-secret tags;
    ``principal`` is ``None`` under the stdio/local transport. A delete needs the same
    attribution as a send — an injected destructive action must be traceable.
    """
    entry: dict[str, Any] = {
        "ts": audit_timestamp(),
        "action": "delete",
        "transport": transport,
        "principal": current_principal(),
        "folder": folder,
        "uids": list(succeeded) + list(failed),
        "succeeded": list(succeeded),
        "failed": list(failed),
    }
    if address is not None:
        # Split address mode: (folder, uids) is only meaningful within one address's
        # mailbox. Absent for a single-address deployment, so its entries are unchanged.
        entry["address"] = address
    return entry


def aligned_message_ids(
    found: Mapping[int, str | None] | None, uids: list[int]
) -> list[str | None] | None:
    """Message-IDs in the order of *uids*; None when the lookup failed altogether."""
    if found is None:
        return None
    return [found.get(uid) for uid in uids]


def mutation_audit_entry(
    action: str,
    folder: str,
    succeeded: list[int],
    failed: list[int],
    *,
    transport: str = DEFAULT_TRANSPORT,
    address: str | None = None,
    message_ids: list[str | None] | None = None,
    extra: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Build the audit entry of a move, mark or draft. No body, no subject, no secrets (§7.4).

    Same requesting context as the delete entry (``transport``, ``principal``).
    ``message_ids`` lines up with ``uids`` (succeeded then failed), a None item for a
    message whose Message-ID could not be read, and is None when the lookup failed.
    """
    entry: dict[str, Any] = {
        "ts": audit_timestamp(),
        "action": action,
        "transport": transport,
        "principal": current_principal(),
        "folder": folder,
        "uids": list(succeeded) + list(failed),
        "succeeded": list(succeeded),
        "failed": list(failed),
        "message_ids": message_ids,
    }
    if address is not None:
        entry["address"] = address
    if extra:
        entry.update(extra)
    return entry


def create_folder_audit_entry(
    name: str,
    kind: str,
    parent: str | None,
    transport: str = DEFAULT_TRANSPORT,
    address: str | None = None,
) -> dict[str, Any]:
    """Build the create-folder audit entry (no UIDs: nothing is addressed by UID)."""
    entry: dict[str, Any] = {
        "ts": audit_timestamp(),
        "action": "create_folder",
        "transport": transport,
        "principal": current_principal(),
        "name": name,
        "kind": kind,
        "parent": parent,
    }
    if address is not None:
        entry["address"] = address
    return entry


def send_audit_entry(
    recipients: list[str],
    subject: str,
    message_id: str,
    transport: str = DEFAULT_TRANSPORT,
    from_address: str | None = None,
    extra: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Build the send audit entry. No body, no password, no secrets (§7.4).

    ``transport`` and ``principal`` are the design-§6 "requesting context".
    ``transport`` is the channel the send arrived on (default ``"stdio"``; call sites
    pass the real ``settings.transport``). ``principal`` is the authenticated identity
    that drove the send, read from :func:`comlink.audit_context.current_principal`
    (the Access email/subject under streamable-http; ``None`` under stdio/local). The
    principal is a non-secret identifier — safe to log, unlike the body or password.
    """
    entry: dict[str, Any] = {
        "ts": audit_timestamp(),
        "action": "send",
        "transport": transport,
        "principal": current_principal(),
        "recipients": list(recipients),
        "subject": subject,
        "message_id": message_id,
    }
    if from_address is not None:
        entry["from_address"] = from_address
    if extra:
        # Draft sends add the draft's Message-ID, ledger id and approval markers.
        entry.update(extra)
    return entry


# ---------------------------------------------------------------------------
# Send guardrails: recipient allowlist (layer 2) + rate limit (layer 3) (§7.1)
# ---------------------------------------------------------------------------


_ADDRESS_FORBIDDEN_CHARS = frozenset(',;<>"()[]:\\')


def is_plain_address(addr: str) -> bool:
    """Whether *addr* is exactly one plain address (``local@domain``).

    Leading and trailing ASCII spaces are ignored. Anything that could carry a second
    address, a display name, a comment or a header break is refused: more or fewer than
    one ``@``, an encoded word (``=?``), an empty local part or domain, whitespace,
    non-printable characters, and
    any of ``, ; < > " ( ) [ ] : \\``.
    """
    candidate = addr.strip(" ")
    if candidate.count("@") != 1 or "=?" in candidate:
        return False
    local, domain = candidate.split("@")
    if not local or not domain:
        return False
    return all(
        char.isprintable() and not char.isspace() and char not in _ADDRESS_FORBIDDEN_CHARS
        for char in candidate
    )


def recipient_allowed(addr: str, allowlist: list[str]) -> bool:
    """Whether *addr* is permitted by *allowlist*.

    An *addr* that is not one plain address (:func:`is_plain_address`) is refused in
    every mode, including with an empty *allowlist*.

    Two forms only (deliberate v1 decision — no bare-domain matching):

    - exact, lowercased address match (``alice@chaosbit.dev``)
    - ``*@domain`` wildcard (``*@chaosbit.dev``)

    An empty *allowlist* means any-recipient mode and always returns True.
    *allowlist* is expected to already be normalized (lowercased, blanks
    dropped) via :meth:`ComlinkSettings.parsed_allowlist`.
    """
    if not is_plain_address(addr):
        return False
    if not allowlist:
        return True
    candidate = addr.strip(" ").lower()
    domain = candidate.rsplit("@", 1)[1] if "@" in candidate else ""
    for entry in allowlist:
        if entry == candidate:
            return True
        if entry.startswith("*@") and domain and entry[2:] == domain:
            return True
    return False


def check_allowlist(recipients: list[str], settings: ComlinkSettings) -> None:
    """Raise :class:`SendBlocked` naming the first malformed or non-allowlisted recipient.

    Every recipient must be one plain address, in every mode. With an empty allowlist
    (any-recipient mode — warned at startup) nothing else is checked.
    """
    for addr in recipients:
        if not is_plain_address(addr):
            raise SendBlocked.malformed_recipient(addr)
    allowlist = settings.parsed_allowlist()
    if not allowlist:
        return
    for addr in recipients:
        if not recipient_allowed(addr, allowlist):
            raise SendBlocked.not_allowlisted(addr)


class RateLimiter:
    """In-memory sliding-window send rate limit (layer 3, §7.1).

    Holds the timestamps of recent sends. ``check`` is called *before* a send
    and raises when the window is full; ``commit`` is called *after* a
    successful send so a failed send never burns budget. State is process-local
    only, but ``seed_from_audit`` rebuilds it from the audit JSONL at startup so a
    restart does not reset the budget. ``now`` is injected for deterministic tests.
    """

    def __init__(self) -> None:
        self._timestamps: deque[float] = deque()

    def _evict(self, now: float) -> None:
        cutoff = now - _SECONDS_PER_HOUR
        while self._timestamps and self._timestamps[0] <= cutoff:
            self._timestamps.popleft()

    def check(self, now: float, max_per_hour: int) -> None:
        """Raise :class:`SendBlocked` if sending now would exceed *max_per_hour*."""
        self._evict(now)
        if len(self._timestamps) >= max_per_hour:
            oldest = self._timestamps[0]
            retry_after = max(0, int(oldest + _SECONDS_PER_HOUR - now) + 1)
            raise SendBlocked.rate_limited(max_per_hour, retry_after)

    def seed_from_audit(self, path: Path, wall_now: float, mono_now: float) -> int:
        """Rebuild the window from ``send`` entries in the audit log; return how many.

        Called once at startup so a restart does not reset the hourly budget. Direct
        and approved-draft sends both log ``action: "send"`` and both count. Never
        raises: a missing, empty or damaged log seeds nothing.
        """
        since = datetime.fromtimestamp(wall_now - _SECONDS_PER_HOUR, UTC)
        try:
            entries, truncated = read_audit_tail(path, since, _SEED_AUDIT_LIMIT)
        except Exception:
            logger.warning(
                "Could not read audit log %s to seed the rate limit", path, exc_info=True
            )
            return 0
        if truncated:
            logger.warning(
                "Audit log %s was truncated while seeding the rate limit; "
                "the send budget may be undercounted",
                path,
            )
        seeded: list[float] = []
        for entry in entries:
            try:
                if entry.get("action") != "send":
                    continue
                ts = _entry_ts(entry)
                if ts is None:
                    continue
                age = max(0.0, wall_now - ts.timestamp())
            except Exception:
                continue
            if age >= _SECONDS_PER_HOUR:
                continue
            seeded.append(mono_now - age)
        seeded.sort()
        self._timestamps.extend(seeded)
        return len(seeded)

    def commit(self, now: float) -> None:
        """Record a successful send at *now*."""
        self._timestamps.append(now)

    def reserve(self, now: float, max_per_hour: int) -> None:
        """Atomically check the window and claim a slot (race-free; §7.1 layer 3).

        ``check`` and ``commit`` straddle the ``await`` points of the send path
        (reply fetch, SMTP send), so two concurrent sends could each observe free
        budget before either commits and burst past the cap. ``reserve`` collapses
        check-and-claim into one synchronous, await-free step — atomic under the
        single-threaded event loop — so the budget can never be double-spent. The
        caller MUST :meth:`release` the slot if the send subsequently fails, so a
        failed send still burns no budget.
        """
        self.check(now, max_per_hour)
        self._timestamps.append(now)

    def release(self, now: float) -> None:
        """Return a slot reserved by :meth:`reserve` after a failed send."""
        with contextlib.suppress(ValueError):
            self._timestamps.remove(now)

    def remaining_budget(self, now: float, max_per_hour: int) -> int:
        """Sends still permitted in the current window (never negative)."""
        self._evict(now)
        return max(0, max_per_hour - len(self._timestamps))


def append_audit(settings: ComlinkSettings, entry: Mapping[str, Any]) -> bool:
    """Append one JSON line to the audit log, creating parent dirs as needed.

    Audit-write failure is log-and-continue (Open Question 3): we never fail a
    user's delete just because the audit append threw. Returns True on success.
    """
    path = settings.audit_log.expanduser()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except OSError as exc:
        logger.warning("Failed to append audit entry to %s: %s", path, exc)
        return False
    return True


def record_audit(settings: ComlinkSettings | None, build: Callable[[], Mapping[str, Any]]) -> None:
    """Build and append one audit entry; never raises (an audit fault must not fail the call)."""
    if settings is None:
        return
    try:
        append_audit(settings, build())
    except Exception:
        logger.warning("Failed to record audit entry", exc_info=True)


AUDIT_TAIL_MAX_LIMIT = 200
_AUDIT_CHUNK_BYTES = 64 * 1024
_AUDIT_MAX_SCAN_BYTES = 16 * 1024 * 1024


def _entry_ts(entry: Mapping[str, Any]) -> datetime | None:
    raw = entry.get("ts")
    if not isinstance(raw, str):
        return None
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=UTC)


def read_audit_tail(
    path: Path, since: datetime | None, limit: int
) -> tuple[list[dict[str, Any]], bool]:
    """The last *limit* audit entries with ``ts >= since``, oldest first, and a truncated flag.

    Reads backwards from the end of the file in bounded chunks, so cost follows the
    size of the answer, not of the log, and stops at the first entry older than *since*
    (the log is append-only, so timestamps are in order) or after a bounded scan.
    Lines that are not a JSON object (such as a half-written last line) are skipped; old
    lines lacking newer keys are returned as they are. ``truncated`` is True when
    matching entries remain that were not returned. A missing file is an empty log.
    """
    found: list[dict[str, Any]] = []
    truncated = False
    try:
        handle = path.open("rb")
    except FileNotFoundError:
        return [], False
    with handle:
        position = handle.seek(0, 2)
        scanned = 0
        carry = b""
        done = False
        while position > 0 and not done:
            if scanned >= _AUDIT_MAX_SCAN_BYTES:
                truncated = True
                break
            step = min(_AUDIT_CHUNK_BYTES, position)
            position -= step
            handle.seek(position)
            scanned += step
            parts = (handle.read(step) + carry).split(b"\n")
            # parts[0] may be the tail of a line that starts in an earlier chunk.
            carry = parts[0] if position > 0 else b""
            lines = parts[1:] if position > 0 else parts
            for line in reversed(lines):
                entry = _parse_audit_line(line)
                if entry is None:
                    continue
                if since is not None:
                    ts = _entry_ts(entry)
                    if ts is None:
                        continue
                    if ts < since:
                        done = True
                        break
                if len(found) >= limit:
                    truncated = True
                    done = True
                    break
                found.append(entry)
    found.reverse()
    return found, truncated


def _parse_audit_line(line: bytes) -> dict[str, Any] | None:
    if not line.strip():
        return None
    try:
        entry = json.loads(line)
    except ValueError:
        return None
    return entry if isinstance(entry, dict) else None
