"""Push notifications for sends and bulk mailbox changes, through a Home Assistant webhook.

A mistaken or injected send should reach Brandon's phone within seconds, not at the next
audit read. The webhook URL is a credential, so it lives in a file
(``COMLINK_NOTIFY_URL_FILE``, a mounted Secret), is read at call time, and is never logged,
never put in an environment variable and never part of an error message.

A notification is best effort. The operation it reports has already happened, so no failure
here (an unreadable file, a timeout, a non-2xx answer) changes the operation's result, and
the whole thing is capped at :data:`NOTIFY_TIMEOUT` seconds. The payload names the address,
the recipients or folder and the count; it never carries the email subject, a body or a
credential.
"""

from __future__ import annotations

import logging
import time
from contextvars import ContextVar
from dataclasses import dataclass

import anyio
import httpx

from comlink.audit_context import current_principal
from comlink.config import ComlinkSettings
from comlink.guardrails import audit_timestamp

logger = logging.getLogger(__name__)

NOTIFY_TIMEOUT = 5.0
# Bulk notices: at most one per (address, action) in this window; the rest are counted.
BULK_NOTICE_WINDOW = 300.0
MAX_LISTED_RECIPIENTS = 5

# httpx logs ``HTTP Request: POST <url>`` at INFO, which would put the webhook URL in the
# log. The filter below drops httpx records, but only while a notification is in flight, so
# nothing else that uses httpx is affected and no logger-level change can switch it back on.
_in_notify: ContextVar[bool] = ContextVar("comlink_in_notify", default=False)


class _DropHttpxDuringNotify(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        return not _in_notify.get()


# A logger's filters do not apply to records from its children, and httpcore logs through
# child loggers (its DEBUG trace includes the target host), so name each one.
for _name in (
    "httpx",
    "httpcore",
    "httpcore.connection",
    "httpcore.http11",
    "httpcore.http2",
    "httpcore.proxy",
    "httpcore.socks",
):
    logging.getLogger(_name).addFilter(_DropHttpxDuringNotify())

# Tests inject an httpx stub transport here; production leaves it None.
_transport: httpx.AsyncBaseTransport | None = None


@dataclass
class _BulkWindow:
    last_sent: float | None = None
    pending: int = 0


_bulk_windows: dict[tuple[str, str], _BulkWindow] = {}


def _now() -> float:
    return time.monotonic()


def reset_bulk_windows() -> None:
    """Forget every bulk notice window (tests; a restart does the same)."""
    _bulk_windows.clear()


def url_file_readable(settings: ComlinkSettings) -> bool:
    """True when the URL file is configured and currently holds a URL (startup check)."""
    return _read_url(settings, log=False) is not None


def _read_url(settings: ComlinkSettings, *, log: bool = True) -> str | None:
    path = settings.notify_url_file
    if path is None:
        return None
    try:
        url = path.expanduser().read_text(encoding="utf-8").strip()
    except (OSError, UnicodeDecodeError) as exc:
        if log:
            logger.warning("Notification URL file unreadable (%s)", type(exc).__name__)
        return None
    if not url:
        if log:
            logger.warning("Notification URL file is empty")
        return None
    return url


async def notify(settings: ComlinkSettings | None, payload: dict[str, str]) -> bool:
    """POST *payload* as JSON to the webhook URL in the URL file; True when it was accepted.

    Never raises and never logs the URL or the exception text (httpx errors carry the URL).
    With no URL file configured it does nothing and returns False.
    """
    if settings is None or settings.notify_url_file is None:
        return False
    token = _in_notify.set(True)
    try:
        # Shielded: a caller cancelled mid-POST (client disconnect) must not lose the push
        # for an operation that already happened. The 5 s cap still applies.
        with anyio.fail_after(NOTIFY_TIMEOUT, shield=True):
            # In a thread that fail_after may abandon: a blocking read cannot be cancelled.
            url = await anyio.to_thread.run_sync(_read_url, settings, abandon_on_cancel=True)
            if url is None:
                return False
            async with httpx.AsyncClient(
                transport=_transport,
                timeout=NOTIFY_TIMEOUT,
                follow_redirects=False,
            ) as client:
                response = await client.post(url, json=payload)
        if not response.is_success:
            logger.warning("Notification rejected (HTTP %d)", response.status_code)
            return False
        return True
    except Exception as exc:
        logger.warning("Notification failed (%s)", type(exc).__name__)
        return False
    finally:
        _in_notify.reset(token)


def _by_principal() -> str:
    principal = current_principal()
    return f" by {principal}" if principal is not None else ""


async def notify_send(
    settings: ComlinkSettings | None,
    *,
    sender: str,
    recipients: list[str],
    message_id: str,
) -> None:
    """Notify a successful send: who it came from, who it went to, how many."""
    if settings is None or settings.notify_url_file is None:
        return
    listed = ", ".join(recipients[:MAX_LISTED_RECIPIENTS])
    if len(recipients) > MAX_LISTED_RECIPIENTS:
        listed += f" +{len(recipients) - MAX_LISTED_RECIPIENTS} more"
    message = f"from {sender} to {listed} ({len(recipients)} recipient(s))"
    await notify(
        settings,
        {
            "title": "Comlink sent mail",
            "message": message + _by_principal(),
            "subject": f"comlink send {message_id}",
        },
    )


async def notify_bulk(
    settings: ComlinkSettings | None,
    *,
    action: str,
    folder: str,
    count: int,
    address: str | None,
) -> None:
    """Notify a move/mark/label/unlabel/delete call that changed at least the threshold.

    *count* is the number of messages that actually changed. At most one notice goes out per
    (address, action) per :data:`BULK_NOTICE_WINDOW`; changes inside the window are counted
    and reported with the next notice. The window slot is taken before the await so
    concurrent calls send one notice, and a failed POST gives it back and keeps the count.
    """
    if settings is None or settings.notify_url_file is None:
        return
    if count < settings.notify_bulk_threshold:
        return
    who = address or settings.username
    window = _bulk_windows.setdefault((who, action), _BulkWindow())
    now = _now()
    if window.last_sent is not None and now - window.last_sent < BULK_NOTICE_WINDOW:
        window.pending += 1
        return
    previous, carried = window.last_sent, window.pending
    window.last_sent, window.pending = now, 0
    message = f"{action} {count} message(s) in {folder} as {who}"
    if carried:
        message += f", plus {carried} further bulk change(s) since the last notice"
    sent = False
    try:
        sent = await notify(
            settings,
            {
                "title": "Comlink bulk change",
                "message": message + _by_principal(),
                "subject": f"comlink bulk {action} {audit_timestamp()}",
            },
        )
    finally:
        if not sent:
            # Any exit that did not send (a failed POST, or BaseException such as a
            # cancellation, which propagates) gives the slot back. Add, don't assign: calls
            # suppressed while this POST was in flight bumped pending.
            window.last_sent = previous
            window.pending += carried + 1
