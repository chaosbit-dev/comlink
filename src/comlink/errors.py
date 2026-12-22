"""Error taxonomy (design doc §8) and secret redaction helpers.

Every error message tells the agent what to do next.
"""

from __future__ import annotations

import difflib
from collections.abc import Iterable

from mcp.server.mcpserver.exceptions import ToolError

REDACTED = "[REDACTED]"


class ComlinkError(ToolError):
    """Base class for all Comlink errors. The message is agent-actionable.

    Derives from mcp's ``ToolError`` so the message reaches the client verbatim
    (mcp 2.x turns any other exception into an opaque "Error executing tool X").
    """


class ConfigError(ComlinkError):
    """Configuration is missing or invalid (env vars, password resolution)."""


class BridgeUnavailable(ComlinkError):
    """Proton Mail Bridge is not reachable."""

    @classmethod
    def for_endpoint(cls, host: str, port: int, protocol: str = "IMAP") -> BridgeUnavailable:
        return cls(
            f"Proton Mail Bridge does not appear to be running on {host}:{port} ({protocol}). "
            "Start the Bridge app and retry."
        )


class AuthFailed(ComlinkError):
    """Bridge rejected the credentials."""

    @classmethod
    def imap(cls) -> AuthFailed:
        return cls(
            "IMAP login rejected. The Bridge app password may have rotated — open Bridge → "
            "Mailbox details and update COMLINK_PASSWORD (or the secret behind "
            "COMLINK_PASSWORD_COMMAND)."
        )

    @classmethod
    def smtp(cls) -> AuthFailed:
        return cls(
            "SMTP login rejected. The Bridge app password may have rotated — open Bridge → "
            "Mailbox details and update COMLINK_PASSWORD (or the secret behind "
            "COMLINK_PASSWORD_COMMAND)."
        )


class FolderNotFound(ComlinkError):
    """A named mailbox does not exist on the server."""

    @classmethod
    def for_name(cls, name: str, known_names: Iterable[str]) -> FolderNotFound:
        suggestions = difflib.get_close_matches(name, list(known_names), n=3, cutoff=0.5)
        hint = f"Closest matches: {', '.join(suggestions)}." if suggestions else "No close matches."
        return cls(
            f"Folder '{name}' not found. {hint} Use proton_list_folders to confirm "
            "available mailboxes."
        )


class InvalidTarget(ComlinkError):
    """Operation targeted the wrong kind of mailbox (e.g. moving into a label)."""

    @classmethod
    def label_move(cls, name: str) -> InvalidTarget:
        return cls(
            f"'{name}' is a label, not a folder — messages can't be moved into labels. "
            "Labels coexist with folders in Proton. Use proton_label_messages to apply it."
        )

    @classmethod
    def label_target_not_label(cls, name: str) -> InvalidTarget:
        return cls(
            f"'{name}' is not a label, so it can't be applied as one. To file messages into "
            "a folder use proton_move_messages; proton_list_folders shows each mailbox's kind. "
            "If a folder and a label share this name, pass the label as 'Labels/<name>'."
        )

    @classmethod
    def unlabel_not_label(cls, name: str) -> InvalidTarget:
        return cls(
            f"'{name}' is not a label: proton_unlabel_messages only removes labels. Pass the "
            "label's name and the UIDs from proton_list_messages(folder=<label>). If a folder "
            "and a label share this name, pass the label as 'Labels/<name>'. To take a "
            "message out of a folder, use proton_move_messages."
        )

    @classmethod
    def approved_label(cls) -> InvalidTarget:
        return cls(
            "Refusing to apply a label named 'Approved': that name is reserved for Brandon's "
            "draft-approval signal. Pick a different label."
        )

    @classmethod
    def approved_move(cls) -> InvalidTarget:
        return cls(
            "Refusing to move messages into 'Approved': that folder is Brandon's approval "
            "signal for drafts, and an agent must not approve its own draft. Ask Brandon "
            "to approve the draft in a Proton client (move it into Approved), then use "
            "proton_send_draft."
        )

    @classmethod
    def approved_create(cls, name: str) -> InvalidTarget:
        return cls(
            f"Refusing to create '{name}': the name 'Approved' is reserved for Brandon's "
            "draft-approval folder, which he creates himself in a Proton client. Pick a "
            "different name."
        )

    @classmethod
    def delete_from_protected(cls, folder: str) -> InvalidTarget:
        return cls(
            f"Refusing to delete from '{folder}': Trash and Spam are protected — delete "
            "already means 'move to Trash', and there is no further safe destination. To "
            "empty Trash or Spam, use a Proton client (web or iOS)."
        )


class SendBlocked(ComlinkError):
    """A send guardrail (gate, allowlist, or rate limit) blocked the operation.

    Each factory names the specific guardrail that fired and how to change it (§8).
    """

    @classmethod
    def not_allowlisted(cls, addr: str) -> SendBlocked:
        return cls(
            f"Recipient {addr} is not in COMLINK_SEND_ALLOWLIST, so it cannot be sent to "
            f"directly. To send to {addr}: save the message with proton_save_draft, ask "
            "Brandon to approve it by moving it into the 'Approved' folder in a Proton "
            "client, then call proton_send_draft."
        )

    @classmethod
    def malformed_recipient(cls, addr: str) -> SendBlocked:
        return cls(
            f"Recipient {addr!r} is not one plain address, so nothing was sent. Pass one "
            "plain address (name@example.com) per list item, with no display name, "
            "comment, quotes, brackets or separators."
        )

    @classmethod
    def rate_limited(cls, max_per_hour: int, retry_after: int) -> SendBlocked:
        return cls(
            f"Send rate limit reached: {max_per_hour} message(s) per hour "
            "(COMLINK_SEND_MAX_PER_HOUR). Wait about "
            f"{retry_after} second(s) and retry, or raise COMLINK_SEND_MAX_PER_HOUR."
        )

    @classmethod
    def address_read_only(cls, address: str) -> SendBlocked:
        return cls(
            f"Send blocked: {address} is read-only (listed in COMLINK_NO_SEND_ADDRESSES). "
            "Send from another configured address, or save a draft instead."
        )

    @classmethod
    def confirm_not_asserted(cls, tool: str = "proton_send_message") -> SendBlocked:
        return cls(
            f"Send blocked: confirm must be set to true to send. {tool} will "
            "not send without an explicit confirm=true — set it only when a human has "
            "approved this exact outbound message, or use proton_save_draft instead."
        )

    @classmethod
    def draft_not_in_ledger(cls, key: str) -> SendBlocked:
        return cls(
            f"Send blocked: '{key}' is not a draft saved by Comlink (it is not in the draft "
            "ledger). Only drafts made with proton_save_draft can be sent; list them with "
            "proton_list_drafts, or save a new draft and ask Brandon to approve it."
        )

    @classmethod
    def draft_wrong_address(cls, key: str, owner: str, given: str) -> SendBlocked:
        return cls(
            f"Send blocked: draft '{key}' belongs to {owner}, not {given}. Pass "
            f"from_address={owner}."
        )

    @classmethod
    def draft_already_sent(cls, key: str, state: str) -> SendBlocked:
        if state == "sending":
            detail = (
                "A send of this draft started and did not finish, so it may already have "
                "gone out. Check Sent in a Proton client; it will not be retried"
            )
        else:
            detail = "It was already sent and will not be sent again"
        return cls(
            f"Send blocked: draft '{key}' is in state '{state}'. {detail}. Save a new draft "
            "if another message is wanted."
        )

    @classmethod
    def draft_not_approved(cls, key: str) -> SendBlocked:
        return cls(
            f"Send blocked: draft '{key}' is not in the Approved folder. Ask Brandon to "
            "approve it by moving it into the 'Approved' folder in a Proton client. If he "
            "just did, Bridge shows the move only after about a minute: wait about two "
            "minutes and retry (proton_list_drafts shows its state). Only the newest 50 "
            "messages in Approved are considered, so if it holds more, ask Brandon to "
            "move old sent drafts out of it."
        )

    @classmethod
    def approved_folder_missing(cls, address: str) -> SendBlocked:
        return cls(
            f"Send blocked: {address} has no top-level 'Approved' folder. Ask Brandon to "
            "create it in a Proton client and move the draft into it."
        )

    @classmethod
    def draft_ambiguous(cls, key: str) -> SendBlocked:
        return cls(
            f"Send blocked: draft '{key}' can only be matched to a message in Approved by "
            "its content, and another saved draft has identical content. Ask Brandon to "
            "approve a draft that differs, or save a fresh draft."
        )

    @classmethod
    def draft_no_recipients(cls, key: str, bcc_dropped: bool) -> SendBlocked:
        extra = (
            " Bridge dropped the Bcc header when the draft was saved, so a Bcc-only draft "
            "carries no recipients; save it again with a To address."
            if bcc_dropped
            else " Ask Brandon to check the draft's recipients."
        )
        return cls(f"Send blocked: the approved draft '{key}' has no recipients.{extra}")

    @classmethod
    def draft_ledger_unwritable(cls) -> SendBlocked:
        return cls(
            "Send blocked: the draft ledger could not be written, so the send could not be "
            "recorded. Nothing was sent. Check the audit volume and retry."
        )


class UidStale(ComlinkError):
    """UIDVALIDITY changed; cached UIDs are no longer meaningful."""

    @classmethod
    def for_folder(
        cls, folder: str, *, echoed: int | None = None, current: int | None = None
    ) -> UidStale:
        """Whole-call refusal; with *echoed*/*current* it names the token change."""
        if echoed is not None and current is not None:
            return cls(
                f"UID set is stale for {folder}: UIDVALIDITY changed from {echoed} to "
                f"{current}, so the UIDs you hold may now name different messages. No "
                "message was touched. Re-run proton_list_messages / "
                "proton_search_messages and retry with the fresh UIDs and uidvalidity."
            )
        return cls(
            f"UID set is stale for {folder} (UIDVALIDITY changed). Re-run "
            "proton_list_messages and retry with fresh UIDs."
        )

    @classmethod
    def for_uid(cls, uid: int, folder: str) -> UidStale:
        """Per-UID variant for write ops (move/delete/mark).

        Write ops have already confirmed the caller's UIDVALIDITY matches, so a UID
        missing from the freshly re-selected mailbox means that message was removed
        or already moved, not that UIDs were reassigned. No other message was
        touched.
        """
        return cls(
            f"UID {uid} is not present in {folder} (the message was removed or "
            "already moved). No other message was touched. Re-run "
            "proton_list_messages or proton_search_messages to get fresh UIDs."
        )


def redact(text: str, secrets: Iterable[str | None]) -> str:
    """Scrub every secret out of *text* before it leaves the server.

    Empty/None secrets are ignored so we never replace the empty string.
    """
    for secret in secrets:
        if secret:
            text = text.replace(secret, REDACTED)
    return text


def redacted_message(exc: BaseException, secrets: Iterable[str | None]) -> str:
    """Return ``str(exc)`` with all secrets scrubbed."""
    return redact(str(exc), secrets)
