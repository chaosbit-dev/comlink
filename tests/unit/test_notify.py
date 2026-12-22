"""Push notifications on send and on bulk changes (comlink.notify), over a stub transport."""

from __future__ import annotations

import json
import logging
from collections.abc import Iterator
from email.message import EmailMessage
from pathlib import Path
from typing import Any

import anyio
import httpx
import pytest

import comlink.bridge.smtp as smtp_module
import comlink.notify as notify_module
from comlink.audit_context import reset_principal, set_principal
from comlink.config import ComlinkSettings
from comlink.errors import SendBlocked
from comlink.guardrails import RateLimiter
from comlink.models import BatchResult, UidResult
from comlink.server import (
    create_server,
    delete_messages_impl,
    label_messages_impl,
    mark_messages_impl,
    move_messages_impl,
    send_message_impl,
    unlabel_messages_impl,
)

from ..conftest import make_settings
from .test_draft_approval import BRANDON, OUTSIDER, Env, FakeMailbox

WEBHOOK_ID = "hook-id-1234"
URL = f"http://ha.example.test:8123/api/webhook/{WEBHOOK_ID}?source=comlink&severity=ordinary"
ADDRESS = "brandon@chaosbit.dev"


class Hook:
    """Stub Home Assistant: records requests, answers with *status* (after *delay*)."""

    def __init__(self) -> None:
        self.requests: list[httpx.Request] = []
        self.status = 200
        self.delay = 0.0
        self.headers: dict[str, str] = {}
        self.completed = 0

    async def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if self.delay:
            await anyio.sleep(self.delay)
        self.completed += 1
        return httpx.Response(self.status, headers=self.headers)

    @property
    def bodies(self) -> list[dict[str, str]]:
        return [json.loads(r.content) for r in self.requests]


@pytest.fixture(autouse=True)
def _clean_windows() -> Iterator[None]:
    notify_module.reset_bulk_windows()
    yield
    notify_module.reset_bulk_windows()


@pytest.fixture
def hook(monkeypatch: pytest.MonkeyPatch) -> Hook:
    stub = Hook()
    monkeypatch.setattr(notify_module, "_transport", httpx.MockTransport(stub))
    return stub


@pytest.fixture
def url_file(tmp_path: Path) -> Path:
    path = tmp_path / "url"
    path.write_text(URL + "\n", encoding="utf-8")
    return path


def _settings(tmp_path: Path, url_file: Path | None, **overrides: object) -> ComlinkSettings:
    values: dict[str, object] = {
        "username": ADDRESS,
        "send_allowlist": "*@chaosbit.dev",
        "audit_log": tmp_path / "audit.jsonl",
        "notify_url_file": url_file,
    }
    values.update(overrides)
    return make_settings(**values)


class FakeImap:
    """Impl-layer stand-in: *failing* UIDs fail, every other UID succeeds."""

    def __init__(self, failing: set[int] | None = None) -> None:
        self.failing = failing or set()

    def _result(self, folder: str, uids: list[int]) -> BatchResult:
        return BatchResult(
            folder=folder,
            succeeded=[u for u in uids if u not in self.failing],
            failed=[UidResult(uid=u, ok=False, error="boom") for u in uids if u in self.failing],
        )

    async def fetch_message_ids(self, *args: Any, **kwargs: Any) -> dict[int, str]:
        return {}

    async def move_messages(self, source: str, dest: str, uids: list[int], **kw: Any) -> Any:
        return self._result(source, uids)

    async def mark_messages(self, folder: str, uids: list[int], mark: str, **kw: Any) -> Any:
        return self._result(folder, uids)

    async def label_messages(self, folder: str, label: str, uids: list[int], **kw: Any) -> Any:
        return self._result(folder, uids)

    async def unlabel_messages(self, label: str, uids: list[int], **kw: Any) -> Any:
        return self._result(label, uids)

    async def move_to_trash(self, folder: str, uids: list[int], **kw: Any) -> Any:
        return self._result(folder, uids)


async def _move(settings: ComlinkSettings, n: int, imap: FakeImap | None = None, **kw: Any) -> Any:
    return await move_messages_impl(
        imap or FakeImap(),  # type: ignore[arg-type]
        uids=list(range(1, n + 1)),
        source_folder="INBOX",
        destination_folder="receipts",
        uidvalidity=1,
        settings=settings,
        **kw,
    )


@pytest.fixture
def smtp_calls(monkeypatch: pytest.MonkeyPatch) -> list[EmailMessage]:
    calls: list[EmailMessage] = []

    async def fake_send(
        settings: ComlinkSettings,
        password: str,
        message: EmailMessage,
        *,
        envelope_recipients: list[str],
        username: str | None = None,
    ) -> str:
        calls.append(message)
        return str(message["Message-ID"])

    monkeypatch.setattr(smtp_module, "send_message", fake_send)
    return calls


async def _send(settings: ComlinkSettings, **kwargs: Any) -> dict[str, Any]:
    kwargs.setdefault("to", ["alice@chaosbit.dev"])
    return await send_message_impl(
        settings,
        object(),  # type: ignore[arg-type]
        RateLimiter(),
        subject=kwargs.pop("subject", "Quarterly numbers"),
        body_text=kwargs.pop("body_text", "SECRET-BODY"),
        confirm=True,
        **kwargs,
    )


class TestSend:
    async def test_payload_shape(
        self, tmp_path: Path, url_file: Path, hook: Hook, smtp_calls: list[EmailMessage]
    ) -> None:
        settings = _settings(tmp_path, url_file)
        result = await _send(settings, to=["a@chaosbit.dev"], cc=["b@chaosbit.dev"])
        (request,) = hook.requests
        assert str(request.url) == URL
        assert request.headers["content-type"] == "application/json"
        (body,) = hook.bodies
        assert body == {
            "title": "Comlink sent mail",
            "message": f"from {ADDRESS} to a@chaosbit.dev, b@chaosbit.dev (2 recipient(s))",
            "subject": f"comlink send {result['message_id']}",
        }

    async def test_no_email_subject_or_body(
        self, tmp_path: Path, url_file: Path, hook: Hook, smtp_calls: list[EmailMessage]
    ) -> None:
        await _send(_settings(tmp_path, url_file))
        sent = hook.requests[0].content.decode()
        assert "Quarterly numbers" not in sent
        assert "SECRET-BODY" not in sent
        assert "bridge-app-password" not in sent
        assert WEBHOOK_ID not in sent

    async def test_more_than_five_recipients_are_summarised(
        self, tmp_path: Path, url_file: Path, hook: Hook, smtp_calls: list[EmailMessage]
    ) -> None:
        to = [f"r{i}@chaosbit.dev" for i in range(8)]
        await _send(_settings(tmp_path, url_file), to=to)
        message = hook.bodies[0]["message"]
        assert "r4@chaosbit.dev" in message
        assert "r5@chaosbit.dev" not in message
        assert message.endswith("+3 more (8 recipient(s))")

    async def test_principal_is_appended(
        self, tmp_path: Path, url_file: Path, hook: Hook, smtp_calls: list[EmailMessage]
    ) -> None:
        token = set_principal("caller@example.com")
        try:
            await _send(_settings(tmp_path, url_file))
        finally:
            reset_principal(token)
        assert hook.bodies[0]["message"].endswith(" by caller@example.com")

    async def test_each_send_has_its_own_subject(
        self, tmp_path: Path, url_file: Path, hook: Hook, smtp_calls: list[EmailMessage]
    ) -> None:
        settings = _settings(tmp_path, url_file)
        await _send(settings)
        await _send(settings)
        first, second = hook.bodies
        assert first["subject"] != second["subject"]

    async def test_refused_send_notifies_nothing(
        self, tmp_path: Path, url_file: Path, hook: Hook, smtp_calls: list[EmailMessage]
    ) -> None:
        with pytest.raises(SendBlocked):
            await _send(_settings(tmp_path, url_file), to=[OUTSIDER])
        assert hook.requests == []

    async def test_failed_send_notifies_nothing(
        self,
        tmp_path: Path,
        url_file: Path,
        hook: Hook,
        smtp_calls: list[EmailMessage],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        async def boom(*args: Any, **kwargs: Any) -> str:
            raise OSError("smtp down")

        monkeypatch.setattr(smtp_module, "send_message", boom)
        with pytest.raises(OSError):
            await _send(_settings(tmp_path, url_file))
        assert hook.requests == []

    async def test_no_url_file_means_no_call_and_no_error(
        self, tmp_path: Path, hook: Hook, smtp_calls: list[EmailMessage]
    ) -> None:
        result = await _send(_settings(tmp_path, None))
        assert result["recipients"] == ["alice@chaosbit.dev"]
        assert hook.requests == []


class TestDraftSend:
    async def test_payload_shape(
        self, tmp_path: Path, url_file: Path, hook: Hook, smtp_calls: list[EmailMessage]
    ) -> None:
        env = Env(tmp_path, FakeMailbox(), notify_url_file=url_file)
        saved = await env.save(subject="Draft subject line", body_text="DRAFT-BODY")
        (uid,) = env.box.drafts
        env.box.approve(uid)
        result = await env.send(saved["message_id"])
        (body,) = hook.bodies
        assert body == {
            "title": "Comlink sent mail",
            "message": f"from {BRANDON} to {OUTSIDER} (1 recipient(s))",
            "subject": f"comlink send {result['message_id']}",
        }
        raw = hook.requests[0].content.decode()
        assert "Draft subject line" not in raw
        assert "DRAFT-BODY" not in raw

    async def test_unapproved_draft_notifies_nothing(
        self, tmp_path: Path, url_file: Path, hook: Hook, smtp_calls: list[EmailMessage]
    ) -> None:
        env = Env(tmp_path, FakeMailbox(), notify_url_file=url_file)
        saved = await env.save()
        with pytest.raises(SendBlocked):
            await env.send(saved["message_id"])
        assert hook.requests == []


class TestBulk:
    async def test_payload_shape(self, tmp_path: Path, url_file: Path, hook: Hook) -> None:
        settings = _settings(tmp_path, url_file)
        await _move(settings, 12, address="kamino@chaosbit.dev")
        (body,) = hook.bodies
        assert body["title"] == "Comlink bulk change"
        assert body["message"] == "move 12 message(s) in INBOX as kamino@chaosbit.dev"
        assert body["subject"].startswith("comlink bulk move 20")

    async def test_single_account_uses_the_username(
        self, tmp_path: Path, url_file: Path, hook: Hook
    ) -> None:
        await _move(_settings(tmp_path, url_file), 10)
        assert hook.bodies[0]["message"] == f"move 10 message(s) in INBOX as {ADDRESS}"

    async def test_threshold_boundary(self, tmp_path: Path, url_file: Path, hook: Hook) -> None:
        settings = _settings(tmp_path, url_file)
        await _move(settings, 9)
        assert hook.requests == []
        await _move(settings, 10)
        assert len(hook.requests) == 1

    async def test_threshold_is_configurable(
        self, tmp_path: Path, url_file: Path, hook: Hook
    ) -> None:
        await _move(_settings(tmp_path, url_file, notify_bulk_threshold=2), 2)
        assert len(hook.requests) == 1

    def test_threshold_minimum_is_one(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError):
            _settings(tmp_path, None, notify_bulk_threshold=0)

    async def test_failed_uids_do_not_count(
        self, tmp_path: Path, url_file: Path, hook: Hook
    ) -> None:
        settings = _settings(tmp_path, url_file)
        # 10 requested, 2 failed: 8 changed, below the threshold.
        await _move(settings, 10, FakeImap(failing={1, 2}))
        assert hook.requests == []
        # 12 requested, 2 failed: 10 changed.
        await _move(settings, 12, FakeImap(failing={1, 2}))
        assert "move 10 message(s)" in hook.bodies[0]["message"]

    async def test_all_failed_sends_nothing(
        self, tmp_path: Path, url_file: Path, hook: Hook
    ) -> None:
        await _move(_settings(tmp_path, url_file), 12, FakeImap(failing=set(range(1, 13))))
        assert hook.requests == []

    async def test_every_action_notifies(self, tmp_path: Path, url_file: Path, hook: Hook) -> None:
        settings = _settings(tmp_path, url_file)
        uids = list(range(1, 11))
        imap: Any = FakeImap()
        await mark_messages_impl(
            imap, uids=uids, folder="INBOX", mark="read", uidvalidity=1, settings=settings
        )
        await label_messages_impl(
            imap, uids=uids, folder="INBOX", label="news", uidvalidity=1, settings=settings
        )
        await unlabel_messages_impl(imap, uids=uids, label="news", uidvalidity=1, settings=settings)
        await delete_messages_impl(settings, imap, uids=uids, folder="INBOX", uidvalidity=1)
        actions = [b["message"].split()[0] for b in hook.bodies]
        assert actions == ["mark", "label", "unlabel", "delete"]

    async def test_no_settings_means_no_call(self, hook: Hook) -> None:
        await move_messages_impl(
            FakeImap(),  # type: ignore[arg-type]
            uids=list(range(1, 20)),
            source_folder="INBOX",
            destination_folder="receipts",
            uidvalidity=1,
        )
        assert hook.requests == []

    async def test_principal_is_appended(self, tmp_path: Path, url_file: Path, hook: Hook) -> None:
        token = set_principal("caller@example.com")
        try:
            await _move(_settings(tmp_path, url_file), 10)
        finally:
            reset_principal(token)
        assert hook.bodies[0]["message"].endswith(" by caller@example.com")


class TestBulkNoticeLimit:
    async def test_one_notice_per_window_then_carried_count(
        self, tmp_path: Path, url_file: Path, hook: Hook, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        clock = [1000.0]
        monkeypatch.setattr(notify_module, "_now", lambda: clock[0])
        settings = _settings(tmp_path, url_file)
        await _move(settings, 10)
        clock[0] += 60
        await _move(settings, 10)
        clock[0] += 60
        await _move(settings, 10)
        assert len(hook.requests) == 1
        clock[0] += 300
        await _move(settings, 10)
        assert len(hook.requests) == 2
        assert hook.bodies[1]["message"].endswith(
            f"as {ADDRESS}, plus 2 further bulk change(s) since the last notice"
        )
        clock[0] += 301
        await _move(settings, 10)
        assert "plus" not in hook.bodies[2]["message"]

    async def test_window_is_exactly_five_minutes(
        self, tmp_path: Path, url_file: Path, hook: Hook, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        clock = [1000.0]
        monkeypatch.setattr(notify_module, "_now", lambda: clock[0])
        settings = _settings(tmp_path, url_file)
        await _move(settings, 10)
        clock[0] = 1000.0 + 299
        await _move(settings, 10)
        assert len(hook.requests) == 1
        clock[0] = 1000.0 + 300.5
        await _move(settings, 10)
        assert len(hook.requests) == 2

    async def test_window_is_per_address_and_action(
        self, tmp_path: Path, url_file: Path, hook: Hook
    ) -> None:
        settings = _settings(tmp_path, url_file)
        await _move(settings, 10, address="a@chaosbit.dev")
        await _move(settings, 10, address="b@chaosbit.dev")
        await mark_messages_impl(
            FakeImap(),  # type: ignore[arg-type]
            uids=list(range(1, 11)),
            folder="INBOX",
            mark="read",
            uidvalidity=1,
            settings=settings,
            address="a@chaosbit.dev",
        )
        assert len(hook.requests) == 3

    async def test_concurrent_calls_send_one_notice(
        self, tmp_path: Path, url_file: Path, hook: Hook
    ) -> None:
        hook.delay = 0.05
        settings = _settings(tmp_path, url_file)
        async with anyio.create_task_group() as group:
            for _ in range(5):
                group.start_soon(_move, settings, 10)
        assert len(hook.requests) == 1

    async def test_failed_post_releases_the_slot_and_keeps_the_count(
        self, tmp_path: Path, url_file: Path, hook: Hook
    ) -> None:
        settings = _settings(tmp_path, url_file)
        hook.status = 500
        await _move(settings, 10)
        hook.status = 200
        await _move(settings, 10)
        assert len(hook.requests) == 2
        assert hook.bodies[1]["message"].endswith(
            "plus 1 further bulk change(s) since the last notice"
        )


class TestFailedPostWithConcurrentCalls:
    async def test_calls_suppressed_during_a_failing_post_stay_counted(
        self, tmp_path: Path, url_file: Path, hook: Hook
    ) -> None:
        hook.delay = 0.05
        hook.status = 500
        settings = _settings(tmp_path, url_file)
        async with anyio.create_task_group() as group:
            for _ in range(3):
                group.start_soon(_move, settings, 10)
        assert len(hook.requests) == 1
        hook.status = 200
        hook.delay = 0.0
        await _move(settings, 10)
        # 2 suppressed during the failed POST + the failed notice itself.
        assert hook.bodies[1]["message"].endswith(
            "plus 3 further bulk change(s) since the last notice"
        )


async def _cancel_mid_post(hook: Hook, call: Any) -> None:
    """Run *call* and cancel its caller while the POST is in flight."""
    hook.delay = 0.1
    with anyio.CancelScope() as scope:

        async def canceller() -> None:
            await anyio.sleep(0.02)
            scope.cancel()

        async with anyio.create_task_group() as group:
            group.start_soon(canceller)
            await call()


class TestCancelledCaller:
    async def test_send_push_still_completes(
        self, tmp_path: Path, url_file: Path, hook: Hook, smtp_calls: list[EmailMessage]
    ) -> None:
        settings = _settings(tmp_path, url_file)
        await _cancel_mid_post(hook, lambda: _send(settings))
        assert len(smtp_calls) == 1
        assert hook.completed == 1

    async def test_bulk_notice_is_delivered_with_the_carried_count(
        self, tmp_path: Path, url_file: Path, hook: Hook, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        clock = [1000.0]
        monkeypatch.setattr(notify_module, "_now", lambda: clock[0])
        settings = _settings(tmp_path, url_file)
        await _move(settings, 10)
        for _ in range(3):
            clock[0] += 10
            await _move(settings, 10)
        clock[0] += 400
        await _cancel_mid_post(hook, lambda: _move(settings, 10))
        assert hook.completed == 2
        assert hook.bodies[1]["message"].endswith(
            "plus 3 further bulk change(s) since the last notice"
        )

    async def test_unsent_bulk_notice_gives_the_slot_back_on_base_exception(
        self, tmp_path: Path, url_file: Path, hook: Hook, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        clock = [1000.0]
        monkeypatch.setattr(notify_module, "_now", lambda: clock[0])
        settings = _settings(tmp_path, url_file)
        await _move(settings, 10)
        for _ in range(3):
            clock[0] += 10
            await _move(settings, 10)
        clock[0] += 400

        async def cancelled(*args: Any, **kwargs: Any) -> bool:
            raise anyio.get_cancelled_exc_class()

        real = notify_module.notify
        monkeypatch.setattr(notify_module, "notify", cancelled)
        with pytest.raises(anyio.get_cancelled_exc_class()):
            await _move(settings, 10)
        monkeypatch.setattr(notify_module, "notify", real)
        await _move(settings, 10)
        assert hook.bodies[1]["message"].endswith(
            "plus 4 further bulk change(s) since the last notice"
        )


class TestFailuresNeverChangeTheResult:
    async def test_server_error(
        self,
        tmp_path: Path,
        url_file: Path,
        hook: Hook,
        smtp_calls: list[EmailMessage],
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        hook.status = 500
        result = await _send(_settings(tmp_path, url_file))
        assert result["recipients"] == ["alice@chaosbit.dev"]
        assert "Notification rejected (HTTP 500)" in caplog.text

    async def test_redirect_is_a_failure_and_not_followed(
        self,
        tmp_path: Path,
        url_file: Path,
        hook: Hook,
        smtp_calls: list[EmailMessage],
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        hook.status = 302
        hook.headers = {"Location": "http://elsewhere.example.test/landing"}
        settings = _settings(tmp_path, url_file)
        await _send(settings)
        assert len(hook.requests) == 1  # the Location was not followed
        assert "Notification rejected (HTTP 302)" in caplog.text
        # For a bulk call the slot is released, so the next call tries again.
        await _move(settings, 10)
        await _move(settings, 10)
        assert [str(r.url) for r in hook.requests] == [URL, URL, URL]

    async def test_timeout_is_capped(
        self,
        tmp_path: Path,
        url_file: Path,
        hook: Hook,
        smtp_calls: list[EmailMessage],
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        monkeypatch.setattr(notify_module, "NOTIFY_TIMEOUT", 0.05)
        hook.delay = 2.0
        with anyio.fail_after(1):
            result = await _send(_settings(tmp_path, url_file))
        assert result["recipients"] == ["alice@chaosbit.dev"]
        assert "Notification failed (TimeoutError)" in caplog.text

    async def test_transport_error(
        self,
        tmp_path: Path,
        url_file: Path,
        smtp_calls: list[EmailMessage],
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        def refuse(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError(f"cannot reach {request.url}")

        monkeypatch.setattr(notify_module, "_transport", httpx.MockTransport(refuse))
        result = await _send(_settings(tmp_path, url_file))
        assert result["recipients"] == ["alice@chaosbit.dev"]
        assert "Notification failed (ConnectError)" in caplog.text
        assert WEBHOOK_ID not in caplog.text
        assert all(record.exc_info is None for record in caplog.records)

    async def test_unreadable_file(
        self,
        tmp_path: Path,
        hook: Hook,
        smtp_calls: list[EmailMessage],
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        missing = tmp_path / "not-there"
        result = await _send(_settings(tmp_path, missing))
        assert result["recipients"] == ["alice@chaosbit.dev"]
        assert hook.requests == []
        assert "Notification URL file unreadable (FileNotFoundError)" in caplog.text

    async def test_file_is_read_at_call_time(
        self, tmp_path: Path, hook: Hook, smtp_calls: list[EmailMessage]
    ) -> None:
        path = tmp_path / "later"
        settings = _settings(tmp_path, path)
        await _send(settings)
        assert hook.requests == []
        path.write_text(URL, encoding="utf-8")
        await _send(settings)
        assert len(hook.requests) == 1


class TestUrlNeverLogged:
    async def test_no_logger_at_debug_sees_the_url(
        self,
        tmp_path: Path,
        url_file: Path,
        hook: Hook,
        smtp_calls: list[EmailMessage],
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        for name in ("httpx", "httpcore", "comlink", "anyio"):
            caplog.set_level(logging.DEBUG, logger=name)
        caplog.set_level(logging.DEBUG)
        settings = _settings(tmp_path, url_file)
        await _send(settings)
        hook.status = 500
        await _send(settings)
        await _move(settings, 10)
        assert len(hook.requests) == 3
        for needle in (URL, WEBHOOK_ID, "/api/webhook", "ha.example.test"):
            assert needle not in caplog.text

    async def test_child_loggers_of_httpcore_are_silenced_too(
        self,
        tmp_path: Path,
        url_file: Path,
        smtp_calls: list[EmailMessage],
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        # httpcore logs through child loggers and its trace names the target host.
        async def chatty(request: httpx.Request) -> httpx.Response:
            for name in ("httpx", "httpcore.connection", "httpcore.http11"):
                logging.getLogger(name).debug("connect host=%s", request.url.host)
            return httpx.Response(200)

        monkeypatch.setattr(notify_module, "_transport", httpx.MockTransport(chatty))
        for name in ("httpx", "httpcore.connection", "httpcore.http11"):
            caplog.set_level(logging.DEBUG, logger=name)
        await _send(_settings(tmp_path, url_file))
        assert "ha.example.test" not in caplog.text

    async def test_httpx_logging_is_untouched_outside_a_notification(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        caplog.set_level(logging.INFO, logger="httpx")
        logging.getLogger("httpx").info("HTTP Request: GET https://elsewhere.example/jwks")
        assert "elsewhere.example" in caplog.text


class TestStartupWarning:
    @staticmethod
    def _warns(caplog: pytest.LogCaptureFixture) -> bool:
        return "send notifications are OFF" in caplog.text

    def test_send_enabled_without_url_file_warns(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        create_server(_settings(tmp_path, None, allow_send=True))
        assert self._warns(caplog)

    def test_send_enabled_with_unreadable_file_warns(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        create_server(_settings(tmp_path, tmp_path / "absent", allow_send=True))
        assert self._warns(caplog)

    def test_readable_file_does_not_warn(
        self, tmp_path: Path, url_file: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        create_server(_settings(tmp_path, url_file, allow_send=True))
        assert not self._warns(caplog)

    def test_send_disabled_or_read_only_does_not_warn(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        create_server(_settings(tmp_path, None))
        create_server(_settings(tmp_path, None, allow_send=True, read_only=True))
        assert not self._warns(caplog)
