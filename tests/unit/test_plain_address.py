"""Every send recipient must be one plain address, in every allowlist mode (§7.1, layer 2).

``*@domain`` matching looks at the text after the last ``@``, so a string holding
several addresses, a display name or a header break must be refused before matching.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

import comlink.bridge.smtp as smtp_module
from comlink.config import ComlinkSettings
from comlink.errors import SendBlocked
from comlink.guardrails import (
    RateLimiter,
    check_allowlist,
    is_plain_address,
    recipient_allowed,
)
from comlink.server import send_message_impl

from ..conftest import make_settings
from .test_draft_approval import Env, FakeMailbox, _uid_of, smtp_calls  # noqa: F401

MALFORMED = [
    "x@other.test,a@example.com",
    "x@other.test;a@example.com",
    "x@other.test@example.com",
    "Name <a@example.com>",
    '"x@other.test"@example.com',
    "x@other.test\r\n@example.com",
    "a@example.com\n",
    "a@exa\tmple.com",
    "a@example.com\x00",
    "a(c)@example.com",
    "a@[127.0.0.1]",
    "g:a@example.com",
    "a\\@example.com",
    "@example.com",
    "a@",
    "a",
    "",
    "b,a@example.com",
    "b;a@example.com",
    "<a@example.com>",
    '"b"@example.com',
    "=?utf-8?q?x=40other.test=2Ca?=@example.com",
    "=?utf-8?b?eEBvdGhlci50ZXN0LGE=?=@example.com",
]

PLAIN = [
    "a@example.com",
    "A@Example.COM",
    "a+tag@example.com",
    "o'brien@example.com",
    "a.b-c_d@example.com",
    "élève@example.com",
    "  a@example.com  ",
    "a=b@example.com",
    "a?b@example.com",
]


class TestHelper:
    @pytest.mark.parametrize("addr", MALFORMED)
    def test_refuses(self, addr: str) -> None:
        assert is_plain_address(addr) is False

    @pytest.mark.parametrize("addr", PLAIN)
    def test_accepts(self, addr: str) -> None:
        assert is_plain_address(addr) is True


class TestRecipientAllowed:
    @pytest.mark.parametrize("addr", MALFORMED)
    @pytest.mark.parametrize("allowlist", [["*@example.com"], ["a@example.com"], []])
    def test_malformed_refused_in_every_mode(self, addr: str, allowlist: list[str]) -> None:
        assert recipient_allowed(addr, allowlist) is False

    @pytest.mark.parametrize("addr", PLAIN)
    def test_plain_still_passes(self, addr: str) -> None:
        assert recipient_allowed(addr, ["*@example.com"]) is True
        assert recipient_allowed(addr, []) is True

    def test_exact_entry_matches_mixed_case_and_tag(self) -> None:
        assert recipient_allowed("A+Tag@Example.com", ["a+tag@example.com"]) is True


class TestCheckAllowlist:
    @pytest.mark.parametrize("addr", MALFORMED)
    @pytest.mark.parametrize("allowlist", ["*@example.com", "a@example.com", ""])
    def test_raises_malformed(self, addr: str, allowlist: str) -> None:
        settings = make_settings(send_allowlist=allowlist)
        with pytest.raises(SendBlocked, match="not one plain address") as info:
            check_allowlist(["a@example.com", addr], settings)
        assert "proton_save_draft" not in str(info.value)

    def test_message_shows_control_characters(self) -> None:
        settings = make_settings(send_allowlist="")
        with pytest.raises(SendBlocked) as info:
            check_allowlist(["x@other.test\r\n@example.com"], settings)
        assert "\\r\\n" in str(info.value)

    def test_empty_allowlist_accepts_plain(self) -> None:
        check_allowlist(["a@example.com", "B+t@Example.org"], make_settings(send_allowlist=""))


@pytest.fixture
def captured_send(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    calls: list[dict[str, Any]] = []

    async def fake_send(
        settings: ComlinkSettings,
        password: str,
        message: Any,
        *,
        envelope_recipients: list[str],
        username: str | None = None,
    ) -> str:
        calls.append({"recipients": envelope_recipients})
        return str(message["Message-ID"])

    monkeypatch.setattr(smtp_module, "send_message", fake_send)
    return calls


class TestDirectSend:
    @pytest.mark.parametrize("field", ["to", "cc", "bcc"])
    @pytest.mark.parametrize(
        "addr",
        [
            "x@other.test,a@example.com",
            "x@other.test;a@example.com",
            "x@other.test@example.com",
            "x@other.test\r\n@example.com",
            "Name <a@example.com>",
            "=?utf-8?q?x=40other.test=2Ca?=@example.com",
            "=?utf-8?b?eEBvdGhlci50ZXN0LGE=?=@example.com",
        ],
    )
    async def test_refused_before_smtp_or_rate_limit(
        self, tmp_path: Path, captured_send: list[dict[str, Any]], field: str, addr: str
    ) -> None:
        settings = make_settings(
            username="me@example.com",
            send_allowlist="*@example.com",
            audit_log=tmp_path / "audit.jsonl",
        )
        limiter = RateLimiter()
        kwargs: dict[str, Any] = {"to": ["a@example.com"]}
        kwargs[field] = [addr]
        with pytest.raises(SendBlocked, match="not one plain address"):
            await send_message_impl(
                settings,
                object(),  # type: ignore[arg-type]
                limiter,
                body_text="b",
                confirm=True,
                **kwargs,
            )
        assert captured_send == []
        assert limiter.remaining_budget(0.0, settings.send_max_per_hour) == (
            settings.send_max_per_hour
        )


class TestApprovedDraft:
    async def test_malformed_recipient_is_refused_and_stays_pending(
        self,
        tmp_path: Path,
        smtp_calls: list[dict[str, Any]],  # noqa: F811
    ) -> None:
        env = Env(tmp_path, FakeMailbox())
        saved = await env.save()

        def edit(msg: Any) -> None:
            del msg["To"]
            msg["To"] = '"x@other.test"@example.com'

        env.box.approve(_uid_of(env), edit)
        with pytest.raises(SendBlocked, match="not one plain address"):
            await env.send(saved["message_id"])
        assert not smtp_calls
        assert [r["state"] for r in env.ledger.records()] == ["pending"]
        assert env.limiter.remaining_budget(0.0, env.settings.send_max_per_hour) == (
            env.settings.send_max_per_hour
        )

    async def test_display_name_in_approved_draft_still_sends(
        self,
        tmp_path: Path,
        smtp_calls: list[dict[str, Any]],  # noqa: F811
    ) -> None:
        env = Env(tmp_path, FakeMailbox())
        saved = await env.save()

        def edit(msg: Any) -> None:
            del msg["To"]
            msg["To"] = "Some Name <named@example.org>"

        env.box.approve(_uid_of(env), edit)
        await env.send(saved["message_id"])
        assert smtp_calls[0]["envelope"] == ["named@example.org"]


class TestBeforeDedupe:
    async def _send(self, tmp_path: Path, **kwargs: Any) -> None:
        settings = make_settings(
            username="me@example.com",
            send_allowlist="*@example.com",
            audit_log=tmp_path / "audit.jsonl",
        )
        await send_message_impl(
            settings,
            object(),  # type: ignore[arg-type]
            RateLimiter(),
            body_text="b",
            confirm=True,
            **kwargs,
        )

    async def test_malformed_twin_of_a_valid_address_is_refused(
        self, tmp_path: Path, captured_send: list[dict[str, Any]]
    ) -> None:
        with pytest.raises(SendBlocked, match="not one plain address"):
            await self._send(tmp_path, to=["a@example.com"], cc=["a@example.com\r\n"])
        assert captured_send == []

    async def test_crlf_only_entry_is_refused(
        self, tmp_path: Path, captured_send: list[dict[str, Any]]
    ) -> None:
        with pytest.raises(SendBlocked, match="not one plain address"):
            await self._send(tmp_path, to=["a@example.com"], cc=["\r\n"])
        assert captured_send == []

    async def test_blank_entry_is_still_ignored(
        self, tmp_path: Path, captured_send: list[dict[str, Any]]
    ) -> None:
        await self._send(tmp_path, to=["a@example.com"], cc=["  ", ""])
        assert captured_send[0]["recipients"] == ["a@example.com"]
