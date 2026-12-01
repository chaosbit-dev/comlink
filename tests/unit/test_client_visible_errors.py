"""ComlinkError text reaches the MCP client verbatim; everything else stays opaque.

Drives real tools through an in-process MCP client (mcp 2.x turns any non-ToolError
exception into a bare "Error executing tool X", so agent guidance was never seen).
"""

from __future__ import annotations

from typing import Any

import pytest
from mcp import Client

from comlink import server as server_module
from comlink.errors import ComlinkError, ConfigError, FolderNotFound, SendBlocked
from comlink.server import create_server

from ..conftest import make_settings
from .test_split_address import multi_settings

PASSWORD = "bridge-app-password"


async def _call(settings: Any, name: str, args: dict[str, Any]) -> str:
    async with Client(create_server(settings)) as client:
        result = await client.call_tool(name, args)
    assert result.is_error
    return "".join(getattr(block, "text", "") for block in result.content)


class TestClientVisibleErrors:
    async def test_send_gate_text_arrives(self) -> None:
        settings = make_settings(allow_send=True, send_allowlist="friend@example.com")
        text = await _call(
            settings,
            "proton_send_message",
            {"to": ["friend@example.com"], "subject": "s", "body_text": "b", "confirm": False},
        )
        assert "confirm must be set to true" in text
        assert "proton_save_draft" in text

    async def test_several_addresses_text_arrives(self) -> None:
        text = await _call(multi_settings(), "proton_get_message", {"uid": 1, "folder": "INBOX"})
        assert "address is required" in text
        assert "Pass one of them" in text

    async def test_folder_not_found_suggestions_arrive(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        async def fake(*_a: Any, **_k: Any) -> dict[str, Any]:
            raise FolderNotFound.for_name("recipts", ["receipts", "INBOX"])

        monkeypatch.setattr(server_module, "list_messages_impl", fake)
        text = await _call(make_settings(), "proton_list_messages", {"folder": "recipts"})
        assert "Folder 'recipts' not found. Closest matches: receipts." in text

    async def test_too_many_uids_text_arrives(self) -> None:
        uids = list(range(server_module.MAX_BATCH_UIDS + 1))
        text = await _call(
            make_settings(),
            "proton_mark_messages",
            {"uids": uids, "folder": "INBOX", "mark": "read", "uidvalidity": 1},
        )
        assert "Too many UIDs" in text
        assert "Split the request" in text

    async def test_secret_in_comlink_error_is_redacted_at_client(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        async def fake(*_a: Any, **_k: Any) -> dict[str, Any]:
            raise ComlinkError(f"Bridge said: bad login for {PASSWORD}; retry")

        monkeypatch.setattr(server_module, "list_folders_impl", fake)
        text = await _call(make_settings(password=PASSWORD), "proton_list_folders", {})
        assert PASSWORD not in text
        assert "Bridge said: bad login for [REDACTED]; retry" in text

    async def test_non_comlink_exception_stays_opaque(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        async def fake(*_a: Any, **_k: Any) -> dict[str, Any]:
            raise ValueError(f"internal detail {PASSWORD}")

        monkeypatch.setattr(server_module, "list_folders_impl", fake)
        text = await _call(make_settings(password=PASSWORD), "proton_list_folders", {})
        assert text == "Error executing tool proton_list_folders"


class TestRedactionBoundary:
    async def test_every_registered_tool_is_wrapped(self) -> None:
        # Redaction lives in the tool() wrapper; a tool registered around it would
        # leak ComlinkError text unredacted. Cover the full surface (send enabled).
        settings = make_settings(allow_send=True)
        tools = create_server(settings)._tool_manager.list_tools()
        assert len(tools) > 10
        assert all(hasattr(t.fn, "__wrapped__") for t in tools), [
            t.name for t in tools if not hasattr(t.fn, "__wrapped__")
        ]

    async def test_subclass_message_is_redacted_whatever_its_constructor(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        class OddError(ComlinkError):
            def __init__(self, uid: int, folder: str) -> None:
                super().__init__(f"uid {uid} in {folder} leaked {PASSWORD}")

        async def fake(*_a: Any, **_k: Any) -> dict[str, Any]:
            raise OddError(7, "INBOX")

        monkeypatch.setattr(server_module, "list_folders_impl", fake)
        text = await _call(make_settings(password=PASSWORD), "proton_list_folders", {})
        assert PASSWORD not in text
        assert "uid 7 in INBOX leaked [REDACTED]" in text

    async def test_per_address_secrets_are_redacted(self, monkeypatch: pytest.MonkeyPatch) -> None:
        settings = multi_settings(password_command='printf "cmd-%s" "$COMLINK_ACCOUNT"')
        # Credentials are resolved on first connect, before any error can echo them.
        settings.resolve_password("kamino@chaosbit.dev")

        async def fake(*_a: Any, **_k: Any) -> dict[str, Any]:
            raise SendBlocked.not_allowlisted("cmd-kamino@chaosbit.dev")

        monkeypatch.setattr(server_module, "list_folders_impl", fake)
        text = await _call(settings, "proton_list_folders", {"address": "kamino@chaosbit.dev"})
        assert "cmd-kamino@chaosbit.dev" not in text
        assert "[REDACTED]" in text

    async def test_original_is_not_chained_to_the_client_error(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        async def fake(*_a: Any, **_k: Any) -> dict[str, Any]:
            raise ComlinkError(PASSWORD)

        monkeypatch.setattr(server_module, "list_folders_impl", fake)
        with pytest.raises(Exception) as excinfo:
            await create_server(make_settings(password=PASSWORD)).call_tool(
                "proton_list_folders", {}
            )
        cause = excinfo.value.__cause__
        assert cause is not None
        assert PASSWORD not in str(cause)
        assert cause.__cause__ is None
        assert cause.__suppress_context__

    def test_config_error_raisable_without_a_server(self) -> None:
        with pytest.raises(ConfigError):
            make_settings(password=None, username="").resolve_password("x@example.com")
