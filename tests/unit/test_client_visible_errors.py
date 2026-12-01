"""ComlinkError text reaches the MCP client verbatim; everything else stays opaque.

Drives real tools through an in-process MCP client (mcp 2.x turns any non-ToolError
exception into a bare "Error executing tool X", so agent guidance was never seen).
"""

from __future__ import annotations

from typing import Any

import pytest
from mcp import Client

from comlink import server as server_module
from comlink.errors import ComlinkError, FolderNotFound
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
            {"uids": uids, "folder": "INBOX", "mark": "read"},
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
