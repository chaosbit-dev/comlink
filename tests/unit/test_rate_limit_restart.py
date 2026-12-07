"""The hourly send budget survives a restart: it is rebuilt from the audit log."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from comlink.errors import SendBlocked
from comlink.guardrails import RateLimiter

WALL = 1_800_000_000.0
MONO = 5_000.0


def _ts(age: float) -> str:
    return datetime.fromtimestamp(WALL - age, UTC).isoformat()


def _write(path: Path, entries: list[Any]) -> None:
    path.write_text("".join(json.dumps(e) + "\n" for e in entries), encoding="utf-8")


def _seed(path: Path) -> tuple[RateLimiter, int]:
    limiter = RateLimiter()
    return limiter, limiter.seed_from_audit(path, WALL, MONO)


def test_counts_only_send_entries(tmp_path: Path) -> None:
    log = tmp_path / "audit.jsonl"
    _write(
        log,
        [
            {"ts": _ts(60), "action": "send"},
            {"ts": _ts(50), "action": "move"},
            {"ts": _ts(40), "action": "delete"},
        ],
    )
    limiter, count = _seed(log)
    assert count == 1
    assert limiter.remaining_budget(MONO, 5) == 4


def test_ignores_entries_older_than_an_hour(tmp_path: Path) -> None:
    log = tmp_path / "audit.jsonl"
    _write(log, [{"ts": _ts(7200), "action": "send"}, {"ts": _ts(3601), "action": "send"}])
    limiter, count = _seed(log)
    assert count == 0
    assert limiter.remaining_budget(MONO, 5) == 5


def test_counts_approved_draft_sends(tmp_path: Path) -> None:
    log = tmp_path / "audit.jsonl"
    _write(
        log,
        [
            {"ts": _ts(120), "action": "send", "approved_draft": True, "ledger_id": "x"},
            {"ts": _ts(100), "action": "send"},
        ],
    )
    limiter, count = _seed(log)
    assert count == 2
    assert limiter.remaining_budget(MONO, 5) == 3


def test_missing_log_seeds_nothing(tmp_path: Path) -> None:
    limiter, count = _seed(tmp_path / "absent.jsonl")
    assert count == 0
    assert limiter.remaining_budget(MONO, 5) == 5


def test_empty_log_seeds_nothing(tmp_path: Path) -> None:
    log = tmp_path / "audit.jsonl"
    log.write_text("", encoding="utf-8")
    _, count = _seed(log)
    assert count == 0


def test_damaged_lines_are_skipped(tmp_path: Path) -> None:
    log = tmp_path / "audit.jsonl"
    log.write_text(
        json.dumps({"ts": _ts(30), "action": "send"})
        + "\n[1, 2]\nnot json\n"
        + '{"ts": "'
        + _ts(10)[:10],
        encoding="utf-8",
    )
    _, count = _seed(log)
    assert count == 1


def test_future_ts_is_clamped_to_now(tmp_path: Path) -> None:
    log = tmp_path / "audit.jsonl"
    _write(log, [{"ts": _ts(-500), "action": "send"}])
    limiter, count = _seed(log)
    assert count == 1
    # Clamped to now: it leaves the window an hour after MONO, not later.
    assert limiter.remaining_budget(MONO + 3599, 5) == 4
    assert limiter.remaining_budget(MONO + 3600, 5) == 5


def test_seeded_entry_expires_on_its_own_schedule(tmp_path: Path) -> None:
    log = tmp_path / "audit.jsonl"
    _write(log, [{"ts": _ts(3000), "action": "send"}])
    limiter, _ = _seed(log)
    assert limiter.remaining_budget(MONO + 599, 5) == 4
    assert limiter.remaining_budget(MONO + 600, 5) == 5


def test_seeded_limiter_at_cap_blocks(tmp_path: Path) -> None:
    log = tmp_path / "audit.jsonl"
    _write(log, [{"ts": _ts(100 * i), "action": "send"} for i in range(1, 4)])
    limiter, _ = _seed(log)
    with pytest.raises(SendBlocked, match="rate limit"):
        limiter.reserve(MONO, 3)


def test_not_allowlisted_text_points_to_draft_path() -> None:
    text = str(SendBlocked.not_allowlisted("x@example.com"))
    assert "not in COMLINK_SEND_ALLOWLIST" in text
    assert "proton_save_draft" in text
    assert "proton_send_draft" in text
    assert "Approved" in text
    assert "leave the allowlist empty" not in text


def test_malformed_ts_values_never_raise(tmp_path: Path) -> None:
    log = tmp_path / "audit.jsonl"
    naive = datetime.fromtimestamp(WALL - 10, UTC).replace(tzinfo=None).isoformat()
    _write(
        log,
        [
            {"ts": 12345, "action": "send"},
            {"ts": None, "action": "send"},
            {"ts": True, "action": "send"},
            {"ts": [1], "action": "send"},
            {"ts": {"a": 1}, "action": "send"},
            {"ts": "garbage", "action": "send"},
            {"action": "send"},
            {"ts": naive, "action": "send"},
            {"ts": _ts(20), "action": "send"},
        ],
    )
    limiter, count = _seed(log)
    # Only the naive (read as UTC) and the well-formed entries count.
    assert count == 2
    assert limiter.remaining_budget(MONO, 5) == 3


def test_truncated_read_warns(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: Any) -> None:
    import comlink.guardrails as guardrails

    monkeypatch.setattr(
        guardrails, "read_audit_tail", lambda *a, **k: ([{"ts": _ts(5), "action": "send"}], True)
    )
    with caplog.at_level("WARNING", logger="comlink.guardrails"):
        _, count = _seed(tmp_path / "audit.jsonl")
    assert count == 1
    assert "truncated" in caplog.text


def test_read_failure_warns_and_seeds_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: Any
) -> None:
    import comlink.guardrails as guardrails

    def boom(*a: Any, **k: Any) -> Any:
        raise OSError("disk gone")

    monkeypatch.setattr(guardrails, "read_audit_tail", boom)
    with caplog.at_level("WARNING", logger="comlink.guardrails"):
        _, count = _seed(tmp_path / "audit.jsonl")
    assert count == 0
    assert "Could not read audit log" in caplog.text


async def test_create_server_seeds_health_check_budget(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import time

    import comlink.server as server_module
    from comlink.server import create_server

    from ..conftest import make_settings

    log = tmp_path / "audit.jsonl"
    now = time.time()
    entries = [
        {"ts": datetime.fromtimestamp(now - 60, UTC).isoformat(), "action": "send"},
        {"ts": datetime.fromtimestamp(now - 30, UTC).isoformat(), "action": "send"},
    ]
    _write(log, entries)
    captured: list[RateLimiter] = []

    async def fake_health(settings: Any, imap: Any, limiter: RateLimiter, **kw: Any) -> Any:
        captured.append(limiter)
        return {}

    monkeypatch.setattr(server_module, "health_check_impl", fake_health)
    server = create_server(make_settings(allow_send=True, audit_log=log, send_max_per_hour=5))
    await server.call_tool("proton_health_check", {})
    assert captured[0].remaining_budget(time.monotonic(), 5) == 3
