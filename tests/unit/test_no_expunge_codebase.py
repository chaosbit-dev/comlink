"""Static guard: no EXPUNGE / RFC6851 MOVE in production code, bar one fenced UID EXPUNGE (§7.3).

The no-EXPUNGE invariant is load-bearing for Epic 2: delete = move to Trash,
and the source \\Deleted copies are reconciled by Bridge/Proton, never expunged
by Comlink. The behavioral fakes assert expunge() is never *called*; this test
asserts it is never even *written* — a defense against a future refactor that
swaps the explicit COPY + STORE for imapclient's move()/expunge().

The single exception is label removal (§3.3): Bridge drops a label only on an
expunge in the label mailbox. ``unlabel_messages`` may call ``uid_expunge`` once,
behind a label-kind check and a UIDPLUS check; the tests below pin that fence.
"""

from __future__ import annotations

import re
from pathlib import Path

SRC = Path(__file__).resolve().parents[2] / "src" / "comlink"

# Patterns that would indicate an expunge or RFC6851 MOVE was introduced.
# We match attribute/method calls (".expunge(", ".move("), and the EXPUNGE verb
# in any string that could be sent to the server.
_FORBIDDEN = [
    re.compile(r"\.expunge\s*\("),
    re.compile(r"\.move\s*\("),
    re.compile(r"\bEXPUNGE\b"),
]


def _python_sources() -> list[Path]:
    return sorted(SRC.rglob("*.py"))


def _strip_comment_explaining_the_ban(line: str) -> str:
    # The imap.py docstring/comment legitimately *mentions* MOVE/EXPUNGE to
    # explain why they are avoided. Drop comment text so prose doesn't trip the
    # grep; only live code matters.
    if "#" in line:
        line = line[: line.index("#")]
    return line


def test_no_expunge_or_rfc6851_move_in_production_code() -> None:
    offenders: list[str] = []
    for path in _python_sources():
        for lineno, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            code = _strip_comment_explaining_the_ban(raw)
            for pattern in _FORBIDDEN:
                if pattern.search(code):
                    rel = path.relative_to(SRC.parent.parent)
                    offenders.append(f"{rel}:{lineno}: {raw.strip()}")
    assert offenders == [], (
        "No-EXPUNGE invariant violated — production code references EXPUNGE or "
        "RFC6851 MOVE:\n" + "\n".join(offenders)
    )


_UID_EXPUNGE = re.compile(r"\.uid_expunge\s*\(")


def test_uid_expunge_exists_only_in_unlabel_behind_its_fence() -> None:
    sites: list[str] = []
    for path in _python_sources():
        for lineno, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            if _UID_EXPUNGE.search(_strip_comment_explaining_the_ban(raw)):
                sites.append(f"{path.relative_to(SRC)}:{lineno}")
    assert len(sites) == 1 and sites[0].startswith("bridge/imap.py:"), sites
    source = (SRC / "bridge" / "imap.py").read_text(encoding="utf-8")
    body = source.split("async def unlabel_messages", 1)[1].split("\n    async def ", 1)[0]
    assert _UID_EXPUNGE.search(body), "uid_expunge must live in unlabel_messages"
    before = body.split(".uid_expunge(", 1)[0]
    # The fence: refuse anything that is not a label, require UIDPLUS, one UID per call.
    assert 'kind != "label"' in before
    assert 'has_capability("UIDPLUS")' in before
    assert ".uid_expunge([uid])" in body


def test_imap_module_uses_explicit_copy_plus_deleted_flag() -> None:
    # Positive assertion: the move strategy is the documented COPY + STORE
    # \Deleted, so the grep guard above isn't passing vacuously.
    source = (SRC / "bridge" / "imap.py").read_text(encoding="utf-8")
    assert ".copy(" in source
    assert "DELETED_FLAG" in source
    assert "add_flags" in source
