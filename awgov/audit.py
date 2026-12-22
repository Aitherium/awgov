"""Append-only audit chain: one JSON line per verdict, never the command text.

A command may carry a token in it, so the line keeps the SHA-256 of the command
and the first program word — enough to correlate two calls, not enough to leak a
secret into a log. `prev` chains each line to its predecessor so a deleted or
reordered line is visible after the fact.

`record()` never raises: an audit failure is printed to stderr and the tool call
proceeds. A governance layer that breaks the shell because its log directory is
read-only is worse than one that logs nothing that time.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path

from .parse import parse

_TAIL = 65536
#: `record()` runs on hookd's request threads (a ThreadingHTTPServer) and from the
#: stdin hook, so the read-tail-then-append pair MUST be one critical section or
#: lines are lost and the `prev` chain forks. The lock is in-process; the OS lock
#: below extends it across processes.
_LOCK = threading.Lock()


def _os_lock(handle) -> bool:
    """Best-effort exclusive lock on the audit file. Never raises."""
    try:
        if os.name == "nt":
            import msvcrt
            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_LOCK, 1)
        else:
            import fcntl
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        return True
    except OSError:
        return False


def _os_unlock(handle) -> None:
    try:
        if os.name == "nt":
            import msvcrt
            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
    except OSError:
        return


def home() -> Path:
    override = os.environ.get("AWGOV_HOME")
    if override:
        return Path(override)
    return Path.home() / ".aither" / "awgov"


def _prev_in_tail(tail: bytes) -> str:
    lines = [line for line in tail.split(b"\n") if line.strip()]
    if not lines:
        return ""
    return hashlib.sha256(lines[-1]).hexdigest()


def _tail_bytes(handle, size: int) -> bytes:
    back = min(size, _TAIL)
    handle.seek(size - back)
    return handle.read()


def _text(payload: object, key: str) -> str:
    if isinstance(payload, dict):
        value = payload.get(key)
        if isinstance(value, str):
            return value
    return ""


def _command(payload: object) -> str:
    if isinstance(payload, dict):
        tool_input = payload.get("tool_input")
        if isinstance(tool_input, dict):
            command = tool_input.get("command")
            if isinstance(command, str):
                return command
    return ""


def _argv0(payload: object) -> str:
    try:
        return parse(payload).argv0  # type: ignore[arg-type]
    except Exception:  # noqa: BLE001 — audit must not raise on a payload it cannot parse
        return ""


def _digest(text: str) -> str:
    if not text:
        return ""
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


def _append_chained(path: Path, entry: dict) -> None:
    """Read the tail and append one line as ONE critical section, process-wide."""
    with _LOCK:
        handle = path.open("a+b")
        try:
            locked = _os_lock(handle)
            handle.seek(0, os.SEEK_END)
            size = handle.tell()
            entry["prev"] = _prev_in_tail(_tail_bytes(handle, size)) if size else ""
            line = json.dumps(entry, ensure_ascii=False, sort_keys=True,
                              separators=(",", ":"))
            handle.seek(0, os.SEEK_END)
            handle.write((line + "\n").encode("utf-8"))
            handle.flush()
            if locked:
                _os_unlock(handle)
        finally:
            handle.close()


def record(verdict: object, payload: object, principal: str, mode: str) -> None:
    """Append one audit line. Never raises."""
    try:
        path = home() / "audit.jsonl"
        path.parent.mkdir(parents=True, exist_ok=True)
        command = _command(payload)
        entry = {
            "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "session": _text(payload, "session_id")[:128],
            "principal": str(principal)[:128],
            "tool": _text(payload, "tool_name")[:64],
            "decision": str(getattr(verdict, "decision", "")),
            "rule_id": str(getattr(verdict, "rule_id", "")),
            "b_code": str(getattr(verdict, "b_code", "")),
            "descriptors": list(getattr(verdict, "descriptors", ()) or ()),
            "cmd_sha256": _digest(command),
            "argv0": _argv0(payload)[:64],
            "mode": str(mode),
            "prev": "",
        }
        _append_chained(path, entry)
    except Exception as exc:  # noqa: BLE001 — the audit layer must never break a tool call
        print(f"awgov audit failed: {type(exc).__name__}: {exc}", file=sys.stderr)
