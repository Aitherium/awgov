"""Claude Code PreToolUse hook glue: verdict in, hookSpecificOutput out.

Shadow is the default and it is silent by construction: `hook_response` returns
the empty object, which Claude Code reads as "no decision", so P1 computes and
audits without ever blocking. `enforce` maps the verdict onto the documented
PreToolUse shape; `needs_owner` becomes a deny whose reason names the card.

The stdin entry point always exits 0. A hook that exits non-zero is a hook that
blocks, and in shadow that would be the opposite of the phase's contract.
"""

from __future__ import annotations

import json
import os
import sys

from . import decide_lane
from .ask_lane import maybe_raise
from .audit import record
from .engine import Verdict, evaluate

_MODES = ("shadow", "enforce")


def hook_response(verdict: Verdict, mode: str) -> dict:
    """The hookSpecificOutput for a verdict, or {} in shadow."""
    if mode not in _MODES or mode != "enforce":
        return {}
    if verdict.decision == "allow":
        decision = "allow"
        reason = verdict.reason
    elif verdict.decision == "needs_owner":
        decision = "deny"
        code = verdict.b_code or "B2"
        reason = f"needs owner ({code}): raise a card. {verdict.reason}"
    else:
        decision = "deny"
        reason = verdict.reason
    if verdict.lane:
        reason = f"{reason} | lane: {verdict.lane}"
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": decision,
            "permissionDecisionReason": reason,
        }
    }


def _closed(message: str) -> dict:
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": message,
        }
    }


def main(stdin_text: str | None = None) -> int:
    """Read a PreToolUse payload from stdin, print the response, always exit 0."""
    mode = (os.environ.get("AWGOV_MODE") or "shadow").strip().lower()
    if mode not in _MODES:
        mode = "shadow"
    principal = os.environ.get("AITHER_PDP_PRINCIPAL") or "owner-tty"
    try:
        raw = sys.stdin.read() if stdin_text is None else stdin_text
        payload = json.loads(raw) if raw.strip() else {}
        if not isinstance(payload, dict):
            raise ValueError("payload is not an object")
        verdict = evaluate(payload, principal=principal)
        card = maybe_raise(verdict, payload, principal) if mode == "enforce" else None
        response = hook_response(verdict, mode)
        if card:
            # Name the card in the deny so the owner's transcript carries it.
            response["hookSpecificOutput"]["permissionDecisionReason"] += (
                f" | card: {card}")
        record(verdict, payload, principal, mode)
        decide_lane.record(verdict, payload, principal, card_id=card or "")
    except Exception as exc:  # noqa: BLE001 — a hook must always answer and exit 0
        print(f"awgov hook error: {type(exc).__name__}: {exc}", file=sys.stderr)
        response = (_closed(f"awgov could not judge the call ({type(exc).__name__}); "
                            "failing closed") if mode == "enforce" else {})
    print(json.dumps(response))
    return 0
