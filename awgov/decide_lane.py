"""awgov -> awdecide: the PDP's own confidence, resolved against what happened.

A policy decision that never gets checked is a guess with a reason attached.
Every verdict awgov makes carries a confidence that depends only on WHICH rule
produced it (a floor that encodes a measured incident is near-certain; a bare
grant is a judgement about a whole class). This records that probability in
awdecide's Brier ledger and resolves it later:

  - a needs-owner card the owner DENIED   -> the PDP's deny was right
  - a needs-owner card the owner APPROVED -> the PDP's deny was wrong

so `awdecide reliability` answers whether awgov's confidences carry information
at all (a Brier worse than the base rate is a rule set that is guessing). This is
the honest half of the awdecide pairing: it does not decide anything, and it
cannot, because a decision model in the hot path would need a model call per
tool use.

Best effort by construction: awdecide missing, a locked ledger or a bad row
returns None and nothing raises -- an audit lane must never change a verdict.
"""

from __future__ import annotations

import json
import os
import sys
from typing import Optional

#: How much a verdict's own rule is trusted. Floors encode a measured incident;
#: a grant is a judgement about a whole class; `default` (nothing to judge) and
#: `error` (failed closed) are the two we know least about.
CONFIDENCE = {
    "G1": 0.99, "G2": 0.99, "G3": 0.97, "G4": 0.95, "G6": 0.98, "G8": 0.97,
    "G9": 0.95, "G10": 0.98, "G13": 0.95, "G14": 0.97, "G16": 0.95,
    "G5": 0.90, "G7": 0.95, "G11": 0.92, "G12": 0.95,
    "grant": 0.75, "default": 0.50, "error": 0.20,
}
_ENV = "AWGOV_DECIDE"


def enabled(environ: Optional[dict] = None) -> bool:
    env = os.environ if environ is None else environ
    return str(env.get(_ENV, "")).strip() in ("1", "true", "yes")


def confidence(verdict) -> float:
    return CONFIDENCE.get(verdict.rule_id, 0.50)


def _home() -> str:
    return os.environ.get("AWGOV_HOME", "").strip() or os.path.join(
        os.path.expanduser("~"), ".aither", "awgov")


_LEDGERS: dict = {}


def _ledger():
    """One Ledger (one sqlite handle) per path. Windows will not let a temp dir
    be removed while any handle to a file inside it is open, so record / resolve /
    reliability must share the handle rather than open a new one each call."""
    path = os.path.join(_home(), "decide.db")
    if path not in _LEDGERS:
        from awdecide import Ledger  # late: the audit lane is optional
        _LEDGERS[path] = Ledger(path)
    return _LEDGERS[path]


def close() -> None:
    for path, ledger in list(_LEDGERS.items()):
        try:
            ledger.close()
        finally:
            _LEDGERS.pop(path, None)


def _map_path() -> str:
    return os.path.join(_home(), "decide-cards.json")


def _link(row_id: str, verdict, card_id: str = "") -> None:
    try:
        path = _map_path()
        os.makedirs(os.path.dirname(path), exist_ok=True)
        rows = []
        if os.path.isfile(path):
            with open(path, encoding="utf-8") as fh:
                rows = json.load(fh)
        rows.append({"row": row_id, "rule_id": verdict.rule_id, "card": card_id,
                     "descriptors": list(verdict.descriptors)})
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(rows[-500:], fh, indent=1)
    except (OSError, ValueError):
        return


def record(verdict, payload: dict, principal: str,
           card_id: str = "") -> Optional[str]:
    """One ledger row per verdict that left the allow/deny line, i.e. every
    needs-owner (the only one whose correctness a human later settles)."""
    if not enabled() or verdict.decision != "needs_owner":
        return None
    try:
        from awdecide import Decision
        p = confidence(verdict)
        state = json.dumps({"tool": str(payload.get("tool_name") or ""),
                            "principal": principal,
                            "descriptors": list(verdict.descriptors)})
        d = Decision(kind="bool", value=False, probability=p,
                     probabilities={"deny": p, "allow": round(1.0 - p, 4)},
                     decided=True, backend="awgov",
                     reasons=[verdict.rule_id, verdict.reason[:200]])
        row_id = _ledger().record(key=verdict.rule_id, state=state, d=d)
        if row_id:
            _link(row_id, verdict, card_id)
        return row_id
    except Exception:  # noqa: BLE001 -- the audit lane never changes a verdict
        return None


def resolve_answer(row_id: str, approved: bool) -> Optional[float]:
    """The owner answered a card: the PDP's deny was right iff they denied too."""
    try:
        return _ledger().resolve(row_id, correct=not approved)
    except Exception:  # noqa: BLE001
        return None


def resolve_answered(ask=None) -> int:
    """Resolve every mapped row whose card has been answered. Returns how many."""
    import json as _json
    try:
        with open(_map_path(), encoding="utf-8") as fh:
            rows = _json.load(fh)
    except (OSError, ValueError):
        return 0
    if ask is None:
        from .ask_lane import answer as ask
    done = 0
    for row in rows:
        if row.get("resolved") or not row.get("card"):
            continue
        got = ask(row["card"])
        if got is None:
            continue
        resolve_answer(row["row"], approved=(got == "approve"))
        from .memory_lane import remember_answer
        remember_answer((row.get("descriptors") or [""])[0], row.get("rule_id", ""),
                        approved=(got == "approve"))
        row["resolved"] = True
        done += 1
    if done:
        try:
            with open(_map_path(), "w", encoding="utf-8", newline="\n") as fh:
                _json.dump(rows, fh, indent=1)
        except OSError as exc:
            # The settlements are already in the ledger; only the local map lags,
            # so the same answered card is resolved again on the next run.
            print("awgov: could not record resolved cards: %s" % exc, file=sys.stderr)
    return done


def reliability() -> Optional[dict]:
    try:
        return _ledger().reliability()
    except Exception:  # noqa: BLE001
        return None


def _self_test() -> int:
    import tempfile
    from dataclasses import dataclass

    @dataclass(frozen=True)
    class V:
        decision: str = "needs_owner"
        rule_id: str = "G11"
        reason: str = "publishing"
        descriptors: tuple = ("publish:npm",)

    with tempfile.TemporaryDirectory() as tmp:
        os.environ["AWGOV_HOME"] = tmp
        os.environ[_ENV] = "1"
        try:
            row = record(V(), {"tool_name": "Bash"}, "owner-tty")
            if not row:
                print("decide: FAIL (no ledger row)")
                return 1
            resolve_answer(row, approved=False)      # the owner denied too
            rep = reliability() or {}
            try:  # Windows: an open sqlite handle blocks the temp dir cleanup
                close()
            except Exception as exc:  # noqa: BLE001 -- the test is already decided
                sys.stderr.write("decide self-test: close failed: %s\n" % exc)
            ok = "brier" in json.dumps(rep).lower()
            print("decide: %s" % ("ok" if ok else "FAIL (no brier in reliability)"))
            return 0 if ok else 1
        finally:
            os.environ.pop(_ENV, None)
            os.environ.pop("AWGOV_HOME", None)


if __name__ == "__main__":
    import sys
    sys.exit(_self_test())
