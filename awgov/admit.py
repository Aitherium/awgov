"""A needs-owner call the owner APPROVED with a signed answer runs once.

The card awgov raises for a B2 verdict promises "Approve = this exact call runs
once for this session; the agent re-runs it". Until 0.1.3 nothing kept that
promise. ``evaluate()`` never read the card store, so the re-run met the same
needs-owner verdict, the answered card was no longer open, and a NEW card was
raised. Measured 2026-11-24 on a capped cloud render: approving it would have
admitted nothing, and the owner would have been asked again.

Admission is bound four ways, and every check fails closed:

* the card SHOWS the call. Its facts carry the whole command, or the whole tool
  input, unclipped and unmasked. A call that carries a secret-looking value is
  shown masked and can never be admitted;
* the card's facts carry ``call sha256:<digest>`` of (principal, session, tool,
  everything in the input but the agent's own description and timeout, cwd). The
  owner's receipt signs the facts, so an approval never admits a different call;
* the answer is ``approve`` with a receipt ``awstorage.attest.verify_receipt``
  accepts: the platform's Ed25519 key, a fresh passkey/TOTP owner sign-in, this
  card, this choice, these facts. A surface LABEL is never proof
  (``answered_via`` is whatever the answering client wrote);
* one admission per card, recorded in awgov's own ledger before the call runs.

Every ledger read waits at most ``BUSY_S``. The PEP is an HTTP hook with a short
timeout, and a slow decision is no decision at all.

Threat model: the one awstorage.attest documents. This is a governance gate with
an audit trail for agents that use the tools, not a boundary against a hostile
local agent, which could edit the ledger under its home directory. The signed
digest is what stops one approval from admitting another call.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable, Optional

#: The fact that binds a card to one call. The receipt signs the card's facts.
CALL_FACT_PREFIX = "call sha256:"
#: Said on every card, because an unsigned answer is recorded and admits nothing.
PASSKEY_FACT = ("Approve with your passkey (awdesk or app.aitherium.com/decide); "
                "an unsigned answer runs nothing.")
#: ``AWGOV_ADMIT=0`` turns admission off (every needs-owner call stays denied).
ADMIT_ENV = "AWGOV_ADMIT"
#: The owner principals a signed answer must name (same list the platform's
#: other signed-card consumers read).
OWNERS_ENV = "AWSTORAGE_MANAGE_OWNERS"
#: Tools whose call IS their command text.
SHELL_TOOLS = ("Bash", "PowerShell")
#: Input fields that never change what runs: the agent's own label and its timeout.
_UNBOUND_FIELDS = ("description", "timeout")
#: The longest any ledger read or write may wait on a lock, in seconds.
BUSY_S = 0.3

_DDL = """
CREATE TABLE IF NOT EXISTS cards_v2 (
  card_id TEXT PRIMARY KEY,
  digest TEXT NOT NULL,
  family TEXT NOT NULL DEFAULT '',
  session TEXT NOT NULL DEFAULT '',
  admissible INTEGER NOT NULL DEFAULT 1,
  raised_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS cards_v2_digest ON cards_v2(digest, raised_at);
CREATE INDEX IF NOT EXISTS cards_v2_family ON cards_v2(family, raised_at);
CREATE INDEX IF NOT EXISTS cards_v2_session ON cards_v2(session, raised_at);
CREATE TABLE IF NOT EXISTS admissions_v2 (
  card_id TEXT PRIMARY KEY,
  digest TEXT NOT NULL,
  admitted_at REAL NOT NULL
);
"""


class LedgerError(RuntimeError):
    """The ledger exists but could not be read or written in time."""


#: What a card may show the owner: printable ASCII plus newline and tab. A carriage
#: return can overwrite a line in a terminal, a bidi control reorders it, and a
#: look-alike letter hides another host (second review, 2026-11-24).
def showable(text: str) -> bool:
    return all(ch in "\n\t" or 32 <= ord(ch) < 127 for ch in str(text or ""))


@dataclass(frozen=True)
class Admission:
    """The outcome of one admission attempt. ``why`` is always set."""

    admitted: bool
    card_id: str = ""
    why: str = ""


def enabled(environ: Optional[dict] = None) -> bool:
    env = os.environ if environ is None else environ
    return str(env.get(ADMIT_ENV, "")).strip().lower() not in ("0", "false", "no", "off")


def wanted(payload: Any) -> bool:
    """Only a real PreToolUse from a session is admitted.

    An ``awgov check`` preview or a test payload carries no hook event, and it
    must never spend the one admission an approval buys.
    """
    return (isinstance(payload, dict)
            and str(payload.get("hook_event_name") or "") == "PreToolUse"
            and bool(str(payload.get("session_id") or "").strip()))


def _canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      default=str)


def bound_input(payload: dict) -> dict:
    """The part of the tool input that decides what runs."""
    tool_input = payload.get("tool_input") or {}
    if not isinstance(tool_input, dict):
        return {"value": tool_input}
    return {k: v for k, v in tool_input.items() if k not in _UNBOUND_FIELDS}


def call_digest(payload: dict, principal: str) -> str:
    """sha256 of exactly what would run: who, which session, which tool, the input
    it runs with and the directory it runs in."""
    body = {"v": 2, "principal": str(principal or ""),
            "session": str(payload.get("session_id") or ""),
            "tool": str(payload.get("tool_name") or ""), "input": bound_input(payload),
            "cwd": os.path.normcase(str(payload.get("cwd") or ""))}
    return hashlib.sha256(_canonical(body).encode("utf-8")).hexdigest()


def call_fact(digest: str) -> str:
    return CALL_FACT_PREFIX + digest


def shown_call(payload: dict) -> str:
    """The fact that shows the owner the whole call: the command of a shell tool,
    otherwise every bound input field. Unclipped and unmasked by construction."""
    tool = str(payload.get("tool_name") or "")
    if tool in SHELL_TOOLS:
        return "command: %s" % str((payload.get("tool_input") or {}).get("command") or "")
    return "input: %s %s" % (tool, _canonical(bound_input(payload)))


def _home() -> Path:
    home = os.environ.get("AWGOV_HOME", "").strip()
    return Path(home) if home else Path.home() / ".aither" / "awgov"


def ledger_path(path: str = "") -> Path:
    return Path(path) if path else _home() / "admit.sqlite"


def _connect(path: Path) -> sqlite3.Connection:
    path.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(str(path), timeout=BUSY_S, isolation_level=None)
    db.executescript(_DDL)
    return db


def ledger_ok(path: str = "") -> bool:
    """True when the ledger can be opened and written within ``BUSY_S``."""
    try:
        db = _connect(ledger_path(path))
        db.close()
        return True
    except (OSError, sqlite3.Error):
        return False


def remember_card(digest: str, card_id: str, path: str = "", *, family: str = "",
                  session: str = "", admissible: bool = True) -> bool:
    """Index the card raised for this exact call. Best effort: False on failure,
    which only means the call cannot be admitted later (fail closed)."""
    if not digest or not card_id:
        return False
    try:
        db = _connect(ledger_path(path))
        try:
            db.execute("INSERT OR IGNORE INTO cards_v2(card_id, digest, family, session,"
                       " admissible, raised_at) VALUES (?,?,?,?,?,?)",
                       (card_id, digest, family, session, int(bool(admissible)),
                        time.time()))
        finally:
            db.close()
        return True
    except (OSError, sqlite3.Error):
        return False


def recent_cards(path: str = "", *, digest: str = "", family: str = "",
                 session: str = "", limit: int = 1, admissible_only: bool = False) -> list:
    """Card ids raised for this call, family or session, newest first. [] when nothing
    was ever raised (the ledger is never created just to look); raises LedgerError
    when the ledger exists and cannot answer, so a caller never mistakes a lock for
    "no card yet" and raises another."""
    column, value = (("digest", digest) if digest else ("family", family) if family
                     else ("session", session))
    target = ledger_path(path)
    if not value or not target.is_file():
        return []
    where = "%s = ?%s" % (column, " AND admissible = 1" if admissible_only else "")
    try:
        db = _connect(target)
        try:
            rows = db.execute("SELECT card_id FROM cards_v2 WHERE %s ORDER BY raised_at"
                              " DESC LIMIT ?" % where, (value, int(limit))).fetchall()
        finally:
            db.close()
    except (OSError, sqlite3.Error) as exc:
        raise LedgerError(str(exc)) from exc
    return [str(r[0]) for r in rows]


def previous_card(digest: str, path: str = "") -> str:
    """The card last raised for this exact call, or "" (also when the ledger cannot
    answer: admission then refuses, which is the closed side)."""
    try:
        found = recent_cards(path, digest=digest)
    except LedgerError:
        return ""
    return found[0] if found else ""


def spent(card_id: str, path: str = "") -> bool:
    """True when this card already admitted its call (or the ledger cannot say)."""
    target = ledger_path(path)
    if not target.is_file():
        return False
    try:
        db = _connect(target)
        try:
            return db.execute("SELECT 1 FROM admissions_v2 WHERE card_id = ?",
                              (card_id,)).fetchone() is not None
        finally:
            db.close()
    except (OSError, sqlite3.Error):
        return True


def _consume(card_id: str, digest: str, path: Path) -> bool:
    """Record the one admission. False when it is already spent or cannot be written."""
    try:
        db = _connect(path)
        try:
            db.execute("INSERT INTO admissions_v2(card_id, digest, admitted_at)"
                       " VALUES (?,?,?)", (card_id, digest, time.time()))
            return True
        finally:
            db.close()
    except sqlite3.IntegrityError:
        return False
    except (OSError, sqlite3.Error):
        return False


def _owners() -> list:
    raw = os.environ.get(OWNERS_ENV, "")
    return [o.strip() for o in raw.split(",") if o.strip()]


def _norm(fact: Any) -> str:
    return " ".join(str(fact).split())


def _facts(card: Any) -> set:
    raw = card.get("facts") if isinstance(card, dict) else getattr(card, "facts", None)
    return {_norm(f) for f in (raw or [])}


def _field(card: Any, name: str) -> Any:
    return card.get(name) if isinstance(card, dict) else getattr(card, name, None)


def _default_store():
    from .ask_lane import _store  # late: awask is optional
    return _store()


def _default_verify() -> Callable[..., Any]:
    from awstorage.attest import verify_receipt  # late: the signed-answer verifier

    def verify(card: Any, owners: Iterable[str]) -> Any:
        # No nonce store: the receipt is bound to this card and these facts, and
        # the one admission it buys is this module's own primary key.
        return verify_receipt(card, owners=owners, record=False)

    return verify


def admit(verdict: Any, payload: dict, principal: str, *, store: Any = None,
          verify: Optional[Callable[..., Any]] = None, owners: Optional[list] = None,
          ledger: str = "", consume: bool = True) -> Admission:
    """Admit this needs-owner call once if the owner approved it with a signed
    answer on the card that showed it. Never raises; every failure is a refusal.

    ``consume=False`` answers "would it be admitted?" without spending the one
    admission; the caller checks the call's other grants first, then consumes.
    """
    try:
        if getattr(verdict, "decision", "") != "needs_owner":
            return Admission(False, "", "not a needs-owner verdict")
        if not enabled():
            return Admission(False, "", "admission is off (%s=0)" % ADMIT_ENV)
        digest = call_digest(payload, principal)
        card_id = previous_card(digest, ledger)
        if not card_id:
            return Admission(False, "", "no card was raised for this exact call")
        st = store if store is not None else _default_store()
        card = st.get(card_id)
        if card is None:
            return Admission(False, card_id, "card %s is gone" % card_id)
        status = str(_field(card, "status") or "")
        if status != "answered":
            return Admission(False, card_id, "card %s is %s" % (card_id, status or "unknown"))
        if str(_field(card, "answer") or "") != "approve":
            return Admission(False, card_id, "card %s was answered %r"
                             % (card_id, _field(card, "answer")))
        facts = _facts(card)
        if _norm(call_fact(digest)) not in facts:
            return Admission(False, card_id, "card %s does not name this call" % card_id)
        shown = shown_call(payload)
        if not showable(shown) or _norm(shown) not in facts:
            return Admission(False, card_id, "card %s did not show this call in full"
                             % card_id)
        if _norm("rule %s" % getattr(verdict, "rule_id", "")) not in facts:
            return Admission(False, card_id, "card %s was raised for another rule" % card_id)
        who = owners if owners is not None else _owners()
        if not who:
            return Admission(False, card_id, "%s is empty: no owner to verify against"
                             % OWNERS_ENV)
        check = verify if verify is not None else _default_verify()
        try:
            check(card, owners=who)
        except Exception as exc:  # noqa: BLE001 -- any verifier failure is a refusal
            return Admission(False, card_id, "card %s: the answer is not signed by the "
                             "owner (%s)" % (card_id, exc))
        path = ledger_path(ledger)
        if spent(card_id, ledger) or (consume and not _consume(card_id, digest, path)):
            return Admission(False, card_id, "card %s already admitted its call once"
                             % card_id)
        return Admission(True, card_id, "approved once by the owner on card %s "
                         "(signed answer)" % card_id)
    except Exception as exc:  # noqa: BLE001 -- admission must never crash the PDP
        return Admission(False, "", "admission failed: %s: %s" % (type(exc).__name__, exc))


__all__ = [
    "ADMIT_ENV",
    "Admission",
    "BUSY_S",
    "CALL_FACT_PREFIX",
    "PASSKEY_FACT",
    "admit",
    "bound_input",
    "call_digest",
    "call_fact",
    "enabled",
    "ledger_path",
    "previous_card",
    "recent_cards",
    "remember_card",
    "shown_call",
    "spent",
    "wanted",
]
