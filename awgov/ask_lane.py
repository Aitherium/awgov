"""awgov -> awask: a needs-owner verdict becomes a card the owner can answer.

The PDP's third answer is `needs_owner` (B2/B3: money, secrets, publishing, root,
admin roles). It must NOT surface as a raw permission prompt in a terminal --
the owner banned being handed a command -- and it must not disappear either. It
becomes an awask decision card: deduplicated on the descriptor, carrying the rule,
the lane and the B code, with approve/deny options and a recommended deny.

The card is raised only when the caller asks for it (`AWGOV_ASK=1`) and only once
per `DEDUPE_TTL_S` per (principal, descriptor) -- a tool call is not a place to
spawn a process on the fast path, and nine identical denials in one turn are one
question. Everything here is best-effort: a store that cannot be read returns
None (the caller keeps its deny), and nothing raises.
"""

from __future__ import annotations

import glob
import hashlib
import json
import os
import re
import threading
import time
import uuid
from typing import Optional

DEDUPE_TTL_S = float(os.environ.get("AWGOV_ASK_TTL_S", "900"))
ASK_ENV = "AWGOV_ASK"

# A card the owner cannot decide from the lock screen is not a question. Each rule
# says, in plain words, what the call does and what each answer will cause.
_VERB = {"G5": "send outside the fleet to", "G7": "write a secret in",
         "G11": "publish to", "G12": "spend money on"}
_WHY = {
    "G5": "It sends data to an outside service; a sent message cannot be unsent.",
    "G7": "It changes a stored credential that other services read.",
    "G11": "It publishes to a repo or registry we do not own; public and hard to take back.",
    "G12": "It spends money without a capped permit.",
}
_SECRET = re.compile(
    r"(?:sk-[A-Za-z0-9_-]{8,}|ghp_[A-Za-z0-9]{8,}|github_pat_[A-Za-z0-9_]{8,}"
    r"|AKIA[0-9A-Z]{12,}|sk-ant-[A-Za-z0-9_-]{8,}|xox[bp]-[A-Za-z0-9-]{8,}"
    r"|(?i:token|password|passwd|secret|api[_-]?key)\s*[=:]\s*\S+)"
)
_URL = re.compile(r"(?:https?://|git@)([^\s'\"]+)")
_REPO_FLAG = re.compile(r"(?:--repo|-R)[ =]([^\s'\"]+)")


def _mask(text: str) -> str:
    """The same secret shapes `awgov check` blunts before printing a command."""
    try:
        from .cli import mask
        return mask(text)
    except Exception:  # noqa: BLE001 -- the local pattern is the same set
        return _SECRET.sub("***", text)


def _clip(text: str, n: int) -> str:
    text = " ".join(str(text or "").split())
    return text if len(text) <= n else text[: n - 1] + "…"


def _session_goal(payload: dict) -> str:
    """The asking session's goal from its focus record (~/.aither/focus), or ''."""
    sid = str(payload.get("session_id") or "").strip()
    if not sid or not re.fullmatch(r"[\w-]{6,80}", sid):
        return ""
    root = os.environ.get("AITHER_FOCUS_DIR") or os.path.join(
        os.path.expanduser("~"), ".aither", "focus")
    for path in glob.glob(os.path.join(root, "*", sid + ".json"))[:1]:
        try:
            with open(path, encoding="utf-8") as fh:
                rec = json.load(fh)
            return _clip(rec.get("goal") or rec.get("first_ask") or "", 120)
        except (OSError, ValueError, AttributeError):
            return ""
    return ""


def describe_actor(principal: str, payload: dict) -> str:
    """'Lyra (session 1a2b3c4d)' / 'Owner terminal (session 1a2b3c4d)'."""
    who = str(principal or "unknown")
    if who.startswith("agent:"):
        name = who.split(":", 1)[1]
    else:
        name = "Owner terminal" if who == "owner-tty" else who
    name = name[:1].upper() + name[1:]
    sid = str(payload.get("session_id") or "")[:8]
    return "%s (session %s)" % (name, sid) if sid else name


def _package_name(cwd: str) -> str:
    try:
        with open(os.path.join(cwd, "package.json"), encoding="utf-8") as fh:
            return str(json.load(fh).get("name") or "")
    except (OSError, ValueError, AttributeError):
        return ""


_OPAQUE_G5 = frozenset({"net:send:dynamic-code", "net:send:dynamic", "net:send:stdin-code"})
_INLINE_G5 = frozenset({"net:send:inline-code", "net:send:heredoc-code", "net:send:dotnet"})


def _b2_steps_safe(payload: dict, rule_id: str):
    try:
        from .engine import b2_steps
        return b2_steps(payload, rule_id)
    except Exception:  # noqa: BLE001 -- a title must never fail a raise
        return []


def _extract_target_url(payload: dict, steps) -> str:
    """Explicit external URL or repo flag carried by the offending step(s) or command."""
    tin = payload.get("tool_input") or {}
    cmd = str(tin.get("command") or "")
    try:
        from .parse import _expand_var, _shell_vars
        trusted = _shell_vars(cmd)
        # A step's own URL words, a `$API/burst_up` expanded through the variables
        # the classifier trusts, come before anything else in the command.
        urls = [w if "://" in w else _expand_var(w, trusted)
                for s in steps for w in getattr(s, "argv", ()) if "://" in w or
                w.startswith("$")]
        urls = [u for u in urls if "://" in u]
    except Exception:  # noqa: BLE001 -- a title must never fail a raise
        urls = []
    for text in urls + [str(getattr(s, "raw", "") or "") for s in steps] + [cmd]:
        for rx in (_REPO_FLAG, _URL):
            m = rx.search(text)
            if m:
                hit = _mask(m.group(1)).rstrip("/")
                return _clip(hit[:-4] if hit.endswith(".git") else hit, 80)
    return ""


def describe_target(payload: dict, verdict) -> str:
    """Where the call lands: repo, registry, host, or the offending step."""
    tin = payload.get("tool_input") or {}
    cmd = str(tin.get("command") or "")
    # The step that carries the rule names the target first: a script that polls a
    # status URL before it rents must name the rental, not the poll (2026-11-24: d-ysde
    # read "spend money on .../burst_status" for a burst_up).
    steps = _b2_steps_safe(payload, str(getattr(verdict, "rule_id", "") or ""))
    explicit = _extract_target_url(payload, steps)
    if explicit:
        return explicit
    words = cmd.split()
    if len(words) >= 4 and words[:3] == ["gh", "repo", "create"]:
        return _clip(words[3], 80)
    cwd = str(payload.get("cwd") or tin.get("file_path") or "")
    if cwd and re.search(r"\bnpm\s+publish\b", cmd):
        name = _package_name(cwd)
        if name:
            return "npm package %s" % _clip(name, 60)
    # Use the offending B2 step's descriptor/snippet rather than verdict.descriptors[0],
    # which is step 0 of a chained command (2026-11-30: d-rx8z/d-kt8q/d-b8cr blamed
    # `exec:python`, `read:dir`, `read:df` for a later step's G5 trigger).
    step = steps[0] if steps else None
    step_desc = str(getattr(step, "descriptor", "") or "")
    if step is not None and step_desc in (_OPAQUE_G5 | _INLINE_G5):
        raw = _clip(_mask(str(getattr(step, "raw", "") or "")), 56)
        return ("`%s`" % raw) if raw else "unverified runtime code"
    desc = step_desc or (verdict.descriptors[0] if getattr(verdict, "descriptors", None) else "")
    if desc and cwd:
        return _clip("%s from %s" % (desc, cwd), 80)
    return _clip(desc or cwd or "unknown target", 80)


def card_text(verdict, payload: dict, principal: str) -> dict:
    """Title, push summary and detail for a needs-owner verdict. Pure.

    The push shows title (80) + summary (180), so those two alone must name who,
    what, where and why; the detail carries the full, masked command."""
    tool = str(payload.get("tool_name") or "")
    cmd = _mask(str((payload.get("tool_input") or {}).get("command") or ""))
    rule = str(verdict.rule_id or "?")
    code = verdict.b_code or "B2"
    actor = describe_actor(principal, payload)
    steps = _b2_steps_safe(payload, rule)
    explicit_url = _extract_target_url(payload, steps)
    step_desc = str(getattr(steps[0], "descriptor", "") or "") if steps else ""
    target = describe_target(payload, verdict)
    goal = _session_goal(payload)
    why = _WHY.get(rule) or str(verdict.reason or "")
    action = ("runs `%s`" % _clip(cmd, 70)) if cmd else ("uses %s" % (tool or "a tool"))
    short_actor = actor.split(" (", 1)[0]
    if rule == "G5" and not explicit_url and step_desc in _OPAQUE_G5:
        verb = "run unverified code"
        why = ("It runs code built at runtime whose destination cannot be verified; "
               "if it sends outside the fleet, that cannot be unsent.")
        title = "%s wants to %s %s (%s)" % (short_actor, verb, target, rule)
    elif rule == "G5" and not explicit_url and step_desc in _INLINE_G5:
        verb = "send from inline code"
        title = "%s wants to %s %s (%s)" % (short_actor, verb, target, rule)
    else:
        title = "%s wants to %s %s (%s)" % (short_actor, _VERB.get(rule, "act on"), target, rule)
    summary = "%s %s. %s Approve (passkey) = runs once; Deny = stays blocked." % (
        short_actor, action, why)
    detail = "\n".join([
        "who: %s" % actor,
        "session goal: %s" % (goal or "(no focus record)"),
        "tool: %s" % (tool or "-"),
        "command: %s" % (_clip(cmd, 400) if cmd else "(not a shell call)"),
        "target: %s" % target,
        "rule: %s (%s) - %s" % (rule, code, why),
        "lane: %s" % (verdict.lane or "-"),
        "approve: with your passkey, this exact call is allowed once for this session;"
        " the agent re-runs it. An unsigned answer runs nothing.",
        "deny: the call stays blocked; the agent is told no and must find another way.",
    ])
    return {"title": title[:120], "summary": summary[:400], "detail": detail,
            "actor": actor, "target": target, "action": action}


def enabled(environ: Optional[dict] = None) -> bool:
    """ON unless explicitly switched off.

    It was opt-in (`AWGOV_ASK=1`) and that was wrong in the one place it matters:
    hookd spawns from whatever environment its supervisor happened to have, so the
    flag was silently absent in the daemon and a B2 denial reached the owner with
    no card -- the exact "hand him a deny he cannot answer" failure. A needs-owner
    verdict that raises nothing is worse than no PDP at all.
    """
    env = os.environ if environ is None else environ
    return str(env.get(ASK_ENV, "")).strip().lower() not in ("0", "false", "no", "off")


def dedupe_key(principal: str, verdict) -> str:
    """One key per (principal, first denied descriptor) -- not per command text,
    which would make every variation a new question."""
    desc = (verdict.descriptors[0] if verdict.descriptors else verdict.rule_id)
    seed = "%s|%s" % (principal, desc)
    return "awgov-" + hashlib.sha256(seed.encode("utf-8")).hexdigest()[:16]


def _store(path: str = ""):
    """The card store. AWGOV_HOME redirects it, so a test (or a second
    installation) never writes into the owner's live decision store -- which is
    exactly what a smoke test did on 2026-11-19 (card d-hjqw, cancelled)."""
    from awask import DecisionStore  # imported late: awask is optional here
    if path:
        return DecisionStore(path)
    home = os.environ.get("AWGOV_HOME", "").strip()
    if home:
        return DecisionStore(os.path.join(home, "decisions"))
    return DecisionStore()


#: How long an approval card waits before it closes itself with its default (deny).
#: 2026-11-23: card d-hysk asked the owner to approve a GitHub release three days
#: after the release had gone out another way. The card carried no session and no
#: deadline, so the store's dead-session retirement never applied and it sat open
#: until an agent re-raised it and the owner was asked about finished work. The
#: approval only ever allows "this exact call, once, for this session"; after a few
#: hours that call is moot. Override: ``AWGOV_CARD_TTL_S``.
CARD_TTL_S = 4 * 3600.0


def card_ttl_seconds(environ: Optional[dict] = None) -> float:
    env = os.environ if environ is None else environ
    try:
        ttl = float(env.get("AWGOV_CARD_TTL_S") or CARD_TTL_S)
    except (TypeError, ValueError):
        ttl = CARD_TTL_S
    return ttl if ttl > 0 else CARD_TTL_S


#: Raises are serialised in this process: hookd answers on many threads and every
#: owner terminal is one principal (2026-11-24 review: 3 concurrent raises, 3 cards).
#: Per PROCESS only: the stdin hook in a second process is not serialised with hookd
#: (the store's own lock cannot be held across store.create, which takes it).
_RAISE_LOCK = threading.Lock()
#: A session never holds more open approval cards than this; past it, no new card.
MAX_OPEN_PER_SESSION = 3


def family_key(payload: dict, principal: str, rule_id: str, steps) -> str:
    """One family per (principal, session, rule, the B2 step's descriptor). The old
    key, (principal, FIRST descriptor), gave every call that starts `cd X &&` one
    card, across sessions and rules, so an agent could be pointed at a card whose
    approval runs somebody else's call."""
    desc = steps[0].descriptor if steps else "-"
    seed = "%s|%s|%s|%s" % (principal, payload.get("session_id") or "", rule_id, desc)
    return "awgov-f-" + hashlib.sha256(seed.encode("utf-8")).hexdigest()[:16]


def _cooling(card) -> bool:
    return time.time() - float(getattr(card, "answered_at", 0) or 0) < DEDUPE_TTL_S


def _signed(card) -> bool:
    """True when the card's answer carries a receipt that VERIFIES (owner, key,
    facts, freshness), and also when the verifier cannot judge at all (no owner
    list, no provisioned key, no verifier installed): a configuration fault is not
    the owner's to repeat, so his approval is held until it can be checked. A
    receipt that is checked and wrong is not an answer."""
    from . import admit
    owners = admit._owners()
    try:
        from awstorage.attest import configured_pubkey
        verify = admit._default_verify()
    except ImportError:
        return True
    if not owners or not configured_pubkey():
        return True
    try:
        verify(card, owners=owners)
        return True
    except Exception:  # noqa: BLE001 -- any verifier failure means "not signed"
        return False


def _held_card(store, ledger: str, digest: str, family: str) -> Optional[str]:
    """The card that already answers this call, if any: open for this exact call, a
    SIGNED approval still waiting to admit it (never orphan it; an unverifiable one
    is re-asked), or a deny cooling down. Any deny holds its own call for
    DEDUPE_TTL_S; only a SIGNED deny holds the whole family, because an unsigned one
    can be written by anyone (second review, 2026-11-24). Raises admit.LedgerError
    when the ledger cannot answer."""
    from . import admit
    for cid in admit.recent_cards(ledger, digest=digest):
        card = store.get(cid)
        if card is None:
            break
        if card.is_open:
            return card.id
        if card.status == "answered":
            waiting = time.time() - float(card.answered_at or 0) < card_ttl_seconds()
            if (card.answer == "approve" and card.answer_receipt and waiting
                    and not admit.spent(card.id, ledger) and _signed(card)):
                return card.id
            if card.answer == "deny" and _cooling(card):
                return card.id
    for cid in admit.recent_cards(ledger, family=family):
        card = store.get(cid)
        if (card is not None and card.status == "answered" and card.answer == "deny"
                and _cooling(card) and _signed(card)):
            return card.id
    return None


def _open_for_session(store, ledger: str, session: str) -> int:
    """Open cards this session can still have answered usefully: a card that can
    never admit (masked, two steps) does not fill the cap."""
    from . import admit
    count = 0
    for cid in admit.recent_cards(ledger, session=session, limit=20, admissible_only=True):
        card = store.get(cid)
        if card is not None and card.is_open:
            count += 1
    return count


def raise_card(verdict, payload: dict, principal: str, *,
               store_path: str = "") -> Optional[str]:
    """Raise (or find) the card for this verdict. Returns the card id, or None."""
    try:
        from awask import DecisionCard, DecisionOption
        from awask.store import DecisionSource

        from . import admit
        from .engine import b2_steps
        store = _store(store_path)
        # A test's private store keeps its ledger beside it, never in the owner's home.
        ledger = os.path.join(store_path, ".awgov-admit.sqlite") if store_path else ""
        digest = admit.call_digest(payload, principal)
        steps = b2_steps(payload, str(verdict.rule_id or ""))
        family = family_key(payload, principal, str(verdict.rule_id or ""), steps)
        session = str(payload.get("session_id") or "")
        with _RAISE_LOCK:
            # Every dedupe decision reads the ledger: if it cannot answer, raise
            # nothing rather than one card per retry (second review, 2026-11-24).
            if not admit.ledger_ok(ledger):
                return None
            try:
                held = _held_card(store, ledger, digest, family)
                crowded = bool(session) and (_open_for_session(store, ledger, session)
                                             >= MAX_OPEN_PER_SESSION)
            except admit.LedgerError:
                return None
            if held:
                return held
            if crowded:
                return None
            # The card SHOWS the call it can admit, in the facts the owner's receipt
            # signs. A call it cannot show whole and plainly, or that does two things
            # of this kind, gets a card that says approving runs nothing.
            shown = admit.shown_call(payload)
            admissible = False
            if _mask(shown) != shown:
                tail = ["This call carries a secret-looking value, so it is shown masked "
                        "and approving it runs nothing: have the agent read the secret "
                        "inside the call instead."]
            elif not admit.showable(shown):
                tail = ["This call carries control or non-ASCII characters that can "
                        "disguise what it does, so approving it runs nothing: have the "
                        "agent write it in plain ASCII."]
            elif len(steps) != 1:
                tail = ["This call has %d steps of this kind, so approving it runs "
                        "nothing: have the agent split it, one per call." % len(steps)]
            else:
                tail = [shown, admit.call_fact(digest)]
                admissible = True
            # The STORE key is unique per raise: the store hands back any answered
            # (or owner-dismissed) card that holds a key, so a shared key answered
            # every later ask with the first card ever closed (measured 2026-11-24).
            key = "%s:%s" % (family, uuid.uuid4().hex[:12])
            text = card_text(verdict, payload, principal)
            card = DecisionCard(
                id="",
                title=text["title"],
                summary=text["summary"],
                detail=text["detail"],
                kind="approval",
                urgency="high",
                options=[DecisionOption(key="deny", label="Deny",
                                        consequence="The call stays blocked; the agent is "
                                                    "told no.",
                                        recommended=True),
                         DecisionOption(key="approve", label="Approve this one",
                                        consequence="This exact call runs once for this "
                                                    "session.")],
                default_key="deny",
                facts=["who %s" % text["actor"], "target %s" % text["target"],
                       "rule %s" % verdict.rule_id, "b_code %s" % (verdict.b_code or "-"),
                       "descriptor %s" % (steps[0].descriptor if steps else "-"),
                       admit.PASSKEY_FACT] + tail,
                dedupe_key=key,
                deadline=time.time() + card_ttl_seconds(),
                # The SESSION whose call this is. The store writes the owner's answer
                # into that session's steering mailbox, so an approval reaches the agent
                # that has to re-run the call. With no session named, the answer
                # reached nobody, and an agent learned it was approved only by polling
                # the card file (2026-11-24).
                source=DecisionSource(session_id=session, agent=text["actor"],
                                      cwd=str(payload.get("cwd") or ""),
                                      transcript=str(payload.get("transcript_path") or "")),
            )
            card = store.create(card)
            admit.remember_card(digest, card.id, ledger, family=family, session=session,
                                admissible=admissible)
            return card.id
    except Exception:  # noqa: BLE001 -- the ask lane is best-effort by contract
        return None


def answer(card_id: str, store_path: str = "") -> Optional[str]:
    """The answered option key, or None while the card is still open."""
    try:
        card = _store(store_path).get(card_id)
        if card is None or card.status != "answered":
            return None
        return card.answer
    except Exception:  # noqa: BLE001
        return None


def maybe_raise(verdict, payload: dict, principal: str,
                store_path: str = "") -> Optional[str]:
    """The one call the PEP makes: only needs_owner, only when enabled."""
    if not enabled() or verdict.decision != "needs_owner":
        return None
    return raise_card(verdict, payload, principal, store_path=store_path)


def _self_test() -> int:
    """Offline proof: a needs-owner verdict becomes ONE card, and a second
    identical verdict finds it instead of raising a second."""
    import tempfile
    from dataclasses import dataclass

    @dataclass(frozen=True)
    class V:
        decision: str = "needs_owner"
        rule_id: str = "G5"
        reason: str = "external send"
        lane: str = "awdiscord"
        b_code: str = "B2"
        descriptors: tuple = ("net:send:discord",)

    with tempfile.TemporaryDirectory() as tmp:
        payload = {"tool_name": "Bash", "tool_input": {"command": "curl -X POST x"}}
        first = raise_card(V(), payload, "agent:atlas", store_path=tmp)
        second = raise_card(V(), payload, "agent:atlas", store_path=tmp)
        ok = bool(first) and first == second and answer(first, tmp) is None
        print("ask: %s" % ("ok" if ok else "FAIL"))
        return 0 if ok else 1


if __name__ == "__main__":
    import sys
    sys.exit(_self_test())
