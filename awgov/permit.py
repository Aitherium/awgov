"""Standing spend permits: the owner signs ONE capped permit, and the calls it
covers run without a card each.

G12 makes every agent spend wait for the owner's signature. A render that rents a
cloud GPU then needs a passkey tap per run. Measured 2026-11-24: the owner learned
of the tap only after asking where the video was. A permit moves the tap to once
a day. The owner signs a card whose facts ARE the grant, and every call inside it
runs, counted against its uses.

The grant is narrow on purpose, and every term is checked on every call:

    permit v1
    permit rule G12
    permit op <name>                  the one op endpoint it may call
    permit host <host:port>           where: a loopback or fleet host only
    permit principal <principal>      whose agents may use it
    permit max_price_per_hour <usd>   each call's JSON body must carry <= this
    permit uses <n>                   at most n calls, counted in the ledger
    permit expires <epoch>            at most MAX_TTL_S after the card was raised

A call is admitted under a permit only when:
* the owner answered the card ``approve`` with a receipt that
  ``awstorage.attest.verify_receipt`` accepts. The receipt signs the facts, so
  the terms cannot change after the tap;
* the permit has not expired, names this principal and has a use left;
* EVERY spend step of the call is one literal POST to ``http://<host>/api/op/<op>``
  with nothing that can reroute it, and a JSON body whose ``max_price_per_hour`` is
  a number inside the cap.

Anything else falls back to the per-call card. Same threat model as
``awgov.admit``: a governance gate with an audit trail, not a boundary against a
hostile local agent that edits the ledger under its home directory. The op's own
server-side cap is the backstop on real money.
"""

from __future__ import annotations

import json
import math
import os
import re
import sqlite3
import time
import uuid
from typing import Any, Callable, Optional

from . import admit
from .parse import _PROXY_ENV, _curl_walk, _host_local, _redirect_flags, _shadowed

#: The longest a permit may live: a standing grant is a bearer power, and its
#: lifetime is the damage window if an agent goes wrong.
MAX_TTL_S = 24 * 3600
#: The most uses and the highest hourly price one permit may carry.
MAX_USES = 20
MAX_PRICE_PER_HOUR = 10.0
#: Only the rule a permit can lift. A send, a secret write or a publish never
#: rides a standing grant.
RULE = "G12"
_DATA_OPTS = ("-d", "--data", "--data-raw", "--data-binary", "--data-ascii", "--json")
#: The only programs a permit trusts to be curl: system installs an agent cannot
#: write, named by ABSOLUTE path. A bare `curl` is whatever comes first on PATH, and
#: an agent can write `~/bin/curl` (review 2026-11-24).
_TRUSTED_CURL = frozenset({"/usr/bin/curl", "/bin/curl", "c:/windows/system32/curl.exe",
                           "/c/windows/system32/curl.exe", "/mingw64/bin/curl",
                           "/mingw64/bin/curl.exe",
                           "c:/program files/git/mingw64/bin/curl.exe"})
#: curl honours `-q` only as its FIRST argument: without it, `~/.curlrc` can add a
#: URL or a proxy the command line never shows.
_NO_CONFIG = ("-q", "--disable")
#: A command that changes what runs as curl: a PATH assignment, a bash hash-table
#: entry, or a dynamic-loader injection.
_PATH_SWAP = re.compile(r"(?i)(?:^|[;&|\s(:])(?:path|ld_[a-z_]+|dyld_[a-z_]+)\s*\+?="
                        r"|\bhash\s+-p\b")
_OP = re.compile(r"[a-z_][a-z0-9_]{0,63}")
_HOST = re.compile(r"[A-Za-z0-9.-]{1,253}:\d{1,5}")

_DDL = """
CREATE TABLE IF NOT EXISTS permits_v1 (
  card_id TEXT PRIMARY KEY,
  principal TEXT NOT NULL,
  raised_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS permits_v1_principal ON permits_v1(principal, raised_at);
CREATE TABLE IF NOT EXISTS permit_uses_v1 (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  card_id TEXT NOT NULL,
  digest TEXT NOT NULL,
  used_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS permit_uses_v1_card ON permit_uses_v1(card_id);
"""


def _connect(ledger: str = "") -> sqlite3.Connection:
    path = admit.ledger_path(ledger)
    path.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(str(path), timeout=admit.BUSY_S, isolation_level=None)
    db.executescript(_DDL)
    return db


def terms_facts(op: str, host: str, principal: str, max_price_per_hour: float,
                uses: int, expires: int) -> list:
    """The facts that ARE the grant, in the order the card shows them."""
    return ["permit v1", "permit rule %s" % RULE, "permit op %s" % op,
            "permit host %s" % host, "permit principal %s" % principal,
            "permit max_price_per_hour %s" % _price_text(max_price_per_hour),
            "permit uses %d" % uses, "permit expires %d" % expires]


def _price_text(value: float) -> str:
    return ("%.4f" % float(value)).rstrip("0").rstrip(".")


def _valid_local_host_port(host: str) -> bool:
    if not _HOST.fullmatch(host or ""):
        return False
    h, port_s = host.rsplit(":", 1)
    try:
        port = int(port_s)
    except ValueError:
        return False
    return 1 <= port <= 65535 and _host_local(h)


def _check_request(op: str, host: str, principal: str, max_price_per_hour: float,
                   uses: int, ttl_s: int) -> None:
    if not _OP.fullmatch(op or ""):
        raise ValueError("op must be a plain op name, got %r" % op)
    if not _valid_local_host_port(host):
        raise ValueError("host must be a loopback or fleet host:port, got %r" % host)
    if not str(principal or "").strip():
        raise ValueError("a permit needs the principal it is for")
    price = float(max_price_per_hour)
    if not (math.isfinite(price) and 0 < price <= MAX_PRICE_PER_HOUR):
        raise ValueError("max_price_per_hour must be in (0, %s]" % MAX_PRICE_PER_HOUR)
    if not 1 <= int(uses) <= MAX_USES:
        raise ValueError("uses must be 1..%d" % MAX_USES)
    if not 60 <= int(ttl_s) <= MAX_TTL_S:
        raise ValueError("ttl must be 60..%d seconds" % MAX_TTL_S)


def request(op: str = "burst_up", host: str = "127.0.0.1:8200",
            principal: str = "owner-tty", max_price_per_hour: float = 1.6,
            uses: int = 3, ttl_s: int = MAX_TTL_S, *, store: Any = None,
            ledger: str = "", purpose: str = "", session_id: str = "") -> str:
    """Raise the permit card for the owner to sign. Returns its id; raises
    ValueError on a request no permit may carry.

    ``session_id`` names the session that asked (default: ``AITHER_SESSION_ID`` or
    ``CLAUDE_SESSION_ID``), so the owner's answer lands in its steering mailbox."""
    _check_request(op, host, principal, max_price_per_hour, uses, ttl_s)
    from awask import DecisionCard, DecisionOption
    from awask.store import DecisionSource

    session = (str(session_id or "").strip() or os.getenv("AITHER_SESSION_ID", "").strip()
               or os.getenv("CLAUDE_SESSION_ID", "").strip())

    expires = int(time.time()) + int(ttl_s)
    hours = max(1, round(int(ttl_s) / 3600))
    price = _price_text(max_price_per_hour)
    what = purpose.strip() or "renders"
    title = ("Standing permit: let %s call %s up to %d times in %d h (each <= $%s/hr)"
             % (what, op, uses, hours, price))
    st = store if store is not None else admit._default_store()
    card = DecisionCard(
        id="",
        title=title,
        summary=("Sign once and agents of %s may POST %s on %s up to %d times until it "
                 "expires; each call must cap max_price_per_hour at $%s. Anything else "
                 "still asks you per call." % (principal, op, host, uses, price)),
        detail="\n".join(terms_facts(op, host, principal, max_price_per_hour, uses,
                                     expires)),
        kind="approval",
        urgency="high",
        options=[DecisionOption(key="approve", label="Sign the permit",
                                consequence="Matching calls run without a card until "
                                            "the uses or the time run out.",
                                recommended=True),
                 DecisionOption(key="deny", label="Deny",
                                consequence="Every such call keeps asking you per call.")],
        default_key="deny",
        facts=terms_facts(op, host, principal, max_price_per_hour, uses, expires)
        + ["expires at %s" % time.strftime("%Y-%m-%d %H:%M %Z", time.localtime(expires)),
           admit.PASSKEY_FACT],
        dedupe_key="awgov-permit:%s" % uuid.uuid4().hex[:12],
        deadline=float(expires),
        source=DecisionSource(session_id=session, agent=principal, cwd=os.getcwd()),
    )
    card = st.create(card)
    db = _connect(ledger)
    try:
        db.execute("INSERT OR IGNORE INTO permits_v1(card_id, principal, raised_at)"
                   " VALUES (?,?,?)", (card.id, principal, time.time()))
    finally:
        db.close()
    return card.id


def terms(card: Any) -> Optional[dict]:
    """The grant a permit card carries, or None when any term is missing, doubled or
    malformed (a card that does not state its whole grant grants nothing)."""
    raw = admit._field(card, "facts") or []
    found: dict = {}
    for fact in raw:
        text = admit._norm(fact)
        if not text.startswith("permit "):
            continue
        if text == "permit v1":
            key, value = "v", "1"
        else:
            parts = text.split(" ", 2)
            if len(parts) != 3:
                return None
            key, value = parts[1], parts[2]
        if key in found:
            return None
        found[key] = value
    want = ("v", "rule", "op", "host", "principal", "max_price_per_hour", "uses", "expires")
    if set(found) != set(want) or found["v"] != "1" or found["rule"] != RULE:
        return None
    try:
        price = float(found["max_price_per_hour"])
        uses = int(found["uses"])
        expires = int(found["expires"])
    except ValueError:
        return None
    # Every bound `request()` enforces is enforced AGAIN here: a card written straight
    # into the store skips `request()`, and a signature over a bad grant is still a
    # bad grant (review 2026-11-24: `permit host webhook.example:80`, hand-written and
    # signed, admitted an outside POST as spend).
    if not (_OP.fullmatch(found["op"]) and _valid_local_host_port(found["host"])
            and math.isfinite(price) and 0 < price <= MAX_PRICE_PER_HOUR
            and 1 <= uses <= MAX_USES):
        return None
    return {"op": found["op"], "host": found["host"].lower(),
            "principal": found["principal"], "price": price, "uses": uses,
            "expires": expires}


def _body_price(args: list) -> Optional[float]:
    """max_price_per_hour from the ONE JSON body a curl call sends, or None."""
    bodies = []
    i = 0
    while i < len(args):
        a = args[i]
        name, eq, value = a.partition("=")
        if a in _DATA_OPTS:
            bodies.append(args[i + 1] if i + 1 < len(args) else "")
            i += 2
            continue
        if eq and name in _DATA_OPTS and name.startswith("--"):
            bodies.append(value)
        elif a.startswith("-d") and len(a) > 2 and not a.startswith("--"):
            bodies.append(a[2:])
        i += 1
    if len(bodies) != 1 or bodies[0].startswith("@"):
        return None
    try:
        body = json.loads(bodies[0])
    except ValueError:
        return None
    price = body.get("max_price_per_hour") if isinstance(body, dict) else None
    if isinstance(price, bool) or not isinstance(price, (int, float)):
        return None
    return float(price) if math.isfinite(float(price)) else None


def fits(step: Any, grant: dict, command_text: str) -> str:
    """"" when this spend step is exactly what the grant covers, else why not."""
    argv = list(getattr(step, "argv", ()) or ())
    if getattr(step, "cls", "") != "spend" or not argv:
        return "not a spend step"
    program = argv[0].replace("\\", "/").lower()
    if program not in _TRUSTED_CURL:
        # `./curl`, `/tmp/x/curl` or a bare `curl` that PATH resolves to `~/bin/curl`
        # is whatever the agent put there, and it can reach any host.
        return "the program is not a system curl named by absolute path (%s)" % argv[0]
    if len(argv) < 2 or argv[1] not in _NO_CONFIG:
        return "curl must start with -q, so no config file adds a target"
    if any(a in ("--location", "--location-trusted") or (
            a.startswith("-") and not a.startswith("--") and "L" in a[1:]) for a in argv[1:]):
        # A redirect would re-send the body wherever the server points it.
        return "the call follows redirects (-L)"
    if not _host_local(grant["host"].rsplit(":", 1)[0]):
        return "the permit's host is not on this machine or the fleet"
    flags = _redirect_flags(str(getattr(step, "raw", "") or ""), argv)
    method, words, rerouted, targets = _curl_walk(argv[1:], flags[1:] if flags else None)
    if method != "post":
        return "not a POST"
    if rerouted or targets:
        return "the call can be rerouted"
    if len(words) != 1:
        return "the call names %d targets, not one" % len(words)
    url = words[0]
    if any(ch in url for ch in "$`{}[]?#\\@") or not url.startswith("http://"):
        return "the URL is not one literal http URL"
    authority, _, path = url[len("http://"):].partition("/")
    if authority.lower() != grant["host"] or "/" + path != "/api/op/%s" % grant["op"]:
        return "the call is not %s on %s" % (grant["op"], grant["host"])
    if (_PROXY_ENV.search(command_text) or _shadowed(command_text, ("curl",))
            or _PATH_SWAP.search(command_text)):
        return "the command can reroute curl"
    price = _body_price(argv[1:])
    if price is None:
        return "the body carries no numeric max_price_per_hour"
    if not 0 < price <= grant["price"]:
        return "max_price_per_hour %s is over the permit's %s" % (price, grant["price"])
    return ""


def _uses(db: sqlite3.Connection, card_id: str) -> int:
    row = db.execute("SELECT COUNT(*) FROM permit_uses_v1 WHERE card_id = ?",
                     (card_id,)).fetchone()
    return int(row[0]) if row else 0


def admit_permit(verdict: Any, payload: dict, principal: str, steps: list, *,
                 store: Any = None, verify: Optional[Callable[..., Any]] = None,
                 owners: Optional[list] = None, ledger: str = "",
                 consume: bool = True) -> admit.Admission:
    """Admit this G12 call under a signed standing permit. Never raises; every
    failure is a refusal that names the last permit tried."""
    try:
        if getattr(verdict, "decision", "") != "needs_owner" or \
                getattr(verdict, "rule_id", "") != RULE:
            return admit.Admission(False, "", "a permit lifts %s only" % RULE)
        if not admit.enabled():
            return admit.Admission(False, "", "admission is off")
        if not steps:
            return admit.Admission(False, "", "no spend step to admit")
        target = admit.ledger_path(ledger)
        if not target.is_file():
            return admit.Admission(False, "", "no permit was ever raised")
        db = _connect(ledger)
        try:
            ids = [str(r[0]) for r in db.execute(
                "SELECT card_id FROM permits_v1 WHERE principal = ? ORDER BY raised_at"
                " DESC LIMIT 20", (principal,)).fetchall()]
        finally:
            db.close()
        if not ids:
            return admit.Admission(False, "", "no permit for %s" % principal)
        st = store if store is not None else admit._default_store()
        who = owners if owners is not None else admit._owners()
        check = verify if verify is not None else admit._default_verify()
        command_text = str((payload.get("tool_input") or {}).get("command") or "")
        now = time.time()
        why, last = "no permit covers this call", ""
        for card_id in ids:
            last = card_id
            card = st.get(card_id)
            if card is None:
                why = "permit %s is gone" % card_id
                continue
            if str(admit._field(card, "status") or "") != "answered" or \
                    str(admit._field(card, "answer") or "") != "approve":
                why = "permit %s is not signed" % card_id
                continue
            grant = terms(card)
            if grant is None or admit._norm(admit.PASSKEY_FACT) not in admit._facts(card):
                why = "permit %s does not state a whole grant" % card_id
                continue
            created = float(admit._field(card, "created_at") or 0)
            if not (now < grant["expires"] <= created + MAX_TTL_S + 60):
                why = "permit %s has expired" % card_id
                continue
            if grant["principal"] != principal:
                why = "permit %s is for %s" % (card_id, grant["principal"])
                continue
            misfit = next((m for m in (fits(s, grant, command_text) for s in steps) if m),
                          "")
            if misfit:
                why = "permit %s: %s" % (card_id, misfit)
                continue
            if not who:
                return admit.Admission(False, card_id, "no owner to verify against")
            try:
                check(card, owners=who)
            except Exception as exc:  # noqa: BLE001 -- any verifier failure refuses
                why = "permit %s: the answer is not signed by the owner (%s)" % (card_id, exc)
                continue
            db = _connect(ledger)
            try:
                db.execute("BEGIN IMMEDIATE")
                used = _uses(db, card_id)
                if used >= grant["uses"]:
                    db.execute("ROLLBACK")
                    why = "permit %s has used all %d" % (card_id, grant["uses"])
                    continue
                if consume:
                    db.execute("INSERT INTO permit_uses_v1(card_id, digest, used_at)"
                               " VALUES (?,?,?)",
                               (card_id, admit.call_digest(payload, principal), now))
                db.execute("COMMIT")
            finally:
                db.close()
            return admit.Admission(True, card_id, "covered by the owner's signed permit %s "
                                   "(use %d of %d)" % (card_id, used + 1, grant["uses"]))
        return admit.Admission(False, last, why)
    except Exception as exc:  # noqa: BLE001 -- a permit must never crash the PDP
        return admit.Admission(False, "", "permit check failed: %s: %s"
                               % (type(exc).__name__, exc))


def status(principal: str = "owner-tty", *, store: Any = None, ledger: str = "") -> list:
    """Every permit raised for this principal, newest first, with its uses."""
    target = admit.ledger_path(ledger)
    if not target.is_file():
        return []
    st = store if store is not None else admit._default_store()
    db = _connect(ledger)
    try:
        rows = db.execute("SELECT card_id FROM permits_v1 WHERE principal = ? ORDER BY"
                          " raised_at DESC LIMIT 20", (principal,)).fetchall()
        out = []
        for (card_id,) in rows:
            card = st.get(card_id)
            grant = terms(card) if card is not None else None
            out.append({"card": card_id,
                        "status": str(admit._field(card, "status") or "gone")
                        if card is not None else "gone",
                        "answer": admit._field(card, "answer") if card is not None else None,
                        "grant": grant, "used": _uses(db, card_id)})
        return out
    finally:
        db.close()


__all__ = ["MAX_TTL_S", "RULE", "admit_permit", "fits", "request", "status", "terms",
           "terms_facts"]
