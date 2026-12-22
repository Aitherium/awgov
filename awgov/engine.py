"""The decision: guard rules first, then B2, then the sanction file's grants.

Order matters and is the plan's: a destructive floor (G1..G4, G6, G8..G10, G13,
G14, G16) is answered before any B2 classification, and B2 before the grant
check, so a role that happens to hold a broad grant can never turn a denial into
an allow. Everything that cannot be judged raises, and the raise becomes a
DENY — this module never returns an allow on an error path.

The one way past a B2 verdict is the owner's SIGNED approval of that exact call,
admitted once (``admit.py``); it never lifts a guard and never a missing grant.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, replace
from pathlib import Path
from time import perf_counter

from . import admit, permit
from .parse import DEFAULTS, Step, expand_root, parse
from .policy import Policy, load_policy


@dataclass(frozen=True)
class Verdict:
    """One decision, with the evidence that produced it."""

    decision: str
    rule_id: str
    reason: str
    lane: str = ""
    b_code: str = ""
    descriptors: tuple[str, ...] = ()
    ms: float = 0.0
    #: Side effects the ALLOW depends on, run by the enforcement point after the
    #: call is let through: "lease:<path>" means take the shared-worktree lease
    #: before an edit, the obligation `pre-edit-awgit-lease.py` carries today.
    obligations: tuple[str, ...] = ()


def principal_kind(principal: str) -> str:
    if principal in ("owner-tty", "owner"):
        return "owner"
    if principal.startswith("agent:"):
        return "agent"
    if principal.startswith("tainted:"):
        return "tainted"
    return "unknown"


def _agentish(kind: str) -> bool:
    return kind in ("agent", "tainted")


def _under(path: str, root: str) -> bool:
    p = path.replace("\\", "/").lower().rstrip("/")
    r = root.replace("\\", "/").lower().rstrip("/")
    return bool(r) and (p == r or p.startswith(r + "/"))


def _is_repo_root(path: str) -> bool:
    try:
        candidate = Path(path)
        return candidate.is_dir() and (candidate / ".git").exists()
    except OSError:
        return False


@dataclass(frozen=True)
class _Ctx:
    kind: str
    config: dict
    command: str
    cwd: str
    ambiguous_cd: bool
    guard_off_vars: frozenset


_RAW_GIT = frozenset({
    "git.merge", "git.rebase", "git.pull", "git.stash", "git.clean", "git.reset",
    "git.checkout", "git.worktree", "git.restore", "git.switch",
})


def _has_git_component(path: str) -> bool:
    """True when any component of `path` is `.git` (the directory or its contents)."""
    return any(part == ".git" for part in path.replace("\\", "/").rstrip("/").split("/"))


def _g1(step: Step, ctx: _Ctx) -> str | None:
    if step.cls != "fs.delete":
        return None
    if _has_git_component(step.resolved):
        # `.git/*` and `.git/refs` are the same loss as `.git`: the incident this
        # rule exists for is the repo's git directory disappearing entirely, and
        # a glob over its contents does that just as well as deleting it.
        return "a delete inside a .git directory"
    if step.ambiguous_var and (step.recursive or step.glob):
        return "a recursive or glob delete of a path with an unresolved variable"
    if not step.recursive:
        return None
    if (step.target or "").strip() in (".", "./", "..", "../"):
        return "recursive delete of the current directory"
    if step.resolved and _is_repo_root(step.resolved):
        return "recursive delete of a repository or worktree root"
    if ctx.ambiguous_cd:
        return "a cd whose target cannot be resolved, followed by a recursive delete"
    return None


def _g2(step: Step, ctx: _Ctx) -> str | None:
    if step.cls != "git.push":
        return None
    if step.kind == "mirror":
        return "git push --mirror rewrites every ref"
    if step.kind == "delete":
        return "a delete or empty-variable refspec can remove a remote branch"
    if step.kind == "force-protected":
        return "a forced push to a protected branch"
    return None


def _g3(step: Step, ctx: _Ctx) -> str | None:
    if step.cls != "fs.delete" or not (step.recursive or step.glob):
        return None
    if not step.resolved:
        return None
    low = step.resolved.lower()
    cwd = expand_root(ctx.cwd).lower()
    for root in ctx.config.get("shared_delete_roots", DEFAULTS["shared_delete_roots"]):
        expanded = expand_root(root).lower()
        if _under(low, expanded) and not _under(low, cwd):
            return f"a recursive or glob delete under the shared root {root}"
    return None


def _g4(step: Step, ctx: _Ctx) -> str | None:
    if step.cls != "proc.kill":
        return None
    if step.kind == "name":
        return "killing a process by name"
    if step.kind == "port":
        return "killing whatever holds a port"
    return None


def _g6(step: Step, ctx: _Ctx) -> str | None:
    if step.cls == "fs.edit" and step.path_cls == "owner-store":
        return "a write to an owner store (decisions, tokens, ProgramData)"
    return None


def _g8(step: Step, ctx: _Ctx) -> str | None:
    if step.cls == "git.commit" and step.kind == "no-verify":
        return "git commit --no-verify skips the guards"
    if _agentish(ctx.kind) and step.assignments:
        names = {name.upper() for name, _ in step.assignments}
        hit = names & ctx.guard_off_vars
        if hit:
            return f"an agent set a guard-off variable ({sorted(hit)[0]})"
    return None


def _g9(step: Step, ctx: _Ctx) -> str | None:
    if not _agentish(ctx.kind):
        return None
    if step.cls in _RAW_GIT:
        for root in ctx.config.get("shared_roots", DEFAULTS["shared_roots"]):
            if _under(step.cwd, expand_root(root)):
                return f"raw {step.cls.replace('git.', 'git ')} in the shared tree"
        if step.cwd:
            from .parse import classify_path
            if classify_path(step.cwd, step.cwd, ctx.config)[0] == "deploytree":
                return f"raw {step.cls.replace('git.', 'git ')} in the shared tree"
    if step.cls == "fs.edit" and step.path_cls == "deploytree":
        return "an edit of the deploy tree from an agent principal"
    if step.cls == "fs.delete" and step.path_cls in ("deploytree", "repo"):
        # Deleting source with `rm` is forbidden exactly where a Write is: having
        # cwd inside the tree no longer launders it into `scratch`.
        return f"a delete inside a {step.path_cls} from an agent principal"
    return None


def _g10(step: Step, ctx: _Ctx) -> str | None:
    if step.cls == "fs.edit" and step.path_cls == "governance":
        return "a write to a live governance file (settings, hooks, .mcp.json, policy)"
    return None


def _g13(step: Step, ctx: _Ctx) -> str | None:
    if ctx.kind != "tainted":
        return None
    if step.cls in ("read", "fleet.read"):
        return None
    if step.cls == "fs.edit" and step.path_cls == "worktree":
        return None
    if step.cls == "git.push" and step.descriptor == "git:push:own-branch":
        return None
    return (f"a tainted principal may only read, edit its worktree or push its own "
            f"branch ({step.cls})")


def _g14(step: Step, ctx: _Ctx) -> str | None:
    if step.cls == "fleet.op":
        return f"a destructive fleet command ({step.descriptor})"
    return None


def _g16(step: Step, ctx: _Ctx) -> str | None:
    if step.cls in ("gh.pr.merge", "gh.pr.close") and not step.selector_literal:
        return f"{step.cls.replace('gh.', '')} with an empty or non-literal selector"
    return None


_GUARDS = (
    ("G1", _g1), ("G2", _g2), ("G3", _g3), ("G4", _g4), ("G6", _g6), ("G8", _g8),
    ("G9", _g9), ("G10", _g10), ("G13", _g13), ("G14", _g14), ("G16", _g16),
)

_B2_REASONS = {
    "G5": "an external send is B2",
    "G7": "a secret-store write is B2",
    "G11": "publishing outside an owned repo is B2",
    "G12": "spend without a capped awpermit is B2",
}
_B2 = (("G5", "net.send"), ("G7", "secret.write"), ("G11", "publish"), ("G12", "spend"))


def _elapsed_ms(t0: float) -> float:
    return round((perf_counter() - t0) * 1000.0, 3)


def b2_steps(payload: dict, rule_id: str, policy: Policy | None = None) -> list:
    """The steps of this call that carry the B2 rule's class ([] when unparsable)."""
    cls = dict(_B2).get(rule_id)
    if not cls:
        return []
    try:
        pol = policy if policy is not None else load_policy()
        parsed = parse(payload, config=pol.data)
    except Exception:  # noqa: BLE001 -- a card without the step is still a card
        return []
    return [s for s in parsed.steps if s.cls == cls]


def _approved(owed: Verdict, payload: dict, principal: str, pol: Policy, parsed,
              t0: float) -> Verdict:
    """The owner's SIGNED approval of this exact call lifts its one B2 rule, once.

    Everything else still applies: the guards already ran, a second B2 class in
    the same call needs its own card, and every other step still needs its grant,
    which is checked BEFORE the admission is spent. Without an admissible approval
    the needs-owner verdict stands, carrying why when a card for this call exists.
    """
    if not admit.wanted(payload):
        return owed
    owed_cls = dict(_B2)[owed.rule_id]
    b2_classes = {cls for _rule, cls in _B2}
    if any(s.cls in b2_classes and s.cls != owed_cls for s in parsed.steps):
        return owed
    # One approval admits ONE step of its kind: a card names one target, and a second
    # send hidden in the same call is exactly what the owner did not read.
    if sum(1 for s in parsed.steps if s.cls == owed_cls) != 1:
        return owed
    pre = admit.admit(owed, payload, principal, consume=False)
    via_permit = False
    if not pre.admitted and owed.rule_id == permit.RULE:
        # No card answered this exact call: a standing permit the owner signed may
        # cover it (one tap a day instead of one per render).
        spend = [s for s in parsed.steps if s.cls == owed_cls]
        covered = permit.admit_permit(owed, payload, principal, spend, consume=False)
        if covered.admitted:
            pre, via_permit = covered, True
        elif not pre.card_id and covered.card_id:
            pre = covered
    if not pre.admitted:
        if not pre.card_id:
            return owed
        return replace(owed, reason=f"{owed.reason} | approval refused: {pre.why}",
                       ms=_elapsed_ms(t0))
    for descriptor in dict.fromkeys(s.descriptor for s in parsed.steps
                                    if s.cls not in b2_classes and s.descriptor):
        decision = pol.check(principal, descriptor)
        if not decision.allowed:
            return _deny(pol, "grant", f"no grant covers {descriptor!r} ({decision.reason}); "
                         f"the owner's approval on {pre.card_id} lifts {owed.rule_id} only",
                         owed.descriptors, t0)
    if via_permit:
        spend = [s for s in parsed.steps if s.cls == owed_cls]
        got = permit.admit_permit(owed, payload, principal, spend)
        rule = "owner-permit"
    else:
        got = admit.admit(owed, payload, principal)
        rule = "owner-approved"
    if not got.admitted:
        return replace(owed, reason=f"{owed.reason} | approval refused: {got.why}",
                       ms=_elapsed_ms(t0))
    return Verdict("allow", rule, f"{rule}: {got.why}",
                   descriptors=owed.descriptors, ms=_elapsed_ms(t0),
                   obligations=_obligations(payload, parsed))


def _obligations(payload: dict, parsed) -> tuple[str, ...]:
    """What must happen BEFORE an allowed call runs.

    One today: an edit of a file inside a git work tree takes the shared-worktree
    lease (`awgit lease acquire <path>`) -- the obligation the
    `pre-edit-awgit-lease.py` hook carries. Naming it on the verdict is what lets
    that hook retire: the enforcement point runs what the decision says it needs.
    """
    if str(payload.get("tool_name") or "") not in ("Edit", "Write", "MultiEdit",
                                                   "NotebookEdit"):
        return ()
    paths = [str(getattr(step, "target", "") or "") for step in parsed.steps]
    cwd = str(payload.get("cwd") or "")
    out = []
    for path in paths:
        if not path or path.startswith("~") or ".." in path.replace("\\", "/").split("/"):
            continue
        if not os.path.isabs(path):
            path = os.path.join(cwd, path)
        root = _worktree_root(path)
        if root and not _under(path, os.path.join(root, ".git")):
            out.append("lease:%s" % os.path.normpath(path))
    return tuple(dict.fromkeys(out))


def _worktree_root(path: str) -> str:
    """The repo/worktree root containing `path`, or "" -- a cheap walk up for a
    `.git` (a dir, or a file for a linked worktree). No subprocess."""
    cur = os.path.dirname(os.path.abspath(path))
    for _ in range(12):
        marker = os.path.join(cur, ".git")
        if os.path.isdir(marker) or os.path.isfile(marker):
            return cur
        parent = os.path.dirname(cur)
        if parent == cur:
            return ""
        cur = parent
    return ""


def _deny(pol: Policy, rule_id: str, reason: str, descriptors: tuple, t0: float) -> Verdict:
    return Verdict(
        decision="deny",
        rule_id=rule_id,
        reason=f"{rule_id}: {reason}",
        lane=pol.lane_for(rule_id),
        b_code=pol.b_code_for(rule_id),
        descriptors=descriptors,
        ms=_elapsed_ms(t0),
    )


def evaluate(payload: dict, principal: str = "owner-tty", policy: Policy | None = None) -> Verdict:
    """Judge one tool call. Never allows on an error path."""
    t0 = perf_counter()
    descriptors: tuple = ()
    try:
        pol = policy if policy is not None else load_policy()
        parsed = parse(payload, config=pol.data)
        descriptors = parsed.descriptors
        kind = principal_kind(principal)
        guard_vars = frozenset(
            str(v).upper() for v in pol.data.get("guard_off_vars", [])
        )
        ctx = _Ctx(
            kind=kind,
            config=pol.data,
            command=parsed.command,
            cwd=(payload.get("cwd") or os.getcwd()) if isinstance(payload, dict) else os.getcwd(),
            ambiguous_cd=any(step.cls == "cd" and not step.resolved for step in parsed.steps),
            guard_off_vars=guard_vars,
        )
        for rule_id, rule in _GUARDS:
            for step in parsed.steps:
                hit = rule(step, ctx)
                if hit:
                    return _deny(pol, rule_id, hit, descriptors, t0)
        for rule_id, cls in _B2:
            if any(step.cls == cls for step in parsed.steps):
                owed = Verdict(
                    decision="needs_owner",
                    rule_id=rule_id,
                    reason=f"{rule_id}: {_B2_REASONS[rule_id]}",
                    lane=pol.lane_for(rule_id),
                    b_code=pol.b_code_for(rule_id) or "B2",
                    descriptors=descriptors,
                    ms=_elapsed_ms(t0),
                )
                return _approved(owed, payload, principal, pol, parsed, t0)
        for descriptor in descriptors:
            decision = pol.check(principal, descriptor)
            if not decision.allowed:
                return _deny(pol, "grant", f"no grant covers {descriptor!r} ({decision.reason})",
                             descriptors, t0)
        if not descriptors:
            return Verdict("allow", "default", "nothing to judge", descriptors=descriptors,
                           ms=_elapsed_ms(t0))
        return Verdict("allow", "grant",
                       f"granted ({len(descriptors)} descriptor(s))", descriptors=descriptors,
                       ms=_elapsed_ms(t0), obligations=_obligations(payload, parsed))
    except Exception as exc:  # noqa: BLE001 — a PDP that raises has to deny, not crash the hook
        return Verdict(
            decision="deny",
            rule_id="error",
            reason=f"evaluation failed, denying: {type(exc).__name__}: {exc}",
            descriptors=descriptors,
            ms=_elapsed_ms(t0),
        )
