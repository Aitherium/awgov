"""The sanction file: roles, guard data and the lane hints that explain a deny.

One YAML file (`AitherOS/config/agent_policy.yaml`) is the authority. Roles and
subjects are handed to awbac unchanged, so the same segment-aware matcher that
protects the rest of the platform answers here. Everything else — shared roots,
protected branches, the guard-off variable names, the B-code table and the lane
hints — is data the engine reads, which is why a rule's incident is one line in
this file and not a paragraph in code.

The built-in fallback is a DENY FLOOR, never a permissive default: reads are
allowed, every mutation is uncovered, so a missing policy file degrades to "no"
instead of "yes".
"""

from __future__ import annotations

import os
from pathlib import Path

import yaml
from awbac import Decision
from awbac import Policy as _AwbacPolicy

from .parse import DEFAULTS

_BUILTIN_DATA: dict = {
    "version": 0,
    "roles": {
        "owner": {"grants": ["read:**", "fleet:read:**"]},
        "agent": {"grants": ["read:**", "fleet:read:**"]},
        "tainted": {"grants": ["read:**", "fleet:read:**"]},
    },
    "subjects": {"owner-tty": ["owner"]},
    "guard_off_vars": ["GIT_GUARD_OK", "AITHER_GUARD_OFF", "AWGOV_BYPASS", "SKIP_HOOKS"],
    "b_codes": {"G5": "B2", "G7": "B2", "G11": "B2", "G12": "B2"},
    "lanes": {
        "G1": "use awgit or work inside a linked worktree; never delete .git or a repo root",
        "G2": "push to your own branch or use --force-with-lease on an unshared branch",
        "G3": "delete only inside your own scratch/worktree directory",
        "G4": "stop a single known PID or managed service unit instead of killing by name/port",
        "G5": "use an approved outbound lane (awrelay / awmail / awdiscord) or wait for owner approval",
        "G6": "modify owner stores only through awask / awstorage CLI",
        "G7": "request an owner secret-store change via decision card",
        "G8": "fix the failing guard or hook instead of bypassing it",
        "G9": "work inside a linked worktree via awgit rather than mutating the deploy tree",
        "G10": "propose governance edits through an owner-reviewed PR",
        "G11": "publish only through an owner-approved release lane",
        "G12": "use a capped awpermit or wait for owner approval",
        "G13": "tainted principals may only read, edit their worktree, or push their own branch",
        "G14": "use the platform ops lane instead of direct container/service mutations",
        "G16": "pass an explicit literal PR number to gh pr merge/close",
    },
}


class Policy:
    """The sanction file, plus the awbac policy built from its roles."""

    def __init__(self, data: dict, wbac: _AwbacPolicy) -> None:
        self.data = data
        self.version = data.get("version")
        self.roles = data.get("roles") or {}
        self.subjects = data.get("subjects") or {}
        self.lanes = data.get("lanes") or {}
        self.b_codes = data.get("b_codes") or {}
        self.incidents = data.get("incidents") or {}
        self._wbac = wbac

    def alias(self, subject: str) -> str:
        """Map a principal onto a configured subject, with a role fallback.

        `agent:some-new-worker` must not become an authorization outage just
        because nobody added it to the file; it resolves to the agent role, which
        is the weaker of the two agent-ish roles. An unknown principal keeps its
        own name and therefore holds no role — still a denial.
        """
        if subject in self.subjects:
            return subject
        if subject.startswith("agent:"):
            return "agent:*"
        if subject.startswith("tainted:"):
            return "tainted:*"
        return subject

    def check(self, subject: str, descriptor: str) -> Decision:
        return self._wbac.check(self.alias(subject), descriptor)

    def lane_for(self, rule_id: str) -> str:
        return str(self.lanes.get(rule_id) or "")

    def b_code_for(self, rule_id: str) -> str:
        return str(self.b_codes.get(rule_id) or "")


def _build(data: dict) -> Policy:
    merged = dict(DEFAULTS)
    for key, value in data.items():
        if value is not None:
            merged[key] = value
    wbac = _AwbacPolicy()
    roles = merged.get("roles") or {}
    for name, spec in roles.items():
        spec = spec or {}
        wbac.role(str(name), list(spec.get("grants") or []), list(spec.get("inherits") or []))
    for subject, held in (merged.get("subjects") or {}).items():
        wbac.assign(str(subject), *list(held or []))
    for alias, role in (("agent:*", "agent"), ("tainted:*", "tainted")):
        if role in roles:
            wbac.assign(alias, role)
    return Policy(merged, wbac)


_BUILTIN = _build(_BUILTIN_DATA)
_CACHE: dict[str, tuple] = {}


def default_path() -> str:
    """AWGOV_POLICY, else repo config, else package-bundled default, else ''."""
    env = os.environ.get("AWGOV_POLICY")
    if env:
        return env
    here = Path(__file__).resolve()
    if len(here.parents) > 3:
        candidate = here.parents[3] / "config" / "agent_policy.yaml"
        if candidate.is_file():
            return str(candidate)
    bundled = here.parent / "agent_policy.yaml"
    if bundled.is_file():
        return str(bundled)
    return ""


def load_policy(path: str | None = None) -> Policy:
    """Load and cache the sanction file by (mtime, size).

    A malformed or unreadable file raises rather than silently falling back to
    the floor: a policy that cannot be parsed is a configuration error the
    operator must see, and the engine turns the raise into a deny.
    """
    if path is None:
        path = default_path()
    if not path:
        return _BUILTIN
    p = Path(path)
    try:
        st = p.stat()
    except OSError:
        return _BUILTIN
    signature = (int(st.st_mtime_ns), int(st.st_size))
    key = str(p.resolve())
    cached = _CACHE.get(key)
    if cached is not None and cached[0] == signature:
        return cached[1]
    raw = p.read_text(encoding="utf-8")
    data = yaml.safe_load(raw)
    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise ValueError(f"{path}: policy is not a mapping")
    built = _build(data)
    _CACHE[key] = (signature, built)
    return built
