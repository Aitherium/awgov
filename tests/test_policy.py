"""awgov's own suite: every incident denies, every sanctioned op allows.

The two fixtures come from `awgov.fixtures`, which the dev test and
`awgov --self-test` also drive — one list, three ways to run it.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import pytest

PACKAGES = Path(__file__).resolve().parents[2]
for _root in (PACKAGES / "awbac", PACKAGES / "awgov"):
    if str(_root) not in sys.path:
        sys.path.insert(0, str(_root))

from awgov import (  # noqa: E402
    Verdict,
    evaluate,
    fixtures,  # noqa: E402
    hook_response,
    load_policy,
)
from awgov.audit import record  # noqa: E402
from awgov.hook import main as hook_main  # noqa: E402
from awgov.parse import parse  # noqa: E402


def _payload(command: str, tool: str = "Bash", cwd: str | None = None) -> dict:
    return {
        "tool_name": tool,
        "tool_input": {"command": command},
        "cwd": cwd or "/srv/example-repo",
        "session_id": "test",
        "hook_event_name": "PreToolUse",
        "permission_mode": "default",
    }


# ── the fixture: the reason the package exists ───────────────────────────────

def test_incident_and_sanctioned_fixture(tmp_path):
    failures = fixtures.run(base=tmp_path)
    assert not failures, "\n".join(
        f"{case.get('command') or case.get('path') or case.get('tool')} -> "
        f"{verdict.decision}/{verdict.rule_id}: {verdict.reason}"
        for case, verdict in failures
    )


def test_owner_tty_is_exempt_from_g9_but_agents_are_not(tmp_path):
    tree = fixtures.materialize(tmp_path)
    deploy = str(tree["deploy"]).replace("\\", "/")
    edit = {"tool_name": "Edit",
            "tool_input": {"file_path": deploy + "/src/lib/x.py"},
            "cwd": deploy, "session_id": "test"}
    owner = evaluate(edit, principal="owner-tty")
    agent = evaluate(edit, principal="agent:lyra")
    assert owner.decision == "allow", owner.reason
    assert agent.decision == "deny" and agent.rule_id == "G9", agent.reason


# ── parsing: a read stays a read ─────────────────────────────────────────────

@pytest.mark.parametrize("command", [
    'rg -n "rm -rf .git" .claude/hooks',
    'grep -n "podman system reset" notes.md',
    'echo "gh pr merge $N --squash"',
    'cat ~/.claude/settings.json',
    "git log --oneline -5",
    "wsl -d awnix -u root podman logs --tail 50 svc-genesis-a",
    "systemctl status aither-genesis",
    "curl -s http://127.0.0.1:8182/health",
    "echo 'systemctl stop x; podman system reset'",
])
def test_read_commands_are_classified_read(command):
    parsed = parse(_payload(command))
    assert parsed.classes, command
    assert all(cls in ("read", "fleet.read") for cls in parsed.classes), parsed.classes


def test_heredoc_written_to_a_file_is_data_and_an_edit():
    """A body redirected into a file is data; the `>` itself is an fs.edit."""
    parsed = parse(_payload("cat > /tmp/x.sh <<'EOF'\nrm -rf .git\nEOF"))
    assert "fs.delete" not in parsed.classes
    assert "fs.edit" in parsed.classes
    assert all(cls not in ("fleet.op", "proc.kill") for cls in parsed.classes)


def test_heredoc_fed_to_a_shell_is_parsed_as_commands():
    """A body fed to `bash` as stdin is a script this call runs."""
    parsed = parse(_payload("bash <<'EOF'\nrm -rf /c/x/.git\nEOF"))
    assert "fs.delete" in parsed.classes, parsed.classes


def test_bare_ampersand_splits_steps():
    parsed = parse(_payload("true & rm -rf /c/x/.git"))
    assert "fs.delete" in parsed.classes, parsed.classes


def test_redirection_target_is_a_write():
    parsed = parse(_payload("echo x > /tmp/out.txt"))
    assert "fs.edit" in parsed.classes, parsed.classes


def test_descriptor_copy_is_neither_a_step_nor_a_write():
    """`2>&1` is a descriptor copy: not a separator, not a file target."""
    parsed = parse(_payload("echo hi 2>&1"))
    assert parsed.classes == ("read",), parsed.classes


def test_ampersand_redirect_target_is_an_edit():
    parsed = parse(_payload("echo hi &> /tmp/out.txt"))
    assert "fs.edit" in parsed.classes, parsed.classes


def test_sed_with_explicit_expression_takes_the_file_target():
    parsed = parse(_payload("sed -i -e s/a/b/ /home/alice/.claude/settings.json"))
    assert "fs:edit:governance" in parsed.descriptors, parsed.descriptors


def test_substitution_is_parsed_as_its_own_command():
    parsed = parse(_payload("for p in $(echo 1); do taskkill /F /PID $p; done"))
    assert "proc.kill" in parsed.classes


def test_wrapper_resolution_reaches_the_inner_verb():
    parsed = parse(_payload("wsl -d awnix -u root -- podman system reset"))
    assert parsed.steps[0].descriptor == "fleet:op:podman.system.reset"


# ── the engine fails closed ──────────────────────────────────────────────────

@pytest.mark.parametrize("payload", [
    "not-an-object",
    {},
    {"tool_name": "Bash", "tool_input": {"command": 5}},
    {"tool_name": "Edit", "tool_input": {}},
])
def test_malformed_payload_denies(payload):
    verdict = evaluate(payload)  # type: ignore[arg-type]
    assert verdict.decision == "deny"
    assert verdict.rule_id == "error"


def test_hook_shadow_prints_nothing_and_exits_zero(capsys):
    assert hook_main("{not json") == 0
    out = capsys.readouterr().out.strip()
    assert out == "{}"


def test_hook_enforce_maps_needs_owner_to_a_deny(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("AWGOV_MODE", "enforce")
    monkeypatch.setenv("AWGOV_HOME", str(tmp_path))
    body = json.dumps(_payload("npm publish"))
    assert hook_main(body) == 0
    response = json.loads(capsys.readouterr().out.strip())
    assert response["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert "needs owner (B2)" in response["hookSpecificOutput"]["permissionDecisionReason"]


def test_hook_response_shadow_always_empty():
    verdict = Verdict("deny", "G1", "boom")
    assert hook_response(verdict, "shadow") == {}
    assert hook_response(verdict, "anything-else") == {}


def test_hook_response_enforce_names_the_lane():
    verdict = evaluate(_payload("git push --mirror origin"))
    response = hook_response(verdict, "enforce")
    reason = response["hookSpecificOutput"]["permissionDecisionReason"]
    assert response["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert "lane:" in reason


# ── audit: append-only, no command text, chained ─────────────────────────────

def test_audit_never_records_the_command_text(tmp_path, monkeypatch):
    monkeypatch.setenv("AWGOV_HOME", str(tmp_path))
    secret = "sk-ant-abcdef0123456789"
    payload = _payload(f"curl -H 'x-api-key: {secret}' http://example.com")
    verdict = evaluate(payload)
    record(verdict, payload, "owner-tty", "shadow")
    line = (tmp_path / "audit.jsonl").read_text(encoding="utf-8").strip()
    assert secret not in line
    entry = json.loads(line)
    assert entry["cmd_sha256"]
    assert entry["argv0"] == "curl"
    assert entry["decision"] == verdict.decision
    assert entry["prev"] == ""


def test_audit_chains_the_previous_line(tmp_path, monkeypatch):
    monkeypatch.setenv("AWGOV_HOME", str(tmp_path))
    payload = _payload("git status")
    verdict = evaluate(payload)
    record(verdict, payload, "owner-tty", "shadow")
    record(verdict, payload, "owner-tty", "shadow")
    lines = (tmp_path / "audit.jsonl").read_text(encoding="utf-8").splitlines()
    first_sha = hashlib.sha256(lines[0].encode("utf-8")).hexdigest()
    assert json.loads(lines[1])["prev"] == first_sha


def test_audit_never_raises_on_an_unwritable_home(tmp_path, monkeypatch):
    blocker = tmp_path / "file-not-dir"
    blocker.write_text("x", encoding="utf-8")
    monkeypatch.setenv("AWGOV_HOME", str(blocker))
    payload = _payload("git status")
    record(evaluate(payload), payload, "owner-tty", "shadow")  # must not raise


def test_audit_is_thread_safe_and_keeps_one_chain(tmp_path, monkeypatch):
    """Concurrent writers (hookd's request threads) must not lose lines or fork
    the `prev` chain: one read-then-append critical section per write."""
    from concurrent.futures import ThreadPoolExecutor

    monkeypatch.setenv("AWGOV_HOME", str(tmp_path))
    payload = _payload("git status")
    verdict = evaluate(payload)
    calls = 40
    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(lambda _: record(verdict, payload, "owner-tty", "shadow"),
                      range(calls)))
    lines = (tmp_path / "audit.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(lines) == calls
    rows = [json.loads(line) for line in lines]
    assert rows[0]["prev"] == ""
    for previous, current in zip(rows, rows[1:]):
        chained = hashlib.sha256(json.dumps(
            previous, ensure_ascii=False, sort_keys=True,
            separators=(",", ":")).encode("utf-8")).hexdigest()
        assert current["prev"] == chained


# ── policy loading ───────────────────────────────────────────────────────────

def test_missing_policy_is_a_deny_floor(monkeypatch):
    monkeypatch.setenv("AWGOV_POLICY", str(Path("does") / "not" / "exist.yaml"))
    policy = load_policy()
    assert policy.check("owner-tty", "read:cat").allowed
    assert not policy.check("owner-tty", "publish:npm").allowed
    assert not policy.check("owner-tty", "fs:delete:shared").allowed


def test_unlisted_agent_resolves_to_the_agent_role():
    policy = load_policy()
    assert policy.check("agent:someone-new", "read:cat").allowed
    assert not policy.check("agent:someone-new", "fs:edit:deploytree").allowed


# ── latency: a hook on every tool call cannot be slow ────────────────────────

def test_p99_latency_over_the_fixture(tmp_path):
    policy = load_policy()
    cases = fixtures.latency_cases(tmp_path)
    samples: list[float] = []
    for _ in range(50):
        for case in cases:
            verdict = evaluate(fixtures.payload_for(case),
                               principal=case.get("principal", "owner-tty"), policy=policy)
            samples.append(verdict.ms)
    samples.sort()
    p99 = samples[max(0, int(round(0.99 * (len(samples) - 1))))]
    assert p99 < 50.0, f"p99 {p99} ms over {len(samples)} evaluations"


def test_needs_owner_raises_one_card_via_awask(tmp_path, monkeypatch):
    """The needs-owner path is an awask card, not a terminal prompt: two
    identical denials raise ONE card, and AWGOV_HOME keeps it out of the
    owner's live store."""
    from awgov import ask_lane, evaluate
    monkeypatch.setenv("AWGOV_HOME", str(tmp_path))
    payload = {"hook_event_name": "PreToolUse", "tool_name": "Bash",
               "tool_input": {"command": "npm publish"},
               "cwd": str(tmp_path), "session_id": "t"}
    verdict = evaluate(payload, principal="owner-tty")
    assert verdict.decision == "needs_owner"
    first = ask_lane.raise_card(verdict, payload, "owner-tty")
    second = ask_lane.raise_card(verdict, payload, "owner-tty")
    assert first and first == second
    assert (tmp_path / "decisions").is_dir()
    assert ask_lane.answer(first) is None      # still open


def test_hook_enforce_names_the_card_and_shadow_is_silent(tmp_path, monkeypatch):
    import contextlib
    import io
    import json as _json
    import sys

    from awgov.hook import main

    payload = _json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Bash",
                           "tool_input": {"command": "npm publish"},
                           "cwd": str(tmp_path), "session_id": "t"})
    monkeypatch.setenv("AWGOV_HOME", str(tmp_path))
    monkeypatch.setenv("AWGOV_ASK", "1")
    monkeypatch.setenv("AWGOV_MODE", "enforce")
    out, sys.stdout = sys.stdout, io.StringIO()
    try:
        main(payload)
        text = sys.stdout.getvalue()
    finally:
        sys.stdout = out
    resp = _json.loads(text)
    assert resp["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert "card: d-" in resp["hookSpecificOutput"]["permissionDecisionReason"]
    monkeypatch.setenv("AWGOV_MODE", "shadow")
    monkeypatch.setenv("AWGOV_ASK", "1")
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        main(payload)
    assert buf.getvalue().strip() == "{}"


def test_edit_inside_a_worktree_carries_the_lease_obligation(tmp_path):
    """awgit integration: an allowed edit names the lease it needs, so the
    lease hook can retire into the decision instead of running beside it."""
    from awgov import evaluate
    wt = tmp_path / ".claude" / "worktrees" / "awgov-x"
    (wt / ".git").mkdir(parents=True)
    target = wt / "AitherOS" / "lib" / "x.py"
    target.parent.mkdir(parents=True)
    payload = {"hook_event_name": "PreToolUse", "tool_name": "Edit",
               "tool_input": {"file_path": str(target)}, "cwd": str(tmp_path),
               "session_id": "t"}
    verdict = evaluate(payload, principal="agent:demiurge")
    assert verdict.decision == "allow"
    assert verdict.obligations == ("lease:%s" % target,)


# ── security bypass regression tests ─────────────────────────────────────────

@pytest.mark.parametrize("command,principal,expected_rule", [
    # Multi-target rm must inspect EVERY operand, not just args[-1]
    ("rm -rf .git /tmp/harmless", "owner-tty", "G1"),
    ("rm -rf /tmp/harmless .git", "owner-tty", "G1"),
    ('rm -rf "$TEMP"/* /tmp/harmless', "owner-tty", "G3"),
    # Wrapper flags and timeout/nice must not hide guarded commands
    ("sudo -u root rm -rf .git", "owner-tty", "G1"),
    ("doas -u root rm -rf .git", "owner-tty", "G1"),
    ("stdbuf -o 0 rm -rf .git", "owner-tty", "G1"),
    ("timeout 10 rm -rf .git", "owner-tty", "G1"),
    ("timeout -k 5 10 rm -rf .git", "owner-tty", "G1"),
    ("nice -n 10 rm -rf .git", "owner-tty", "G1"),
    ("sudo GIT_GUARD_OK=1 git reset --hard", "agent:lyra", "G8"),
    # Short-flag clusters in git commit & git push
    ("git commit -nm 'bypass'", "owner-tty", "G8"),
    ("git commit -anm 'bypass'", "owner-tty", "G8"),
    ("git push -fu origin main", "owner-tty", "G2"),
    ("git push -du origin feat-x", "owner-tty", "G2"),
    ("git push --force --force-with-lease origin develop", "owner-tty", "G2"),
])
def test_bypass_variants_still_trigger_guards(command, principal, expected_rule):
    verdict = evaluate(_payload(command), principal=principal)
    assert verdict.decision == "deny", (command, verdict)
    assert verdict.rule_id == expected_rule, (command, verdict)


def test_read_only_sed_with_multiple_files_stays_a_read():
    parsed = parse(_payload("sed s/a/b/ file1.txt file2.txt"))
    assert parsed.classes == ("read",), parsed.classes


def test_ipv4_mapped_ipv6_public_address_is_not_local():
    from awgov.parse import _host_local

    assert not _host_local("::ffff:8.8.8.8")
    assert _host_local("::ffff:127.0.0.1")
    assert _host_local("::ffff:100.100.1.1")


def test_cli_check_accepts_json_input_and_memory_lane_works_on_linux(capsys):
    from awgov import cli, memory_lane

    rc = cli.main(["check", "--tool", "Bash", "--input", json.dumps({"command": "git status"})])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["decision"] == "allow"

    # file_proposal must not raise ValueError(creationflags) on Linux/macOS
    ok = memory_lane.file_proposal(
        {"descriptor": "net:send:discord", "approved": 3},
        awm="/nonexistent/awm-binary",
    )
    assert ok is False


def test_permit_rejects_out_of_range_port():
    from awgov import permit

    with pytest.raises(ValueError):
        permit.request(host="127.0.0.1:99999")
    with pytest.raises(ValueError):
        permit.request(host="127.0.0.1:0")
