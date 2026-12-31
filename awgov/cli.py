"""awgov CLI: check one call, run the hook, or replay the transcript corpus.

`replay` is the P1 acceptance check: it reads Claude's transcripts READ-ONLY,
re-evaluates every Bash/PowerShell call as owner-tty and reports how many
READ-class commands a "deny" landed on. That number must be zero — a read that
gets denied is the false positive this whole parser exists to make impossible,
and it is the one metric that fails the run.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from .engine import evaluate
from .fixtures import run as run_fixture
from .parse import EDIT_TOOLS, SHELL_TOOLS, parse
from .policy import load_policy

_SECRET = re.compile(
    r"(?:sk-[A-Za-z0-9_-]{8,}|ghp_[A-Za-z0-9]{8,}|github_pat_[A-Za-z0-9_]{8,}"
    r"|AKIA[0-9A-Z]{12,}|sk-ant-[A-Za-z0-9_-]{8,}|xox[bp]-[A-Za-z0-9-]{8,}"
    r"|(?i:token|password|passwd|secret|api[_-]?key)\s*[=:]\s*\S+)"
)


def mask(text: str) -> str:
    """Blunt secret shapes before a command is printed or counted."""
    return _SECRET.sub("***", text)


def _exit_for(verdict) -> int:
    if verdict.decision == "allow":
        return 0
    if verdict.rule_id == "error":
        return 2
    return 1


def _cmd_check(args) -> int:
    tool = args.tool
    tool_input: dict = {}
    if getattr(args, "input", ""):
        try:
            parsed_in = json.loads(args.input)
        except ValueError as exc:
            print(f"awgov check: invalid --input JSON: {exc}", file=sys.stderr)
            return 2
        if not isinstance(parsed_in, dict):
            print("awgov check: --input must be a JSON object", file=sys.stderr)
            return 2
        tool_input.update(parsed_in)
    if tool in SHELL_TOOLS and (args.command or "command" not in tool_input):
        tool_input["command"] = args.command or ""
    elif tool in EDIT_TOOLS and (args.path or "file_path" not in tool_input):
        tool_input["file_path"] = args.path or ""
    payload = {
        "tool_name": tool,
        "tool_input": tool_input,
        "cwd": args.cwd or os.getcwd(),
        "session_id": "cli",
        "hook_event_name": "PreToolUse",
        "permission_mode": "default",
    }
    verdict = evaluate(payload, principal=args.principal)
    print(json.dumps({
        "decision": verdict.decision,
        "rule_id": verdict.rule_id,
        "reason": verdict.reason,
        "lane": verdict.lane,
        "b_code": verdict.b_code,
        "descriptors": list(verdict.descriptors),
        "obligations": list(verdict.obligations),
        "ms": verdict.ms,
    }, indent=2))
    return _exit_for(verdict)


def _cmd_hook(_args) -> int:
    from .hook import main as hook_main
    return hook_main()


def _timestamp(obj: dict) -> float | None:
    raw = obj.get("timestamp")
    if not isinstance(raw, str):
        return None
    try:
        return datetime.fromisoformat(raw.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def _iter_events(root: Path, cutoff: float):
    for path in sorted(root.rglob("*.jsonl")):
        try:
            if path.stat().st_mtime < cutoff:
                continue
            with path.open("r", encoding="utf-8", errors="replace") as handle:
                for line in handle:
                    line = line.strip()
                    if not line or "tool_use" not in line:
                        # A 5-day corpus is tens of GB; only a line that can carry
                        # a tool_use is worth a JSON parse.
                        continue
                    try:
                        obj = json.loads(line)
                    except ValueError:
                        continue
                    if not isinstance(obj, dict):
                        continue
                    stamp = _timestamp(obj)
                    if stamp is not None and stamp < cutoff:
                        continue
                    yield path, obj
        except OSError:
            continue


def _tool_uses(obj: dict):
    message = obj.get("message")
    content = message.get("content") if isinstance(message, dict) else obj.get("content")
    if not isinstance(content, list):
        return
    for block in content:
        if not isinstance(block, dict) or block.get("type") != "tool_use":
            continue
        name = block.get("name")
        tool_input = block.get("input")
        if isinstance(name, str) and isinstance(tool_input, dict):
            yield name, tool_input


def _fallback_cwd() -> str:
    return os.getcwd()


def _cmd_proposals(args) -> int:
    """What the sanction file should probably say by now."""
    from . import memory_lane
    rows = memory_lane.proposals()
    if not rows:
        print("awgov proposals: none (no descriptor approved %d times without a denial)"
              % memory_lane.MIN_APPROVALS)
        return 0
    for row in rows:
        print(memory_lane.grant_line(row))
        if args.file and memory_lane.file_proposal(row):
            print("  remembered via awm")
    return 0


def _cmd_resolve(args) -> int:
    from . import decide_lane
    try:
        n = decide_lane.resolve_answered()
    finally:
        decide_lane.close()
    print("awgov resolve-answers: %d card(s) settled into the ledger" % n)
    return 0


def _cmd_replay(args) -> int:
    root = Path(os.path.expanduser(args.projects_dir))
    if not root.is_dir():
        print(f"awgov replay: no transcript directory at {root}", file=sys.stderr)
        return 2
    cutoff = datetime.now(timezone.utc).timestamp() - args.days * 86400
    policy = load_policy()
    decisions: Counter = Counter()
    rules: Counter = Counter()
    examples: Counter = Counter()
    latencies: list[float] = []
    read_denied: Counter = Counter()
    total = 0
    fallback = _fallback_cwd()

    for path, obj in _iter_events(root, cutoff):
        session = obj.get("sessionId") or obj.get("session_id") or path.stem
        cwd = obj.get("cwd") if isinstance(obj.get("cwd"), str) else fallback
        for name, tool_input in _tool_uses(obj):
            if name not in SHELL_TOOLS:
                continue
            command = tool_input.get("command")
            if not isinstance(command, str) or not command.strip():
                continue
            total += 1
            payload = {
                "tool_name": name,
                "tool_input": tool_input,
                "cwd": cwd,
                "session_id": session,
                "hook_event_name": "PreToolUse",
                "permission_mode": "default",
            }
            verdict = evaluate(payload, principal="owner-tty", policy=policy)
            decisions[verdict.decision] += 1
            rules[verdict.rule_id] += 1
            latencies.append(verdict.ms)
            if verdict.decision == "allow":
                continue
            try:
                classes = parse(payload, config=policy.data).classes
            except Exception:  # noqa: BLE001 — a parse failure is already the deny we report
                classes = ()
            if classes and all(cls in ("read", "fleet.read") for cls in classes):
                read_denied[mask(command)[:120]] += 1
            examples[(verdict.rule_id, mask(command)[:120])] += 1

    latencies.sort()
    p99 = latencies[max(0, int(round(0.99 * (len(latencies) - 1))))] if latencies else 0.0
    print(f"awgov replay: last {args.days} day(s), {total} Bash/PowerShell calls")
    print("decisions: " + ", ".join(f"{k}={v}" for k, v in sorted(decisions.items())))
    print("by rule: " + (", ".join(f"{k}={v}" for k, v in sorted(rules.items())) or "-"))
    print(f"read-class denies: {sum(read_denied.values())}   (target 0)")
    print(f"p99 evaluate: {p99:.3f} ms")
    if examples:
        print("top deny examples:")
        for (rule, text), count in examples.most_common(20):
            print(f"  [{rule} x{count}] {text}")
    if read_denied:
        print("READ-CLASS DENIES (must be fixed):", file=sys.stderr)
        for text, count in read_denied.most_common(20):
            print(f"  x{count} {text}", file=sys.stderr)
        return 1
    return 0


def _self_test() -> int:
    failures = run_fixture()
    total = 0
    for case, verdict in failures:
        total += 1
        label = case.get("command") or case.get("path") or case.get("tool")
        want = case.get("decision", "deny")
        want_rule = case.get("rule") or ""
        print(f"FAIL want={want}/{want_rule or '*'} got={verdict.decision}/{verdict.rule_id} "
              f"({verdict.reason}) :: {label}")
    if total:
        print(f"awgov --self-test: {total} failing case(s)")
        return 1
    print("awgov --self-test: all incident and sanctioned cases pass")
    return 0


def _cmd_permit_request(args: argparse.Namespace) -> int:
    from . import permit
    try:
        card_id = permit.request(args.op, args.host, args.principal, args.max_price,
                                 args.uses, int(args.hours * 3600), purpose=args.purpose,
                                 session_id=args.session)
    except ValueError as exc:
        print("refused: %s" % exc)
        return 1
    print(card_id)
    return 0


def _cmd_permit_status(args: argparse.Namespace) -> int:
    from . import permit
    for row in permit.status(args.principal):
        print(json.dumps(row, sort_keys=True))
    return 0


def main(argv: list[str] | None = None) -> int:
    args_list = list(sys.argv[1:] if argv is None else argv)
    parser = argparse.ArgumentParser(prog="awgov", description="The platform PDP for tool calls.")
    parser.add_argument("--self-test", action="store_true",
                        help="run the built-in incident and sanctioned fixture")
    sub = parser.add_subparsers(dest="command")

    check = sub.add_parser("check", help="evaluate one tool call")
    check.add_argument("--tool", default="Bash")
    check.add_argument("--command", default="")
    check.add_argument("--path", default="")
    check.add_argument("--input", default="", help="JSON object for tool_input")
    check.add_argument("--principal", default="owner-tty")
    check.add_argument("--cwd", default="")
    check.set_defaults(func=_cmd_check)

    hook = sub.add_parser("hook", help="stdin PreToolUse entry point (always exit 0)")
    hook.set_defaults(func=_cmd_hook)

    replay = sub.add_parser("replay", help="re-evaluate the transcript corpus, read-only")
    replay.add_argument("--days", type=int, default=5)
    replay.add_argument("--projects-dir",
                        default=str(Path.home() / ".claude" / "projects"))
    replay.set_defaults(func=_cmd_replay)

    proposals = sub.add_parser(
        "proposals", help="grants the owner keeps approving (awm memory lane)")
    proposals.add_argument("--file", action="store_true",
                           help="remember each proposal through `awm remember`")
    proposals.set_defaults(func=_cmd_proposals)

    resolve = sub.add_parser(
        "resolve-answers", help="settle the awdecide ledger from answered cards")
    resolve.set_defaults(func=_cmd_resolve)

    perm = sub.add_parser("permit", help="standing spend permits the owner signs once")
    perm_sub = perm.add_subparsers(dest="permit_command")
    ask = perm_sub.add_parser("request", help="raise a permit card for the owner to sign")
    ask.add_argument("--op", default="burst_up")
    ask.add_argument("--host", default="127.0.0.1:8200")
    ask.add_argument("--principal", default="owner-tty")
    ask.add_argument("--max-price", type=float, default=1.6, help="USD per hour, per call")
    ask.add_argument("--uses", type=int, default=3)
    ask.add_argument("--hours", type=float, default=24.0)
    ask.add_argument("--purpose", default="renders")
    ask.add_argument("--session", default="",
                     help="the session the signed answer is delivered to (default: "
                          "AITHER_SESSION_ID or CLAUDE_SESSION_ID)")
    ask.set_defaults(func=_cmd_permit_request)
    show = perm_sub.add_parser("status", help="permits raised for a principal, with uses")
    show.add_argument("--principal", default="owner-tty")
    show.set_defaults(func=_cmd_permit_status)

    args = parser.parse_args(args_list)
    if args.self_test:
        return _self_test()
    if not getattr(args, "func", None):
        parser.print_help()
        return 2
    return args.func(args)
