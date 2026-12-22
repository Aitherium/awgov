"""A needs-owner card must be decidable from the lock screen: who asked, what it
runs, where it lands and why the rule fired -- never a bare rule id."""

from __future__ import annotations

import sys
from dataclasses import dataclass
from pathlib import Path

PACKAGES = Path(__file__).resolve().parents[2]
for _root in (PACKAGES / "awbac", PACKAGES / "awask", PACKAGES / "awgov"):
    if _root.is_dir() and str(_root) not in sys.path:
        sys.path.insert(0, str(_root))


@dataclass(frozen=True)
class _V:
    decision: str = "needs_owner"
    rule_id: str = "G11"
    reason: str = "publishing outside an owned repo is B2"
    lane: str = ""
    b_code: str = "B2"
    descriptors: tuple = ("publish:release",)


_PAYLOAD = {
    "tool_name": "Bash",
    "session_id": "1a2b3c4d-5e6f-7a8b-9c0d-112233445566",
    "cwd": "/work/repo",
    "tool_input": {"command": "gh release create v1 --repo someone/elsewhere "
                              "GH_TOKEN=ghp_abcdefghijklmnop"},
}


def test_card_names_actor_action_target_and_why(tmp_path, monkeypatch):
    from awgov.ask_lane import card_text
    monkeypatch.setenv("AITHER_FOCUS_DIR", str(tmp_path))
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / (_PAYLOAD["session_id"] + ".json")).write_text(
        '{"first_ask": "ship the release notes"}', encoding="utf-8")
    t = card_text(_V(), _PAYLOAD, "agent:lyra")
    push = t["title"] + " " + t["summary"]
    assert "Lyra" in t["title"]
    assert "someone/elsewhere" in t["title"]
    assert "G11" in t["title"]
    assert "gh release create" in t["summary"]
    assert "do not own" in t["summary"]
    assert "Approve" in t["summary"] and "Deny" in t["summary"]
    assert "ghp_abcdefghijklmnop" not in push + t["detail"]
    for field in ("who: Lyra (session 1a2b3c4d)", "session goal: ship the release notes",
                  "target: someone/elsewhere", "approve:", "deny:"):
        assert field in t["detail"]
    assert not t["title"].startswith("B2 needs you")


def test_card_is_raised_with_the_rich_text(tmp_path, monkeypatch):
    from awgov import ask_lane
    monkeypatch.setenv("AITHER_FOCUS_DIR", str(tmp_path))
    card_id = ask_lane.raise_card(_V(), _PAYLOAD, "agent:lyra", store_path=str(tmp_path / "d"))
    assert card_id
    card = ask_lane._store(str(tmp_path / "d")).get(card_id)
    assert "Lyra" in card.title and "someone/elsewhere" in card.title
    assert any(f.startswith("who ") for f in card.facts)
    assert any(f.startswith("target ") for f in card.facts)


def test_owner_terminal_and_fallback_target():
    from awgov.ask_lane import card_text
    t = card_text(_V(descriptors=("publish:npm",)),
                  {"tool_name": "Bash", "tool_input": {"command": "npm publish"}},
                  "owner-tty")
    assert t["title"].startswith("Owner terminal wants to publish to publish:npm")


def test_an_approval_card_carries_a_deadline_so_a_moot_card_closes_itself(tmp_path, monkeypatch):
    # 2026-11-23: card d-hysk sat open three days after the release it asked about
    # had shipped -- no session, no deadline, so nothing ever retired it.
    import time

    from awgov import ask_lane
    monkeypatch.setenv("AITHER_FOCUS_DIR", str(tmp_path))
    monkeypatch.setenv("AWGOV_CARD_TTL_S", "600")
    before = time.time()
    card_id = ask_lane.raise_card(_V(), _PAYLOAD, "agent:lyra", store_path=str(tmp_path / "d"))
    card = ask_lane._store(str(tmp_path / "d")).get(card_id)
    assert card.deadline is not None
    assert before + 590 <= card.deadline <= time.time() + 610
    assert card.default_key == "deny"          # what the deadline applies


def test_the_card_names_its_session_so_the_answer_reaches_it(tmp_path, monkeypatch):
    # 2026-11-24: card d-ysde named no session, so the owner's approval wrote no steer
    # file, and the agent that had to re-run the call learned of it only by polling.
    from awgov import ask_lane
    monkeypatch.setenv("AITHER_FOCUS_DIR", str(tmp_path))
    monkeypatch.setenv("AITHER_STEER_DIR", str(tmp_path / "steer"))
    payload = dict(_PAYLOAD, transcript_path="/work/t.jsonl")
    card_id = ask_lane.raise_card(_V(), payload, "agent:lyra", store_path=str(tmp_path / "d"))
    store = ask_lane._store(str(tmp_path / "d"))
    card = store.get(card_id)
    assert card.source.session_id == _PAYLOAD["session_id"]
    assert (card.source.cwd, card.source.transcript) == ("/work/repo", "/work/t.jsonl")
    assert "Lyra" in card.source.agent
    store.answer(card_id, "deny", via="test")
    box = tmp_path / "steer" / _PAYLOAD["session_id"]
    answers = [p for p in box.iterdir() if card_id in p.read_text(encoding="utf-8")]
    assert answers, "the answer never reached the session that raised the card"


def test_a_permit_card_names_the_session_that_asked(tmp_path, monkeypatch):
    from awgov import ask_lane, permit
    monkeypatch.setenv("AITHER_FOCUS_DIR", str(tmp_path))
    monkeypatch.setenv("AITHER_STEER_DIR", str(tmp_path / "steer"))
    monkeypatch.delenv("AITHER_SESSION_ID", raising=False)
    monkeypatch.setenv("CLAUDE_SESSION_ID", "9f8e7d6c-5b4a-3928-1706-f5e4d3c2b1a0")
    store = ask_lane._store(str(tmp_path / "d"))
    ledger = str(tmp_path / "permits.sqlite")
    asked = permit.request(store=store, ledger=ledger)
    assert store.get(asked).source.session_id == "9f8e7d6c-5b4a-3928-1706-f5e4d3c2b1a0"
    named = permit.request(store=store, ledger=ledger, session_id=_PAYLOAD["session_id"])
    assert store.get(named).source.session_id == _PAYLOAD["session_id"]


def test_a_bad_ttl_falls_back_to_the_default():
    from awgov import ask_lane
    assert ask_lane.card_ttl_seconds({"AWGOV_CARD_TTL_S": "nope"}) == ask_lane.CARD_TTL_S
    assert ask_lane.card_ttl_seconds({"AWGOV_CARD_TTL_S": "-5"}) == ask_lane.CARD_TTL_S
    assert ask_lane.card_ttl_seconds({}) == ask_lane.CARD_TTL_S


def test_g5_dynamic_code_card_names_the_offending_step_not_step_zero():
    # 2026-11-30: chained commands rendered "wants to send outside the fleet to
    # exec:python from C:\work\repo (G5)" because describe_target fell back to
    # verdict.descriptors[0] (step 0) and jammed it into the external-send verb.
    from awgov.ask_lane import card_text
    from awgov.engine import evaluate

    payload = {
        "tool_name": "Bash",
        "session_id": "1a2b3c4d-5e6f-7a8b-9c0d-112233445566",
        "cwd": r"C:\work\repo",
        "tool_input": {"command": 'python status.py; bash -c "$X"'},
    }
    verdict = evaluate(payload, principal="owner-tty")
    assert verdict.decision == "needs_owner" and verdict.rule_id == "G5"
    t = card_text(verdict, payload, "owner-tty")
    assert "exec:python" not in t["title"]
    assert "send outside the fleet to" not in t["title"]
    assert "run unverified code" in t["title"]
    assert 'bash -c "$X"' in t["title"]
    assert "destination cannot be verified" in t["summary"]


def test_g5_inline_send_without_literal_url_names_offending_step_not_step_zero():
    from awgov.ask_lane import card_text
    from awgov.engine import evaluate

    payload = {
        "tool_name": "Bash",
        "cwd": r"C:\work\repo",
        "tool_input": {"command": 'df -h; python -c "import requests; requests.post(U, json={})"'},
    }
    verdict = evaluate(payload, principal="owner-tty")
    assert verdict.decision == "needs_owner" and verdict.rule_id == "G5"
    t = card_text(verdict, payload, "owner-tty")
    assert "read:df" not in t["title"]
    assert "send from inline code" in t["title"]
    assert "requests.post" in t["title"]
