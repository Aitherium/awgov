"""The two lanes that turn one answer into a rule: awdecide (calibration) and
awm (memory). Both are audit-only -- neither may change a verdict."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class _V:
    decision: str = "needs_owner"
    rule_id: str = "G11"
    reason: str = "publishing outside an owned repo is B2"
    lane: str = ""
    b_code: str = "B2"
    descriptors: tuple = ("publish:npm",)


def test_memory_proposes_after_three_approvals_and_never_after_a_denial(tmp_path,
                                                                      monkeypatch):
    from awgov import memory_lane
    monkeypatch.setenv("AWGOV_HOME", str(tmp_path))
    for _ in range(3):
        memory_lane.remember_answer("net:send:discord", "G5", True)
    memory_lane.remember_answer("publish:npm", "G11", True)
    memory_lane.remember_answer("publish:npm", "G11", False)
    got = {row["descriptor"]: row for row in memory_lane.proposals()}
    assert got["net:send:discord"]["approved"] == 3
    assert "publish:npm" not in got          # one denial disqualifies the proposal
    assert "3 approvals" in memory_lane.grant_line(got["net:send:discord"])


def test_decide_lane_records_and_resolves_a_card_answer(tmp_path, monkeypatch):
    from awgov import decide_lane
    monkeypatch.setenv("AWGOV_HOME", str(tmp_path))
    monkeypatch.setenv("AWGOV_DECIDE", "1")
    try:
        row = decide_lane.record(_V(), {"tool_name": "Bash"}, "owner-tty",
                                 card_id="d-test")
        assert row
        settled = decide_lane.resolve_answered(ask=lambda card: "deny")
        assert settled == 1                  # owner denied too: the PDP was right
        assert decide_lane.resolve_answered(ask=lambda card: "deny") == 0
        report = decide_lane.reliability() or {}
        assert "brier" in str(report).lower()
    finally:
        decide_lane.close()


def test_decide_lane_is_inert_when_disabled(tmp_path, monkeypatch):
    from awgov import decide_lane
    monkeypatch.setenv("AWGOV_HOME", str(tmp_path))
    monkeypatch.delenv("AWGOV_DECIDE", raising=False)
    assert decide_lane.record(_V(), {"tool_name": "Bash"}, "owner-tty") is None
