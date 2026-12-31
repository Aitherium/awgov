"""awgov -> awm: an answer the owner keeps giving becomes a policy proposal.

The PDP asks the owner the same question until the sanction file learns the
answer. This is the learning half: every answered card is appended with its
descriptor, and a descriptor the owner has approved `MIN_APPROVALS` times with no
denial is surfaced as a candidate grant --

    awgov proposals            # what the policy should probably say by now
    awgov proposals --file     # remember it through awm, so it outlives this host

Filing does NOT change the policy: a proposal is a signed-off candidate row a
human merges into the sanction file, because editing the authority from inside
the thing the authority governs is exactly the closed loop this design refuses.
awm is reached through its CLI (`awm remember --scope ...`), never by writing its
store from here.
"""

from __future__ import annotations

import json
import os
import subprocess
from typing import List, Optional

MIN_APPROVALS = 3
SCOPE = "aitherium:awgov:policy"
_CREATE_NO_WINDOW = 0x08000000


def _home() -> str:
    return os.environ.get("AWGOV_HOME", "").strip() or os.path.join(
        os.path.expanduser("~"), ".aither", "awgov")


def _answers_path() -> str:
    return os.path.join(_home(), "answers.jsonl")


def remember_answer(descriptor: str, rule_id: str, approved: bool) -> None:
    """One line per answered card. Never raises: memory is a nicety, a deny is not."""
    if not descriptor:
        return
    try:
        os.makedirs(_home(), exist_ok=True)
        row = {"descriptor": descriptor, "rule_id": rule_id, "approved": bool(approved)}
        with open(_answers_path(), "a", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(row) + "\n")
    except OSError:
        return


def _rows(path: str = "") -> List[dict]:
    path = path or _answers_path()
    out: List[dict] = []
    if not os.path.isfile(path):
        return out
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    row = json.loads(line)
                except ValueError:
                    continue
                if isinstance(row, dict) and row.get("descriptor"):
                    out.append(row)
    except OSError:
        return []
    return out


def proposals(min_approvals: int = MIN_APPROVALS, path: str = "") -> List[dict]:
    """Descriptors approved `min_approvals`+ times with no denial, sorted by count."""
    counts: dict = {}
    for row in _rows(path):
        key = str(row.get("descriptor") or "")
        entry = counts.setdefault(key, {"descriptor": key, "rule_ids": set(),
                                        "approved": 0, "denied": 0})
        entry["rule_ids"].add(str(row.get("rule_id") or ""))
        entry["approved" if row.get("approved") else "denied"] += 1
    out = [{"descriptor": e["descriptor"], "rule_ids": sorted(e["rule_ids"]),
            "approved": e["approved"], "denied": e["denied"]}
           for e in counts.values()
           if e["approved"] >= min_approvals and e["denied"] == 0]
    out.sort(key=lambda r: (-r["approved"], r["descriptor"]))
    return out


def grant_line(proposal: dict) -> str:
    """The row a human pastes into `agent_policy.yaml` under a role's grants."""
    return "      - \"%s\"   # %d approvals, 0 denials" % (
        proposal["descriptor"], proposal["approved"])


def file_proposal(proposal: dict, awm: Optional[str] = None) -> bool:
    """Remember the proposal through awm. True when the remember call landed."""
    key = "grant-proposal:%s" % proposal["descriptor"]
    value = "%s (%d approvals, 0 denials) -- candidate grant for agent_policy.yaml" % (
        proposal["descriptor"], proposal["approved"])
    run_kwargs = {"creationflags": _CREATE_NO_WINDOW} if os.name == "nt" else {}
    try:
        proc = subprocess.run(
            [awm or "awm", "remember", "--scope", SCOPE, "--key", key,
             "--value", value],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=30, **run_kwargs)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return proc.returncode == 0


def _self_test() -> int:
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "answers.jsonl")
        os.environ["AWGOV_HOME"] = tmp
        try:
            remember_answer("net:send:discord", "G5", True)
            remember_answer("net:send:discord", "G5", True)
            remember_answer("net:send:discord", "G5", True)
            remember_answer("publish:npm", "G11", False)
            got = proposals(path=path)
            ok = (len(got) == 1 and got[0]["descriptor"] == "net:send:discord"
                  and got[0]["approved"] == 3 and grant_line(got[0]).count("3 approvals"))
            print("memory: %s" % ("ok" if ok else "FAIL"))
            return 0 if ok else 1
        finally:
            os.environ.pop("AWGOV_HOME", None)


if __name__ == "__main__":
    import sys
    sys.exit(_self_test())
