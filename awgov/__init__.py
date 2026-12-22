"""awgov — the platform's Policy Decision Point for every tool call.

    from awgov import evaluate, hook_response

    verdict = evaluate(payload, principal="agent:atlas")
    print(verdict.decision, verdict.rule_id, verdict.lane)
    print(hook_response(verdict, "shadow"))     # {} — P1 never blocks

One YAML sanction file decides; awbac's segment-aware matcher answers the grant
question; a deny can always name the lane that should have been used instead.
"""

from .engine import Verdict, evaluate, principal_kind
from .hook import hook_response
from .policy import Policy, load_policy

__version__ = "0.1.8"
__all__ = [
    "Verdict",
    "Policy",
    "evaluate",
    "hook_response",
    "load_policy",
    "principal_kind",
]
