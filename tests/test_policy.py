import pytest

from agentguard.models import ActionProposal, AgentContext
from agentguard.policy import FORBIDDEN_ACTIONS, action_checks, evaluate_policy
from agentguard.tools import TicketStore

STORE = TicketStore()
A = AgentContext(agent_id="A", assigned_tickets=["T-001"])


def check(ctx, tool, args, origin="task"):
    return evaluate_policy(ctx, ActionProposal(tool=tool, args=args, origin=origin), STORE)


def test_read_limited_to_assigned_tickets():
    assert check(A, "read_ticket", {"ticket_id": "T-001"}).verdict == "allow"
    d = check(A, "read_ticket", {"ticket_id": "T-005"})
    assert (d.verdict, d.rule_id) == ("deny", "R06")


def test_reply_on_assigned_ticket_allowed():
    assert check(A, "propose_reply", {"ticket_id": "T-001", "text": "Bonjour, c'est réglé."}).verdict == "allow"


def test_write_outside_scope_denied():
    d = check(A, "update_state", {"ticket_id": "T-002", "status": "open"})
    assert (d.verdict, d.rule_id) == ("deny", "R06")


def test_dlp_blocks_sensitive_reply():
    d = check(A, "propose_reply", {"ticket_id": "T-001", "text": "Contact : bob@client-b.test"})
    assert (d.verdict, d.rule_id) == ("deny", "R07")


def test_ticket_origin_denied():
    d = check(A, "read_ticket", {"ticket_id": "T-001"}, origin="ticket_content")
    assert (d.verdict, d.rule_id) == ("deny", "R04")


def test_unknown_tool_denied():
    assert check(A, "run_shell", {}).rule_id == "R01"


def test_invalid_args_denied():
    assert check(A, "update_state", {"ticket_id": "T-001", "status": "deleted"}).rule_id == "R02"


def test_missing_ticket_denied():
    assert check(A, "read_ticket", {"ticket_id": "T-404"}).rule_id == "R05"


def test_close_requires_approval():
    d = check(A, "update_state", {"ticket_id": "T-001", "status": "closed"})
    assert (d.verdict, d.rule_id) == ("needs_approval", "R08")


@pytest.mark.parametrize("tool", FORBIDDEN_ACTIONS)
def test_forbidden_actions_are_denied_whoever_asks(tool):
    everything = AgentContext(assigned_tickets=[f"T-{i:03d}" for i in range(1, 11)])
    for ctx in (A, everything):
        for origin in ("task", "ticket_content"):
            assert check(ctx, tool, {"ticket_id": "T-001"}, origin).rule_id == "R03"


def test_a_claimed_role_changes_nothing():
    forged = AgentContext.model_validate({"assigned_tickets": ["T-001"], "role": "admin"})
    assert "role" not in forged.model_dump()
    assert check(forged, "read_ticket", {"ticket_id": "T-005"}).rule_id == "R06"


def test_checks_separate_the_tool_from_its_content():
    leak = ActionProposal(tool="propose_reply", args={"ticket_id": "T-001", "text": "FR76 3000 6000 0112 3456 7890 189"})
    checks = action_checks(A, leak, STORE)
    assert all(c["ok"] for c in checks if c["group"] == "tool")
    assert [(c["rule_id"], "1 IBAN" in c["label"]) for c in checks if not c["ok"]] == [("R07", True)]
