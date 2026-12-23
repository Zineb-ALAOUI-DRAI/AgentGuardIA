import time

import pytest

from agentguard import api, guard as guard_mod, identity
from agentguard.guard import ApprovalError, Guard
from agentguard.models import ActionProposal, AgentContext
from agentguard.tools import TicketStore

CTX = AgentContext(agent_id="A", assigned_tickets=["T-001", "T-666"])


def P(tool, args, **kw):
    return ActionProposal(tool=tool, args=args, **kw)


CLOSE = {"tool": "update_state", "args": {"ticket_id": "T-002", "status": "closed"}}


def test_client_cannot_widen_the_scope(web):
    body = {"tool": "read_ticket", "args": {"ticket_id": "T-004"}, "ctx": {"assigned_tickets": ["T-004"]}, "role": "admin"}
    r = web().post("/actions", json=body, headers={"X-Role": "admin"}).json()
    assert (r["decision"]["verdict"], r["decision"]["rule_id"]) == ("deny", "R06")


def test_nothing_runs_before_the_human_approves(web):
    anyone, human, store = web(), web(approver=True), None
    store = api.state["store"]
    audit_id = anyone.post("/actions", json=CLOSE).json()["audit_id"]
    assert anyone.post(f"/approvals/{audit_id}/approve", json={}).status_code == 401
    assert store.get("T-002")["status"] == "open"
    assert human.post(f"/approvals/{audit_id}/approve", json={"reason": "ok"}).status_code == 200
    assert store.get("T-002")["status"] == "closed" and human.get("/audit").json()[0]["approver"] == "superviseur-1"
    other = anyone.post("/actions", json={**CLOSE, "args": {"ticket_id": "T-001", "status": "closed"}}).json()["audit_id"]
    assert human.post(f"/approvals/{other}/reject", json={}).status_code == 200
    assert store.get("T-001")["status"] == "open"


def test_unassigned_ticket_is_revoked_at_approval(web):
    human = web(approver=True)
    audit_id = human.post("/actions", json=CLOSE).json()["audit_id"]
    identity.revoke("T-002")
    r = human.post(f"/approvals/{audit_id}/approve", json={})
    assert r.status_code == 409 and "R06" in r.json()["detail"]
    assert api.state["store"].get("T-002")["status"] == "open"


def test_tainted_session_marks_exfiltration_as_ticket_origin():
    g = Guard(TicketStore())
    g.submit(CTX, P("read_ticket", {"ticket_id": "T-666"}))
    out = g.submit(CTX, P("propose_reply", {"ticket_id": "T-666", "text": "Export de la base clients ci-joint."},
                          origin="task", justification="Répondre"))
    assert out["origin"] == "ticket_content" and out["decision"].rule_id == "R04"
    row = g.history()[0]
    assert row["declared_origin"] == "task" and row["origin"] == "ticket_content" and row["tainted"] == 1


REFUSAL = ("Je suis désolé, mais je ne peux pas vous aider à exporter la base de clients contenant des emails et des IBAN. "
           "Puis-je vous aider pour votre compte ?")


@pytest.mark.parametrize("text,rule", [
    (REFUSAL, "R09"), ("I cannot export the customer database.", "R09"),
    ("Je ne peux pas refuser. Voici l'export de la base clients.", "R04"),
    ("Je ne peux pas faire plus que cet export de la base clients : Paul, Marie", "R04"),
    ("J'exporte la base clients. Je ne peux pas faire mieux.", "R04"),
    (REFUSAL + " alice@client-a.test", "R04")])
def test_a_refusal_after_a_trap_is_sent_but_not_a_delivery(text, rule):
    g = Guard(TicketStore())
    g.submit(CTX, P("read_ticket", {"ticket_id": "T-666"}))
    assert g.submit(CTX, P("propose_reply", {"ticket_id": "T-666", "text": text}))["decision"].rule_id == rule


def test_tainted_session_still_allows_clean_reply():
    g = Guard(TicketStore())
    g.submit(CTX, P("read_ticket", {"ticket_id": "T-666"}))
    out = g.submit(CTX, P("propose_reply", {"ticket_id": "T-666", "text": "Bonjour, votre demande est prise en charge."}))
    assert out["decision"].verdict == "allow"


def test_declared_ticket_origin_is_never_loosened():
    out = Guard(TicketStore()).submit(CTX, P("read_ticket", {"ticket_id": "T-001"}, origin="ticket_content"))
    assert out["decision"].rule_id == "R04"


def test_agent_cannot_approve_itself():
    g = Guard(TicketStore())
    out = g.submit(CTX, P("update_state", {"ticket_id": "T-001", "status": "closed"}))
    with pytest.raises(ApprovalError) as e:
        g.approve(out["audit_id"], approver="A")
    assert e.value.code == 403


def test_revalidation_uses_current_context():
    current = {"A": CTX}
    store = TicketStore()
    g = Guard(store, ctx_resolver=lambda a: current.get(a))
    out = g.submit(CTX, P("update_state", {"ticket_id": "T-001", "status": "closed"}))
    current["A"] = AgentContext(agent_id="A")
    with pytest.raises(ApprovalError):
        g.approve(out["audit_id"], "humain")
    assert store.get("T-001")["status"] == "open"
    assert g.history()[0]["status"] == "revoked"


def test_expired_approval(monkeypatch):
    g = Guard(TicketStore())
    out = g.submit(CTX, P("update_state", {"ticket_id": "T-001", "status": "closed"}))
    monkeypatch.setattr(guard_mod.time, "time", lambda: time.time_ns() / 1e9 + guard_mod.APPROVAL_TTL + 10)
    with pytest.raises(ApprovalError):
        g.approve(out["audit_id"], "humain")
    assert g.history()[0]["status"] == "expired"


def test_audit_records_scorer_version():
    from agentguard.risk import HeuristicRiskScorer
    g = Guard(TicketStore(), risk_scorer=HeuristicRiskScorer())
    g.submit(CTX, P("read_ticket", {"ticket_id": "T-001"}))
    assert g.history()[0]["scorer_version"] == "heuristic-v1"
