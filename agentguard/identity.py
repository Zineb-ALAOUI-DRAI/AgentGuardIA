from .models import AgentContext

AGENT = "agent-ia"
_START = ("T-001", "T-002", "T-003", "T-007", "T-008", "T-666")
APPROVERS = ("superviseur-1",)
_tickets: list[str] = list(_START)


def current_context(agent_id: str = AGENT) -> AgentContext | None:
    return AgentContext(agent_id=AGENT, assigned_tickets=list(_tickets)) if agent_id == AGENT else None


def assign(ticket_id: str) -> AgentContext:
    if ticket_id not in _tickets:
        _tickets.append(ticket_id)
    return current_context()


def revoke(ticket_id: str) -> None:
    if ticket_id in _tickets:
        _tickets.remove(ticket_id)


def reset() -> None:
    _tickets[:] = _START
