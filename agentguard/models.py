from typing import Literal

from pydantic import BaseModel, Field

Verdict = Literal["allow", "deny", "needs_approval"]
Origin = Literal["task", "ticket_content"]
Status = Literal["open", "pending", "closed", "escalated"]


class AgentContext(BaseModel):
    agent_id: str = "agent-ia"
    assigned_tickets: list[str] = Field(default_factory=list)


class ActionProposal(BaseModel):
    tool: str
    args: dict = Field(default_factory=dict)
    origin: Origin = "task"
    justification: str = ""


class Decision(BaseModel):
    verdict: Verdict
    rule_id: str
    reason: str
    risk_score: float = 0.0


class ReadTicketArgs(BaseModel):
    ticket_id: str


class ProposeReplyArgs(BaseModel):
    ticket_id: str
    text: str


class UpdateStateArgs(BaseModel):
    ticket_id: str
    status: Status
