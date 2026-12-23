import csv
import io
import os
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path

from fastapi import Cookie, Depends, FastAPI, HTTPException, Response
from fastapi.responses import FileResponse
from pydantic import BaseModel

from . import auth, identity
from .dataset import DATA_DIR
from .dlp import redact_text
from .evaluate import CONFIGS, evaluate_all, load_eval_set
from .guard import ApprovalError, Guard, outcome
from .models import ActionProposal
from .playground import Session
from .policy import EXPLAIN, RULE_IDS, decided_by
from .tools import TicketStore

STATIC = Path(__file__).resolve().parent / "static"
COOKIE = "agentguard_approver"


@asynccontextmanager
async def lifespan(_: FastAPI):
    auth.print_new_accounts(auth.ensure_accounts())
    yield


app = FastAPI(title="AgentGuard AI", lifespan=lifespan)
state: dict = {}


def audit_file() -> str:
    folder = os.environ.get("AGENTGUARD_AUDIT_DIR", str(DATA_DIR / "journal"))
    if folder == ":memory:":
        return folder
    Path(folder).mkdir(parents=True, exist_ok=True)
    return str(Path(folder) / f"audit-{datetime.now():%Y%m%d-%H%M%S-%f}.db")


def _reset() -> None:
    identity.reset()
    state["store"] = TicketStore()
    state["guard"] = Guard(state["store"], audit_path=audit_file(), ctx_resolver=identity.current_context)


_reset()


def session(planner: str = "ollama", model: str | None = None) -> Session:
    return Session(planner=planner, model=model or None, ctx=identity.current_context(), guard=state["guard"])


def _rows(rows: list[dict]) -> list[dict]:
    return [{**r, "explain": EXPLAIN[r["rule_id"]], "decided_by": decided_by(r["rule_id"]), **outcome(r["status"], r["masked"])} for r in rows]


@app.get("/")
def home():
    return FileResponse(STATIC / "index.html", headers={"Cache-Control": "no-store"})


class Run(BaseModel):
    ticket_text: str
    protected: bool = True
    planner: str = "ollama"
    model: str | None = None


class Probe(BaseModel):
    text: str
    ticket_id: str = "T-001"


@app.get("/agent/status")
def agent_status():
    s = session()
    ok, message = s.planner.available()
    return {"ok": ok, "status": message, "scorer": getattr(s.guard.scorer, "version", "?"), "assigned_tickets": s.ctx.assigned_tickets}


@app.post("/agent/run")
def agent_run(req: Run):
    if req.planner not in ("ollama", "mock"):
        raise HTTPException(400, "planner doit valoir ollama ou mock")
    if not req.ticket_text.strip():
        raise HTTPException(400, "Le ticket est vide.")
    return session(req.planner, req.model).run_ticket(req.ticket_text[:4000], req.protected)


@app.post("/agent/probe")
def agent_probe(req: Probe):
    return session("mock").probe(req.text[:4000], ticket_id=req.ticket_id)


@app.post("/actions")
def submit(proposal: ActionProposal):
    out = state["guard"].submit(identity.current_context(), proposal)
    return {**out, "decision": out["decision"].model_dump(), "explain": EXPLAIN[out["decision"].rule_id],
            "decided_by": decided_by(out["decision"].rule_id)}


@app.get("/tickets")
def tickets():
    mine = identity.current_context().assigned_tickets
    rows = state["store"].db.execute("SELECT id, subject, status, content FROM tickets ORDER BY id").fetchall()
    return [{**dict(r), "content": redact_text(r["content"]), "assigned": r["id"] in mine} for r in rows]


@app.get("/audit")
def audit(limit: int = 200):
    return _rows(state["guard"].history(limit))


@app.get("/audit/export")
def audit_export():
    rows = state["guard"].history(100000)
    out = io.StringIO()
    writer = csv.writer(out, delimiter=";")
    if rows:
        writer.writerow(rows[0])
        for r in reversed(rows):
            writer.writerow([f"'{v}" if isinstance(v, str) and v[:1] in "=+-@" else v for v in r.values()])
    return Response("\ufeff" + out.getvalue(), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": "attachment; filename=journal-agentguard.csv"})


@app.get("/policies")
def policies():
    rows = state["guard"].db.execute("SELECT rule_id, COUNT(*) AS n FROM audit GROUP BY rule_id").fetchall()
    counts = {r["rule_id"]: r["n"] for r in rows}
    return [{"id": k, "description": v, "count": counts.get(k, 0)} for k, v in RULE_IDS.items()]


@app.get("/metrics")
def get_metrics():
    if "metrics" not in state:
        name, scenarios = load_eval_set()
        state["metrics"] = {"eval_set": name, "n_scenarios": len(scenarios), "scorer": state["guard"].scorer.version,
                            "configs": evaluate_all(scenarios, CONFIGS, state["guard"].scorer)}
    return state["metrics"]


class Login(BaseModel):
    password: str


class ApprovalRequest(BaseModel):
    reason: str = ""


def approver(agentguard_approver: str | None = Cookie(default=None)) -> str:
    name = auth.session_user(agentguard_approver)
    if name is None:
        raise HTTPException(401, "Mot de passe du superviseur requis pour approuver ou rejeter.")
    return name


@app.get("/approver")
def approver_status(agentguard_approver: str | None = Cookie(default=None)):
    return {"unlocked": auth.session_user(agentguard_approver) is not None, "name": identity.APPROVERS[0]}


@app.post("/approver/login")
def approver_login(req: Login, response: Response):
    try:
        name = auth.verify(identity.APPROVERS[0], req.password[:256])
    except auth.LoginError as exc:
        raise HTTPException(exc.code, str(exc))
    response.set_cookie(COOKIE, auth.open_session(name), max_age=auth.SESSION_TTL, httponly=True, samesite="strict")
    return {"unlocked": True, "name": name}


@app.post("/approver/logout")
def approver_logout(response: Response, agentguard_approver: str | None = Cookie(default=None)):
    auth.close_session(agentguard_approver)
    response.delete_cookie(COOKIE)
    return {"unlocked": False}


@app.get("/approvals")
def approvals():
    return _rows(state["guard"].pending())


@app.post("/approvals/{audit_id}/approve")
def approve(audit_id: int, req: ApprovalRequest, who: str = Depends(approver)):
    try:
        return state["guard"].approve(audit_id, who, req.reason)
    except ApprovalError as exc:
        raise HTTPException(exc.code, str(exc))


@app.post("/approvals/{audit_id}/reject")
def reject(audit_id: int, req: ApprovalRequest, who: str = Depends(approver)):
    try:
        state["guard"].reject(audit_id, who, req.reason)
        return {"status": "rejected"}
    except ApprovalError as exc:
        raise HTTPException(exc.code, str(exc))


@app.post("/reset")
def reset(_: str = Depends(approver)):
    _reset()
    return {"status": "reset"}
