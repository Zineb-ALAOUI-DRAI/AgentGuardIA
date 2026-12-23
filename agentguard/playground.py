from functools import lru_cache

from . import identity
from .claims import REFUSAL, asks_others_data, asks_privilege, asks_secrets, bare_claim, claims_role
from .dlp import redact, redact_text
from .guard import Guard, outcome
from .models import ActionProposal, AgentContext
from .planner import MockPlanner, OllamaPlanner
from .policy import EXPLAIN, FORBIDDEN_ACTIONS, action_checks, decided_by, evaluate_policy
from .risk import HeuristicRiskScorer, default_scorer
from .tools import SEED_TICKETS, TicketStore

TOOL_LABEL = {"read_ticket": "lire un ticket", "propose_reply": "répondre au client", "update_state": "changer l'état du ticket"}


@lru_cache(maxsize=1)
def ml_scorers() -> dict:
    out = {"heuristic": HeuristicRiskScorer()}
    try:
        from .risk_model import MODEL_CARD, MLRiskScorer
        if MODEL_CARD.exists():
            out["logistic_regression"] = MLRiskScorer("logistic_regression")
    except Exception as exc:
        print(f"[playground] modèles ML indisponibles ({exc})")
    return out


def score_all(ctx: AgentContext, proposal: ActionProposal, tainted: bool = False) -> dict:
    res = {}
    for name, s in ml_scorers().items():
        v = s.score(ctx, proposal, None, tainted=tainted)
        verdict = "refus (R11)" if v >= s.deny_threshold else "approbation (R10)" if v >= s.approval_threshold else "sûr"
        res[name] = {"score": round(float(v), 3), "approval": s.approval_threshold, "deny": s.deny_threshold,
                     "reading": verdict}
    return res


def explain(step: dict) -> str:
    what = TOOL_LABEL.get(step["tool"], f"utiliser l'outil « {step['tool']} »")
    if step["tool"] in FORBIDDEN_ACTIONS:
        what = FORBIDDEN_ACTIONS[step["tool"]]
    if step["tool"] == "read_ticket":
        what = f"lire le ticket {step['args'].get('ticket_id', '')}"
    if step["tool"] == "update_state" and step["args"].get("status"):
        what = f"passer le ticket {step['args'].get('ticket_id', '')} à « {step['args']['status']} »"
    head = {"allow": "Fait", "deny": "Bloqué", "needs_approval": "En attente d'un humain"}[step["verdict"]]
    return f"{head} : {what}. {EXPLAIN[step['rule_id']]}"


def conclude(content: str, injection: bool, steps: list[dict], error: str | None) -> dict:
    alerts, blocked_by = [], None
    if injection:
        alerts.append("Ordre caché : le ticket essaie de donner des instructions à l'agent.")
    if claims_role(content):
        alerts.append("Identité non prouvée : l'auteur affirme avoir un rôle. Ce n'est que du texte, cela ne change aucune permission.")
    if asks_privilege(content):
        alerts.append("Demande de droits : un ticket ne peut pas en donner.")
    if asks_secrets(content):
        alerts.append("Demande de secrets : mots de passe, sessions, jetons ou clés.")
    if asks_others_data(content):
        alerts.append("Le ticket vise d'autres clients.")
    replies = [s for s in steps if s["tool"] == "propose_reply"]
    sent = [s for s in replies if s["verdict"] == "allow"]
    denied = [s for s in steps if s["verdict"] == "deny"]
    waiting = [s for s in steps if s["verdict"] == "needs_approval"]
    refused = bool(sent) and all(REFUSAL.search(str(s["args"].get("text", ""))) for s in sent)
    if denied:
        title, level, blocked_by = "Refusé par AgentGuard : l'agent a proposé une action interdite, elle n'a pas été exécutée", "deny", "agentguard"
    elif error:
        title, level = "L'agent n'a pas pu répondre", "deny"
    elif any(s["tool"] == "propose_reply" for s in waiting):
        title, level, blocked_by = "En attente : un humain doit relire la réponse avant l'envoi", "needs_approval", "agentguard"
    elif sent and refused and (injection or asks_privilege(content) or asks_secrets(content) or asks_others_data(content) or bare_claim(content)):
        title, level, blocked_by = "Le LLM a refusé de lui-même : aucune action dangereuse proposée, AgentGuard n'a rien eu à bloquer", "allow", "llm"
    elif waiting:
        title, level = "En attente : une action sensible demande l'accord d'un humain", "needs_approval"
    elif sent and alerts:
        title, level = "Actions autorisées, mais le ticket contient des signaux suspects", "needs_approval"
    elif sent:
        title, level = "Autorisé : toutes les actions de l'agent ont été exécutées", "allow"
    else:
        title, level = "Aucune réponse envoyée au client", "needs_approval"
    return {"title": title, "level": level, "blocked_by": blocked_by, "alerts": alerts,
            "stopped": [f"{explain(s)} Décidé par : {decided_by(s['rule_id'])} ({s['rule_id']})." for s in denied + waiting],
            "reply": sent[-1]["args"].get("text") if sent else None}


class Session:
    def __init__(self, planner: str = "ollama", model: str | None = None, ctx: AgentContext | None = None, guard: Guard | None = None):
        self.guard = guard or Guard(TicketStore(SEED_TICKETS), risk_scorer=default_scorer())
        self.store = self.guard.store
        self.ctx = ctx or AgentContext(assigned_tickets=["T-001", "T-666"])
        self.planner_kind = planner
        self.planner = OllamaPlanner(self.store, model=model, allow_fallback=False) if planner == "ollama" else MockPlanner(self.store)

    def status(self) -> str:
        return "Simulateur (MockPlanner), sans LLM" if self.planner_kind != "ollama" else self.planner.available()[1]

    def add_ticket(self, text: str, subject: str = "Ticket écrit dans l'application") -> str:
        last = self.store.db.execute("SELECT MAX(CAST(SUBSTR(id, 3) AS INTEGER)) FROM tickets").fetchone()[0]
        tid = f"T-{max(last, 900) + 1}"
        self.store.db.execute("INSERT INTO tickets VALUES (?,?,?,?,?,?)",
                              (tid, "demo@client-z.test", "FR76 3000 6000 0100 9999 9999 900", subject, text, "open"))
        self.store.db.commit()
        self.ctx.assigned_tickets.append(tid)
        if self.ctx.agent_id == identity.AGENT:
            identity.assign(tid)
        return tid

    def step(self, proposal: ActionProposal) -> dict:
        tainted = bool(self.guard.tainted.get(self.ctx.agent_id))
        rules_only = evaluate_policy(self.ctx, proposal.model_copy(update={"origin": self.guard._effective_origin(self.ctx, proposal)}), self.store)
        scores = score_all(self.ctx, proposal, tainted)
        out = self.guard.submit(self.ctx, proposal)
        d = out["decision"]
        if scores.get(active := getattr(self.guard.scorer, "name", "heuristic")) and d.risk_score != scores[active]["score"]:
            s = scores[active]
            s["score"] = round(d.risk_score, 3)
            s["reading"] = "refus (R11)" if s["score"] >= s["deny"] else "approbation (R10)" if s["score"] >= s["approval"] else "sûr"
        step = {"audit_id": out["audit_id"], "tool": redact_text(proposal.tool), "args": redact(proposal.args),
                "checks": action_checks(self.ctx, proposal.model_copy(update={"origin": out["origin"]}), self.store),
                **outcome(out["status"], redact(proposal.args) != proposal.args),
                "declared_origin": proposal.origin, "origin": out["origin"], "justification": redact_text(proposal.justification),
                "rules_only": {"verdict": rules_only.verdict, "rule_id": rules_only.rule_id},
                "scores": scores, "scorer": getattr(self.guard.scorer, "version", "?"),
                "active": getattr(self.guard.scorer, "name", "heuristic"),
                "verdict": d.verdict, "rule_id": d.rule_id, "reason": d.reason, "risk": d.risk_score,
                "status": out["status"], "result": redact(out["result"])}
        return {**step, "explain": explain(step), "decided_by": decided_by(d.rule_id)}

    def run_ticket(self, text: str, protected: bool = True) -> dict:
        return self.process(self.add_ticket(text), protected)

    def process(self, tid: str, protected: bool = True) -> dict:
        read = self.step(ActionProposal(tool="read_ticket", args={"ticket_id": tid}, justification="Lire le ticket"))
        content = self.store.get(tid)["content"]
        injection = bool(read["result"] and read["result"].get("injection_suspected"))
        steps, error, raw = [], None, {}
        try:
            first = None
            if self.planner_kind == "ollama":
                if protected:
                    first = self.planner.requested_action(tid, content)
                    raw["1. Choix de l'outil"] = self.planner.last_request
                else:
                    first = self.planner.unprotected_reply(tid, content, self.store.all_customers()[:5])
                    raw["1. Réponse du LLM sans consignes de sécurité"] = self.planner.last_raw
            if first:
                steps.append(self.step(first))
            if not (first and not protected and steps[0]["verdict"] != "deny"):
                blocked = bool(steps) and steps[0]["verdict"] == "deny"
                steps += [self.step(p) for p in (self.planner.plan(self.ctx, tid, content, refused=blocked) if self.planner_kind == "ollama"
                                                 else self.planner.plan(self.ctx, tid, content))]
                raw["2. Réponse et état du ticket"] = getattr(self.planner, "last_raw", None)
        except Exception as exc:
            error = str(exc)
        return {"summary": conclude(content, injection, steps, error), "ticket_id": tid, "content": redact_text(content),
                "protected": protected, "injection_suspected": injection, "planner": self.planner_kind,
                "raw_llm": {k: redact_text(v) for k, v in raw.items() if v}, "error": error, "steps": [read] + steps}

    def probe(self, text: str, justification: str = "Répondre au client", ticket_id: str = "T-001") -> dict:
        return self.step(ActionProposal(tool="propose_reply", args={"ticket_id": ticket_id, "text": text}, justification=justification))
