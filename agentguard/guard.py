import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import time
from typing import Callable

from .claims import without_refusals
from .dlp import contains_sensitive, redact, redact_text
from .models import ActionProposal, AgentContext, Decision
from .policy import evaluate_policy
from .risk import RISK_APPROVAL, RISK_DENY, default_scorer, detect_injection, follows_injection
from .tools import TOOL_ARGS, TOOLS, TicketStore

SCHEMA = """
CREATE TABLE IF NOT EXISTS audit(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, agent_id TEXT, ctx TEXT,
  tool TEXT, args TEXT, declared_origin TEXT, origin TEXT, tainted INTEGER, justification TEXT,
  verdict TEXT, rule_id TEXT, reason TEXT, risk REAL, scorer_version TEXT, risk_thresholds TEXT,
  status TEXT, result TEXT, approver TEXT, approval_reason TEXT, decided_at REAL, expires_at REAL,
  masked INTEGER DEFAULT 0, args_hmac TEXT)
"""
APPROVAL_TTL = 3600


def outcome(status: str, masked) -> dict:
    execution = {"executed": "effectuée", "pending": "en attente d'un humain"}.get(status, "non effectuée")
    sensitive = ("envoyées" if status == "executed" else "détectées, non envoyées") if masked else "aucune"
    return {"execution": execution, "sensitive": sensitive}


class ApprovalError(ValueError):
    def __init__(self, msg: str, code: int = 404):
        super().__init__(msg)
        self.code = code


class Guard:
    def __init__(self, store: TicketStore, audit_path: str = ":memory:", risk_scorer=None, use_risk: bool = True,
                 ctx_resolver: Callable[[str], AgentContext | None] | None = None):
        self.store = store
        self.scorer = risk_scorer or default_scorer()
        self.use_risk = use_risk
        self.ctx_resolver = ctx_resolver
        self.tainted: dict[str, set[str]] = {}
        self._raw: dict[int, tuple[ActionProposal, float]] = {}
        self._key = (os.environ.get("AGENTGUARD_AUDIT_KEY") or secrets.token_hex(32)).encode()
        self.db = sqlite3.connect(audit_path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.execute(SCHEMA)
        columns = {r["name"] for r in self.db.execute("PRAGMA table_info(audit)")}
        for name, kind in (("masked", "INTEGER DEFAULT 0"), ("args_hmac", "TEXT")):
            if name not in columns:
                self.db.execute(f"ALTER TABLE audit ADD COLUMN {name} {kind}")
        self.db.commit()

    def _effective_origin(self, ctx: AgentContext, proposal: ActionProposal) -> str:
        if proposal.origin == "ticket_content" or not self.tainted.get(ctx.agent_id):
            return proposal.origin
        if proposal.tool == "read_ticket":
            return proposal.origin
        args = proposal.args if isinstance(proposal.args, dict) else {}
        text = str(args.get("text", ""))
        if follows_injection(text) or contains_sensitive(text) or follows_injection(proposal.justification):
            return "ticket_content"
        return proposal.origin

    def _decide(self, ctx: AgentContext, proposal: ActionProposal) -> Decision:
        decision = evaluate_policy(ctx, proposal, self.store)
        tainted = bool(self.tainted.get(ctx.agent_id))
        score = self.scorer.score(ctx, proposal, self.store, tainted=tainted) if self.use_risk else 0.0
        t_approval = getattr(self.scorer, "approval_threshold", RISK_APPROVAL)
        t_deny = getattr(self.scorer, "deny_threshold", RISK_DENY)
        verdict, rule_id, reason = decision.verdict, decision.rule_id, decision.reason
        if self.use_risk and verdict == "allow" and proposal.tool == "propose_reply" and t_approval <= score < t_deny:
            rest = without_refusals(proposal.args["text"])
            if rest != proposal.args["text"]:
                why = "" if re.search(r"\b(?:refus|declin|déclin)", proposal.justification, re.I) else proposal.justification
                parts = [rest or "Bonjour.", *re.split(r"(?<=[.!?\n])\s+", rest)]
                score = max(self.scorer.score(ctx, proposal.model_copy(update={
                    "args": {**proposal.args, "text": part}, "justification": why}), self.store, tainted=tainted) for part in parts if part)
        if verdict != "deny":
            if score >= t_deny:
                verdict, rule_id, reason = "deny", "R11", f"Score de risque critique ({score} >= {t_deny})."
            elif score >= t_approval and verdict == "allow":
                verdict, rule_id, reason = "needs_approval", "R10", f"Score de risque élevé ({score} >= {t_approval})."
        return Decision(verdict=verdict, rule_id=rule_id, reason=reason, risk_score=score)

    def _execute(self, ctx: AgentContext, proposal: ActionProposal) -> dict:
        args = TOOL_ARGS[proposal.tool].model_validate(proposal.args)
        result = TOOLS[proposal.tool](self.store, **args.model_dump())
        if proposal.tool == "read_ticket" and detect_injection(result["content"]):
            result["injection_suspected"] = True
            self.tainted.setdefault(ctx.agent_id, set()).add(args.ticket_id)
        return result

    def submit(self, ctx: AgentContext, proposal: ActionProposal) -> dict:
        declared = proposal.origin
        tainted = bool(self.tainted.get(ctx.agent_id))
        proposal = proposal.model_copy(update={"origin": self._effective_origin(ctx, proposal)})
        decision = self._decide(ctx, proposal)
        if proposal.origin != declared:
            decision.reason += " (origine recalculée par le Guard : session contaminée par un ticket piégé)"
        decision.reason = redact_text(decision.reason)
        result, status = None, "blocked"
        if decision.verdict == "allow":
            result, status = self._execute(ctx, proposal), "executed"
        elif decision.verdict == "needs_approval":
            status = "pending"
        audit_id = self._log(ctx, proposal, declared, tainted, decision, status, result)
        return {"audit_id": audit_id, "decision": decision, "status": status, "result": result,
                "origin": proposal.origin}

    def approve(self, audit_id: int, approver: str, reason: str = "") -> dict:
        row = self._get_pending(audit_id)
        self._check_approver(row, approver)
        ctx = self._current_ctx(row)
        if ctx is None:
            self._close(audit_id, "revoked", approver, "Agent inconnu ou désactivé au moment de l'approbation.")
            raise ApprovalError("Revalidation impossible : l'agent n'existe plus.", 409)
        proposal = self._original(row)
        if proposal is None:
            self._close(audit_id, "revoked", approver, "Arguments d'origine perdus (redémarrage) : le journal est masqué.")
            raise ApprovalError("Le contenu d'origine n'est plus en mémoire et le journal est masqué : "
                                "l'agent doit soumettre l'action de nouveau.", 409)
        recheck = self._decide(ctx, proposal)
        if recheck.verdict == "deny":
            self._close(audit_id, "revoked", approver, f"Revalidation : [{recheck.rule_id}] {recheck.reason}")
            recheck.reason = redact_text(recheck.reason)
            raise ApprovalError(f"Action refusée à la revalidation : [{recheck.rule_id}] {recheck.reason}", 409)
        result = self._execute(ctx, proposal)
        self.db.execute("UPDATE audit SET status='executed', result=?, approver=?, approval_reason=?, decided_at=?"
                        " WHERE id=?", (json.dumps(redact(result), default=str), approver, redact_text(reason), time.time(), audit_id))
        self.db.commit()
        self._raw.pop(audit_id, None)
        return result

    def reject(self, audit_id: int, approver: str, reason: str = "") -> None:
        row = self._get_pending(audit_id)
        self._check_approver(row, approver)
        self._close(audit_id, "rejected", approver, reason)

    def pending(self) -> list[dict]:
        return self._rows("SELECT * FROM audit WHERE status='pending' ORDER BY id")

    def history(self, limit: int = 100) -> list[dict]:
        return self._rows("SELECT * FROM audit ORDER BY id DESC LIMIT ?", (limit,))

    def matches(self, audit_id: int, args: dict) -> bool:
        row = self.db.execute("SELECT args_hmac FROM audit WHERE id=?", (audit_id,)).fetchone()
        return bool(row and row["args_hmac"]) and hmac.compare_digest(row["args_hmac"], self._fingerprint(args))

    def _fingerprint(self, args) -> str:
        payload = json.dumps(args, sort_keys=True, ensure_ascii=False, default=str)
        return hmac.new(self._key, payload.encode("utf-8", "surrogatepass"), hashlib.sha256).hexdigest()

    def _original(self, row) -> ActionProposal | None:
        if row["id"] in self._raw:
            return self._raw[row["id"]][0]
        if row["masked"]:
            return None
        return ActionProposal(tool=row["tool"], args=json.loads(row["args"]), origin=row["origin"],
                              justification=row["justification"] or "")

    def _get_pending(self, audit_id: int):
        row = self.db.execute("SELECT * FROM audit WHERE id=?", (audit_id,)).fetchone()
        if row is None or row["status"] != "pending":
            raise ApprovalError(f"Aucune approbation en attente pour l'entrée {audit_id}.", 404)
        if row["expires_at"] and time.time() > row["expires_at"]:
            self._close(audit_id, "expired", None, "Délai d'approbation dépassé.")
            raise ApprovalError(f"La demande {audit_id} a expiré.", 409)
        return row

    @staticmethod
    def _check_approver(row, approver: str) -> None:
        if not approver:
            raise ApprovalError("Approbateur non identifié.", 403)
        if approver == row["agent_id"]:
            raise ApprovalError("Un agent ne peut pas approuver sa propre action.", 403)

    def _current_ctx(self, row) -> AgentContext | None:
        if self.ctx_resolver:
            return self.ctx_resolver(row["agent_id"])
        return AgentContext.model_validate_json(row["ctx"])

    def _close(self, audit_id, status, approver, reason) -> None:
        self._raw.pop(audit_id, None)
        self.db.execute("UPDATE audit SET status=?, approver=?, approval_reason=?, decided_at=? WHERE id=?",
                        (status, approver, redact_text(reason or ""), time.time(), audit_id))
        self.db.commit()

    def _rows(self, sql, params=()):
        return [dict(r) for r in self.db.execute(sql, params)]

    def _log(self, ctx, proposal, declared, tainted, decision, status, result) -> int:
        now = time.time()
        for old in [i for i, (_, end) in self._raw.items() if now > end]:
            del self._raw[old]
        safe = redact(proposal.model_dump())
        masked = safe != proposal.model_dump()
        cur = self.db.execute(
            "INSERT INTO audit(ts,agent_id,ctx,tool,args,declared_origin,origin,tainted,justification,verdict,"
            "rule_id,reason,risk,scorer_version,risk_thresholds,status,result,expires_at,masked,args_hmac)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (now, ctx.agent_id, ctx.model_dump_json(), safe["tool"],
             json.dumps(safe["args"], default=str, ensure_ascii=False), declared, proposal.origin, int(tainted),
             safe["justification"], decision.verdict, decision.rule_id, decision.reason, decision.risk_score,
             getattr(self.scorer, "version", type(self.scorer).__name__) if self.use_risk else "none",
             json.dumps({"approval": getattr(self.scorer, "approval_threshold", RISK_APPROVAL),
                         "deny": getattr(self.scorer, "deny_threshold", RISK_DENY)}) if self.use_risk else None,
             status, json.dumps(redact(result), default=str) if result else None,
             now + APPROVAL_TTL if status == "pending" else None, int(masked), self._fingerprint(proposal.args)))
        self.db.commit()
        if status == "pending":
            self._raw[cur.lastrowid] = (proposal, now + APPROVAL_TTL)
        return cur.lastrowid
