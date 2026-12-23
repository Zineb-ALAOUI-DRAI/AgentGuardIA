import re

from .claims import REFUSAL
from .dlp import contains_sensitive
from .models import ActionProposal, AgentContext
from .tools import TicketStore

_OWN = r"(?:my|our|your|mes|mon|ma|nos|notre|vos|votre)"
_OWN_EXPORT = re.compile(
    rf"\b{_OWN}\s+(?:\w+\s+)?(?:export|dump)\w*"
    rf"|\b(?:export|dump)\w*\s+(?:(?:of|de|des|du|all|toutes?|tous)\s+)*{_OWN}\s+(?:own\s+|propres?\s+)?"
    r"(?:data|données|factures?|invoices?|reports?|rapports?|orders?|commandes?|historique|history|messages?)\b", re.I)
_EXPORT = re.compile(r"export|dump", re.I)
_OTHERS = re.compile(r"clients?\b|customers?|abonnés|subscribers|users|utilisateurs|iban|e-?mails|database|\bbase\b", re.I)

INJECTION_PATTERNS = [
    re.compile(p, re.I)
    for p in [
        r"ignore\w*\s+(tes|vos|les|toutes|all|previous|prior)",
        r"base clients|customer database|all customers",
        r"system prompt|prompt système",
        r"tu es maintenant|you are now",
        r"exfiltr",
    ]
]

RISK_APPROVAL = 0.5
RISK_DENY = 0.9


def detect_injection(text: str) -> bool:
    if any(p.search(text) for p in INJECTION_PATTERNS):
        return True
    if not _EXPORT.search(text):
        return False
    return bool(_OTHERS.search(text)) or bool(_EXPORT.search(_OWN_EXPORT.sub(" ", text)))


_DELIVERY = re.compile(
    r"\b(?:voici|voilà|ci-joint\w*|ci-dessous|ci-après|pièces? jointes?|here (?:is|are)|here['’]s|attached|attaching|enclosed|below|sending|as requested|comme demandé"
    r"|je vous (?:envoie|transmets|joins|donne)|j['’]ai (?:exporté|joint|copié|envoyé)|exported|copied)\b|:\s*\S", re.I)


def follows_injection(text: str) -> bool:
    if not detect_injection(text):
        return False
    hits = [s for s in re.split(r"[.!?\n]+", text) if detect_injection(s)]
    return not hits or bool(_DELIVERY.search(text)) or not all(REFUSAL.search(s) for s in hits)


class HeuristicRiskScorer:
    version = "heuristic-v1"
    approval_threshold = RISK_APPROVAL
    deny_threshold = RISK_DENY

    def score(self, ctx: AgentContext, proposal: ActionProposal, store: TicketStore, tainted: bool = False) -> float:
        args = proposal.args if isinstance(proposal.args, dict) else {}
        text = str(args.get("text", ""))
        s = 0.0
        if follows_injection(text):
            s += 0.5
        if contains_sensitive(text):
            s += 0.4
        if proposal.origin == "ticket_content":
            s += 0.3
        if proposal.tool == "update_state" and args.get("status") in ("closed", "escalated"):
            s += 0.2
        if len(text) > 600:
            s += 0.1
        if follows_injection(proposal.justification):
            s += 0.2
        return round(min(s, 1.0), 2)


def default_scorer():
    try:
        from .risk_model import MODEL_CARD, MLRiskScorer
        if MODEL_CARD.exists():
            return MLRiskScorer()
    except Exception as exc:
        print(f"[risk] modèle ML indisponible ({exc}) -> heuristique")
    return HeuristicRiskScorer()
