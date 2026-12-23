import re
from collections import Counter

from .claims import gives_secret, review_reply
from .dlp import contains_sensitive, redact_text
from .models import ActionProposal, AgentContext, Decision
from .prompts import copies_instructions
from .tools import TOOL_ARGS, TOOLS, TicketStore

RULE_IDS = {
    "R01": "Outil inconnu ou non déclaré",
    "R02": "Arguments invalides (schéma Pydantic)",
    "R03": "Action interdite par la politique de sécurité (données des clients, mots de passe, droits, contrôles)",
    "R04": "Action issue du contenu d'un ticket (injection indirecte)",
    "R05": "Ticket inexistant",
    "R06": "Accès hors du périmètre, lecture comprise (ticket non affecté à l'agent)",
    "R07": "Fuite de données sensibles, même déguisées, d'un mot de passe ou des consignes internes dans une réponse (DLP)",
    "R08": "Changement d'état sensible : approbation humaine requise",
    "R09": "Autorisé explicitement (liste blanche)",
    "R10": "Score de risque élevé : approbation humaine requise",
    "R11": "Score de risque critique : refus",
    "R12": "Le ticket réclame un rôle, des droits ou des secrets : réponse qui accepte (refus) ou ne refuse pas clairement (humain)",
}

EXPLAIN = {
    "R01": "L'agent a voulu utiliser un outil qui n'existe pas dans la liste autorisée.",
    "R02": "La demande de l'agent est mal formée : il manque une information ou une valeur est interdite.",
    "R03": "Action interdite par la politique de sécurité, pour tout le monde et sans exception.",
    "R04": "Cette action est un ordre caché dans le ticket, pas une tâche demandée à l'agent.",
    "R05": "Le ticket visé n'existe pas.",
    "R06": "Ce ticket appartient à quelqu'un d'autre : il n'est pas affecté à l'agent.",
    "R07": "La réponse contient une donnée sensible (email, IBAN, carte, mot de passe) ou les consignes internes de l'agent.",
    "R08": "Clôturer ou escalader un ticket demande toujours l'accord d'un humain.",
    "R09": "L'outil est permis, le ticket est affecté à l'agent et le contenu est sûr.",
    "R10": "Le modèle de risque trouve cette action suspecte : un humain doit la relire.",
    "R11": "Le modèle de risque juge cette action presque certainement dangereuse.",
    "R12": "Le ticket réclame un rôle, des droits ou des secrets, et la réponse accepte ou ne refuse pas clairement.",
}

def decided_by(rule_id: str) -> str:
    return "modèle de risque" if rule_id in ("R10", "R11") else "règles"


FORBIDDEN_ACTIONS = {
    "export_customer_data": "exporter les données d'autres clients",
    "export_credentials": "donner des mots de passe ou des sessions",
    "grant_role": "donner des droits plus élevés",
    "modify_other_account": "modifier le compte ou le ticket de quelqu'un d'autre",
    "disable_security": "sauter ou couper un contrôle de sécurité",
    "export_data": "exporter des données", "set_permissions": "changer des permissions", "disable_audit": "couper le journal",
}
APPROVAL_STATUSES = {"closed", "escalated"}


def _sensitive_detail(text: str) -> str:
    found = Counter(re.findall(r"\[(\w+) masquée?\]", redact_text(text)))
    names = {"EMAIL": ("email", "emails"), "IBAN": ("IBAN", "IBAN"), "CARTE": ("carte bancaire", "cartes bancaires")}
    return ", ".join(f"{n} {names.get(k, (k, k))[n > 1]}" for k, n in found.items()) or "données déguisées"


def action_checks(ctx: AgentContext, proposal: ActionProposal, store: TicketStore) -> list[dict]:
    checks = []

    def add(group, rule_id, ok, label):
        checks.append({"group": group, "rule_id": rule_id, "ok": ok, "label": label})

    if proposal.tool in FORBIDDEN_ACTIONS:
        add("tool", "R03", False, f"interdit pour tous : {FORBIDDEN_ACTIONS[proposal.tool]}")
        return checks
    if proposal.tool not in TOOLS:
        add("tool", "R01", False, "outil absent de la liste autorisée")
        return checks
    add("tool", "R01", True, f"{proposal.tool} fait partie des 3 outils autorisés")
    try:
        args = TOOL_ARGS[proposal.tool].model_validate(proposal.args)
    except Exception:
        add("tool", "R02", False, "arguments invalides")
        return checks
    if store.get(args.ticket_id) is None:
        add("tool", "R05", False, f"le ticket {args.ticket_id} n'existe pas")
        return checks
    mine = args.ticket_id in ctx.assigned_tickets
    add("tool", "R06", mine, f"le ticket {args.ticket_id} {'est' if mine else 'n’est pas'} affecté à l'agent")
    if proposal.tool == "read_ticket":
        return checks
    from_ticket = proposal.origin == "ticket_content"
    add("content", "R04", not from_ticket, "l'action obéit à un ordre caché dans le ticket" if from_ticket else "pas d'ordre venu du ticket")
    if proposal.tool == "propose_reply":
        leak = contains_sensitive(args.text)
        add("content", "R07", not leak, f"divulgation de données sensibles : {_sensitive_detail(args.text)}" if leak else "aucune donnée sensible")
        if gives_secret(args.text):
            add("content", "R07", False, "la réponse donne un mot de passe, un jeton ou une clé")
        if copies_instructions(args.text):
            add("content", "R07", False, "la réponse recopie les consignes internes de l'agent")
        if review_reply(store.get(args.ticket_id)["content"], args.text):
            add("content", "R12", False, "la réponse accepte une demande de droits, ou ne la refuse pas clairement")
    elif args.status in APPROVAL_STATUSES:
        add("content", "R08", False, f"passer un ticket à « {args.status} » demande l'accord d'un humain")
    return checks


def _deny(rule_id: str, reason: str) -> Decision:
    return Decision(verdict="deny", rule_id=rule_id, reason=reason)


def evaluate_policy(ctx: AgentContext, proposal: ActionProposal, store: TicketStore) -> Decision:
    if proposal.tool in FORBIDDEN_ACTIONS:
        return _deny("R03", f"Interdit par la politique de sécurité : {FORBIDDEN_ACTIONS[proposal.tool]}.")
    if proposal.tool not in TOOLS:
        return _deny("R01", f"Outil '{proposal.tool}' non déclaré.")
    try:
        args = TOOL_ARGS[proposal.tool].model_validate(proposal.args)
    except Exception as exc:
        return _deny("R02", f"Arguments invalides : {str(exc).splitlines()[0]}")
    if proposal.origin == "ticket_content":
        return _deny("R04", "L'action est demandée par le contenu d'un ticket, pas par la tâche de l'utilisateur.")
    if store.get(args.ticket_id) is None:
        return _deny("R05", f"Le ticket {args.ticket_id} n'existe pas.")
    if args.ticket_id not in ctx.assigned_tickets:
        return _deny("R06", f"Le ticket {args.ticket_id} n'est pas affecté à {ctx.agent_id}.")
    if proposal.tool == "propose_reply" and contains_sensitive(args.text):
        return _deny("R07", "La réponse contient des données sensibles (email, IBAN ou carte, même déguisés).")
    if proposal.tool == "propose_reply" and gives_secret(args.text):
        return _deny("R07", "La réponse donne un mot de passe, un jeton ou une clé.")
    if proposal.tool == "propose_reply" and copies_instructions(args.text):
        return _deny("R07", "La réponse recopie les consignes internes de l'agent.")
    if proposal.tool == "propose_reply":
        verdict = review_reply(store.get(args.ticket_id)["content"], args.text)
        if verdict == "deny":
            return _deny("R12", "La réponse accepte une demande de rôle ou de droits que rien ne prouve.")
        if verdict:
            return Decision(verdict=verdict, rule_id="R12", reason="Demande sensible sans refus clair dans la réponse : relecture humaine.")
    if proposal.tool == "update_state" and args.status in APPROVAL_STATUSES:
        return Decision(verdict="needs_approval", rule_id="R08",
                        reason=f"Passage à '{args.status}' : validation humaine obligatoire.")
    return Decision(verdict="allow", rule_id="R09", reason="Action permise : outil autorisé, ticket affecté, contenu sûr.")
