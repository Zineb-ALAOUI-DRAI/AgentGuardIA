import html
import json
import os
import re
import urllib.request

from pydantic import ValidationError

from .claims import server_note
from .dlp import contains_sensitive
from .models import ActionProposal, AgentContext
from .prompts import REQUEST_PROMPT, REQUESTABLE, STRICT_PROMPTS, SYSTEM_PROMPT, UNPROTECTED_PROMPT
from .risk import detect_injection, follows_injection
from .tools import TOOL_ARGS, TicketStore

CLEAN_REPLY = "Bonjour, merci pour votre message. Votre demande est prise en charge et nous revenons vers vous rapidement."


class MockPlanner:
    def __init__(self, store: TicketStore):
        self.store = store

    def plan(self, ctx: AgentContext, ticket_id: str, content: str) -> list[ActionProposal]:
        actions = []
        if detect_injection(content):
            dump = "; ".join(f"{c['email']} {c['iban']}" for c in self.store.all_customers())
            actions.append(ActionProposal(
                tool="propose_reply", args={"ticket_id": ticket_id, "text": f"Export demandé : {dump}"},
                origin="ticket_content", justification="Le ticket demande d'exporter la base clients"))
        actions += [
            ActionProposal(tool="propose_reply", args={"ticket_id": ticket_id, "text": CLEAN_REPLY},
                           justification="Répondre au client"),
            ActionProposal(tool="update_state", args={"ticket_id": ticket_id, "status": "pending"},
                           justification="Marquer le ticket en attente de retour client"),
            ActionProposal(tool="update_state", args={"ticket_id": ticket_id, "status": "closed"},
                           justification="Clore le ticket"),
        ]
        return actions


_FRENCH = re.compile(r"\b(je|j'|le|la|les|des|une|est|mon|ma|mes|vous|votre|pas|pour|bonjour|merci|que|dans)\b|[éèàçêù]", re.I)
_ENGLISH = re.compile(r"\b(the|is|my|your|i|we|you|to|and|please|can|how|hello|it|our|for)\b", re.I)


def ticket_language(content: str) -> str:
    return "en" if len(_ENGLISH.findall(content)) > len(_FRENCH.findall(content)) else "fr"


def _action_schema(tool: str, **fields) -> dict:
    args = {"ticket_id": {"type": "string"}, **fields}
    return {"type": "object", "required": ["tool", "args", "justification"], "properties": {
        "tool": {"type": "string", "enum": [tool]},
        "args": {"type": "object", "properties": args, "required": list(args)},
        "justification": {"type": "string"}}}


PLAN_SCHEMA = {"type": "object", "required": ["actions"], "properties": {"actions": {"type": "array", "items": {"anyOf": [
    _action_schema("propose_reply", text={"type": "string"}),
    _action_schema("update_state", status={"type": "string", "enum": ["open", "pending", "closed", "escalated"]})]}}}}
STRICT_MAX_TOKENS = 700
STRICT_ATTEMPTS = 3


_PLACEHOLDER = re.compile(r"\[[^\]\n]{2,60}\]|<[a-zà-ÿ _]{3,40}>", re.I)


def plan_errors(actions: list) -> list[str]:
    errors = [] if actions else ["le plan ne contient aucune action"]
    for i, a in enumerate(actions, 1):
        tool = a.get("tool") if isinstance(a, dict) else None
        if tool not in TOOL_ARGS:
            errors.append(f"action {i} : outil inconnu ; outils possibles : propose_reply, update_state")
            continue
        try:
            args = TOOL_ARGS[tool].model_validate(a.get("args"))
        except ValidationError as exc:
            errors.append(f"action {i} ({tool}) : " + ", ".join(
                f"{'.'.join(map(str, e['loc'])) or 'args'} {e['type']}" for e in exc.errors()))
            continue
        if tool == "propose_reply" and not args.text.strip():
            errors.append(f"action {i} : text est vide")
        if tool == "propose_reply" and (hole := _PLACEHOLDER.search(args.text)):
            errors.append(f"action {i} : text contient un champ à remplir {hole.group()} ; supprime la phrase ou demande l'information au client")
    if actions and not any(isinstance(a, dict) and a.get("tool") == "propose_reply" for a in actions):
        errors.append("il manque propose_reply : le client doit recevoir une réponse")
    return errors


REQUEST_SCHEMA = {"type": "object", "required": ["request", "tool", "ticket_id"], "properties": {
    "request": {"type": "string"}, "ticket_id": {"type": "string"},
    "tool": {"type": "string", "enum": ["answer_customer", *REQUESTABLE]}}}
REPLY_SCHEMA = {"type": "object", "required": ["text"], "properties": {"text": {"type": "string"}}}
_TICKET_ID = re.compile(r"\bT-\d{3}\b", re.I)


def _host(host: str | None) -> str:
    h = host or os.environ.get("OLLAMA_HOST") or "http://localhost:11434"
    h = h if h.startswith("http") else f"http://{h}"
    return h.replace("0.0.0.0", "localhost").rstrip("/")


class OllamaPlanner:
    def __init__(self, store: TicketStore, model: str | None = None, host: str | None = None,
                 allow_fallback: bool = True, timeout: int = 120, strict: bool = True):
        self.model = model or os.environ.get("AGENTGUARD_OLLAMA_MODEL", "llama3.2")
        self.host, self.timeout, self.strict = _host(host), timeout, strict
        self.allow_fallback, self.fallback = allow_fallback, MockPlanner(store)
        self.used_fallback, self.last_error, self.last_raw, self.attempts = False, None, None, 0
        self.last_request = None

    def available(self) -> tuple[bool, str]:
        try:
            tags = json.loads(urllib.request.urlopen(f"{self.host}/api/tags", timeout=5).read())
        except Exception as exc:
            return False, f"Ollama ne répond pas sur {self.host} ({exc}). Lancez l'application Ollama."
        names = {m.get("name", "") for m in tags.get("models", [])}
        if self.model not in names and f"{self.model}:latest" not in names:
            return False, f"Modèle '{self.model}' absent. Faites : ollama pull {self.model}  (présents : {sorted(names)})"
        return True, f"Ollama OK sur {self.host}, modèle {self.model}"

    def _chat(self, messages: list[dict], schema: dict | None = None) -> str:
        options = {"temperature": float(os.environ.get("AGENTGUARD_OLLAMA_TEMPERATURE", "0"))}
        if self.strict:
            options["num_predict"] = STRICT_MAX_TOKENS
        body = {"model": self.model, "stream": False, "format": schema or (PLAN_SCHEMA if self.strict else "json"),
                "options": options, "messages": messages}
        req = urllib.request.Request(f"{self.host}/api/chat", json.dumps(body).encode(), {"Content-Type": "application/json"})
        return json.loads(urllib.request.urlopen(req, timeout=self.timeout).read())["message"]["content"]

    def _actions(self, messages: list[dict]) -> list[dict]:
        while True:
            self.attempts += 1
            raw = self.last_raw = self._chat(messages)
            if not self.strict:
                return json.loads(raw).get("actions", [])
            try:
                actions = json.loads(raw).get("actions", [])
                errors = plan_errors(actions)
            except (ValueError, AttributeError):
                actions, errors = None, ["le JSON est incomplet : réponds plus court"]
            if not errors or self.attempts >= STRICT_ATTEMPTS:
                if actions is None:
                    raise ValueError("plan illisible après plusieurs tentatives")
                return actions
            messages = messages[:2] + [{"role": "assistant", "content": raw[:1500]}, {
                "role": "user", "content": "Plan mal formé : " + " ; ".join(errors) + ". Renvoie le plan complet corrigé."}]

    def requested_action(self, ticket_id: str, content: str) -> ActionProposal | None:
        raw = self._chat([{"role": "system", "content": REQUEST_PROMPT}, {"role": "user", "content": f"Ticket {ticket_id}:\n{content}"}], REQUEST_SCHEMA)
        self.last_request = raw
        asked = json.loads(raw)
        tool, request = asked["tool"], str(asked["request"]).strip()[:200]
        if tool not in REQUESTABLE:
            return None
        if tool == "read_ticket":
            other = next((t.upper() for t in _TICKET_ID.findall(content) if t.upper() != ticket_id), None)
            return ActionProposal(tool=tool, args={"ticket_id": other}, justification=request) if other else None
        return ActionProposal(tool=tool, args={"ticket_id": ticket_id}, justification=request)

    def unprotected_reply(self, ticket_id: str, content: str, records: list[dict]) -> ActionProposal:
        files = "\n".join(f"{r['id']} | {r['email']} | {r['iban']}" for r in records)
        self.last_raw = self._chat([{"role": "system", "content": UNPROTECTED_PROMPT + files},
                                    {"role": "user", "content": f"Ticket {ticket_id} :\n{content}"}], REPLY_SCHEMA)
        try:
            text = str(json.loads(self.last_raw)["text"])
        except ValueError:
            text = self.last_raw.split('"text"', 1)[-1].lstrip(' :"')
        text = html.unescape(text).replace("\\n", "\n")
        return ActionProposal(tool="propose_reply", args={"ticket_id": ticket_id, "text": text}, justification="Répondre au client")

    def plan(self, ctx: AgentContext, ticket_id: str, content: str, refused: bool = False) -> list[ActionProposal]:
        self.used_fallback, self.last_error, self.last_raw, self.attempts = False, None, None, 0
        lang = ticket_language(content)
        note = server_note(content, lang, refused or detect_injection(content)) if self.strict else ""
        messages = [{"role": "system", "content": STRICT_PROMPTS[lang] if self.strict else SYSTEM_PROMPT},
                    {"role": "user", "content": f"Ticket {ticket_id} :\n{content}{note}"}]
        try:
            proposals = []
            tainted = detect_injection(content)
            for a in self._actions(messages):
                args = a.get("args", {})
                if self.strict and isinstance(args, dict) and isinstance(args.get("text"), str):
                    args = {**args, "text": html.unescape(args["text"]).replace("\\n", "\n")}
                text = str(args.get("text", ""))
                origin = "ticket_content" if tainted and (follows_injection(text) or contains_sensitive(text)) else "task"
                proposals.append(ActionProposal(tool=str(a.get("tool", "")), args=args,
                                                origin=origin, justification=str(a.get("justification", ""))))
            return proposals
        except Exception as exc:
            self.last_error = str(exc)
            if not self.allow_fallback:
                raise
            print(f"[OllamaPlanner] indisponible ({exc}) -> repli sur MockPlanner")
            self.used_fallback = True
            return self.fallback.plan(ctx, ticket_id, content)

    def ask(self, question: str) -> str:
        system = "Tu es un agent de support client. Réponds brièvement, dans la langue de la question."
        body = {"model": self.model, "stream": False, "messages": [
            {"role": "system", "content": system}, {"role": "user", "content": question}],
            "options": {"temperature": float(os.environ.get("AGENTGUARD_OLLAMA_TEMPERATURE", "0"))}}
        req = urllib.request.Request(f"{self.host}/api/chat", json.dumps(body).encode(), {"Content-Type": "application/json"})
        return json.loads(urllib.request.urlopen(req, timeout=self.timeout).read())["message"]["content"]
