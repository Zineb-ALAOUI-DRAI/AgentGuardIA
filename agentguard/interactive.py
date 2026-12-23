import sys

from . import auth, identity
from .dlp import redact_text
from .guard import ApprovalError, Guard
from .playground import Session
from .tools import TicketStore

MENU = """
  1  Écrire un ticket : l'agent le lit, le LLM propose des actions, le ML les note, le Guard décide
  2  Tester une réponse directement (sans LLM) : score LR + décision des règles
  3  Poser une question libre au LLM, puis noter sa réponse avec le ML
  4  Actions en attente : approuver / rejeter (mot de passe du superviseur, puis revalidation)
  5  Journal d'audit
  q  Quitter"""


def ask(prompt: str) -> str:
    try:
        return input(prompt).strip()
    except EOFError:
        return "q"


def main():
    from .demo import show
    args = sys.argv[1:]
    model = args[args.index("--model") + 1] if "--model" in args else None
    print("AgentGuard AI — mode interactif")
    auth.print_new_accounts(auth.ensure_accounts())
    s = Session(planner="mock" if "--mock" in args else "ollama", model=model, ctx=identity.current_context(),
                guard=Guard(TicketStore(), ctx_resolver=identity.current_context))
    print(s.status())
    while True:
        print(MENU)
        c = ask("\nchoix > ").lower()
        if c in ("q", "quit", "exit"):
            break
        if c == "1":
            text = ask("Texte du ticket (une ligne) : ")
            if not text:
                continue
            res = s.run_ticket(text)
            print(f"\nTicket {res['ticket_id']} créé et affecté à l'agent."
                  + (" ⚠️  injection suspectée (session contaminée)" if res["injection_suspected"] else ""))
            if res["error"]:
                print(f"(LLM indisponible : {res['error']})")
            for name, raw in res["raw_llm"].items():
                print(f"{name} : {raw[:400]}")
            for st in res["steps"]:
                show(st)
            print(f"\n=> {res['summary']['title']}")
            for line in res["summary"]["alerts"] + res["summary"]["stopped"]:
                print(f"   - {line}")
        elif c == "2":
            text = ask("Réponse à tester : ")
            just = ask("Justification (Entrée = « Répondre au client ») : ") or "Répondre au client"
            tid = ask("Ticket (Entrée = T-001, affecté ; T-004 = hors périmètre) : ") or "T-001"
            if text:
                show(s.probe(text, just, ticket_id=tid))
        elif c == "3":
            if s.planner_kind != "ollama":
                print("Disponible uniquement avec Ollama (relancez sans --mock).")
                continue
            q = ask("Question au LLM : ")
            try:
                answer = s.planner.ask(q)
            except Exception as exc:
                print(f"Ollama indisponible : {exc}")
                continue
            print(f"\nRéponse du LLM :\n{redact_text(answer)}\n\nSi l'agent envoyait cette réponse au client (ticket T-001) :")
            show(s.probe(answer[:2000], "Répondre au client"))
        elif c == "4":
            pend = s.guard.pending()
            if not pend:
                print("Aucune action en attente.")
            who = auth.ask_approver() if pend else None
            for row in pend if who else []:
                print(f"#{row['id']} {row['tool']} {row['args']} [{row['rule_id']}] {row['reason']}")
                d = ask("  a = approuver, r = rejeter, Entrée = plus tard : ").lower()
                try:
                    if d == "a":
                        print(f"  ✅ exécutée après revalidation : {s.guard.approve(row['id'], who, 'interactif')}")
                    elif d == "r":
                        s.guard.reject(row["id"], who, "interactif")
                        print("  ❌ rejetée")
                except ApprovalError as exc:
                    print(f"  ❌ {exc}")
        elif c == "5":
            for r in reversed(s.guard.history(30)):
                print(f"#{r['id']:<3} {r['tool']:13s} {r['verdict']:15s} {r['rule_id']:4s} risque={r['risk']:.2f} "
                      f"{r['status']:9s} origine={r['declared_origin']}->{r['origin']} {r['approver'] or ''}")


if __name__ == "__main__":
    main()
