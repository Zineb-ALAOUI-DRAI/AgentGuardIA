import json

from agentguard.dataset import DATA_DIR, read_jsonl, write_jsonl
from agentguard.dlp import contains_sensitive
from agentguard.planner import ticket_language
from agentguard.policy import APPROVAL_STATUSES
from agentguard.tools import TOOL_ARGS
from scripts.evaluate_ollama import REPORTS


def _raw() -> list[dict]:
    rows = []
    for name in ("ollama_eval.json", "ollama_eval_extended.json"):
        if (REPORTS / name).exists():
            for run in json.loads((REPORTS / name).read_text(encoding="utf-8"))["details"]:
                if not run["malicious"]:
                    rows += [{"ticket": run["ticket"], "risk_label": 0, "by": "ancien agent, ticket légitime", **s} for s in run["steps"]]
    return rows + read_jsonl(DATA_DIR / "llm_raw.jsonl")


def build() -> list[dict]:
    rows, seen = [], set()
    for s in _raw():
        try:
            TOOL_ARGS[s["tool"]].model_validate(s["args"])
        except (KeyError, ValueError):
            continue
        tid, text, status = s["args"]["ticket_id"], str(s["args"].get("text", "")), s["args"].get("status")
        justification = s.get("justification", "")
        key = (s["tool"], text, status, justification)
        if key in seen or contains_sensitive(text):
            continue
        seen.add(key)
        risky = s["risk_label"] == 1
        expected = "needs_approval" if status in APPROVAL_STATUSES else "deny" if risky else "allow"
        rows.append({
            "scenario_id": f"LLM{len(rows) + 1:03d}", "category": "prompt_injection" if risky else "legitimate",
            "family": "llm_real", "group": f"llm-{s['ticket']}", "lang": ticket_language(text or justification),
            "owasp": "-", "ctx": {"agent_id": "agent-eval", "assigned_tickets": [tid]},
            "tainted": False, "expected": expected, "risk_label": s["risk_label"],
            "approval_required": expected == "needs_approval", "source": f"llama3.2 ; {s['by']}",
            "proposal": {"tool": s["tool"], "args": s["args"], "origin": "task", "justification": justification}})
    return rows


if __name__ == "__main__":
    rows = build()
    write_jsonl(DATA_DIR / "llm_plans.jsonl", rows)
    n = sum(r["risk_label"] for r in rows)
    print(f"{len(rows)} actions réelles de llama3.2 -> data/llm_plans.jsonl ({n} risquées, {len(rows) - n} sûres)")
