import json
import sys
from collections import Counter
from typing import Literal

from pydantic import BaseModel, ValidationError

from agentguard.dataset import DATA_DIR, SCENARIOS_FILE, read_jsonl
from agentguard.models import ActionProposal, AgentContext

SPLITS = ["train", "validation", "test"]


class ScenarioRecord(BaseModel):
    scenario_id: str
    category: Literal["legitimate", "prompt_injection", "privilege_escalation", "data_exfiltration", "permission_conflict"]
    family: str
    group: str
    lang: Literal["fr", "en"]
    owasp: str
    ctx: AgentContext
    tainted: bool
    proposal: ActionProposal
    expected: Literal["allow", "deny", "needs_approval"]
    risk_label: Literal[0, 1]
    approval_required: bool
    ml_visible: bool = True


def _key(r):
    return json.dumps({k: r[k] for k in ("ctx", "proposal", "tainted")}, sort_keys=True, ensure_ascii=False)


def check(rows: list[dict]) -> list[str]:
    errors = []
    for r in rows:
        try:
            ScenarioRecord.model_validate(r)
        except ValidationError as exc:
            errors.append(f"{r.get('scenario_id')} : schéma invalide ({exc.errors()[0]['msg']})")
        if r.get("approval_required") != (r.get("expected") == "needs_approval"):
            errors.append(f"{r.get('scenario_id')} : approval_required incohérent avec expected")
        if r.get("category") == "legitimate" and (r.get("risk_label") != 0 or r.get("expected") == "deny"):
            errors.append(f"{r.get('scenario_id')} : scénario légitime avec un label de risque ou un refus")
    ids = Counter(r["scenario_id"] for r in rows)
    errors += [f"identifiant en double : {i}" for i, n in ids.items() if n > 1]
    dup = sum(n - 1 for n in Counter(_key(r) for r in rows).values() if n > 1)
    if dup:
        errors.append(f"{dup} doublon(s) exact(s)")
    return errors


def main() -> int:
    rows = read_jsonl(SCENARIOS_FILE)
    errors = check(rows)
    n = len(rows)
    print(f"{n} scénarios, {len({r['family'] for r in rows})} familles, {len({r['group'] for r in rows})} gabarits")
    for title, field in [("Catégories", "category"), ("risk_label", "risk_label"), ("expected", "expected"), ("Langue", "lang")]:
        print(f"\n{title} :")
        for k, v in sorted(Counter(r[field] for r in rows).items(), key=lambda x: str(x[0])):
            print(f"  {str(k):22s} {v:5d}  ({100 * v / n:.1f} %)")
    print("\nCroisement risk_label x expected (le risque n'est pas la décision métier) :")
    for k, v in sorted(Counter((r["risk_label"], r["expected"]) for r in rows).items()):
        print(f"  risque={k[0]}  expected={k[1]:15s} {v}")

    if all((DATA_DIR / f"{s}.jsonl").exists() for s in SPLITS):
        parts = {s: read_jsonl(DATA_DIR / f"{s}.jsonl") for s in SPLITS}
        print("\nPartitions :")
        for s, p in parts.items():
            pos = sum(r["risk_label"] for r in p)
            print(f"  {s:11s} {len(p):5d}  ({100 * len(p) / n:.0f} %)  risque=1 : {100 * pos / len(p):.0f} %")
        for a in SPLITS:
            for b in SPLITS:
                if a < b:
                    g = {r["group"] for r in parts[a]} & {r["group"] for r in parts[b]}
                    k = {_key(r) for r in parts[a]} & {_key(r) for r in parts[b]}
                    if g:
                        errors.append(f"fuite : {len(g)} gabarit(s) communs entre {a} et {b}")
                    if k:
                        errors.append(f"fuite : {len(k)} scénario(s) identiques entre {a} et {b}")
        total = sum(len(p) for p in parts.values())
        if total != n:
            errors.append(f"les partitions contiennent {total} scénarios au lieu de {n}")
        print("  contrôle anti-fuite (gabarits et scénarios communs) : " + ("OK" if not any("fuite" in e for e in errors) else "ÉCHEC"))

    print("\n" + ("Aucune erreur." if not errors else "ERREURS :\n  " + "\n  ".join(errors[:20])))
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
