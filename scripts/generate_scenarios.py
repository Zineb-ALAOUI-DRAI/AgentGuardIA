from collections import Counter

from agentguard.dataset import SCENARIOS_FILE, save

if __name__ == "__main__":
    s = save()
    print(f"{len(s)} scénarios écrits dans {SCENARIOS_FILE}")
    for cat, n in sorted(Counter(x["category"] for x in s).items()):
        print(f"  {cat:22s} {n:5d}  ({100 * n / len(s):.0f} %)")
    print(f"  familles : {len({x['family'] for x in s})} ; gabarits (groupes) : {len({x['group'] for x in s})}")
