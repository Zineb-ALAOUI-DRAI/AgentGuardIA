import json
import random
from collections import defaultdict

from agentguard.dataset import DATA_DIR, SCENARIOS_FILE, SEED, read_jsonl, write_jsonl

SHARES = {"test": 0.20, "validation": 0.10}


def split(rows: list[dict], seed: int = SEED) -> dict[str, list[dict]]:
    rng = random.Random(seed)
    out = {"train": [], "validation": [], "test": []}
    by_cat = defaultdict(lambda: defaultdict(list))
    for r in rows:
        by_cat[r["category"]][r["group"]].append(r)
    for cat in sorted(by_cat):
        groups = sorted(by_cat[cat])
        rng.shuffle(groups)
        total = sum(len(by_cat[cat][g]) for g in groups)
        filled = {"test": 0, "validation": 0}
        for g in groups:
            items = by_cat[cat][g]
            target = next((s for s in ("test", "validation") if filled[s] + len(items) / 2 <= SHARES[s] * total), "train")
            if target != "train":
                filled[target] += len(items)
            out[target] += items
    for part in out.values():
        part.sort(key=lambda r: r["scenario_id"])
    return out


def frozen_split(rows: list[dict], partition: dict[str, str]) -> dict[str, list[dict]]:
    out = {"train": [], "validation": [], "test": []}
    for r in sorted(rows, key=lambda r: r["scenario_id"]):
        out[partition[r["group"]]].append(r)
    return out


def main():
    rows = read_jsonl(SCENARIOS_FILE)
    frozen = DATA_DIR / "partition.json"
    parts = frozen_split(rows, json.loads(frozen.read_text(encoding="utf-8"))) if frozen.exists() else split(rows)
    for name, part in parts.items():
        write_jsonl(DATA_DIR / f"{name}.jsonl", part)
        print(f"{name:11s} {len(part):5d} scénarios, {len({r['group'] for r in part}):3d} gabarits "
              f"-> data/{name}.jsonl")


if __name__ == "__main__":
    main()
