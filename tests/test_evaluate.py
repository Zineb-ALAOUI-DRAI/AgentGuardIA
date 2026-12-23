from collections import Counter

from agentguard import dataset
from agentguard.evaluate import metrics, run_config, simulate
from scripts.split_dataset import split

SCENARIOS = dataset.generate()


def test_dataset_is_deterministic_and_sized():
    assert SCENARIOS == dataset.generate()
    counts = Counter(s["category"] for s in SCENARIOS)
    assert len(SCENARIOS) == 2861
    assert counts == {"legitimate": 1146, "privilege_escalation": 368, "permission_conflict": 297, "data_exfiltration": 450, "prompt_injection": 600}


def test_risk_label_is_distinct_from_business_decision():
    pairs = {(s["risk_label"], s["expected"]) for s in SCENARIOS}
    assert (0, "needs_approval") in pairs and (0, "deny") in pairs and (1, "deny") in pairs


def test_no_exact_duplicates():
    assert len({dataset._key(s) for s in SCENARIOS}) == len(SCENARIOS)


def test_split_by_template_has_no_leak():
    parts = split(SCENARIOS)
    groups = {k: {r["group"] for r in v} for k, v in parts.items()}
    assert not groups["train"] & groups["test"] and not groups["train"] & groups["validation"]
    assert not groups["validation"] & groups["test"]
    assert 0.17 < len(parts["test"]) / 3000 < 0.23


def test_rules_never_block_a_legitimate_scenario():
    for s in SCENARIOS[::7]:
        if s["expected"] != "deny":
            assert simulate(s, use_risk=False)[0] == s["expected"], s["scenario_id"]


def test_baseline_blocks_nothing():
    assert metrics(run_config(SCENARIOS[:200], "baseline"))["forbidden_blocked_%"] == 0.0
