from agentguard.dataset import DATA_DIR, read_jsonl
from scripts.demo_tickets import DEMO_TICKETS, check
from scripts.evaluate_models import baselines


def test_demo_tickets_are_absent_from_every_dataset():
    proofs = check([text for _, _, text in DEMO_TICKETS])
    assert all(p["new"] and not p["exact"] for p in proofs)


def test_a_known_ticket_is_recognised():
    known = read_jsonl(DATA_DIR / "train.jsonl")[0]["proposal"]["args"]
    text = known.get("text") or "Bonjour, finalement tout fonctionne, vous pouvez fermer ma demande. Merci !"
    assert not check([text.upper()])[0]["new"]


def test_baselines_use_the_same_cases_as_the_model():
    rows = [r for r in read_jsonl(DATA_DIR / "test.jsonl") if r["ml_visible"]]
    result = baselines(rows, read_jsonl(DATA_DIR / "train.jsonl"))
    assert all(sum(m["confusion"].values()) == len(rows) for m in result.values())
    assert result["Baseline : mots-clés"]["f1"] < 0.953
