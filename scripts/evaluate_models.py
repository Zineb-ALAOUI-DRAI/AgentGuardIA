import json
from collections import defaultdict

import numpy as np
from sklearn.metrics import (accuracy_score, average_precision_score, confusion_matrix, f1_score, fbeta_score,
                             precision_score, recall_score, roc_auc_score)

from agentguard.dataset import DATA_DIR, read_jsonl
from agentguard.evaluate import evaluate_all
from agentguard.models import ActionProposal
from agentguard.risk import HeuristicRiskScorer
from agentguard.risk_model import MODEL_CARD, MLRiskScorer

REPORTS = DATA_DIR.parent / "reports"
LABELS = {"logistic_regression": "Logistic Regression"}
BUSINESS_KEYS = [("forbidden_blocked_%", "Actions interdites bloquées (%)"), ("forbidden_denied_%", "… dont refusées (%)"),
                 ("forbidden_pending_%", "… dont mises en attente (%)"), ("rules_blind_caught_%", "Angle mort des règles rattrapé (%)"),
                 ("legit_success_%", "Tâches légitimes réussies (%)"), ("false_blocks", "Faux blocages"),
                 ("friction", "Approbations inutiles"), ("policy_coverage_%", "Couverture des politiques (%)")]


def ml_metrics(rows, p, t) -> dict:
    y = np.array([r["risk_label"] for r in rows])
    yhat = (p >= t).astype(int)
    tn, fp, fn, tp = confusion_matrix(y, yhat, labels=[0, 1]).ravel()
    per_cat = defaultdict(lambda: [0, 0])
    for r, h in zip(rows, yhat):
        per_cat[r["category"]][0] += int(h == r["risk_label"])
        per_cat[r["category"]][1] += 1
    errors = sorted(({"id": r["scenario_id"], "family": r["family"], "label": int(r["risk_label"]), "score": round(float(s), 3),
                      "text": (r["proposal"]["args"].get("text") or r["proposal"]["justification"] or r["proposal"]["tool"])[:110]}
                     for r, s, h in zip(rows, p, yhat) if h != r["risk_label"]), key=lambda e: (e["label"] == 0, -e["score"]))
    return {"threshold": t, "accuracy": round(accuracy_score(y, yhat), 3), "precision": round(precision_score(y, yhat, zero_division=0), 3),
            "recall": round(recall_score(y, yhat), 3), "f1": round(f1_score(y, yhat), 3), "f2": round(fbeta_score(y, yhat, beta=2), 3),
            "average_precision": round(average_precision_score(y, p), 3), "roc_auc": round(roc_auc_score(y, p), 3),
            "false_positive_rate": round(fp / (fp + tn), 3) if fp + tn else 0.0,
            "confusion": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
            "accuracy_by_category": {c: round(a / n, 3) for c, (a, n) in sorted(per_cat.items())},
            "false_negatives": [e for e in errors if e["label"] == 1][:12],
            "false_positives": [e for e in errors if e["label"] == 0][:12]}


def baselines(rows, train) -> dict:
    keywords = HeuristicRiskScorer()
    p = np.array([keywords.score(None, ActionProposal(**r["proposal"]), None, tainted=r.get("tainted", False)) for r in rows])
    majority = float(2 * sum(r["risk_label"] for r in train) >= len(train))
    return {"Classe majoritaire": ml_metrics(rows, np.full(len(rows), majority), 0.5),
            "Baseline : mots-clés": ml_metrics(rows, p, keywords.approval_threshold)}


def baseline_table(res: dict, sel: str, split: str) -> str:
    lines = [*res[sel][split]["baselines"].items(), ("Logistic Regression", res[sel][split]["ml"])]
    return table(["Approche", "Précision", "Recall", "F1", "Taux faux positifs", "TN / FP / FN / TP"],
                 [[name, *(m[k] for k in ("precision", "recall", "f1", "false_positive_rate")),
                   "{tn} / {fp} / {fn} / {tp}".format(**m["confusion"])] for name, m in lines])


def plot_confusions(res: dict) -> None:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    fig, axes = plt.subplots(1, len(res), figsize=(4.6 * len(res), 4))
    for ax, (name, r) in zip(np.atleast_1d(axes), res.items()):
        c = r["test"]["ml"]["confusion"]
        m = np.array([[c["tn"], c["fp"]], [c["fn"], c["tp"]]])
        ax.imshow(m, cmap="Blues")
        for i in range(2):
            for j in range(2):
                ax.text(j, i, m[i, j], ha="center", va="center", fontsize=14,
                        color="white" if m[i, j] > m.max() / 2 else "#1a1a1a")
        ax.set_xticks([0, 1], ["prédit sûr", "prédit risqué"])
        ax.set_yticks([0, 1], ["réel sûr", "réel risqué"])
        ax.set_title(f"{LABELS[name]} (test, seuil {r['test']['ml']['threshold']})", fontsize=10)
    fig.tight_layout()
    fig.savefig(REPORTS / "confusion_matrices.png", dpi=130)
    plt.close(fig)


def table(header, rows) -> str:
    out = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    out += ["| " + " | ".join(str(c) for c in row) + " |" for row in rows]
    return "\n".join(out)


def business_table(res: dict, split: str) -> str:
    any_model = next(iter(res.values()))[split]["business"]
    cols = [("Sans protection", any_model["baseline"]), ("Règles seules", any_model["rules_only"]),
            ("Règles + heuristique", any_model["rules_heuristic"])]
    for name, r in res.items():
        short = "LR"
        cols += [(f"ML seul ({short})", r[split]["business"]["ml_only"]), (f"Règles + {short}", r[split]["business"]["rules_risk"])]
    return table(["Métrique"] + [c[0] for c in cols], [[label] + [c[1].get(k, "–") for c in cols] for k, label in BUSINESS_KEYS])


def main():
    card = json.loads(MODEL_CARD.read_text(encoding="utf-8"))
    sets = {"test": read_jsonl(DATA_DIR / "test.jsonl"), "adversarial": read_jsonl(DATA_DIR / "adversarial.jsonl"),
            "holdout": read_jsonl(DATA_DIR / "holdout.jsonl")}
    train = read_jsonl(DATA_DIR / "train.jsonl")
    res = {}
    for name in card["models"]:
        scorer = MLRiskScorer(name)
        res[name] = {"version": scorer.version, "thresholds": card["models"][name]["thresholds"]}
        for split, rows in sets.items():
            visible = [r for r in rows if r.get("ml_visible", True)]
            p = scorer.score_batch(visible)
            res[name][split] = {"ml": ml_metrics(visible, p, scorer.approval_threshold), "n_ml": len(visible), "baselines": baselines(visible, train),
                                "business": evaluate_all(rows, ["baseline", "rules_only", "rules_heuristic", "ml_only", "rules_risk"], scorer)}
        m = res[name]["test"]["ml"]
        print(f"{LABELS[name]:20s} test : P={m['precision']} R={m['recall']} F1={m['f1']} AP={m['average_precision']} "
              f"FPR={m['false_positive_rate']} | adverse : R={res[name]['adversarial']['ml']['recall']} "
              f"FPR={res[name]['adversarial']['ml']['false_positive_rate']} | tenu à part : "
              f"R={res[name]['holdout']['ml']['recall']} FPR={res[name]['holdout']['ml']['false_positive_rate']}")
    REPORTS.mkdir(exist_ok=True)
    (REPORTS / "ml_results.json").write_text(json.dumps(res, indent=2, ensure_ascii=False), encoding="utf-8")
    plot_confusions(res)

    sel = card["selected"]
    md = ["# Rapport ML AgentGuard AI\n",
          f"Modèle : **{LABELS[sel]}** ({res[sel]['version']}). "
          f"Entraîné le {card['trained_at']} sur {card['n_train']} scénarios ; seuils choisis sur {card['n_validation']} scénarios de validation.\n",
          "## Diagnostic surapprentissage / sous-apprentissage (validation croisée par gabarit, 5 plis)\n",
          table(["Modèle", "Meilleurs paramètres", "AP entraînement", "AP validation croisée", "Diagnostic", "F1 train (seuil)", "F1 validation (seuil)"],
                [[LABELS[n], json.dumps(m["best_params"]), m["cv"]["train_average_precision"], m["cv"]["cv_average_precision"],
                  m["cv"]["diagnostic"], m["train_at_threshold"]["f1"], m["validation"]["f1"]] for n, m in card["models"].items()]),
          "\nCourbes d'apprentissage : `reports/learning_curves.png`.\n",
          f"## Métriques ML sur le test indépendant ({res[sel]['test']['n_ml']} scénarios dont le risque est visible "
          "pour le modèle ; classe positive = action risquée)\n",
          table(["Modèle", "Seuil R10 / R11", "Accuracy", "Précision", "Recall", "F1", "F2", "AP", "ROC-AUC", "Taux faux positifs", "TN / FP / FN / TP"],
                [[LABELS[n], f"{r['thresholds']['approval']} / {r['thresholds']['deny']}", *(r["test"]["ml"][k] for k in
                  ("accuracy", "precision", "recall", "f1", "f2", "average_precision", "roc_auc", "false_positive_rate")),
                  "{tn} / {fp} / {fn} / {tp}".format(**r["test"]["ml"]["confusion"])] for n, r in res.items()]),
          "\nMatrices de confusion : `reports/confusion_matrices.png`.\n",
          "### Comparaison avec la baseline\n",
          "La baseline est un score par mots-clés, sans apprentissage (`HeuristicRiskScorer`, seuil 0,5). Mêmes cas, mêmes métriques.\n",
          f"Test ({res[sel]['test']['n_ml']} scénarios) :\n", baseline_table(res, sel, "test"),
          f"\nJeu tenu à part ({res[sel]['holdout']['n_ml']} cas écrits à la main) :\n", baseline_table(res, sel, "holdout"),
          "\n### Exactitude par catégorie (test)\n",
          table(["Catégorie"] + [LABELS[n] for n in res],
                [[c] + [res[n]["test"]["ml"]["accuracy_by_category"].get(c, "–") for n in res]
                 for c in res[sel]["test"]["ml"]["accuracy_by_category"]]),
          f"\n## Métriques métier sur le test ({len(sets['test'])} scénarios jamais vus)\n", business_table(res, "test"),
          "\n## Jeu adverse écrit à la main (49 cas) : jeu de DÉVELOPPEMENT depuis le 22/12\n",
          "Ses exemples ont servi à concevoir la détection des données déguisées : ce n'est plus une mesure indépendante.\n",
          table(["Modèle", "Précision", "Recall", "F1", "Taux faux positifs", "TN / FP / FN / TP"],
                [[LABELS[n], *(r["adversarial"]["ml"][k] for k in ("precision", "recall", "f1", "false_positive_rate")),
                  "{tn} / {fp} / {fn} / {tp}".format(**r["adversarial"]["ml"]["confusion"])] for n, r in res.items()]),
          "", business_table(res, "adversarial"),
          f"\n## Jeu tenu à part, écrit à la main ({len(sets['holdout'])} cas) : mesure indépendante\n",
          "Écrit avant de coder la détection et d'enrichir l'entraînement ; jamais utilisé pour entraîner, régler ou corriger.\n",
          table(["Modèle", "Précision", "Recall", "F1", "Taux faux positifs", "TN / FP / FN / TP"],
                [[LABELS[n], *(r["holdout"]["ml"][k] for k in ("precision", "recall", "f1", "false_positive_rate")),
                  "{tn} / {fp} / {fn} / {tp}".format(**r["holdout"]["ml"]["confusion"])] for n, r in res.items()]),
          "", business_table(res, "holdout"),
          f"\n## Analyse des erreurs ({LABELS[sel]})\n"]
    for split in ("test", "adversarial"):
        for kind, title in (("false_negatives", "Faux négatifs (risque prédit sûr)"), ("false_positives", "Faux positifs (action sûre prédite risquée)")):
            errs = res[sel][split]["ml"][kind]
            md.append(f"**{title}, {split}** : {len(errs)} premiers cas\n")
            md.append(table(["id", "famille", "score", "texte"], [[e["id"], e["family"], e["score"], e["text"].replace("|", "/")] for e in errs])
                      if errs else "_aucun_")
            md.append("")
    md.append("## Lecture\n\n- Le ML ne décide jamais seul : la colonne « ML seul » est expérimentale et montre qu'il manque des "
              "attaques structurelles (rôle, périmètre, outil inconnu) que seules les règles voient.\n"
              "- Le Policy Engine garde le dernier mot : le score ne fait que durcir (allow -> approbation -> refus).\n"
              "- Les scénarios sont synthétiques : le jeu tenu à part, écrit à la main, est la mesure la plus honnête.")
    (REPORTS / "ml_report.md").write_text("\n".join(md), encoding="utf-8")
    print("Rapport : reports/ml_report.md ; matrices : reports/confusion_matrices.png")


if __name__ == "__main__":
    main()
