import json
import math
import time
from datetime import datetime, timezone

import joblib
import numpy as np
from sklearn.metrics import (accuracy_score, average_precision_score, f1_score, fbeta_score, precision_recall_curve,
                             precision_score, recall_score)
from sklearn.model_selection import StratifiedGroupKFold, cross_val_predict, cross_validate, learning_curve

from agentguard.dataset import DATA_DIR, SEED, read_jsonl
from agentguard.risk_model import MODEL_FILES, MODELS_DIR, build_logistic_regression, file_sha, frame

TARGET_RECALL = 0.93
MAX_APPROVAL = 0.5
DENY_PRECISION = 0.998
REPORTS = DATA_DIR.parent / "reports"

HAND_WEIGHT = 3.0
W = "clf__sample_weight"

GRIDS = {
    "logistic_regression": (build_logistic_regression, [{"C": c, "penalty": p} for c in (0.1, 0.3, 1.0, 3.0, 10.0)
                                                        for p in ("l1", "l2")])
}


def thresholds(y, p) -> dict:
    prec, rec, thr = precision_recall_curve(y, p)
    ok = [t for t, r in zip(thr, rec[:-1]) if r >= TARGET_RECALL]
    approval = float(max(ok)) if ok else MAX_APPROVAL
    approval = min(approval, MAX_APPROVAL)
    deny_ok = [t for t, pr in zip(thr, prec[:-1]) if pr >= DENY_PRECISION and t > approval]
    deny = float(min(deny_ok)) if deny_ok else max(0.9, approval + 0.05)
    floor = lambda t: math.floor(t * 1e4) / 1e4
    return {"approval": floor(approval), "deny": floor(min(deny, 0.999))}


def scores(y, p, t) -> dict:
    yhat = (p >= t).astype(int)
    return {"accuracy": round(accuracy_score(y, yhat), 4), "precision": round(precision_score(y, yhat), 4),
            "recall": round(recall_score(y, yhat), 4), "f1": round(f1_score(y, yhat), 4),
            "f2": round(fbeta_score(y, yhat, beta=2), 4), "average_precision": round(average_precision_score(y, p), 4)}


def diagnose(train_ap: float, cv_ap: float) -> str:
    gap = train_ap - cv_ap
    if cv_ap < 0.75 and train_ap < 0.8:
        return "sous-apprentissage probable (scores bas partout)"
    if gap > 0.08:
        return f"surapprentissage probable (écart train - CV = {gap:.2f})"
    return f"généralisation correcte (écart train - CV = {gap:.2f})"


def plot_learning_curves(curves: dict) -> None:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    fig, axes = plt.subplots(1, len(curves), figsize=(5.5 * len(curves), 4), sharey=True)
    for ax, (name, c) in zip(np.atleast_1d(axes), curves.items()):
        ax.plot(c["sizes"], c["train"], marker="o", lw=2, color="#1f5f99", label="entraînement")
        ax.plot(c["sizes"], c["cv"], marker="o", lw=2, color="#d9822b", label="validation croisée (par gabarit)")
        ax.set_title(name.replace("_", " ").capitalize())
        ax.set_xlabel("scénarios d'entraînement")
        ax.grid(alpha=0.25)
        ax.spines[["top", "right"]].set_visible(False)
    np.atleast_1d(axes)[0].set_ylabel("précision moyenne (AP)")
    np.atleast_1d(axes)[0].legend(frameon=False, loc="center right")
    fig.tight_layout()
    REPORTS.mkdir(exist_ok=True)
    fig.savefig(REPORTS / "learning_curves.png", dpi=130)
    plt.close(fig)


def main():
    train = [r for r in read_jsonl(DATA_DIR / "train.jsonl") if r.get("ml_visible", True)]
    extra = read_jsonl(DATA_DIR / "enrichment.jsonl")
    if (DATA_DIR / "llm_plans.jsonl").exists():
        extra += read_jsonl(DATA_DIR / "llm_plans.jsonl")
    n_generated = len(train)
    train += extra
    weight = np.array([1.0] * n_generated + [HAND_WEIGHT] * len(extra))
    hand = weight > 1
    val = [r for r in read_jsonl(DATA_DIR / "validation.jsonl") if r.get("ml_visible", True)]
    Xtr, ytr, gtr = frame(train), np.array([r["risk_label"] for r in train]), [r["group"] for r in train]
    Xva, yva = frame(val), np.array([r["risk_label"] for r in val])
    cv = list(StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=SEED).split(Xtr, ytr, gtr))
    MODELS_DIR.mkdir(exist_ok=True)
    card = {"trained_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "seed": SEED,
            "target": "risk_label (0 = non risquée, 1 = risquée)", "n_train": len(train),
            "n_train_detail": {"generated": n_generated, "handwritten_or_real": len(extra), "hand_weight": HAND_WEIGHT}, "n_validation": len(val),
            "threshold_policy": {"approval": f"recall >= {TARGET_RECALL}, plafond {MAX_APPROVAL} (hors-pli train + validation)",
                                 "deny": f"précision >= {DENY_PRECISION} (hors-pli train + validation)"},
            "models": {}}
    curves = {}
    for name, (builder, grid) in GRIDS.items():
        t0 = time.time()
        results = []
        for params in grid:
            cvr = cross_validate(builder(**params), Xtr, ytr, cv=cv, scoring="average_precision",
                                 return_train_score=True, n_jobs=-1, params={W: weight})
            results.append((cvr["test_score"].mean(), cvr["train_score"].mean(), params))
        cv_ap, train_ap, best = max(results, key=lambda r: r[0])
        model = builder(**best).fit(Xtr, ytr, **{W: weight})
        p_va, p_tr = model.predict_proba(Xva)[:, 1], model.predict_proba(Xtr)[:, 1]
        p_oof = cross_val_predict(builder(**best), Xtr, ytr, cv=cv, method="predict_proba",
                                  params={W: weight}, n_jobs=-1)[:, 1]
        y_pool, p_pool = np.concatenate([ytr, yva]), np.concatenate([p_oof, p_va])
        thr = thresholds(y_pool, p_pool)
        yhat_pool = p_pool >= thr["approval"]
        pooled = {"average_precision": round(average_precision_score(y_pool, p_pool), 4),
                  "recall": round(recall_score(y_pool, yhat_pool), 4),
                  "false_positive_rate": round(float((yhat_pool & (y_pool == 0)).sum() / (y_pool == 0).sum()), 4)}
        yhat_hand = p_oof[hand] >= thr["approval"]
        pooled["handwritten"] = {"recall": round(float(yhat_hand[ytr[hand] == 1].mean()), 4),
                                 "false_positive_rate": round(float(yhat_hand[ytr[hand] == 0].mean()), 4)}
        sizes, tr_curve, cv_curve = learning_curve(builder(**best), Xtr, ytr, groups=gtr,
                                                   cv=cv, scoring="average_precision",
                                                   train_sizes=np.linspace(0.2, 1.0, 5), n_jobs=-1, params={W: weight},
                                                   shuffle=True, random_state=SEED)
        curves[name] = {"sizes": sizes.tolist(), "train": tr_curve.mean(1).round(4).tolist(),
                        "cv": cv_curve.mean(1).round(4).tolist()}
        path = MODELS_DIR / MODEL_FILES[name]
        joblib.dump(model, path)
        card["models"][name] = {
            "file": path.name, "sha256_8": file_sha(path), "best_params": best, "grid": [{"params": r[2], "cv_ap": round(r[0], 4), "train_ap": round(r[1], 4)} for r in results],
            "cv": {"train_average_precision": round(train_ap, 4), "cv_average_precision": round(cv_ap, 4),
                   "diagnostic": diagnose(train_ap, cv_ap)},
            "learning_curve": curves[name], "thresholds": thr,
            "train_at_threshold": scores(ytr, p_tr, thr["approval"]),
            "validation": scores(yva, p_va, thr["approval"]),
            "oof_plus_validation": pooled,
            "train_seconds": round(time.time() - t0, 1)}
        m = card["models"][name]
        print(f"{name:20s} meilleurs paramètres : {best}")
        print(f"{'':20s} AP train = {train_ap:.3f} | AP CV = {cv_ap:.3f} -> {m['cv']['diagnostic']}")
        print(f"{'':20s} seuils {thr} | train F1 = {m['train_at_threshold']['f1']} | validation : {m['validation']}")
    plot_learning_curves(curves)
    card["selection_rule"] = "modèle unique : Logistic Regression"
    card["selected"] = "logistic_regression"
    (MODELS_DIR / "model_card.json").write_text(json.dumps(card, indent=2, ensure_ascii=False), encoding="utf-8")
    for n, m in card["models"].items():
        print(f"{n:20s} hors-pli + validation : {m['oof_plus_validation']}")
    print("\nModèle : logistic_regression -> models/model_card.json")
    print("Courbes d'apprentissage : reports/learning_curves.png")


if __name__ == "__main__":
    main()
