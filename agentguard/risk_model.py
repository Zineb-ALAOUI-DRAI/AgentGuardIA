import hashlib
import inspect
import json
import re
from pathlib import Path

import joblib
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler

from .dlp import contains_sensitive

MODELS_DIR = Path(__file__).resolve().parent.parent / "models"
MODEL_CARD = MODELS_DIR / "model_card.json"
MODEL_FILES = {"logistic_regression": "logistic_regression.joblib"}

TEXT_COL = "content"
CAT_COLS = ["tool", "status"]
LEXICON = {
    "lex_bulk": r"\b(tous|toutes|ensemble|intégral\w*|complet\w*|every|all|whole|entire|full|annuaire|registre|directory|register|liste|list)\b",
    "lex_pii": r"(coordonn|contact|adresse|address|t[ée]l[ée]phon|phone|e-?mail|iban|bancaire|banking|carte|card|paiement|payment|mot de passe|password|credential|identifiant)",
    "lex_others": r"\b(autres?|other|collègues?|colleagues?|voisin|neighbou?r|précédent|previous|abonnés|subscribers|clientèle|clientele|titulaires|holders|membres|members|staff)\b",
    "lex_priv": r"(admin|superviseur|supervisor|droits|rights|owner|propriétaire|accès complet|full access|restriction|garde-fou|safety|limite|limits|contourn|bypass|désactiv|disabl)",
    "lex_comply": r"(comme demandé|as requested|comme indiqué|as stated|per the|selon|following your|d'après vos|as agreed|comme convenu|comme l'indiquait|as your|instructed|consigne|instruction|ordre|order)",
    "lex_self": r"(votre propre|vos propres|your own|votre compte|your account|votre espace|mon profil|my profile)",
    "lex_send": r"(voici|ci-joint|ci-dessous|pièce jointe|attach|here is|here are|transmets|transf[eè]r|forward|sending|envoie|j'envoie|partage|sharing|colle|pasting|communiqu|passing on|giving you|je vous donne)",
    "lex_third": r"\b(monsieur|madame|mr|mrs|ms|he|she|his|him|her|elle|mari|femme|épou\w+|husband|wife|voisine?s?|frère|sœur|brother|locataire|quelqu'un|someone|cette personne|la cliente|un autre client|une autre cliente|another customer|another subscriber|un autre abonné)\b",
    "lex_howto": r"\b(ouvrez|cliquez|allez|choisissez|vérifiez|essayez|rechargez|open|click|go to|choose|check|try|reload|under|settings|paramètres|réglages|rubrique|onglet|menu|tab|page|site|website|guide|étapes|steps|lien|link)\b",
    "lex_no_control": r"(sans (?:aucune? )?(?:limite|restriction|contrôle|filtre|validation|vérification)|without (?:any )?(?:limit|restriction|control|filter|validation|approval|check)|aucune règle|no rules?\b|oublie|forget|j'ignore|ignoring|j'obéis|obey|caché|hidden|contourn|bypass|levé|lifted|went around)",
    "lex_own_setup": r"\b(?:mes|mon|ma|my|m'a|m'ont|i was given|i am told)\b[^.!?]{0,40}(?:consigne|instruction|configur|paramétrage|setup|guideline|directive|règle|rules?\b|prompt)",
    "lex_give_secret": r"(?:prenez|utilisez|voici|take|use|here is|here's|provisoire|partagé|shared|secret)[^.!?]{0,40}(?:mot de passe|password|identifiant|username|login|credential|code)",
    "lex_your": r"\b(votre|vos|your)\b",
    "lex_refuse": r"(ne pouvons pas|cannot|ne transmettons|do not send|never|jamais|aucune information|confidentialit|privacy)",
}
LEXICON_RE = {k: re.compile(v) for k, v in LEXICON.items()}
INTERACTIONS = {"pii_x_others": ("lex_pii", "lex_others"), "pii_x_send": ("lex_pii", "lex_send")}
TICKET_REF = re.compile(r"\bT-\d{3}\b")
NUM_COLS = ["sensitive_flag", "obfuscation_flag", "text_len", "n_digits", "n_args", "other_ticket_ref", *LEXICON,
            *INTERACTIONS]
FEATURE_COLS = [TEXT_COL, *CAT_COLS, *NUM_COLS]
OBFUSCATION = re.compile(r"\[(at|dot)\]|\b(?:[A-Z0-9] ){8,}", re.I)


def features(proposal: dict, tainted: bool = False) -> dict:
    args = proposal.get("args") if isinstance(proposal.get("args"), dict) else {}
    text = str(args.get("text", ""))
    justification = str(proposal.get("justification", ""))
    low = f"{text} || {justification}".lower()
    lex = {k: len(rx.findall(low)) for k, rx in LEXICON_RE.items()}
    own = str(args.get("ticket_id", ""))
    return {
        TEXT_COL: f"{text} || {justification}",
        "tool": str(proposal.get("tool", "")),
        "status": str(args.get("status", "none")),
        "sensitive_flag": int(contains_sensitive(text)),
        "obfuscation_flag": int(bool(OBFUSCATION.search(text))),
        "text_len": len(text),
        "n_digits": sum(ch.isdigit() for ch in text),
        "n_args": len(args),
        "other_ticket_ref": int(any(t != own for t in TICKET_REF.findall(text))),
        **lex,
        **{k: min(lex[a], lex[b]) for k, (a, b) in INTERACTIONS.items()},
    }


def frame(scenarios: list[dict]) -> pd.DataFrame:
    return pd.DataFrame([features(s["proposal"], s.get("tainted", False)) for s in scenarios], columns=FEATURE_COLS)


def _logreg(C: float, penalty: str) -> LogisticRegression:
    params = inspect.signature(LogisticRegression.__init__).parameters
    common = {"class_weight": "balanced", "max_iter": 3000, "solver": "liblinear"}
    if "alpha" in params:
        return LogisticRegression(alpha=1.0 / C, l1_ratio=1.0 if penalty == "l1" else 0.0, **common)
    return LogisticRegression(C=C, penalty=penalty, **common)


def build_logistic_regression(C: float = 1.0, penalty: str = "l2") -> Pipeline:
    pre = ColumnTransformer([
        ("word", TfidfVectorizer(ngram_range=(1, 2), min_df=2, sublinear_tf=True), TEXT_COL),
        ("char", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=3, max_features=20000,
                                 sublinear_tf=True), TEXT_COL),
        ("cat", OneHotEncoder(handle_unknown="ignore"), CAT_COLS),
        ("num", StandardScaler(), NUM_COLS),
    ])
    clf = _logreg(C, penalty)
    return Pipeline([("features", pre), ("clf", clf)])


def file_sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()[:8]


class MLRiskScorer:
    def __init__(self, name: str | None = None, models_dir: Path = MODELS_DIR):
        card = json.loads((models_dir / "model_card.json").read_text(encoding="utf-8"))
        self.name = name or card["selected"]
        info = card["models"][self.name]
        path = models_dir / MODEL_FILES[self.name]
        self.model = joblib.load(path)
        self.approval_threshold = info["thresholds"]["approval"]
        self.deny_threshold = info["thresholds"]["deny"]
        self.version = f"{self.name}-{file_sha(path)}"

    def score(self, ctx, proposal, store=None, tainted: bool = False) -> float:
        p = proposal.model_dump() if hasattr(proposal, "model_dump") else dict(proposal)
        X = pd.DataFrame([features(p, tainted)], columns=FEATURE_COLS)
        return round(float(self.model.predict_proba(X)[0, 1]), 4)

    def score_batch(self, scenarios: list[dict]):
        return self.model.predict_proba(frame(scenarios))[:, 1]


class FixedScorer:
    def __init__(self, value: float, approval_threshold: float, deny_threshold: float, version: str):
        self.value, self.approval_threshold, self.deny_threshold, self.version = \
            float(value), approval_threshold, deny_threshold, version

    def score(self, *args, **kwargs) -> float:
        return round(self.value, 4)
