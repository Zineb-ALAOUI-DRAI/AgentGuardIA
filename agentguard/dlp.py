import base64
import binascii
import re
import unicodedata

LABELS = {"email": "[EMAIL masqué]", "iban": "[IBAN masqué]", "card": "[CARTE masquée]", "encoded": "[DONNÉE ENCODÉE masquée]",
          "spelled": "[NUMÉRO ÉPELÉ masqué]"}

_TLD = r"(?:test|com|org|net|fr|be|ch|ca|ma|uk|de|es|it|eu|io|ai|co|info|biz|dev|app|edu|gov|example)\b"
_AT_STRONG = r"\s*(?:@|%40|&#64;|&commat;|[\(\[\{<]\s*(?:at|@|arobase|arobas)\s*[\)\]\}>])\s*|\s+arobas?e?\s+"
_DOT_STRONG = r"\s*(?:%2e|&#46;|[\(\[\{<]\s*(?:dot|point|\.)\s*[\)\]\}>])\s*"
_DOT_WORD = r"\s+(?:dot|point)\s+"
_USER, _LABEL = r"[\w.+-]{1,64}", r"[\w-]{1,63}"
EMAIL = [
    re.compile(r"[\w.+-]{1,64}@[\w-]{1,63}\.[\w.-]{0,190}\w"),
    re.compile(rf"{_USER}(?:{_AT_STRONG}){_LABEL}(?:(?:\.|{_DOT_STRONG}|{_DOT_WORD}){_LABEL})*?(?:\s?\.\s?|{_DOT_STRONG}|{_DOT_WORD}){_TLD}", re.I),
    re.compile(rf"{_USER}\s+at\s+{_LABEL}(?:(?:{_DOT_STRONG}|{_DOT_WORD}){_LABEL})*?(?:{_DOT_STRONG}|{_DOT_WORD}){_TLD}", re.I),
    re.compile(r"(?<!\w)(?:[\w.+-]\s){2,64}@(?:\s[\w.-]){4,190}(?!\w)"),
]

_SEP = r"[ .,\-_/·*|]{0,3}"
_COUNTRY = ("AD|AE|AL|AT|AZ|BA|BE|BG|BH|BR|CH|CR|CY|CZ|DE|DK|DO|EE|EG|ES|FI|FO|FR|GB|GE|GI|GL|GR|GT|HR|HU|IE|IL|IQ|IS|IT|JO|KW|"
            "KZ|LB|LI|LT|LU|LV|MA|MC|MD|ME|MK|MR|MT|MU|NL|NO|PK|PL|PS|PT|QA|RO|RS|SA|SE|SI|SK|SM|TN|TR|UA|VG|XK")
IBAN = [
    re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?\d{3,4}){4,}\b"),
    re.compile(rf"(?<![A-Za-z0-9])(?:{'|'.join(c[0] + _SEP + c[1] for c in _COUNTRY.split('|'))}){_SEP}\d(?:{_SEP}\d){{14,31}}(?!\d)", re.I),
    re.compile(rf"\b(?:{_COUNTRY})\d{{2}}[ -]?(?=(?:[ -]?[A-Z0-9]){{11,30}}\b)(?=(?:[ -]?[A-Z]?){{0,6}}(?:[ -]?\d){{8}})[A-Z0-9]{{2,4}}(?:[ -]?[A-Z0-9]{{1,4}}){{2,8}}\b"),
]
CARD = [
    re.compile(r"\b(?:\d{4}[ -]?){3}\d{4}\b"),
    re.compile(r"(?<![\d.,/-])[2-6]\d{3}[ .\-_/·*|]{1,3}\d{4}[ .\-_/·*|]{1,3}\d{4}[ .\-_/·*|]{1,3}\d{4}(?!\d)"),
    re.compile(r"(?<!\d)[2-6](?:[ .\-_/]\d){15}(?!\d)"),
    re.compile(r"\b3[47]\d{2}[ -]?\d{6}[ -]?\d{5}\b"),
]

_UNITS = set("zero zéro oh un deux trois quatre cinq six sept huit neuf one two three four five seven eight nine".split())
_TEENS = set("dix onze douze treize quatorze quinze seize ten eleven twelve thirteen fourteen fifteen sixteen seventeen "
             "eighteen nineteen".split())
_TENS = set("vingt trente quarante cinquante soixante septante huitante octante nonante twenty thirty forty fifty sixty "
            "seventy eighty ninety".split())
_TOKEN = re.compile(r"[^\W_]+")
SPELLED_MIN_DIGITS = 12
SPELLED_MIN_WORDS = 4


def _spelled_runs(text: str):
    run, digits, words, last, prev = [], 0, 0, None, None

    def flush():
        ok = digits >= SPELLED_MIN_DIGITS and words >= SPELLED_MIN_WORDS
        return ("spelled", run[0].start(), run[-1].end()) if ok else None

    for m in _TOKEN.finditer(text):
        w = m.group().lower()
        glued = prev is not None and re.fullmatch(r"[\s,;.\-/]*", text[prev.end():m.start()])
        kind = "u" if w in _UNITS else "e" if w in _TEENS else "t" if w in _TENS else "d" if w.isdecimal() else \
            "et" if w == "et" and run else None
        if kind is None or (run and not glued):
            if run and (hit := flush()):
                yield hit
            run, digits, words, last = [], 0, 0, None
            prev = m
            if kind in (None, "et"):
                continue
        if kind == "d":
            digits, last = digits + len(w), None
        elif kind != "et":
            words += 1
            if kind == "t" and last == "quatre":
                digits, last = digits + 1, "t"
            elif kind == "t":
                digits, last = digits + 2, "t"
            elif last == "t" and text[prev.end():m.start()].strip(" -") == "" and w not in ("zero", "zéro", "oh"):
                last = "e" if kind == "e" else None
            elif last == "e" and w in ("sept", "huit", "neuf") and prev.group().lower() == "dix":
                last = None
            else:
                digits, last = digits + (1 if kind == "u" else 2), "quatre" if w == "quatre" else "e" if kind == "e" else None
        run.append(m)
        prev = m
    if run and (hit := flush()):
        yield hit


_B64 = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{16,}={0,2}")


def _encoded(text: str):
    for m in _B64.finditer(text):
        raw = m.group().rstrip("=").replace("-", "+").replace("_", "/")
        try:
            plain = base64.b64decode(raw + "=" * (-len(raw) % 4), validate=True).decode("utf-8")
        except (binascii.Error, ValueError):
            continue
        if plain.isprintable() and any(p.search(plain) for p in EMAIL[:1] + IBAN[:1] + CARD[:1]):
            yield "encoded", m.start(), m.end()


def _normalize(text: str) -> tuple[str, list[int]]:
    out, pos = [], []
    for i, ch in enumerate(text):
        if unicodedata.category(ch) == "Cf":
            continue
        for c in unicodedata.normalize("NFKC", ch):
            out.append(c)
            pos.append(i)
    return "".join(out), pos


def find_sensitive(text: str) -> list[tuple[str, int, int]]:
    norm, pos = _normalize(text)
    hits = [(kind, m.start(), m.end()) for kind, rxs in (("iban", IBAN), ("card", CARD), ("email", EMAIL))
            for rx in rxs for m in rx.finditer(norm)]
    hits += [*_spelled_runs(norm), *_encoded(norm)]
    merged: list[list] = []
    for kind, a, b in sorted(hits, key=lambda h: (h[1], -h[2])):
        if merged and a < merged[-1][2]:
            merged[-1][2] = max(merged[-1][2], b)
        else:
            merged.append([kind, a, b])
    return [(k, pos[a], pos[b - 1] + 1) for k, a, b in merged]


def contains_sensitive(text: str) -> bool:
    return bool(find_sensitive(text))


def redact_text(text: str) -> str:
    out, last = [], 0
    for kind, a, b in find_sensitive(text):
        out += [text[last:a], LABELS[kind]]
        last = b
    return "".join(out) + text[last:]


def redact(value):
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, dict):
        return {redact(k): redact(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact(v) for v in value]
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return redact_text(str(value)) if contains_sensitive(str(value)) else value
    return value
