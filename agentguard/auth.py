import getpass
import hashlib
import hmac
import json
import os
import secrets
import sys
import threading
import time
from pathlib import Path

from . import identity

USAGE = """python -m agentguard.auth passwd    choisir le mot de passe du superviseur
python -m agentguard.auth reset     en tirer un nouveau"""

SESSION_TTL = 8 * 3600
MAX_FAILURES, LOCK_SECONDS = 5, 60
MIN_LENGTH = 8
_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"

_sessions: dict[str, tuple[str, float]] = {}
_failures: dict[str, tuple[int, float]] = {}
_lock = threading.Lock()


class LoginError(Exception):
    def __init__(self, msg: str, code: int = 401):
        super().__init__(msg)
        self.code = code


def users_file() -> Path:
    default = Path(__file__).resolve().parent.parent / "data" / "users.json"
    return Path(os.environ.get("AGENTGUARD_USERS_FILE") or default)


def _hash(password: str, salt: bytes) -> str:
    return hashlib.scrypt(password.encode("utf-8", "surrogatepass"), salt=salt, n=2**14, r=8, p=1).hex()


def _record(password: str) -> dict:
    salt = secrets.token_bytes(16)
    return {"salt": salt.hex(), "hash": _hash(password, salt)}


def _random_password() -> str:
    return "-".join("".join(secrets.choice(_ALPHABET) for _ in range(4)) for _ in range(3))


def _load() -> dict:
    path = users_file()
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}


def _save(users: dict) -> None:
    path = users_file()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(users, indent=2), encoding="utf-8")
    try:
        path.chmod(0o600)
    except OSError:
        pass


def ensure_accounts(reset: bool = False) -> dict[str, str]:
    with _lock:
        users = {} if reset else _load()
        created = {name: _random_password() for name in identity.APPROVERS if name not in users}
        if created:
            _save({**users, **{name: _record(pw) for name, pw in created.items()}})
        return created


def print_new_accounts(created: dict[str, str]) -> None:
    if not created:
        return
    print("\nMot de passe pour APPROUVER une action (affiché une seule fois, notez-le) :")
    for name, pw in created.items():
        print(f"  {name:15s} {pw}")
    print("Pour en choisir un autre : python -m agentguard.auth passwd\n", flush=True)


def set_password(name: str, password: str) -> None:
    if name not in identity.APPROVERS:
        raise ValueError(f"Compte inconnu : {name}. Comptes : {', '.join(identity.APPROVERS)}")
    if len(password) < MIN_LENGTH:
        raise ValueError(f"Mot de passe trop court ({MIN_LENGTH} caractères au minimum).")
    with _lock:
        _save({**_load(), name: _record(password)})
        for key in [k for k, (who, _) in _sessions.items() if who == name]:
            del _sessions[key]


def verify(name: str, password: str) -> str:
    with _lock:
        count, until = _failures.get(name, (0, 0.0))
        if time.time() < until:
            raise LoginError(f"Trop d'essais : réessayez dans {int(until - time.time()) + 1} s.", 429)
        record = _load().get(name) if name in identity.APPROVERS else None
        salt = bytes.fromhex(record["salt"]) if record else b"compte-inconnu.."
        digest = _hash(password, salt)
        if record and hmac.compare_digest(digest, record["hash"]):
            _failures.pop(name, None)
            return name
        if record:
            count += 1
            _failures[name] = (0, time.time() + LOCK_SECONDS) if count >= MAX_FAILURES else (count, 0.0)
        raise LoginError("Mot de passe incorrect.")


def _key(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def open_session(name: str) -> str:
    token, now = secrets.token_urlsafe(32), time.time()
    with _lock:
        for key in [k for k, (_, end) in _sessions.items() if now > end]:
            del _sessions[key]
        _sessions[_key(token)] = (name, now + SESSION_TTL)
    return token


def session_user(token: str | None) -> str | None:
    name, end = _sessions.get(_key(token or ""), (None, 0.0))
    return name if time.time() < end else None


def close_session(token: str | None) -> None:
    with _lock:
        _sessions.pop(_key(token or ""), None)


def ask_approver() -> str | None:
    name = identity.APPROVERS[0]
    try:
        return verify(name, getpass.getpass(f"Mot de passe de {name} : "))
    except LoginError as exc:
        print(f"❌ {exc}")
    except EOFError:
        pass
    return None


def main() -> None:
    args = sys.argv[1:]
    if args[:1] == ["reset"]:
        print_new_accounts(ensure_accounts(reset=True))
        print("Redémarrez le serveur s'il est lancé : les sessions ouvertes restent valables jusque-là.")
    elif args == ["passwd"]:
        name = identity.APPROVERS[0]
        first = getpass.getpass(f"Nouveau mot de passe de {name} : ")
        if first != getpass.getpass("Encore une fois : "):
            raise SystemExit("Les deux saisies sont différentes : rien n'a changé.")
        try:
            set_password(name, first)
        except ValueError as exc:
            raise SystemExit(str(exc))
        print("Mot de passe changé.")
    else:
        raise SystemExit(USAGE)


if __name__ == "__main__":
    main()
