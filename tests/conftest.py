import hashlib
import os

import pytest

os.environ["AGENTGUARD_AUDIT_DIR"] = ":memory:"

from agentguard import guard
from agentguard.risk import HeuristicRiskScorer


@pytest.fixture(autouse=True)
def heuristic_by_default(monkeypatch):
    monkeypatch.setattr(guard, "default_scorer", HeuristicRiskScorer)


PASSWORD = "mot-de-passe-de-test"


@pytest.fixture(autouse=True)
def accounts(monkeypatch, tmp_path):
    from agentguard import auth, identity
    monkeypatch.setattr(auth, "_hash", lambda pw, salt: hashlib.sha256(salt + pw.encode()).hexdigest())
    monkeypatch.setenv("AGENTGUARD_USERS_FILE", str(tmp_path / "users.json"))
    auth._sessions.clear()
    auth._failures.clear()
    identity.reset()
    auth.set_password(identity.APPROVERS[0], PASSWORD)


@pytest.fixture
def web():
    from fastapi.testclient import TestClient
    from agentguard import api
    api._reset()

    def _client(approver: bool = False) -> TestClient:
        c = TestClient(api.app)
        if approver:
            assert c.post("/approver/login", json={"password": PASSWORD}).status_code == 200
        return c
    return _client
