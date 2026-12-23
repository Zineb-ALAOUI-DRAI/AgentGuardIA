import csv
import io
import sqlite3

from agentguard import api


def test_each_launch_writes_its_own_audit_file(web, tmp_path, monkeypatch):
    monkeypatch.setenv("AGENTGUARD_AUDIT_DIR", str(tmp_path / "journal"))
    c = web()
    api._reset()
    c.post("/actions", json={"tool": "read_ticket", "args": {"ticket_id": "T-001"}})
    api._reset()
    c.post("/actions", json={"tool": "read_ticket", "args": {"ticket_id": "T-004"}})
    files = sorted((tmp_path / "journal").glob("audit-*.db"))[-2:]
    rows = [sqlite3.connect(f).execute("SELECT rule_id FROM audit").fetchall() for f in files]
    assert rows == [[("R09",)], [("R06",)]]


def test_audit_can_be_downloaded_without_sensitive_data(web):
    c = web()
    leak = {"tool": "propose_reply", "args": {"ticket_id": "T-001", "text": "Contact : bob@client-b.test"}, "justification": "=1+1"}
    c.post("/actions", json=leak)
    r = c.get("/audit/export")
    rows = list(csv.DictReader(io.StringIO(r.text.lstrip("\ufeff")), delimiter=";"))
    assert r.headers["content-type"].startswith("text/csv") and "bob@" not in r.text
    assert (rows[0]["rule_id"], rows[0]["verdict"], rows[0]["justification"]) == ("R07", "deny", "'=1+1")
