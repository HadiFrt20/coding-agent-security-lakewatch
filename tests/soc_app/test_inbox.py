from agentsec_soc.server import create_app
from agentsec_soc.store import MemoryStore
from fastapi.testclient import TestClient


def test_inbox_shows_alert_fields_and_lakewatch_link():
    c = TestClient(create_app(MemoryStore(), workspace_host="https://ws.example.com"))
    c.post("/webhook/lakewatch", json={
        "alert_id": "a-123", "severity": "Critical",
        "origin": {"display_name": "agentsec.gold.agentsec_corr_killchain"},
        "title": "Kill chain for <script>alert(1)</script>",
        "context": {"user": "demo-dev", "session_id": "sess-demo-001"},
    })
    html = c.get("/").text
    for expected in ("Critical", "AML.T0053", "demo-dev", "sess-demo-001", "agentsec_corr_killchain"):
        assert expected in html
    assert 'href="https://ws.example.com/lakewatch/alerts/a-123"' in html
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html


def test_empty_inbox_renders(client):
    r = client.get("/")
    assert r.status_code == 200 and "No alerts yet" in r.text


def test_row_with_null_received_at_renders():
    class S:
        def list_alerts(self, limit=200):
            return [{"received_at": None, "rule_name": "r", "severity": "High"}]

    assert TestClient(create_app(S())).get("/").status_code == 200
