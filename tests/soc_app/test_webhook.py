import json

# Shape observed on GET /api/2.0/lakewatch/alerts for a live S5 alert (2026-12-05).
LAKEWATCH_ALERT = {
    "name": "rules/5d1aef07/alerts/cd395b68",
    "alert_id": "cd395b68-b4d1-4e9b-8de7-049da075d2b8",
    "alert_type": "SECURITY_ALERT",
    "title": "S5 gateway bypass (OAUTH): dev@example.com on agentsec.gold.agentsec-coding-agent",
    "severity": "Medium",
    "origin": {"type": "ORIGIN_RULE", "display_name": "agentsec.gold.agentsec_s5_gateway_bypass"},
}


def test_lakewatch_alert_lands_in_inbox(client):
    r = client.post("/webhook/lakewatch", json=LAKEWATCH_ALERT)
    assert r.status_code == 200

    alerts = client.get("/api/alerts").json()["alerts"]
    assert len(alerts) == 1
    a = alerts[0]
    assert a["rule_name"] == "agentsec_s5_gateway_bypass"
    assert a["severity"] == "Medium"
    assert a["atlas_technique"] == "AML.T0012"
    assert a["summary"].startswith("S5 gateway bypass (OAUTH)")
    assert a["alert_id"] == "cd395b68-b4d1-4e9b-8de7-049da075d2b8"
    assert json.loads(a["raw_payload"]) == LAKEWATCH_ALERT


def test_flat_payload_with_signal_context(client):
    client.post("/webhook/lakewatch", json={
        "rule_name": "agentsec.gold.agentsec_corr_killchain",
        "severity": "SEVERITY_CRITICAL",
        "summary": "Kill chain: S1+S3 for demo-dev",
        "context": json.dumps({"user": "demo-dev", "session_id": "sess-demo-001"}),
    })
    a = client.get("/api/alerts").json()["alerts"][0]
    assert (a["rule_name"], a["severity"], a["atlas_technique"]) == ("agentsec_corr_killchain", "Critical", "AML.T0053")
    assert (a["user"], a["session_id"]) == ("demo-dev", "sess-demo-001")


def test_literal_null_session_from_signal_context_is_empty(client):
    client.post("/webhook/lakewatch", json={"rule_name": "agentsec_s5_gateway_bypass",
                                            "context": {"user": "u@example.com", "session_id": "null"}})
    assert client.get("/api/alerts").json()["alerts"][0]["session_id"] is None


def test_non_json_body_is_still_stored(client):
    r = client.post("/webhook/lakewatch", content=b"not json", headers={"content-type": "text/plain"})
    assert r.status_code == 200
    a = client.get("/api/alerts").json()["alerts"][0]
    assert a["rule_name"] is None and "not json" in a["raw_payload"]


def test_atlas_map_matches_rule_sources():
    from pathlib import Path

    import yaml
    from agentsec_soc.atlas import RULE_ATLAS

    rules = Path(__file__).resolve().parents[2] / "src" / "lakewatch" / "rules"
    expected = {}
    for f in rules.glob("*.yml"):
        d = yaml.safe_load(f.read_text())
        expected[d["rule_name"]] = next(m["technique_id"] for m in d["mitre"] if m["taxonomy"] == "MITRE ATLAS")
    assert RULE_ATLAS == expected


def test_store_failure_is_reported_not_swallowed():
    from agentsec_soc.server import create_app
    from fastapi.testclient import TestClient

    class Broken:
        def insert_alert(self, row):
            raise RuntimeError("warehouse down")

        def list_alerts(self, limit=200):
            return []

    r = TestClient(create_app(Broken()), raise_server_exceptions=False).post("/webhook/lakewatch", json=LAKEWATCH_ALERT)
    assert r.status_code == 503
    assert r.json()["status"] == "not_stored"


def test_odd_mitre_shape_is_still_stored(client):
    assert client.post("/webhook/lakewatch", json={"rule_name": "agentsec_s3_egress_denied", "mitre": 1}).status_code == 200
    assert client.get("/api/alerts").json()["alerts"][0]["atlas_technique"] == "AML.T0025"
