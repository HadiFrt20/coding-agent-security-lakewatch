"""Live check of the kill-chain rule query (agentsec_corr_killchain).

Runs the rule's SQL on the warehouse twice:
  1. against the live agentsec.__lakewatch.signals view (time filter removed), and
  2. against a synthetic signals table with two sessions (one is a 2-stage chain, one is a single stage).

Expected: (2) returns exactly one row, for the chain session, with stage_count 2.

Usage (repo root):
    python3 -I src/lakewatch/tests_killchain/kc_test.py [path/to/rule.yml]
Config: local/agentsec.env (AGENTSEC_PROFILE, AGENTSEC_WAREHOUSE_ID).
"""

import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
RULE = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "src", "lakewatch", "rules", "agentsec_corr_killchain.yml")
sys.path.insert(0, os.path.join(ROOT, "src"))
from agentsec_env import require  # noqa: E402  (local/agentsec.env)

PROFILE = require("AGENTSEC_PROFILE")
WAREHOUSE = require("AGENTSEC_WAREHOUSE_ID")


def rule_query(path):
    lines = open(path, encoding="utf-8").read().splitlines()
    i = lines.index("    query: |") + 1
    q = []
    for line in lines[i:]:
        if line and not line.startswith("      "):
            break
        q.append(line[6:])
    return "\n".join(q)


def run(sql):
    body = json.dumps({"warehouse_id": WAREHOUSE, "statement": sql, "wait_timeout": "50s"})
    r = subprocess.run(["databricks", "api", "post", "/api/2.0/sql/statements", "-p", PROFILE, "--json", body],
                       capture_output=True, text=True)
    d = json.loads(r.stdout)
    st = d["status"]
    return st["state"], st.get("error", {}).get("message", "")[:300], (d.get("result") or {}).get("data_array")


SYNTHETIC = """(SELECT * FROM VALUES
 ('agentsec.gold.agentsec_s1_secret_file_access', TIMESTAMP'2026-12-05 10:00:00', 'S1 read', '{"user":"dev@example.com","session_id":"sess-1"}'),
 ('agentsec.gold.agentsec_s3_egress_denied',      TIMESTAMP'2026-12-05 10:10:00', 'S3 deny', '{"user":"dev@example.com","session_id":"sess-1"}'),
 ('agentsec.gold.agentsec_s3_egress_denied',      TIMESTAMP'2026-12-05 10:11:00', 'S3 deny', '{"user":"dev@example.com","session_id":"sess-1"}'),
 ('agentsec.gold.agentsec_s1_secret_file_access', TIMESTAMP'2026-12-05 10:00:00', 'S1 read', '{"user":"solo@example.com","session_id":"sess-2"}'),
 ('agentsec.gold.agentsec_s5_gateway_bypass',     TIMESTAMP'2026-12-05 10:05:00', 'S5',      '{"user":"solo@example.com","session_id":"sess-2"}')
 AS v(rule_name, event_time, summary, context))"""


def main():
    q = rule_query(RULE)
    state, err, rows = run(q.replace("IN_TIMERANGE(event_time)", "1=1"))
    print("live signals:", state, err, rows)
    state, err, rows = run(q.replace("agentsec.__lakewatch.signals", SYNTHETIC).replace("IN_TIMERANGE(event_time)", "1=1"))
    print("synthetic:", state, err, rows)
    ok = state == "SUCCEEDED" and rows is not None and len(rows) == 1 and rows[0][0] == "dev@example.com"
    print("PASS" if ok else "FAIL")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
