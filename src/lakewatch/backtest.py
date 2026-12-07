"""Backtest the agentsec detection rule SQL against live UC tables on the workspace SQL warehouse.

For each rule YAML in src/lakewatch/rules/, extract `batch.sql.query`, replace the Lakewatch-only
IN_TIMERANGE(<col>) scope with (1=1) so the rule scans the full sample window, and run it with the
Databricks CLI statement execution API. Prints the row count and the matched rows. Nothing is faked:
the output is whatever the SQL returns.

Usage (from the repo root):
    python3 -I src/lakewatch/backtest.py [rule_name ...] [--live-only]
(--live-only reads agentsec.bronze.openshell_events, which excludes the SAMPLE events; default reads
agentsec.bronze.openshell_events_all, which includes them.)

S2 text, synthetic and compile checks reuse this module's helpers: src/lakewatch/tests_s2/run_s2_tests.py.
"""

import glob
import json
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from agentsec_env import expand, require  # noqa: E402  (local/agentsec.env: profile, warehouse)

PROFILE = require("AGENTSEC_PROFILE")
WAREHOUSE = require("AGENTSEC_WAREHOUSE_ID")
RULE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "rules")


def extract_query(path: str) -> str:
    lines = expand(open(path, encoding="utf-8").read()).splitlines()
    out, capture, base_indent = [], False, None
    for line in lines:
        if not capture:
            if line.strip() == "query: |":
                capture = True
                base_indent = len(line) - len(line.lstrip())
            continue
        if line.strip() == "":
            out.append("")
            continue
        indent = len(line) - len(line.lstrip())
        if indent <= base_indent:
            break
        out.append(line.strip())
    return "\n".join(out)


def backtest_sql(query: str, include_samples: bool = True) -> str:
    """Scope to the full window. With include_samples (default) the bronze reads go to the unfiltered view,
    so the 9 SAMPLE events are scanned. Pass False (--live-only) to read real events only."""
    out = re.sub(r"IN_TIMERANGE\([^)]*\)", "(1=1)", query)
    if include_samples:
        out = out.replace("agentsec.bronze.openshell_events", "agentsec.bronze.openshell_events_all")
    return out


def run(sql: str) -> dict:
    body = json.dumps({"warehouse_id": WAREHOUSE, "wait_timeout": "50s", "statement": sql})
    res = subprocess.run(
        ["databricks", "api", "post", "/api/2.0/sql/statements", "-p", PROFILE, "--json", body],
        capture_output=True, text=True, check=False,
    )
    return json.loads(res.stdout)


def main(selected, include_samples=True):
    for path in sorted(glob.glob(os.path.join(RULE_DIR, "*.yml"))):
        name = os.path.splitext(os.path.basename(path))[0]
        if selected and name not in selected:
            continue
        query = backtest_sql(extract_query(path), include_samples)
        resp = run(query)
        state = resp.get("status", {}).get("state")
        print(f"=== {name}: {state}")
        if state != "SUCCEEDED":
            print("   error:", resp.get("status", {}).get("error", {}).get("message", resp))
            continue
        manifest = resp.get("manifest", {})
        cols = [c["name"] for c in manifest.get("schema", {}).get("columns", [])]
        rows = resp.get("result", {}).get("data_array") or []
        print(f"   matched rows: {len(rows)}")
        for r in rows:
            print("   ", dict(zip(cols, r)))


if __name__ == "__main__":
    args = sys.argv[1:]
    live_only = "--live-only" in args
    main([a for a in args if a != "--live-only"], include_samples=not live_only)
