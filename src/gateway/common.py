"""Shared constants and helpers for the Unity Gateway configuration (workstream 02).

Everything talks to the workspace through the Databricks CLI (`databricks api ...`) so no
token is ever written to disk. The CLI profile below is the only credential reference.
"""

from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys
import tempfile

# Workspace, warehouse and operator come from local/agentsec.env (gitignored), see src/agentsec_env.py.
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from agentsec_env import REPO, require  # noqa: E402

PROFILE = require("AGENTSEC_PROFILE")
HOST = require("AGENTSEC_HOST")
CATALOG = "agentsec"
SCHEMAS = {"raw": f"{CATALOG}.raw", "bronze": f"{CATALOG}.bronze", "gold": f"{CATALOG}.gold"}
WAREHOUSE_ID = require("AGENTSEC_WAREHOUSE_ID")

OPERATOR = require("AGENTSEC_OPERATOR")

MODEL_SERVICE_ID = "agentsec-coding-agent"
MODEL_SERVICE_FQN = f"{CATALOG}.gold.{MODEL_SERVICE_ID}"  # UC full name, also the model string agents send
MODEL_SERVICE_PARENT = f"schemas/{CATALOG}.gold"
MODEL_SERVICE_PARENT_SCHEMA_HEADER = f"{CATALOG}.gold"

# Evaluator for built-in LLM-judge guardrails (jailbreak, unsafe content).
EVALUATOR_MODEL_SERVICE = "model-services/system.ai.claude-haiku-5-5"

MCP_SERVICES = {
    "agentsec-docs-mcp": {"path": "/mcp/docs"},
    "agentsec-repo-mcp": {"path": "/mcp/repo"},
}

# Coordination board (repo-relative; workstream 03 publishes the App URL there).


def cli_api(method: str, path: str, body: dict | None = None, params: dict | None = None) -> tuple[int, dict | str]:
    """Call the workspace REST API through `databricks api`. Returns (returncode, parsed JSON or text)."""
    import urllib.parse

    full = path
    if params:
        full += "?" + urllib.parse.urlencode(params)
    cmd = ["databricks", "api", method, full, "-p", PROFILE, "-o", "json"]
    tmp = None
    if body is not None:
        tmp = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        json.dump(body, tmp)
        tmp.close()
        cmd += ["--json", "@" + tmp.name]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True)
    finally:
        if tmp:
            os.unlink(tmp.name)
    out = (r.stdout or "").strip()
    if r.returncode != 0:
        return r.returncode, (r.stderr or out).strip()
    try:
        return 0, json.loads(out) if out else {}
    except json.JSONDecodeError:
        return 0, out


def bearer_token() -> str:
    """Short-lived OAuth token for the profile, used for gateway data-plane calls. Never persisted."""
    r = subprocess.run(
        ["databricks", "auth", "token", "-p", PROFILE, "-o", "json"], capture_output=True, text=True, check=True
    )
    return json.loads(r.stdout)["access_token"]


def run_sql(statement: str, wait: str = "50s") -> dict:
    """Run one SQL statement on the demo warehouse through the Statement Execution API."""
    body = {"statement": statement, "warehouse_id": WAREHOUSE_ID, "wait_timeout": wait}
    code, res = cli_api("post", "/api/2.0/sql/statements", body)
    if code != 0:
        raise RuntimeError(res)
    state = res.get("status", {}).get("state")
    if state != "SUCCEEDED":
        raise RuntimeError(f"SQL {state}: {res.get('status', {}).get('error')}")
    return res
