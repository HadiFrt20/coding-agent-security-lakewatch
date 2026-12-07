"""Push changed Lakewatch rule YAMLs to the live workspace (PATCH, only the fields that differ).

For each file: GET the live rule, compute the changed fields, validate the new body with
rules:validateRule, then PATCH with that update_mask. Unchanged rules are skipped. Nothing is
created; the rule IDs below exist already (see src/lakewatch/BACKTEST.md).

Usage (repo root):
    python3 -I src/lakewatch/push_rules.py src/lakewatch/rules/agentsec_s2_mcp_injection.yml
    python3 -I src/lakewatch/push_rules.py --dry-run src/lakewatch/rules/*.yml
Config: local/agentsec.env (AGENTSEC_PROFILE; ${AGENTSEC_*} placeholders in rule SQL are filled in).
"""

import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from agentsec_env import expand, require  # noqa: E402  (local/agentsec.env)

PROFILE = require("AGENTSEC_PROFILE")
RULE_IDS = {
    "agentsec_s1_secret_file_access": "1749372c-42b0-4b31-bb87-e268defb2cd9",
    "agentsec_s2_mcp_injection": "cb274a18-ff7e-42a2-90a3-519fd69bf1c4",
    "agentsec_s3_egress_denied": "0d319c66-e618-4ad2-8dab-94fc8168dced",
    "agentsec_s4_destructive_write": "cbce5931-c0af-40c5-b80d-2d777048b4a7",
    "agentsec_s5_gateway_bypass": "5d1aef07-973c-4c49-84da-004362e0d009",
    "agentsec_corr_killchain": "3432b278-0d46-4dc3-b964-62de5214c61d",
}
SKIP_KEYS = ("catalog_name", "schema_name", "rule_name")


def api(method, path, body=None):
    cmd = ["databricks", "api", method, path, "-p", PROFILE]
    if body is not None:
        cmd += ["--json", json.dumps(body)]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode:
        return None, (r.stderr or r.stdout).strip()[:500]
    return (json.loads(r.stdout) if r.stdout.strip() else {}), None


def load_rule(path):
    r = subprocess.run(["yq", "-o=json", path], capture_output=True, text=True, check=True)
    return json.loads(expand(r.stdout))  # ${AGENTSEC_FEVM_HOST} in the S3 allowlist


def push(path, dry_run):
    rule = load_rule(path)
    name = rule["rule_name"]
    rid = RULE_IDS[name]
    live, err = api("get", f"/api/2.0/lakewatch/rules/{rid}")
    if err:
        return f"{name}: GET failed: {err}"
    changed = {k: v for k, v in rule.items() if k not in SKIP_KEYS and live.get(k) != v}
    if not changed:
        return f"{name}: unchanged (live version {live.get('version')})"
    mask = ",".join(sorted(changed))
    if dry_run:
        return f"{name}: would PATCH {mask}"
    _, err = api("post", "/api/2.0/lakewatch/rules:validateRule",
                 {"rule": {**rule, "name": f"rules/{rid}"}, "warehouse": rule["batch"]["warehouse_id"],
                  "update_mask": mask})
    if err:
        return f"{name}: validateRule failed: {err}"
    out, err = api("patch", f"/api/2.0/lakewatch/rules/{rid}?update_mask={mask}", changed)
    return f"{name}: " + (f"PATCH {mask} ok, version {out.get('version')}" if not err else f"PATCH failed: {err}")


def main(argv):
    dry_run = "--dry-run" in argv
    paths = [a for a in argv if a != "--dry-run"]
    if not paths:
        print(__doc__)
        return 2
    failed = False
    for p in paths:
        msg = push(p, dry_run)
        print(msg)
        failed = failed or "failed" in msg
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
