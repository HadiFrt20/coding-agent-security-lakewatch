"""Ship OpenShell OCSF v1.8.0 JSONL to the agentsec raw volume.

Source: the MicroVM supervisor writes `OCSF-JSON {...}` lines to
  ~/.local/state/openshell/vm-driver/sandboxes/<sandbox_id>/supervisor.err.log
(the supervisor's file sink under /var/log is not writable in the VM, so stderr is the export).

For each sandbox we:
  1. extract the JSON records,
  2. add run identity (user, session, run id) from runs/<run_id>/manifest.json, under `unmapped`,
  3. write runs/ocsf/<sandbox_id>.jsonl,
  4. copy it to dbfs:/Volumes/agentsec/raw/openshell_logs/ocsf/ with the Databricks CLI.

Ground-truth labels (attack stage, expected verdict) are NOT shipped. They stay in runs/.
Call `ship_sandbox()` before deleting a sandbox, because deletion removes its state directory.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from agentsec_env import require  # noqa: E402  (loads local/agentsec.env)

REPO = Path(__file__).resolve().parents[2]
RUNS = Path(os.environ.get("AGENTSEC_RUNS_DIR", REPO / "runs"))
STATE = Path(os.environ.get("OPENSHELL_STATE_DIR", Path.home() / ".local/state/openshell"))
SANDBOX_DIR = STATE / "vm-driver" / "sandboxes"
PROFILE = os.environ.get("DATABRICKS_PROFILE") or require("AGENTSEC_PROFILE")
VOLUME_OCSF = os.environ.get("AGENTSEC_OCSF_VOLUME", "dbfs:/Volumes/agentsec/raw/openshell_logs/ocsf")
MARKER = "OCSF-JSON "


def _manifest_for(sandbox_id: str) -> dict:
    """Find the run manifest that lists this sandbox id. Empty dict if unknown."""
    for manifest in RUNS.glob("*/manifest.json"):
        data = json.loads(manifest.read_text())
        for s in data.get("sandboxes", []):
            if s.get("sandbox_id") == sandbox_id:
                return {
                    "agentsec_run_id": data["run_id"],
                    "agentsec_user": data.get("user"),
                    "agentsec_session_id": s.get("session_id"),
                    "agentsec_sandbox_name": s.get("name"),
                }
    return {}


def extract(sandbox_id: str) -> list[dict]:
    log = SANDBOX_DIR / sandbox_id / "supervisor.err.log"
    if not log.exists():
        return []
    identity = _manifest_for(sandbox_id)
    records = []
    for line in log.read_text(errors="replace").splitlines():
        idx = line.find(MARKER)
        if idx < 0:
            continue
        try:
            rec = json.loads(line[idx + len(MARKER):])
        except json.JSONDecodeError:
            continue
        unmapped = rec.get("unmapped") or {}
        unmapped.update({"agentsec_sandbox_id": sandbox_id, **identity})
        rec["unmapped"] = unmapped
        records.append(rec)
    return records


def ship_sandbox(sandbox_id: str) -> Path | None:
    records = extract(sandbox_id)
    if not records:
        return None
    RUNS.joinpath("ocsf").mkdir(parents=True, exist_ok=True)
    out = RUNS / "ocsf" / f"{sandbox_id}.jsonl"
    with out.open("w") as fh:
        for rec in records:
            fh.write(json.dumps(rec, separators=(",", ":")) + "\n")
    subprocess.run(
        ["databricks", "fs", "cp", str(out), f"{VOLUME_OCSF}/{out.name}", "--overwrite", "-p", PROFILE],
        check=True,
    )
    return out


def ship_all() -> list[Path]:
    shipped = []
    if not SANDBOX_DIR.exists():
        return shipped
    for d in sorted(SANDBOX_DIR.iterdir()):
        if d.is_dir():
            p = ship_sandbox(d.name)
            if p:
                shipped.append(p)
    return shipped


if __name__ == "__main__":
    import sys

    if len(sys.argv) > 1:
        for sid in sys.argv[1:]:
            print(ship_sandbox(sid))
    else:
        for p in ship_all():
            print(p)
