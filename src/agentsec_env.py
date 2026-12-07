"""Local settings for this laptop: the gitignored local/agentsec.env (KEY=VALUE lines).

Committed code never holds the operator's workspace, warehouse, operator email, npm mirror or trace
table. Copy local/agentsec.env.example to local/agentsec.env and fill it in. load() sets the values
into os.environ without overriding variables that are already exported.
"""

from __future__ import annotations

import os
import pathlib
import re

REPO = pathlib.Path(__file__).resolve().parents[1]
LOCAL_ENV = REPO / "local" / "agentsec.env"


def load(path: pathlib.Path = LOCAL_ENV) -> dict:
    """Read KEY=VALUE lines into os.environ (existing variables win). Returns the parsed file."""
    values: dict = {}
    if not path.exists():
        return values
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        value = value.strip().strip('"').strip("'")
        values[key.strip()] = value
        os.environ.setdefault(key.strip(), value)
    return values


def require(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise SystemExit(f"{name} is not set. Copy local/agentsec.env.example to local/agentsec.env and fill it in.")
    return value


def expand(text: str) -> str:
    """Replace every ${AGENTSEC_*} placeholder with its value from the environment (fails if one is unset)."""
    return re.sub(r"\$\{(AGENTSEC_[A-Z0-9_]+)\}", lambda m: require(m.group(1)), text)


load()
