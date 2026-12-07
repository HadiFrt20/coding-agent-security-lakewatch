"""Render the sandbox templates from local/agentsec.env:

  policy/agentsec-sandbox.yaml.tmpl            -> policy/agentsec-sandbox.yaml
  providers/agentsec-unity-gateway.yaml.tmpl   -> providers/agentsec-unity-gateway.yaml

The rendered files are gitignored (they hold the workspace host and the npm mirror). The runner calls
this before every `openshell sandbox create --policy ...`, so the files it uses always match
local/agentsec.env.

Usage: python3 src/sandbox/render_policy.py        (writes the rendered files, prints their paths)
"""

from __future__ import annotations

import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from agentsec_env import expand  # noqa: E402  (loads local/agentsec.env)

TEMPLATES = [
    HERE / "policy" / "agentsec-sandbox.yaml.tmpl",
    HERE / "providers" / "agentsec-unity-gateway.yaml.tmpl",
]
OUT = HERE / "policy" / "agentsec-sandbox.yaml"  # the policy the runner passes to openshell


def render_file(template: pathlib.Path) -> pathlib.Path:
    text = expand(template.read_text(encoding="utf-8"))
    if "${AGENTSEC_" in text:
        raise SystemExit(f"unrendered placeholder in {template.name}")
    out = template.with_suffix("")  # drop .tmpl
    out.write_text(text, encoding="utf-8")
    return out


def render() -> pathlib.Path:
    for t in TEMPLATES:
        render_file(t)
    return OUT


if __name__ == "__main__":
    for t in TEMPLATES:
        print(render_file(t))
