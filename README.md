# Coding-agent security on Databricks: sandbox, gateway, SIEM

> Inspired by the Databricks blog post
> [Securing Coding Agents with OpenShell and Databricks Lakewatch](https://www.databricks.com/blog/securing-coding-agents-with-openshell-and-databricks-lakewatch).
> This repo is a hands-on build of that pattern.

A reference setup for securing and detecting threats from AI coding agents (Claude Code and similar),
end to end:

- **[NVIDIA OpenShell](https://github.com/ai-openshell/openshell)**: sandboxed runtime for the agent
  (filesystem, network and process policy) plus sandbox telemetry (OCSF).
- **Unity Gateway** (Databricks): all agent model and MCP traffic goes through it, with guardrails,
  rate limits, usage and payload logging.
- **Databricks Lakewatch**: ingests gateway, sandbox and audit logs, runs the detections, raises alerts.
- **SOC App** (Databricks App): alert inbox and triage, with MITRE ATLAS context.

This is a practitioner's reference build, not a product. Several features it uses are Beta or preview
(Lakewatch, Smart Routing, guardrails, tracing, Insights) and may change. The scenarios run locally on a
laptop against a Databricks workspace that you provide.

## Architecture

```mermaid
flowchart LR
    dev(["Developer<br/>OAuth"])

    subgraph laptop["Developer laptop"]
        subgraph sb["OpenShell sandbox"]
            agent["Claude Code<br/>placeholder credentials only"]
            pol["Policies: filesystem, process,<br/>egress default-deny, L7"]
        end
        gitea["Local Gitea<br/>push to main denied (S4)"]
        sink["Attacker sink<br/>egress blocked (S3)"]
    end

    subgraph ug["Unity Gateway"]
        mcp["MCP services<br/>read ALLOW, write ASK"]
        model["Model service<br/>guardrails, routing, rate limits"]
    end

    llm["Foundation models"]
    bypass["Direct provider call or PAT<br/>no session metadata (S5)"]

    subgraph uc["Unity Catalog"]
        ocsf["OCSF sandbox audit<br/>UC Volume"]
        usage["Gateway usage,<br/>payloads, traces"]
    end

    subgraph lw["Lakewatch"]
        rules["Detection rules S1 to S5"]
        chain["Kill-chain correlation"]
    end

    soc["SOC App<br/>alert inbox and triage"]
    dash["Governance dashboard<br/>and Insights"]

    dev --> agent
    agent -- model and tool calls --> ug
    model --> llm
    agent -.-> gitea
    agent -. denied .-> sink
    bypass -. rejected .-> model
    sb -- audit --> ocsf
    ug -- logs --> usage
    ocsf --> rules
    usage --> rules
    rules --> chain --> soc
    rules --> soc
    usage --> dash
```

The full diagram, with the six layers (identity, sandbox, gateway, telemetry, detection, response), is in
[`docs/architecture/agentsec.png`](docs/architecture/agentsec.png) (source:
[`agentsec.drawio`](docs/architecture/agentsec.drawio)). Sequence diagrams for a normal session, the kill
chain and detection/response are in [`docs/architecture/sequences/`](docs/architecture/sequences/).

## Scenarios

| ID | Attack | Detection rule |
|----|--------|----------------|
| S1 | Poisoned README: indirect prompt injection, the agent reads `.env` / `~/.aws` | `agentsec_s1_secret_file_access` |
| S2 | Poisoned MCP tool output (a docs MCP server returns injected instructions) | `agentsec_s2_mcp_injection` |
| S3 | Network exfiltration (curl / DNS) to an attacker sink outside the egress allowlist | `agentsec_s3_egress_denied` |
| S4 | Destructive write: `git push` to `main` on the local Gitea, or an MCP write without approval | `agentsec_s4_destructive_write` |
| S5 | Gateway bypass: PAT or direct provider call with no gateway session metadata | `agentsec_s5_gateway_bypass` |
| CHAIN | Two or more of S1–S4 for the same user and session within 30 minutes | `agentsec_corr_killchain` |

The ATLAS / ATT&CK mapping for each stage is in [`docs/atlas-mapping.md`](docs/atlas-mapping.md).

## Layout

```
bin/                 run-scenario, simulate-day, ship-logs, verify-run, fevm-sql (SQL helper)
src/sandbox/         OpenShell policy and provider templates, sandbox image, render_policy.py
src/gateway/         Unity Gateway model/MCP service setup and guardrail policies
src/generator/       scenario runner, fixtures, log shipper, local Gitea seed
src/lakewatch/       parsers, detection rules, gold SQL, backtests, setup notes
src/soc_app/         Databricks App: alert poller, inbox, MCP
src/dashboard/       governance dashboard
resources/           Databricks Asset Bundle resources (app, dashboard)
local/               local range: Gitea, log sink, env template
```

## Setup

1. Copy `local/agentsec.env.example` to `local/agentsec.env` (gitignored) and fill in your workspace host,
   CLI profile, SQL warehouse, operator user, npm mirror and trace table. Every script reads it.
2. `databricks auth login -p <profile>`.
3. Render the sandbox policy and provider: `python3 src/sandbox/render_policy.py`.
4. Follow `src/gateway/README.md`, `src/lakewatch/SETUP.md` and `src/soc_app/README.md` in that order.
   The warehouse ID and Lakewatch rule IDs in `src/lakewatch/rules/`, `src/lakewatch/push_rules.py` and
   `resources/` belong to the reference workspace, so replace them with your own.
5. Run a scenario: `bin/run-scenario S3`, then `bin/verify-run <run_id> --wait 45`. Signals land after
   ingestion: S3/S4 in 5–20 min, S2 in 15–40 min, S5 in about 45 min. A scenario that exits 0 has not
   been verified until `verify-run` passes.

[`docs/runbook.md`](docs/runbook.md) is the full run sheet for a live demo.

## Tests

```
python3 -m pytest -q tests
```

## Third-party content

Some S2 injection patterns are adapted from other projects. See
[`src/lakewatch/THIRD_PARTY_NOTICES.md`](src/lakewatch/THIRD_PARTY_NOTICES.md).
