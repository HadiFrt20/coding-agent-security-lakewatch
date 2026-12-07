# Unity Gateway Insights: custom questions for coding-agent governance

Eight custom questions for a Unity Gateway Insights report, for the agentsec demo (coding agents in an OpenShell sandbox, traffic through Unity Gateway). Insights is a **Beta** feature. Paste each question into the "Ask your own question" box. The limit is 10 custom questions per report, so this set leaves room for two more.

Source: the question bank built for this demo (20 questions). Each question's Insights fit was assessed against the Insights docs: "Yes" means Insights can answer it as an exploratory or governance question. "Partial" means it gives context but not a complete answer, and a SQL or Lakewatch check is needed for the rest. Questions that need a scheduled alert, a baseline diff or a deterministic rule are left out. They belong in the Lakehouse dashboard or in Lakewatch, not here.

## Before you run the report

| Prerequisite | Status for the demo |
|---|---|
| Enhanced Unity Gateway preview enabled | To confirm in the account console (Previews). Not verified on the demo workspace yet. |
| Coding agents launched through the `ug` CLI | Needed for session metadata. Without it, Insights has nothing to attribute to a coding agent. |
| Unified trace table configured (`agentsec.gold`) | **Does not exist yet.** Insights reads the trace table, not `system.ai_gateway.usage`. Until it exists, a report has no agentsec data. |
| Demo traffic | Gateway usage has 0 agentsec rows at the time of writing. The answers will be empty or thin until the scenarios run. |

## The eight questions

Paste these exactly. Each is taken from the bank, with the wording kept intact.

### Q1. Write tools (Partial)

> Which users' coding agents invoked MCP write tools (create, push, merge, delete, update) in the last 7 days, and through which server?

- **Why it matters to a security buyer:** this is the S4 control question. It answers "who can change the repository, and through which MCP service", which is the first thing a governance owner asks after an incident.
- **Caveats:** sampled. The write-tool list is yours to maintain: Insights will not know which tools are writes unless the question names them. The deterministic version of this (a rule on `merge_pull_request`, `push_files`, `delete_branch`) lives in Lakewatch (`agentsec_s4_destructive_write`).
- **ATLAS:** AML.T0053 AI Agent Tool Invocation; AML.T0012 Valid Accounts.

### Q4. Guardrail hits by coding agent (Yes)

> Which coding agents and harnesses trigger the most jailbreak or prompt-injection blocks?

- **Why it matters:** shows whether a given harness (Claude Code, Codex, another) is the one where prompt injection lands. It is the evidence for "which agents to put behind which policy".
- **Caveats:** Guardrails are **Beta**. Blocks show as HTTP 200 to the client, so do not read the status code as a block. Exploratory only: no trend alert.
- **ATLAS:** AML.T0051.001 LLM Prompt Injection, Indirect; AML.T0054 LLM Jailbreak.

### Q7. Dry-run verdicts before enforcing (Yes)

> Guardrail dry-run (Log mode) would-be denials that would fire if enforced. Which policies to promote to Enforce?

- **Why it matters:** this is the rollout question. A buyer's security team wants to know what would break before a policy is switched to Deny, and this answers it from real traffic.
- **Caveats:** needs a policy in Log mode, and dry-run fields appear in the trace table only. Not verified on the demo workspace yet.
- **ATLAS:** AML.T0051 LLM Prompt Injection.

### Q8. New destination models (Partial)

> New destination models used in the workspace in the last 7 days, not seen in prior 30 days

- **Why it matters:** a new model endpoint appearing in agent traffic is a governance event (an unapproved model, or a routing change). Governance owners ask for it in every review.
- **Caveats:** Insights lists the models in use, but the 30-day baseline diff needs SQL. Use the dashboard "Routing and fallbacks" table to check the diff.
- **ATLAS:** AML.T0040 AI Model Inference API Access.

### Q10. Where did the tokens go (Yes)

> Token outliers per session: sessions above p99 of the user's own 30-day baseline, or above a fixed ceiling

- **Why it matters:** cost and resource abuse. Runaway agent loops and bloated context are the usual causes, and a buyer can use the answer to size budgets.
- **Caveats:** Insights is good for "where did tokens go" (the bloated-context savings section). The p99 threshold alert needs full coverage, which Insights does not give because it samples. Use SQL on the usage table for the alert.
- **ATLAS:** AML.T0029 Denial of AI Service; AML.T0048 External Harms (financial).

### Q14. Subagent fan-out (Partial)

> Subagent fan-out: sessions with more than N subagents, and subagents that invoke MCP write tools

- **Why it matters:** agents that spawn subagents multiply the blast radius of one prompt. A write tool called from a subagent is the case a reviewer is most likely to miss.
- **Caveats:** Insights gives subagent activity on the Usage Dashboard, but the subagent-write join is custom work. Subagent IDs are not documented in the trace schema, so confirm the field exists before you rely on the answer. Set N in the question text (for example, N = 5).
- **ATLAS:** AML.T0053 AI Agent Tool Invocation.

### Q15. Harness adoption and unmanaged agents (Yes)

> Harness adoption: which coding agents (Claude Code, Codex, Copilot, others) are used per team, and which are outside managed config

- **Why it matters:** this is the governance headline. It shows which coding agents are actually in use and which ones bypass the managed setup. Buyers use it to decide where the control coverage is incomplete.
- **Caveats:** the usage-side answer is documented (`coding_agent`, `surface`); the trace side is less clear. "Per team" needs a team attribute that may not exist: Insights can group by user, and the team mapping is manual.
- **ATLAS:** no ATLAS technique (governance). Related: AML.T0012 Valid Accounts.

### Q20. Heavy spend near budget (Yes)

> Users or service principals running heavy spend near their budget (runaway agent or compromised key)

- **Why it matters:** a runaway agent and a stolen key look the same on spend. The question separates a user who is simply busy from a non-human identity that should not be running at all.
- **Caveats:** Insights is good for analysis (the usage-by-budget card). It is not an alerting tool. Budget webhooks are the alert path, and they need configuration not covered in this demo.
- **ATLAS:** AML.T0029 Denial of AI Service; AML.T0048 External Harms.

## Not selected, and where they go

| Bank # | Why not in Insights | Where it lives instead |
|---|---|---|
| 2, 5, 17, 18 | Need deterministic rules (approval gaps, retries, secret regex, outbound arguments) | Lakewatch rules |
| 3, 6, 9, 11, 12, 16, 21, 22 | Need baseline, allowlist, or identity logic | Lakewatch or SQL alert |
| 13 | PAT versus OAuth is an admin policy check, not an exploratory question | Lakehouse dashboard (`auth_mode`) |
| 19 | Better as a SQL dashboard (error rates by user) | Lakehouse dashboard |

## Caveats for the room

- **Beta.** Say so on the slide. Do not present Insights output as a control; it is an analysis aid.
- **Sampled data.** Reports run on a sample of traces. Counts in an answer are estimates. Confirm with the dashboard for any number a buyer will quote.
- **Personal reports only.** Only the creator can view or delete a report. There is no sharing, scheduling, export or API today. For the demo, show a report that the presenter generated, and say so.
- **Needs the trace table.** Insights reads the unified trace table. Without `agentsec.gold` tracing, a report has no agentsec data and the answers will be generic.
- **Generated answers.** Custom answers are written by an AI engine over the trace table. Ask the question twice, or check the SQL, before quoting a figure.
- **ATLAS IDs.** Checked against the ATLAS release in `docs/atlas-mapping.md` (v2026.11) for the techniques the mapping uses. Re-check the IDs in the bank (AML.T0054, AML.T0029, AML.T0048, AML.T0040, AML.T0051) against that release before customer use.

Public references: Unity Gateway usage tracking (https://docs.databricks.com/aws/en/ai-gateway/usage-tracking), unified trace table (https://docs.databricks.com/aws/en/ai-gateway/unified-trace-table-reference).
