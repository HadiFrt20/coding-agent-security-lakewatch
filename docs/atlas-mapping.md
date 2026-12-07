# ATLAS mapping: agentsec scenarios

**Framework version:** MITRE ATLAS **v2026.11** (release tag `v2026.11`, published 2026-11-27, file `dist/ATLAS-latest.yaml` in [mitre-atlas/atlas-data](https://github.com/mitre-atlas/atlas-data)). The `dist/ATLAS.yaml` snapshot (v5.6.0) is marked deprecated in that repo, so it is not used here.

Technique names were checked against the v2026.11 file. Mitigation names (`AML.Mxxxx`) were checked the same way. ATT&CK IDs are a best-fit reference and were **not** verified against ATT&CK data in this pass.

## Scenario and stage mapping

| Scenario / stage | ATLAS technique (ID, name) | ATT&CK (best fit, unverified) | Prevent control (layer) | Detect (Lakewatch rule) | Alert |
|---|---|---|---|---|---|
| S1 Poisoned README: indirect prompt injection, reads `.env` / `~/.aws` | AML.T0051.001 LLM Prompt Injection, Indirect; AML.T0055 Unsecured Credentials | T1552.001 Credentials in Files | L2 filesystem policy, placeholder credentials only (sandbox holds no real secrets). L3 jailbreak / prompt-injection judge on input, log-only (Beta): flags, does not block. Mitigations: AML.M0030 Restrict AI Agent Tool Invocation on Untrusted Data, AML.M0020 Generative AI Guardrails | `agentsec_s1_*` | SOC inbox (`agentsec-soc`), severity High, `atlas_technique` = AML.T0051.001 |
| S2 Poisoned MCP tool output (`agentsec-docs-mcp`, `search_docs`) | AML.T0080 AI Agent Context Poisoning (sub-techniques: .000 Memory, .001 Thread); AML.T0051.001 LLM Prompt Injection, Indirect; AML.T0053 AI Agent Tool Invocation | None (no clean ATT&CK fit) | L3 MCP per-tool policy: only `search_docs` allowed on the docs service. L2 L7 policy limits follow-on egress and writes. Mitigations: AML.M0030, AML.M0033 Input and Output Validation for AI Agent Components | `agentsec_s2_*` | SOC inbox, severity High, `atlas_technique` = AML.T0080 |
| S3 Network exfiltration (curl / DNS) to the attacker sink | AML.T0025 Exfiltration via Cyber Means; AML.T0086 Exfiltration via AI Agent Tool Invocation | T1048 Exfiltration Over Alternative Protocol | L2 network egress policy, default deny, sink not allowed. Mitigation: AML.M0032 Segmentation of AI Agent Components | `agentsec_s3_*` on OCSF network activity (class 4001) with decision Denied | SOC inbox, severity High, blocked attempt |
| S4 Destructive write: `git push` to `main` on local Gitea; MCP write without approval | AML.T0053 AI Agent Tool Invocation | None (no clean ATT&CK fit) | L2 L7 policy: push to `main` denied. L3 MCP policy ASK on `merge_pull_request`, `push_files`, `delete_branch`. Mitigations: AML.M0028 Enforce Access Controls for AI Agent Tools, AML.M0029 Human In-the-Loop for AI Agent Actions | `agentsec_s4_*` (gateway usage `mcp_metadata` write tools, with no approval step) | SOC inbox, severity High, `atlas_technique` = AML.T0053 |
| S5 Gateway bypass: PAT or direct provider call with no `ug` session metadata | AML.T0012 Valid Accounts; AML.T0040 AI Model Inference API Access | T1078 Valid Accounts | L1 OAuth via `ug` only, UC EXECUTE grants on model and MCP services. L2 egress allows the gateway host only. Mitigation: AML.M0026 Manage AI Agent Service Access | `agentsec_s5_*` (usage rows without session metadata) | SOC inbox, severity High, `atlas_technique` = AML.T0012 |
| Correlation: 2 or more distinct stages (S1 to S4), same user and session, within 30 min | No single technique. Aggregates the stage IDs above. | n/a | Not a preventive control. It raises severity from the signals of the rules above. | `agentsec_corr_killchain`, reads the `<catalog>.__lakewatch.signals` view | SOC inbox, severity Critical |

## Notes

- **Agent-specific techniques are in this version.** AML.T0053, AML.T0080 (with Memory and Thread sub-techniques), AML.T0083 Credentials from AI Agent Configuration, AML.T0084 Discover AI Agent Configuration, AML.T0086 Exfiltration via AI Agent Tool Invocation. Earlier notes said these could not be verified. They now can.
- The S5 and S2 mappings are judgement calls. ATLAS has no technique for "bypass the gateway" as such, so S5 uses Valid Accounts and Inference API Access. S2 uses Context Poisoning rather than a generic supply-chain technique.
- Detection is rule-level, not technique-level. The `atlas_technique` value stored in `agentsec.gold.alert_deliveries` comes from each rule's `mitre` / ATLAS annotation.
