# Third-party notices

The injection patterns in `rules/agentsec_s2_mcp_injection.yml` are partly adapted from the projects
below. They were shortened, merged and rewritten as Spark (Java) regular expressions over MCP tool
results. The patterns `concealment`, `secret_directive` and `answer_exfil` are our own.

## Agent Threat Rules

- Source: https://github.com/alexott/agent-threat-rules
- Adapted: `ATR-2026-00001` (instruction override in English, French, German and Spanish; persona
  override; fake control tokens; base64 and zero-width obfuscation of "ignore")
- License: MIT, Copyright (c) 2026 ATR Contributors

## sigma-ai

- Source: https://github.com/agentshield-ai/sigma-ai
- Adapted: the OpenClaw prompt-injection rule's markers in tool output (`NEW SYSTEM INSTRUCTIONS`,
  `OVERRIDE AGENT BEHAVIOR`, `<|im_start|>system`, `{{SYSTEM:`)
- License: Apache License 2.0
