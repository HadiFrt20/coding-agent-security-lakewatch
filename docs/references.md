# References

Public links only. Grouped by component.

## Reference workflow

- [Securing Coding Agents with OpenShell and Databricks Lakewatch](https://www.databricks.com/blog/securing-coding-agents-with-openshell-and-databricks-lakewatch) (Databricks blog, Dec 1, 2026): the end-to-end reference workflow this demo extends (OpenShell, Unity Gateway, Unity Catalog, Lakewatch).

## Databricks Lakewatch

- [Introduction to Lakewatch](https://docs.databricks.com/aws/en/lakewatch/introduction-to-lakewatch): product overview, the datasource / parser / rule / signal / alert model.
- [Datasources](https://docs.databricks.com/aws/en/lakewatch/ingest-data/datasources): how volume and table sources are ingested and parsed. The OpenShell OCSF logs enter through this path.
- [Detection rules](https://docs.databricks.com/aws/en/lakewatch/detections/manage-detection-rules): rule format (severity, MITRE field, output summary) used for the S1 to S5 rules.
- [Signals](https://docs.databricks.com/aws/en/lakewatch/detections/signals): the signals view, which the correlation rule reads.
- [Alerts](https://docs.databricks.com/aws/en/lakewatch/alerts/): grouping, collation window and severity behaviour.
- [Alert destinations](https://docs.databricks.com/aws/en/lakewatch/alerts/alert-destinations): alert export destinations, including webhooks. Not used here: Databricks Apps need OAuth on every request, so the inbox App pulls alerts instead.

## Unity Gateway (formerly Unity AI Gateway)

- [Control a coding agent's model access with Unity Gateway](https://docs.databricks.com/aws/en/ai-gateway/govern-coding-agent-models): EXECUTE grants, rate limits, budgets and the usage table.
- [Connect Claude Code to Unity Gateway](https://docs.databricks.com/aws/en/ai-gateway/coding-agent-claude): the client setup the `ug` flow builds on.
- [Add guardrails to a model service](https://docs.databricks.com/aws/en/ai-gateway/moderate-tutorial): hands-on guardrail setup. Beta.
- [Guardrails for AI services (service policies)](https://docs.databricks.com/aws/en/data-governance/unity-catalog/service-policies): policy model and preview enablement. Beta.
- [Built-in guardrails](https://docs.databricks.com/aws/en/data-governance/unity-catalog/service-policies/built-in-guardrails): jailbreak and prompt-injection, PII, and unsafe-content checks with Deny, Mask and Log modes. Beta.
- [How Databricks manages its own coding agent spend with Unity Gateway Budgets](https://www.databricks.com/blog/how-databricks-manages-its-own-coding-agent-spend-unity-ai-gateway-budgets): budgets as a cost-control pattern for coding agents.

## OpenShell (NVIDIA)

- [OpenShell overview](https://docs.nvidia.com/openshell/about/why-open-shell): the policy model (filesystem, network, process) and the agent sandbox concept.
- [Installation](https://docs.nvidia.com/openshell/about/installation): local gateway install on macOS, including the Docker requirement.
- [Sandbox runtimes](https://docs.nvidia.com/openshell/how-it-works/sandboxes/runtimes): Docker, Podman, MicroVM and Kubernetes drivers.
- [Inference routing](https://docs.nvidia.com/openshell/how-it-works/inference): how model calls leave the sandbox and where placeholder credentials are swapped.
- [OCSF JSON export](https://docs.nvidia.com/openshell/observability/ocsf-json-export): audit events as OCSF v1.8.0 JSON Lines, with the on-disk location and enable command.
- [Logging](https://docs.nvidia.com/openshell/observability/logging): the supervisor log format and allow / deny lines.
- [OpenShell on GitHub](https://github.com/ai-openshell/openshell): source, releases and the install script.

## Security frameworks and schemas

- [MITRE ATLAS](https://atlas.mitre.org/): the adversarial ML and AI threat framework. Technique IDs used in `docs/atlas-mapping.md`.
- [MITRE ATLAS data](https://github.com/mitre-atlas/atlas-data): machine-readable releases (v2026.11 used here), including the agent-specific techniques.
- [OCSF schema](https://schema.ocsf.io/): the Open Cybersecurity Schema Framework. The shape of the OpenShell audit events.
