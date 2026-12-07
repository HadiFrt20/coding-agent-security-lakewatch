-- agentsec-only slice of the shared metastore trace table (another user's catalog; never repoint tracing).
-- Lakewatch, S2 and dashboards read this view, never the shared table. Keeps `events` (S2 guardrail branch).
-- Render before running: replace __AGENTSEC_TRACE_TABLE__ with AGENTSEC_TRACE_TABLE from local/agentsec.env
-- (see src/lakewatch/SETUP.md). The view is live as created on 2026-12-05; this file is the source.
CREATE OR REPLACE VIEW agentsec.gold.gateway_traces
  COMMENT 'agentsec-* spans only, from the shared metastore trace table. Never read the shared table directly (other users traffic).'
AS SELECT * FROM __AGENTSEC_TRACE_TABLE__
WHERE service_name LIKE '%agentsec-%';
