-- agentsec.gold.detection_signals: the signals view the governance dashboard reads (Detections / Response pages).
-- Live definition read with SHOW CREATE TABLE on 2026-12-05. Built on agentsec.__lakewatch.signals (Lakewatch-managed).
-- user / session come out of the signal context JSON; atlas_technique is a fixed mapping per rule (kept in sync with
-- src/soc_app/agentsec_soc/atlas.py for S1 to S5; the correlation rule has no single technique).
-- Idempotent: CREATE OR REPLACE VIEW.
CREATE OR REPLACE VIEW agentsec.gold.detection_signals
WITH SCHEMA COMPENSATION
AS SELECT
  signal_id, event_time, created_at, rule_name, severity, summary, alert_id,
  get_json_object(context, '$.user')       AS user_name,
  get_json_object(context, '$.session_id') AS session_id,
  CASE regexp_extract(rule_name, '([^.]+)$', 1)  -- signals.rule_name is fully qualified: agentsec.gold.<rule>
    WHEN 'agentsec_s1_secret_file_access' THEN 'AML.T0051.001'
    WHEN 'agentsec_s2_mcp_injection'      THEN 'AML.T0080'
    WHEN 'agentsec_s3_egress_denied'      THEN 'AML.T0025'
    WHEN 'agentsec_s4_destructive_write'  THEN 'AML.T0053'
    WHEN 'agentsec_s5_gateway_bypass'     THEN 'AML.T0012'
    WHEN 'agentsec_corr_killchain'        THEN 'n/a (correlation)'
    ELSE 'unmapped'
  END AS atlas_technique
FROM agentsec.__lakewatch.signals;
