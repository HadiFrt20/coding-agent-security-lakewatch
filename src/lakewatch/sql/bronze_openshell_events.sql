-- Rule-facing view of the OpenShell parsed table.
-- Lakewatch parsed tables must live in the datasource's schema, so the parser output is agentsec.raw.openshell_events
-- (OCSF objects as VARIANT, timestamp in `time`). Rules S1/S3/S4 read the flattened columns below; this projection
-- matches the former backtest mirror one-for-one, plus the lw_* lineage columns.
--
-- Two views (2026-12-05). The rules read agentsec.bronze.openshell_events, which drops the 9 synthetic SAMPLE
-- events (unmapped.sample_label set, src/lakewatch/samples/make_samples.py). agentsec.bronze.openshell_events_all
-- keeps them; src/lakewatch/backtest.py reads that view, because the backtest runs on the sample mirror.
CREATE OR REPLACE VIEW agentsec.bronze.openshell_events_all AS
SELECT
  class_uid, class_name, activity_id, activity_name, type_uid, severity, status, action, disposition,
  time                                                                  AS event_time,
  file:path::string                                                     AS file_path,
  file:name::string                                                     AS file_name,
  coalesce(process:name::string, actor:process.name::string)            AS process_name,
  coalesce(process:cmd_line::string, actor:process.cmd_line::string)    AS process_cmd_line,
  coalesce(unmapped:agentsec_user::string, actor:user.name::string)     AS user_name,  -- run identity first (shipper), like session_id
  -- Real OpenShell 0.1.11 events put the name in dst_endpoint.domain (hostname is empty). The sandbox
  -- resolving its OWN name (policy_dns_ineligible, domain = sandbox name) is not egress: drop it here so
  -- S3 does not fire on every session.
  coalesce(nullif(dst_endpoint:hostname::string, ''),
           nullif(dst_endpoint:domain::string, unmapped:agentsec_sandbox_name::string)) AS dst_host,
  dst_endpoint:ip::string                                               AS dst_ip,
  dst_endpoint:port::int                                                AS dst_port,
  -- Run identity first: real L7 events carry OpenShell's own metadata.correlation_uid, which is not the
  -- Claude Code session, so preferring it would split S4 from S2/S3 in the kill chain. Samples only have correlation_uid.
  coalesce(unmapped:agentsec_session_id::string, metadata:correlation_uid::string) AS session_id,
  coalesce(unmapped:sandbox_id::string, unmapped:agentsec_sandbox_id::string) AS sandbox_id,
  unmapped:sample_label::string                                         AS sample_label,
  firewall_rule:name::string                                            AS firewall_rule_name,  -- OpenShell policy rule that decided (L7 denies)
  lw_id, lw_meta, lw_observables
FROM agentsec.raw.openshell_events;

CREATE OR REPLACE VIEW agentsec.bronze.openshell_events AS
SELECT * FROM agentsec.bronze.openshell_events_all
WHERE sample_label IS NULL;
