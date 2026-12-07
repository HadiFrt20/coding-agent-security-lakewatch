-- agentsec.gold.alert_deliveries: one row per Lakewatch alert the SOC App has received.
-- Written by the App's signals poller (src/soc_app/agentsec_soc/poller.py, one row per alert_id) and by the
-- manual /webhook/lakewatch route. Read by the inbox. Grants for the App service principal: src/soc_app/README.md.
-- Live DDL read with SHOW CREATE TABLE on 2026-12-05 (no alert_id column: it lives in raw_payload).
-- Idempotent: CREATE TABLE IF NOT EXISTS. Columns match SqlStore.insert_alert in src/soc_app/agentsec_soc/store.py.
CREATE TABLE IF NOT EXISTS agentsec.gold.alert_deliveries (
  received_at     TIMESTAMP,
  rule_name       STRING,
  severity        STRING,
  atlas_technique STRING,
  `user`          STRING,
  session_id      STRING,
  summary         STRING,
  raw_payload     STRING
)
USING DELTA
CLUSTER BY AUTO
COMMENT 'agentsec SOC App deliveries: one row per Lakewatch alert (signals poll or webhook).';
