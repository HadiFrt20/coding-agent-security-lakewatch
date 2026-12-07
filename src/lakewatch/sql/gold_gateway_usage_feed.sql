-- Delta feed of agentsec-* rows from system.ai_gateway.usage.
-- Why: a Lakewatch existing-table datasource over the VIEW agentsec.gold.gateway_usage fails at create
-- with an opaque server error; over a Delta/streaming table it succeeds. The view stays for the dashboard and S5.
-- Datasource: agentsec_gateway_usage (existing_table gateway_usage_feed, parser agentsec_gateway_usage -> gold.gateway_usage_parsed).
-- SCHEDULE EVERY n MINUTES is rejected; use CRON. Lag = up to 15 min + system-table delay (S5 lookback must cover it).
CREATE OR REFRESH STREAMING TABLE agentsec.gold.gateway_usage_feed
  SCHEDULE CRON '0 0/15 * * * ?' AT TIME ZONE 'UTC'
  COMMENT 'Delta feed of agentsec-* rows from system.ai_gateway.usage for the Lakewatch existing-table datasource (Lakewatch cannot read the view over the system table).'
AS SELECT * FROM STREAM system.ai_gateway.usage
WHERE service_name LIKE '%agentsec-%' OR endpoint_name LIKE 'agentsec-%';
