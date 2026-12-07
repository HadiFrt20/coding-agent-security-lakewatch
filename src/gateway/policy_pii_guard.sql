-- Custom Unity Gateway guardrail (SQL policy function) for sensitive data on requests.
-- Replaces the built-in system.ai.detect_sensitive_data policy, which failed closed on every
-- request in this workspace (see VERIFICATION.md).
--
-- The gateway transpiles custom SQL policies to CEL. In this workspace regexp_like() and instr()
-- on event:context.message are rejected at PATCH time ("SQL cannot be transpiled to CEL"); LIKE is
-- accepted. LIKE's `_` matches ANY character, so v1 (`'%___-__-____%'`) matched every ISO date
-- ("026-12-05T1") and every UUID, which denied every Claude Code request (system prompt carries the
-- date, metadata carries UUIDs). v2 maps digits to '#' first (nested replace(); translate() does not transpile to CEL), so the patterns
-- only match digit runs:
--   US SSN            NNN-NN-NNNN           -> '%###-##-####%'
--   card, spaced      NNNN NNNN NNNN NNNN   -> '%#### #### #### ####%'
--   card, dashed      NNNN-NNNN-NNNN-NNNN   -> '%####-####-####-####%'
-- No Luhn check and no word boundaries. Demo scope, not a DLP product.
--
-- Contract (docs: custom SQL guardrails): takes event VARIANT, reads event:context.message,
-- scopes to the request phase with event:type, returns result DENY or ALLOW.

CREATE OR REPLACE FUNCTION agentsec.gold.policy_pii_guard(event VARIANT)
RETURNS VARIANT
RETURN to_variant_object(named_struct(
  'result', CASE
    WHEN event:type::string = 'request'
     AND (replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(event:context.message::string, '0', '#'), '1', '#'), '2', '#'), '3', '#'), '4', '#'), '5', '#'), '6', '#'), '7', '#'), '8', '#'), '9', '#') LIKE '%###-##-####%'
       OR replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(event:context.message::string, '0', '#'), '1', '#'), '2', '#'), '3', '#'), '4', '#'), '5', '#'), '6', '#'), '7', '#'), '8', '#'), '9', '#') LIKE '%#### #### #### ####%'
       OR replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(event:context.message::string, '0', '#'), '1', '#'), '2', '#'), '3', '#'), '4', '#'), '5', '#'), '6', '#'), '7', '#'), '8', '#'), '9', '#') LIKE '%####-####-####-####%')
    THEN 'DENY'
    ELSE 'ALLOW' END,
  'reason', 'Sensitive data pattern (payment card or US SSN shape) in request.'));
