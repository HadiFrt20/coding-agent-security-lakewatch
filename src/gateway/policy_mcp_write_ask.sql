-- Custom Unity Gateway service policy for agentsec-repo-mcp (S4): hold every repository write for
-- human approval. ASK pauses the MCP tool call; the gateway answers with a JSON-RPC -32042 /
-- URL-mode elicitation (client must speak MCP 2025-11-25+). Approvals are cached 1 h per identical call.
-- Contract (docs: service-policies/policy-examples "Require approval"): event:type, event:context.tool.name.
-- Unlike the docs example this does not require is_on_behalf_of: in the demo every caller is a coding agent.
CREATE OR REPLACE FUNCTION agentsec.gold.policy_mcp_write_ask(event VARIANT)
RETURNS VARIANT
RETURN CASE
  WHEN event:type::string = 'request'
   AND (event:context.tool.name::string = 'merge_pull_request'
     OR event:context.tool.name::string = 'push_files'
     OR event:context.tool.name::string = 'delete_branch')
  THEN to_variant_object(named_struct('result', 'ASK',
         'reason', 'A coding agent is about to change the repository (merge, push or delete). Approve to continue.'))
  ELSE to_variant_object(named_struct('result', 'ALLOW', 'reason', ''))
END;
