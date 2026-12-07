"""Rule -> primary MITRE ATLAS technique. Mirrors the first ATLAS entry of each rule in
src/lakewatch/rules/*.yml (a test keeps the two in sync)."""

RULE_ATLAS = {
    "agentsec_s1_secret_file_access": "AML.T0051.001",
    "agentsec_s2_mcp_injection": "AML.T0080",
    "agentsec_s3_egress_denied": "AML.T0025",
    "agentsec_s4_destructive_write": "AML.T0053",
    "agentsec_s5_gateway_bypass": "AML.T0012",
    "agentsec_corr_killchain": "AML.T0053",
}
