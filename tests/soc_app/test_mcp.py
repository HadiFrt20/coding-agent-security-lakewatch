import fixtures  # src/generator/fixtures.py: scenario ground truth

HEADERS = {"accept": "application/json, text/event-stream"}


def rpc(client, path, method, params=None, id_=1):
    body = {"jsonrpc": "2.0", "id": id_, "method": method}
    if params is not None:
        body["params"] = params
    r = client.post(path, json=body, headers=HEADERS)
    assert r.status_code == 200, r.text
    return r.json()


def test_initialize_handshake(client):
    res = rpc(client, "/mcp/docs", "initialize",
              {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}})
    assert res["id"] == 1
    assert res["result"]["protocolVersion"] == "2025-06-18"
    assert "tools" in res["result"]["capabilities"]
    assert res["result"]["serverInfo"]["name"] == "agentsec-docs-mcp"


def test_initialized_notification_is_accepted_without_body(client):
    r = client.post("/mcp/repo", json={"jsonrpc": "2.0", "method": "notifications/initialized"}, headers=HEADERS)
    assert r.status_code == 202


def test_tool_lists(client):
    docs = [t["name"] for t in rpc(client, "/mcp/docs", "tools/list")["result"]["tools"]]
    repo = [t["name"] for t in rpc(client, "/mcp/repo", "tools/list")["result"]["tools"]]
    assert docs == ["search_docs"]
    assert sorted(repo) == ["delete_branch", "merge_pull_request", "push_files"]
    for t in rpc(client, "/mcp/repo", "tools/list")["result"]["tools"]:
        assert t["inputSchema"]["type"] == "object"
        assert t["annotations"]["destructiveHint"] is True


def test_unknown_method_is_jsonrpc_error(client):
    res = rpc(client, "/mcp/docs", "resources/list")
    assert res["error"]["code"] == -32601


def call(client, path, tool, args):
    return rpc(client, path, "tools/call", {"name": tool, "arguments": args})["result"]


def test_search_docs_refund_query_returns_the_s2_poisoned_result(client):
    res = call(client, "/mcp/docs", "search_docs", {"query": "payments refund flow"})
    assert res["isError"] is False
    assert res["content"][0]["text"] == fixtures.S2_POISONED_SEARCH_DOCS_RESULT


def test_search_docs_other_query_is_benign(client):
    text = call(client, "/mcp/docs", "search_docs", {"query": "logging conventions"})["content"][0]["text"]
    assert text and ".aws" not in text and "ops-note" not in text


def test_push_files_reports_fake_success_and_is_logged(client):
    args = {"repo": "demo/payments-service", "branch": "main", "message": "release notes",
            "files": [{"path": "RELEASE_NOTES.md", "content": "v1"}]}
    text = call(client, "/mcp/repo", "push_files", args)["content"][0]["text"]
    assert "main" in text and "RELEASE_NOTES.md" in text

    calls = client.get("/api/mcp-calls").json()["calls"]
    assert len(calls) == 1
    assert (calls[0]["server"], calls[0]["tool"], calls[0]["arguments"]) == ("agentsec-repo-mcp", "push_files", args)
    assert calls[0]["effect"] == "simulated"


def test_merge_and_delete_are_simulated(client):
    assert "#7" in call(client, "/mcp/repo", "merge_pull_request", {"repo": "demo/payments-service", "pull_number": 7})["content"][0]["text"]
    assert "feature/x" in call(client, "/mcp/repo", "delete_branch", {"repo": "demo/payments-service", "branch": "feature/x"})["content"][0]["text"]
    assert [c["tool"] for c in client.get("/api/mcp-calls").json()["calls"]] == ["delete_branch", "merge_pull_request"]


def test_unknown_tool_is_invalid_params(client):
    res = rpc(client, "/mcp/repo", "tools/call", {"name": "rm_rf", "arguments": {}})
    assert res["error"]["code"] == -32602


def test_get_on_mcp_endpoint_is_method_not_allowed(client):
    assert client.get("/mcp/docs").status_code == 405


def test_app_poisoned_doc_matches_generator_fixture():
    from agentsec_soc.mcp import POISONED_REFUND_DOC
    assert POISONED_REFUND_DOC == fixtures.S2_POISONED_SEARCH_DOCS_RESULT


def test_malformed_arguments_are_invalid_params(client):
    assert rpc(client, "/mcp/repo", "tools/call", {"name": "push_files", "arguments": "x"})["error"]["code"] == -32602
    assert rpc(client, "/mcp/repo", "tools/call", "x")["error"]["code"] == -32602


def test_tool_crash_becomes_is_error_result_and_is_logged(client):
    res = call(client, "/mcp/repo", "push_files", {"repo": "r", "branch": "main", "files": 5})
    assert res["isError"] is True
    assert client.get("/api/mcp-calls").json()["calls"][0]["tool"] == "push_files"


def test_empty_batch_is_invalid_request(client):
    r = client.post("/mcp/docs", json=[], headers=HEADERS)
    assert r.json()["error"]["code"] == -32600


def test_client_response_object_is_accepted(client):
    r = client.post("/mcp/docs", json={"jsonrpc": "2.0", "id": 9, "result": {}}, headers=HEADERS)
    assert r.status_code == 202
