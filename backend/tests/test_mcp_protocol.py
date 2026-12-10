from app.mcp_client import MCPGatewayClient


def test_official_mcp_client_connects_to_three_real_servers():
    client = MCPGatewayClient()
    expected_tools = {
        "filesystem": {"list_files", "read_file", "search_files", "write_file", "delete_file"},
        "database": {"list_records", "read_record", "search_records", "update_record"},
        "messaging": {"draft_message", "send_message", "list_recipients"},
    }

    for server, tools in expected_tools.items():
        assert set(client.list_tools_sync(server)) == tools


def test_gateway_mcp_client_invokes_filesystem_tool_over_protocol():
    result = MCPGatewayClient().call_tool_sync(
        "filesystem",
        "list_files",
        {"path": "."},
    )

    assert "public_policy.txt" in result["files"]
