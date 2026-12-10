import asyncio
import json
import os
import sys
from pathlib import Path
from typing import Any

from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client


BACKEND_ROOT = Path(__file__).resolve().parents[1]
SERVER_MODULES = {
    "filesystem": "app.mcp_servers.filesystem_server",
    "database": "app.mcp_servers.database_server",
    "messaging": "app.mcp_servers.messaging_server",
}


class MCPGatewayClient:
    def _parameters(self, server: str) -> StdioServerParameters:
        module = SERVER_MODULES.get(server)
        if module is None:
            raise ValueError(f"Unknown MCP server: {server}")
        environment = os.environ.copy()
        existing_path = environment.get("PYTHONPATH")
        environment["PYTHONPATH"] = (
            str(BACKEND_ROOT)
            if not existing_path
            else os.pathsep.join((str(BACKEND_ROOT), existing_path))
        )
        return StdioServerParameters(
            command=sys.executable,
            args=["-m", module],
            env=environment,
        )

    async def call_tool(self, server: str, tool: str, arguments: dict[str, Any]) -> Any:
        async with asyncio.timeout(30):
            async with stdio_client(self._parameters(server)) as (read_stream, write_stream):
                async with ClientSession(read_stream, write_stream) as session:
                    await session.initialize()
                    result = await session.call_tool(tool, arguments)
                    if result.isError:
                        messages = [
                            item.text for item in result.content
                            if getattr(item, "type", None) == "text"
                        ]
                        raise RuntimeError("; ".join(messages) or "MCP server reported a tool error")
                    return self._decode_content(result.content)

    async def list_tools(self, server: str) -> list[str]:
        tools = await self.list_tool_specs(server)
        return [tool["name"] for tool in tools]

    async def list_tool_specs(self, server: str) -> list[dict[str, Any]]:
        async with asyncio.timeout(15):
            async with stdio_client(self._parameters(server)) as (read_stream, write_stream):
                async with ClientSession(read_stream, write_stream) as session:
                    await session.initialize()
                    result = await session.list_tools()
                    return [
                        {
                            "name": tool.name,
                            "description": tool.description or "",
                            "inputSchema": tool.inputSchema,
                        }
                        for tool in result.tools
                    ]

    @staticmethod
    def _decode_content(content: list[Any]) -> Any:
        text_items = [item.text for item in content if getattr(item, "type", None) == "text"]
        if len(text_items) == 1:
            try:
                return json.loads(text_items[0])
            except json.JSONDecodeError:
                return text_items[0]
        if text_items:
            return text_items
        return []

    def call_tool_sync(self, server: str, tool: str, arguments: dict[str, Any]) -> Any:
        return asyncio.run(self.call_tool(server, tool, arguments))

    def list_tools_sync(self, server: str) -> list[str]:
        return asyncio.run(self.list_tools(server))

    def list_tool_specs_sync(self, server: str) -> list[dict[str, Any]]:
        return asyncio.run(self.list_tool_specs(server))
