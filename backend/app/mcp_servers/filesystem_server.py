from mcp.server.fastmcp import FastMCP

from app.mcp_registry import filesystem


if __name__ == "__main__":
    filesystem.run(transport="stdio")
