from app.mcp_registry import messaging


if __name__ == "__main__":
    messaging.run(transport="stdio")
