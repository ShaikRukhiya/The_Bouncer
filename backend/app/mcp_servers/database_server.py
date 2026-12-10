from app.mcp_registry import database


if __name__ == "__main__":
    database.run(transport="stdio")
