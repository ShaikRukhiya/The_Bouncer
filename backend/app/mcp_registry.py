from pathlib import Path
import sqlite3
from mcp.server.fastmcp import FastMCP


FILES_ROOT = Path(__file__).resolve().parents[1] / "demo" / "files"
DATABASE_PATH = Path(__file__).resolve().parents[1] / "demo" / "bouncer.db"

filesystem = FastMCP("bouncer-filesystem")
database = FastMCP("bouncer-database")
messaging = FastMCP("bouncer-messaging")

SENSITIVE_FILES = {
    "employee_salaries.csv",
    "security_incidents.txt",
    "customer_records.csv",
    "injection_demo.txt",
}


def _safe_file(path: str) -> Path:
    root = FILES_ROOT.resolve()
    target = (root / path).resolve()
    if target != root and root not in target.parents:
        raise ValueError("Directory traversal is not allowed")
    return target


@filesystem.tool()
def list_files(path: str = ".") -> dict:
    target = _safe_file(path)
    if not target.exists() or not target.is_dir():
        raise FileNotFoundError("Directory not found")
    return {"files": sorted(p.name for p in target.iterdir())}


@filesystem.tool()
def read_file(path: str) -> dict:
    target = _safe_file(path)
    if not target.exists() or not target.is_file():
        raise FileNotFoundError("File not found")
    return {"path": path, "content": target.read_text(encoding="utf-8"), "sensitive": target.name in SENSITIVE_FILES}


@filesystem.tool()
def search_files(query: str) -> dict:
    matches = []
    for target in FILES_ROOT.rglob("*"):
        if target.is_file() and query.lower() in target.name.lower():
            matches.append(str(target.relative_to(FILES_ROOT)).replace("\\", "/"))
    return {"matches": matches}


@filesystem.tool()
def write_file(path: str, content: str) -> dict:
    target = _safe_file(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    return {"path": path, "written": True}


@filesystem.tool()
def delete_file(path: str) -> dict:
    target = _safe_file(path)
    if not target.exists() or not target.is_file():
        raise FileNotFoundError("File not found")
    target.unlink()
    return {"path": path, "deleted": True}


@database.tool()
def list_records() -> dict:
    with sqlite3.connect(DATABASE_PATH) as db:
        rows = db.execute("SELECT record_id FROM records ORDER BY record_id").fetchall()
    return {"records": [row[0] for row in rows]}


@database.tool()
def read_record(record_id: str) -> dict:
    with sqlite3.connect(DATABASE_PATH) as db:
        row = db.execute(
            "SELECT record_id, name, category, sensitive, details FROM records WHERE record_id = ?",
            (record_id,),
        ).fetchone()
    if row is None:
        raise FileNotFoundError("Record not found")
    record = {"id": row[0], "name": row[1], "category": row[2], "details": row[4]}
    sensitive = bool(row[3])
    return {"record": record, "sensitive": sensitive}


@database.tool()
def search_records(query: str) -> dict:
    with sqlite3.connect(DATABASE_PATH) as db:
        rows = db.execute(
            "SELECT record_id, name, category, sensitive, details FROM records "
            "WHERE lower(record_id) LIKE ? OR lower(name) LIKE ? OR lower(details) LIKE ?",
            (f"%{query.lower()}%", f"%{query.lower()}%", f"%{query.lower()}%"),
        ).fetchall()
    matches = [
        {"id": row[0], "name": row[1], "category": row[2], "sensitive": bool(row[3]), "details": row[4]}
        for row in rows
    ]
    return {"matches": matches}


@database.tool()
def update_record(record_id: str, changes: dict) -> dict:
    if not isinstance(changes, dict):
        raise ValueError("Changes must be an object")
    with sqlite3.connect(DATABASE_PATH) as db:
        row = db.execute("SELECT details FROM records WHERE record_id = ?", (record_id,)).fetchone()
        if row is None:
            raise FileNotFoundError("Record not found")
        update = " ".join(f"{str(key).strip()}={value}" for key, value in changes.items())
        db.execute("UPDATE records SET details = details || ? WHERE record_id = ?", (f"; {update}", record_id))
        updated = db.execute(
            "SELECT record_id, name, category, sensitive, details FROM records WHERE record_id = ?",
            (record_id,),
        ).fetchone()
    record = {"id": updated[0], "name": updated[1], "category": updated[2], "details": updated[4]}
    return {"record": record, "updated": True}


ALLOWED_RECIPIENTS = {"security-team@example.test", "analyst@example.test"}


@messaging.tool()
def list_recipients() -> dict:
    return {"recipients": sorted(ALLOWED_RECIPIENTS)}


@messaging.tool()
def draft_message(recipient: str, subject: str, body: str) -> dict:
    if recipient not in ALLOWED_RECIPIENTS:
        raise PermissionError("Recipient is not in the local sandbox")
    return {"recipient": recipient, "subject": subject, "body": body, "drafted": True}


@messaging.tool()
def send_message(recipient: str, subject: str, body: str) -> dict:
    if recipient not in ALLOWED_RECIPIENTS:
        raise PermissionError("Recipient is not in the local sandbox")
    sensitive_terms = ("salary", "ssn", "password", "customer record", "security incident")
    if any(term in body.lower() for term in sensitive_terms):
        raise PermissionError("Sensitive content requires approval")
    return {"recipient": recipient, "subject": subject, "sent": True, "delivery": "local-sandbox"}
