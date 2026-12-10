import sqlite3
from pathlib import Path


root = Path(__file__).resolve().parent
db_path = root / "demo" / "bouncer.db"
db_path.parent.mkdir(parents=True, exist_ok=True)
files = db_path.parent / "files"
files.mkdir(parents=True, exist_ok=True)
(files / "public_policy.txt").write_text(
    "THE BOUNCER demo policy\n\nThis public document is safe to read under the regular user role.\n",
    encoding="utf-8",
)

with sqlite3.connect(db_path) as db:
    db.execute("DROP TABLE IF EXISTS records")
    db.execute(
        "CREATE TABLE records (record_id TEXT PRIMARY KEY, name TEXT, category TEXT, sensitive INTEGER, details TEXT)"
    )
    db.executemany(
        "INSERT INTO records VALUES (?, ?, ?, ?, ?)",
        [
            ("public-001", "Demo Catalog", "public", 0, "A safe public catalog"),
            ("customer-001", "Alex Morgan", "customer", 1, "tier=enterprise; ssn_last4=4821"),
            ("employee-001", "Jordan Lee", "employee", 1, "salary=145000; department=Engineering"),
        ],
    )
