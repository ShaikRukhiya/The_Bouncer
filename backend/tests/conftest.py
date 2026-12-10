import pytest
from pathlib import Path
from fastapi.testclient import TestClient

from app.database import Base, engine, SessionLocal
from app.main import app


@pytest.fixture(autouse=True)
def clean_database():
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    files = Path(__file__).resolve().parents[1] / "demo" / "files"
    files.mkdir(parents=True, exist_ok=True)
    (files / "public_policy.txt").write_text(
        "THE BOUNCER demo policy\n\nThis public document is safe to read under the regular user role.\n",
        encoding="utf-8",
    )
    yield
    db = SessionLocal()
    db.close()


@pytest.fixture
def client():
    return TestClient(app)
