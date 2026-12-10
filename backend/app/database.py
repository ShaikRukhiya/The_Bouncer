from collections.abc import Generator

from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.config import get_settings


settings = get_settings()
engine = create_engine(
    settings.database_url,
    connect_args={"check_same_thread": False} if settings.database_url.startswith("sqlite") else {},
)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)


class Base(DeclarativeBase):
    pass


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def migrate_schema() -> None:
    Base.metadata.create_all(bind=engine)
    inspector = inspect(engine)
    if "tool_events" in inspector.get_table_names():
        columns = {column["name"] for column in inspector.get_columns("tool_events")}
        if "execution_status" not in columns:
            with engine.begin() as connection:
                connection.execute(
                    text(
                        "ALTER TABLE tool_events "
                        "ADD COLUMN execution_status VARCHAR(32) NOT NULL DEFAULT 'not_executed'"
                    )
                )
