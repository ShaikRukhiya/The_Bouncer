from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.config import get_settings
from app.database import migrate_schema
from app import models  # noqa: F401
from app.api import router


settings = get_settings()


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    migrate_schema()
    from app.bootstrap import bootstrap_admin, bootstrap_policies
    bootstrap_admin()
    bootstrap_policies()
    yield


app = FastAPI(
    title=settings.app_name,
    description="Security gateway for AI agents and MCP tools",
    version="0.1.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(router, prefix="/api")


@app.get("/health", tags=["monitoring"])
def health() -> dict[str, str]:
    return {"status": "ok", "environment": settings.app_env}
