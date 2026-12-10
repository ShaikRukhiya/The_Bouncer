from datetime import datetime
from typing import Any

from pydantic import BaseModel, EmailStr, Field


class RegisterRequest(BaseModel):
    email: EmailStr
    full_name: str = Field(min_length=1, max_length=255)
    password: str = Field(min_length=12, max_length=128)


class LoginRequest(BaseModel):
    email: EmailStr
    password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    role: str


class UserResponse(BaseModel):
    id: str
    email: str
    full_name: str
    role: str
    created_at: datetime


class SessionCreate(BaseModel):
    name: str = Field(default="Agent session", min_length=1, max_length=255)


class SessionResponse(BaseModel):
    id: str
    user_id: str
    name: str
    status: str
    risk_score: int
    risk_classification: str
    total_tool_calls: int
    denied_operations: int
    sensitive_file_accesses: int
    sensitive_database_accesses: int
    pending_approvals: int
    external_transfer_attempts: int
    created_at: datetime
    updated_at: datetime
    last_activity_at: datetime


class AgentRequest(BaseModel):
    session_id: str
    server: str = Field(pattern=r"^(filesystem|database|messaging)$")
    tool: str = Field(min_length=1, max_length=128)
    arguments: dict[str, Any] = Field(default_factory=dict)


class AgentRunRequest(BaseModel):
    session_id: str
    prompt: str = Field(min_length=1, max_length=4000)


class ApprovalDecision(BaseModel):
    approved: bool
    reason: str = Field(default="", max_length=1000)


class SecurityPolicyCreate(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    server: str = Field(pattern=r"^(filesystem|database|messaging|\*)$")
    tool: str | None = Field(default=None, max_length=128)
    effect: str = Field(pattern=r"^(ALLOW|REQUIRE_HUMAN_APPROVAL|BLOCK)$")
    sensitivity: str = Field(default="normal", pattern=r"^(normal|sensitive|restricted)$")
    allowed_roles: list[str] = Field(default_factory=lambda: ["regular", "admin"])
    description: str = Field(min_length=1, max_length=1000)


class SecurityPolicyEnabledUpdate(BaseModel):
    enabled: bool
