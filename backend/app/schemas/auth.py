"""Authentication schemas."""

from __future__ import annotations

from pydantic import BaseModel, Field


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=64)
    password: str = Field(..., min_length=1, max_length=256)


class LoginResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    csrf_token: str
    username: str
    role: str


class UserProfile(BaseModel):
    username: str
    role: str
    auth_method: str
    csrf_token: str | None = None
