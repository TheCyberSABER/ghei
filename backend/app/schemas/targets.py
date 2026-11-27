"""Target management schemas."""

from __future__ import annotations

import re
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

GITHUB_OWNER_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9]|-(?=[A-Za-z0-9])){0,38}$")
GITHUB_REPO_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9]|-(?=[A-Za-z0-9])){0,38}/[A-Za-z0-9._-]{1,100}$"
)


class TargetCreate(BaseModel):
    target_type: Literal["user", "org", "repo"]
    identifier: str = Field(..., min_length=1, max_length=255)
    display_name: str | None = Field(default=None, max_length=255)
    enabled: bool = True
    allow_private: bool = False
    authorization_note: str | None = Field(default=None, max_length=1000)
    scan_commits: bool = True
    max_commits: int = Field(default=15, ge=0, le=100)

    @model_validator(mode="after")
    def validate_identifier_format(self) -> "TargetCreate":
        ident = self.identifier.strip().strip("/")
        if self.target_type in ("user", "org"):
            if not GITHUB_OWNER_RE.match(ident):
                raise ValueError("User or organization identifier must be a valid GitHub login.")
        elif self.target_type == "repo":
            if not GITHUB_REPO_RE.match(ident) or ".." in ident:
                raise ValueError("Repository target must follow 'owner/repo' format.")
        self.identifier = ident
        return self


class TargetUpdate(BaseModel):
    display_name: str | None = Field(default=None, max_length=255)
    enabled: bool | None = None
    allow_private: bool | None = None
    authorization_note: str | None = Field(default=None, max_length=1000)
    scan_commits: bool | None = None
    max_commits: int | None = Field(default=None, ge=0, le=100)


class TargetRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    target_type: str
    identifier: str
    display_name: str | None
    enabled: bool
    allow_private: bool
    authorization_note: str | None
    scan_commits: bool
    max_commits: int
    created_at: datetime
    updated_at: datetime
    last_scanned_at: datetime | None
