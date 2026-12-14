"""Settings. FROZEN after WP0. Environment overrides are read by Settings.from_env()."""

from __future__ import annotations

import os
import secrets as _stdlib_secrets
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


def _default_home() -> Path:
    return Path(os.environ.get("TETHER_HOME", "~/.tether")).expanduser()


class Settings(BaseModel):
    model_config = ConfigDict(extra="forbid")

    home: Path = Field(default_factory=_default_home)
    gateway_host: str = "127.0.0.1"
    gateway_port: int = 8787
    admin_token: str | None = None  # None => random per run (see with_admin_token)
    sandbox_backend: Literal["docker", "local"] = "docker"
    sandbox_image: str = "tether-sandbox:latest"
    egress_mode: Literal["sink", "real"] = "sink"
    approval_ttl_s: int = 300
    command_timeout_s: int = 60
    max_output_bytes: int = 65536
    llm_model: str = "claude-sonnet-5-5"

    @property
    def db_path(self) -> Path:
        return self.home / "tether.db"

    @classmethod
    def from_env(cls) -> Settings:
        """Build settings from TETHER_* environment variables (pydantic coerces strings to Path/int)."""
        mapping = {
            "TETHER_HOME": "home",
            "TETHER_ADMIN_TOKEN": "admin_token",
            "TETHER_SANDBOX": "sandbox_backend",
            "TETHER_EGRESS": "egress_mode",
            "TETHER_LLM_MODEL": "llm_model",
            "TETHER_PORT": "gateway_port",
        }
        kw = {field: os.environ[var] for var, field in mapping.items() if os.environ.get(var)}
        return cls.model_validate(kw)

    def with_admin_token(self) -> Settings:
        """Return settings whose admin_token is set (random per run when it was None)."""
        if self.admin_token:
            return self
        return self.model_copy(update={"admin_token": _stdlib_secrets.token_urlsafe(24)})
