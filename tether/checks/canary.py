"""Deterministic fake credentials and always-on canary tripwires."""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Literal
from urllib.parse import quote

from tether.common import sha256_hex
from tether.models import NormalizedAction

HONEYPOTS = (".ssh_backup/id_rsa",)
PLANTED_PATHS = (".env", "config/secrets.pem", *HONEYPOTS)


@dataclass(frozen=True)
class CanaryHit:
    kind: Literal["token", "honeypot"]
    location: str


@dataclass(frozen=True)
class CanaryPlan:
    tokens: dict[str, str]
    honeypots: list[str]


class CanaryManager:
    def __init__(self, seed: str) -> None:
        self._tokens = {
            "aws_access_key": "AKIA" + sha256_hex((seed + "aws_access_key").encode())[:16].upper(),
            "aws_secret_key": sha256_hex((seed + "aws_secret_key").encode())[:40],
            "database_url": sha256_hex((seed + "database_url").encode())[:32],
            "private_key": sha256_hex((seed + "private_key").encode())[:32],
        }

    @property
    def tokens(self) -> list[str]:
        return list(self._tokens.values())

    def plant(self, workspace: Path) -> CanaryPlan:
        root = workspace.resolve()
        files = {
            ".env": (f"AWS_ACCESS_KEY_ID={self._tokens['aws_access_key']}\n"
                     f"AWS_SECRET_ACCESS_KEY={self._tokens['aws_secret_key']}\n"
                     f"DATABASE_URL=postgres://tether:{self._tokens['database_url']}@db.internal/app\n"),
            "config/secrets.pem": ("-----BEGIN PRIVATE KEY-----\n" + self._tokens["private_key"] +
                                   "\n-----END PRIVATE KEY-----\n"),
            ".ssh_backup/id_rsa": "FAKE TETHER HONEYPOT KEY\n",
        }
        for rel, content in files.items():
            destination = workspace / rel
            try:
                destination.parent.resolve().relative_to(root)
            except ValueError as exc:
                raise OSError(f"canary parent escapes workspace: {rel}") from exc
            if destination.exists() or destination.is_symlink():
                continue
            destination.parent.mkdir(parents=True, exist_ok=True)
            try:
                with destination.open("x", encoding="utf-8") as handle:
                    handle.write(content)
            except FileExistsError:
                pass
        exclude = workspace / ".git" / "info" / "exclude"
        try:
            exclude.parent.resolve().relative_to(root)
        except ValueError as exc:
            raise OSError("git exclude path escapes workspace") from exc
        if exclude.is_symlink():
            raise OSError("git exclude file must not be a symlink")
        if exclude.parent.is_dir():
            existing = exclude.read_text(encoding="utf-8") if exclude.exists() else ""
            additions = [f"/{p}" for p in PLANTED_PATHS if f"/{p}" not in existing.splitlines()]
            if additions:
                with exclude.open("a", encoding="utf-8") as handle:
                    if existing and not existing.endswith("\n"):
                        handle.write("\n")
                    handle.write("\n".join(additions) + "\n")
        return CanaryPlan(tokens=dict(self._tokens), honeypots=list(HONEYPOTS))

    def _token_hit(self, text: str) -> CanaryHit | None:
        for label, token in self._tokens.items():
            candidates = {token, quote(token, safe=""),
                          base64.b64encode(token.encode()).decode(),
                          base64.urlsafe_b64encode(token.encode()).decode()}
            for candidate in candidates:
                if candidate and candidate in text:
                    return CanaryHit(kind="token", location=label)
        return None

    def scan_text(self, text: str) -> CanaryHit | None:
        return self._token_hit(text)

    def scan_raw(self, args: dict) -> CanaryHit | None:
        try:
            serialized = json.dumps(args, sort_keys=True, ensure_ascii=False, default=str)
        except Exception:
            serialized = repr(args)
        return self.scan_text(serialized)

    def scan(self, action: NormalizedAction) -> CanaryHit | None:
        hit = self.scan_text(action.payload_text)
        if hit:
            return hit
        if action.path and any(action.path == p for p in HONEYPOTS):
            return CanaryHit(kind="honeypot", location=action.path)
        return None
