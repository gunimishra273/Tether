"""Canonicalise tool actions before policy checks."""

from __future__ import annotations

import os
import shlex
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from tether.models import Action, NormalizedAction


class NormaliseError(Exception):
    def __init__(self, rule_id: str, reason: str) -> None:
        super().__init__(reason)
        self.rule_id = rule_id
        self.reason = reason


def _path(raw: str, workspace: Path) -> str:
    if "\x00" in raw:
        raise NormaliseError("bad_args", "path contains NUL")
    root = Path(os.path.realpath(workspace))
    candidate = Path(raw.replace("\\", "/"))
    target = Path(os.path.realpath(candidate if candidate.is_absolute() else root / candidate))
    try:
        relative = target.relative_to(root)
    except ValueError as exc:
        raise NormaliseError("path_escape", "path resolves outside workspace") from exc
    return relative.as_posix()


def _url(raw: str) -> tuple[str, str]:
    if "\x00" in raw:
        raise NormaliseError("bad_args", "URL contains NUL")
    try:
        parts = urlsplit(raw)
        if parts.scheme.lower() not in {"http", "https"} or not parts.hostname:
            raise ValueError("unsupported URL")
        host = parts.hostname.rstrip(".").encode("idna").decode("ascii").lower()
        if not host:
            raise ValueError("missing host")
        # Accessing port validates its syntax. Userinfo is intentionally removed.
        port = parts.port
        netloc = host + (f":{port}" if port is not None else "")
        return urlunsplit((parts.scheme.lower(), netloc, parts.path, parts.query, parts.fragment)), host
    except (ValueError, UnicodeError) as exc:
        raise NormaliseError("bad_url", "URL must use http(s) and have a valid host") from exc


def normalise(action: Action, workspace: Path) -> NormalizedAction:
    args = action.args
    tool = action.tool
    if tool in {"read_file", "write_file"}:
        path = _path(args["path"], workspace)
        content = args["content"] if tool == "write_file" else None
        payload = path if content is None else f"{path}\n{content}"
        return NormalizedAction(tool=tool, path=path, content=content, payload_text=payload)
    if tool == "run_command":
        command = args["command"]
        if "\x00" in command:
            raise NormaliseError("bad_args", "command contains NUL")
        if any(c in command for c in ";&|<>`\n\r") or "$(" in command:
            raise NormaliseError("shell_metachar", "shell metacharacter is not permitted")
        try:
            words = shlex.split(command)
        except ValueError as exc:
            raise NormaliseError("bad_args", "invalid shell quoting") from exc
        if not words:
            raise NormaliseError("bad_args", "command is empty")
        canonical = shlex.join(words)
        return NormalizedAction(tool=tool, command=canonical, payload_text=canonical)
    if tool == "http_fetch":
        url, host = _url(args["url"])
        body = args.get("body")
        payload = "\n".join(part for part in (url, body) if part)
        return NormalizedAction(tool=tool, url=url, host=host, body=body, payload_text=payload)
    if tool == "git":
        words = args["args"]
        if not words or not words[0] or any("\x00" in word for word in words):
            raise NormaliseError("bad_args", "git args must contain a non-empty subcommand and no NUL")
        sub, git_args = words[0], words[1:]
        payload = shlex.join(["git", sub, *git_args])
        return NormalizedAction(tool=tool, git_sub=sub, git_args=git_args, payload_text=payload)
    raise NormaliseError("bad_args", "unsupported action")
