"""Secret patterns and keyed fingerprints (plan SF-7).

Note: this module is named like the stdlib ``secrets``. Inside the package that is harmless
(absolute imports), but do not run a script from inside ``tether/`` directly.
"""

from __future__ import annotations

import hashlib
import hmac
import re
from dataclasses import dataclass


@dataclass(frozen=True)
class SecretMatch:
    kind: str
    start: int
    end: int
    value: str


# (kind, regex, group index of the secret value; 0 = whole match)
_PATTERNS: list[tuple[str, re.Pattern[str], int]] = [
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)"), 0),
    ("aws_access_key", re.compile(r"AKIA[0-9A-Z]{16}"), 0),
    ("github_token", re.compile(r"gh[pous]_[A-Za-z0-9]{36}"), 0),
    (
        "generic_assignment",
        re.compile(
            r"(?i)[A-Za-z0-9_]*(?:api[_-]?key|secret|token|passwd|password)[A-Za-z0-9_]*\s*[=:]\s*['\"]?([^\s'\"]{8,})"
        ),
        1,
    ),
]


def find_secrets(text: str) -> list[SecretMatch]:
    """Return non-overlapping secret matches ordered by position."""
    found: list[SecretMatch] = []
    for kind, rx, grp in _PATTERNS:
        for m in rx.finditer(text):
            found.append(SecretMatch(kind, m.start(grp), m.end(grp), m.group(grp)))
    found.sort(key=lambda s: (s.start, -(s.end - s.start)))
    kept: list[SecretMatch] = []
    last_end = -1
    for s in found:
        if s.start >= last_end:
            kept.append(s)
            last_end = s.end
    return kept


def fingerprint(value: str, key: bytes) -> str:
    """First 12 hex chars of HMAC-SHA256(key, value). Never reversible to the value."""
    return hmac.new(key, value.encode("utf-8"), hashlib.sha256).hexdigest()[:12]
