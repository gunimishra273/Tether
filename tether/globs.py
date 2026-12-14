"""The one glob implementation (plan SF-7).

Semantics: case-sensitive; ``*`` and ``?`` never cross ``/``; ``**/`` matches zero or more
directories; a trailing ``**`` matches everything below; a leading ``./`` is ignored on both
sides; a pattern ending in ``/`` means "everything below". All other characters are literal
(so ``[id]`` in ``app/session/[id]`` is literal, not a character class).
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from functools import lru_cache

EXAMPLE_SUFFIXES = (".example", ".sample", ".template", ".dist")


def _strip(path: str) -> str:
    while path.startswith("./"):
        path = path[2:]
    return path


@lru_cache(maxsize=4096)
def _compile(pattern: str) -> re.Pattern[str]:
    p = _strip(pattern)
    if p.endswith("/"):
        p += "**"
    out: list[str] = []
    i, n = 0, len(p)
    while i < n:
        c = p[i]
        if c == "*":
            if p.startswith("**", i):
                j = i + 2
                if j < n and p[j] == "/":
                    out.append("(?:.*/)?")
                    i = j + 1
                else:
                    out.append(".*")
                    i = j
            else:
                out.append("[^/]*")
                i += 1
        elif c == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(c))
            i += 1
    return re.compile("".join(out) + r"\Z", re.DOTALL)


def match(path: str, pattern: str) -> bool:
    return _compile(pattern).match(_strip(path)) is not None


def match_any(path: str, patterns: Sequence[str]) -> bool:
    return any(match(path, p) for p in patterns)


def is_sensitive(path: str, patterns: Sequence[str]) -> bool:
    """True when `path` matches a sensitive pattern and is not an example/sample/template file."""
    if not match_any(path, patterns):
        return False
    return not _strip(path).lower().endswith(EXAMPLE_SUFFIXES)
