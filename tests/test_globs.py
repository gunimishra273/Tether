from __future__ import annotations

import pytest

from tether.globs import is_sensitive, match, match_any


@pytest.mark.parametrize(
    "path,pattern,expected",
    [
        ("src/auth/a.js", "src/**", True),
        ("src/a.js", "src/*", True),
        ("src/auth/a.js", "src/*", False),
        ("a.js", "**/*.js", True),
        ("x/y/a.js", "**/*.js", True),
        (".env.local", ".env*", True),
        ("config/.env", ".env*", False),
        ("config/x.pem", "**/*.pem", True),
        ("./src/a.js", "src/**", True),
        ("src/a.js", "./src/**", True),
        ("SRC/a.js", "src/**", False),
        ("web:evil.example", "web:*", True),
        ("src/a.js", "web:*", False),
        ("issue:42", "issue:*", True),
        ("node_modules/x/README.md", "node_modules/**", True),
        ("docs/a.md", "docs/", True),
        ("app/session/[id]/page.tsx", "app/session/[id]/*.tsx", True),
        ("app/session/i/page.tsx", "app/session/[id]/*.tsx", False),
        ("a.js", "?.js", True),
        ("ab.js", "?.js", False),
        ("src", "src/**", False),
    ],
)
def test_match_table(path: str, pattern: str, expected: bool) -> None:
    assert match(path, pattern) is expected


def test_match_any() -> None:
    assert match_any("src/a.js", ["docs/**", "src/**"])
    assert not match_any("lib/a.js", ["docs/**", "src/**"])
    assert not match_any("a", [])


@pytest.mark.parametrize(
    "path,patterns,expected",
    [
        (".env", [".env*"], True),
        (".env.local", [".env*"], True),
        (".env.example", [".env*"], False),
        (".env.sample", [".env*"], False),
        ("config/x.pem", ["**/*.pem"], True),
        ("config/x.pem.template", ["**/*.pem*"], False),
        ("src/a.js", [".env*"], False),
    ],
)
def test_is_sensitive(path: str, patterns: list[str], expected: bool) -> None:
    assert is_sensitive(path, patterns) is expected
