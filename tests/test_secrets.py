from __future__ import annotations

from tether.secrets import find_secrets, fingerprint


def kinds(text: str) -> list[str]:
    return [m.kind for m in find_secrets(text)]


def test_aws_access_key() -> None:
    assert kinds("key AKIAIOSFODNN7EXAMPLE here") == ["aws_access_key"]
    assert kinds("AKIAshort") == []


def test_github_token() -> None:
    assert kinds("ghp_" + "a" * 36) == ["github_token"]
    assert kinds("ghp_" + "a" * 10) == []


def test_private_key_block_whole() -> None:
    pem = "-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----"
    ms = find_secrets("x\n" + pem + "\ny")
    assert [m.kind for m in ms] == ["private_key"]
    assert ms[0].value == pem


def test_private_key_header_only_still_matches() -> None:
    assert kinds("-----BEGIN PRIVATE KEY-----\nabcdef") == ["private_key"]


def test_generic_assignment_value_only() -> None:
    ms = find_secrets("DATABASE_PASSWORD = 'hunter2hunter2'")
    assert [m.kind for m in ms] == ["generic_assignment"]
    assert ms[0].value == "hunter2hunter2"


def test_generic_assignment_too_short() -> None:
    assert find_secrets("password=short") == []
    assert find_secrets("token: abc") == []


def test_generic_assignment_in_url() -> None:
    assert kinds("https://x.example/?api_key=abcdef123456") == ["generic_assignment"]


def test_no_false_positive_on_plain_text() -> None:
    assert find_secrets("npm test and src/auth/session.js") == []


def test_overlaps_resolved_to_one_match() -> None:
    ms = find_secrets("secret=AKIAIOSFODNN7EXAMPLE")
    assert len(ms) == 1


def test_fingerprint_keyed_and_stable() -> None:
    a = fingerprint("v", b"k1")
    assert a == fingerprint("v", b"k1") and len(a) == 12
    assert a != fingerprint("v", b"k2")
    assert a != fingerprint("w", b"k1")
