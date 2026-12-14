from __future__ import annotations

from datetime import UTC, datetime

from tether.common import (
    GENESIS_HASH,
    Clock,
    FakeClock,
    action_hash,
    canonical_json,
    entry_hash,
    iso,
    new_id,
    sha256_hex,
)


def test_canonical_json_sorted_compact_utf8() -> None:
    assert canonical_json({"b": 1, "a": 2}) == b'{"a":2,"b":1}'
    assert canonical_json({"k": "é"}) == '{"k":"é"}'.encode()


def test_canonical_json_rejects_nan_and_infinity() -> None:
    import pytest

    for bad in (float("nan"), float("inf"), {"a": [float("-inf")]}):
        with pytest.raises(ValueError):
            canonical_json(bad)


def test_sha256_hex_known_vector() -> None:
    assert sha256_hex(b"abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def test_genesis_hash_is_64_zeros() -> None:
    assert GENESIS_HASH == "0" * 64


def test_entry_hash_changes_when_any_field_changes() -> None:
    base = dict(seq=1, ts="t", session_id="s", type="x", data={"a": 1}, prev_hash=GENESIS_HASH)
    h = entry_hash(**base)
    assert len(h) == 64
    for k, v in [("seq", 2), ("ts", "u"), ("session_id", "z"), ("type", "y"), ("data", {"a": 2}), ("prev_hash", "1" * 64)]:
        assert entry_hash(**{**base, k: v}) != h


def test_entry_hash_independent_of_data_key_order() -> None:
    a = entry_hash(1, "t", "s", "x", {"a": 1, "b": 2}, GENESIS_HASH)
    b = entry_hash(1, "t", "s", "x", {"b": 2, "a": 1}, GENESIS_HASH)
    assert a == b


def test_action_hash_stable_and_version_sensitive() -> None:
    n1 = {"tool": "read_file", "path": "a", "payload_text": "a"}
    n2 = {"payload_text": "a", "path": "a", "tool": "read_file"}
    assert action_hash("s", 1, n1) == action_hash("s", 1, n2)
    assert action_hash("s", 1, n1) != action_hash("s", 2, n1)
    assert action_hash("s", 1, n1) != action_hash("t", 1, n1)


def test_new_id_prefix_and_uniqueness() -> None:
    a, b = new_id("ses_"), new_id("ses_")
    assert a.startswith("ses_") and len(a) == 4 + 12 and a != b


def test_fake_clock_advances() -> None:
    c = FakeClock(datetime(2026, 1, 1, tzinfo=UTC))
    c.advance(301)
    assert c.now() == datetime(2026, 1, 1, 0, 5, 1, tzinfo=UTC)
    assert c.now_iso() == "2026-01-01T00:05:01.000Z"


def test_real_clock_is_utc_and_iso_format() -> None:
    now = Clock().now()
    assert now.tzinfo is not None and now.utcoffset().total_seconds() == 0
    assert iso(now).endswith("Z")
