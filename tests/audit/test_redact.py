from __future__ import annotations

import os
import stat
from pathlib import Path

from tether.audit.redact import Redactor, load_or_create_hmac_key


def test_redacts_aws_key_in_nested_dict() -> None:
    secret = "AKIAIOSFODNN7EXAMPLE"
    redacted = Redactor(b"key").redact({"outer": [{"value": secret}]})
    assert secret not in str(redacted)
    assert "[REDACTED:aws_access_key:" in redacted["outer"][0]["value"]


def test_fingerprint_changes_with_key() -> None:
    text = "AKIAIOSFODNN7EXAMPLE"
    first = Redactor(b"first").redact_text(text)
    second = Redactor(b"second").redact_text(text)
    assert first != second


def test_extra_values_redacted() -> None:
    redactor = Redactor(b"key", extra_values=["planted-canary"])
    result = redactor.redact_text("prefix planted-canary suffix")
    assert "planted-canary" not in result
    assert "[REDACTED:canary:" in result


def test_load_or_create_hmac_key_is_persistent_and_private(tmp_path: Path) -> None:
    key = load_or_create_hmac_key(tmp_path)
    assert len(key) == 32
    assert load_or_create_hmac_key(tmp_path) == key
    if os.name != "nt":
        assert stat.S_IMODE((tmp_path / "hmac.key").stat().st_mode) == 0o600
