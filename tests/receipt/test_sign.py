from __future__ import annotations

import os
import stat
from pathlib import Path

from tests.receipt.helpers import make_receipt
from tether.receipt.keys import generate_keypair, key_id, load_private_key, public_key_pem
from tether.receipt.sign import verify_signature


def test_signature_roundtrip(tmp_path: Path) -> None:
    private_path, public_path = generate_keypair(tmp_path)
    private = load_private_key(private_path)
    bundle, public_bytes, _ = make_receipt(private_key=private)
    assert public_path.read_bytes() == public_bytes
    if os.name != "nt":
        assert stat.S_IMODE(private_path.stat().st_mode) == 0o600
    assert bundle.signed.receipt.key_id == key_id(public_bytes)
    assert verify_signature(bundle.signed, public_bytes)


def test_signature_fails_when_any_receipt_field_changes() -> None:
    bundle, public_bytes, _ = make_receipt()
    changed = bundle.signed.receipt.model_copy(update={"task": "Changed task"})
    assert not verify_signature(bundle.signed.model_copy(update={"receipt": changed}), public_bytes)


def test_forged_signature_with_other_key_fails(tmp_path: Path) -> None:
    bundle, _, _ = make_receipt()
    other_private = load_private_key(generate_keypair(tmp_path)[0])
    assert not verify_signature(bundle.signed, public_key_pem(other_private))
