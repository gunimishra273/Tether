from __future__ import annotations

import base64
import gzip
import json
import subprocess
import sys
from pathlib import Path

import pytest

from tests.receipt.helpers import make_receipt
from tether.models import ReceiptBundle
from tether.verify.comment import MARKER, ReceiptInvalid, ReceiptTooLarge, decode_comment, encode_comment

ROOT = Path(__file__).resolve().parents[2]


def _payload_comment(bundle: ReceiptBundle, audit_bytes: bytes) -> str:
    payload = {
        "signed": bundle.signed.model_dump(mode="json"),
        "audit_log_gz_b64": base64.b64encode(gzip.compress(audit_bytes, mtime=0)).decode("ascii"),
    }
    return f"{MARKER}\n```json\n{json.dumps(payload)}\n```\n"


def test_decode_comment_returns_none_without_marker() -> None:
    assert decode_comment("ordinary PR comment") is None


def test_encode_decode_roundtrip() -> None:
    bundle, _, _ = make_receipt()
    assert decode_comment(encode_comment(bundle)) == bundle


def test_encode_raises_receipt_too_large() -> None:
    bundle, _, _ = make_receipt()
    receipt = bundle.signed.receipt.model_copy(update={"task": "x" * 65_000})
    oversized = bundle.model_copy(
        update={"signed": bundle.signed.model_copy(update={"receipt": receipt})}
    )
    with pytest.raises(ReceiptTooLarge):
        encode_comment(oversized)


def test_decode_rejects_decompression_bomb() -> None:
    bundle, _, _ = make_receipt()
    with pytest.raises(ReceiptInvalid, match="exceeds"):
        decode_comment(_payload_comment(bundle, b" " * (8 * 1024 * 1024 + 1)))


@pytest.mark.parametrize(
    "comment",
    [
        f"{MARKER}\n```json\nnot-json\n```",
        f'{MARKER}\n```json\n{{"signed":{{}},"audit_log_gz_b64":"not-base64!"}}\n```',
    ],
)
def test_decode_rejects_invalid_base64_and_invalid_json(comment: str) -> None:
    with pytest.raises(ReceiptInvalid):
        decode_comment(comment)


def test_verify_import_is_lightweight() -> None:
    result = subprocess.run(
        [
            sys.executable,
            "-c",
            "import sys, tether.verify; assert 'fastapi' not in sys.modules; assert 'docker' not in sys.modules",
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_verify_cli_outputs_json_and_exit_code(tmp_path: Path) -> None:
    bundle, public_key, _ = make_receipt()
    comment = tmp_path / "comment.md"
    pubkey = tmp_path / "public.pem"
    files = tmp_path / "changed.txt"
    comment.write_text(encode_comment(bundle), encoding="utf-8")
    pubkey.write_bytes(public_key)
    files.write_text("src/main.py\n", encoding="utf-8")
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "tether.verify",
            "--comment-file",
            str(comment),
            "--pubkey",
            str(pubkey),
            "--head",
            "head-sha",
            "--changed-files-file",
            str(files),
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["ok"] is True
