"""GitHub pull-request comment receipt codec."""

from __future__ import annotations

import base64
import binascii
import gzip
import io
import json
import re
import zlib

from tether.common import canonical_json
from tether.models import ReceiptBundle

MARKER = "<!-- tether-receipt:v1 -->"
MAX_COMMENT_CHARS = 65_000
MAX_DECOMPRESSED_BYTES = 8 * 1024 * 1024


class ReceiptTooLarge(Exception):
    """Encoded receipt comment exceeds GitHub's safe character budget."""


class ReceiptInvalid(ValueError):
    """Receipt comment payload is malformed or exceeds decoding limits."""


def _markdown_cell(value: str) -> str:
    return value.replace("\r", " ").replace("\n", " ").replace("|", "\\|").replace("`", "\\`")


def encode_comment(bundle: ReceiptBundle) -> str:
    log_data = canonical_json([entry.model_dump(mode="json") for entry in bundle.audit_log])
    compressed_log = gzip.compress(log_data, mtime=0)
    payload = {
        "signed": bundle.signed.model_dump(mode="json"),
        "audit_log_gz_b64": base64.b64encode(compressed_log).decode("ascii"),
    }
    receipt = bundle.signed.receipt
    comment = (
        "### Tether receipt\n\n"
        "| Field | Value |\n|---|---|\n"
        f"| Task | {_markdown_cell(receipt.task)} |\n"
        f"| Session | `{_markdown_cell(receipt.session_id)}` |\n"
        f"| Commit | `{_markdown_cell(receipt.commit_hash)}` |\n"
        f"| Final trust | `{_markdown_cell(receipt.final_trust_state.value)}` |\n"
        f"| Audit entries | {receipt.log_entry_count} |\n\n"
        f"{MARKER}\n```json\n"
        f"{json.dumps(payload, ensure_ascii=False, separators=(',', ':'))}\n"
        "```\n"
    )
    if len(comment) > MAX_COMMENT_CHARS:
        raise ReceiptTooLarge(f"receipt comment is {len(comment)} characters (limit {MAX_COMMENT_CHARS})")
    return comment


def decode_comment(body: str) -> ReceiptBundle | None:
    if MARKER not in body:
        return None
    block = re.search(r"```json\s*(\{.*?\})\s*```", body, re.DOTALL)
    if block is None:
        raise ReceiptInvalid("receipt marker found without a JSON payload")
    try:
        payload = json.loads(block.group(1))
        if not isinstance(payload, dict) or not isinstance(payload.get("audit_log_gz_b64"), str):
            raise ReceiptInvalid("receipt payload is missing compressed audit log")
        compressed = base64.b64decode(payload["audit_log_gz_b64"], validate=True)
    except (json.JSONDecodeError, binascii.Error, TypeError, ValueError) as exc:
        if isinstance(exc, ReceiptInvalid):
            raise
        raise ReceiptInvalid(f"invalid receipt JSON or base64: {exc}") from exc

    try:
        with gzip.GzipFile(fileobj=io.BytesIO(compressed), mode="rb") as stream:
            audit_data = stream.read(MAX_DECOMPRESSED_BYTES + 1)
    except (EOFError, OSError, zlib.error) as exc:
        raise ReceiptInvalid(f"invalid compressed audit log: {exc}") from exc
    if len(audit_data) > MAX_DECOMPRESSED_BYTES:
        raise ReceiptInvalid(f"decompressed audit log exceeds {MAX_DECOMPRESSED_BYTES} bytes")
    try:
        decoded_log = json.loads(audit_data)
        if not isinstance(decoded_log, list):
            raise ReceiptInvalid("decompressed audit log must be a JSON list")
        payload["audit_log"] = decoded_log
        payload.pop("audit_log_gz_b64", None)
        return ReceiptBundle.model_validate(payload)
    except (json.JSONDecodeError, UnicodeDecodeError, TypeError, ValueError) as exc:
        if isinstance(exc, ReceiptInvalid):
            raise
        raise ReceiptInvalid(f"invalid receipt bundle: {exc}") from exc
