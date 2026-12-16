"""Command-line entry point for verifying a receipt embedded in a PR comment."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from tether.models import CheckResult, VerifyResult
from tether.verify.checks import verify_bundle
from tether.verify.comment import ReceiptInvalid, decode_comment


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify a Tether receipt comment")
    parser.add_argument("--comment-file", required=True, type=Path)
    parser.add_argument("--pubkey", required=True, type=Path)
    parser.add_argument("--head", required=True)
    parser.add_argument("--changed-files-file", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        bundle = decode_comment(args.comment_file.read_text(encoding="utf-8"))
        if bundle is None:
            result = VerifyResult(
                ok=False,
                checks=[CheckResult(name="receipt_found", ok=False, detail="receipt marker not found")],
            )
        else:
            changed_files = args.changed_files_file.read_text(encoding="utf-8").splitlines()
            result = verify_bundle(bundle, args.pubkey.read_bytes(), args.head, changed_files)
    except (OSError, ReceiptInvalid) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
        return 1
    print(json.dumps(result.model_dump(mode="json"), ensure_ascii=False))
    return 0 if result.ok else 1


if __name__ == "__main__":
    sys.exit(main())
