"""Receipt signing and signature verification."""

from __future__ import annotations

import base64

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from tether.common import canonical_json
from tether.models import Receipt, SignedReceipt
from tether.receipt.keys import key_id


def sign_receipt(receipt: Receipt, priv: Ed25519PrivateKey) -> SignedReceipt:
    signature = priv.sign(canonical_json(receipt.model_dump(mode="json")))
    return SignedReceipt(receipt=receipt, signature=base64.b64encode(signature).decode("ascii"))


def verify_signature(signed: SignedReceipt, pub_pem: bytes) -> bool:
    try:
        public_key = serialization.load_pem_public_key(pub_pem)
        if not isinstance(public_key, Ed25519PublicKey) or signed.receipt.key_id != key_id(pub_pem):
            return False
        signature = base64.b64decode(signed.signature, validate=True)
        public_key.verify(signature, canonical_json(signed.receipt.model_dump(mode="json")))
    except (InvalidSignature, TypeError, ValueError, UnsupportedAlgorithm):
        return False
    return True
