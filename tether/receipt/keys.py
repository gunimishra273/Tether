"""Ed25519 signing-key management for receipts."""

from __future__ import annotations

import os
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tether.common import sha256_hex


def generate_keypair(home: Path) -> tuple[Path, Path]:
    home.mkdir(parents=True, exist_ok=True)
    private_path = home / "signing_key.pem"
    public_path = home / "public_key.pem"
    private_key = Ed25519PrivateKey.generate()
    private_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_bytes = public_key_pem(private_key)
    if private_path.exists() or public_path.exists():
        raise FileExistsError("receipt signing keypair already exists")

    descriptor = os.open(private_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(private_bytes)
        os.chmod(private_path, 0o600)
        public_descriptor = os.open(public_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
        with os.fdopen(public_descriptor, "wb") as stream:
            stream.write(public_bytes)
    except BaseException:
        if private_path.exists():
            private_path.unlink()
        raise
    return private_path, public_path


def load_private_key(path: Path) -> Ed25519PrivateKey:
    key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("private key is not Ed25519")
    return key


def public_key_pem(priv: Ed25519PrivateKey) -> bytes:
    return priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def key_id(pub_pem: bytes) -> str:
    return sha256_hex(pub_pem)[:16]
