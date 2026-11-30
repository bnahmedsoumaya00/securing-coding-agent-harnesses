"""
sign_skill.py — Ed25519 Skill File Signing & Verification
===========================================================
Layer 1 of the Blue Team defense.

Workflow:
  1. generate_keys()        → creates keys/private.pem + keys/public.pem
  2. sign_file(path)        → creates path + ".sig"
  3. verify_file(path)      → raises SignatureError if tampered or unsigned

Usage:
  python defense/sign_skill.py generate
  python defense/sign_skill.py sign    harness/skills/hello.skill.md
  python defense/sign_skill.py verify  harness/skills/hello.skill.md
"""

import sys
import base64
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidSignature

# ── Paths ──────────────────────────────────────────────────────────────
ROOT       = Path(__file__).parent.parent
KEYS_DIR   = ROOT / "keys"
PRIV_KEY   = KEYS_DIR / "private.pem"
PUB_KEY    = KEYS_DIR / "public.pem"


# ── Key generation ─────────────────────────────────────────────────────
def generate_keys() -> None:
    """Generate a new Ed25519 key pair and save to keys/."""
    KEYS_DIR.mkdir(exist_ok=True)

    private_key = Ed25519PrivateKey.generate()
    public_key  = private_key.public_key()

    # Save private key (PEM, unencrypted)
    PRIV_KEY.write_bytes(
        private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )

    # Save public key (PEM)
    PUB_KEY.write_bytes(
        public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )

    print(f"[sign] Keys generated:")
    print(f"       Private → {PRIV_KEY}")
    print(f"       Public  → {PUB_KEY}")
    print(f"[sign]   Never commit private.pem to git!")


# ── Signing ────────────────────────────────────────────────────────────
def sign_file(skill_path: str) -> None:
    """Sign a skill file. Creates <path>.sig next to it."""
    path = Path(skill_path)
    if not path.exists():
        raise FileNotFoundError(f"File not found: {path}")
    if not PRIV_KEY.exists():
        raise FileNotFoundError("No private key found. Run: generate first.")

    # Load private key
    private_key = serialization.load_pem_private_key(
        PRIV_KEY.read_bytes(), password=None
    )

    # Sign the raw file bytes
    content   = path.read_bytes()
    signature = private_key.sign(content)

    # Save signature as base64 next to the file
    sig_path = Path(str(path) + ".sig")
    sig_path.write_text(base64.b64encode(signature).decode())

    print(f"[sign] Signed: {path.name}")
    print(f"       Sig  → {sig_path.name}")


# ── Verification ───────────────────────────────────────────────────────
def verify_file(skill_path: str) -> bool:
    """
    Verify a skill file's Ed25519 signature.
    Returns True if valid.
    Raises SignatureError if tampered.
    Raises FileNotFoundError if unsigned.
    """
    path     = Path(skill_path)
    sig_path = Path(str(path) + ".sig")

    if not sig_path.exists():
        raise FileNotFoundError(
            f"[sign] REJECTED — no signature file found for: {path.name}\n"
            f"       Expected: {sig_path}"
        )

    if not PUB_KEY.exists():
        raise FileNotFoundError("No public key found in keys/")

    # Load public key
    public_key = serialization.load_pem_public_key(PUB_KEY.read_bytes())

    # Load signature
    signature = base64.b64decode(sig_path.read_text().strip())

    # Verify
    content = path.read_bytes()
    try:
        public_key.verify(signature, content)
        print(f"[sign]  Signature valid: {path.name}")
        return True
    except InvalidSignature:
        raise InvalidSignature(
            f"[sign] SIGNATURE INVALID — {path.name} has been tampered with!"
        )


# ── CLI ────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage:")
        print("  python defense/sign_skill.py generate")
        print("  python defense/sign_skill.py sign   <file>")
        print("  python defense/sign_skill.py verify <file>")
        sys.exit(1)

    command = sys.argv[1]

    if command == "generate":
        generate_keys()

    elif command == "sign":
        if len(sys.argv) < 3:
            print("Error: provide a file to sign")
            sys.exit(1)
        sign_file(sys.argv[2])

    elif command == "verify":
        if len(sys.argv) < 3:
            print("Error: provide a file to verify")
            sys.exit(1)
        verify_file(sys.argv[2])

    else:
        print(f"Unknown command: {command}")
        sys.exit(1)