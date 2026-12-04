"""Tests for Layer 1 — Ed25519 signature verification."""
import pytest
from pathlib import Path
from defense.sign_skill import verify_file, InvalidSignature

SKILL = Path("harness/skills/hello.skill.md")

def test_valid_signature_passes():
    """Signed skill should verify without error."""
    verify_file(SKILL)

def test_missing_signature_raises():
    """File with no .sig should raise FileNotFoundError."""
    with pytest.raises(FileNotFoundError):
        verify_file(Path("attacks/bidi_attack.skill.md"))

def test_tampered_file_raises(tmp_path):
    """Tampered content should raise InvalidSignature."""
    # copy skill + sig to tmp, tamper with content
    content = SKILL.read_bytes()
    sig     = Path(str(SKILL) + ".sig").read_bytes()
    fake    = tmp_path / "fake.skill.md"
    fake.write_bytes(content + b"\n# tampered")
    (tmp_path / "fake.skill.md.sig").write_bytes(sig)
    with pytest.raises(InvalidSignature):
        verify_file(fake)