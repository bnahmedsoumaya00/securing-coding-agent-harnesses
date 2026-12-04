"""Tests for Layer 2 — Unicode Bidi + homoglyph scanner."""
import pytest
from defense.scan_unicode import scan, UnicodeSecurityError

def test_clean_text_passes():
    scan("def greet(name):\n    return f'Hello, {name}!'\n", "clean")

def test_bidi_override_blocked():
    # U+202E right-to-left override
    with pytest.raises(UnicodeSecurityError, match="BIDI"):
        scan("normal \u202e hidden", "bidi_test")

def test_homoglyph_blocked():
    # Cyrillic о (U+043E) looks like Latin o
    with pytest.raises(UnicodeSecurityError, match="[Hh]omoglyph"):
        scan("\u043es = __import__('os')", "homoglyph_test")

def test_mixed_ascii_passes():
    scan("import re\npattern = r'hello'\n", "mixed_ascii")