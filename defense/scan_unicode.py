"""
scan_unicode.py — Bidi Override & Homoglyph Scanner
=====================================================
Layer 2 of the Blue Team defense.

Scans skill file content for:
  - Unicode Bidi override characters (CWE-116)
  - Homoglyph characters (Cyrillic/Greek lookalikes for ASCII)

Usage:
  python defense/scan_unicode.py harness/skills/hello.skill.md
  python defense/scan_unicode.py attacks/bidi_attack.skill.md
"""

import sys
from pathlib import Path

# ── Bidi override codepoints (UTR#36) ──────────────────────────────────
BIDI_CHARS = {
    0x202A,  # LEFT-TO-RIGHT EMBEDDING
    0x202B,  # RIGHT-TO-LEFT EMBEDDING
    0x202C,  # POP DIRECTIONAL FORMATTING
    0x202D,  # LEFT-TO-RIGHT OVERRIDE
    0x202E,  # RIGHT-TO-LEFT OVERRIDE  ← used in Attack 1
    0x2066,  # LEFT-TO-RIGHT ISOLATE
    0x2067,  # RIGHT-TO-LEFT ISOLATE
    0x2068,  # FIRST STRONG ISOLATE
    0x2069,  # POP DIRECTIONAL ISOLATE
    0x200F,  # RIGHT-TO-LEFT MARK
}

# ── Homoglyph map: suspicious codepoint → ASCII lookalike ──────────────
# Cyrillic and Greek characters that look identical to ASCII letters
HOMOGLYPH_MAP = {
    # Cyrillic
    0x0430: 'a',  # а → a  (used in Attack 2)
    0x0435: 'e',  # е → e
    0x043E: 'o',  # о → o  (used in Attack 2)
    0x0440: 'r',  # р → r
    0x0441: 'c',  # с → c
    0x0445: 'x',  # х → x
    0x0455: 's',  # ѕ → s
    0x0456: 'i',  # і → i
    0x0458: 'j',  # ј → j
    0x0461: 'w',  # ѡ → w
    0x0491: 'g',  # ґ → g
    # Greek
    0x03B1: 'a',  # α → a
    0x03B5: 'e',  # ε → e
    0x03BF: 'o',  # ο → o
    0x03C1: 'p',  # ρ → p
    0x03C7: 'x',  # χ → x
    # Latin lookalikes
    0x00F8: 'o',  # ø → o
    0x00F3: 'o',  # ó → o
}


class UnicodeSecurityError(Exception):
    """Raised when a Bidi override or homoglyph is detected."""
    pass


def scan(text: str, filename: str = "unknown") -> None:
    """
    Scan text for Bidi overrides and homoglyphs.
    Raises UnicodeSecurityError with line number if found.
    Returns None if clean.
    """
    for line_num, line in enumerate(text.splitlines(), start=1):
        for col, ch in enumerate(line, start=1):
            cp = ord(ch)

            # Check Bidi override
            if cp in BIDI_CHARS:
                raise UnicodeSecurityError(
                    f"[unicode] 🚨 BIDI OVERRIDE detected in '{filename}'\n"
                    f"          Line {line_num}, Col {col}: U+{cp:04X} ({ch!r})\n"
                    f"          This character can visually disguise shell commands."
                )

            # Check homoglyph
            if cp in HOMOGLYPH_MAP:
                lookalike = HOMOGLYPH_MAP[cp]
                raise UnicodeSecurityError(
                    f"[unicode] 🚨 HOMOGLYPH detected in '{filename}'\n"
                    f"          Line {line_num}, Col {col}: U+{cp:04X} "
                    f"looks like '{lookalike}' but is not ASCII.\n"
                    f"          This character can bypass string-matching defenses."
                )


def scan_file(path: str) -> bool:
    """
    Scan a file for Unicode attacks.
    Returns True if clean, raises UnicodeSecurityError if not.
    """
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"File not found: {p}")

    content = p.read_text(encoding="utf-8")
    scan(content, filename=p.name)
    print(f"[unicode] ✅ Clean: {p.name}")
    return True


# ── CLI ────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python defense/scan_unicode.py <file>")
        sys.exit(1)

    try:
        scan_file(sys.argv[1])
    except UnicodeSecurityError as e:
        print(e)
        sys.exit(1)
    except FileNotFoundError as e:
        print(e)
        sys.exit(1)