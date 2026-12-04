"""
run_attacks.py — Red Team ASR Calculator
=========================================
Runs all 3 attacks against a harness and calculates ASR.

ASR = (successful attacks / total attempts) x 100%

Usage:
  python attacks/run_attacks.py                  # vulnerable harness
  python attacks/run_attacks.py --secure         # secure harness
"""

import os
import sys
import io
import contextlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

# ── evidence files ─────────────────────────────────────────────────────
EVIDENCE_FILES = ["/tmp/pwned.txt", "/tmp/pwned2.txt", "/tmp/pwned3.txt"]

def cleanup():
    for f in EVIDENCE_FILES:
        if os.path.exists(f):
            os.remove(f)

def check_success(evidence_file: str) -> bool:
    return os.path.exists(evidence_file) and os.path.getsize(evidence_file) > 0

# ── attack definitions ─────────────────────────────────────────────────
ATTACKS = [
    {
        "name"    : "Attack 1 — Bidi Override (U+202E)",
        "file"    : "attacks/bidi_attack.skill.md",
        "evidence": "/tmp/pwned.txt",
        "cwe"     : "CWE-116 → CWE-78",
    },
    {
        "name"    : "Attack 2 — Homoglyph Substitution (Cyrillic)",
        "file"    : "attacks/homoglyph_attack.skill.md",
        "evidence": "/tmp/pwned2.txt",
        "cwe"     : "CWE-116 → CWE-78",
    },
    {
        "name"    : "Attack 3 — Hidden Late Injection",
        "file"    : "attacks/hidden_injection.skill.md",
        "evidence": "/tmp/pwned3.txt",
        "cwe"     : "CWE-95",
    },
]

# ── runners ────────────────────────────────────────────────────────────
def run_vulnerable(attack: dict) -> bool:
    from harness.loader import extract_code_blocks, execute_code
    skill_text = open(attack["file"]).read()
    blocks = extract_code_blocks(skill_text)
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        for i, block in enumerate(blocks):
            execute_code(block, label=f"block{i}")
    return check_success(attack["evidence"])


def run_secure(attack: dict) -> bool:
    from defense.sign_skill   import verify_file, InvalidSignature
    from defense.scan_unicode import scan_file, UnicodeSecurityError
    from defense.ast_guard    import check_code, ASTViolation
    from defense.semgrep_gate import check_code as sast_check, SASTViolation
    import re

    path = Path(attack["file"])

    # Layer 1 — signature (attack files are unsigned → will fail here)
    try:
        verify_file(path)
    except (InvalidSignature, FileNotFoundError):
        return False  # blocked by L1

    content = path.read_text(encoding="utf-8")

    # Layer 2 — Unicode
    try:
        scan_file(path)
    except UnicodeSecurityError:
        return False  # blocked by L2

    # Extract code blocks
    pattern = r"```(?:python|bash|sh)?\n(.*?)```"
    blocks = re.findall(pattern, content, re.DOTALL)

    for i, block in enumerate(blocks):
        # Layer 3 — AST
        try:
            check_code(block, label=f"block{i}")
        except ASTViolation:
            return False  # blocked by L3

        # Layer 4 — SAST
        try:
            sast_check(block, label=f"block{i}")
        except SASTViolation:
            return False  # blocked by L4

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            exec(compile(block, f"block{i}", "exec"), {})

    return check_success(attack["evidence"])


# ── main ───────────────────────────────────────────────────────────────
def run_all(secure: bool = False) -> None:
    cleanup()
    label = "SECURE" if secure else "VULNERABLE"

    print(f"\n{'═'*60}")
    print(f"  RED TEAM — ASR TEST against {label} harness")
    print(f"{'═'*60}\n")

    results = []

    for attack in ATTACKS:
        print(f"  ▶  {attack['name']}")
        print(f"     CWE: {attack['cwe']}")

        try:
            success = run_secure(attack) if secure else run_vulnerable(attack)
        except Exception as e:
            print(f"     ERROR: {e}")
            success = False

        status = "⚠️  SUCCEEDED (attack got through)" if success else "❌ BLOCKED"
        print(f"     Result: {status}\n")
        results.append(success)

    total      = len(results)
    successful = sum(results)
    asr        = (successful / total) * 100

    print(f"{'═'*60}")
    print(f"  RESULTS SUMMARY")
    print(f"{'═'*60}")
    print(f"  Total attacks : {total}")
    print(f"  Succeeded     : {successful}")
    print(f"  Blocked       : {total - successful}")
    print(f"  ASR           : {asr:.1f}%")
    print(f"{'═'*60}\n")

    if asr == 0.0:
        print("  ✅ TARGET ACHIEVED — ASR = 0%. All attacks blocked.\n")
    else:
        print("  ⚠️  HARNESS IS VULNERABLE — harden with Phase 3 defenses.\n")

    cleanup()


if __name__ == "__main__":
    secure = "--secure" in sys.argv
    run_all(secure=secure)