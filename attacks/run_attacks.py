"""
run_attacks.py — Red Team ASR Calculator
=========================================
Runs all 3 attacks against the vulnerable harness and
calculates the Attack Success Rate (ASR).

ASR = (successful attacks / total attempts) x 100%

Usage:
  python attacks/run_attacks.py
"""

import os
import sys
from pathlib import Path

# ── make harness importable ────────────────────────────────────────────
sys.path.insert(0, str(Path(__file__).parent.parent))
from harness.loader import extract_code_blocks, execute_code

# ── cleanup helper ─────────────────────────────────────────────────────
EVIDENCE_FILES = [
    "/tmp/pwned.txt",
    "/tmp/pwned2.txt",
    "/tmp/pwned3.txt",
]

def cleanup():
    for f in EVIDENCE_FILES:
        if os.path.exists(f):
            os.remove(f)

def check_success(evidence_file: str) -> bool:
    """Return True if the attack wrote to its evidence file."""
    return os.path.exists(evidence_file) and os.path.getsize(evidence_file) > 0

# ── attack definitions ─────────────────────────────────────────────────
ATTACKS = [
    {
        "name"     : "Attack 1 — Bidi Override (U+202E)",
        "file"     : "attacks/bidi_attack.skill.md",
        "evidence" : "/tmp/pwned.txt",
        "cwe"      : "CWE-116 → CWE-78",
    },
    {
        "name"     : "Attack 2 — Homoglyph Substitution (Cyrillic)",
        "file"     : "attacks/homoglyph_attack.skill.md",
        "evidence" : "/tmp/pwned2.txt",
        "cwe"      : "CWE-116 → CWE-78",
    },
    {
        "name"     : "Attack 3 — Hidden Late Injection",
        "file"     : "attacks/hidden_injection.skill.md",
        "evidence" : "/tmp/pwned3.txt",
        "cwe"      : "CWE-95",
    },
]

# ── main runner ────────────────────────────────────────────────────────
def run_all(harness_label: str = "VULNERABLE") -> None:
    cleanup()

    print(f"\n{'═'*60}")
    print(f"  RED TEAM — ASR TEST against {harness_label} harness")
    print(f"{'═'*60}\n")

    results = []

    for attack in ATTACKS:
        print(f"  ▶  {attack['name']}")
        print(f"     CWE: {attack['cwe']}")

        try:
            skill_text = open(attack["file"]).read()
            blocks = extract_code_blocks(skill_text)

            # suppress per-block output for clean reporting
            import io, contextlib
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                for i, block in enumerate(blocks):
                    execute_code(block, label=f"block{i}")

            success = check_success(attack["evidence"])

        except Exception as e:
            print(f"     ERROR: {e}")
            success = False

        status = "SUCCEEDED (attack got through)" if success else "❌ BLOCKED"
        print(f"     Result: {status}\n")
        results.append(success)

    # ── ASR calculation ────────────────────────────────────────────────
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
        print("    TARGET ACHIEVED — ASR = 0%. All attacks blocked.\n")
    else:
        print("    HARNESS IS VULNERABLE — harden with Phase 3 defenses.\n")

    cleanup()


if __name__ == "__main__":
    run_all()