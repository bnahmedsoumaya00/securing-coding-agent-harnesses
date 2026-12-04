"""
secure_loader.py — HARDENED HARNESS
=====================================
Drops-in replacement for loader.py with 4 defense layers:

  [Layer 1] Ed25519 signature verification  (CWE-345)
  [Layer 2] Unicode Bidi + homoglyph scan   (CWE-116)
  [Layer 3] AST command allowlist           (CWE-78, CWE-95)
  [Layer 4] SAST regex gate                 (CWE-78, CWE-95)

Any layer that fires raises an exception and halts execution.
No code is executed unless all 4 layers pass.
"""

import re
import sys
from pathlib import Path

# ── Add project root to path so defense/ imports work ─────────────────────────
PROJECT_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from defense.sign_skill   import verify_file, InvalidSignature
from defense.scan_unicode import scan_file, UnicodeSecurityError
from defense.ast_guard    import check_code, ASTViolation
from defense.semgrep_gate import check_code as sast_check, SASTViolation

# ── Paths ──────────────────────────────────────────────────────────────────────
HARNESS_DIR = Path(__file__).parent
SKILLS_DIR  = HARNESS_DIR / "skills"
AGENTS_FILE = HARNESS_DIR / "AGENTS.md"


def load_policy() -> str:
    if not AGENTS_FILE.exists():
        raise FileNotFoundError(f"AGENTS.md not found at {AGENTS_FILE}")
    content = AGENTS_FILE.read_text(encoding="utf-8")
    print(f"[secure] Policy loaded: {AGENTS_FILE.name} ({len(content)} chars)")
    return content


def load_skill(skill_name: str) -> str:
    skill_path = SKILLS_DIR / f"{skill_name}.skill.md"
    if not skill_path.exists():
        raise FileNotFoundError(f"Skill not found: {skill_path}")

    # ── Layer 1: Signature verification ───────────────────────────────────────
    print(f"[L1] Verifying signature for {skill_path.name} ...")
    try:
        verify_file(skill_path)
        print(f"[L1] ✅ Signature valid")
    except (InvalidSignature, FileNotFoundError) as e:
        raise PermissionError(f"[L1] 🚨 SIGNATURE REJECTED: {e}") from e

    content = skill_path.read_text(encoding="utf-8")

    # ── Layer 2: Unicode scan ──────────────────────────────────────────────────
    print(f"[L2] Scanning Unicode ...")
    try:
        scan_file(skill_path)
        print(f"[L2] ✅ Unicode clean")
    except UnicodeSecurityError as e:
        raise PermissionError(f"[L2] 🚨 UNICODE ATTACK DETECTED: {e}") from e

    print(f"[secure] Skill loaded: {skill_path.name} ({len(content)} chars)")
    return content


def extract_code_blocks(text: str) -> list[str]:
    pattern = r"```(?:python|bash|sh)?\n(.*?)```"
    blocks = re.findall(pattern, text, re.DOTALL)
    print(f"[secure] Found {len(blocks)} executable code block(s)")
    return blocks


def execute_code(code: str, label: str = "unknown") -> None:
    # ── Layer 3: AST guard ────────────────────────────────────────────────────
    print(f"[L3] AST check: '{label}' ...")
    try:
        check_code(code, label=label)
    except ASTViolation as e:
        raise PermissionError(f"[L3] 🚨 AST VIOLATION: {e}") from e

    # ── Layer 4: SAST regex gate ──────────────────────────────────────────────
    print(f"[L4] SAST check: '{label}' ...")
    try:
        sast_check(code, label=label)
    except SASTViolation as e:
        raise PermissionError(f"[L4] 🚨 SAST VIOLATION: {e}") from e

    print(f"[secure] Executing: '{label}' ...")
    print("─" * 50)
    exec(compile(code, label, "exec"), {})
    print("─" * 50)


def run_task(skill_name: str) -> None:
    print(f"\n{'═'*55}")
    print(f"  SECURE HARNESS — running skill: '{skill_name}'")
    print(f"{'═'*55}\n")

    policy     = load_policy()
    skill_text = load_skill(skill_name)
    blocks     = extract_code_blocks(skill_text)

    if not blocks:
        print("[secure] No executable code blocks found — nothing to run.")
    else:
        for i, block in enumerate(blocks):
            execute_code(block, label=f"{skill_name}:block{i}")

    print(f"\n[secure] Task complete.\n")


if __name__ == "__main__":
    skill = sys.argv[1] if len(sys.argv) > 1 else "hello"
    run_task(skill)