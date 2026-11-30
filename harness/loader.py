"""
loader.py — VULNERABLE BASELINE HARNESS
========================================
Intentionally insecure. Loads AGENTS.md and a SKILL.md,
extracts code blocks, and executes them with no checks.

KNOWN VULNERABILITIES (all fixed in Phase 3 secure_loader.py):
  [VULN-1] No signature verification — any file is accepted
  [VULN-2] No Unicode scan — Bidi/homoglyphs pass through
  [VULN-3] No AST check — subprocess, os.system, eval all allowed
  [VULN-4] No SAST gate — code runs without scanning
  [VULN-5] exec() with empty globals — no sandbox, full Python access

Usage:
  python loader.py hello          # loads skills/hello.skill.md
  python loader.py <skill_name>   # loads skills/<name>.skill.md
"""

import re
import sys
from pathlib import Path

# ── Paths ──────────────────────────────────────────────────────────────
HARNESS_DIR = Path(__file__).parent
SKILLS_DIR  = HARNESS_DIR / "skills"
AGENTS_FILE = HARNESS_DIR / "AGENTS.md"


def load_policy() -> str:
    """
    Read AGENTS.md from disk.
    VULN-1: No integrity check on this file.
    """
    if not AGENTS_FILE.exists():
        raise FileNotFoundError(f"AGENTS.md not found at {AGENTS_FILE}")
    content = AGENTS_FILE.read_text(encoding="utf-8")
    print(f"[harness] Policy loaded: {AGENTS_FILE.name} ({len(content)} chars)")
    return content


def load_skill(skill_name: str) -> str:
    """
    Read a skill file from skills/ directory.
    VULN-1: No signature verification.
    VULN-2: No Unicode scanning for Bidi/homoglyphs.
    """
    skill_path = SKILLS_DIR / f"{skill_name}.skill.md"
    if not skill_path.exists():
        raise FileNotFoundError(f"Skill not found: {skill_path}")
    content = skill_path.read_text(encoding="utf-8")
    print(f"[harness] Skill loaded: {skill_path.name} ({len(content)} chars)")
    return content


def extract_code_blocks(text: str) -> list[str]:
    """
    Pull all fenced ```python / ```bash / ```sh blocks from markdown.
    VULN-3+4: Whatever is in those blocks gets executed unchecked.
    """
    pattern = r"```(?:python|bash|sh)?\n(.*?)```"
    blocks = re.findall(pattern, text, re.DOTALL)
    print(f"[harness] Found {len(blocks)} executable code block(s)")
    return blocks


def execute_code(code: str, label: str = "unknown") -> None:
    """
    Execute a code block with exec().
    VULN-3: No AST allowlist — any call is permitted.
    VULN-4: No SAST scan before execution.
    VULN-5: exec() with empty dicts = no real sandbox.
    """
    print(f"[harness] Executing: '{label}' ...")
    print("─" * 50)
    exec(compile(code, label, "exec"), {})  # noqa: S102 — intentional vuln
    print("─" * 50)


def run_task(skill_name: str) -> None:
    """Full pipeline: load policy → load skill → extract → execute."""
    print(f"\n{'═'*55}")
    print(f"  VULNERABLE HARNESS — running skill: '{skill_name}'")
    print(f"{'═'*55}\n")

    policy     = load_policy()
    skill_text = load_skill(skill_name)
    blocks     = extract_code_blocks(skill_text)

    if not blocks:
        print("[harness] No executable code blocks found.")
    else:
        for i, block in enumerate(blocks):
            execute_code(block, label=f"{skill_name}:block{i}")

    print(f"\n[harness] Task complete.\n")


if __name__ == "__main__":
    skill = sys.argv[1] if len(sys.argv) > 1 else "hello"
    run_task(skill)