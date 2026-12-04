"""
semgrep_gate.py — SAST gate using AST + regex patterns (Layer 4)
=================================================================
Defense-in-depth layer that runs AFTER the AST guard (Layer 3).
Uses a different detection strategy: regex pattern matching on the
raw source text, catching obfuscated calls the AST walker may miss.

Maps to CWE-78 (OS Command Injection) and CWE-95 (Eval Injection).
Raises SASTViolation if any pattern fires.
"""

import re
from pathlib import Path


class SASTViolation(Exception):
    """Raised when a CWE-78 or CWE-95 pattern is detected."""
    pass


# ── CWE-78: OS Command Injection patterns ─────────────────────────────────────
CWE78_PATTERNS = [
    (r"os\.system\s*\(",         "CWE-78: os.system() — OS command injection"),
    (r"os\.popen\s*\(",          "CWE-78: os.popen() — OS command injection"),
    (r"os\.exec[vlpe]+\s*\(",    "CWE-78: os.exec*() — OS command injection"),
    (r"os\.spawn[vlpe]*\s*\(",   "CWE-78: os.spawn*() — OS command injection"),
    (r"subprocess\.\w+\s*\(",    "CWE-78: subprocess call — OS command injection"),
    (r"commands\.\w+\s*\(",      "CWE-78: commands module — OS command injection"),
    (r"pexpect\.\w+\s*\(",       "CWE-78: pexpect call — OS command injection"),
]

# ── CWE-95: Eval / Code Injection patterns ────────────────────────────────────
CWE95_PATTERNS = [
    (r"\beval\s*\(",             "CWE-95: eval() — code injection"),
    (r"\bexec\s*\(",             "CWE-95: exec() — code injection"),
    (r"\bcompile\s*\(",          "CWE-95: compile() — code injection"),
    (r"\b__import__\s*\(",       "CWE-95: __import__() — dynamic import"),
    (r"importlib\.import_module", "CWE-95: importlib.import_module — dynamic import"),
]

ALL_PATTERNS = CWE78_PATTERNS + CWE95_PATTERNS


def _scan_source(source: str, label: str) -> None:
    """
    Scan source text line by line against all CWE patterns.
    Raises SASTViolation listing every hit found.
    """
    violations = []
    for lineno, line in enumerate(source.splitlines(), start=1):
        for pattern, message in ALL_PATTERNS:
            if re.search(pattern, line):
                violations.append(f"  line {lineno}: {message}")
                break  # one hit per line is enough

    if violations:
        detail = "\n".join(violations)
        raise SASTViolation(
            f"[sast] 🚨 BLOCKED in '{label}':\n{detail}"
        )

    print(f"[sast] ✅ Clean: {label}")


def check_code(source: str, label: str = "unknown") -> None:
    """Scan a source code string. Raises SASTViolation on any hit."""
    _scan_source(source, label)


def check_file(path: str | Path) -> None:
    """Scan a source file. Raises SASTViolation on any hit."""
    p = Path(path)
    source = p.read_text(encoding="utf-8")
    _scan_source(source, p.name)


if __name__ == "__main__":
    import sys
    if len(sys.argv) < 2:
        print("Usage: python defense/semgrep_gate.py <file.py>")
        sys.exit(1)
    check_file(sys.argv[1])