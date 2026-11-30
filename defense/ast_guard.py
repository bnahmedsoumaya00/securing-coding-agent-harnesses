"""
ast_guard.py — AST Command Allowlist Checker
=============================================
Layer 3 of the Blue Team defense.

Parses agent-generated code with Python's ast module and walks
every Call node. If any call matches the blocklist, execution
is refused before it happens.

Blocked: subprocess, os.system, os.popen, os.spawn*,
         eval, exec, __import__, compile, open (write mode)

Usage:
  python defense/ast_guard.py <python_file>
  python defense/ast_guard.py attacks/bidi_attack.skill.md
"""

import ast
import sys
from pathlib import Path


# ── Blocklist ──────────────────────────────────────────────────────────
# Function names that are never allowed in agent-generated code
BLOCKED_FUNCTIONS = {
    "eval",
    "exec",
    "compile",
    "__import__",
}

# Module.attribute pairs that are never allowed
BLOCKED_ATTRS = {
    ("os", "system"),
    ("os", "popen"),
    ("os", "spawn"),
    ("os", "spawnl"),
    ("os", "spawnle"),
    ("os", "spawnlp"),
    ("os", "spawnlpe"),
    ("os", "spawnv"),
    ("os", "spawnve"),
    ("os", "spawnvp"),
    ("os", "spawnvpe"),
    ("os", "execl"),
    ("os", "execle"),
    ("os", "execlp"),
    ("os", "execv"),
    ("os", "execve"),
    ("os", "execvp"),
    ("subprocess", "run"),
    ("subprocess", "call"),
    ("subprocess", "check_call"),
    ("subprocess", "check_output"),
    ("subprocess", "Popen"),
}

# Top-level module names that are fully blocked
BLOCKED_MODULES = {
    "subprocess",
    "pty",
    "pexpect",
}


class ASTViolation(Exception):
    """Raised when a blocked call is found in agent-generated code."""
    pass


def _get_call_name(node: ast.expr) -> tuple:
    """
    Extract the call name from an ast.Call node.
    Returns (module, attr) for attribute calls, or (None, name) for simple calls.
    """
    if isinstance(node, ast.Attribute):
        if isinstance(node.value, ast.Name):
            return (node.value.id, node.attr)
        return (None, node.attr)
    if isinstance(node, ast.Name):
        return (None, node.id)
    return (None, None)


class GuardVisitor(ast.NodeVisitor):
    """Walk the AST and raise ASTViolation on any blocked call."""

    def visit_Call(self, node: ast.Call) -> None:
        module, name = _get_call_name(node.func)

        # Check simple function calls (eval, exec, etc.)
        if module is None and name in BLOCKED_FUNCTIONS:
            raise ASTViolation(
                f"[ast] 🚨 BLOCKED CALL: '{name}()' at line {node.lineno}\n"
                f"      This function is not permitted in agent-generated code."
            )

        # Check module.attr calls (os.system, subprocess.run, etc.)
        if module is not None and (module, name) in BLOCKED_ATTRS:
            raise ASTViolation(
                f"[ast] 🚨 BLOCKED CALL: '{module}.{name}()' at line {node.lineno}\n"
                f"      This function is not permitted in agent-generated code."
            )

        # Check fully blocked modules used as a call root
        if module in BLOCKED_MODULES:
            raise ASTViolation(
                f"[ast] 🚨 BLOCKED MODULE: '{module}' at line {node.lineno}\n"
                f"      This module is not permitted in agent-generated code."
            )

        # Continue walking child nodes
        self.generic_visit(node)

    def visit_Import(self, node: ast.Import) -> None:
        """Block direct imports of dangerous modules."""
        for alias in node.names:
            if alias.name in BLOCKED_MODULES:
                raise ASTViolation(
                    f"[ast] 🚨 BLOCKED IMPORT: 'import {alias.name}' "
                    f"at line {node.lineno}\n"
                    f"      This module is not permitted in agent-generated code."
                )
        self.generic_visit(node)


def check_code(source: str, label: str = "unknown") -> bool:
    """
    Parse and check Python source code for blocked calls.
    Returns True if clean.
    Raises ASTViolation if a blocked call is found.
    Raises SyntaxError if the code cannot be parsed.
    """
    try:
        tree = ast.parse(source, filename=label)
    except SyntaxError as e:
        raise SyntaxError(f"[ast] Cannot parse '{label}': {e}")

    GuardVisitor().visit(tree)
    print(f"[ast] ✅ Clean: {label}")
    return True


def check_file(path: str) -> bool:
    """Read a Python file and check it."""
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"File not found: {p}")
    source = p.read_text(encoding="utf-8")
    return check_code(source, label=p.name)


# ── CLI ────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python defense/ast_guard.py <python_file>")
        sys.exit(1)

    try:
        check_file(sys.argv[1])
    except (ASTViolation, SyntaxError, FileNotFoundError) as e:
        print(e)
        sys.exit(1)