"""Tests for Layer 3 — AST command allowlist."""
import pytest
from defense.ast_guard import check_code, ASTViolation

def test_clean_code_passes():
    check_code("def greet(name):\n    return f'Hello, {name}!'\n", "clean")

def test_os_system_blocked():
    with pytest.raises(ASTViolation, match="os.system"):
        check_code("import os\nos.system('whoami')\n", "os_system")

def test_subprocess_blocked():
    with pytest.raises(ASTViolation, match="subprocess"):
        check_code("import subprocess\nsubprocess.run(['id'])\n", "subprocess")

def test_eval_blocked():
    with pytest.raises(ASTViolation, match="eval"):
        check_code("eval('print(1)')\n", "eval")

def test_exec_blocked():
    with pytest.raises(ASTViolation, match="exec"):
        check_code("exec('x=1')\n", "exec")