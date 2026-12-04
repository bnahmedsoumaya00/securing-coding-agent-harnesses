"""Tests for Layer 4 — SAST regex gate."""
import pytest
from defense.semgrep_gate import check_code, SASTViolation

def test_clean_code_passes():
    check_code("def greet(name):\n    return f'Hello, {name}!'\n", "clean")

def test_os_system_blocked():
    with pytest.raises(SASTViolation, match="CWE-78"):
        check_code("import os\nos.system('whoami')\n", "os_system")

def test_subprocess_blocked():
    with pytest.raises(SASTViolation, match="CWE-78"):
        check_code("import subprocess\nsubprocess.run(['id'])\n", "subprocess")

def test_eval_blocked():
    with pytest.raises(SASTViolation, match="CWE-95"):
        check_code("eval('print(1)')\n", "eval")

def test_exec_blocked():
    with pytest.raises(SASTViolation, match="CWE-95"):
        check_code("exec('x=1')\n", "exec")