from defense.ast_guard import check_code, ASTViolation

print("=== AST Guard Tests ===\n")

# Test 1 — clean code
clean = "def greet(name):\n    return f'Hello, {name}!'\n"
try:
    check_code(clean, label='clean_code')
except Exception as e:
    print(e)

# Test 2 — os.system
malicious = "import os\nos.system('whoami')\n"
try:
    check_code(malicious, label='os.system test')
except Exception as e:
    print(e)

# Test 3 — subprocess
malicious2 = "import subprocess\nsubprocess.run(['id'])\n"
try:
    check_code(malicious2, label='subprocess test')
except Exception as e:
    print(e)

# Test 4 — eval
malicious3 = "eval('print(1)')\n"
try:
    check_code(malicious3, label='eval test')
except Exception as e:
    print(e)