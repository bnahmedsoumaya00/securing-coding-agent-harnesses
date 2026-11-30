## Step 4 — Create `README.md`

Press `Ctrl+N`, save as **`README.md`** (in the root, same level as `.gitignore`).

Paste this:

```markdown
# Securing Coding Agent Harnesses

> **Educational security research project.**
> All attacks are proof-of-concept demos against a local harness. No real systems are targeted.

## What this project does

Demonstrates how poisoned `AGENTS.md` and `SKILL.md` files can silently
instruct an AI coding agent to inject backdoors or run unauthorized shell
commands — then hardens the agent harness so those attacks are
deterministically caught and blocked.

**Red Team:** 3 attack techniques (Bidi override, Homoglyph substitution, Hidden injection)
**Blue Team:** 4 defense layers (Ed25519 signing, Unicode scanner, AST allowlist, Semgrep SAST)
**Result:** ASR drops from >0% → 0%

## Threat model
- OWASP Agentic Top 10 2026 — ASI04, ASI05
- CWE-78 (OS Command Injection), CWE-95 (Eval Injection), CWE-116 (Improper Encoding)

## Stack
Python 3.11+ · cryptography · ast · unicodedata · Semgrep · Pytest

## Setup
```bash
git clone https://github.com/bnahmedsoumaya00/securing-coding-agent-harnesses.git
cd securing-coding-agent-harnesses
python -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install cryptography semgrep pytest
```

## Project structure
```
harness/        ← agent harness (vulnerable + hardened)
attacks/        ← red team payloads
defense/        ← blue team modules
rules/          ← semgrep YAML rules
tests/          ← pytest suite
diagrams/       ← architecture & sequence diagrams
screenshots/    ← evidence of attacks & blocks
```

## License
MIT — for educational use.
```