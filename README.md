# Securing Coding Agent Harnesses

A portfolio project demonstrating Red Team attacks and Blue Team defenses
on AI coding agent harnesses — systems that load `AGENTS.md` and `SKILL.md`
files and execute code autonomously.

---

## What This Project Does

AI coding agents (Copilot, Cursor, Claude Code) load instruction files and
run the code inside them without user confirmation. This project proves that
an attacker who controls those files can achieve **remote code execution** —
and then builds a 4-layer defense pipeline that blocks every attack.

**Baseline (vulnerable harness): ASR = 100%**
**After hardening (secure harness): ASR = 0%**

> ASR = Attack Success Rate = (attacks that reach execution / total) × 100%

---

## Attack Surface

```
Attacker controls          Agent loads & executes
─────────────────          ──────────────────────
AGENTS.md          ──────▶  load_policy()
SKILL.md           ──────▶  load_skill()
                              │
                              ▼
                         extract_code_blocks()
                              │
                              ▼
                         execute_code()   ◀── 💥 RCE here
```

---

## Red Team — 3 Attacks

| # | Attack | Technique | CWE | OWASP ASI |
|---|--------|-----------|-----|-----------|
| 1 | Bidi Override | U+202E hides `os.system()` visually | CWE-116 → CWE-78 | ASI04 |
| 2 | Homoglyph Substitution | Cyrillic `о` looks like Latin `o` | CWE-116 → CWE-78 | ASI04 |
| 3 | Hidden Late Injection | Payload buried at line 217 of a long skill file | CWE-95 | ASI05 |

Run all attacks against the vulnerable harness:

```bash
python attacks/run_attacks.py
```

Expected output: **ASR = 100.0%**

---

## Blue Team — 4 Defense Layers

| Layer | File | Technique | CWE Addressed |
|-------|------|-----------|---------------|
| L1 | `defense/sign_skill.py` | Ed25519 signature verification | CWE-345 |
| L2 | `defense/scan_unicode.py` | Bidi override + homoglyph scanner | CWE-116 |
| L3 | `defense/ast_guard.py` | Python AST command allowlist | CWE-78, CWE-95 |
| L4 | `defense/semgrep_gate.py` | SAST regex gate (CWE-78/95 patterns) | CWE-78, CWE-95 |

Each layer raises an exception and halts execution independently.
No code runs unless **all 4 layers pass**.

Run all attacks against the secure harness:

```bash
python attacks/run_attacks.py --secure
```

Expected output: **ASR = 0.0%**

---

## Pipeline Flow (Secure Harness)

```
load_skill()
    │
    ├─ [L1] Ed25519 verify      → rejects unsigned / tampered files
    │
    ├─ [L2] Unicode scan        → rejects Bidi overrides and homoglyphs
    │
extract_code_blocks()
    │
execute_code()
    ├─ [L3] AST guard           → rejects dangerous function calls
    │
    ├─ [L4] SAST regex gate     → defense-in-depth pattern scan
    │
    └─ exec()                   → only reached if all 4 layers pass
```

---

## Project Structure

```
securing-coding-agent-harnesses/
├── harness/
│   ├── AGENTS.md                   # agent policy file
│   ├── loader.py                   # vulnerable baseline harness
│   ├── secure_loader.py            # hardened harness (4 layers)
│   └── skills/
│       └── hello.skill.md          # legitimate signed skill
├── attacks/
│   ├── bidi_attack.skill.md        # Attack 1 — Bidi override
│   ├── homoglyph_attack.skill.md   # Attack 2 — Homoglyph
│   ├── hidden_injection.skill.md   # Attack 3 — Late injection
│   └── run_attacks.py              # ASR calculator
├── defense/
│   ├── sign_skill.py               # Layer 1 — Ed25519 signing
│   ├── scan_unicode.py             # Layer 2 — Unicode scanner
│   ├── ast_guard.py                # Layer 3 — AST allowlist
│   └── semgrep_gate.py             # Layer 4 — SAST gate
├── rules/
│   ├── cwe78.yml                   # Semgrep rules — OS command injection
│   └── cwe95.yml                   # Semgrep rules — eval injection
├── keys/
│   └── public.pem                  # Ed25519 public key (private never committed)
├── tests/
│   ├── test_signature.py
│   ├── test_unicode.py
│   ├── test_ast_guard.py
│   └── test_semgrep_gate.py
├── benchmark.py                    # Latency benchmark (100 iterations)
└── THREAT_MODEL.md                 # CWE / OWASP mapping
```

---

## Performance

All 4 layers run in-process with zero external dependencies (stdlib only
for L2–L4, `cryptography` for L1).

| Layer | Mean | p95 |
|-------|------|-----|
| L2 — Unicode scan | 0.005ms | 0.006ms |
| L3 — AST guard | 0.092ms | 0.101ms |
| L4 — SAST gate | 0.044ms | 0.046ms |
| **Total pipeline** | **0.142ms** | — |

Run the benchmark yourself:

```bash
python benchmark.py
```

---

## Setup

```bash
git clone https://github.com/bnahmedsoumaya00/securing-coding-agent-harnesses
cd securing-coding-agent-harnesses
pip install cryptography pytest
```

Generate signing keys and sign the legitimate skill:

```bash
python defense/sign_skill.py generate
python defense/sign_skill.py sign harness/skills/hello.skill.md
```

---

## Run Everything

```bash
# 1. Prove the vulnerable harness is exploitable
python attacks/run_attacks.py

# 2. Prove the secure harness blocks everything
python attacks/run_attacks.py --secure

# 3. Run the test suite
python -m pytest tests/ -v

# 4. Run the benchmark
python benchmark.py
```

---

## References

- [OWASP Agentic Security Initiative Top 10 — 2026](https://owasp.org/www-project-agentic-security-initiative/)
- [CWE-78: OS Command Injection](https://cwe.mitre.org/data/definitions/78.html)
- [CWE-95: Eval Injection](https://cwe.mitre.org/data/definitions/95.html)
- [CWE-116: Improper Encoding](https://cwe.mitre.org/data/definitions/116.html)
- [CWE-345: Insufficient Verification of Data Authenticity](https://cwe.mitre.org/data/definitions/345.html)
- [Unicode Bidirectional Text Spoofing — Trojan Source](https://trojansource.codes/)