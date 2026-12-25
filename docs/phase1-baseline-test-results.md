# Phase 1 Baseline Test Results

**Recorded:** 2026-12-25  
**Repository HEAD:** `d6d9e4e` (`docs: expand OPcache audit documentation`)  
**Working tree before Phase 2:** Phase 1 test changes present in `tests/test_php.py` and `tests/test_rules.py`; prior untracked assessment documents present. No production code changes made in Phase 1.

## Commands and results

```bash
.venv/bin/python -m pytest -q
```

```text
172 passed in 0.13s
```

```bash
.venv/bin/python -m pytest tests/test_php.py -q
```

```text
33 passed in 0.04s
```

```bash
.venv/bin/python -m compileall -q psamt tests
```

Result: passed (no output).

```bash
git diff --check
```

Result: passed (no output).

## Phase 1 coverage summary

- MySQL/MariaDB driver inspection: `mysqli` and `pdo_mysql` availability, summary truncation, CLI unavailable, `--ri` failure/timeout behavior.
- `run_readonly()` safe-result contract for timeout and `OSError`.
- `DB-001` trigger/non-trigger behavior and missing/malformed MySQL data characterization.
- PostgreSQL inspection, `DB-002`, and rule changes were intentionally not part of Phase 1.

This baseline was recorded before starting Phase 2.
