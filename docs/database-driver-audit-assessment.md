# Database Driver Audit — Technical Assessment

**Assessment date:** 2026-12-25
**Scope:** Database driver visibility in PSAMT for:

- MySQL/MariaDB: `mysqli`, `pdo_mysql`
- PostgreSQL: `pgsql`, `pdo_pgsql`

**Assessment mode:** Read-only repository inspection. No files were modified as part of the assessment except the creation of this report. No dependencies were installed, no database connections were attempted, and no Git commit or push was performed.

> **Evidence convention**
>
> - **Verified:** observed directly in the current repository.
> - **Limitation:** behavior not proven by the current implementation or outside read-only inspection scope.
> - **Recommendation:** proposed future work; not implemented.

---

## 1. Executive Summary

PSAMT currently has a minimal PHP MySQL driver availability check:

- `psamt/inspectors/php.py` checks `mysqli` and `pdo_mysql` via `php --ri <extension>`.
- `psamt/rules.py` has one database-related rule, `DB-001`, reporting `INFO / NEEDS_REVIEW` when neither MySQL driver is reported by PHP CLI.
- `docs/07-database-driver-audit.md` currently contains only the title `# Database Driver Audit`.
- PostgreSQL drivers (`pgsql`, `pdo_pgsql`) are not inspected or evaluated.
- There are no dedicated unit tests for database driver inspection or `DB-001`.

The current evidence is **driver presence in the PHP CLI environment**, not database connectivity, application usage, server reachability, or the effective PHP-FPM/web SAPI configuration. The next implementation step should therefore be a small, additive, read-only driver-inventory expansion followed by symmetric informational rule coverage and tests. Connectivity testing should remain a separate, explicitly opt-in capability and must not be introduced into ordinary scans.

---

## 2. Existing Database Driver Inspection Capabilities

### 2.1 PHP inspector — Verified

`psamt/inspectors/php.py` (`inspect_php()`) performs the following relevant operations:

1. Finds the PHP CLI binary with `shutil.which("php")`.
2. Collects PHP version, SAPI, loaded/scanned `php.ini` paths, loaded extensions from `php -m`, selected PHP directives, and OPcache metadata.
3. For each extension in `["mysqli", "pdo_mysql"]`, runs:

   ```text
   php --ri <extension>
   ```

4. Stores the result in:

   ```python
   result["mysql"][ext] = {
       "available": r["returncode"] == 0,
       "summary": r["stdout"][:1200] if r["returncode"] == 0 else None,
   }
   ```

5. Initializes `result["mysql"] = {}` and does not initialize a PostgreSQL/database-general section.

### 2.2 Current coverage matrix — Verified

| Database family | Driver | Inspected? | Collection method | Stored under |
|---|---|---:|---|---|
| MySQL/MariaDB | `mysqli` | Yes | `php --ri mysqli` | `php["mysql"]["mysqli"]` |
| MySQL/MariaDB | `pdo_mysql` | Yes | `php --ri pdo_mysql` | `php["mysql"]["pdo_mysql"]` |
| PostgreSQL | `pgsql` | **No** | — | — |
| PostgreSQL | `pdo_pgsql` | **No** | — | — |

### 2.3 What the current evidence means

For each detected extension, PSAMT records only:

- `available`: boolean `True` only when the `--ri` command return code is `0`.
- `summary`: first 1,200 characters of stdout when available; otherwise `None`.

**Verified limitations of this representation:**

- No error/stderr reason is preserved when `--ri` returns nonzero, times out, or fails with `OSError`; all such cases become `available: False` with `summary: None`.
- No separate extension version or client-library version is extracted.
- No database driver configuration directives are collected.
- No PDO base extension check (`PDO`) or runtime `PDO::getAvailableDrivers()` result is collected.
- No PHP-FPM/web SAPI comparison is performed; only the invoked PHP CLI binary is queried.
- No database connection is attempted, by design.

---

## 3. Existing Rules and Test Coverage

### 3.1 Existing rule — Verified

`psamt/rules.py` contains only one database-related rule, inside the `php.get("available")` branch of `evaluate()`:

| Field | Current implementation |
|---|---|
| Rule ID | `DB-001` |
| Title | `No MySQL PHP driver detected` |
| Trigger | PHP CLI available; both `php["mysql"]["mysqli"]["available"]` and `php["mysql"]["pdo_mysql"]["available"]` are falsy/missing |
| Severity | `INFO` |
| Status | `NEEDS_REVIEW` |
| Evidence | `Neither mysqli nor pdo_mysql was reported by PHP CLI.` |
| Recommendation | `Install only the database driver required by the application.` |

**Verified behaviors and caveats:**

- `DB-001` is not evaluated when PHP CLI is unavailable; only `PHP-000` is reported in that case.
- A missing `mysql` dictionary (for example from incomplete input data) is treated like "no MySQL driver detected" if PHP CLI is marked available.
- `DB-001` does not consider PostgreSQL drivers or application database requirements.
- Nonexistent drivers are not automatically a security defect; the rule is appropriately conservative (`INFO / NEEDS_REVIEW`).

### 3.2 Existing test coverage — Verified

- No test function in `tests/test_php.py` directly tests `inspect_php()` database-driver collection; the file currently focuses on OPcache.
- No test function in `tests/test_rules.py` directly asserts `DB-001` behavior.
- Many OPcache/FPM rule tests include a valid `mysql` fixture (`mysqli` and `pdo_mysql` both available) to prevent unrelated `DB-001` findings; this is fixture setup, not direct coverage.
- No PostgreSQL driver fields or rules are tested.

### 3.3 Related documentation status — Verified

- `docs/07-database-driver-audit.md` is a one-line stub: `# Database Driver Audit`.
- `README.md` MVP scope mentions "Inspect OPcache and MySQLi/PDO MySQL availability."
- `README.md` safety boundary states the MVP is a local read-only scanner and does not read database credentials or modify server state.
- `docs/02-first-scan.md` warns that database driver checks should not be interpreted as proof of database connectivity.
- `docs/04-php-audit.md` lists `mysqli`, `pdo_mysql`, `pgsql`, and `pdo_pgsql` as common extensions and links to the database-driver guide.
- `docs/01-installation.md` contains a related-documentation link to `07-mysql-driver-audit.md`, which does not match the existing `07-database-driver-audit.md` filename (documentation drift, not a code issue).

---

## 4. Missing Inspection Capabilities and Potential Audit Rules

### 4.1 Missing inspection capabilities

| Area | Missing capability | Assessment |
|---|---|---|
| PostgreSQL parity | Inspect `pgsql` and `pdo_pgsql` with the same read-only `--ri` mechanism | High-priority gap within the stated scope |
| Data model clarity | Decide whether to keep `php["mysql"]` and add a PostgreSQL section or introduce a unified driver structure | Must preserve compatibility with existing `DB-001` and existing fixtures |
| Command failure distinction | Preserve error/stderr/return-code reason when `--ri` fails or command cannot run | Improves audit explainability and avoids misclassifying command failure as confirmed absence |
| Structured version info | Extract extension/client library version separately from truncated summary | Useful evidence; parsing `--ri` output is brittle and should not drive vulnerability conclusions |
| PDO visibility | Optionally collect `PDO::getAvailableDrivers()` as a no-connection PHP CLI query | Could cross-check `pdo_mysql`/`pdo_pgsql`; still CLI evidence only |
| Driver configuration | Collect selected driver ini directives such as socket/host/persistent-connection settings | Low priority for security rules; mostly operational/environmental, and credentials must not be read |
| FPM/web SAPI parity | Compare CLI extension list with actual PHP-FPM/web SAPI runtime | Out of current read-only scope; requires separate secured diagnostic approach |
| Database service/package inventory | Discover database servers/packages or vendor advisory state | Beyond PHP driver audit scope; do not conflate with driver availability |
| Connectivity | Optional explicit connection test | Must remain separate and opt-in; never during ordinary read-only scans |

### 4.2 Potential audit rules

#### Candidate DB-002: No PostgreSQL PHP driver detected

- **Trigger (proposed):** PHP CLI available; both `pgsql` and `pdo_pgsql` are unavailable/missing in CLI evidence.
- **Severity/status:** `INFO / NEEDS_REVIEW` (mirrors `DB-001`).
- **Rationale:** Completes symmetric inventory visibility for the stated scope. It is not a vulnerability finding; applications may not use PostgreSQL, may use a different runtime, or may need no database.
- **Evidence:** Clearly state that neither `pgsql` nor `pdo_pgsql` was reported by the inspected PHP CLI.
- **Recommended action:** Review whether PHP PostgreSQL drivers are required by the application; install only required extensions.
- **False-positive/limitation concerns:** Same as `DB-001`: CLI vs FPM differences, command failure ambiguity, no application-dependency knowledge, and no connectivity proof.
- **Test scenarios:** both absent → finding; one available → no finding; both available → no finding; PHP CLI unavailable → no finding; OPcache/PHP rules unaffected.

#### Candidate database driver inventory (not a security rule)

The raw `available`/`summary` per-driver data should be collected and displayed/documented as inventory evidence. Presence of a driver alone is not a security finding, and absence is not proof of missing application capability without application context.

#### Items not recommended as standalone rules now

- **"Both MySQL drivers installed" / "multiple drivers installed":** not inherently insecure; app dependency and attack-surface context are missing.
- **Driver/version outdated:** cannot be concluded from a version string alone; vendor backports and exact advisory applicability must be resolved first (same caution already used for PHP version/CVE handling).
- **Driver ini directives:** mostly operational/performance/environment settings; no clear security finding without application/deployment context and credential handling rules.
- **Connectivity failure:** must not be inferred from extension availability and should not be part of ordinary read-only scans.

---

## 5. Technical Limitations and Risks of Unsupported Security Conclusions

1. **Extension presence ≠ connectivity.** `php --ri <ext>` succeeding proves only that the extension metadata query succeeded in the inspected CLI environment. It does not prove a database server is reachable, credentials are valid, or the extension can connect.
2. **Extension presence ≠ application usage.** PSAMT does not inspect application code, frameworks, environment files, configuration files, or database credentials. A detected driver may be unused; a missing driver may not be required.
3. **CLI ≠ PHP-FPM/web SAPI.** The inspector runs the PHP CLI binary found in `PATH`. PHP-FPM pools or Apache mod_php may use a different binary, configuration, extension set, or environment. Database-related findings must retain explicit PHP CLI evidence wording.
4. **Command failure ambiguity.** A nonzero exit code, timeout, or `OSError` currently maps to `available: False` without preserving the failure reason. The current `DB-001` wording could therefore overstate absence if command execution failed rather than the extension being absent. Future evidence should preserve stderr/status and avoid absolute claims.
5. **Truncated summary.** `summary` is limited to 1,200 characters; it may omit relevant client-library/configuration data and is not a structured contract.
6. **No PHP-FPM/runtime verification.** PSAMT does not query FPM pool processes, worker extensions, or live database connections. It must not claim that PHP-FPM does or does not have a driver or active connection.
7. **No security conclusion from absence.** Missing MySQL/PostgreSQL drivers may be intentional (no database, SQLite, external service, app in another runtime). Existing `DB-001` severity `INFO` and `NEEDS_REVIEW` status are appropriate and should remain conservative.
8. **Connectivity tests carry credential/network risk.** Any future opt-in connectivity test would need explicit user action, secure credential handling (never logged or persisted), timeouts, least-privilege test accounts, and clear network-scope warnings. It must not run during ordinary scans.
9. **PostgreSQL/MySQL server differences are out of scope.** Driver audit does not assess database server version, authentication configuration, TLS enforcement, grants, or vendor backport status.

---

## 6. Recommended Implementation Sequence

### Phase 1 — Lock down current MySQL behavior with tests

1. Add focused tests for existing `inspect_php()` MySQL driver collection using mocked `run_readonly`:
   - `mysqli` available, `pdo_mysql` available
   - one available, one unavailable
   - both unavailable / command failure / timeout
   - summary truncation and missing PHP CLI
2. Add focused tests for current `DB-001`:
   - both unavailable → `INFO / NEEDS_REVIEW`
   - one or both available → no finding
   - PHP CLI unavailable → no `DB-001` (only CLI-related rules)
   - missing/invalid `mysql` structure behavior explicitly characterized
3. Preserve existing behavior and fixtures; no rule ID/severity changes in this phase.

### Phase 2 — Add read-only PostgreSQL driver inventory

1. Extend `inspect_php()` to collect `pgsql` and `pdo_pgsql` using the existing `php --ri <ext>` read-only loop.
2. Prefer an additive result structure to avoid breaking existing `php["mysql"]` consumers, for example:

   ```python
   result["mysql"] = { ... existing ... }
   result["postgresql"] = {
       "pgsql": {"available": ..., "summary": ...},
       "pdo_pgsql": {"available": ..., "summary": ...},
   }
   ```

   The final key name/structure should be agreed and documented; keep `php["mysql"]` backward-compatible unless all consumers/fixtures are migrated together.
3. Optionally preserve failure metadata (`returncode`/`error`) without changing the existing `available` semantics, or document the existing limitation explicitly if schema expansion is deferred.
4. Add inspector tests mirroring Phase 1 for PostgreSQL drivers.
5. Do not add any database connection calls or credential reads.

### Phase 3 — Add symmetric informational PostgreSQL rule

1. Add a candidate `DB-002` rule for absent `pgsql`/`pdo_pgsql` with `INFO / NEEDS_REVIEW`, matching `DB-001` title/evidence/recommendation conventions and clearly stating CLI evidence only.
2. Add rule tests for all trigger/no-trigger cases and ensure existing `OPC-*`/`FPM-*`/`PHP-*` rules and fixtures remain unaffected.
3. Keep DB-001 and DB-002 as informational review prompts, not vulnerability severity.

### Phase 4 — Documentation and metadata refinement

1. Replace the `docs/07-database-driver-audit.md` stub with an accurate guide covering all four drivers, CLI evidence boundaries, non-connectivity disclaimer, limitations, manual verification commands, and rule table.
2. Fix the mismatched related-documentation link in `docs/01-installation.md` during a documentation task if in scope.
3. If structured client-library/version fields are desired later, define a stable parser/contract first and avoid security conclusions from version strings alone until vendor backport resolution exists.

### Phase 5 (Deferred) — Optional connectivity probe

Only as a separate, explicitly opt-in feature outside the normal scan:

- Require explicit CLI flag/user confirmation.
- Never read credentials from arbitrary application files implicitly; require supplied/configured connection parameters and avoid logging secrets.
- Enforce timeouts and minimal read-only/health-check queries.
- Document network/scope implications and clearly label results as connectivity tests, not security posture.

---

## 7. Proposed Implementation Plan

| Step | Scope | Files likely affected | Validation |
|---:|---|---|---|
| 1 | Add baseline tests for existing MySQL inspector and DB-001 without changing behavior | `tests/test_php.py`, `tests/test_rules.py` | Focused tests + existing suite pass |
| 2 | Add PostgreSQL driver collection via existing `--ri` mechanism | `psamt/inspectors/php.py`, `tests/test_php.py` | Unit tests with mocked `run_readonly`; no connections |
| 3 | Add PostgreSQL missing-driver informational rule | `psamt/rules.py`, `tests/test_rules.py` | Rule tests and regression of all existing rules |
| 4 | Document database driver audit behavior and limitations | `docs/07-database-driver-audit.md` (and optional link fix in `docs/01-installation.md` separately) | Docs reviewed against implementation; no unsupported claims |
| 5 | Evaluate structured metadata/error preservation only if needed | `psamt/inspectors/php.py`, tests, docs | Schema compatibility verified |
| 6 | Deferred opt-in connectivity design | Separate feature proposal | Explicit opt-in, no scan-time connections |

**Non-goals for this plan:** database connectivity during ordinary scans, credential discovery/reading, modification of PHP configuration, installing extensions, server/package CVE resolution, and claims about effective PHP-FPM/web SAPI driver state.

---

## 8. Acceptance Criteria

### Inspection

- [ ] `mysqli`, `pdo_mysql`, `pgsql`, and `pdo_pgsql` are each inspected through the existing read-only CLI mechanism (`php --ri <extension>`), with no new connection or credential-reading behavior.
- [ ] Existing `php["mysql"]` contract is preserved or intentionally migrated with all consumers/tests updated together; PostgreSQL results are stored in a documented, consistent shape.
- [ ] Missing PHP CLI and command failures are handled safely without crashes; documented limitations describe whether failures are distinguishable from extension absence.
- [ ] No database connection is attempted during `psamt scan`.

### Rules

- [ ] Existing `DB-001` behavior is covered by direct tests and remains `INFO / NEEDS_REVIEW`.
- [ ] A PostgreSQL missing-driver rule (if approved as `DB-002`) mirrors `DB-001` semantics, is `INFO / NEEDS_REVIEW`, and does not assert vulnerability or connectivity.
- [ ] Existing PHP/FPM/OPcache rules and test fixtures remain unaffected.
- [ ] Rule evidence clearly identifies PHP CLI configuration/evidence rather than effective PHP-FPM or web SAPI state.

### Tests

- [ ] Tests cover each driver available/unavailable, both absent, one of two available, PHP CLI unavailable, and command failure/timeout behavior.
- [ ] Tests cover DB-001 and any new PostgreSQL rule trigger and non-trigger conditions.
- [ ] Full test suite and compile checks pass after implementation.

### Documentation

- [ ] `docs/07-database-driver-audit.md` documents MySQL/MariaDB and PostgreSQL scope, detection method, rules, evidence limits, non-connectivity disclaimer, and manual verification commands.
- [ ] Documentation explicitly states that extension availability does not prove database connectivity, application usage, or effective PHP-FPM/web SAPI configuration.
- [ ] Any future connectivity testing is documented as separate and opt-in, never part of ordinary scans.

---

## 9. References

- PHP Manual — MySQLi: https://www.php.net/manual/en/book.mysqli.php
- PHP Manual — PDO MySQL: https://www.php.net/manual/en/ref.pdo-mysql.php
- PHP Manual — PostgreSQL: https://www.php.net/manual/en/book.pgsql.php
- PHP Manual — PDO PostgreSQL: https://www.php.net/manual/en/ref.pdo-pgsql.php
- Project documentation: `docs/02-first-scan.md`, `docs/04-php-audit.md`, `docs/07-database-driver-audit.md`, `README.md`
- Implementation: `psamt/inspectors/php.py`, `psamt/rules.py`, `psamt/scanner.py`, `tests/test_php.py`, `tests/test_rules.py`

No application source, tests, dependencies, commits, or pushes were changed during this assessment. Only this report was created.
