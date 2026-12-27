# Database Driver Audit — PHP 8.4 Runtime Smoke Verification

## 1. Verified Environment

| Item | Verified value |
|---|---|
| Runtime verification date | 2026-12-27 |
| Docker container | `myprojek-web84-1` |
| PHP version | `8.4.27` |
| PHP executable | `/usr/local/bin/php` |
| PHP interface | PHP CLI |
| PHP build | NTS |
| Zend Engine | `4.4.27` |
| OPcache | `8.4.27` |
| Docker image | `myprojek-web84` (image name reported by `docker ps`) |

The MySQL 5.7 container was running in the same Docker environment, but no database connection or query was performed during this verification.

No specific Linux distribution is claimed for the container because the distribution was not independently verified.

## 2. Verification Scope

### A. PHP CLI

Command executed:

```bash
docker exec myprojek-web84-1 php -v
```

Observed result:

- PHP `8.4.27` CLI executed successfully.
- PHP executable path: `/usr/local/bin/php`.

### B. PHP Module Inventory

Command executed:

```bash
docker exec myprojek-web84-1 php -m
```

Relevant observations:

- `[PHP Modules]` was the first section header.
- The PHP module list was non-empty.
- `[Zend Modules]` appeared once, after the PHP module list.
- `mysqli`, `pdo_mysql`, `PDO`, `pdo_sqlite`, and `sqlite3` were present.
- `pgsql` and `pdo_pgsql` were absent.
- OPcache appeared under Zend Modules.

### C. Extension Inspection

Actual `php --ri` results:

| Extension | `php --ri` exit code | Observed result |
|---|---:|---|
| `mysqli` | 0 | Available; MySQLi Support enabled |
| `pdo_mysql` | 0 | Available; PDO Driver for MySQL enabled |
| `pgsql` | 1 | Extension not present |
| `pdo_pgsql` | 1 | Extension not present |

The `php -m` inventory was consistent with all four extension inspection results: `mysqli` and `pdo_mysql` were listed, while `pgsql` and `pdo_pgsql` were not.

### D. PDO Runtime Probe

The actual embedded PHP probe used by `inspect_pdo()` was executed using PHP CLI.

Observed JSON output:

```json
{"pdo_available":true,"drivers":["sqlite","mysql"]}
```

Exit code: `0`

Observations:

- PDO was available.
- PDO reported the `sqlite` and `mysql` drivers.
- No database connection was established.
- No DSN or database credentials were used.

## 3. Assessment

The runtime results support the expected PSAMT classifications:

| Item | Expected/observed classification |
|---|---|
| `mysqli` | Confirmed available |
| `pdo_mysql` | Confirmed available |
| `pgsql` | Confirmed unavailable |
| `pdo_pgsql` | Confirmed unavailable |
| PDO | Available, with `mysql` and `sqlite` drivers |

The actual PHP CLI output and exit codes were consistent with the current PSAMT Database Driver Audit implementation's expected behavior.

This smoke verification does not claim that every failure-handling branch was runtime-tested.

## 4. Limitations

- Verification was performed only with PHP CLI `8.4.27`.
- No PHP 7.4 runtime verification was performed.
- No PHP-FPM or Apache mod_php verification was performed.
- No other Linux distribution or PHP version was verified.
- Timeout, `OSError`, malformed output, and conflicting-evidence failure paths remain covered by automated mock-based tests, not by this runtime smoke test.
- No database connections, queries, credentials, or DSNs were used.
- This verification does not establish production readiness or full cross-platform compatibility.

## 5. Relationship to Existing Tests and Documentation

Related documentation and tests:

- `docs/07-database-driver-audit.md`
- `tests/test_php.py`
- `tests/test_rules.py`

Automated tests verify controlled scenarios using mocks. This runtime smoke verification confirms selected behavior against an actual PHP `8.4.27` CLI runtime. It complements, but does not replace, the mock-based automated tests or full PHP-FPM/Apache runtime validation.

## 6. Final Conclusion

The PHP 8.4.27 CLI smoke verification passed for the tested module inventory, MySQL/PostgreSQL extension inspection, and PDO driver enumeration scenarios. The results are consistent with the current PSAMT Database Driver Audit implementation. Verification remains limited to this specific PHP runtime and does not establish PHP-FPM, Apache mod_php, PHP 7.4, or cross-distribution compatibility.
