# Database Driver Audit

## 1. Overview

This guide explains how PSAMT inspects database driver availability in the local PHP CLI environment and evaluates the resulting findings.

The database driver audit is a **PHP extension availability audit**. It does not connect to a database server, validate credentials, inspect database grants, or prove that an application can reach or use a database.

PSAMT performs read-only inspection of the PHP CLI environment. It does not install, enable, disable, or modify PHP extensions or configuration files. It also performs a read-only PDO driver availability probe using `PDO::getAvailableDrivers()`; this probe does not instantiate PDO or connect to a database.

> **Important:** Findings with status `NEEDS_REVIEW` require administrator review. A missing or present driver is configuration evidence, not automatically a confirmed vulnerability.

## 2. Supported Database Drivers

PSAMT inspects four PHP extensions in two database families:

### MySQL/MariaDB

| Extension | Purpose |
|---|---|
| `mysqli` | MySQL/MariaDB extension for PHP |
| `pdo_mysql` | PDO driver for MySQL/MariaDB |

### PostgreSQL

| Extension | Purpose |
|---|---|
| `pgsql` | PostgreSQL extension for PHP |
| `pdo_pgsql` | PDO driver for PostgreSQL |

Each driver is inspected independently. Availability of one driver does not imply availability of the other. For example, `mysqli` may be available while `pdo_mysql` is unavailable, and `pgsql` may be available while `pdo_pgsql` is unavailable.

PSAMT also records PDO driver identifiers reported by `PDO::getAvailableDrivers()`. These identifiers are distinct from PHP extension names:

| PHP extension name | PDO driver identifier |
|---|---|
| `pdo_mysql` | `mysql` |
| `pdo_pgsql` | `pgsql` |

`mysqli` and `pgsql` are not PDO driver identifiers. PDO driver identifiers are preserved exactly as returned by PHP.

## 3. Detection Methodology

PSAMT uses the installed PHP CLI binary (`php`) for driver inspection:

1. The PHP CLI binary is located with `shutil.which("php")`.
2. `php -m` is executed to collect the loaded extension inventory into the PHP inspection result.
3. For each MySQL driver (`mysqli`, `pdo_mysql`), PSAMT executes:

   ```bash
   php --ri <extension>
   ```

4. For each PostgreSQL driver (`pgsql`, `pdo_pgsql`), PSAMT executes the same command:

   ```bash
   php --ri <extension>
   ```

5. PSAMT executes one fixed PHP CLI `-r` probe through the existing read-only command runner to inspect PDO availability and call `PDO::getAvailableDrivers()` only when PDO is available. The probe does not instantiate PDO, use a DSN, connect to a database, or read application configuration or credentials.

Each driver entry records:

- `available`: `True` only when the `php --ri <extension>` command returns exit code `0` and, when a valid `php -m` inventory is available, the inventory lists the extension. `False` is used for confirmed absence and for indeterminate results.
- `summary`: up to the first 1,200 characters of successful `php --ri` output when the entry is confirmed available; otherwise `None`.
- `indeterminate`: present as `True` when PSAMT cannot safely classify the driver as available or confirmed absent.
- `error`: bounded diagnostic text (up to 200 characters) for MySQL indeterminate results and for conflicting-evidence PostgreSQL results.

For MySQL and PostgreSQL, non-zero query results are not treated as confirmed absence by themselves. Confirmed absence requires a non-zero, non-null query result corroborated by a valid `php -m` extension inventory that succeeds and does not list the extension. Timeout, `OSError`, failed or malformed extension inventory, inconsistent inventory, or an uncorroborated non-zero result produces an indeterminate entry instead.

If `php --ri <extension>` returns exit code `0` but a valid `php -m` inventory does not list the extension, the two successful sources conflict: PSAMT records `available: False`, `summary: None`, `indeterminate: True`, and a short error explaining the conflict. If the inventory is valid and lists the extension, successful `php --ri` evidence remains confirmed available. If the inventory is invalid or unavailable, it is not evidence of absence and does not invalidate successful `php --ri` evidence unless another independent inconsistency exists.

The `php -m` output is validated before use as evidence: the command must return `0`; `[PHP Modules]` must appear exactly once and be the first non-empty line; `[Zend Modules]` is optional, may appear at most once, and must appear after `[PHP Modules]`; only those two section headers are recognised; bracket lines must be well formed; repeated, reordered, unknown, or malformed section headers are rejected; and at least one module entry must be present. Empty, structurally malformed, or ambiguous inventory output is treated as invalid; `php["extensions"]` is left empty and invalid inventory cannot confirm absence or contradict successful `php --ri` evidence. Structural validation cannot detect every possible form of truncated output: output that still satisfies these structural rules may be accepted.

The inspection result is stored under `php["mysql"]` and `php["postgresql"]`:

```python
{
    "mysql": {
        "mysqli": {
            "available": True,
            "summary": "mysqli support => enabled"
        },
        "pdo_mysql": {
            "available": False,
            "summary": None,
            "indeterminate": True,
            "error": "Extension query failed"
        }
    },
    "postgresql": {
        "pgsql": {
            "available": False,
            "summary": None
        },
        "pdo_pgsql": {
            "available": False,
            "summary": None,
            "indeterminate": True
        }
    },
    "pdo": {
        "available": True,
        "drivers": ["mysql", "pgsql"]
    }
}
```

### PDO Driver Availability Probe

The PDO probe emits one JSON object with:

- `pdo_available`: boolean indicating whether the PDO extension/class is available in the inspected PHP CLI environment.
- `drivers`: list of PDO driver identifiers returned by `PDO::getAvailableDrivers()`.

PSAMT accepts the probe result only when:

- the command return code is `0`;
- stdout parses as a JSON object;
- `pdo_available` is a boolean;
- `drivers` is a list of strings; and
- the values are internally consistent (when `pdo_available` is `false`, `drivers` must be empty).

Accepted result shapes are:

```python
# PDO available with drivers
{"available": True, "drivers": ["mysql", "pgsql"]}

# PDO available with no drivers
{"available": True, "drivers": []}

# PDO confirmed unavailable
{"available": False, "drivers": []}

# Indeterminate inspection
{
    "available": None,
    "drivers": [],
    "indeterminate": True,
    "error": "..."
}
```

Malformed JSON, empty output, unexpected types, inconsistent values, nonzero return codes, timeouts, and `OSError` produce an indeterminate result. They are not interpreted as confirmed PDO absence. The `error` value is bounded to a short message. When PHP CLI is unavailable, `php["pdo"]` remains an empty object `{}`.

### Successful Inspection, Confirmed Absence, and Indeterminate Results

For MySQL and PostgreSQL drivers, PSAMT distinguishes confirmed absence from failed or inconsistent inspection:

- **Available:** `php --ri <extension>` returns exit code `0` and either no valid `php -m` inventory is available or the valid inventory lists the extension; `available` is `True`. If a valid `php -m` inventory omits the extension, the result is indeterminate, not available.
- **Confirmed absent:** the extension query returns a non-zero, non-null result **and** `php -m` completed successfully with valid structured output **and** the extension is absent from the `php -m` extension list. The entry has `available: False` without an `indeterminate` marker.
- **Indeterminate:** the extension query returns `None` (for example timeout or `OSError`), or the non-zero query cannot be corroborated because `php -m` failed or produced invalid output, or `php -m` lists the extension while the extension query failed. Such entries include `"indeterminate": True`.

DB-001 requires both MySQL drivers to be confirmed absent and DB-002 requires both PostgreSQL drivers to be confirmed absent; indeterminate, missing, or malformed entries suppress the corresponding finding.

## 4. DB-001 — No MySQL PHP Driver Detected

| Field | Value |
|---|---|
| Rule ID | `DB-001` |
| Severity | `INFO` |
| Status | `NEEDS_REVIEW` |
| Title | `No MySQL PHP driver detected` |

### Trigger condition

DB-001 is evaluated when PHP CLI is available and both MySQL drivers are positively confirmed unavailable:

- `php["mysql"]` is a dictionary;
- both `mysqli` and `pdo_mysql` entries are dictionaries;
- both have `available` exactly `False`; and
- neither entry is marked `indeterminate`.

If PHP CLI is unavailable, DB-001 is not emitted; `PHP-000` reports the missing PHP CLI instead. Missing, malformed, or indeterminate MySQL inventory suppresses DB-001 safely without raising an exception.

### Evidence

```text
Neither mysqli nor pdo_mysql was reported by PHP CLI.
```

### Recommendation

```text
Install only the database driver required by the application.
```

### Interpretation and follow-up

- Confirm whether the application uses MySQL or MariaDB and whether it requires `mysqli`, `pdo_mysql`, or neither.
- An application may not use MySQL at all, may use PostgreSQL or another database, or may run in a different PHP SAPI/environment.
- Do not install both drivers merely to eliminate the finding; install only what the application actually requires.
- Verify the finding against the PHP runtime used by the application (for example, PHP-FPM may differ from PHP CLI).
- MySQL command failure, timeout, `OSError`, failed/invalid `php -m` inventory, or inconsistent evidence produces `indeterminate: True` (and a bounded `error`) and suppresses DB-001. Confirm manually when inspection reliability is uncertain.

## 5. DB-002 — No PostgreSQL PHP Driver Detected

| Field | Value |
|---|---|
| Rule ID | `DB-002` |
| Severity | `INFO` |
| Status | `NEEDS_REVIEW` |
| Title | `No PostgreSQL PHP driver detected` |

### Trigger condition

DB-002 is evaluated when PHP CLI is available and **both** PostgreSQL drivers are positively confirmed absent:

- `pgsql` entry is present and a dictionary,
- `pdo_pgsql` entry is present and a dictionary,
- both have `available` exactly `False`, and
- neither entry is marked `indeterminate`.

The rule does not trigger when either driver is available, when PHP CLI is unavailable, when either inspection is indeterminate, or when PostgreSQL inventory data is missing or malformed.

### Evidence

```text
Neither pgsql nor pdo_pgsql was detected by PHP CLI.
```

### Recommendation

```text
Install only the PostgreSQL PHP driver required by the application.
```

### Interpretation and follow-up

- Confirm whether the application uses PostgreSQL and whether it requires `pgsql`, `pdo_pgsql`, or neither.
- An application may not use PostgreSQL, or may use a different PHP runtime where the extension is loaded.
- Do not install both drivers merely to eliminate the finding; install only what the application requires.
- Indeterminate inspection results (timeout, `OSError`, failed `php -m`, or inconsistent `php --ri`/`php -m` evidence) must not produce DB-002. Retry the inspection or verify manually.
- Verify the finding against the PHP runtime used by the application, not only the CLI.

## 6. Understanding `NEEDS_REVIEW`

A finding with status `NEEDS_REVIEW` indicates that the evidence requires contextual verification by an administrator or reviewer. It does not automatically mean the server is vulnerable or compromised.

For database driver findings:

- Missing drivers are not automatically security vulnerabilities. They may be intentional because the application does not use that database technology.
- The reviewer should establish which database technology the application actually uses and which extensions it requires.
- The reviewer should confirm whether the application runs under PHP CLI, PHP-FPM, Apache mod_php, or another SAPI.
- Unnecessary drivers or extensions should not be installed merely to eliminate a finding.
- Absence of a finding does not prove connectivity, correct configuration, or secure database server settings.

## 7. Inspection Limitations

1. PHP CLI results do not necessarily represent PHP-FPM or Apache mod_php. The scanner invokes the `php` binary found in `PATH`.
2. Different SAPIs may load different PHP versions, extensions, or configuration files, even on the same host.
3. Extension availability does not prove database connectivity, valid credentials, accessible database services, or working application queries.
4. Extension availability does not prove that an application uses that driver; PSAMT does not inspect application code, frameworks, or runtime configuration.
5. PSAMT does not inspect application database credentials, DSNs, connection strings, `env` files, or application configuration files.
6. Timeout, `OSError`, failed or invalid extension inventory, conflicting `php --ri`/`php -m` evidence, or inconsistent inspection evidence can produce an indeterminate MySQL or PostgreSQL result. MySQL indeterminate entries include a bounded `error`; PostgreSQL indeterminate entries include a bounded `error` for conflicting-evidence cases but otherwise expose only the boolean marker.
7. The audit is read-only. PSAMT does not install, enable, disable, or modify PHP extensions or configuration.
8. Driver summaries are truncated to 1,200 characters and are not structured version or configuration inventories.
9. Missing or malformed PostgreSQL or MySQL inventory data is treated conservatively: DB-002 or DB-001 is not emitted.
10. Malformed, missing, or non-dictionary MySQL and PostgreSQL inventory data is handled conservatively: DB-001 and DB-002 are suppressed rather than raising an exception or reporting confirmed absence.
11. PSAMT does not perform database connectivity tests during ordinary scans.
12. PDO driver availability is collected through PHP CLI only; it does not prove PDO availability or registered drivers in PHP-FPM or Apache mod_php.
13. PDO results do not prove database connectivity, credentials, server reachability, or application usage. PDO driver identifiers are raw names such as `mysql` and `pgsql`, not PHP extension names such as `pdo_mysql` and `pdo_pgsql`.
14. PSAMT records PDO driver evidence independently; DB-001 and DB-002 remain based on their extension inspection evidence and no extension-versus-PDO comparison rules are implemented.
15. `php -m` structural validation checks section-header uniqueness, ordering, recognised names, malformed bracket lines, and non-empty module entries, but it cannot detect every form of truncated output that still appears structurally valid.

## 8. Manual Verification

The following commands inspect the PHP CLI environment only:

```bash
php -v
php -m
php --ri mysqli
php --ri pdo_mysql
php --ri pgsql
php --ri pdo_pgsql
```

Use `php -m` to view loaded extensions and `php --ri <extension>` to view extension-specific information. A successful `php --ri` check confirms that the extension is loaded in the inspected PHP CLI environment; it does not test database connectivity.

To inspect PDO driver identifiers manually without connecting to a database, check PDO availability first:

```bash
php -r 'if (extension_loaded("pdo") && class_exists("PDO", false)) { var_export(PDO::getAvailableDrivers()); } else { echo "PDO unavailable"; }'
```

PDO driver identifiers such as `mysql` and `pgsql` differ from extension names such as `pdo_mysql` and `pdo_pgsql`.

When CLI and web environments differ, perform equivalent checks against the PHP runtime used by the relevant service (for example, the PHP-FPM binary/configuration or Apache mod_php environment). Confirm the loaded configuration with the same PHP binary or service runtime where possible, and do not assume CLI output applies to PHP-FPM.

## 9. Troubleshooting

### PHP CLI not found

- Symptom: PSAMT reports `PHP-000` (`PHP CLI not detected`) and database driver sections are empty.
- Check that the `php` binary is installed and available in `PATH` for the user running PSAMT.
- Investigate whether PHP is deliberately absent or installed in a non-standard location.
- Database findings `DB-001` and `DB-002` are not emitted when PHP CLI is unavailable.

### Driver reported unavailable

- Confirm the inspected PHP CLI binary with `php -v` and `php -m`.
- Run the relevant `php --ri <extension>` command.
- Determine whether the application actually requires that database driver before changing anything.
- Install only the required driver using the supported platform/vendor package source and verify the relevant runtime; avoid installing unnecessary drivers just to silence a finding.
- Remember that a CLI result may not match PHP-FPM or Apache mod_php.

### Indeterminate inspection

- For MySQL and PostgreSQL, an entry with `"indeterminate": True` means PSAMT could not positively classify availability.
- Possible causes include a timed-out or failed `php --ri` command, an `OSError` spawning the command, a failed or malformed `php -m` extension inventory, inconsistent evidence where `php -m` lists an extension but `php --ri` fails, or conflicting evidence where `php --ri` succeeds but valid `php -m` output omits the extension.
- MySQL indeterminate entries include a bounded `error` message; PostgreSQL indeterminate entries include a bounded `error` for conflicting-evidence cases and otherwise provide the boolean marker only.
- For PDO, an indeterminate result has `available: null`, `indeterminate: true`, an empty `drivers` list, and a short `error` message. It is not treated as confirmed PDO absence.
- DB-001 and DB-002 are intentionally suppressed for indeterminate results.
- Retry the scan and verify manually with `php -m`, `php --ri <extension>`, and the guarded PDO driver check.

### CLI and FPM results differ

- PHP CLI and PHP-FPM/Apache may use different PHP binaries, `php.ini` files, scanned configuration directories, or extension sets.
- Validate extension availability in the actual web-serving PHP runtime before concluding that a driver is missing or present.
- Do not assume PHP CLI results prove PHP-FPM database connectivity or extension availability.

## 10. Summary

| Rule ID | Finding | Severity | Status |
|---|---|---|---|
| DB-001 | No MySQL PHP driver detected | INFO | NEEDS_REVIEW |
| DB-002 | No PostgreSQL PHP driver detected | INFO | NEEDS_REVIEW |

The database driver audit is a read-only PHP CLI extension and PDO driver availability review. It is not a database connectivity test and does not establish the effective configuration of PHP-FPM or another web SAPI.
