# PHP OPcache Audit

## 1. Overview

PHP OPcache is a bytecode caching mechanism that improves PHP application performance by storing precompiled script bytecode in shared memory.

Without OPcache, PHP normally parses and compiles scripts when they are requested. OPcache reduces repeated compilation work by reusing cached bytecode.

OPcache is commonly used in production PHP environments, particularly with PHP-FPM and Apache.

PSAMT inspects the Zend OPcache extension, selected OPcache configuration directives, OPcache file cache directory metadata, OPcache preload configuration and preload filesystem metadata reported or discovered through the installed PHP CLI environment.

The current implementation collects configuration and filesystem evidence and applies conservative review rules (`OPC-001` through `OPC-010`). It does not perform a runtime performance or live PHP-FPM OPcache assessment.

> **Important:** Findings are based primarily on PHP CLI configuration and filesystem metadata. They do not prove the effective configuration, execution behavior or runtime identity of PHP-FPM, Apache mod_php, or another web SAPI. Findings with status `NEEDS_REVIEW` are prompts for administrator verification, not automatically confirmed vulnerabilities.

## 2. PHP OPcache Architecture

OPcache is provided through the Zend OPcache extension.

Its operation depends on the PHP SAPI and runtime configuration.

Common PHP environments include:

- PHP CLI
- PHP-FPM
- Apache with PHP integration
- Other supported PHP server interfaces

The presence of OPcache in PHP CLI does not prove that it is enabled or available in PHP-FPM.

Similarly, configuration values reported by PHP CLI must not automatically be treated as the effective configuration of the web application.

For production environments, OPcache should be evaluated in the actual web-serving PHP runtime.

## 3. What PSAMT Currently Inspects

The current implementation performs the following operations:

| Inspection | Method | Result |
|---|---|---|
| PHP binary discovery | `shutil.which("php")` | PHP CLI availability |
| OPcache extension detection | `php --ri "Zend OPcache"` | Extension availability and summary |
| OPcache configuration | `php -r` querying `ini_get()` for selected directives | Structured configuration dictionary |
| OPcache CLI enablement | `opcache.enable` and `opcache.enable_cli` | `enabled_for_cli` boolean or `None` |
| OPcache file cache metadata | `Path.stat()` on configured `opcache.file_cache` path | Existence, directory status, mode, world-writable flag, error |
| OPcache preload file metadata | Filesystem metadata for configured `opcache.preload` path, including symlink and immediate parent details | Existence, regular-file status, mode, UID/GID, parent metadata, error |
| Finding evaluation | `psamt/rules.py` | OPC-001 through OPC-010 |

The collected data is stored in the PHP inspection result under `php["opcache"]`:

```python
{
    "Zend OPcache": {
        "available": True,
        "summary": "..."
    },
    "configuration": {
        "opcache.enable": "1",
        "opcache.enable_cli": "1",
        "opcache.memory_consumption": "128",
        "opcache.max_accelerated_files": "10000",
        "opcache.validate_timestamps": "1",
        "opcache.validate_permission": "0",
        "opcache.validate_root": "0",
        "opcache.revalidate_freq": "2",
        "opcache.enable_file_override": "0",
        "opcache.restrict_api": "",
        "opcache.file_cache": "/var/cache/php/opcache",
        "opcache.preload": "/srv/app/preload.php",
        "opcache.preload_user": "www-data"
    },
    "enabled_for_cli": True,
    "file_cache_directory": {
        "path": "/var/cache/php/opcache",
        "exists": True,
        "is_directory": True,
        "mode": "0o750",
        "world_writable": False,
        "error": None
    },
    "preload_script": {
        "path": "/srv/app/preload.php",
        "is_symlink": False,
        "resolved_path": "/srv/app/preload.php",
        "exists": True,
        "is_file": True,
        "mode": "0o640",
        "owner_uid": 0,
        "group_gid": 33,
        "parent_directories": [
            {
                "path": "/srv/app",
                "is_directory": True,
                "mode": "0o750",
                "owner_uid": 0,
                "group_gid": 33,
                "scanner_searchable": True,
                "scanner_writable": False,
                "error": None
            }
        ],
        "symlink_parent_directories": [],
        "error": None
    }
}
```

The `summary` value contains up to 1,200 characters of captured OPcache information returned by the PHP CLI command.

If the extension is not reported successfully, `available` is set to `False` and the remaining configuration fields are not collected.

If configuration retrieval or parsing fails, `configuration_error` is recorded and `enabled_for_cli` remains `None`.

The file cache directory metadata is only collected when `opcache.file_cache` is a non-empty string. It describes the inspected path; it does not prove that PHP-FPM or the web SAPI uses the same directory.

The preload metadata is only collected when `opcache.preload` is a non-empty string. For symbolic links, the original configured path is preserved in `path`, the resolved target is recorded in `resolved_path`, and target parent metadata is recorded separately from `symlink_parent_directories` so that the symlink-containing directory is not silently treated as equivalent to the target's parent directory.

### 3.1 Evidence Boundaries and `NEEDS_REVIEW`

- Most rules inspect **PHP CLI configuration** and/or filesystem metadata. They do not inspect effective PHP-FPM pool configuration, PHP-FPM worker credentials or live runtime state.
- `OPC-008` combines FPM configuration-file evidence (`chroot` settings) with PHP CLI OPcache configuration (`opcache.validate_root`). It still does not verify effective FPM runtime configuration or overrides.
- `NEEDS_REVIEW` indicates that the evidence warrants human review. It does not mean PSAMT has confirmed an exploitable vulnerability or a compromised server.
- Absence of a finding means only that the corresponding rule condition was not detected in the available evidence.

## 4. Security Rules

### OPC-001: OPcache Not Detected

**Severity:** INFO
**Status:** NEEDS_REVIEW

**Description**

This rule identifies situations where Zend OPcache is not reported by the inspected PHP CLI environment.

OPcache is commonly used to improve PHP application performance. Its absence may indicate that the extension is not installed, is not enabled, or is unavailable to the inspected PHP CLI binary.

**Detection logic**

PSAMT executes:

```bash
php --ri "Zend OPcache"
```

The extension is considered available when the command returns exit code `0`.

If the command does not succeed, PSAMT reports OPC-001. This rule is evaluated only when a PHP CLI binary is available; when PHP CLI is absent, `PHP-000` is reported instead.

**Evidence collected**

- Fixed evidence: `Zend OPcache module was not reported by PHP CLI.`
- The CLI-determined absence is not proof about PHP-FPM or web SAPI OPcache availability.

**Recommended action**

1. Verify whether Zend OPcache is installed.
2. Confirm whether the extension is enabled in the relevant PHP configuration.
3. Check whether OPcache is enabled for the actual web-serving PHP SAPI.
4. Review application requirements before changing the configuration.
5. Restart or reload the relevant PHP service only when configuration changes require it.

Example verification commands:

```bash
php -m | grep -i opcache
php --ri "Zend OPcache"
php --ini
```

**Known limitations**

- CLI and PHP-FPM/web SAPI configurations may differ.
- On PHP 8.5+, OPcache is always built into PHP and always loaded per official PHP migration documentation; a CLI detection failure on such a build should not automatically be interpreted as "OPcache not installed" without checking the command/runtime.

---

### OPC-002: OPcache Timestamp Validation Is Disabled

**Severity:** INFO
**Status:** NEEDS_REVIEW

**Description**

This rule identifies PHP CLI configurations where `opcache.validate_timestamps` is set to a false value (`0`, `off`, `false` or `no`).

When timestamp validation is disabled, PHP may continue serving cached bytecode after application files change unless the deployment process invalidates OPcache or restarts the relevant PHP runtime.

**Detection logic**

PSAMT reports OPC-002 when:

- Zend OPcache is available.
- `opcache.validate_timestamps` was collected as a string.
- Its stripped lowercase value is one of `0`, `off`, `false` or `no`.

**Evidence collected**

- The collected `opcache.validate_timestamps` value.
- Explicit label `(PHP CLI configuration)`.

**Recommended action**

1. Review whether disabling timestamp validation is intentional.
2. Ensure deployments invalidate OPcache or restart the relevant PHP runtime after code changes.
3. Verify the effective setting in PHP-FPM or the web SAPI.

**Known limitations**

- Disabling timestamp validation is an intentional deployment pattern in some production environments; this finding is not proof of vulnerability.
- Official PHP documentation notes compile-time timestamp checks may still occur when `opcache.file_update_protection` or `opcache.max_file_size` is non-zero.
- PSAMT does not combine this rule with `opcache.enable_file_override` or verify deployment invalidation procedures.

---

### OPC-003: OPcache Is Not Enabled for PHP CLI

**Severity:** INFO
**Status:** NEEDS_REVIEW

**Description**

This rule identifies PHP CLI environments where Zend OPcache is available but not enabled for CLI execution.

PHP CLI commonly runs without OPcache. This finding does not indicate the OPcache state of PHP-FPM or the web SAPI.

**Detection logic**

PSAMT sets `enabled_for_cli` to `True` only when both `opcache.enable` and `opcache.enable_cli` contain enabled values (`1`, `on`, `yes` or `true`, case-insensitive after trimming).

OPC-003 is reported when Zend OPcache is available and `enabled_for_cli` is explicitly `False`. No finding is produced when the state is `None` or unknown.

**Evidence collected**

- Fixed evidence: `OPcache is available but not enabled for PHP CLI.`

**Recommended action**

1. Review whether OPcache is required for CLI workloads.
2. Verify OPcache configuration separately in PHP-FPM or the web SAPI if appropriate.

**Known limitations**

- Information is based only on PHP CLI configuration.
- Default CLI installations commonly produce this informational finding.

---

### OPC-004: OPcache Capacity Is Configured at Minimum Limits

**Severity:** INFO
**Status:** NEEDS_REVIEW

**Description**

This rule identifies PHP CLI configurations using very low OPcache capacity values:

- `opcache.memory_consumption` of 8 MB or less.
- `opcache.max_accelerated_files` of 200 or fewer.

The minimum values are not necessarily inadequate, but they may warrant review for larger applications. This is primarily a performance/operational check, not a security vulnerability finding.

**Detection logic**

PSAMT converts both values to integers when possible and reports OPC-004 as a single finding when Zend OPcache is available and either threshold is met.

Missing or non-numeric values are ignored.

**Evidence collected**

- Each detected limit, for example `opcache.memory_consumption=8 MB` and/or `opcache.max_accelerated_files=200`.
- Explicit label `(PHP CLI configuration)`.

**Recommended action**

1. Compare OPcache capacity with the application's number of PHP scripts and memory requirements.
2. Verify the effective configuration in PHP-FPM or the web SAPI before making changes.

**Known limitations**

- Official PHP documentation notes the minimum permissible memory value is 8 MB and `max_accelerated_files` minimum is 200; there is no universally correct capacity for every application.
- PSAMT does not collect cache hit rates, restart counts or actual script counts.
- On PHP 8.5+, changing `opcache.memory_consumption` after OPcache shared memory setup fails/logs a warning; CLI values still cannot be assumed to equal effective FPM values.

---

### OPC-005: OPcache API Path Restriction Is Not Configured

**Severity:** INFO
**Status:** NEEDS_REVIEW

**Description**

This rule identifies configurations where `opcache.restrict_api` is empty or whitespace-only while Zend OPcache is available.

An empty `opcache.restrict_api` does not restrict OPcache API function calls by script path.

**Detection logic**

PSAMT reports OPC-005 when Zend OPcache is available, `opcache.restrict_api` was collected as a string, and its trimmed value is empty.

Missing or non-string values are ignored.

**Evidence collected**

- Fixed evidence: `opcache.restrict_api is empty (PHP CLI configuration).`

**Recommended action**

1. Review whether OPcache API functions are used by administrative scripts.
2. If appropriate, configure `opcache.restrict_api` to restrict access to trusted script paths. Remember that PHP documentation describes plain prefix matching; a trailing directory separator may be needed to avoid matching sibling paths with the same prefix.
3. Verify the effective configuration in PHP-FPM or the web SAPI.

**Known limitations**

- Empty restriction is common and is not proof that OPcache API functions are exploitable.
- PSAMT does not determine whether application code exposes OPcache API calls.
- PHP 8.5 extends `opcache.restrict_api` coverage to `opcache_is_script_cached_in_file_cache()` in addition to the previously documented OPcache API functions.

---

### OPC-006: OPcache File Cache Directory Is World-Writable

**Severity:** MEDIUM
**Status:** NEEDS_REVIEW

**Description**

This rule identifies a configured `opcache.file_cache` path that exists, is a directory, and is world-writable.

A world-writable cache directory may allow untrusted local users to modify OPcache file cache contents. This is credible unsafe-write evidence, but the finding is not proof that an attacker can exploit the cache or that PHP is actively using it.

**Detection logic**

PSAMT collects metadata for the configured `opcache.file_cache` path and reports OPC-006 when:

- Zend OPcache is available.
- The file cache metadata indicates the path exists and is a directory.
- The metadata marks the path as world-writable.
- The collected permission mode includes world-write permission.

Non-directory paths, nonexistent paths and paths without metadata are ignored.

**Evidence collected**

- Configured file cache path.
- Permission mode such as `0o777`.
- Explicit label `(PHP CLI configuration)`.

**Recommended action**

1. Review the directory owner and permissions.
2. Restrict write access to trusted users.
3. Ensure untrusted local users cannot modify OPcache file cache contents.
4. Verify the effective configuration and directory used by PHP-FPM or the web SAPI.

**Known limitations**

- Only the direct configured path is inspected; parent directory chains, symlinks, ACLs, SELinux contexts and cache file permissions are not assessed.
- `opcache.file_cache_consistency_checks`, `opcache.file_cache_only`, `opcache.file_cache_fallback` and PHP 8.5's `opcache.file_cache_read_only` are not collected, so PSAMT cannot distinguish all read-only/container/integrity configurations.
- A world-writable directory is not automatically equivalent to exploitability; checksum validation, filesystem restrictions and actual usage require review.

---

### OPC-007: OPcache File Permission Validation Is Disabled

**Severity:** INFO
**Status:** NEEDS_REVIEW

**Description**

This rule identifies configurations where `opcache.validate_permission` is explicitly set to `0` while Zend OPcache is available.

The setting is relevant where an OPcache environment is shared across different system users.

**Detection logic**

PSAMT reports OPC-007 when Zend OPcache is available and the collected `opcache.validate_permission` string value, after trimming, equals `0`.

Other values, empty values, and missing values do not produce this finding.

**Evidence collected**

- Fixed evidence: `opcache.validate_permission=0 (PHP CLI configuration).`

**Recommended action**

1. Review whether the PHP environment shares OPcache across different system users.
2. Consider enabling `opcache.validate_permission` where appropriate.
3. Verify the effective configuration in PHP-FPM or the web SAPI.

**Known limitations**

- Default `0` is common in single-user environments and is not proof of cross-user exposure.
- PSAMT does not verify whether OPcache is actually shared between system users.
- Only the exact normalized value `0` triggers the rule; other false-like representations are not evaluated by this rule.

---

### OPC-008: OPcache Root Validation Is Disabled in PHP-FPM Chroot Pool

**Severity:** INFO
**Status:** NEEDS_REVIEW

**Description**

This rule identifies a PHP-FPM pool with an explicitly configured `chroot` while PHP CLI OPcache configuration reports `opcache.validate_root=0`.

Official PHP documentation states that `opcache.validate_root` prevents name collisions in chrooted environments and should be enabled in all chrooted environments to prevent access to files outside the chroot.

**Detection logic**

OPC-008 is evaluated for each FPM configuration where all of these conditions hold:

- The FPM configuration has no read `error`.
- The FPM configuration has no `include_errors`.
- `php.available` is true.
- Zend OPcache is available.
- `opcache.validate_root` is a string whose trimmed value equals `0`.
- A named pool section has a non-empty `chroot` setting.

Findings are deduplicated by `(source, trimmed pool name)`. Global `chroot` settings without a named pool are ignored.

**Evidence collected**

- Pool name.
- Configured chroot path.
- `opcache.validate_root=0` explicitly labeled `(PHP CLI configuration)`.
- Source configuration file of the chroot setting.

**Recommended action**

1. Review whether the PHP-FPM pool uses a chroot environment.
2. Review enabling `opcache.validate_root` in chroot environments to avoid file name collisions and access outside the chroot.
3. Verify the effective OPcache configuration and chroot behavior in PHP-FPM or the web SAPI before making changes.

**Known limitations**

- `opcache.validate_root` is read from PHP CLI configuration, while `chroot` is read from FPM configuration files. The rule does not verify the effective FPM OPcache value.
- Incomplete FPM include evidence intentionally prevents evaluation.
- PSAMT does not verify the master process's actual `chroot()` syscall or live PHP-FPM worker identities.

---

### OPC-009: OPcache Preload Script Permissions Require Review

**Severity:** MEDIUM or INFO (depends on evidence)
**Status:** NEEDS_REVIEW

**Description**

This rule reviews filesystem permissions of the PHP OPcache preload script configured through `opcache.preload`, and the immediate directories containing the script or its resolved symlink target.

Preload scripts execute during PHP server startup and should be writable only by trusted administrators. World-writable access is therefore treated as credible unsafe-write evidence; missing/uninspectable/non-regular preload evidence is reported for review at `INFO` severity.

**Detection logic**

PSAMT collects metadata for the configured preload path, including symlink status, resolved target path, target permissions, and immediate parent directories for both the target and the symlink-containing directory.

OPC-009 evaluates the file and directories independently:

- If the file target is missing, broken as a symlink, or has an inspection error: `INFO`.
- If the path is not a regular file: `INFO`.
- If the preload file is world-writable: `MEDIUM`.
- If the immediate target parent directory or immediate symlink-containing directory cannot be inspected: `INFO`.
- If either immediate directory is world-writable without the sticky bit set: `MEDIUM`.
- A world-writable directory with sticky bit set (for example mode `0o1777`) is not automatically treated as equivalent to a non-sticky world-writable directory.
- Group-writable permissions and scanner write access are not automatically treated as findings.
- Equivalent directory paths are normalized/deduplicated, while directory inspection errors are retained rather than hidden.
- File findings do not prevent directory findings; broken symlinks still allow the symlink-containing directory to be assessed.

**Evidence collected**

Depending on the branch, evidence includes:

- Configured preload path and/or resolved target path.
- Permission mode(s).
- Missing/broken symlink or inspection error details.
- Parent/symlink directory path and role label.
- Explicit label `(PHP CLI configuration)`.

**Recommended action**

1. Review preload script and parent directory ownership and permissions.
2. Ensure only trusted administrators can modify the preload script and its containing directories.
3. Verify the effective preload configuration and filesystem access in PHP-FPM or the web SAPI.

**Known limitations**

- Only the configured entry script and immediate parent directories are inspected; higher ancestors, ACLs, SELinux contexts and files loaded by the preload script via `include`/`require`/`opcache_compile_file()` are not inspected.
- Relative `opcache.preload` paths are resolved by the scanner process's filesystem context and may not match the PHP server's startup working directory.
- `opcache.preload_user` is not used by this rule to determine effective runtime identity.
- Filesystem metadata does not prove actual preload execution, FPM access, or runtime user identity.

---

### OPC-010: OPcache Preload Is Configured to Run as Root

**Severity:** MEDIUM
**Status:** NEEDS_REVIEW

**Description**

This rule detects an explicitly configured root preload identity when OPcache preloading is configured.

Official PHP documentation states that preloading as root is not allowed by default for security reasons unless explicitly configured, and `opcache.preload_user=root` explicitly permits it on server SAPIs.

**Detection logic**

OPC-010 is reported only when all required evidence is available:

- PHP CLI is available.
- Zend OPcache is available.
- `opcache.preload` is a non-empty string after trimming.
- `opcache.preload_user` is a string whose trimmed lowercase value equals `root`.

Empty or missing `opcache.preload`, missing `opcache.preload_user`, non-root users, unavailable OPcache, and unavailable PHP CLI do not trigger the rule.

**Evidence collected**

- Configured preload script path from `opcache.preload`.
- Explicit `opcache.preload_user=root`.
- Explicit label `(PHP CLI configuration)`.

**Recommended action**

1. PHP documentation disallows root preloading by default for security reasons unless explicitly configured through `opcache.preload_user`.
2. Review whether running preload code as root is genuinely necessary.
3. Verify the actual server startup configuration and effective PHP-FPM or web SAPI behavior.
4. Note that PSAMT has not verified actual preload execution or runtime identity.

**Known limitations**

- Evidence is PHP CLI configuration only; it does not prove PHP-FPM or web SAPI runtime identity, effective overrides, preload execution, or that the server is compromised.
- PHP 8.3+ allows root preloading without setting `opcache.preload_user` for CLI SAPI/phpdbg SAPI; that exception does not prove anything about PHP-FPM or other server SAPIs.
- Numeric UID matching is not performed; only the documented username value `root` is matched.
- `opcache.preload_user` alone does not prove the preload script is writable by an untrusted user.

## 5. OPcache Configuration Directives

PSAMT collects the following directives from the inspected PHP CLI:

| Directive | Purpose |
|---|---|
| `opcache.enable` | Enables OPcache for supported PHP execution environments |
| `opcache.enable_cli` | Controls OPcache usage in PHP CLI |
| `opcache.memory_consumption` | Defines the shared memory allocation for cached scripts |
| `opcache.max_accelerated_files` | Defines the maximum number of cached script keys |
| `opcache.validate_timestamps` | Controls whether script timestamps are checked for changes |
| `opcache.validate_permission` | Controls whether file permissions are validated before using cached bytecode |
| `opcache.validate_root` | Prevents name collisions/access outside chroot environments |
| `opcache.revalidate_freq` | Defines the frequency of timestamp validation |
| `opcache.enable_file_override` | Allows file_exists()/is_file()/is_readable() cache-related behavior |
| `opcache.restrict_api` | Restricts OPcache API functions to scripts under a specified path prefix |
| `opcache.file_cache` | Configures an optional file-based cache directory |
| `opcache.preload` | Specifies a script compiled and executed at server startup |
| `opcache.preload_user` | Specifies the system user for preloading when needed |

Other directives are documented here as technical reference points but are not currently collected or evaluated by PSAMT:

| Directive | Purpose |
|---|---|
| `opcache.interned_strings_buffer` | Defines memory allocation for interned strings |
| `opcache.save_comments` | Controls whether documentation comments are retained |
| `opcache.file_cache_only` | Controls whether the file cache is used without shared memory |
| `opcache.file_cache_consistency_checks` | Enables/disables checksum validation when loading from file cache |
| `opcache.file_cache_fallback` | Windows-only file-cache fallback behavior |
| `opcache.file_cache_read_only` | PHP 8.5+ read-only file cache support for read-only filesystems |
| `opcache.jit` and JIT tuning directives | JIT enablement and performance tuning |

These directives should be evaluated according to the application environment and deployment requirements.

There is no universally correct memory allocation or revalidation frequency for every PHP application.

## 6. Security Considerations

### 6.1 OPcache and Application Updates

The `opcache.validate_timestamps` directive affects how OPcache detects changes to PHP scripts.

When timestamp validation is disabled, changes to application files may not be recognised automatically.

Production deployment procedures must account for this behaviour.

Where timestamp validation is disabled, an appropriate OPcache reset or PHP service reload procedure should be part of the deployment process.

Official PHP documentation also warns that `opcache.enable_file_override` risks returning stale data when `opcache.validate_timestamps` is disabled.

### 6.2 OPcache Configuration Exposure

OPcache-related information should not be unnecessarily exposed to unauthorised users.

Avoid publicly exposing diagnostic pages or application endpoints that disclose detailed PHP configuration and runtime information.

The `opcache.restrict_api` directive can limit where OPcache API functions are available. PHP documentation notes that its prefix comparison is plain and case-sensitive without path normalization; a trailing directory separator may be necessary.

### 6.3 OPcache Memory Allocation

Insufficient shared memory allocation may cause cache restarts or reduce caching effectiveness.

Memory configuration should be reviewed against application size, deployment patterns and observed runtime behaviour.

### 6.4 OPcache File Cache Permissions

When `opcache.file_cache` is configured, the cache directory should not be writable by untrusted local users.

Filesystem permissions describe the inspected path and do not prove PHP-FPM access or runtime usage.

### 6.5 Preload Script Permissions and Identity

When `opcache.preload` is configured, the preload script executes during PHP server startup and should be writable only by trusted administrators.

PSAMT reviews the configured script's filesystem metadata and immediate parent directories, including symlink target metadata and the symlink-containing directory. It also reports explicit `opcache.preload_user=root` configuration.

Filesystem metadata and CLI configuration do not prove that preload code actually executed, what identity it used at runtime, or whether PHP-FPM uses the same values.

### 6.6 CLI and Web SAPI Differences

A successful OPcache check through PHP CLI does not establish that the production PHP-FPM environment has the same extension or configuration.

Always verify the relevant web-serving runtime. Rule evidence explicitly labeling values as `(PHP CLI configuration)` should not be interpreted as verified PHP-FPM runtime configuration.

## 7. Performance Considerations

OPcache performance depends on several factors:

- Application size and number of PHP scripts.
- Available shared memory.
- Number of cached script entries.
- Script update frequency.
- Timestamp validation settings.
- PHP-FPM worker and application workload.

A future PSAMT performance assessment may include:

- OPcache hit rate.
- Cached script count.
- Available and used shared memory.
- Cache restart statistics.
- Wasted memory.
- Cache configuration effectiveness.

These metrics require access to actual OPcache runtime status and are not currently collected by the MVP.

## 8. PHP Version Considerations

The following points are supported by the current implementation and/or current official PHP documentation:

- **PHP 8.5+:** OPcache is always built into PHP and always loaded; `opcache.enable` and `opcache.enable_cli` are still honored. PSAMT still uses `php --ri "Zend OPcache"` for extension detection and does not special-case this version behavior.
- **PHP 8.5+:** `opcache.file_cache_read_only` is available for read-only file cache directories, intended for read-only filesystems such as read-only Docker containers. PSAMT does not currently collect or evaluate it.
- **PHP 8.5+:** Changing `opcache.memory_consumption` after OPcache shared memory is set up now reports a failure/ warning instead of silently doing nothing. PSAMT still treats collected values as CLI configuration evidence, not verified PHP-FPM runtime values.
- **PHP 8.5+:** `opcache.restrict_api` also restricts `opcache_is_script_cached_in_file_cache()` in addition to previously documented OPcache API functions.
- **PHP 8.3+:** Root preloading is allowed without `opcache.preload_user` for CLI SAPI and phpdbg SAPI; this does not establish PHP-FPM or web SAPI behavior.
- **PHP 7.4+:** `opcache.preload` and `opcache.preload_user` are available.
- **PHP 7.0.14+:** `opcache.validate_permission` and `opcache.validate_root` are available.

Other OPcache directives such as JIT tuning, `save_comments`, `protect_memory` and optimization levels are primarily performance, debugging or application-compatibility settings and are not currently evaluated as security rules.

## 9. Understanding Findings

Current OPcache findings:

| Rule ID | Finding | Severity | Status |
|---|---|---|---|
| OPC-001 | OPcache not detected | INFO | NEEDS_REVIEW |
| OPC-002 | OPcache timestamp validation is disabled | INFO | NEEDS_REVIEW |
| OPC-003 | OPcache is not enabled for PHP CLI | INFO | NEEDS_REVIEW |
| OPC-004 | OPcache capacity is configured at minimum limits | INFO | NEEDS_REVIEW |
| OPC-005 | OPcache API path restriction is not configured | INFO | NEEDS_REVIEW |
| OPC-006 | OPcache file cache directory is world-writable | MEDIUM | NEEDS_REVIEW |
| OPC-007 | OPcache file permission validation is disabled | INFO | NEEDS_REVIEW |
| OPC-008 | OPcache root validation is disabled while a PHP-FPM pool uses chroot | INFO | NEEDS_REVIEW |
| OPC-009 | OPcache preload script permissions require review | MEDIUM or INFO | NEEDS_REVIEW |
| OPC-010 | OPcache preload is configured to run as root | MEDIUM | NEEDS_REVIEW |

`NEEDS_REVIEW` findings are not automatically confirmed vulnerabilities.

The absence of a finding means only that the corresponding condition was not detected in the inspected evidence.

No OPcache finding proves that:

- OPcache is enabled in PHP-FPM.
- OPcache is enabled for production web requests.
- OPcache configuration is optimal.
- OPcache is operating without runtime issues.
- Preload code actually executed or ran as root.
- PHP-FPM uses the same OPcache values as PHP CLI.

## 10. Recommended Manual Audit

For a preliminary PHP CLI assessment:

```bash
php -v
php --ini
php -m
php --ri "Zend OPcache"
```

To inspect selected configuration values:

```bash
php -r '
$keys = [
    "opcache.enable",
    "opcache.enable_cli",
    "opcache.memory_consumption",
    "opcache.max_accelerated_files",
    "opcache.validate_timestamps",
    "opcache.validate_permission",
    "opcache.validate_root",
    "opcache.revalidate_freq",
    "opcache.enable_file_override",
    "opcache.restrict_api",
    "opcache.file_cache",
    "opcache.preload",
    "opcache.preload_user"
];

foreach ($keys as $key) {
    echo $key . " = ";
    var_export(ini_get($key));
    echo PHP_EOL;
}
'
```

If `opcache.file_cache` is configured, inspect its permissions:

```bash
stat -c '%A %a %U:%G %n' /var/cache/php/opcache
```

If `opcache.preload` is configured, inspect the script and directories, including symlinks:

```bash
ls -l /srv/app/preload.php
stat -Lc '%A %a %U:%G %n' /srv/app/preload.php
namei -l /srv/app/preload.php
```

Also verify the actual PHP-FPM/web SAPI configuration and service startup behavior separately; CLI commands above must not be used as proof of effective PHP-FPM configuration or actual preload execution.

## 11. Current Limitations

The current PSAMT MVP has the following limitations:

1. OPcache detection and configuration collection are performed through PHP CLI.
2. PHP-FPM or web SAPI OPcache runtime configuration is not independently verified; effective overrides, pool configuration and live workers are not inspected.
3. `OPC-008` combines FPM configuration-file evidence with PHP CLI `opcache.validate_root`, not verified FPM OPcache runtime values.
4. OPcache shared memory usage, cache statistics and performance metrics are not collected.
5. File cache metadata covers the configured path only and does not inspect full parent directory chains, symlinks, ACLs, SELinux contexts or individual cache files.
6. `opcache.interned_strings_buffer`, `opcache.save_comments`, `opcache.file_cache_only`, `opcache.file_cache_consistency_checks`, `opcache.file_cache_fallback`, `opcache.file_cache_read_only` and other directives are not collected/evaluated by rules.
7. `opcache.validate_permission` findings only detect the explicit value `0`.
8. Preload metadata covers the configured entry script and immediate target/symlink parent directories only; files loaded by the preload script are not inspected, and relative preload paths may resolve differently from the PHP server working directory.
9. PSAMT does not verify actual preload execution, runtime identity, `opcache.preload_user` numeric UIDs, ACLs or SELinux contexts.
10. The tool does not determine whether the current OPcache settings are appropriate for a specific application.
11. The tool does not modify OPcache configuration, filesystem permissions or restart PHP services.

Findings should therefore be treated as preliminary audit evidence rather than definitive runtime security conclusions.

## 12. Future Development

Potential improvements include:

- Inspect OPcache settings in PHP-FPM configuration and compare them with CLI evidence where possible.
- Collect runtime OPcache status through a controlled diagnostic mechanism.
- Evaluate OPcache hit rate, memory usage and cache statistics.
- Expand file cache permission assessment to parent directories, symlinks and access controls, and collect related file-cache directives including PHP 8.5 `opcache.file_cache_read_only`.
- Improve handling of relative preload paths and documented preload included-file scope.
- Introduce additional evidence-based rules with appropriate severity and status classifications.

All future inspections should preserve PSAMT's read-only operating principle.

## 13. References

- [PHP Manual: OPcache](https://www.php.net/manual/en/book.opcache.php)
- [PHP Manual: OPcache Configuration](https://www.php.net/manual/en/opcache.configuration.php)
- [PHP Manual: Preloading](https://www.php.net/manual/en/opcache.preloading.php)
- [PHP Manual: OPcache Functions](https://www.php.net/manual/en/ref.opcache.php)
- [PHP Manual: Migrating from PHP 8.4.x to PHP 8.5.x — Backward Incompatible Changes](https://www.php.net/manual/en/migration85.incompatible.php)
- [PHP Manual: Migrating from PHP 8.4.x to PHP 8.5.x — Other Changes](https://www.php.net/manual/en/migration85.other-changes.php)
- [PHP-FPM Configuration](https://www.php.net/manual/en/install.fpm.configuration.php)
