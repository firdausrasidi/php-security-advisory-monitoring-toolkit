# PHP OPcache Audit

## 1. Overview

PHP OPcache is a bytecode caching mechanism that improves PHP application performance by storing precompiled script bytecode in shared memory.

Without OPcache, PHP normally parses and compiles scripts when they are requested. OPcache reduces repeated compilation work by reusing cached bytecode.

OPcache is commonly used in production PHP environments, particularly with PHP-FPM and Apache.

PSAMT inspects the Zend OPcache extension, selected OPcache configuration directives, OPcache file cache directory metadata and the CLI enablement state reported by the installed PHP CLI binary.

The current implementation collects configuration evidence and applies conservative security rules. It does not perform a runtime performance or live PHP-FPM OPcache assessment.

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
| OPcache file cache metadata | `Path.stat()` on configured `opcache.file_cache` path | Existence, directory status, mode, world-writable flag |
| Finding evaluation | `psamt/rules.py` | OPC-001 through OPC-007 |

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
        "opcache.revalidate_freq": "2",
        "opcache.enable_file_override": "0",
        "opcache.restrict_api": "",
        "opcache.file_cache": "/var/cache/php/opcache"
    },
    "enabled_for_cli": True,
    "file_cache_directory": {
        "path": "/var/cache/php/opcache",
        "exists": True,
        "is_directory": True,
        "mode": "0o750",
        "world_writable": False,
        "error": None
    }
}
```

The `summary` value contains up to 1,200 characters of captured OPcache information returned by the PHP CLI command.

If the extension is not reported successfully, `available` is set to `False` and the remaining configuration fields are not collected.

If configuration retrieval or parsing fails, `configuration_error` is recorded and `enabled_for_cli` remains `None`.

The file cache directory metadata is only collected when `opcache.file_cache` is a non-empty string. It describes the inspected path; it does not prove that PHP-FPM or the web SAPI uses the same directory.

## 4. Security Rules

### OPC-001: OPcache Not Detected

**Severity:** INFO  
**Status:** NEEDS_REVIEW

**Description**

This rule identifies situations where Zend OPcache is not reported by the PHP CLI environment.

OPcache is commonly used to improve PHP application performance. Its absence may indicate that the extension is not installed, is not enabled, or is unavailable to the inspected PHP CLI binary.

**Detection logic**

PSAMT executes:

```bash
php --ri "Zend OPcache"
```

The extension is considered available when the command returns exit code `0`.

If the command does not succeed, PSAMT reports OPC-001.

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

For PHP-FPM environments, verify the configuration and runtime separately.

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
- Its normalized value is one of `0`, `off`, `false` or `no`.

The evidence explicitly identifies the value as PHP CLI configuration.

**Recommended action**

1. Review whether disabling timestamp validation is intentional.
2. Ensure deployments invalidate OPcache or restart the relevant PHP runtime after code changes.
3. Verify the effective setting in PHP-FPM or the web SAPI.

### OPC-003: OPcache Is Not Enabled for PHP CLI

**Severity:** INFO  
**Status:** NEEDS_REVIEW

**Description**

This rule identifies PHP CLI environments where Zend OPcache is available but not enabled for CLI execution.

PHP CLI commonly runs without OPcache. This finding does not indicate the OPcache state of PHP-FPM or the web SAPI.

**Detection logic**

PSAMT sets `enabled_for_cli` to `True` only when both `opcache.enable` and `opcache.enable_cli` are truthy values (`1`, `on`, `yes` or `true`).

OPC-003 is reported when Zend OPcache is available and `enabled_for_cli` is explicitly `False`. No finding is produced when the state is `None` or unknown.

**Recommended action**

1. Review whether OPcache is required for CLI workloads.
2. Verify OPcache configuration separately in PHP-FPM or the web SAPI if appropriate.

### OPC-004: OPcache Capacity Is Configured at Minimum Limits

**Severity:** INFO  
**Status:** NEEDS_REVIEW

**Description**

This rule identifies PHP CLI configurations using very low OPcache capacity values:

- `opcache.memory_consumption` of 8 MB or less.
- `opcache.max_accelerated_files` of 200 or fewer.

The minimum values are not necessarily inadequate, but they may warrant review for larger applications.

**Detection logic**

PSAMT converts both values to integers when possible and reports OPC-004 as a single finding when Zend OPcache is available and either threshold is met.

Missing or non-numeric values are ignored. The evidence lists each detected limit and identifies the PHP CLI configuration.

**Recommended action**

1. Compare OPcache capacity with the application's number of PHP scripts and memory requirements.
2. Verify the effective configuration in PHP-FPM or the web SAPI before making changes.

### OPC-005: OPcache API Path Restriction Is Not Configured

**Severity:** INFO  
**Status:** NEEDS_REVIEW

**Description**

This rule identifies configurations where `opcache.restrict_api` is empty or whitespace-only while Zend OPcache is available.

An empty `opcache.restrict_api` does not restrict OPcache API function calls by script path.

**Detection logic**

PSAMT reports OPC-005 when Zend OPcache is available, `opcache.restrict_api` was collected as a string, and its trimmed value is empty.

Missing or non-string values are ignored.

**Recommended action**

1. Review whether OPcache API functions are used by administrative scripts.
2. If appropriate, configure `opcache.restrict_api` to restrict access to trusted script paths.
3. Verify the effective configuration in PHP-FPM or the web SAPI.

### OPC-006: OPcache File Cache Directory Is World-Writable

**Severity:** MEDIUM  
**Status:** NEEDS_REVIEW

**Description**

This rule identifies a configured `opcache.file_cache` path that exists, is a directory, and is world-writable.

A world-writable cache directory may allow untrusted local users to modify OPcache file cache contents.

**Detection logic**

PSAMT collects metadata for the configured `opcache.file_cache` path and reports OPC-006 when:

- Zend OPcache is available.
- The file cache metadata indicates the path exists and is a directory.
- The path is marked world-writable.
- The permission mode includes world-write permission.

Non-directory paths, nonexistent paths and paths without metadata are ignored.

**Recommended action**

1. Review the directory owner and permissions.
2. Restrict write access to trusted users.
3. Ensure untrusted local users cannot modify OPcache file cache contents.
4. Verify the effective configuration and directory used by PHP-FPM or the web SAPI.

### OPC-007: OPcache File Permission Validation Is Disabled

**Severity:** INFO  
**Status:** NEEDS_REVIEW

**Description**

This rule identifies configurations where `opcache.validate_permission` is explicitly set to `0` while Zend OPcache is available.

The setting is relevant where an OPcache environment is shared across different system users.

**Detection logic**

PSAMT reports OPC-007 when Zend OPcache is available and the collected `opcache.validate_permission` string value, after trimming, equals `0`.

Other values, empty values and missing values do not produce this finding.

**Recommended action**

1. Review whether the PHP environment shares OPcache across different system users.
2. Consider enabling `opcache.validate_permission` where appropriate.
3. Verify the effective configuration in PHP-FPM or the web SAPI.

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
| `opcache.revalidate_freq` | Defines the frequency of timestamp validation |
| `opcache.enable_file_override` | Allows file_exists() and is_file() results to be overridden by OPcache |
| `opcache.restrict_api` | Restricts OPcache API functions to scripts under a specified path |
| `opcache.file_cache` | Configures an optional file-based cache |

Other directives are documented here as technical reference points but are not currently collected or evaluated by PSAMT:

| Directive | Purpose |
|---|---|
| `opcache.interned_strings_buffer` | Defines memory allocation for interned strings |
| `opcache.save_comments` | Controls whether documentation comments are retained |
| `opcache.file_cache_only` | Controls whether the file cache is used without shared memory |

These directives should be evaluated according to the application environment and deployment requirements.

There is no universally correct memory allocation or revalidation frequency for every PHP application.

## 6. Security Considerations

### 6.1 OPcache and Application Updates

The `opcache.validate_timestamps` directive affects how OPcache detects changes to PHP scripts.

When timestamp validation is disabled, changes to application files may not be recognised automatically.

Production deployment procedures must account for this behaviour.

Where timestamp validation is disabled, an appropriate OPcache reset or PHP service reload procedure should be part of the deployment process.

### 6.2 OPcache Configuration Exposure

OPcache-related information should not be unnecessarily exposed to unauthorised users.

Avoid publicly exposing diagnostic pages or application endpoints that disclose detailed PHP configuration and runtime information.

The `opcache.restrict_api` directive can limit where OPcache API functions are available.

### 6.3 OPcache Memory Allocation

Insufficient shared memory allocation may cause cache restarts or reduce caching effectiveness.

Memory configuration should be reviewed against application size, deployment patterns and observed runtime behaviour.

### 6.4 OPcache File Cache Permissions

When `opcache.file_cache` is configured, the cache directory should not be writable by untrusted local users.

Filesystem permissions describe the inspected path and do not prove PHP-FPM access or runtime usage.

### 6.5 CLI and Web SAPI Differences

A successful OPcache check through PHP CLI does not establish that the production PHP-FPM environment has the same extension or configuration.

Always verify the relevant web-serving runtime.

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

## 8. Understanding Findings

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

The absence of a finding means only that the corresponding condition was not detected in the inspected PHP CLI evidence.

No OPcache finding proves that:

- OPcache is enabled in PHP-FPM.
- OPcache is enabled for production web requests.
- OPcache configuration is optimal.
- OPcache is operating without runtime issues.

Similarly, an OPcache finding does not automatically mean that the application is vulnerable.

## 9. Recommended Manual Audit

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
    "opcache.revalidate_freq",
    "opcache.enable_file_override",
    "opcache.restrict_api",
    "opcache.file_cache"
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

These commands inspect the PHP CLI environment.

They must not be used as proof of the effective PHP-FPM configuration.

## 10. Current Limitations

The current PSAMT MVP has the following limitations:

1. OPcache detection and configuration collection are performed through PHP CLI.
2. PHP-FPM or web SAPI OPcache runtime configuration is not independently verified.
3. OPcache shared memory usage and cache statistics are not collected.
4. OPcache performance metrics are not available.
5. File cache metadata covers the configured path only and does not inspect full parent directory chains, symlinks, ACLs or SELinux contexts.
6. `opcache.interned_strings_buffer`, `opcache.save_comments`, `opcache.file_cache_only` and other directives are not collected.
7. `opcache.validate_permission` findings only detect the explicit value `0`.
8. The tool does not determine whether the current OPcache settings are appropriate for a specific application.
9. The tool does not modify OPcache configuration or restart PHP services.

Findings should therefore be treated as preliminary audit evidence rather than definitive runtime security conclusions.

## 11. Future Development

Potential improvements include:

- Inspect OPcache settings in PHP-FPM configuration.
- Collect runtime OPcache status through a controlled diagnostic mechanism.
- Evaluate OPcache hit rate, memory usage and cache statistics.
- Expand file cache permission assessment to parent directories and access controls.
- Inspect additional OPcache directives such as `opcache.interned_strings_buffer`, `opcache.save_comments` and `opcache.file_cache_only`.
- Introduce additional evidence-based rules with appropriate severity and status classifications.

All future inspections should preserve PSAMT's read-only operating principle.

## 12. References

- [PHP Manual: OPcache](https://www.php.net/manual/en/book.opcache.php)
- [PHP Manual: OPcache Configuration](https://www.php.net/manual/en/opcache.configuration.php)
- [PHP Manual: OPcache Functions](https://www.php.net/manual/en/ref.opcache.php)
- [PHP-FPM Configuration](https://www.php.net/manual/en/install.fpm.configuration.php)
