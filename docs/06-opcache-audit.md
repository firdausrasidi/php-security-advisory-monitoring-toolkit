# PHP OPcache Audit

## 1. Overview

PHP OPcache is a bytecode caching mechanism that improves PHP application performance by storing precompiled script bytecode in shared memory.

Without OPcache, PHP normally parses and compiles scripts when they are requested. OPcache reduces repeated compilation work by reusing cached bytecode.

OPcache is commonly used in production PHP environments, particularly with PHP-FPM and Apache.

PSAMT includes an initial OPcache detection capability to identify whether the Zend OPcache extension is reported by the PHP CLI environment.

The current implementation is intended for preliminary auditing. It does not yet perform a comprehensive OPcache configuration or runtime performance assessment.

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
| OPcache extension detection | `php --ri "Zend OPcache"` | Extension availability |
| OPcache information | Captured command output | Up to 1,200 characters |
| Finding evaluation | `psamt/rules.py` | OPC-001 |

The collected data is stored in the PHP inspection result under:

```python
php["opcache"]["Zend OPcache"]
```

The structure includes:

```python
{
    "available": True,
    "summary": "..."
}
```

The `summary` value contains the captured OPcache information returned by the PHP CLI command.

If the extension is not reported successfully, `available` is set to `False`.

## 4. Current Security Rule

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

**Evidence**

Example finding:

```text
Rule ID: OPC-001
Severity: INFO
Status: NEEDS_REVIEW
Title: OPcache not detected
Evidence: Zend OPcache module was not reported by PHP CLI.
```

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

## 5. Important OPcache Configuration Directives

The following directives are relevant to a more comprehensive OPcache audit.

They are documented here as technical reference points. The current PSAMT implementation does not yet evaluate these directives individually.

| Directive | Purpose |
|---|---|
| `opcache.enable` | Enables OPcache for supported PHP execution environments |
| `opcache.enable_cli` | Controls OPcache usage in PHP CLI |
| `opcache.memory_consumption` | Defines the shared memory allocation for cached scripts |
| `opcache.interned_strings_buffer` | Defines memory allocation for interned strings |
| `opcache.max_accelerated_files` | Defines the maximum number of cached script keys |
| `opcache.validate_timestamps` | Controls whether script timestamps are checked for changes |
| `opcache.revalidate_freq` | Defines the frequency of timestamp validation |
| `opcache.save_comments` | Controls whether documentation comments are retained |
| `opcache.file_cache` | Configures an optional file-based cache |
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

### 6.3 OPcache Memory Allocation

Insufficient shared memory allocation may cause cache restarts or reduce caching effectiveness.

Memory configuration should be reviewed against application size, deployment patterns and observed runtime behaviour.

### 6.4 CLI and Web SAPI Differences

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

Current OPcache finding:

| Rule ID | Finding | Severity | Status |
|---|---|---|---|
| OPC-001 | OPcache not detected | INFO | NEEDS_REVIEW |

The absence of OPC-001 means only that the inspected PHP CLI reported Zend OPcache as available.

It does not prove that:

- OPcache is enabled in PHP-FPM.
- OPcache is enabled for production web requests.
- OPcache configuration is optimal.
- OPcache is operating without runtime issues.

Similarly, OPC-001 does not automatically mean that the application is vulnerable.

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
    "opcache.revalidate_freq"
];

foreach ($keys as $key) {
    echo $key . " = ";
    var_export(ini_get($key));
    echo PHP_EOL;
}
'
```

These commands inspect the PHP CLI environment.

They must not be used as proof of the effective PHP-FPM configuration.

## 10. Current Limitations

The current PSAMT MVP has the following limitations:

1. OPcache detection is performed through PHP CLI.
2. OPcache configuration directives are not individually evaluated by security rules.
3. PHP-FPM OPcache runtime configuration is not independently verified.
4. OPcache shared memory usage and cache statistics are not collected.
5. OPcache performance metrics are not available.
6. The tool does not determine whether the current OPcache settings are appropriate for a specific application.
7. The tool does not modify OPcache configuration or restart PHP services.

Findings should therefore be treated as preliminary audit evidence rather than definitive runtime security conclusions.

## 11. Future Development

Potential improvements include:

- Inspect OPcache configuration directives.
- Distinguish `opcache.enable` from `opcache.enable_cli`.
- Inspect OPcache settings in PHP-FPM configuration.
- Collect runtime OPcache status through a controlled diagnostic mechanism.
- Evaluate memory allocation and cache capacity.
- Detect potentially unsuitable timestamp validation settings.
- Introduce additional rules with evidence-based severity and status classifications.

All future inspections should preserve PSAMT's read-only operating principle.

## 12. References

- [PHP Manual: OPcache](https://www.php.net/manual/en/book.opcache.php)
- [PHP Manual: OPcache Configuration](https://www.php.net/manual/en/opcache.configuration.php)
- [PHP Manual: OPcache Functions](https://www.php.net/manual/en/ref.opcache.php)
- [PHP-FPM Configuration](https://www.php.net/manual/en/install.fpm.configuration.php)
