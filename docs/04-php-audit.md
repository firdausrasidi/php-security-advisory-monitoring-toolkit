# PHP Security Audit

This guide explains how PSAMT inspects PHP installations and evaluates selected PHP security configuration settings.

The objective is to identify PHP-related configuration conditions that may require security review, rather than simply reporting the installed PHP version.

## 1. Overview

PHP is commonly deployed as part of a web application stack. Its security depends on several factors, including:

- PHP version and maintenance status.
- Loaded PHP extensions.
- Configuration settings.
- Error and information disclosure controls.
- File upload restrictions.
- Resource limits.
- Runtime configuration.
- Operating system security updates.

PSAMT performs read-only inspection of available PHP information and applies the security rules implemented in the toolkit.

**Important:** A PHP security audit is not a complete web application security assessment. It does not automatically identify every vulnerability in PHP applications, third-party libraries or server infrastructure.

## 2. PHP CLI Inspection

The initial PSAMT MVP inspects the PHP CLI environment available on the local system.

Before running an audit, identify the PHP executable:

```bash
command -v php
```

Check the PHP version:

```bash
php -v
```

Display PHP configuration information:

```bash
php --ini
```

List loaded PHP extensions:

```bash
php -m
```

Display detailed PHP configuration:

```bash
php -i
```

These commands provide useful baseline information for understanding the inspected PHP environment.

### 2.1 PHP Version

Example:

```text
PHP 8.4.x (cli) (built: ...)
```

The PHP version is important because:

- Older PHP branches may no longer receive security updates.
- Security fixes may be available only in maintained branches.
- Application compatibility may depend on specific PHP versions.
- Operating system vendors may distribute patched builds with version strings that differ from upstream releases.

PSAMT should not determine vulnerability status using the PHP version string alone.

For reliable vulnerability assessment, consider:

1. Upstream PHP security advisories.
2. The Linux distribution's security advisories.
3. Installed package release information.
4. Vendor backported security fixes.

For example, a distribution may backport a security fix without changing the upstream PHP major or minor version.

A version comparison alone may therefore produce a false positive.

## 3. PHP Configuration Inspection

PHP configuration is primarily controlled through `php.ini` and additional configuration files.

Identify the loaded configuration:

```bash
php --ini
```

Example output:

```text
Configuration File (php.ini) Path: /etc
Loaded Configuration File: /etc/php.ini
Scan for additional .ini files in: /etc/php.d
```

The paths above are illustrative. Actual locations depend on the operating system, PHP package and installation method.

### 3.1 Important Configuration Settings

The following settings are commonly relevant to PHP security.

| Directive | Security purpose |
|---|---|
| `expose_php` | Controls whether PHP exposes its presence in HTTP response headers. |
| `display_errors` | Controls whether errors are displayed to users. |
| `display_startup_errors` | Controls whether PHP startup errors are displayed. |
| `log_errors` | Controls whether PHP errors are logged. |
| `error_log` | Defines the PHP error log destination. |
| `allow_url_include` | Controls URL-based file inclusion. |
| `allow_url_fopen` | Controls URL-aware file access. |
| `file_uploads` | Enables or disables HTTP file uploads. |
| `upload_max_filesize` | Defines the maximum size of an uploaded file. |
| `post_max_size` | Defines the maximum size of POST data. |
| `max_execution_time` | Limits script execution time. |
| `memory_limit` | Limits memory available to a PHP script. |

These settings must be evaluated according to the application's requirements and deployment environment.

A setting that is appropriate for one application may not be appropriate for another.

### 3.2 `expose_php`

Example:

```ini
expose_php = Off
```

Purpose:

Prevents PHP from advertising its presence through the standard PHP version response header.

Security consideration:

Disabling this setting reduces unnecessary technology disclosure.

It does not hide all information about the application stack or guarantee that PHP version information cannot be discovered through other methods.

### 3.3 `display_errors`

Recommended production-oriented configuration:

```ini
display_errors = Off
```

Purpose:

Prevents PHP error messages from being displayed directly to application users.

Security consideration:

Detailed error messages may disclose:

- Filesystem paths.
- Database information.
- Application structure.
- Internal function calls.
- Other implementation details.

Development environments may require different settings.

### 3.4 `display_startup_errors`

Recommended production-oriented configuration:

```ini
display_startup_errors = Off
```

Purpose:

Prevents startup errors from being displayed to users.

Security consideration:

Startup errors may reveal PHP configuration paths and other internal information.

### 3.5 `log_errors`

Recommended configuration:

```ini
log_errors = On
```

Purpose:

Enables PHP error logging.

Security consideration:

Disabling error display should not mean that errors are ignored.

Production systems should retain appropriate error logs with suitable permissions, retention policies and access controls.

### 3.6 `allow_url_include`

Recommended configuration:

```ini
allow_url_include = Off
```

Purpose:

Disables URL-aware file inclusion.

Security consideration:

URL-based inclusion can introduce serious risks when applications use untrusted input in file inclusion operations.

This directive is deprecated in current PHP versions. Its presence and effective behaviour should be interpreted according to the installed PHP version.

### 3.7 `allow_url_fopen`

Example:

```ini
allow_url_fopen = On
```

Purpose:

Controls whether PHP file functions can access URL-aware streams.

Security consideration:

Disabling it may reduce certain remote file access capabilities, but applications may legitimately depend on it.

It should not automatically be classified as a vulnerability when enabled.

Review the application's requirements before changing this directive.

## 4. PHP Extensions Audit

PHP extensions provide additional capabilities to the PHP runtime.

List installed and loaded extensions:

```bash
php -m
```

Display extension configuration details:

```bash
php -i | grep -i extension
```

The exact extensions available depend on the PHP installation and operating system packages.

### 4.1 Extension Security Considerations

Review extensions according to:

- Whether the application requires them.
- Whether they are maintained.
- Whether known security advisories affect them.
- Whether they introduce unnecessary attack surface.
- Whether their configuration is appropriate.

Do not classify an extension as vulnerable simply because it is installed.

### 4.2 Common PHP Extensions

| Extension | Purpose |
|---|---|
| `mysqli` | MySQL database access. |
| `pdo_mysql` | PDO driver for MySQL. |
| `pgsql` | PostgreSQL database access. |
| `pdo_pgsql` | PDO driver for PostgreSQL. |
| `curl` | Client URL transfer operations. |
| `openssl` | Cryptographic and TLS functionality. |
| `mbstring` | Multibyte string processing. |
| `xml` | XML processing functionality. |
| `gd` | Image processing. |
| `zip` | ZIP archive operations. |
| `opcache` | PHP bytecode caching. |

The presence of an extension does not prove that the application uses it.

For database-related inspection, refer to:

[Database Driver Audit](07-database-driver-audit.md)

For OPcache inspection, refer to:

[OPcache Audit](06-opcache-audit.md)

## 5. PHP Security Findings

PSAMT uses inspection rules to evaluate selected PHP configuration conditions.

Examples of possible findings include:

| Condition | Potential interpretation |
|---|---|
| `display_errors` enabled | Potential information disclosure risk in production. |
| `display_startup_errors` enabled | Potential disclosure of internal startup information. |
| `log_errors` disabled | Error logging may be unavailable. |
| `expose_php` enabled | Unnecessary PHP technology disclosure. |
| `allow_url_include` enabled | Configuration requires security review. |
| PHP version requires security verification | Installed version may require vendor advisory checks. |

The final severity and status must depend on the actual rule implementation and available evidence.

### 5.1 PASS

A `PASS` result indicates that the inspected condition satisfies the applicable rule.

It does not mean that the entire PHP installation or application is secure.

### 5.2 NEEDS_REVIEW

A `NEEDS_REVIEW` result indicates that additional investigation is necessary.

Possible reasons include:

- Configuration could not be read.
- Effective runtime settings could not be established.
- The setting depends on application requirements.
- Vendor-specific package information is unavailable.
- The inspection evidence is incomplete.

A `NEEDS_REVIEW` result must not automatically be reported as a confirmed vulnerability.

## 6. PHP CLI vs PHP-FPM

One of the most important considerations in PHP security auditing is understanding the difference between PHP CLI and PHP-FPM.

A server may have multiple PHP installations or different configuration files for different SAPIs.

Example:

```text
PHP CLI:
    Version: 8.4
    Configuration: /etc/php.ini

PHP-FPM:
    Version: 8.3
    Configuration: /etc/opt/remi/php83/php.ini
```

The example is illustrative only.

The following commands inspect PHP CLI:

```bash
php -v
php --ini
php -m
```

They do not necessarily reveal the PHP-FPM runtime configuration.

For PHP-FPM inspection, additional checks are required.

Refer to:

[PHP-FPM Audit](05-php-fpm-audit.md)

## 7. Configuration File Locations

PHP configuration paths differ between Linux distributions and installation methods.

Examples include:

| Environment | Possible configuration location |
|---|---|
| AlmaLinux / Rocky Linux | `/etc/php.ini` |
| RHEL-based systems using Remi | `/etc/opt/remi/phpXX/php.ini` |
| Ubuntu / Debian | `/etc/php/X.Y/cli/php.ini` |
| Ubuntu / Debian PHP-FPM | `/etc/php/X.Y/fpm/php.ini` |

These are examples, not guaranteed locations.

Use the following commands to identify the actual configuration:

```bash
php --ini
php -i | grep -i "Loaded Configuration File"
php -i | grep -i "Scan this dir"
```

Do not assume that every Linux distribution follows the same directory structure.

## 8. Recommended PHP Audit Procedure

The following procedure can be used when conducting a basic PHP security review.

### Step 1: Identify PHP executable

```bash
command -v php
```

### Step 2: Identify PHP version

```bash
php -v
```

### Step 3: Identify configuration files

```bash
php --ini
```

### Step 4: Review loaded extensions

```bash
php -m
```

### Step 5: Review selected security settings

```bash
php -i | grep -E \
'expose_php|display_errors|display_startup_errors|log_errors|allow_url_include|allow_url_fopen'
```

Note that this command displays CLI configuration values. It does not establish the effective PHP-FPM settings.

### Step 6: Execute PSAMT scan

```bash
psamt scan
```

### Step 7: Export the results

```bash
psamt scan --output php-audit.json
```

### Step 8: Review findings

Investigate each finding and verify the relevant configuration and runtime environment before deciding on remediation.

## 9. Troubleshooting

### 9.1 PHP Command Not Found

Check whether PHP is installed:

```bash
command -v php
```

If PHP is installed in a non-standard directory, identify the executable path and investigate whether the current PSAMT implementation supports specifying an alternative PHP binary.

### 9.2 Unexpected PHP Version

Check all available PHP executables:

```bash
type -a php
```

Check the selected executable:

```bash
readlink -f "$(command -v php)"
```

On systems with multiple PHP installations, the executable selected by the current `PATH` may not be the same PHP installation used by the web server.

### 9.3 Configuration Changes Are Not Reflected

Check the loaded configuration:

```bash
php --ini
```

For PHP-FPM, identify the relevant FPM configuration separately.

Configuration changes may require restarting or reloading the relevant PHP-FPM service, depending on the setting and deployment.

Do not restart production services without following the organisation's change management procedure.

### 9.4 PHP Extension Not Detected

Check:

```bash
php -m
```

Identify the PHP extension directory:

```bash
php -i | grep -i extension_dir
```

Verify that the extension is installed and enabled for the inspected PHP environment.

An extension loaded by PHP-FPM may not necessarily be loaded by PHP CLI, and vice versa.

## 10. Security Best Practices

The following practices are recommended for production PHP environments:

1. Use a PHP branch that receives security updates.
2. Apply security updates from trusted operating system repositories.
3. Verify vendor security advisories before concluding that a package is vulnerable.
4. Disable unnecessary PHP extensions.
5. Disable error display in production.
6. Enable appropriate error logging.
7. Review PHP configuration regularly.
8. Separate development and production configurations.
9. Restrict access to PHP configuration files.
10. Monitor PHP-related security advisories.
11. Review PHP-FPM configuration separately.
12. Maintain backups and change records before modifying production configuration.

Avoid changing configuration settings without understanding their effect on existing applications.

## 11. Current MVP Limitations

The initial PSAMT MVP has the following limitations:

| Area | Current limitation |
|---|---|
| PHP detection | Primarily inspects the PHP CLI environment. |
| Multiple PHP installations | Does not necessarily discover every PHP installation. |
| PHP-FPM runtime | Does not establish all effective runtime settings of live FPM workers. |
| Configuration analysis | Limited to implemented inspection rules. |
| Extension analysis | Detects available extensions but does not prove application usage. |
| Vulnerability assessment | PHP version information alone is insufficient to confirm vulnerability status. |
| Vendor backports | Distribution-specific security fix verification is not fully implemented. |
| Application security | Does not perform source-code or dependency vulnerability analysis of PHP applications. |

The audit should therefore be treated as a baseline PHP environment inspection, not a complete PHP security certification.

## 12. Related Documentation

- [Installation Guide](01-installation.md)
- [First Security Scan](02-first-scan.md)
- [Dashboard Guide](03-dashboard-guide.md)
- [PHP-FPM Audit](05-php-fpm-audit.md)
- [OPcache Audit](06-opcache-audit.md)
- [Database Driver Audit](07-database-driver-audit.md)
- [CVE Monitoring](08-cve-monitoring.md)
- [Understanding Findings](09-understanding-findings.md)
- [Troubleshooting](10-troubleshooting.md)
- [Security Best Practices](11-security-best-practices.md)

---

**PSAMT — PHP Security Advisory Monitoring Toolkit**

Open-source Linux toolkit for PHP security auditing, configuration inspection and CVE advisory monitoring.
