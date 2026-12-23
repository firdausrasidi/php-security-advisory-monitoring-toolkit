# PHP-FPM Security Audit

## 1. Overview

PHP-FPM (FastCGI Process Manager) is an alternative PHP FastCGI implementation designed to manage PHP processes efficiently.

It is commonly used with web servers such as Apache HTTP Server and Nginx.

PHP-FPM introduces several security considerations, including:

- Service availability and configuration.
- FastCGI listener exposure.
- Pool process identities.
- Configuration file permissions.
- Configuration directory permissions.
- Logging and error handling.
- Request execution limits.
- Environment variable handling.

PSAMT inspects PHP-FPM service information and configuration files to identify security-relevant settings and potential configuration risks.

The inspection is read-only. PSAMT does not modify PHP-FPM configuration files, service settings, ownership or filesystem permissions.

## 2. Audit Scope

The PHP-FPM audit currently covers the following areas:

| Audit Area | Description |
|---|---|
| Service discovery | Identifies PHP-FPM systemd service units. |
| Service status | Retrieves the active state of discovered services. |
| Service identity | Inspects selected systemd execution identity properties. |
| Configuration discovery | Searches standard PHP-FPM configuration locations and explicit service configuration paths. |
| Configuration parsing | Reads PHP-FPM configuration files and recursively processes supported include directives. |
| Listener configuration | Inspects FastCGI listener settings. |
| Pool configuration | Collects selected pool-level security and operational settings. |
| File permissions | Inspects PHP-FPM configuration file permissions. |
| Directory permissions | Inspects the immediate parent directory of each configuration file. |
| Finding evaluation | Generates security findings based on collected configuration evidence. |

### Current Limitations

The current implementation does not:

- Guarantee discovery of every PHP-FPM process or non-systemd service.
- Prove the effective configuration currently loaded by a running PHP-FPM process.
- Validate configuration using the PHP-FPM binary.
- Inspect every live worker process and its actual credentials.
- Verify FastCGI network reachability.
- Fully evaluate Unix socket permissions and web server access.
- Calculate effective pool settings across all configuration overrides.
- Determine whether a group-writable file can actually be modified by an untrusted user.
- Inspect every ancestor directory for permission risks.

Findings should therefore be interpreted as configuration evidence requiring appropriate review, rather than automatic proof of an exploitable vulnerability.

## 3. PHP-FPM Service Discovery

PSAMT uses systemd to discover PHP-FPM service units.

It identifies common service naming patterns, including:

- `php-fpm.service`
- `php8.4-fpm.service`
- `php8.4-php-fpm.service`

The exact service name depends on the Linux distribution and PHP package source.

For each discovered service, PSAMT attempts to retrieve:

- Service name.
- Active state.
- Execution command (`ExecStart`).
- Configured systemd user.
- Configured systemd group.
- Supplementary groups.
- Dynamic user configuration.

### Manual Verification

List PHP-FPM service units:

```bash
systemctl list-unit-files --type=service | grep -E 'php.*fpm'
```

Check a service status:

```bash
systemctl status php-fpm
```

Inspect service properties:

```bash
systemctl show php-fpm \
  --property=ActiveState \
  --property=ExecStart \
  --property=User \
  --property=Group \
  --property=SupplementaryGroups \
  --property=DynamicUser
```

Replace `php-fpm` with the actual service name on the target server.

### Important Distinction

Systemd service identity properties are configuration evidence. They do not independently prove the credentials of every running PHP-FPM process.

An empty `User` or `Group` property should not automatically be interpreted as an error. Systemd defaults and service-specific configuration must be considered.

## 4. PHP-FPM Configuration Discovery

PHP-FPM configuration paths vary by distribution and installation method.

PSAMT searches known configuration locations, including:

```text
/etc/php-fpm.conf
/etc/php/*/fpm/php-fpm.conf
/etc/opt/remi/php*/php-fpm.conf
```

It also attempts to extract an explicitly configured file path from the discovered service's `ExecStart` command.

Supported command-line configuration options include:

```bash
--fpm-config /path/to/php-fpm.conf
```

```bash
--fpm-config=/path/to/php-fpm.conf
```

```bash
-y /path/to/php-fpm.conf
```

Only existing configuration files are included in the discovered configuration list.

### Common Configuration Locations

| Distribution / Installation | Common Location |
|---|---|
| AlmaLinux / Rocky Linux / RHEL | `/etc/php-fpm.conf` |
| Remi PHP packages | `/etc/opt/remi/phpXX/php-fpm.conf` |
| Debian / Ubuntu | `/etc/php/<version>/fpm/php-fpm.conf` |

These are common locations, not guaranteed paths for every installation.

## 5. Configuration File Parsing

PHP-FPM supports configuration files that include additional files.

For example:

```ini
include=/etc/php-fpm.d/*.conf
```

PSAMT recursively inspects supported include directives.

The parser collects:

- Configuration file paths.
- Configuration sections.
- Selected configuration keys.
- Configuration values.
- Include relationships.
- Included file paths.
- File metadata.
- Include processing errors.

### Include Processing

PSAMT supports:

- Absolute include paths.
- Relative include paths.
- Wildcard include patterns.
- Inline comments outside quoted values.
- Recursive include processing.

The implementation also applies safety limits:

| Limit | Value |
|---|---:|
| Maximum include depth | 10 |
| Maximum configuration files | 200 |

These limits help prevent excessive recursive processing.

### Important Limitation

The PSAMT parser is not a complete PHP-FPM configuration interpreter.

It collects configuration evidence but does not calculate the final effective configuration after all possible overrides and PHP-FPM parsing rules.

A setting found in a configuration file does not necessarily represent the value currently used by the running service.

## 6. Important PHP-FPM Security Settings

PSAMT collects selected PHP-FPM settings for security review.

### 6.1 Listener Configuration

Example:

```ini
listen = 127.0.0.1:9000
```

A TCP listener bound to a wildcard address may expose the FastCGI service beyond the intended local interface.

Example:

```ini
listen = 0.0.0.0:9000
```

Review:

- Whether external systems can reach the listener.
- Whether firewall restrictions are configured.
- Whether the web server and PHP-FPM are intended to communicate over TCP.
- Whether a Unix socket would be more appropriate.

A wildcard listener does not automatically prove external accessibility. Network interfaces, firewall rules and other network controls must also be considered.

### 6.2 Unix Socket Configuration

Example:

```ini
listen = /run/php-fpm/www.sock
listen.owner = apache
listen.group = apache
listen.mode = 0660
```

When Unix sockets are used, review:

- Socket ownership.
- Socket group.
- Socket permissions.
- Web server access.
- PHP-FPM service identity.
- Parent directory permissions.

The web server must have appropriate access to the socket.

PSAMT's current FPM-005 rule does not perform a complete live socket permission assessment.

### 6.3 Pool Process Identity

Example:

```ini
user = apache
group = apache
```

PHP-FPM pool workers execute using the configured pool identity, subject to the service and operating system environment.

Review whether the pool identity:

- Has only the permissions required by the application.
- Avoids unnecessary administrative privileges.
- Has appropriate access to application files.
- Is separated from unrelated application workloads where appropriate.

Do not confuse the pool worker identity with the PHP-FPM master process identity.

### 6.4 Process Manager Settings

Example:

```ini
pm = dynamic
pm.max_children = 50
pm.start_servers = 5
pm.min_spare_servers = 5
pm.max_spare_servers = 35
pm.max_requests = 500
```

These settings control PHP-FPM worker process management.

Review:

- Whether `pm.max_children` is appropriate for available memory.
- Whether spare server settings are consistent with the selected process manager.
- Whether `pm.max_requests` is suitable for the application workload.

Incorrect values may cause resource exhaustion or poor performance.

These settings require workload-specific assessment. They should not be treated as universal security thresholds.

### 6.5 Request Timeouts

Example:

```ini
request_terminate_timeout = 120s
request_slowlog_timeout = 10s
```

Review whether request execution limits are appropriate for the application.

Excessively long-running requests may consume worker resources and affect service availability.

### 6.6 Environment Variables

Example:

```ini
clear_env = yes
```

Review the handling of environment variables passed to PHP-FPM workers.

Clearing the environment by default can reduce unintended exposure of environment variables.

Applications that require specific environment variables should explicitly configure the required values.

### 6.7 Logging

Example:

```ini
catch_workers_output = yes
access.log = /var/log/php-fpm/$pool.access.log
slowlog = /var/log/php-fpm/$pool.slow.log
```

Review:

- Whether worker output is captured appropriately.
- Whether access logging is required.
- Whether slow request logging is configured.
- Whether log files are protected against unauthorized access.
- Whether log rotation and retention are configured.

Logging configuration should be considered alongside the actual PHP-FPM and operating system logging setup.

## 7. Configuration File and Directory Permissions

PHP-FPM configuration files should not be writable by untrusted local users.

Example of a potentially unsafe configuration file permission:

```bash
-rw-rw-rw-  root root  php-fpm.conf
```

Example of a potentially unsafe configuration directory permission:

```bash
drwxrwxrwx  root root  php-fpm.d
```

PSAMT inspects filesystem permission metadata for discovered configuration files and their immediate parent directories.

### FPM-005: World-Writable Configuration Permissions

FPM-005 identifies:

1. PHP-FPM configuration files with world-writable permissions.
2. Immediate parent directories with world-writable permissions.

The rule uses the `NEEDS_REVIEW` status because the permission finding requires contextual assessment.

A world-writable configuration file may allow local users to modify PHP-FPM configuration content.

A world-writable configuration directory may allow local users to create or manipulate configuration files, depending on the include configuration and other filesystem controls.

### Permission Examples

| Permission | Interpretation |
|---|---|
| `0644` | Owner can write; group and others can read. |
| `0640` | Owner can write; group can read. |
| `0600` | Owner-only read and write. |
| `0666` | Everyone can read and write. |
| `0777` | Everyone can read, write and access the directory. |
| `1777` | World-writable directory with sticky bit. |

The sticky bit restricts certain file deletion and rename operations. It does not prevent users from creating files in a world-writable directory.

### Important Permission Assessment Notes

PSAMT currently focuses on the world-write permission bit.

It does not yet determine whether:

- A specific group can modify a configuration file.
- A user belongs to a relevant group.
- A service process can access a configuration file through all parent directories.
- A symlink changes the effective filesystem target.
- SELinux or another mandatory access control mechanism restricts access.

Filesystem permission metadata and access control mechanisms should be reviewed together.

### Manual Verification

Inspect configuration file permissions:

```bash
stat -c '%A %a %U:%G %n' /etc/php-fpm.conf
```

Inspect the configuration directory:

```bash
stat -c '%A %a %U:%G %n' /etc/php-fpm.d
```

Inspect parent directory permissions:

```bash
namei -l /etc/php-fpm.d/www.conf
```

These commands are examples. Use the actual configuration paths discovered on the target server.

### FPM-006: PHP-FPM Pool Configured to Run as Root

**Severity:** HIGH  
**Status:** NEEDS_REVIEW

**Description**

This check identifies PHP-FPM pool configurations that explicitly specify the `root` account or numeric user ID `0`.

PHP-FPM pools normally run worker processes under a dedicated, unprivileged Unix account. Running application workers as root can expose the host system to greater impact if an application or one of its dependencies is compromised.

The PHP-FPM `user` directive accepts either a username or a numeric user ID. Therefore, both `user = root` and `user = 0` are considered potential root configurations.

**Detection logic**

PSAMT examines the parsed PHP-FPM pool settings and reports a finding when:

- The setting key is `user`.
- The setting belongs to a named pool section.
- The configured value is `root`, `0`, or another numeric representation of zero.

Examples:

```ini
[www]
user = root
group = root
```

```ini
[application]
user = 0
group = www-data
```

The check does not treat `group = root` alone as a root-user finding.

**Why manual review is required**

A configuration finding does not prove that the pool is currently running with root privileges.

PHP-FPM behaviour depends on the master process execution identity and startup options. In particular:

- The pool `user` and `group` directives control worker process identity when the master process runs as root.
- When PHP-FPM is not running as root, pool `user` and `group` directives are ignored.
- PHP-FPM requires the `--allow-to-run-as-root` startup option to permit a pool to run as root.

The actual service command and runtime process identity must therefore be verified before determining whether the configuration represents an active security exposure.

**Recommended action**

1. Review the affected pool configuration.
2. Verify the PHP-FPM service startup command and check whether `--allow-to-run-as-root` is present.
3. Verify the master and worker process identities.
4. Configure each application pool to use a dedicated, unprivileged Unix account.
5. Grant the account only the filesystem and application permissions it requires.

**PSAMT limitation**

The current implementation detects explicit `root` and numeric UID `0` values in pool configuration settings. It does not resolve arbitrary usernames against the system account database to identify other accounts that may have UID `0`.

The finding is therefore reported as `NEEDS_REVIEW`, not as a confirmed runtime vulnerability.

## 8. Understanding PSAMT Findings

PHP-FPM findings should be interpreted based on the evidence collected.

| Rule ID | Finding | Recommended Interpretation |
|---|---|---|
| FPM-000 | PHP-FPM service not detected | Review whether PHP-FPM is installed or whether another PHP execution model is used. |
| FPM-001 | PHP-FPM service inactive | Review service requirements and expected operational state. |
| FPM-002 | Wildcard listener | Review network exposure and access restrictions. |
| FPM-003 | Configuration read error | Review file availability and scanner access. |
| FPM-004 | Include configuration requires review | Review include paths and include processing errors. |
| FPM-005 | World-writable configuration permissions | Review file and directory ownership and permissions. |
| FPM-006 | PHP-FPM pool configured to run as root (HIGH, NEEDS_REVIEW) | Review the pool user and service runtime identity. |

### Finding Status

PSAMT uses `NEEDS_REVIEW` for findings that require additional evidence or administrator assessment.

A finding with this status does not automatically mean the server is compromised or vulnerable.

For example:

- An inactive PHP-FPM service may be intentional.
- A wildcard listener may be restricted by firewall rules.
- A configuration file may be unreadable because PSAMT lacks sufficient privileges.
- A world-writable directory may have additional access controls that require separate verification.

Always review the evidence and recommendation before deciding on remediation.

## 9. Recommended Manual Audit Procedure

The following commands can help administrators manually review PHP-FPM configuration.

### Step 1: Discover Services

```bash
systemctl list-unit-files --type=service | grep -E 'php.*fpm'
```

### Step 2: Inspect Service Status

```bash
systemctl status php-fpm
```

### Step 3: Inspect Service Execution Configuration

```bash
systemctl show php-fpm \
  --property=ActiveState \
  --property=ExecStart \
  --property=User \
  --property=Group
```

### Step 4: Locate Configuration Files

```bash
find /etc -type f \
  \( -name 'php-fpm.conf' -o -name '*.conf' \) \
  2>/dev/null
```

This broad search may return unrelated configuration files. Review the actual PHP-FPM include paths before treating a file as part of the active configuration.

### Step 5: Review Listener Settings

```bash
grep -RniE '^[[:space:]]*listen[[:space:]]*=' \
  /etc/php-fpm.conf /etc/php-fpm.d 2>/dev/null
```

### Step 6: Review Pool Identity

```bash
grep -RniE '^[[:space:]]*(user|group)[[:space:]]*=' \
  /etc/php-fpm.conf /etc/php-fpm.d 2>/dev/null
```

### Step 7: Review Permissions

```bash
find /etc -type f -name '*.conf' \
  -perm -0002 -print 2>/dev/null
```

This is a broad filesystem check, not a PHP-FPM-specific configuration inventory.

### Step 8: Validate Configuration

Where supported by the installed PHP-FPM binary, administrators can validate configuration using:

```bash
php-fpm -tt
```

For versioned or Remi installations, use the appropriate binary path.

For example:

```bash
/opt/remi/php84/root/usr/sbin/php-fpm -tt
```

The exact path depends on the installation.

PSAMT does not currently execute this validation automatically.

Only run validation using the intended PHP-FPM binary and configuration. Confirm the applicable command options for the installed version before using an alternative configuration file.

## 10. Recommended Security Practices

The following practices are recommended for PHP-FPM deployments:

1. Bind TCP listeners only to interfaces required by the application.
2. Restrict FastCGI access using appropriate network controls.
3. Prefer Unix sockets where suitable for the deployment architecture.
4. Assign dedicated, least-privileged pool users.
5. Restrict write access to PHP-FPM configuration files.
6. Restrict write access to configuration directories.
7. Review all included configuration files.
8. Configure appropriate request execution limits.
9. Enable suitable error, access and slow request logging.
10. Protect log files and apply appropriate retention policies.
11. Review PHP-FPM service privileges.
12. Reassess configuration after PHP package upgrades or service changes.

These recommendations should be adapted to the operating system, web server, application architecture and operational requirements.

## 11. Running the PSAMT Audit

Run a local scan:

```bash
psamt scan
```

Export the scan result:

```bash
psamt scan --output scan.json
```

Start the dashboard:

```bash
psamt serve
```

Open the dashboard locally:

```text
http://127.0.0.1:8000
```

Review PHP-FPM findings alongside PHP runtime and other system audit results.

### Execution Environment

PHP-FPM inspection relies on Linux system information and filesystem access.

For meaningful service discovery, execute PSAMT in the target Linux environment where the PHP-FPM systemd units and configuration files are present.

Running PSAMT inside a separate container or WSL environment does not automatically expose the host's systemd services, configuration files or process information.

## 12. Future Improvements

Potential improvements to PHP-FPM auditing include:

- Effective configuration validation using the installed PHP-FPM binary.
- More complete service-to-configuration mapping.
- Inspection of live PHP-FPM process identities.
- Unix socket ownership and permission assessment.
- Network exposure verification.
- Group-writable permission analysis.
- Full parent directory permission assessment.
- SELinux context inspection.
- Additional security rules for pool configuration.
- Detection of configuration drift between scans.

These are potential future enhancements and should not be interpreted as implemented PSAMT features.

## 13. Summary

PSAMT provides read-only PHP-FPM service discovery, configuration inspection and initial filesystem permission auditing.

Its purpose is to help administrators identify configuration conditions that deserve attention and provide evidence for further security assessment.

PSAMT complements, rather than replaces, operating system security tools, PHP-FPM configuration validation, network security controls and manual security reviews.
