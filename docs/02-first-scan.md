# First Security Scan

This guide explains how to perform your first security scan using the PHP Security Advisory Monitoring Toolkit (PSAMT).

You will learn how to:

- Run a local security scan.
- Understand the scan results.
- Export scan results to a JSON file.
- Access the web dashboard.
- Identify the limitations of the current scan.

## 1. Prerequisites

Before running your first scan, make sure that:

- PSAMT is installed successfully.
- Python virtual environment is activated.
- Required Python dependencies are installed.
- You have permission to inspect the local system.
- PHP is installed if you want to inspect PHP-related components.

Activate the virtual environment:

```bash
cd /path/to/psamt
source .venv/bin/activate
```

Verify that the PSAMT command is available:

```bash
psamt --help
```

If the command is not found, refer to [Installation Guide](01-installation.md).

## 2. Run Your First Scan

Run the following command:

```bash
psamt scan
```

PSAMT will perform the available local inspection checks.

Depending on the installed components and the current implementation, the scan may collect information such as:

- Operating system information.
- PHP CLI version.
- PHP configuration information.
- Installed PHP extensions.
- PHP-FPM service and configuration information.
- PHP security configuration findings.

The actual checks depend on the inspectors implemented in the installed PSAMT version.

**Important:** The initial MVP is designed for local system inspection. It does not automatically scan every server in your infrastructure.

## 3. Understanding Scan Results

PSAMT evaluates the information collected by its inspectors and applies the available security rules.

Findings may identify configuration issues, missing components or conditions that require further investigation.

A finding should be interpreted in its actual context. A configuration difference does not automatically mean that a system is vulnerable.

For example:

| Observation | Interpretation |
|---|---|
| PHP version detected | PHP installation was identified. |
| PHP extension detected | The extension is available in the inspected PHP environment. |
| PHP-FPM service detected | The service was identified by the inspection process. |
| Security configuration issue | A configuration condition requires attention. |
| Information unavailable | PSAMT could not obtain the required information. |

### 3.1 PHP CLI and PHP-FPM

One important consideration is the difference between PHP CLI and PHP-FPM.

Run these commands manually to inspect the PHP CLI environment:

```bash
php -v
php --ini
php -m
```

These commands report information about the PHP CLI executable.

They do not necessarily represent the PHP version, extensions or configuration used by a web application.

For example, a server may have multiple PHP installations:

```text
PHP CLI       : PHP 8.4
PHP-FPM       : PHP 8.3
Apache module : Not installed
```

The example above is illustrative only.

PSAMT's initial implementation inspects PHP CLI information and performs separate PHP-FPM service/configuration checks. It does not prove that the live PHP-FPM runtime has exactly the same configuration as the CLI environment.

For more information, refer to:

- [PHP Audit](04-php-audit.md)
- [PHP-FPM Audit](05-php-fpm-audit.md)

## 4. Export Scan Results

You can save scan results as a JSON file.

Run:

```bash
psamt scan --output scan.json
```

The output file will be created in the current working directory, subject to the permissions of the user running PSAMT.

Check whether the file exists:

```bash
ls -lh scan.json
```

Inspect the JSON content:

```bash
python -m json.tool scan.json
```

JSON output is useful for:

- Keeping a record of scan results.
- Comparing results between scans.
- Sharing findings for further analysis.
- Integrating with other reporting or automation tools.

Treat exported scan files as potentially sensitive. They may contain system details, software versions, file paths and configuration-related information.

Do not publish scan results containing sensitive infrastructure information in a public repository.

## 5. Access the Web Dashboard

PSAMT includes a local web dashboard for viewing scan information.

Start the dashboard:

```bash
psamt serve
```

Open the following address in your browser:

```text
http://127.0.0.1:8000
```

The dashboard allows you to view the information provided by the current MVP implementation.

**Security note:** Keep the dashboard bound to the local loopback interface unless you have implemented and configured appropriate authentication, TLS, network restrictions and other security controls.

Do not expose an unauthenticated dashboard to a public or untrusted network.

To stop the dashboard, press:

```text
Ctrl + C
```

## 6. Run a Second Scan

After reviewing the first scan, you can run another scan:

```bash
psamt scan
```

You can also export the next scan:

```bash
psamt scan --output scan-second.json
```

When comparing scan results, consider:

- Whether the PHP version has changed.
- Whether PHP extensions have been added or removed.
- Whether configuration findings have changed.
- Whether the operating system or installed packages have been updated.
- Whether the scan was executed with the same permissions and environment.

A meaningful comparison requires consistent scan conditions.

Do not assume that two scans are directly comparable if they were executed under different PHP environments or with different inspection permissions.

## 7. Recommended First-Scan Checklist

Use this checklist after completing your first scan.

- [ ] PSAMT command executes successfully.
- [ ] Operating system information is collected.
- [ ] PHP CLI version is detected, if PHP is installed.
- [ ] PHP configuration information is inspected.
- [ ] Available PHP extensions are identified.
- [ ] PHP-FPM checks are performed where applicable.
- [ ] Scan results are reviewed.
- [ ] JSON export is generated successfully.
- [ ] Dashboard is accessible locally.
- [ ] Sensitive scan information is stored securely.

Some checks may not apply to every Linux server. An unavailable component should not automatically be interpreted as a security vulnerability.

## 8. Troubleshooting

### 8.1 `psamt: command not found`

Possible causes:

- The virtual environment is not activated.
- PSAMT has not been installed.
- The command is not available in the active Python environment.

Try:

```bash
source .venv/bin/activate
python -m pip install -e .
psamt --help
```

### 8.2 PHP is not detected

Check whether PHP is installed:

```bash
command -v php
php -v
```

If PHP is not installed, PSAMT cannot inspect the PHP CLI environment.

This does not necessarily mean the server has no PHP runtime. PHP may be installed in another location or used through a separate runtime configuration.

### 8.3 Permission denied

Some system information and configuration files may require elevated privileges to inspect.

Check file permissions:

```bash
ls -l /path/to/configuration/file
```

Run PSAMT with the minimum permissions required for the intended inspection.

Avoid running the entire application as root unless there is a specific and justified requirement.

### 8.4 Dashboard cannot be accessed

Check whether the dashboard process is running and whether the expected port is available.

```bash
ss -ltnp | grep 8000
```

Then try opening:

```text
http://127.0.0.1:8000
```

If the port is already in use, investigate the process using it before changing the application configuration.

### 8.5 Scan results are incomplete

Possible reasons include:

- Insufficient file permissions.
- Missing system utilities.
- PHP is not installed.
- PHP-FPM is not installed or is not running.
- Configuration files are stored in non-standard locations.
- The current inspector does not support the detected environment.

Record the missing information and investigate it before treating the scan as a complete security assessment.

## 9. Current MVP Limitations

The initial PSAMT MVP has the following limitations:

| Area | Current limitation |
|---|---|
| Scan scope | Local host inspection only. |
| PHP runtime | PHP CLI inspection is available; live PHP-FPM runtime verification is not established. |
| PHP-FPM | Service and configuration inspection only. |
| Database | Database driver checks should not be interpreted as proof of database connectivity. |
| CVE matching | Keyword-based advisory lookup may produce potential matches, not confirmed vulnerabilities. |
| Linux vendor backports | Vendor-specific package fix verification is not fully implemented. |
| Remote scanning | Remote agent registration and centralized scanning are not implemented. |
| Automated remediation | PSAMT does not automatically modify system configuration or install updates. |

Always verify findings against the relevant operating system vendor security advisories and official PHP security information.

For more information about advisory monitoring, refer to [CVE Monitoring](08-cve-monitoring.md).

## 10. Next Steps

After completing your first scan, continue with these guides:

- [Dashboard Guide](03-dashboard-guide.md)
- [PHP Audit](04-php-audit.md)
- [PHP-FPM Audit](05-php-fpm-audit.md)
- [OPcache Audit](06-opcache-audit.md)
- [Database Driver Audit](07-database-driver-audit.md)
- [CVE Monitoring](08-cve-monitoring.md)
- [Understanding Findings](09-understanding-findings.md)

---

**PSAMT — PHP Security Advisory Monitoring Toolkit**

Open-source Linux toolkit for PHP security auditing, configuration inspection and CVE advisory monitoring.
