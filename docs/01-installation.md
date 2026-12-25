# Installation Guide

This guide explains how to install and run the **PHP Security Advisory Monitoring Toolkit (PSAMT)** on a Linux system.

PSAMT is an open-source toolkit designed to inspect PHP environments, review security-related configurations, and assist with PHP security advisory monitoring.

> **Project Status:** PSAMT is currently in its MVP development stage. Some features are experimental, and operating-system compatibility may vary depending on the Linux distribution, PHP installation method, and system configuration.

---

## 1. System Requirements

Before installing PSAMT, make sure your system meets the following requirements.

### 1.1 Software Requirements

| Component | Requirement |
|---|---|
| Operating System | Linux |
| Python | 3.12 or later |
| Git | Recommended |
| PHP | Required for PHP environment inspection |
| Internet Connection | Required for online advisory lookups |
| SQLite | Used for local scan result storage |

Python is required to run the PSAMT application. PHP does not need to be installed on the same machine if you only intend to explore the application, but PHP inspection features require an accessible PHP environment.

### 1.2 Target Linux Distributions

The initial target platforms include:

| Distribution | Target Version |
|---|---|
| AlmaLinux | 9.x |
| Rocky Linux | 9.x |
| Red Hat Enterprise Linux (RHEL) | 9.x |
| Ubuntu | 22.04 / 24.04 |
| Debian | 12 / 13 |

These are target platforms, not a guarantee that every distribution and release has been fully tested.

---

## 2. Verify Python Installation

Check whether Python 3 is installed:

```bash
python3 --version
```

Expected version:

```text
Python 3.12.x
```

If Python is not installed, use your Linux distribution's supported package manager to install a compatible Python version.

For example, on Ubuntu or Debian:

```bash
sudo apt update
sudo apt install python3 python3-venv python3-pip git
```

On AlmaLinux, Rocky Linux, or RHEL:

```bash
sudo dnf install python3 python3-pip git
```

Check the installed version again:

```bash
python3 --version
```

If the distribution's default Python version is older than 3.12, install a supported Python version using an approved package source or environment manager.

Do not replace the operating system's system-managed Python installation without understanding the potential impact on system utilities.

---

## 3. Verify PHP Installation

PHP is required if you want PSAMT to inspect the PHP environment.

Check whether PHP is available:

```bash
php -v
```

Check the PHP executable location:

```bash
command -v php
```

Check the loaded PHP configuration:

```bash
php --ini
```

Check installed PHP extensions:

```bash
php -m
```

Example output:

```text
PHP 8.4.x (cli)
Zend Engine v4.4.x
```

The actual output depends on your PHP installation.

> **Important:** The PHP executable used by the terminal is normally the PHP CLI runtime. A web application may use PHP-FPM or an Apache PHP module with a different PHP version, configuration file, and extension set.

See the following guides for more information:

- [PHP Runtime Audit](04-php-audit.md)
- [PHP-FPM Audit](05-php-fpm-audit.md)

---

## 4. Download PSAMT

Clone the PSAMT repository from GitHub.

Replace `OWNER` with the GitHub username or organization that owns the repository.

```bash
git clone https://github.com/firdausrasidi/php-security-advisory-monitoring-toolkit.git
```

Change to the project directory:

```bash
cd php-security-advisory-monitoring-toolkit
```

Check the project files:

```bash
ls -la
```

The project should contain files and directories similar to:

```text
psamt-mvp/
├── README.md
├── LICENSE
├── pyproject.toml
├── requirements-dev.txt
├── psamt/
│   ├── __init__.py
│   ├── cli.py
│   ├── db.py
│   ├── scanner.py
│   ├── rules.py
│   ├── advisories.py
│   ├── web.py
│   ├── inspectors/
│   └── templates/
└── tests/
```

The exact structure may change between releases.

---

## 5. Create a Python Virtual Environment

It is recommended to install PSAMT inside a Python virtual environment.

A virtual environment keeps PSAMT dependencies separate from system-wide Python packages.

From the project directory, execute:

```bash
python3 -m venv .venv
```

Activate the virtual environment:

```bash
source .venv/bin/activate
```

After activation, your terminal prompt may display:

```text
(.venv)
```

You can verify the Python executable being used:

```bash
which python
```

The path should point to the project's `.venv` directory.

---

## 6. Install PSAMT Dependencies

Upgrade pip:

```bash
python -m pip install --upgrade pip
```

Install PSAMT:

```bash
pip install -e .
```

The `-e` option installs the project in editable mode. This is useful during development because changes to the source code can be tested without reinstalling the package after every modification.

Wait for the installation to complete.

If installation fails, review the error message and confirm that your Python version satisfies the requirements in `pyproject.toml`.

---

## 7. Verify PSAMT Installation

After installation, execute:

```bash
psamt --help
```

The command should display the available PSAMT commands.

You can also inspect the available command options:

```bash
psamt scan --help
```

If the terminal reports:

```text
psamt: command not found
```

Check the following:

1. Make sure the Python virtual environment is activated.
2. Confirm that `pip install -e .` completed successfully.
3. Check that the executable exists inside `.venv/bin/`.

For example:

```bash
ls -l .venv/bin/psamt
```

---

## 8. Run Your First Scan

Once PSAMT has been installed, you can run your first scan.

```bash
psamt scan
```

PSAMT will inspect the local environment using the checks available in the installed release.

To save the scan report as a JSON file:

```bash
psamt scan --output scan.json
```

The generated report may contain information about the host and installed software.

Treat scan reports as potentially sensitive information.

For a detailed walkthrough, see:

[Running Your First Scan](02-first-scan.md)

---

## 9. Start the Web Dashboard

PSAMT includes a web dashboard powered by FastAPI.

Start the dashboard:

```bash
psamt serve
```

Open your web browser and navigate to:

```text
http://127.0.0.1:8000
```

The dashboard is intended for local access during the MVP stage.

> **Security Warning:** Do not expose the dashboard directly to the internet or an untrusted network. The MVP should not be treated as a hardened, multi-user security management platform.

For dashboard usage instructions, see:

[Dashboard Guide](03-dashboard-guide.md)

---

## 10. Deactivate the Virtual Environment

When you have finished using PSAMT, you can deactivate the Python virtual environment:

```bash
deactivate
```

To use PSAMT again, navigate to the project directory and activate the environment:

```bash
cd /path/to/php-security-advisory-monitoring-toolkit

source .venv/bin/activate
```

---

## 11. Troubleshooting

### Python version is not supported

Check the installed version:

```bash
python3 --version
```

Install Python 3.12 or later using a supported method for your distribution.

### PSAMT command is not found

Activate the virtual environment:

```bash
source .venv/bin/activate
```

Then reinstall:

```bash
pip install -e .
```

### PHP executable is not found

Check:

```bash
command -v php
```

If PHP is installed in a custom location, the current MVP may not discover it automatically.

### Permission denied

Some system configuration files may not be readable by the current user.

Do not automatically run PSAMT as root to bypass permission errors. Prefer granting only the necessary read permissions in accordance with your system's security policy.

### Dashboard cannot start

Check the terminal output for application errors.

You can also check whether port 8000 is already in use:

```bash
ss -ltnp | grep ':8000'
```

See [Troubleshooting Guide](10-troubleshooting.md) for additional information.

---

## 12. Security Considerations

Before using PSAMT on a production server, consider the following:

- Run PSAMT with the least privileges necessary.
- Do not expose the dashboard to untrusted networks.
- Protect generated scan reports and SQLite database files.
- Do not publish production scan results without sanitising sensitive information.
- Review findings before making configuration changes.
- Keep Python dependencies updated.
- Do not treat PSAMT as a replacement for a complete security assessment.

PSAMT is designed as a read-only inspection tool. It does not automatically modify PHP configurations, restart services, install patches, or remediate security findings.

For more information, see:

[Security Best Practices](11-security-best-practices.md)

---

## 13. Next Steps

After successfully installing PSAMT, continue with the following guides:

1. [Running Your First Scan](02-first-scan.md)
2. [Dashboard Guide](03-dashboard-guide.md)
3. [PHP Runtime Audit](04-php-audit.md)
4. [PHP-FPM Audit](05-php-fpm-audit.md)
5. [OPcache Audit](06-opcache-audit.md)
6. [Database Driver Audit](07-database-driver-audit.md)
7. [CVE Monitoring](08-cve-monitoring.md)
8. [Understanding Security Findings](09-understanding-findings.md)

For questions, bug reports, or feature requests, visit the PSAMT GitHub repository and open an issue.

---

**Project:** PHP Security Advisory Monitoring Toolkit (PSAMT)  
**Documentation:** Installation Guide  
**Status:** MVP / Under Active Development
