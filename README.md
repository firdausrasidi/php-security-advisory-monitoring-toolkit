# PSAMT — PHP Security Advisory Monitoring Toolkit

PSAMT is a read-only local Linux inspection tool for reviewing PHP security configuration and producing a local web dashboard, saved scan history, and optional NVD advisory candidates.

It is an MVP: findings are conservative configuration evidence for review, not proof of compromise or confirmed vulnerability. PSAMT does not modify configuration, restart services, install extensions, read database credentials, or perform remediation.

## 1. Project Overview

PSAMT inspects a local Linux environment using the PHP CLI, systemd/configuration files, and optional NVD keyword lookup, then evaluates conservative rules and stores scan snapshots in local SQLite.

Major audit areas:

- PHP CLI runtime and selected configuration directives.
- PHP-FPM service and configuration evidence.
- Zend OPcache configuration and preload/file-cache metadata.
- MySQL/MariaDB and PostgreSQL PHP driver availability, including PDO driver enumeration.
- Optional CVE monitoring via NVD keyword search as **unverified candidates**.

The project is intended for local use. Keep the dashboard bound to loopback unless you add and verify appropriate security controls.

## 2. Key Features

- System information: Linux distribution metadata from `/etc/os-release`, hostname, kernel, architecture, and platform.
- PHP CLI audit: version, SAPI, ini paths, extensions, selected security directives, OPcache data, and database/PDO driver evidence.
- PHP-FPM audit: systemd service discovery/status, `ExecStart` path extraction, service identity properties, recursive config/include parsing, and file/directory permission metadata.
- OPcache audit: extension/configuration inspection, file cache metadata, preload script metadata, and rules `OPC-001` through `OPC-010`.
- Database driver audit: `mysqli`, `pdo_mysql`, `pgsql`, `pdo_pgsql`, and `PDO::getAvailableDrivers()` evidence with rules `DB-001` and `DB-002`.
- Local JSON scan output and SQLite scan history.
- FastAPI/Jinja2 local dashboard.
- Optional NVD CVE API v2 keyword discovery via CLI and API, labelled `POTENTIAL_MATCH`.

See the detailed guides under [`docs/`](docs/) for rule-by-rule explanations and limitations.

## 3. How PSAMT Works

`psamt scan` runs read-only inspectors in sequence:

1. **System inspector** reads host/platform information and `/etc/os-release`.
2. **PHP inspector** invokes the PHP CLI in `PATH` with read-only commands (`-v`, `--ini`, `-i`, `-m`, `-r`, `--ri`).
3. **PHP-FPM inspector** discovers systemd services and parses configuration files/includes and filesystem metadata.
4. **Rules engine** evaluates the collected evidence and emits findings with severity, evidence, recommendation, and status.
5. **Persistence** stores the scan payload in local SQLite unless disabled by an internal caller.

The default database path is `~/.local/share/psamt/psamt.db`. Set `PSAMT_DB` to a writable path before running if a different location is required.

CLI inspection does not prove effective PHP-FPM or Apache mod_php runtime configuration. See [`docs/02-first-scan.md`](docs/02-first-scan.md), [`docs/04-php-audit.md`](docs/04-php-audit.md), and [`docs/05-php-fpm-audit.md`](docs/05-php-fpm-audit.md).

## 4. System Requirements

| Component | Requirement |
|---|---|
| Operating System | Linux; target distribution notes are in [`docs/01-installation.md`](docs/01-installation.md) |
| Python | **3.12 or newer**; Python 3.9.x is not supported |
| Git | Needed to clone the repository |
| PHP CLI | Recommended/required for PHP CLI and database-driver inspection; PSAMT can still install without it, but PHP checks will report missing evidence |
| systemd | Used where available for PHP-FPM service discovery |
| Network | Optional; required only for NVD advisory lookups |
| SQLite | Provided by Python's standard library; no database server is required |

PHP-FPM configuration files may require elevated read permissions for complete inspection; run the scanner with the minimum permissions needed.

## 5. Python Version and Installation

**Python 3.12 or newer is mandatory.** Check the version before creating the virtual environment:

```bash
python3 --version
command -v python3.12 || true
```

If `python3` reports `3.9.x` (or any version below `3.12`), do not use it to create the PSAMT virtual environment. Install Python 3.12 or newer **alongside** the operating system's default Python. Do not replace the system-default Python or modify system Python symlinks.

### AlmaLinux 9 / RHEL 9

Check the OS and inspect available Python 3.12 packages:

```bash
cat /etc/os-release
python3 --version
dnf repolist
dnf list available 'python3.12*'
```

If your enabled repositories and OS minor release provide `python3.12`, install it, for example:

```bash
sudo dnf install python3.12 python3.12-pip
python3.12 --version
```

Package names and availability can differ between OS minor releases and enabled repositories (including AppStream/BaseOS and subscription settings). Check `dnf list available 'python3.12*'` and the vendor documentation for your release. If Python 3.12 is not available, use an organization-approved newer OS release/source or a separately installed Python 3.12+ build/environment manager; do not replace the system `python3`.

Verify that the interpreter provides virtual-environment support:

```bash
python3.12 -m venv --help
```

If `venv` or `ensurepip` is missing, install the corresponding vendor package for that interpreter before continuing.

### Ubuntu

Check the release and package availability first:

```bash
cat /etc/os-release
python3 --version
command -v python3.12 || true
apt-cache policy python3.12
```

Ubuntu 24.04 includes Python 3.12 in its standard repositories. Other releases may not; do not assume package availability is identical across Ubuntu versions. If `python3.12` is available from your configured repositories, install it and the venv package:

```bash
sudo apt update
sudo apt install python3.12 python3.12-venv
python3.12 --version
```

If `apt-cache policy python3.12` shows no candidate, use an organization-approved source or newer supported Ubuntu release rather than replacing system Python or blindly adding third-party repositories.

### Other Linux distributions

Check whether a suitable interpreter is already installed:

```bash
command -v python3.12
python3 --version
```

If Python 3.12+ is not provided by your distribution, follow that distribution's official documentation or use an approved separately installed Python 3.12+ environment. Avoid assuming package names or installation commands are identical across distributions.

## 6. Installation

Run from your home directory, clone the repository, and change into the repository root containing `pyproject.toml`:

```bash
cd ~
git clone https://github.com/firdausrasidi/php-security-advisory-monitoring-toolkit.git
cd php-security-advisory-monitoring-toolkit
```

Verify the explicit Python 3.12+ interpreter and create/activate the virtual environment:

```bash
python3.12 --version
python3.12 -m venv .venv
source .venv/bin/activate
python --version
```

After activation, `python` should resolve to the `.venv` Python 3.12+ interpreter. Upgrade pip and install PSAMT in editable mode **from the repository root** (the directory containing `pyproject.toml`):

```bash
python -m pip install --upgrade pip
python -m pip install -e .
```

Verify the CLI:

```bash
psamt --help
```

If `python3.12` is not on `PATH`, use the full path to the interpreter you installed. Do not run `pip install -e .` from outside the cloned repository root.

## 7. Quick Start

Inspect available commands:

```bash
psamt --help
psamt scan --help
psamt cve --help
```

Run a read-only scan (JSON is printed to stdout and a snapshot is saved in local SQLite):

```bash
psamt scan
```

Save the scan result to a JSON file in the current directory:

```bash
psamt scan --output scan.json
```

Inspect or process the exported JSON with Python:

```bash
python -m json.tool scan.json
```

Scan output may contain host, software-version, path, and configuration details; treat it as potentially sensitive.

If protected PHP-FPM files require elevated read access, run only the scanner command with the minimum privileges required:

```bash
sudo .venv/bin/psamt scan
```

Start the local dashboard:

```bash
psamt serve
```

Open `http://127.0.0.1:8000`. Stop it with `Ctrl+C`. To change the bind settings, set environment variables before starting:

```bash
PSAMT_HOST=127.0.0.1 PSAMT_PORT=8000 psamt serve
```

Keep the dashboard on `127.0.0.1` unless you have implemented and verified the necessary security controls. Do not expose this unauthenticated MVP to public or untrusted networks.

Deactivate the virtual environment when finished:

```bash
deactivate
```

## 8. Understanding Scan Results

The JSON payload contains:

- `schema_version` — payload schema identifier (currently `1.0`).
- `scanned_at` — UTC ISO timestamp.
- `system`, `php`, `fpm` — collected inspection evidence.
- `findings` — list of rule findings.
- `limitations` — explicit scan-level limitations.
- `scan_id` — SQLite record ID added when persistence is enabled (the `psamt scan` CLI command enables persistence).

Each finding contains:

| Field | Meaning |
|---|---|
| `rule_id` | Rule identifier such as `PHP-004`, `FPM-005`, `OPC-009`, or `DB-001` |
| `severity` | `HIGH`, `MEDIUM`, `LOW`, or `INFO` |
| `title` | Short finding description |
| `evidence` | Configuration or filesystem evidence collected |
| `recommendation` | Suggested review or follow-up action |
| `status` | Finding status; current rules emit `OPEN` or `NEEDS_REVIEW` |

Rule families implemented:

- **PHP:** `PHP-000` (PHP CLI not detected), `PHP-003` (`expose_php`), `PHP-004` (`display_errors`), `PHP-005` (`allow_url_include`).
- **PHP-FPM:** `FPM-000` through `FPM-007`, covering service discovery/status, listener configuration, config read/include errors, world-writable permissions, root pool user, and `clear_env`; `OPC-008` correlates FPM chroot pools with OPcache root validation.
- **OPcache:** `OPC-001` through `OPC-010`, covering detection, timestamp validation, CLI enablement, capacity, API restriction, file cache permissions, permission validation, root validation with FPM chroot, preload permissions, and root preload configuration.
- **Database:** `DB-001` (no MySQL driver reported) and `DB-002` (no PostgreSQL driver reported).

A `NEEDS_REVIEW` finding does not mean the server is compromised or automatically vulnerable. PHP CLI evidence does not establish the effective configuration of PHP-FPM or Apache mod_php. For PostgreSQL/MySQL/PDO evidence, `indeterminate` markers indicate inspection could not positively classify availability; missing or malformed evidence is handled conservatively.

Detailed rule and limitation documentation:

- [PHP Audit](docs/04-php-audit.md)
- [PHP-FPM Audit](docs/05-php-fpm-audit.md)
- [OPcache Audit](docs/06-opcache-audit.md)
- [Database Driver Audit](docs/07-database-driver-audit.md)
- [Understanding Findings](docs/09-understanding-findings.md)

## 9. CVE Advisory Monitoring

Run an optional NVD keyword search:

```bash
psamt cve --keyword PHP --limit 20
```

- `--keyword` defaults to `PHP`.
- `--limit` is clamped to `1`–`100` and defaults to `20`.
- Results are printed as JSON and use the NVD CVE API v2 keyword search.
- Optionally set an NVD API key for the request:

```bash
export NVD_API_KEY="your-nvd-api-key"
psamt cve --keyword PHP --limit 20
```

The key is read from the environment only for the request header; it is not persisted and is not included in results or error messages.

Every returned candidate has `match_status: "POTENTIAL_MATCH"` and a verification note. A `POTENTIAL_MATCH` is a candidate advisory match from keyword search; it is **not** proof that the installed PHP environment is vulnerable. PSAMT does not implement affected-version matching, PHP/OS package matching, or vendor backport detection.

Lookup failures (HTTP status, network, timeout, invalid JSON, unexpected response structure) are reported safely: the CLI prints a safe error to stderr and exits non-zero; the API endpoint `GET /api/advisories/nvd` returns HTTP `502` with a bounded error object. No caching or stale-result fallback is used.

See [`docs/08-cve-monitoring.md`](docs/08-cve-monitoring.md) for full details.

## 10. Web Dashboard

Start the dashboard from the activated virtual environment:

```bash
psamt serve
```

- Default bind address: `127.0.0.1`
- Default port: `8000`
- Environment overrides: `PSAMT_HOST`, `PSAMT_PORT`
- Dashboard URL: `http://127.0.0.1:8000`
- Stop: `Ctrl+C`

The dashboard displays the latest findings and recent scan history. The web application also exposes API routes for local inspection and history (`/api/scan`, `/api/scans`, `/api/scans/{scan_id}`, `/api/advisories/nvd`, `/health`).

**Security warning:** The MVP dashboard and API have no authentication, authorization, CSRF protection, TLS termination, or rate limiting. They are intended for local loopback use only. Do not expose them to public or untrusted networks. See [`docs/03-dashboard-guide.md`](docs/03-dashboard-guide.md).

## 11. Security Considerations and Limitations

- PSAMT is a **read-only local scanner**. It does not execute remediation, modify configuration, restart services, install extensions, or read database credentials.
- PHP inspection uses **PHP CLI**. It does not verify the effective runtime configuration or process identities of PHP-FPM or Apache mod_php.
- Database driver inspection checks PHP CLI extension/PDO availability. It does not connect to database servers, validate credentials, or prove application database usage.
- OPcache inspection collects CLI configuration and filesystem metadata; it does not collect live shared-memory/cache statistics or prove PHP-FPM OPcache runtime state.
- CVE results are keyword-based `POTENTIAL_MATCH` candidates only; they are not confirmed vulnerabilities and do not include version or vendor-backport resolution.
- Only local single-host scanning and SQLite storage are implemented; remote agents, multi-server management, and PostgreSQL storage are not implemented.
- Dashboard/API security controls for remote deployment are not implemented; keep the service bound to localhost.
- Scan reports and exported JSON may contain sensitive host/configuration information. Protect them appropriately.
- Findings are conservative and may require manual contextual review; `NEEDS_REVIEW` is not a confirmed vulnerability verdict.

Detailed limitations and guidance:

- [Installation Guide](docs/01-installation.md)
- [First Security Scan](docs/02-first-scan.md)
- [Troubleshooting](docs/10-troubleshooting.md)
- [Security Best Practices](docs/11-security-best-practices.md)

## 12. Development and Contribution

Runtime installation from the repository root:

```bash
source .venv/bin/activate
python -m pip install -e .
```

Install development/test dependencies and run the test suite:

```bash
python -m pip install -r requirements-dev.txt
python -m pytest -v
```

Optional syntax validation:

```bash
python -m compileall -q psamt tests
```

Tests use mocked external interactions and temporary/isolated local data; do not add live NVD requests, database connections, or PHP runtime requirements to ordinary unit tests. Keep changes read-only by default and update documentation/tests alongside behavior changes.

Project documentation:

- [Installation Guide](docs/01-installation.md)
- [First Security Scan](docs/02-first-scan.md)
- [Dashboard Guide](docs/03-dashboard-guide.md)
- [PHP Audit](docs/04-php-audit.md)
- [PHP-FPM Audit](docs/05-php-fpm-audit.md)
- [OPcache Audit](docs/06-opcache-audit.md)
- [Database Driver Audit](docs/07-database-driver-audit.md)
- [CVE Monitoring](docs/08-cve-monitoring.md)
- [Understanding Findings](docs/09-understanding-findings.md)
- [Troubleshooting](docs/10-troubleshooting.md)
- [Security Best Practices](docs/11-security-best-practices.md)

## License

MIT
