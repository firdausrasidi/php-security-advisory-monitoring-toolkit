# PSAMT — PHP Security Advisory Monitoring Toolkit

An initial, read-only MVP for inspecting a local Linux PHP environment and viewing findings in a web dashboard.

## MVP scope

- Detect Linux distribution, kernel and architecture.
- Inspect PHP CLI version, SAPI, loaded php.ini, scanned ini directory and extensions.
- Inspect selected PHP security directives.
- Discover PHP-FPM services and inspect common pool configuration paths.
- Inspect OPcache and MySQLi/PDO MySQL availability.
- Persist scan snapshots in local SQLite.
- Display findings in a FastAPI/Jinja2 web dashboard.
- Optional NVD keyword discovery as **unverified candidates**. Keyword matches are never automatically labelled as confirmed vulnerabilities.

## Important safety boundary

This MVP is a **local scanner**. The web server binds to `127.0.0.1` by default. It does not execute remediation, modify server configuration, restart services, or read database credentials. Run it on a test machine first.

CLI PHP may differ from PHP-FPM's runtime. This MVP reports that limitation and inspects FPM configuration files, but does not claim to execute code inside the live FPM worker. Production-grade FPM runtime introspection requires a separately secured diagnostic endpoint or a carefully designed FPM status integration.

## Install

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -e .
```

On Debian/Ubuntu, install `php-cli` if PHP CLI is not present. On AlmaLinux/RHEL-family systems, install the relevant PHP CLI package from the intended repository.

## Run a local scan

```bash
psamt scan
```

If permission is required to read protected FPM pool files, run only the scanner command with appropriate read-only privileges:

```bash
sudo .venv/bin/psamt scan
```

## Start dashboard

```bash
psamt serve
```

Open http://127.0.0.1:8000

Override bind address only for a protected development network:

```bash
PSAMT_HOST=127.0.0.1 PSAMT_PORT=8000 psamt serve
```

Do not expose this MVP directly to the internet. Before remote deployment, add authentication, authorization, CSRF protection, TLS termination, rate limiting, secure secret management and agent identity verification.

## NVD discovery

```bash
psamt cve --keyword PHP --limit 20
```

Optionally set `NVD_API_KEY` to an NVD API key. Results are stored as candidate intelligence only. Confirm applicability against exact upstream affected-version ranges and OS vendor package advisories.

## Tests

```bash
pip install pytest
pytest
```

## Current limitations

- Single-host local scanning only; no remote agent enrollment yet.
- SQLite local storage; PostgreSQL migration belongs to the multi-server phase.
- PHP CLI is inspected directly; FPM is inspected through service and configuration evidence.
- CVE keyword results are candidates, not proof of exposure.
- Package backport resolution for RPM/DPKG is not yet implemented.
- The initial rules are conservative and may return `NEEDS_REVIEW`.

## License

MIT
