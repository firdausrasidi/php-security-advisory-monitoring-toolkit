
import glob
import os
import re
import shlex
import shutil
import subprocess
from pathlib import Path


FPM_CONFIGS = [
    # RHEL, AlmaLinux, Rocky Linux and compatible distributions
    "/etc/php-fpm.conf",

    # Debian and Ubuntu
    "/etc/php/*/fpm/php-fpm.conf",

    # Remi PHP installations
    "/etc/opt/remi/php*/php-fpm.conf",
]

FPM_KEYS = {
    "listen",
    "listen.owner",
    "listen.group",
    "listen.mode",
    "listen.allowed_clients",
    "user",
    "group",
    "chroot",
    "pm",
    "pm.max_children",
    "pm.start_servers",
    "pm.min_spare_servers",
    "pm.max_spare_servers",
    "pm.max_requests",
    "request_terminate_timeout",
    "request_slowlog_timeout",
    "security.limit_extensions",
    "clear_env",
    "catch_workers_output",
    "access.log",
    "slowlog",
    "php_admin_value[error_log]",
    "php_admin_flag[log_errors]",
}

MAX_INCLUDE_DEPTH = 10
MAX_CONFIG_FILES = 200


def run_readonly(args, timeout=8):
    """Run a command without modifying system state."""
    try:
        p = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return {
            "returncode": p.returncode,
            "stdout": p.stdout.strip(),
            "stderr": p.stderr.strip(),
        }
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {
            "returncode": None,
            "stdout": "",
            "stderr": str(exc),
        }


def inspect_fpm_service_identity(unit_name):
    """
    Inspect the systemd execution identity configured for a PHP-FPM
    service.

    These are systemd unit properties, not proof of the identity
    of an already-running process.
    """
    result = run_readonly([
        "systemctl",
        "show",
        "--property=User",
        "--property=Group",
        "--property=SupplementaryGroups",
        "--property=DynamicUser",
        unit_name,
    ])

    identity = {
        "user": None,
        "group": None,
        "supplementary_groups": [],
        "dynamic_user": None,
        "available": False,
        "error": None,
    }

    if result["returncode"] != 0:
        identity["error"] = result["stderr"] or (
            "Unable to inspect systemd service identity"
        )
        return identity

    properties = {}

    for line in result["stdout"].splitlines():
        if "=" not in line:
            continue

        key, value = line.split("=", 1)
        properties[key.strip()] = value.strip()

    identity["user"] = properties.get("User") or None
    identity["group"] = properties.get("Group") or None

    identity["supplementary_groups"] = (
        properties.get("SupplementaryGroups", "").split()
    )

    dynamic_user = properties.get("DynamicUser")

    if dynamic_user is not None:
        identity["dynamic_user"] = (
            dynamic_user.lower() == "yes"
        )

    identity["available"] = True

    return identity


def _strip_inline_comment(value):
    """
    Remove inline comments beginning with ; or #.

    Comment markers inside quoted strings are preserved.
    """
    quote = None
    escaped = False

    for index, char in enumerate(value):
        if escaped:
            escaped = False
            continue

        if char == "\\":
            escaped = True
            continue

        if quote:
            if char == quote:
                quote = None
            continue

        if char in ("'", '"'):
            quote = char
            continue

        if char in (";", "#"):
            return value[:index].rstrip()

    return value.strip()


def is_php_fpm_unit(unit_name):
    """Recognise common PHP-FPM systemd unit names."""
    name = unit_name.removesuffix(".service")

    return bool(
        re.fullmatch(
            r"(?:php-fpm|php\d+(?:\.\d+)?-fpm|php\d+-php-fpm)",
            name,
        )
    )


def extract_fpm_config_path(exec_start):
    """
    Extract an absolute PHP-FPM configuration path from systemd
    ExecStart property output.

    Supports:
      --fpm-config /path/to/php-fpm.conf
      --fpm-config=/path/to/php-fpm.conf
      -y /path/to/php-fpm.conf

    Relative paths are intentionally ignored because their
    resolution depends on the service working directory.
    """
    if not exec_start:
        return None

    match = re.search(
        r"argv\[\]=(.*?)(?:\s*;\s*[a-z_]+\s*=|\s*})",
        exec_start,
    )

    if not match:
        return None

    try:
        args = shlex.split(match.group(1))
    except ValueError:
        return None

    for index, arg in enumerate(args):
        if arg in ("--fpm-config", "-y"):
            if index + 1 < len(args):
                candidate = Path(args[index + 1])

                if candidate.is_absolute():
                    return str(candidate)

        elif arg.startswith("--fpm-config="):
            candidate = Path(arg.split("=", 1)[1])

            if candidate.is_absolute():
                return str(candidate)

    return None


def discover_fpm_services():
    """Discover installed PHP-FPM systemd services and their states."""
    if not shutil.which("systemctl"):
        return []

    result = run_readonly([
        "systemctl",
        "list-unit-files",
        "--type=service",
        "--no-legend",
        "--no-pager",
    ])

    if result["returncode"] != 0:
        return []

    services = []

    for line in result["stdout"].splitlines():
        fields = line.split()
        if not fields:
            continue

        unit_name = fields[0]

        if not unit_name.endswith(".service"):
            continue

        if not is_php_fpm_unit(unit_name):
            continue

        state_result = run_readonly([
            "systemctl",
            "show",
            "--property=ActiveState",
            "--value",
            unit_name,
        ])

        active_state = (
            state_result["stdout"]
            if state_result["returncode"] == 0
            else "unknown"
        )

        exec_result = run_readonly([
            "systemctl",
            "show",
            "--property=ExecStart",
            "--value",
            unit_name,
        ])

        exec_start = (
            exec_result["stdout"]
            if exec_result["returncode"] == 0
            else None
        )

        identity = inspect_fpm_service_identity(unit_name)

        services.append({
            "name": unit_name,
            "unit_file_state": (
                fields[1] if len(fields) > 1 else "unknown"
            ),
            "active_state": active_state,
            "active": active_state == "active",
            "exec_start": exec_start,
            "identity": identity,
        })

    return sorted(services, key=lambda item: item["name"])


def discover_fpm_configs(services):
    """
    Find PHP-FPM main configuration files.

    Discover standard locations and custom paths specified
    through systemd ExecStart.
    """
    files = set()

    # Standard configuration locations.
    for pattern in FPM_CONFIGS:
        files.update(glob.glob(pattern))

    # Remi-specific paths and custom ExecStart configuration.
    for service in services:
        name = service["name"].removesuffix(".service")

        match = re.fullmatch(r"php(\d+)-php-fpm", name)

        if match:
            remi_version = f"php{match.group(1)}"
            base = f"/etc/opt/remi/{remi_version}"

            for pattern in (
                f"{base}/php-fpm.conf",
            ):
                files.update(glob.glob(pattern))

        custom_config = extract_fpm_config_path(
            service.get("exec_start")
        )

        if custom_config:
            files.add(custom_config)

    return sorted(
        filename
        for filename in files
        if Path(filename).is_file()
    )


def _resolve_include_patterns(include_value, parent_dir):
    """Resolve absolute or including-file-relative include patterns."""
    include_value = _strip_inline_comment(include_value)
    include_value = include_value.strip().strip('"').strip("'")

    if not include_value:
        return []

    pattern_path = Path(include_value)

    if not pattern_path.is_absolute():
        pattern_path = parent_dir / pattern_path

    return sorted(glob.glob(str(pattern_path)))


def inspect_file_metadata(filename):
    """
    Collect filesystem metadata for a configuration file.

    scanner_readable and scanner_writable indicate access
    available to the current PSAMT process.

    They do not represent PHP-FPM access.
    This function does not modify file permissions or ownership.
    """
    path = Path(filename)

    try:
        stat = path.stat()

        parent_directories = [
            inspect_directory_metadata(parent)
            for parent in path.parents
        ]

        return {
            "path": str(path),
            "mode": oct(stat.st_mode & 0o7777),
            "owner_uid": stat.st_uid,
            "group_gid": stat.st_gid,
            "scanner_readable": (
                path.is_file()
                and os.access(path, os.R_OK)
            ),
            "scanner_writable": os.access(path, os.W_OK),
            "parent_directories": parent_directories,
            "error": None,
        }

    except OSError as exc:
        return {
            "path": str(path),
            "mode": None,
            "owner_uid": None,
            "group_gid": None,
            "scanner_readable": False,
            "scanner_writable": False,
            "parent_directories": [],
            "error": str(exc),
        }


def inspect_directory_metadata(dirname):
    """
    Collect filesystem metadata for a configuration directory.

    scanner_searchable and scanner_writable describe access
    available to the current PSAMT process.

    They do not represent PHP-FPM service access.
    This function does not modify permissions or ownership.
    """
    path = Path(dirname)

    try:
        stat = path.stat()

        return {
            "path": str(path),
            "is_directory": path.is_dir(),
            "mode": oct(stat.st_mode & 0o7777),
            "owner_uid": stat.st_uid,
            "group_gid": stat.st_gid,
            "scanner_searchable": os.access(path, os.X_OK),
            "scanner_writable": os.access(path, os.W_OK),
            "error": None,
        }

    except OSError as exc:
        return {
            "path": str(path),
            "is_directory": False,
            "mode": None,
            "owner_uid": None,
            "group_gid": None,
            "scanner_searchable": False,
            "scanner_writable": False,
            "error": str(exc),
        }


def inspect_config_file(
    filename,
    max_depth=MAX_INCLUDE_DEPTH,
    max_files=MAX_CONFIG_FILES,
):
    """
    Read a PHP-FPM configuration file and its included files.

    This collects configuration evidence. It does not calculate
    the final effective runtime configuration.
    """
    root_path = Path(filename)

    config = {
        "path": str(root_path),
        "mode": None,
        "section": None,
        "settings": [],
        "includes": [],
        "included_files": [],
        "file_metadata": [],
        "include_errors": [],
        "error": None,
    }

    visited = set()
    active_stack = set()

    def read_file(current_path, depth):
        try:
            resolved = current_path.resolve()
        except OSError as exc:
            if depth == 0:
                config["error"] = str(exc)
            else:
                config["include_errors"].append({
                    "path": str(current_path),
                    "message": str(exc),
                })
            return

        path_key = str(resolved)

        if depth == 0:
            config["path"] = path_key

        if path_key in active_stack:
            config["include_errors"].append({
                "path": str(current_path),
                "message": "Include cycle detected",
            })
            return

        if not resolved.is_file():
            message = "Configuration file does not exist or is not a file"

            if depth == 0:
                config["error"] = message
            else:
                config["include_errors"].append({
                    "path": str(current_path),
                    "message": message,
                })

            return

        if path_key in visited:
            return

        if depth > max_depth:
            config["include_errors"].append({
                "path": str(current_path),
                "message": (
                    f"Maximum include depth ({max_depth}) exceeded"
                ),
            })
            return

        if len(visited) >= max_files:
            config["include_errors"].append({
                "path": str(current_path),
                "message": (
                    f"Maximum configuration file count "
                    f"({max_files}) exceeded"
                ),
            })
            return

        visited.add(path_key)
        active_stack.add(path_key)
        config["included_files"].append(str(resolved))

        metadata = inspect_file_metadata(resolved)
        config["file_metadata"].append(metadata)

        if depth == 0:
            config["mode"] = metadata["mode"]

        try:
            content = resolved.read_text(errors="replace")

            # Each file has its own section context.
            section = None

            for raw in content.splitlines():
                line = raw.strip()

                if not line or line.startswith((";", "#")):
                    continue

                if line.startswith("[") and line.endswith("]"):
                    section = line[1:-1].strip()
                    continue

                if "=" not in line:
                    continue

                key, value = [
                    part.strip()
                    for part in line.split("=", 1)
                ]

                if key == "include":
                    include_value = _strip_inline_comment(value)

                    config["includes"].append({
                        "source": str(resolved),
                        "section": section,
                        "value": include_value,
                    })

                    matches = _resolve_include_patterns(
                        include_value,
                        resolved.parent,
                    )

                    if not matches:
                        config["include_errors"].append({
                            "path": str(resolved),
                            "message": (
                                f"Include pattern matched no files: "
                                f"{include_value}"
                            ),
                        })
                        continue

                    for included_file in matches:
                        read_file(
                            Path(included_file),
                            depth + 1,
                        )

                    continue

                if key in FPM_KEYS:
                    config["settings"].append({
                        "source": str(resolved),
                        "section": section,
                        "key": key,
                        "value": value,
                    })

        except OSError as exc:
            error = {
                "path": str(resolved),
                "message": str(exc),
            }

            if depth == 0:
                config["error"] = str(exc)
            else:
                config["include_errors"].append(error)

        finally:
            active_stack.discard(path_key)

    read_file(root_path, 0)

    # Keep a convenient root-file section field for compatibility.
    root_settings = [
        item for item in config["settings"]
        if item["source"] == config["path"]
    ]

    if root_settings:
        config["section"] = root_settings[-1]["section"]

    return config


def inspect_fpm():
    services = discover_fpm_services()
    config_files = discover_fpm_configs(services)

    configs = [
        inspect_config_file(filename)
        for filename in config_files
    ]

    return {
        "services": services,
        "active_services": [
            service["name"]
            for service in services
            if service["active"]
        ],
        "config_files": configs,
    }
