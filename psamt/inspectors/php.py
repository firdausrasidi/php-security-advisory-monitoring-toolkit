import json
import re
import shutil
import stat
import subprocess
from pathlib import Path

from psamt.inspectors.fpm import inspect_directory_metadata


OPCACHE_DIRECTIVES = [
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
    "opcache.preload_user",
]


def run_readonly(args, timeout=8):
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


def _pdo_indeterminate(error):
    message = str(error or "PDO inspection could not be completed").strip()
    if not message:
        message = "PDO inspection could not be completed"

    return {
        "available": None,
        "drivers": [],
        "indeterminate": True,
        "error": message[:200],
    }


def inspect_pdo(binary):
    php_code = (
        "try {"
        " $pdoAvailable = extension_loaded('pdo')"
        " && class_exists('PDO', false);"
        " $drivers = $pdoAvailable"
        " ? PDO::getAvailableDrivers() : [];"
        " echo json_encode(["
        "  'pdo_available' => (bool) $pdoAvailable,"
        "  'drivers' => array_values($drivers),"
        " ]);"
        "} catch (Throwable $e) {"
        " fwrite(STDERR, $e->getMessage());"
        " exit(1);"
        "}"
    )

    result = run_readonly([binary, "-r", php_code])

    if result["returncode"] is None:
        return _pdo_indeterminate(
            result["stderr"]
            or "PDO inspection timed out or could not execute"
        )

    if result["returncode"] != 0:
        return _pdo_indeterminate(
            result["stderr"] or "PDO inspection command failed"
        )

    try:
        payload = json.loads(result["stdout"])
    except (json.JSONDecodeError, TypeError):
        return _pdo_indeterminate(
            "PDO inspection returned invalid JSON"
        )

    if not isinstance(payload, dict):
        return _pdo_indeterminate(
            "PDO inspection returned unexpected JSON"
        )

    pdo_available = payload.get("pdo_available")
    drivers = payload.get("drivers")

    if not isinstance(pdo_available, bool):
        return _pdo_indeterminate(
            "PDO inspection returned invalid availability"
        )

    if not isinstance(drivers, list) or not all(
        isinstance(driver, str) for driver in drivers
    ):
        return _pdo_indeterminate(
            "PDO inspection returned invalid driver list"
        )

    if not pdo_available and drivers:
        return _pdo_indeterminate(
            "PDO inspection returned inconsistent driver state"
        )

    return {
        "available": pdo_available,
        "drivers": drivers,
    }


def _parse_extension_inventory(stdout):
    lines = [
        line.strip()
        for line in stdout.splitlines()
        if line.strip()
    ]

    if not lines or lines[0] != "[PHP Modules]":
        return None

    seen_zend = False
    modules = []

    for line in lines[1:]:
        starts_bracket = line.startswith("[")
        ends_bracket = line.endswith("]")

        if starts_bracket or ends_bracket:
            if not (starts_bracket and ends_bracket):
                return None
            if line == "[PHP Modules]":
                return None
            if line == "[Zend Modules]":
                if seen_zend:
                    return None
                seen_zend = True
                continue
            return None

        modules.append(line)

    if not modules:
        return None

    return sorted(set(modules))


def is_php_ini_enabled(value):
    """Interpret common enabled values returned by ini_get()."""
    if not isinstance(value, str):
        return False

    return value.strip().lower() in {
        "1",
        "on",
        "yes",
        "true",
    }


def inspect_opcache_file_cache(dirname):
    """
    Collect metadata for the configured OPcache file cache directory.

    Filesystem permissions describe the inspected path.
    They do not prove PHP-FPM access or runtime usage.
    This function does not modify filesystem state.
    """
    path = Path(dirname)

    try:
        metadata = path.stat()
    except FileNotFoundError:
        return {
            "path": str(path),
            "exists": False,
            "is_directory": False,
            "mode": None,
            "world_writable": False,
            "error": "Configured path does not exist.",
        }
    except OSError as exc:
        return {
            "path": str(path),
            "exists": None,
            "is_directory": None,
            "mode": None,
            "world_writable": None,
            "error": str(exc),
        }

    is_directory = stat.S_ISDIR(metadata.st_mode)

    return {
        "path": str(path),
        "exists": True,
        "is_directory": is_directory,
        "mode": oct(metadata.st_mode & 0o7777),
        "world_writable": (
            is_directory
            and bool(metadata.st_mode & stat.S_IWOTH)
        ),
        "error": None,
    }


def inspect_opcache_preload(filename):
    """
    Collect metadata for the configured OPcache preload script.

    For symbolic links, the original configured path is preserved
    and metadata is collected from the resolved target and its
    parent directories. Metadata for the directory containing the
    symbolic link is recorded separately.

    This function does not modify filesystem permissions,
    ownership or state.
    """
    path = Path(filename)

    try:
        is_symlink = path.is_symlink()
    except OSError:
        is_symlink = False

    symlink_parent_directories = (
        [
            inspect_directory_metadata(parent)
            for parent in path.parents
        ]
        if is_symlink
        else []
    )

    if is_symlink:
        try:
            target_path = path.resolve(strict=True)
        except FileNotFoundError:
            try:
                resolved_target = str(path.resolve(strict=False))
            except (OSError, RuntimeError):
                resolved_target = None

            return {
                "path": str(path),
                "is_symlink": True,
                "resolved_path": resolved_target,
                "exists": False,
                "is_file": False,
                "mode": None,
                "owner_uid": None,
                "group_gid": None,
                "parent_directories": [],
                "symlink_parent_directories": (
                    symlink_parent_directories
                ),
                "error": (
                    "Configured preload symbolic link target "
                    "does not exist."
                ),
            }
        except (OSError, RuntimeError) as exc:
            return {
                "path": str(path),
                "is_symlink": True,
                "resolved_path": None,
                "exists": None,
                "is_file": None,
                "mode": None,
                "owner_uid": None,
                "group_gid": None,
                "parent_directories": [],
                "symlink_parent_directories": (
                    symlink_parent_directories
                ),
                "error": str(exc),
            }
    else:
        target_path = path

    parent_directories = [
        inspect_directory_metadata(parent)
        for parent in target_path.parents
    ]

    resolved_path = (
        str(target_path) if is_symlink else str(path)
    )

    try:
        metadata = target_path.stat()
    except FileNotFoundError:
        return {
            "path": str(path),
            "is_symlink": is_symlink,
            "resolved_path": resolved_path,
            "exists": False,
            "is_file": False,
            "mode": None,
            "owner_uid": None,
            "group_gid": None,
            "parent_directories": parent_directories,
            "symlink_parent_directories": (
                symlink_parent_directories
            ),
            "error": "Configured preload script does not exist.",
        }
    except OSError as exc:
        return {
            "path": str(path),
            "is_symlink": is_symlink,
            "resolved_path": resolved_path,
            "exists": None,
            "is_file": None,
            "mode": None,
            "owner_uid": None,
            "group_gid": None,
            "parent_directories": parent_directories,
            "symlink_parent_directories": (
                symlink_parent_directories
            ),
            "error": str(exc),
        }

    return {
        "path": str(path),
        "is_symlink": is_symlink,
        "resolved_path": resolved_path,
        "exists": True,
        "is_file": stat.S_ISREG(metadata.st_mode),
        "mode": oct(metadata.st_mode & 0o7777),
        "owner_uid": metadata.st_uid,
        "group_gid": metadata.st_gid,
        "parent_directories": parent_directories,
        "symlink_parent_directories": symlink_parent_directories,
        "error": None,
    }


def inspect_opcache(binary):
    extension = run_readonly(
        [binary, "--ri", "Zend OPcache"]
    )

    result = {
        "Zend OPcache": {
            "available": extension["returncode"] == 0,
            "summary": (
                extension["stdout"][:1200]
                if extension["returncode"] == 0
                else None
            ),
        },
        "configuration": {},
        "enabled_for_cli": None,
        "preload_script": None,
    }

    if extension["returncode"] != 0:
        return result

    php_code = (
        '$keys = ' + json.dumps(OPCACHE_DIRECTIVES) + ';'
        '$config = [];'
        'foreach ($keys as $key) {'
        '    $config[$key] = ini_get($key);'
        '}'
        'echo json_encode($config);'
    )

    config_result = run_readonly(
        [binary, "-r", php_code]
    )

    if config_result["returncode"] != 0:
        result["configuration_error"] = (
            config_result["stderr"]
            or "Unable to read OPcache configuration."
        )
        return result

    try:
        configuration = json.loads(config_result["stdout"])
    except (json.JSONDecodeError, TypeError):
        result["configuration_error"] = (
            "Unable to parse OPcache configuration output."
        )
        return result

    if not isinstance(configuration, dict):
        result["configuration_error"] = (
            "Unexpected OPcache configuration format."
        )
        return result

    result["configuration"] = configuration

    file_cache = configuration.get("opcache.file_cache")

    result["file_cache_directory"] = None

    if isinstance(file_cache, str) and file_cache.strip():
        result["file_cache_directory"] = (
            inspect_opcache_file_cache(file_cache.strip())
        )

    preload = configuration.get("opcache.preload")

    if isinstance(preload, str) and preload.strip():
        result["preload_script"] = (
            inspect_opcache_preload(preload.strip())
        )

    result["enabled_for_cli"] = (
        is_php_ini_enabled(
            configuration.get("opcache.enable")
        )
        and is_php_ini_enabled(
            configuration.get("opcache.enable_cli")
        )
    )

    return result


def inspect_php():
    binary = shutil.which("php")

    result = {
        "available": bool(binary),
        "binary": binary,
        "version": None,
        "version_full": None,
        "sapi": None,
        "loaded_ini": None,
        "scanned_ini": None,
        "extensions": [],
        "directives": {},
        "mysql": {},
        "postgresql": {},
        "pdo": {},
        "opcache": {},
        "errors": [],
    }

    if not binary:
        result["errors"].append(
            "PHP CLI binary not found in PATH"
        )
        return result

    v = run_readonly([binary, "-v"])
    result["version_full"] = (
        v["stdout"].splitlines()[0]
        if v["stdout"]
        else None
    )

    match = re.search(
        r"PHP\s+(\d+\.\d+\.\d+)",
        v["stdout"],
    )
    result["version"] = (
        match.group(1) if match else None
    )

    ini = run_readonly([binary, "--ini"])

    for line in ini["stdout"].splitlines():
        if "Loaded Configuration File:" in line:
            value = line.split(":", 1)[1].strip()
            result["loaded_ini"] = (
                None if value == "(none)" else value
            )

        elif "Scan for additional .ini files in:" in line:
            value = line.split(":", 1)[1].strip()
            result["scanned_ini"] = (
                None if value == "(none)" else value
            )

    info = run_readonly([binary, "-i"])

    for line in info["stdout"].splitlines():
        if line.lower().startswith("server api =>"):
            result["sapi"] = (
                line.split("=>", 1)[1].strip()
            )
            break

    modules = run_readonly([binary, "-m"])
    parsed_extensions = (
        _parse_extension_inventory(modules["stdout"])
        if modules["returncode"] == 0
        else None
    )
    extension_inventory_ok = parsed_extensions is not None
    result["extensions"] = parsed_extensions or []

    for key in [
        "expose_php",
        "display_errors",
        "display_startup_errors",
        "allow_url_include",
        "allow_url_fopen",
        "cgi.fix_pathinfo",
        "disable_functions",
        "open_basedir",
        "log_errors",
    ]:
        r = run_readonly([
            binary,
            "-r",
            f'echo ini_get("{key}");',
        ])

        if r["returncode"] == 0:
            result["directives"][key] = r["stdout"]

    for ext in ["mysqli", "pdo_mysql"]:
        r = run_readonly([binary, "--ri", ext])
        returncode = r["returncode"]
        conflict_error = None

        if returncode == 0:
            if extension_inventory_ok and ext not in result["extensions"]:
                indeterminate = True
                conflict_error = (
                    f"php --ri {ext} reported available but "
                    "php -m did not list the extension"
                )
            else:
                indeterminate = False
        elif (
            returncode is not None
            and extension_inventory_ok
            and ext not in result["extensions"]
        ):
            indeterminate = False
        else:
            indeterminate = True

        available = returncode == 0 and not indeterminate
        entry = {
            "available": available,
            "summary": (
                r["stdout"][:1200]
                if available
                else None
            ),
        }

        if indeterminate:
            entry["indeterminate"] = True
            message = str(
                conflict_error
                or r["stderr"]
                or "MySQL driver inspection could not be completed"
            ).strip()
            if not message:
                message = "MySQL driver inspection could not be completed"
            entry["error"] = message[:200]

        result["mysql"][ext] = entry

    for ext in ["pgsql", "pdo_pgsql"]:
        r = run_readonly([binary, "--ri", ext])
        returncode = r["returncode"]
        conflict_error = None

        if returncode == 0:
            if extension_inventory_ok and ext not in result["extensions"]:
                indeterminate = True
                conflict_error = (
                    f"php --ri {ext} reported available but "
                    "php -m did not list the extension"
                )
            else:
                indeterminate = False
        elif (
            returncode is not None
            and extension_inventory_ok
            and ext not in result["extensions"]
        ):
            indeterminate = False
        else:
            indeterminate = True

        available = returncode == 0 and not indeterminate
        entry = {
            "available": available,
            "summary": (
                r["stdout"][:1200]
                if available
                else None
            ),
        }

        if indeterminate:
            entry["indeterminate"] = True
            if conflict_error:
                entry["error"] = conflict_error[:200]

        result["postgresql"][ext] = entry

    result["pdo"] = inspect_pdo(binary)

    result["opcache"] = inspect_opcache(binary)

    return result
