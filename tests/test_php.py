import json

from psamt.inspectors.php import (
    inspect_opcache,
    inspect_opcache_file_cache,
    inspect_opcache_preload,
)


def mock_run_readonly(available=True, config=None):
    def fake_run_readonly(args, timeout=8):
        if "--ri" in args:
            if available:
                return {
                    "returncode": 0,
                    "stdout": "Zend OPcache\nOpcode Caching => Enabled",
                    "stderr": "",
                }

            return {
                "returncode": 1,
                "stdout": "",
                "stderr": "Extension not found",
            }

        if "-r" in args:
            if config is not None:
                import json

                return {
                    "returncode": 0,
                    "stdout": json.dumps(config),
                    "stderr": "",
                }

            return {
                "returncode": 1,
                "stdout": "",
                "stderr": "Configuration query failed",
            }

        raise AssertionError(f"Unexpected command: {args}")

    return fake_run_readonly


def test_opcache_detected_and_enabled_for_cli(monkeypatch):
    from psamt.inspectors import php

    monkeypatch.setattr(
        php,
        "run_readonly",
        mock_run_readonly(
            config={
                "opcache.enable": "1",
                "opcache.enable_cli": "1",
                "opcache.memory_consumption": "128",
                "opcache.max_accelerated_files": "10000",
                "opcache.validate_timestamps": "1",
                "opcache.revalidate_freq": "2",
                "opcache.restrict_api": "",
            },
        ),
    )

    result = inspect_opcache("/usr/bin/php")

    assert result["Zend OPcache"]["available"] is True
    assert result["enabled_for_cli"] is True
    assert result["configuration"]["opcache.memory_consumption"] == "128"
    assert result["configuration"]["opcache.restrict_api"] == ""


def test_opcache_available_but_disabled_for_cli(monkeypatch):
    from psamt.inspectors import php

    monkeypatch.setattr(
        php,
        "run_readonly",
        mock_run_readonly(
            config={
                "opcache.enable": "1",
                "opcache.enable_cli": "0",
            },
        ),
    )

    result = inspect_opcache("/usr/bin/php")

    assert result["Zend OPcache"]["available"] is True
    assert result["enabled_for_cli"] is False


def test_opcache_disabled_globally(monkeypatch):
    from psamt.inspectors import php

    monkeypatch.setattr(
        php,
        "run_readonly",
        mock_run_readonly(
            config={
                "opcache.enable": "0",
                "opcache.enable_cli": "1",
            },
        ),
    )

    result = inspect_opcache("/usr/bin/php")

    assert result["enabled_for_cli"] is False


def test_opcache_not_available(monkeypatch):
    from psamt.inspectors import php

    monkeypatch.setattr(
        php,
        "run_readonly",
        mock_run_readonly(available=False),
    )

    result = inspect_opcache("/usr/bin/php")

    assert result["Zend OPcache"]["available"] is False
    assert result["enabled_for_cli"] is None
    assert result["configuration"] == {}


def test_opcache_configuration_query_failure(monkeypatch):
    from psamt.inspectors import php

    monkeypatch.setattr(
        php,
        "run_readonly",
        mock_run_readonly(config=None),
    )

    result = inspect_opcache("/usr/bin/php")

    assert result["Zend OPcache"]["available"] is True
    assert result["enabled_for_cli"] is None
    assert "configuration_error" in result


def test_opcache_restrict_api_is_collected(monkeypatch):
    from psamt.inspectors import php

    monkeypatch.setattr(
        php,
        "run_readonly",
        mock_run_readonly(
            config={
                "opcache.enable": "1",
                "opcache.enable_cli": "1",
                "opcache.restrict_api": "/var/www/admin",
            },
        ),
    )

    result = inspect_opcache("/usr/bin/php")

    assert (
        result["configuration"]["opcache.restrict_api"]
        == "/var/www/admin"
    )


def test_opcache_validate_root_is_collected(monkeypatch):
    from psamt.inspectors import php

    monkeypatch.setattr(
        php,
        "run_readonly",
        mock_run_readonly(
            config={
                "opcache.enable": "1",
                "opcache.enable_cli": "1",
                "opcache.validate_root": "1",
            },
        ),
    )

    result = inspect_opcache("/usr/bin/php")

    assert (
        result["configuration"]["opcache.validate_root"]
        == "1"
    )


def test_opcache_file_cache_directory_metadata(tmp_path):
    cache_dir = tmp_path / "opcache"
    cache_dir.mkdir(mode=0o755)

    result = inspect_opcache_file_cache(str(cache_dir))

    assert result["exists"] is True
    assert result["is_directory"] is True
    assert result["world_writable"] is False
    assert result["error"] is None


def test_opcache_file_cache_detects_world_writable_directory(
    tmp_path,
):
    import os

    cache_dir = tmp_path / "opcache"
    cache_dir.mkdir()
    os.chmod(cache_dir, 0o777)

    result = inspect_opcache_file_cache(str(cache_dir))

    assert result["exists"] is True
    assert result["is_directory"] is True
    assert result["world_writable"] is True


def test_opcache_file_cache_detects_nonexistent_directory(
    tmp_path,
):
    cache_dir = tmp_path / "missing"

    result = inspect_opcache_file_cache(str(cache_dir))

    assert result["exists"] is False
    assert result["is_directory"] is False
    assert result["world_writable"] is False
    assert result["error"] is not None


def test_opcache_file_cache_detects_non_directory_path(
    tmp_path,
):
    cache_file = tmp_path / "cache-file"
    cache_file.write_text("test")

    result = inspect_opcache_file_cache(str(cache_file))

    assert result["exists"] is True
    assert result["is_directory"] is False
    assert result["world_writable"] is False


def test_inspect_opcache_collects_file_cache_directory(
    monkeypatch,
    tmp_path,
):
    from psamt.inspectors import php

    cache_dir = tmp_path / "opcache"
    cache_dir.mkdir()

    monkeypatch.setattr(
        php,
        "run_readonly",
        mock_run_readonly(
            config={
                "opcache.enable": "1",
                "opcache.enable_cli": "1",
                "opcache.file_cache": str(cache_dir),
            },
        ),
    )

    result = inspect_opcache("/usr/bin/php")

    assert result["file_cache_directory"]["path"] == str(cache_dir)
    assert result["file_cache_directory"]["exists"] is True
    assert result["file_cache_directory"]["is_directory"] is True


def test_inspect_opcache_empty_file_cache_path(
    monkeypatch,
):
    from psamt.inspectors import php

    monkeypatch.setattr(
        php,
        "run_readonly",
        mock_run_readonly(
            config={
                "opcache.enable": "1",
                "opcache.enable_cli": "1",
                "opcache.file_cache": "",
            },
        ),
    )

    result = inspect_opcache("/usr/bin/php")

    assert result["file_cache_directory"] is None


def test_opcache_preload_directive_and_metadata_collected(
    monkeypatch,
    tmp_path,
):
    from psamt.inspectors import php

    preload_file = tmp_path / "preload.php"
    preload_file.write_text("<?php\n")
    preload_file.chmod(0o640)

    monkeypatch.setattr(
        php,
        "run_readonly",
        mock_run_readonly(
            config={
                "opcache.enable": "1",
                "opcache.enable_cli": "1",
                "opcache.preload": str(preload_file),
            },
        ),
    )

    result = inspect_opcache("/usr/bin/php")

    assert (
        result["configuration"]["opcache.preload"]
        == str(preload_file)
    )
    metadata = result["preload_script"]
    assert metadata["path"] == str(preload_file)
    assert metadata["exists"] is True
    assert metadata["is_file"] is True
    assert metadata["mode"] == "0o640"
    assert metadata["owner_uid"] is not None
    assert metadata["group_gid"] is not None
    assert metadata["error"] is None
    parent_paths = [
        item["path"]
        for item in metadata["parent_directories"]
    ]
    assert str(tmp_path) in parent_paths


def test_inspect_opcache_preload_empty_configuration(monkeypatch):
    from psamt.inspectors import php

    monkeypatch.setattr(
        php,
        "run_readonly",
        mock_run_readonly(
            config={
                "opcache.enable": "1",
                "opcache.enable_cli": "1",
                "opcache.preload": "",
            },
        ),
    )

    result = inspect_opcache("/usr/bin/php")

    assert result["preload_script"] is None


def test_inspect_opcache_preload_missing_configuration(monkeypatch):
    from psamt.inspectors import php

    monkeypatch.setattr(
        php,
        "run_readonly",
        mock_run_readonly(
            config={
                "opcache.enable": "1",
                "opcache.enable_cli": "1",
            },
        ),
    )

    result = inspect_opcache("/usr/bin/php")

    assert result["preload_script"] is None


def test_inspect_opcache_preload_missing_file(tmp_path):
    missing = tmp_path / "missing-preload.php"

    result = inspect_opcache_preload(str(missing))

    assert result["path"] == str(missing)
    assert result["exists"] is False
    assert result["is_file"] is False
    assert result["mode"] is None
    assert result["owner_uid"] is None
    assert result["group_gid"] is None
    assert result["error"] is not None
    parent_paths = [
        item["path"]
        for item in result["parent_directories"]
    ]
    assert str(tmp_path) in parent_paths


def test_inspect_opcache_preload_non_regular_file(tmp_path):
    directory = tmp_path / "preload-dir"
    directory.mkdir()

    result = inspect_opcache_preload(str(directory))

    assert result["path"] == str(directory)
    assert result["exists"] is True
    assert result["is_file"] is False
    assert result["mode"] is not None
    assert result["error"] is None


def test_inspect_opcache_preload_handles_stat_error(
    monkeypatch,
    tmp_path,
):
    from pathlib import Path

    target = tmp_path / "preload.php"
    target.write_text("<?php\n")
    original_stat = Path.stat

    def fake_stat(path, *args, **kwargs):
        if path == target:
            raise PermissionError("Permission denied")
        return original_stat(path, *args, **kwargs)

    monkeypatch.setattr(Path, "stat", fake_stat)

    result = inspect_opcache_preload(str(target))

    assert result["path"] == str(target)
    assert result["exists"] is None
    assert result["is_file"] is None
    assert result["mode"] is None
    assert result["error"] == "Permission denied"


def test_inspect_opcache_preload_symlink_metadata(tmp_path):
    target_dir = tmp_path / "real"
    target_dir.mkdir()
    target = target_dir / "preload.php"
    target.write_text("<?php\n")
    target.chmod(0o640)

    link_dir = tmp_path / "links"
    link_dir.mkdir()
    link = link_dir / "preload.php"
    link.symlink_to(target)

    result = inspect_opcache_preload(str(link))

    assert result["path"] == str(link)
    assert result["is_symlink"] is True
    assert result["resolved_path"] == str(target.resolve())
    assert result["exists"] is True
    assert result["is_file"] is True
    assert result["mode"] == "0o640"
    assert result["error"] is None

    parent_paths = [
        item["path"]
        for item in result["parent_directories"]
    ]
    assert parent_paths[0] == str(target.parent)
    assert str(link.parent) not in parent_paths

    symlink_parent_paths = [
        item["path"]
        for item in result["symlink_parent_directories"]
    ]
    assert symlink_parent_paths[0] == str(link.parent)


def test_inspect_opcache_preload_broken_symlink(tmp_path):
    missing_target = tmp_path / "missing.php"
    link = tmp_path / "preload-link.php"
    link.symlink_to(missing_target)

    result = inspect_opcache_preload(str(link))

    assert result["path"] == str(link)
    assert result["is_symlink"] is True
    assert result["resolved_path"] == str(missing_target)
    assert result["exists"] is False
    assert result["is_file"] is False
    assert result["mode"] is None
    assert result["error"] is not None


def test_inspect_opcache_preload_symlink_resolution_error(
    monkeypatch,
    tmp_path,
):
    from pathlib import Path

    target = tmp_path / "real-preload.php"
    target.write_text("<?php\n")
    link = tmp_path / "preload-link.php"
    link.symlink_to(target)
    original_resolve = Path.resolve

    def fake_resolve(path, *args, **kwargs):
        if path == link:
            raise OSError("Resolution failed")
        return original_resolve(path, *args, **kwargs)

    monkeypatch.setattr(Path, "resolve", fake_resolve)

    result = inspect_opcache_preload(str(link))

    assert result["path"] == str(link)
    assert result["is_symlink"] is True
    assert result["resolved_path"] is None
    assert result["exists"] is None
    assert result["is_file"] is None
    assert result["mode"] is None
    assert result["error"] == "Resolution failed"


def test_inspect_opcache_preload_symlink_target_stat_error(
    monkeypatch,
    tmp_path,
):
    from pathlib import Path

    target = tmp_path / "real-preload.php"
    target.write_text("<?php\n")
    link = tmp_path / "preload-link.php"
    link.symlink_to(target)
    original_stat = Path.stat

    def fake_stat(path, *args, **kwargs):
        if path == target:
            raise PermissionError("Target stat denied")
        return original_stat(path, *args, **kwargs)

    monkeypatch.setattr(Path, "stat", fake_stat)

    result = inspect_opcache_preload(str(link))

    assert result["path"] == str(link)
    assert result["is_symlink"] is True
    assert result["resolved_path"] == str(target.resolve())
    assert result["exists"] is None
    assert result["is_file"] is None
    assert result["mode"] is None
    assert result["error"] == "Target stat denied"


def test_opcache_preload_user_is_collected(monkeypatch):
    from psamt.inspectors import php

    monkeypatch.setattr(
        php,
        "run_readonly",
        mock_run_readonly(
            config={
                "opcache.enable": "1",
                "opcache.enable_cli": "1",
                "opcache.preload": "/srv/app/preload.php",
                "opcache.preload_user": "root",
            },
        ),
    )

    result = inspect_opcache("/usr/bin/php")

    assert (
        result["configuration"]["opcache.preload_user"]
        == "root"
    )


def mock_inspect_php_run_readonly(
    driver_responses=None,
    pdo_response=None,
    modules_response=None,
):
    driver_responses = driver_responses or {}
    default_pdo_response = {
        "returncode": 0,
        "stdout": json.dumps({
            "pdo_available": True,
            "drivers": [],
        }),
        "stderr": "",
    }
    available_extensions = sorted(
        extension
        for extension, response in driver_responses.items()
        if isinstance(response, dict)
        and response.get("returncode") == 0
    )
    default_modules_response = {
        "returncode": 0,
        "stdout": (
            "[PHP Modules]\n"
            "Core\n"
            + "".join(
                f"{extension}\n"
                for extension in available_extensions
            )
            + "\n"
            "[Zend Modules]\n"
        ),
        "stderr": "",
    }

    def fake_run_readonly(args, timeout=8):
        if "-r" in args:
            code = args[args.index("-r") + 1]

            if "PDO::getAvailableDrivers()" in code:
                return dict(
                    pdo_response
                    if pdo_response is not None
                    else default_pdo_response
                )

            return {
                "returncode": 0,
                "stdout": "",
                "stderr": "",
            }

        if "--ri" in args:
            extension = args[args.index("--ri") + 1]

            if extension in driver_responses:
                return dict(driver_responses[extension])

            return {
                "returncode": 1,
                "stdout": "",
                "stderr": f"Extension not found: {extension}",
            }

        if args[-1] == "-v":
            return {
                "returncode": 0,
                "stdout": "PHP 8.3.0 (cli) (built: Jan 1 2025)",
                "stderr": "",
            }

        if args[-1] == "--ini":
            return {
                "returncode": 0,
                "stdout": (
                    "Loaded Configuration File: /etc/php.ini\n"
                    "Scan for additional .ini files in: /etc/php.d\n"
                ),
                "stderr": "",
            }

        if args[-1] == "-i":
            return {
                "returncode": 0,
                "stdout": "Server API => Command Line Interface\n",
                "stderr": "",
            }

        if args[-1] == "-m":
            return dict(
                modules_response
                if modules_response is not None
                else default_modules_response
            )

        raise AssertionError(f"Unexpected command: {args}")

    return fake_run_readonly


def test_inspect_php_reports_both_mysql_drivers_available(
    monkeypatch,
):
    from psamt.inspectors import php

    monkeypatch.setattr(
        php.shutil,
        "which",
        lambda command: "/usr/bin/php",
    )
    monkeypatch.setattr(
        php,
        "run_readonly",
        mock_inspect_php_run_readonly({
            "mysqli": {
                "returncode": 0,
                "stdout": "mysqli support => enabled",
                "stderr": "",
            },
            "pdo_mysql": {
                "returncode": 0,
                "stdout": "PDO Driver for MySQL => enabled",
                "stderr": "",
            },
        }),
    )

    result = php.inspect_php()

    assert result["available"] is True
    assert result["mysql"]["mysqli"] == {
        "available": True,
        "summary": "mysqli support => enabled",
    }
    assert result["mysql"]["pdo_mysql"] == {
        "available": True,
        "summary": "PDO Driver for MySQL => enabled",
    }


def test_inspect_php_reports_only_mysqli_available(monkeypatch):
    from psamt.inspectors import php

    monkeypatch.setattr(
        php.shutil,
        "which",
        lambda command: "/usr/bin/php",
    )
    monkeypatch.setattr(
        php,
        "run_readonly",
        mock_inspect_php_run_readonly({
            "mysqli": {
                "returncode": 0,
                "stdout": "mysqli support => enabled",
                "stderr": "",
            },
            "pdo_mysql": {
                "returncode": 1,
                "stdout": "",
                "stderr": "Extension not found",
            },
        }),
    )

    result = php.inspect_php()

    assert result["mysql"]["mysqli"]["available"] is True
    assert result["mysql"]["pdo_mysql"] == {
        "available": False,
        "summary": None,
    }


def test_inspect_php_reports_only_pdo_mysql_available(monkeypatch):
    from psamt.inspectors import php

    monkeypatch.setattr(
        php.shutil,
        "which",
        lambda command: "/usr/bin/php",
    )
    monkeypatch.setattr(
        php,
        "run_readonly",
        mock_inspect_php_run_readonly({
            "mysqli": {
                "returncode": 1,
                "stdout": "",
                "stderr": "Extension not found",
            },
            "pdo_mysql": {
                "returncode": 0,
                "stdout": "PDO Driver for MySQL => enabled",
                "stderr": "",
            },
        }),
    )

    result = php.inspect_php()

    assert result["mysql"]["mysqli"] == {
        "available": False,
        "summary": None,
    }
    assert result["mysql"]["pdo_mysql"]["available"] is True


def test_inspect_php_reports_both_mysql_drivers_unavailable(
    monkeypatch,
):
    from psamt.inspectors import php

    monkeypatch.setattr(
        php.shutil,
        "which",
        lambda command: "/usr/bin/php",
    )
    monkeypatch.setattr(
        php,
        "run_readonly",
        mock_inspect_php_run_readonly({
            "mysqli": {
                "returncode": 1,
                "stdout": "",
                "stderr": "Extension not found",
            },
            "pdo_mysql": {
                "returncode": 1,
                "stdout": "",
                "stderr": "Extension not found",
            },
        }),
    )

    result = php.inspect_php()

    assert result["mysql"] == {
        "mysqli": {"available": False, "summary": None},
        "pdo_mysql": {"available": False, "summary": None},
    }


def test_inspect_php_without_php_cli_skips_mysql_inspection(
    monkeypatch,
):
    from psamt.inspectors import php

    monkeypatch.setattr(
        php.shutil,
        "which",
        lambda command: None,
    )
    monkeypatch.setattr(
        php,
        "run_readonly",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            AssertionError("run_readonly must not be called")
        ),
    )

    result = php.inspect_php()

    assert result["available"] is False
    assert result["mysql"] == {}
    assert result["errors"] == [
        "PHP CLI binary not found in PATH"
    ]


def test_inspect_php_handles_mysql_ri_failure_and_timeout(
    monkeypatch,
):
    from psamt.inspectors import php

    monkeypatch.setattr(
        php.shutil,
        "which",
        lambda command: "/usr/bin/php",
    )
    monkeypatch.setattr(
        php,
        "run_readonly",
        mock_inspect_php_run_readonly({
            "mysqli": {
                "returncode": 1,
                "stdout": "partial output",
                "stderr": "Command failed",
            },
            "pdo_mysql": {
                "returncode": None,
                "stdout": "",
                "stderr": "timed out",
            },
        }),
    )

    result = php.inspect_php()

    assert result["mysql"]["mysqli"] == {
        "available": False,
        "summary": None,
    }
    assert result["mysql"]["pdo_mysql"] == {
        "available": False,
        "summary": None,
        "indeterminate": True,
        "error": "timed out",
    }


def test_inspect_php_truncates_mysql_driver_summary(monkeypatch):
    from psamt.inspectors import php

    long_summary = "x" * 1500

    monkeypatch.setattr(
        php.shutil,
        "which",
        lambda command: "/usr/bin/php",
    )
    monkeypatch.setattr(
        php,
        "run_readonly",
        mock_inspect_php_run_readonly({
            "mysqli": {
                "returncode": 0,
                "stdout": long_summary,
                "stderr": "",
            },
            "pdo_mysql": {
                "returncode": 0,
                "stdout": "short",
                "stderr": "",
            },
        }),
    )

    result = php.inspect_php()

    assert len(result["mysql"]["mysqli"]["summary"]) == 1200
    assert result["mysql"]["mysqli"]["summary"] == "x" * 1200
    assert result["mysql"]["pdo_mysql"]["summary"] == "short"


def test_run_readonly_returns_safe_result_on_php_timeout(
    monkeypatch,
):
    import subprocess

    from psamt.inspectors import php

    def fake_run(*args, **kwargs):
        raise subprocess.TimeoutExpired(
            args[0],
            kwargs.get("timeout", 8),
        )

    monkeypatch.setattr(php.subprocess, "run", fake_run)

    result = php.run_readonly(["php", "--ri", "mysqli"])

    assert result["returncode"] is None
    assert result["stdout"] == ""
    assert result["stderr"]


def test_run_readonly_returns_safe_result_on_oserror(monkeypatch):
    from psamt.inspectors import php

    def fake_run(*args, **kwargs):
        raise OSError("No such file or directory")

    monkeypatch.setattr(php.subprocess, "run", fake_run)

    result = php.run_readonly(["php", "--ri", "mysqli"])

    assert result["returncode"] is None
    assert result["stdout"] == ""
    assert result["stderr"] == "No such file or directory"


def test_inspect_php_reports_both_postgresql_drivers_available(
    monkeypatch,
):
    from psamt.inspectors import php

    monkeypatch.setattr(
        php.shutil,
        "which",
        lambda command: "/usr/bin/php",
    )
    monkeypatch.setattr(
        php,
        "run_readonly",
        mock_inspect_php_run_readonly({
            "pgsql": {
                "returncode": 0,
                "stdout": "pgsql support => enabled",
                "stderr": "",
            },
            "pdo_pgsql": {
                "returncode": 0,
                "stdout": "PDO Driver for PostgreSQL => enabled",
                "stderr": "",
            },
        }),
    )

    result = php.inspect_php()

    assert result["postgresql"]["pgsql"] == {
        "available": True,
        "summary": "pgsql support => enabled",
    }
    assert result["postgresql"]["pdo_pgsql"] == {
        "available": True,
        "summary": "PDO Driver for PostgreSQL => enabled",
    }


def test_inspect_php_reports_only_pgsql_available(monkeypatch):
    from psamt.inspectors import php

    monkeypatch.setattr(
        php.shutil,
        "which",
        lambda command: "/usr/bin/php",
    )
    monkeypatch.setattr(
        php,
        "run_readonly",
        mock_inspect_php_run_readonly({
            "pgsql": {
                "returncode": 0,
                "stdout": "pgsql support => enabled",
                "stderr": "",
            },
            "pdo_pgsql": {
                "returncode": 1,
                "stdout": "",
                "stderr": "Extension not found",
            },
        }),
    )

    result = php.inspect_php()

    assert result["postgresql"]["pgsql"]["available"] is True
    assert result["postgresql"]["pdo_pgsql"] == {
        "available": False,
        "summary": None,
    }


def test_inspect_php_reports_only_pdo_pgsql_available(monkeypatch):
    from psamt.inspectors import php

    monkeypatch.setattr(
        php.shutil,
        "which",
        lambda command: "/usr/bin/php",
    )
    monkeypatch.setattr(
        php,
        "run_readonly",
        mock_inspect_php_run_readonly({
            "pgsql": {
                "returncode": 1,
                "stdout": "",
                "stderr": "Extension not found",
            },
            "pdo_pgsql": {
                "returncode": 0,
                "stdout": "PDO Driver for PostgreSQL => enabled",
                "stderr": "",
            },
        }),
    )

    result = php.inspect_php()

    assert result["postgresql"]["pgsql"] == {
        "available": False,
        "summary": None,
    }
    assert result["postgresql"]["pdo_pgsql"]["available"] is True


def test_inspect_php_reports_both_postgresql_drivers_unavailable(
    monkeypatch,
):
    from psamt.inspectors import php

    monkeypatch.setattr(
        php.shutil,
        "which",
        lambda command: "/usr/bin/php",
    )
    monkeypatch.setattr(
        php,
        "run_readonly",
        mock_inspect_php_run_readonly({
            "pgsql": {
                "returncode": 1,
                "stdout": "",
                "stderr": "Extension not found",
            },
            "pdo_pgsql": {
                "returncode": 1,
                "stdout": "",
                "stderr": "Extension not found",
            },
        }),
    )

    result = php.inspect_php()

    assert result["postgresql"] == {
        "pgsql": {"available": False, "summary": None},
        "pdo_pgsql": {"available": False, "summary": None},
    }


def test_inspect_php_without_php_cli_has_empty_postgresql_inventory(
    monkeypatch,
):
    from psamt.inspectors import php

    monkeypatch.setattr(
        php.shutil,
        "which",
        lambda command: None,
    )
    monkeypatch.setattr(
        php,
        "run_readonly",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            AssertionError("run_readonly must not be called")
        ),
    )

    result = php.inspect_php()

    assert result["available"] is False
    assert result["mysql"] == {}
    assert result["postgresql"] == {}


def test_inspect_php_handles_postgresql_ri_nonzero_result(
    monkeypatch,
):
    from psamt.inspectors import php

    monkeypatch.setattr(
        php.shutil,
        "which",
        lambda command: "/usr/bin/php",
    )
    monkeypatch.setattr(
        php,
        "run_readonly",
        mock_inspect_php_run_readonly({
            "pgsql": {
                "returncode": 1,
                "stdout": "partial output",
                "stderr": "Command failed",
            },
            "pdo_pgsql": {
                "returncode": 2,
                "stdout": "",
                "stderr": "Extension not found",
            },
        }),
    )

    result = php.inspect_php()

    assert result["postgresql"]["pgsql"] == {
        "available": False,
        "summary": None,
    }
    assert result["postgresql"]["pdo_pgsql"] == {
        "available": False,
        "summary": None,
    }


def test_inspect_php_handles_postgresql_ri_timeout_result(
    monkeypatch,
):
    from psamt.inspectors import php

    monkeypatch.setattr(
        php.shutil,
        "which",
        lambda command: "/usr/bin/php",
    )
    monkeypatch.setattr(
        php,
        "run_readonly",
        mock_inspect_php_run_readonly({
            "pgsql": {
                "returncode": 0,
                "stdout": "pgsql support => enabled",
                "stderr": "",
            },
            "pdo_pgsql": {
                "returncode": None,
                "stdout": "",
                "stderr": "timed out",
            },
        }),
    )

    result = php.inspect_php()

    assert result["postgresql"]["pgsql"]["available"] is True
    assert result["postgresql"]["pdo_pgsql"] == {
        "available": False,
        "summary": None,
        "indeterminate": True,
    }


def test_inspect_php_truncates_postgresql_driver_summary(
    monkeypatch,
):
    from psamt.inspectors import php

    long_summary = "y" * 1500

    monkeypatch.setattr(
        php.shutil,
        "which",
        lambda command: "/usr/bin/php",
    )
    monkeypatch.setattr(
        php,
        "run_readonly",
        mock_inspect_php_run_readonly({
            "pgsql": {
                "returncode": 0,
                "stdout": long_summary,
                "stderr": "",
            },
            "pdo_pgsql": {
                "returncode": 0,
                "stdout": "short",
                "stderr": "",
            },
        }),
    )

    result = php.inspect_php()

    assert len(result["postgresql"]["pgsql"]["summary"]) == 1200
    assert result["postgresql"]["pgsql"]["summary"] == "y" * 1200
    assert result["postgresql"]["pdo_pgsql"]["summary"] == "short"


def test_inspect_php_preserves_mysql_inventory_with_postgresql(
    monkeypatch,
):
    from psamt.inspectors import php

    monkeypatch.setattr(
        php.shutil,
        "which",
        lambda command: "/usr/bin/php",
    )
    monkeypatch.setattr(
        php,
        "run_readonly",
        mock_inspect_php_run_readonly({
            "mysqli": {
                "returncode": 0,
                "stdout": "mysqli support => enabled",
                "stderr": "",
            },
            "pdo_mysql": {
                "returncode": 0,
                "stdout": "PDO Driver for MySQL => enabled",
                "stderr": "",
            },
            "pgsql": {
                "returncode": 0,
                "stdout": "pgsql support => enabled",
                "stderr": "",
            },
            "pdo_pgsql": {
                "returncode": 0,
                "stdout": "PDO Driver for PostgreSQL => enabled",
                "stderr": "",
            },
        }),
    )

    result = php.inspect_php()

    assert result["mysql"] == {
        "mysqli": {
            "available": True,
            "summary": "mysqli support => enabled",
        },
        "pdo_mysql": {
            "available": True,
            "summary": "PDO Driver for MySQL => enabled",
        },
    }
    assert result["postgresql"] == {
        "pgsql": {
            "available": True,
            "summary": "pgsql support => enabled",
        },
        "pdo_pgsql": {
            "available": True,
            "summary": "PDO Driver for PostgreSQL => enabled",
        },
    }


def test_inspect_php_marks_postgresql_indeterminate_when_inventory_fails(
    monkeypatch,
):
    from psamt.inspectors import php

    base = mock_inspect_php_run_readonly({
        "pgsql": {
            "returncode": 1,
            "stdout": "",
            "stderr": "Extension not found",
        },
        "pdo_pgsql": {
            "returncode": 1,
            "stdout": "",
            "stderr": "Extension not found",
        },
    })

    def fake_run_readonly(args, timeout=8):
        if args[-1] == "-m":
            return {
                "returncode": None,
                "stdout": "",
                "stderr": "timed out",
            }

        return base(args, timeout)

    monkeypatch.setattr(
        php.shutil,
        "which",
        lambda command: "/usr/bin/php",
    )
    monkeypatch.setattr(php, "run_readonly", fake_run_readonly)

    result = php.inspect_php()

    assert result["postgresql"] == {
        "pgsql": {
            "available": False,
            "summary": None,
            "indeterminate": True,
        },
        "pdo_pgsql": {
            "available": False,
            "summary": None,
            "indeterminate": True,
        },
    }


def test_inspect_php_marks_postgresql_indeterminate_on_inconsistent_inventory(
    monkeypatch,
):
    from psamt.inspectors import php

    base = mock_inspect_php_run_readonly({
        "pgsql": {
            "returncode": 1,
            "stdout": "",
            "stderr": "Extension query failed",
        },
        "pdo_pgsql": {
            "returncode": 1,
            "stdout": "",
            "stderr": "Extension not found",
        },
    })

    def fake_run_readonly(args, timeout=8):
        if args[-1] == "-m":
            return {
                "returncode": 0,
                "stdout": "[PHP Modules]\npgsql\n",
                "stderr": "",
            }

        return base(args, timeout)

    monkeypatch.setattr(
        php.shutil,
        "which",
        lambda command: "/usr/bin/php",
    )
    monkeypatch.setattr(php, "run_readonly", fake_run_readonly)

    result = php.inspect_php()

    assert result["postgresql"]["pgsql"] == {
        "available": False,
        "summary": None,
        "indeterminate": True,
    }
    assert result["postgresql"]["pdo_pgsql"] == {
        "available": False,
        "summary": None,
    }


def _inspect_php_with_pdo(monkeypatch, pdo_response):
    from psamt.inspectors import php

    monkeypatch.setattr(
        php.shutil,
        "which",
        lambda command: "/usr/bin/php",
    )
    monkeypatch.setattr(
        php,
        "run_readonly",
        mock_inspect_php_run_readonly(
            pdo_response=pdo_response,
        ),
    )

    return php.inspect_php()


def _pdo_json_response(payload, returncode=0, stderr=""):
    return {
        "returncode": returncode,
        "stdout": json.dumps(payload),
        "stderr": stderr,
    }


def test_inspect_php_without_php_cli_has_empty_pdo_inventory(
    monkeypatch,
):
    from psamt.inspectors import php

    monkeypatch.setattr(
        php.shutil,
        "which",
        lambda command: None,
    )
    monkeypatch.setattr(
        php,
        "run_readonly",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            AssertionError("run_readonly must not be called")
        ),
    )

    result = php.inspect_php()

    assert result["pdo"] == {}


def test_inspect_php_reports_pdo_available_with_mysql_and_pgsql(
    monkeypatch,
):
    result = _inspect_php_with_pdo(
        monkeypatch,
        _pdo_json_response({
            "pdo_available": True,
            "drivers": ["mysql", "pgsql"],
        }),
    )

    assert result["pdo"] == {
        "available": True,
        "drivers": ["mysql", "pgsql"],
    }


def test_inspect_php_reports_pdo_available_with_other_drivers(
    monkeypatch,
):
    result = _inspect_php_with_pdo(
        monkeypatch,
        _pdo_json_response({
            "pdo_available": True,
            "drivers": ["sqlite", "mysql", "pgsql"],
        }),
    )

    assert result["pdo"] == {
        "available": True,
        "drivers": ["sqlite", "mysql", "pgsql"],
    }


def test_inspect_php_reports_pdo_available_with_empty_drivers(
    monkeypatch,
):
    result = _inspect_php_with_pdo(
        monkeypatch,
        _pdo_json_response({
            "pdo_available": True,
            "drivers": [],
        }),
    )

    assert result["pdo"] == {
        "available": True,
        "drivers": [],
    }


def test_inspect_php_reports_pdo_confirmed_unavailable(monkeypatch):
    result = _inspect_php_with_pdo(
        monkeypatch,
        _pdo_json_response({
            "pdo_available": False,
            "drivers": [],
        }),
    )

    assert result["pdo"] == {
        "available": False,
        "drivers": [],
    }


def test_inspect_php_marks_pdo_indeterminate_on_nonzero_exit(
    monkeypatch,
):
    result = _inspect_php_with_pdo(
        monkeypatch,
        _pdo_json_response(
            {
                "pdo_available": True,
                "drivers": ["mysql"],
            },
            returncode=1,
            stderr="x" * 1000,
        ),
    )

    pdo = result["pdo"]
    assert pdo["available"] is None
    assert pdo["drivers"] == []
    assert pdo["indeterminate"] is True
    assert pdo["error"] == "x" * 200


def test_inspect_php_marks_pdo_indeterminate_on_timeout(monkeypatch):
    result = _inspect_php_with_pdo(
        monkeypatch,
        {
            "returncode": None,
            "stdout": "",
            "stderr": "timed out",
        },
    )

    assert result["pdo"] == {
        "available": None,
        "drivers": [],
        "indeterminate": True,
        "error": "timed out",
    }


def test_inspect_php_marks_pdo_indeterminate_on_oserror(monkeypatch):
    result = _inspect_php_with_pdo(
        monkeypatch,
        {
            "returncode": None,
            "stdout": "",
            "stderr": "No such file or directory",
        },
    )

    assert result["pdo"] == {
        "available": None,
        "drivers": [],
        "indeterminate": True,
        "error": "No such file or directory",
    }


def test_inspect_php_marks_pdo_indeterminate_on_empty_stdout(
    monkeypatch,
):
    result = _inspect_php_with_pdo(
        monkeypatch,
        {
            "returncode": 0,
            "stdout": "",
            "stderr": "",
        },
    )

    assert result["pdo"]["available"] is None
    assert result["pdo"]["indeterminate"] is True
    assert result["pdo"]["error"]


def test_inspect_php_marks_pdo_indeterminate_on_invalid_json(
    monkeypatch,
):
    result = _inspect_php_with_pdo(
        monkeypatch,
        {
            "returncode": 0,
            "stdout": "{invalid json",
            "stderr": "",
        },
    )

    assert result["pdo"]["available"] is None
    assert result["pdo"]["indeterminate"] is True
    assert result["pdo"]["error"]


def test_inspect_php_marks_pdo_indeterminate_on_non_object_json(
    monkeypatch,
):
    for payload in ([], "mysql", 42, True, None):
        result = _inspect_php_with_pdo(
            monkeypatch,
            _pdo_json_response(payload),
        )

        assert result["pdo"]["available"] is None
        assert result["pdo"]["indeterminate"] is True
        assert result["pdo"]["error"]


def test_inspect_php_marks_pdo_indeterminate_on_missing_fields(
    monkeypatch,
):
    for payload in (
        {},
        {"pdo_available": True},
        {"drivers": []},
    ):
        result = _inspect_php_with_pdo(
            monkeypatch,
            _pdo_json_response(payload),
        )

        assert result["pdo"]["available"] is None
        assert result["pdo"]["indeterminate"] is True
        assert result["pdo"]["error"]


def test_inspect_php_marks_pdo_indeterminate_on_wrong_field_types(
    monkeypatch,
):
    for payload in (
        {"pdo_available": "true", "drivers": []},
        {"pdo_available": 1, "drivers": []},
        {"pdo_available": True, "drivers": "mysql"},
        {"pdo_available": True, "drivers": {}},
        {"pdo_available": True, "drivers": None},
    ):
        result = _inspect_php_with_pdo(
            monkeypatch,
            _pdo_json_response(payload),
        )

        assert result["pdo"]["available"] is None
        assert result["pdo"]["indeterminate"] is True
        assert result["pdo"]["error"]


def test_inspect_php_marks_pdo_indeterminate_on_non_string_drivers(
    monkeypatch,
):
    for drivers in (
        ["mysql", 123],
        [None],
        [["mysql"]],
    ):
        result = _inspect_php_with_pdo(
            monkeypatch,
            _pdo_json_response({
                "pdo_available": True,
                "drivers": drivers,
            }),
        )

        assert result["pdo"]["available"] is None
        assert result["pdo"]["indeterminate"] is True
        assert result["pdo"]["error"]


def test_inspect_php_marks_pdo_indeterminate_when_unavailable_with_drivers(
    monkeypatch,
):
    result = _inspect_php_with_pdo(
        monkeypatch,
        _pdo_json_response({
            "pdo_available": False,
            "drivers": ["mysql"],
        }),
    )

    assert result["pdo"]["available"] is None
    assert result["pdo"]["drivers"] == []
    assert result["pdo"]["indeterminate"] is True
    assert result["pdo"]["error"]


def test_inspect_php_pdo_probe_preserves_mysql_and_postgresql_inventory(
    monkeypatch,
):
    from psamt.inspectors import php

    monkeypatch.setattr(
        php.shutil,
        "which",
        lambda command: "/usr/bin/php",
    )
    monkeypatch.setattr(
        php,
        "run_readonly",
        mock_inspect_php_run_readonly(
            driver_responses={
                "mysqli": {
                    "returncode": 0,
                    "stdout": "mysqli support => enabled",
                    "stderr": "",
                },
                "pdo_mysql": {
                    "returncode": 0,
                    "stdout": "PDO Driver for MySQL => enabled",
                    "stderr": "",
                },
                "pgsql": {
                    "returncode": 0,
                    "stdout": "pgsql support => enabled",
                    "stderr": "",
                },
                "pdo_pgsql": {
                    "returncode": 0,
                    "stdout": "PDO Driver for PostgreSQL => enabled",
                    "stderr": "",
                },
            },
            pdo_response=_pdo_json_response({
                "pdo_available": True,
                "drivers": ["mysql", "pgsql"],
            }),
        ),
    )

    result = php.inspect_php()

    assert result["mysql"] == {
        "mysqli": {
            "available": True,
            "summary": "mysqli support => enabled",
        },
        "pdo_mysql": {
            "available": True,
            "summary": "PDO Driver for MySQL => enabled",
        },
    }
    assert result["postgresql"] == {
        "pgsql": {
            "available": True,
            "summary": "pgsql support => enabled",
        },
        "pdo_pgsql": {
            "available": True,
            "summary": "PDO Driver for PostgreSQL => enabled",
        },
    }
    assert result["pdo"] == {
        "available": True,
        "drivers": ["mysql", "pgsql"],
    }


def _inspect_php_with_mysql_responses(
    monkeypatch,
    modules_response=None,
    driver_responses=None,
):
    from psamt.inspectors import php

    monkeypatch.setattr(
        php.shutil,
        "which",
        lambda command: "/usr/bin/php",
    )
    monkeypatch.setattr(
        php,
        "run_readonly",
        mock_inspect_php_run_readonly(
            driver_responses=driver_responses or {
                "mysqli": {
                    "returncode": 1,
                    "stdout": "",
                    "stderr": "Extension not found",
                },
                "pdo_mysql": {
                    "returncode": 1,
                    "stdout": "",
                    "stderr": "Extension not found",
                },
            },
            modules_response=modules_response,
        ),
    )

    return php.inspect_php()


def test_inspect_php_parses_valid_module_inventory(monkeypatch):
    result = _inspect_php_with_mysql_responses(
        monkeypatch,
        modules_response={
            "returncode": 0,
            "stdout": (
                "[PHP Modules]\n"
                "mysqli\n"
                "pdo_mysql\n"
                "\n"
                "[Zend Modules]\n"
                "Zend OPcache\n"
            ),
            "stderr": "",
        },
    )

    assert result["extensions"] == [
        "Zend OPcache",
        "mysqli",
        "pdo_mysql",
    ]


def test_inspect_php_marks_mysql_indeterminate_when_inventory_fails(
    monkeypatch,
):
    result = _inspect_php_with_mysql_responses(
        monkeypatch,
        modules_response={
            "returncode": 1,
            "stdout": "",
            "stderr": "php -m failed",
        },
        driver_responses={
            "mysqli": {
                "returncode": 1,
                "stdout": "",
                "stderr": "query failed",
            },
            "pdo_mysql": {
                "returncode": 1,
                "stdout": "",
                "stderr": "query failed",
            },
        },
    )

    assert result["extensions"] == []
    assert result["mysql"] == {
        "mysqli": {
            "available": False,
            "summary": None,
            "indeterminate": True,
            "error": "query failed",
        },
        "pdo_mysql": {
            "available": False,
            "summary": None,
            "indeterminate": True,
            "error": "query failed",
        },
    }


def test_inspect_php_marks_mysql_indeterminate_on_invalid_inventory(
    monkeypatch,
):
    invalid_outputs = (
        "",
        "PHP\nmysqli\npdo_mysql\n",
        "[PHP Modules]\n",
        "[PHP Modules\nmysqli\npdo_mysql\n",
        "[PHP Modules]\nmysqli\npdo_mysql\n[Zend Modules",
    )

    for stdout in invalid_outputs:
        result = _inspect_php_with_mysql_responses(
            monkeypatch,
            modules_response={
                "returncode": 0,
                "stdout": stdout,
                "stderr": "",
            },
        )

        assert result["extensions"] == []
        assert result["mysql"]["mysqli"]["indeterminate"] is True
        assert result["mysql"]["pdo_mysql"]["indeterminate"] is True
        assert result["mysql"]["mysqli"]["available"] is False
        assert result["mysql"]["pdo_mysql"]["available"] is False


def test_inspect_php_marks_mysql_indeterminate_on_inconsistent_inventory(
    monkeypatch,
):
    result = _inspect_php_with_mysql_responses(
        monkeypatch,
        modules_response={
            "returncode": 0,
            "stdout": "[PHP Modules]\nmysqli\n",
            "stderr": "",
        },
        driver_responses={
            "mysqli": {
                "returncode": 1,
                "stdout": "",
                "stderr": "query failed",
            },
            "pdo_mysql": {
                "returncode": 1,
                "stdout": "",
                "stderr": "Extension not found",
            },
        },
    )

    assert result["mysql"]["mysqli"] == {
        "available": False,
        "summary": None,
        "indeterminate": True,
        "error": "query failed",
    }
    assert result["mysql"]["pdo_mysql"] == {
        "available": False,
        "summary": None,
    }


def test_inspect_php_marks_mysql_indeterminate_on_oserror(
    monkeypatch,
):
    result = _inspect_php_with_mysql_responses(
        monkeypatch,
        driver_responses={
            "mysqli": {
                "returncode": None,
                "stdout": "",
                "stderr": "No such file or directory",
            },
            "pdo_mysql": {
                "returncode": None,
                "stdout": "",
                "stderr": "No such file or directory",
            },
        },
    )

    assert result["mysql"] == {
        "mysqli": {
            "available": False,
            "summary": None,
            "indeterminate": True,
            "error": "No such file or directory",
        },
        "pdo_mysql": {
            "available": False,
            "summary": None,
            "indeterminate": True,
            "error": "No such file or directory",
        },
    }


def test_parse_extension_inventory_accepts_php_only_section():
    from psamt.inspectors import php

    result = php._parse_extension_inventory(
        "[PHP Modules]\npdo_mysql\nmysqli\nmysqli\n"
    )

    assert result == ["mysqli", "pdo_mysql"]


def test_parse_extension_inventory_accepts_php_and_zend_sections():
    from psamt.inspectors import php

    result = php._parse_extension_inventory(
        "[PHP Modules]\nmysqli\n\n[Zend Modules]\nZend OPcache\n"
    )

    assert result == ["Zend OPcache", "mysqli"]


def test_parse_extension_inventory_rejects_unknown_section_header():
    from psamt.inspectors import php

    result = php._parse_extension_inventory(
        "[PHP Modules]\nmysqli\n[Unexpected Section]\nother\n"
    )

    assert result is None


def test_parse_extension_inventory_rejects_malformed_section_header():
    from psamt.inspectors import php

    for stdout in (
        "[PHP Modules\nmysqli\n",
        "[PHP Modules]\nmysqli\n[Zend Modules\n",
        "[PHP Modules]\nmysqli\nZend Modules]\n",
    ):
        assert php._parse_extension_inventory(stdout) is None


def test_parse_extension_inventory_rejects_empty_inventory():
    from psamt.inspectors import php

    assert php._parse_extension_inventory("") is None
    assert php._parse_extension_inventory("   \n\n") is None


def test_parse_extension_inventory_rejects_inventory_without_modules():
    from psamt.inspectors import php

    assert php._parse_extension_inventory(
        "[PHP Modules]\n"
    ) is None
    assert php._parse_extension_inventory(
        "[PHP Modules]\n\n[Zend Modules]\n"
    ) is None


def test_inspect_php_marks_mysqli_indeterminate_on_conflicting_evidence(
    monkeypatch,
):
    result = _inspect_php_with_mysql_responses(
        monkeypatch,
        modules_response={
            "returncode": 0,
            "stdout": "[PHP Modules]\nCore\n",
            "stderr": "",
        },
        driver_responses={
            "mysqli": {
                "returncode": 0,
                "stdout": "mysqli support => enabled",
                "stderr": "",
            },
            "pdo_mysql": {
                "returncode": 1,
                "stdout": "",
                "stderr": "Extension not found",
            },
        },
    )

    assert result["mysql"]["mysqli"] == {
        "available": False,
        "summary": None,
        "indeterminate": True,
        "error": (
            "php --ri mysqli reported available but "
            "php -m did not list the extension"
        ),
    }
    assert result["mysql"]["pdo_mysql"] == {
        "available": False,
        "summary": None,
    }


def test_inspect_php_marks_pdo_mysql_indeterminate_on_conflicting_evidence(
    monkeypatch,
):
    result = _inspect_php_with_mysql_responses(
        monkeypatch,
        modules_response={
            "returncode": 0,
            "stdout": "[PHP Modules]\nCore\n",
            "stderr": "",
        },
        driver_responses={
            "mysqli": {
                "returncode": 1,
                "stdout": "",
                "stderr": "Extension not found",
            },
            "pdo_mysql": {
                "returncode": 0,
                "stdout": "PDO Driver for MySQL => enabled",
                "stderr": "",
            },
        },
    )

    assert result["mysql"]["mysqli"] == {
        "available": False,
        "summary": None,
    }
    assert result["mysql"]["pdo_mysql"] == {
        "available": False,
        "summary": None,
        "indeterminate": True,
        "error": (
            "php --ri pdo_mysql reported available but "
            "php -m did not list the extension"
        ),
    }


def test_inspect_php_accepts_mysql_available_when_inventory_lists_extensions(
    monkeypatch,
):
    result = _inspect_php_with_mysql_responses(
        monkeypatch,
        modules_response={
            "returncode": 0,
            "stdout": (
                "[PHP Modules]\n"
                "mysqli\n"
                "pdo_mysql\n"
            ),
            "stderr": "",
        },
        driver_responses={
            "mysqli": {
                "returncode": 0,
                "stdout": "mysqli support => enabled",
                "stderr": "",
            },
            "pdo_mysql": {
                "returncode": 0,
                "stdout": "PDO Driver for MySQL => enabled",
                "stderr": "",
            },
        },
    )

    assert result["mysql"]["mysqli"] == {
        "available": True,
        "summary": "mysqli support => enabled",
    }
    assert result["mysql"]["pdo_mysql"] == {
        "available": True,
        "summary": "PDO Driver for MySQL => enabled",
    }


def test_inspect_php_accepts_mysql_available_when_inventory_is_invalid(
    monkeypatch,
):
    result = _inspect_php_with_mysql_responses(
        monkeypatch,
        modules_response={
            "returncode": 0,
            "stdout": "[PHP Modules]\nCore\n[Unexpected Section]\n",
            "stderr": "",
        },
        driver_responses={
            "mysqli": {
                "returncode": 0,
                "stdout": "mysqli support => enabled",
                "stderr": "",
            },
            "pdo_mysql": {
                "returncode": 0,
                "stdout": "PDO Driver for MySQL => enabled",
                "stderr": "",
            },
        },
    )

    assert result["extensions"] == []
    assert result["mysql"]["mysqli"] == {
        "available": True,
        "summary": "mysqli support => enabled",
    }
    assert result["mysql"]["pdo_mysql"] == {
        "available": True,
        "summary": "PDO Driver for MySQL => enabled",
    }


def test_inspect_php_marks_postgresql_indeterminate_on_conflicting_evidence(
    monkeypatch,
):
    result = _inspect_php_with_mysql_responses(
        monkeypatch,
        modules_response={
            "returncode": 0,
            "stdout": "[PHP Modules]\nCore\n",
            "stderr": "",
        },
        driver_responses={
            "pgsql": {
                "returncode": 0,
                "stdout": "pgsql support => enabled",
                "stderr": "",
            },
            "pdo_pgsql": {
                "returncode": 0,
                "stdout": "PDO Driver for PostgreSQL => enabled",
                "stderr": "",
            },
        },
    )

    assert result["postgresql"]["pgsql"] == {
        "available": False,
        "summary": None,
        "indeterminate": True,
        "error": (
            "php --ri pgsql reported available but "
            "php -m did not list the extension"
        ),
    }
    assert result["postgresql"]["pdo_pgsql"] == {
        "available": False,
        "summary": None,
        "indeterminate": True,
        "error": (
            "php --ri pdo_pgsql reported available but "
            "php -m did not list the extension"
        ),
    }


def test_inspect_php_accepts_postgresql_available_when_inventory_lists(
    monkeypatch,
):
    result = _inspect_php_with_mysql_responses(
        monkeypatch,
        modules_response={
            "returncode": 0,
            "stdout": (
                "[PHP Modules]\n"
                "pgsql\n"
                "pdo_pgsql\n"
            ),
            "stderr": "",
        },
        driver_responses={
            "pgsql": {
                "returncode": 0,
                "stdout": "pgsql support => enabled",
                "stderr": "",
            },
            "pdo_pgsql": {
                "returncode": 0,
                "stdout": "PDO Driver for PostgreSQL => enabled",
                "stderr": "",
            },
        },
    )

    assert result["postgresql"]["pgsql"] == {
        "available": True,
        "summary": "pgsql support => enabled",
    }
    assert result["postgresql"]["pdo_pgsql"] == {
        "available": True,
        "summary": "PDO Driver for PostgreSQL => enabled",
    }


def test_parse_extension_inventory_rejects_repeated_php_section_header():
    from psamt.inspectors import php

    result = php._parse_extension_inventory(
        "[PHP Modules]\n"
        "mysqli\n"
        "[Zend Modules]\n"
        "Zend OPcache\n"
        "[PHP Modules]\n"
        "pdo_mysql\n"
    )

    assert result is None


def test_parse_extension_inventory_rejects_repeated_zend_section_header():
    from psamt.inspectors import php

    result = php._parse_extension_inventory(
        "[PHP Modules]\n"
        "mysqli\n"
        "[Zend Modules]\n"
        "Zend OPcache\n"
        "[Zend Modules]\n"
        "Another Module\n"
    )

    assert result is None
