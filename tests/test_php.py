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
