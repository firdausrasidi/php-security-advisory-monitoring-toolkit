from psamt.inspectors.php import (
    inspect_opcache,
    inspect_opcache_file_cache,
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
