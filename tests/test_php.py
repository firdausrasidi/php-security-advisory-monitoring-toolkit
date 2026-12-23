from psamt.inspectors.php import inspect_opcache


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
