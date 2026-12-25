
from psamt.rules import evaluate, is_world_writable


def test_display_errors_creates_medium_finding():
    php = {
        "available": True,
        "directives": {"display_errors": "1"},
        "opcache": {"Zend OPcache": {"available": True}},
        "mysql": {
            "mysqli": {"available": True},
            "pdo_mysql": {"available": True},
        },
    }

    result = evaluate(
        php,
        {"active_services": ["php-fpm"], "config_files": []},
    )

    assert any(
        x["rule_id"] == "PHP-004"
        and x["severity"] == "MEDIUM"
        for x in result
    )


def test_no_php_cli_is_reported():
    result = evaluate({"available": False}, {})

    assert any(x["rule_id"] == "PHP-000" for x in result)


def test_fpm_is_not_reported_missing_when_active_service_exists():
    result = evaluate(
        {"available": False},
        {
            "active_services": ["php-fpm"],
            "config_files": [],
        },
    )

    assert not any(x["rule_id"] == "FPM-000" for x in result)


def test_fpm_checks_continue_when_php_cli_is_missing():
    result = evaluate(
        {"available": False},
        {
            "active_services": ["php-fpm"],
            "config_files": [
                {
                    "path": "/etc/php-fpm.d/www.conf",
                    "settings": [
                        {
                            "section": "www",
                            "key": "listen",
                            "value": "0.0.0.0:9000",
                        }
                    ],
                }
            ],
        },
    )

    rule_ids = [x["rule_id"] for x in result]

    assert "PHP-000" in rule_ids
    assert "FPM-002" in rule_ids


def test_fpm_wildcard_listener_requires_review():
    result = evaluate(
        {"available": True},
        {
            "active_services": ["php-fpm"],
            "config_files": [
                {
                    "path": "/etc/php-fpm.d/www.conf",
                    "settings": [
                        {
                            "section": "www",
                            "key": "listen",
                            "value": "0.0.0.0:9000",
                        }
                    ],
                }
            ],
        },
    )

    finding = next(
        x for x in result if x["rule_id"] == "FPM-002"
    )

    assert finding["status"] == "NEEDS_REVIEW"


def test_unix_socket_does_not_trigger_wildcard_finding():
    result = evaluate(
        {"available": True},
        {
            "active_services": ["php-fpm"],
            "config_files": [
                {
                    "path": "/etc/php-fpm.d/www.conf",
                    "settings": [
                        {
                            "section": "www",
                            "key": "listen",
                            "value": "/run/php-fpm/www.sock",
                        }
                    ],
                }
            ],
        },
    )

    assert not any(x["rule_id"] == "FPM-002" for x in result)


def test_fpm_configuration_read_error_requires_review():
    result = evaluate(
        {"available": True},
        {
            "active_services": ["php-fpm"],
            "config_files": [
                {
                    "path": "/etc/php-fpm.d/www.conf",
                    "error": "Permission denied",
                    "settings": [],
                }
            ],
        },
    )

    finding = next(
        x for x in result if x["rule_id"] == "FPM-003"
    )

    assert finding["status"] == "NEEDS_REVIEW"


def test_fpm_include_error_requires_review():
    result = evaluate(
        {"available": True},
        {
            "active_services": ["php-fpm"],
            "config_files": [
                {
                    "path": "/etc/php-fpm.conf",
                    "settings": [],
                    "include_errors": [
                        {
                            "path": "/etc/php-fpm.conf",
                            "message": "Include pattern matched no files",
                        }
                    ],
                }
            ],
        },
    )

    finding = next(
        x for x in result if x["rule_id"] == "FPM-004"
    )

    assert finding["status"] == "NEEDS_REVIEW"


def test_is_world_writable_detects_world_writable_modes():
    assert is_world_writable("0o666") is True
    assert is_world_writable("0o777") is True
    assert is_world_writable("0o1777") is True


def test_is_world_writable_rejects_safe_modes():
    assert is_world_writable("0o640") is False
    assert is_world_writable("0o750") is False
    assert is_world_writable("0o700") is False


def test_is_world_writable_handles_invalid_modes():
    assert is_world_writable(None) is False
    assert is_world_writable("") is False
    assert is_world_writable("invalid") is False
    assert is_world_writable("0o888") is False
    assert is_world_writable("0o10000") is False


def test_fpm_005_detects_world_writable_config_file():
    result = evaluate(
        {"available": True},
        {
            "config_files": [
                {
                    "path": "/etc/php-fpm.conf",
                    "settings": [],
                    "file_metadata": [
                        {
                            "path": "/etc/php-fpm.conf",
                            "mode": "0o666",
                            "parent_directories": [],
                        }
                    ],
                }
            ]
        },
    )

    findings = [x for x in result if x["rule_id"] == "FPM-005"]

    assert len(findings) == 1
    assert findings[0]["status"] == "NEEDS_REVIEW"
    assert "file" in findings[0]["title"].lower()


def test_fpm_005_detects_world_writable_config_directory():
    result = evaluate(
        {"available": True},
        {
            "config_files": [
                {
                    "path": "/etc/php-fpm.conf",
                    "settings": [],
                    "file_metadata": [
                        {
                            "path": "/etc/php-fpm.conf",
                            "mode": "0o640",
                            "parent_directories": [
                                {
                                    "path": "/etc",
                                    "mode": "0o777",
                                    "is_directory": True,
                                }
                            ],
                        }
                    ],
                }
            ]
        },
    )

    findings = [x for x in result if x["rule_id"] == "FPM-005"]

    assert len(findings) == 1
    assert findings[0]["status"] == "NEEDS_REVIEW"
    assert "directory" in findings[0]["title"].lower()


def test_fpm_005_does_not_flag_safe_permissions():
    result = evaluate(
        {"available": True},
        {
            "config_files": [
                {
                    "path": "/etc/php-fpm.conf",
                    "settings": [],
                    "file_metadata": [
                        {
                            "path": "/etc/php-fpm.conf",
                            "mode": "0o640",
                            "parent_directories": [
                                {
                                    "path": "/etc",
                                    "mode": "0o750",
                                    "is_directory": True,
                                }
                            ],
                        }
                    ],
                }
            ]
        },
    )

    assert not any(x["rule_id"] == "FPM-005" for x in result)


def test_fpm_005_deduplicates_repeated_config_file_metadata():
    result = evaluate(
        {"available": True},
        {
            "config_files": [
                {
                    "path": "/etc/php-fpm.conf",
                    "settings": [],
                    "file_metadata": [
                        {
                            "path": "/etc/php-fpm.conf",
                            "mode": "0o666",
                            "parent_directories": [],
                        },
                        {
                            "path": "/etc/php-fpm.conf",
                            "mode": "0o666",
                            "parent_directories": [],
                        },
                    ],
                }
            ]
        },
    )

    findings = [
        x for x in result
        if x["rule_id"] == "FPM-005"
    ]

    assert len(findings) == 1


def test_fpm_005_deduplicates_shared_config_directory():
    shared_directory = {
        "path": "/etc/php-fpm.d",
        "mode": "0o777",
        "is_directory": True,
    }

    result = evaluate(
        {"available": True},
        {
            "config_files": [
                {
                    "path": "/etc/php-fpm.d/www.conf",
                    "settings": [],
                    "file_metadata": [
                        {
                            "path": "/etc/php-fpm.d/www.conf",
                            "mode": "0o640",
                            "parent_directories": [
                                shared_directory
                            ],
                        }
                    ],
                },
                {
                    "path": "/etc/php-fpm.d/monitoring.conf",
                    "settings": [],
                    "file_metadata": [
                        {
                            "path": "/etc/php-fpm.d/monitoring.conf",
                            "mode": "0o640",
                            "parent_directories": [
                                shared_directory
                            ],
                        }
                    ],
                },
            ]
        },
    )

    findings = [
        x for x in result
        if x["rule_id"] == "FPM-005"
    ]

    assert len(findings) == 1


def test_fpm_006_detects_root_pool_user():
    result = evaluate(
        {"available": True},
        {
            "config_files": [
                {
                    "path": "/etc/php-fpm.d/www.conf",
                    "settings": [
                        {
                            "source": "/etc/php-fpm.d/www.conf",
                            "section": "www",
                            "key": "user",
                            "value": "root",
                        }
                    ],
                }
            ]
        },
    )

    findings = [
        x for x in result if x["rule_id"] == "FPM-006"
    ]

    assert len(findings) == 1
    assert findings[0]["severity"] == "HIGH"
    assert findings[0]["status"] == "NEEDS_REVIEW"


def test_fpm_006_detects_numeric_root_user():
    for user_value in ("0", "0000"):
        result = evaluate(
            {"available": True},
            {
                "config_files": [
                    {
                        "path": "/etc/php-fpm.d/www.conf",
                        "settings": [
                            {
                                "source": "/etc/php-fpm.d/www.conf",
                                "section": "www",
                                "key": "user",
                                "value": user_value,
                            }
                        ],
                    }
                ]
            },
        )

        assert any(
            x["rule_id"] == "FPM-006"
            for x in result
        )


def test_fpm_006_does_not_flag_unprivileged_pool_user():
    result = evaluate(
        {"available": True},
        {
            "config_files": [
                {
                    "path": "/etc/php-fpm.d/www.conf",
                    "settings": [
                        {
                            "source": "/etc/php-fpm.d/www.conf",
                            "section": "www",
                            "key": "user",
                            "value": "apache",
                        }
                    ],
                }
            ]
        },
    )

    assert not any(
        x["rule_id"] == "FPM-006"
        for x in result
    )


def test_fpm_006_ignores_user_setting_without_pool_section():
    result = evaluate(
        {"available": True},
        {
            "config_files": [
                {
                    "path": "/etc/php-fpm.conf",
                    "settings": [
                        {
                            "source": "/etc/php-fpm.conf",
                            "section": None,
                            "key": "user",
                            "value": "root",
                        }
                    ],
                }
            ]
        },
    )

    assert not any(
        x["rule_id"] == "FPM-006"
        for x in result
    )


def test_fpm_006_deduplicates_repeated_root_pool_settings():
    result = evaluate(
        {"available": True},
        {
            "config_files": [
                {
                    "path": "/etc/php-fpm.d/www.conf",
                    "settings": [
                        {
                            "source": "/etc/php-fpm.d/www.conf",
                            "section": "www",
                            "key": "user",
                            "value": "root",
                        },
                        {
                            "source": "/etc/php-fpm.d/www.conf",
                            "section": "www",
                            "key": "user",
                            "value": "root",
                        },
                    ],
                }
            ]
        },
    )

    findings = [
        x for x in result if x["rule_id"] == "FPM-006"
    ]

    assert len(findings) == 1


def test_fpm_007_detects_clear_env_no():
    result = evaluate(
        {"available": True},
        {
            "config_files": [
                {
                    "path": "/etc/php-fpm.d/www.conf",
                    "settings": [
                        {
                            "source": "/etc/php-fpm.d/www.conf",
                            "section": "www",
                            "key": "clear_env",
                            "value": "no",
                        }
                    ],
                }
            ]
        },
    )

    findings = [
        x for x in result if x["rule_id"] == "FPM-007"
    ]

    assert len(findings) == 1
    assert findings[0]["severity"] == "MEDIUM"
    assert findings[0]["status"] == "NEEDS_REVIEW"


def test_fpm_007_detects_false_boolean_values():
    for value in ("0", "none", "false", "off", ""):
        result = evaluate(
            {"available": True},
            {
                "config_files": [
                    {
                        "path": "/etc/php-fpm.d/www.conf",
                        "settings": [
                            {
                                "source": "/etc/php-fpm.d/www.conf",
                                "section": "www",
                                "key": "clear_env",
                                "value": value,
                            }
                        ],
                    }
                ]
            },
        )

        assert any(
            x["rule_id"] == "FPM-007"
            for x in result
        ), f"Expected FPM-007 for clear_env={value!r}"


def test_fpm_007_does_not_flag_clear_env_yes():
    result = evaluate(
        {"available": True},
        {
            "config_files": [
                {
                    "path": "/etc/php-fpm.d/www.conf",
                    "settings": [
                        {
                            "source": "/etc/php-fpm.d/www.conf",
                            "section": "www",
                            "key": "clear_env",
                            "value": "yes",
                        }
                    ],
                }
            ]
        },
    )

    assert not any(
        x["rule_id"] == "FPM-007"
        for x in result
    )


def test_fpm_007_ignores_global_clear_env_setting():
    result = evaluate(
        {"available": True},
        {
            "config_files": [
                {
                    "path": "/etc/php-fpm.conf",
                    "settings": [
                        {
                            "source": "/etc/php-fpm.conf",
                            "section": None,
                            "key": "clear_env",
                            "value": "no",
                        }
                    ],
                }
            ]
        },
    )

    assert not any(
        x["rule_id"] == "FPM-007"
        for x in result
    )


def test_fpm_007_deduplicates_repeated_settings():
    result = evaluate(
        {"available": True},
        {
            "config_files": [
                {
                    "path": "/etc/php-fpm.d/www.conf",
                    "settings": [
                        {
                            "source": "/etc/php-fpm.d/www.conf",
                            "section": "www",
                            "key": "clear_env",
                            "value": "no",
                        },
                        {
                            "source": "/etc/php-fpm.d/www.conf",
                            "section": "www",
                            "key": "clear_env",
                            "value": "false",
                        },
                    ],
                }
            ]
        },
    )

    findings = [
        x for x in result if x["rule_id"] == "FPM-007"
    ]

    assert len(findings) == 1


def test_fpm_007_checks_pools_independently():
    result = evaluate(
        {"available": True},
        {
            "config_files": [
                {
                    "path": "/etc/php-fpm.d/pools.conf",
                    "settings": [
                        {
                            "source": "/etc/php-fpm.d/pools.conf",
                            "section": "www",
                            "key": "clear_env",
                            "value": "no",
                        },
                        {
                            "source": "/etc/php-fpm.d/pools.conf",
                            "section": "api",
                            "key": "clear_env",
                            "value": "yes",
                        },
                    ],
                }
            ]
        },
    )

    findings = [
        x for x in result if x["rule_id"] == "FPM-007"
    ]

    assert len(findings) == 1
    assert "www" in findings[0]["evidence"]


def test_opc_002_detects_disabled_timestamp_validation():
    php = {
        "available": True,
        "opcache": {
            "Zend OPcache": {"available": True},
            "configuration": {
                "opcache.validate_timestamps": "0",
            },
        },
        "mysql": {
            "mysqli": {"available": True},
            "pdo_mysql": {"available": True},
        },
    }

    result = evaluate(
        php,
        {"active_services": ["php-fpm"], "config_files": []},
    )

    finding = next(
        x for x in result if x["rule_id"] == "OPC-002"
    )

    assert finding["severity"] == "INFO"
    assert finding["status"] == "NEEDS_REVIEW"
    assert "PHP CLI configuration" in finding["evidence"]


def test_opc_002_does_not_flag_enabled_timestamp_validation():
    php = {
        "available": True,
        "opcache": {
            "Zend OPcache": {"available": True},
            "configuration": {
                "opcache.validate_timestamps": "1",
            },
        },
        "mysql": {
            "mysqli": {"available": True},
            "pdo_mysql": {"available": True},
        },
    }

    result = evaluate(
        php,
        {"active_services": ["php-fpm"], "config_files": []},
    )

    assert not any(
        x["rule_id"] == "OPC-002" for x in result
    )


def test_opc_002_does_not_flag_when_opcache_is_unavailable():
    php = {
        "available": True,
        "opcache": {
            "Zend OPcache": {"available": False},
            "configuration": {
                "opcache.validate_timestamps": "0",
            },
        },
        "mysql": {
            "mysqli": {"available": True},
            "pdo_mysql": {"available": True},
        },
    }

    result = evaluate(
        php,
        {"active_services": ["php-fpm"], "config_files": []},
    )

    assert not any(
        x["rule_id"] == "OPC-002" for x in result
    )


def test_opc_003_detects_opcache_disabled_for_cli():
    php = {
        "available": True,
        "opcache": {
            "Zend OPcache": {"available": True},
            "enabled_for_cli": False,
            "configuration": {},
        },
        "mysql": {
            "mysqli": {"available": True},
            "pdo_mysql": {"available": True},
        },
    }

    result = evaluate(
        php,
        {"active_services": ["php-fpm"], "config_files": []},
    )

    finding = next(
        x for x in result if x["rule_id"] == "OPC-003"
    )

    assert finding["severity"] == "INFO"
    assert finding["status"] == "NEEDS_REVIEW"
    assert "PHP CLI" in finding["evidence"]
    assert "PHP-FPM" in finding["recommendation"]


def test_opc_003_does_not_flag_opcache_enabled_for_cli():
    php = {
        "available": True,
        "opcache": {
            "Zend OPcache": {"available": True},
            "enabled_for_cli": True,
            "configuration": {},
        },
        "mysql": {
            "mysqli": {"available": True},
            "pdo_mysql": {"available": True},
        },
    }

    result = evaluate(
        php,
        {"active_services": ["php-fpm"], "config_files": []},
    )

    assert not any(
        x["rule_id"] == "OPC-003" for x in result
    )


def test_opc_003_does_not_flag_when_cli_status_is_unknown():
    php = {
        "available": True,
        "opcache": {
            "Zend OPcache": {"available": True},
            "enabled_for_cli": None,
            "configuration": {},
        },
        "mysql": {
            "mysqli": {"available": True},
            "pdo_mysql": {"available": True},
        },
    }

    result = evaluate(
        php,
        {"active_services": ["php-fpm"], "config_files": []},
    )

    assert not any(
        x["rule_id"] == "OPC-003" for x in result
    )


def test_opc_003_does_not_flag_when_opcache_is_unavailable():
    php = {
        "available": True,
        "opcache": {
            "Zend OPcache": {"available": False},
            "enabled_for_cli": False,
            "configuration": {},
        },
        "mysql": {
            "mysqli": {"available": True},
            "pdo_mysql": {"available": True},
        },
    }

    result = evaluate(
        php,
        {"active_services": ["php-fpm"], "config_files": []},
    )

    assert not any(
        x["rule_id"] == "OPC-003" for x in result
    )


def test_opc_004_detects_minimum_memory_configuration():
    php = {
        "available": True,
        "opcache": {
            "Zend OPcache": {"available": True},
            "configuration": {
                "opcache.memory_consumption": "8",
                "opcache.max_accelerated_files": "10000",
            },
        },
        "mysql": {
            "mysqli": {"available": True},
            "pdo_mysql": {"available": True},
        },
    }

    result = evaluate(
        php,
        {"active_services": ["php-fpm"], "config_files": []},
    )

    finding = next(
        x for x in result if x["rule_id"] == "OPC-004"
    )

    assert finding["severity"] == "INFO"
    assert finding["status"] == "NEEDS_REVIEW"
    assert "memory_consumption=8 MB" in finding["evidence"]


def test_opc_004_detects_minimum_accelerated_files():
    php = {
        "available": True,
        "opcache": {
            "Zend OPcache": {"available": True},
            "configuration": {
                "opcache.memory_consumption": "128",
                "opcache.max_accelerated_files": "200",
            },
        },
        "mysql": {
            "mysqli": {"available": True},
            "pdo_mysql": {"available": True},
        },
    }

    result = evaluate(
        php,
        {"active_services": ["php-fpm"], "config_files": []},
    )

    finding = next(
        x for x in result if x["rule_id"] == "OPC-004"
    )

    assert "max_accelerated_files=200" in finding["evidence"]


def test_opc_004_reports_both_minimum_values_once():
    php = {
        "available": True,
        "opcache": {
            "Zend OPcache": {"available": True},
            "configuration": {
                "opcache.memory_consumption": "8",
                "opcache.max_accelerated_files": "200",
            },
        },
        "mysql": {
            "mysqli": {"available": True},
            "pdo_mysql": {"available": True},
        },
    }

    result = evaluate(
        php,
        {"active_services": ["php-fpm"], "config_files": []},
    )

    findings = [
        x for x in result if x["rule_id"] == "OPC-004"
    ]

    assert len(findings) == 1
    assert "memory_consumption=8 MB" in findings[0]["evidence"]
    assert "max_accelerated_files=200" in findings[0]["evidence"]


def test_opc_004_does_not_flag_higher_capacity_values():
    php = {
        "available": True,
        "opcache": {
            "Zend OPcache": {"available": True},
            "configuration": {
                "opcache.memory_consumption": "128",
                "opcache.max_accelerated_files": "10000",
            },
        },
        "mysql": {
            "mysqli": {"available": True},
            "pdo_mysql": {"available": True},
        },
    }

    result = evaluate(
        php,
        {"active_services": ["php-fpm"], "config_files": []},
    )

    assert not any(
        x["rule_id"] == "OPC-004" for x in result
    )


def test_opc_004_ignores_missing_or_invalid_values():
    php = {
        "available": True,
        "opcache": {
            "Zend OPcache": {"available": True},
            "configuration": {
                "opcache.memory_consumption": None,
                "opcache.max_accelerated_files": "unknown",
            },
        },
        "mysql": {
            "mysqli": {"available": True},
            "pdo_mysql": {"available": True},
        },
    }

    result = evaluate(
        php,
        {"active_services": ["php-fpm"], "config_files": []},
    )

    assert not any(
        x["rule_id"] == "OPC-004" for x in result
    )


def test_opc_004_does_not_flag_when_opcache_is_unavailable():
    php = {
        "available": True,
        "opcache": {
            "Zend OPcache": {"available": False},
            "configuration": {
                "opcache.memory_consumption": "8",
                "opcache.max_accelerated_files": "200",
            },
        },
        "mysql": {
            "mysqli": {"available": True},
            "pdo_mysql": {"available": True},
        },
    }

    result = evaluate(
        php,
        {"active_services": ["php-fpm"], "config_files": []},
    )

    assert not any(
        x["rule_id"] == "OPC-004" for x in result
    )


def test_opc_005_detects_empty_restrict_api():
    php = {
        "available": True,
        "opcache": {
            "Zend OPcache": {"available": True},
            "configuration": {
                "opcache.restrict_api": "",
            },
        },
        "mysql": {
            "mysqli": {"available": True},
            "pdo_mysql": {"available": True},
        },
    }

    result = evaluate(
        php,
        {"active_services": ["php-fpm"], "config_files": []},
    )

    finding = next(
        x for x in result if x["rule_id"] == "OPC-005"
    )

    assert finding["severity"] == "INFO"
    assert finding["status"] == "NEEDS_REVIEW"
    assert "opcache.restrict_api is empty" in finding["evidence"]


def test_opc_005_detects_whitespace_restrict_api():
    php = {
        "available": True,
        "opcache": {
            "Zend OPcache": {"available": True},
            "configuration": {
                "opcache.restrict_api": "   ",
            },
        },
        "mysql": {
            "mysqli": {"available": True},
            "pdo_mysql": {"available": True},
        },
    }

    result = evaluate(
        php,
        {"active_services": ["php-fpm"], "config_files": []},
    )

    assert any(
        x["rule_id"] == "OPC-005" for x in result
    )


def test_opc_005_does_not_flag_configured_restrict_api():
    php = {
        "available": True,
        "opcache": {
            "Zend OPcache": {"available": True},
            "configuration": {
                "opcache.restrict_api": "/var/www/admin",
            },
        },
        "mysql": {
            "mysqli": {"available": True},
            "pdo_mysql": {"available": True},
        },
    }

    result = evaluate(
        php,
        {"active_services": ["php-fpm"], "config_files": []},
    )

    assert not any(
        x["rule_id"] == "OPC-005" for x in result
    )


def test_opc_005_ignores_missing_restrict_api():
    php = {
        "available": True,
        "opcache": {
            "Zend OPcache": {"available": True},
            "configuration": {},
        },
        "mysql": {
            "mysqli": {"available": True},
            "pdo_mysql": {"available": True},
        },
    }

    result = evaluate(
        php,
        {"active_services": ["php-fpm"], "config_files": []},
    )

    assert not any(
        x["rule_id"] == "OPC-005" for x in result
    )


def test_opc_005_ignores_invalid_restrict_api_value():
    php = {
        "available": True,
        "opcache": {
            "Zend OPcache": {"available": True},
            "configuration": {
                "opcache.restrict_api": None,
            },
        },
        "mysql": {
            "mysqli": {"available": True},
            "pdo_mysql": {"available": True},
        },
    }

    result = evaluate(
        php,
        {"active_services": ["php-fpm"], "config_files": []},
    )

    assert not any(
        x["rule_id"] == "OPC-005" for x in result
    )


def test_opc_005_does_not_flag_when_opcache_is_unavailable():
    php = {
        "available": True,
        "opcache": {
            "Zend OPcache": {"available": False},
            "configuration": {
                "opcache.restrict_api": "",
            },
        },
        "mysql": {
            "mysqli": {"available": True},
            "pdo_mysql": {"available": True},
        },
    }

    result = evaluate(
        php,
        {"active_services": ["php-fpm"], "config_files": []},
    )

    assert not any(
        x["rule_id"] == "OPC-005" for x in result
    )


def test_opc_006_detects_world_writable_file_cache():
    php = {
        "available": True,
        "opcache": {
            "Zend OPcache": {"available": True},
            "configuration": {
                "opcache.file_cache": "/var/cache/php/opcache",
            },
            "file_cache_directory": {
                "path": "/var/cache/php/opcache",
                "exists": True,
                "is_directory": True,
                "mode": "0o777",
                "world_writable": True,
                "error": None,
            },
        },
        "mysql": {
            "mysqli": {"available": True},
            "pdo_mysql": {"available": True},
        },
    }

    result = evaluate(
        php,
        {"active_services": ["php-fpm"], "config_files": []},
    )

    finding = next(
        x for x in result if x["rule_id"] == "OPC-006"
    )

    assert finding["severity"] == "MEDIUM"
    assert finding["status"] == "NEEDS_REVIEW"
    assert "0o777" in finding["evidence"]
    assert "/var/cache/php/opcache" in finding["evidence"]


def test_opc_006_does_not_flag_secure_file_cache():
    php = {
        "available": True,
        "opcache": {
            "Zend OPcache": {"available": True},
            "configuration": {},
            "file_cache_directory": {
                "path": "/var/cache/php/opcache",
                "exists": True,
                "is_directory": True,
                "mode": "0o755",
                "world_writable": False,
                "error": None,
            },
        },
        "mysql": {
            "mysqli": {"available": True},
            "pdo_mysql": {"available": True},
        },
    }

    result = evaluate(
        php,
        {"active_services": ["php-fpm"], "config_files": []},
    )

    assert not any(
        x["rule_id"] == "OPC-006" for x in result
    )


def test_opc_006_ignores_nonexistent_file_cache_directory():
    php = {
        "available": True,
        "opcache": {
            "Zend OPcache": {"available": True},
            "configuration": {},
            "file_cache_directory": {
                "path": "/var/cache/php/missing",
                "exists": False,
                "is_directory": False,
                "mode": None,
                "world_writable": False,
                "error": "Configured path does not exist.",
            },
        },
        "mysql": {
            "mysqli": {"available": True},
            "pdo_mysql": {"available": True},
        },
    }

    result = evaluate(
        php,
        {"active_services": ["php-fpm"], "config_files": []},
    )

    assert not any(
        x["rule_id"] == "OPC-006" for x in result
    )


def test_opc_006_ignores_non_directory_file_cache_path():
    php = {
        "available": True,
        "opcache": {
            "Zend OPcache": {"available": True},
            "configuration": {},
            "file_cache_directory": {
                "path": "/var/cache/php/cache-file",
                "exists": True,
                "is_directory": False,
                "mode": "0o777",
                "world_writable": False,
                "error": None,
            },
        },
        "mysql": {
            "mysqli": {"available": True},
            "pdo_mysql": {"available": True},
        },
    }

    result = evaluate(
        php,
        {"active_services": ["php-fpm"], "config_files": []},
    )

    assert not any(
        x["rule_id"] == "OPC-006" for x in result
    )


def test_opc_006_ignores_missing_file_cache_metadata():
    php = {
        "available": True,
        "opcache": {
            "Zend OPcache": {"available": True},
            "configuration": {},
        },
        "mysql": {
            "mysqli": {"available": True},
            "pdo_mysql": {"available": True},
        },
    }

    result = evaluate(
        php,
        {"active_services": ["php-fpm"], "config_files": []},
    )

    assert not any(
        x["rule_id"] == "OPC-006" for x in result
    )


def test_opc_006_does_not_flag_when_opcache_is_unavailable():
    php = {
        "available": True,
        "opcache": {
            "Zend OPcache": {"available": False},
            "configuration": {},
            "file_cache_directory": {
                "path": "/var/cache/php/opcache",
                "exists": True,
                "is_directory": True,
                "mode": "0o777",
                "world_writable": True,
                "error": None,
            },
        },
        "mysql": {
            "mysqli": {"available": True},
            "pdo_mysql": {"available": True},
        },
    }

    result = evaluate(
        php,
        {"active_services": ["php-fpm"], "config_files": []},
    )

    assert not any(
        x["rule_id"] == "OPC-006" for x in result
    )


def test_opc_007_detects_disabled_permission_validation():
    php = {
        "available": True,
        "opcache": {
            "Zend OPcache": {"available": True},
            "configuration": {
                "opcache.validate_permission": "0",
            },
        },
        "mysql": {
            "mysqli": {"available": True},
            "pdo_mysql": {"available": True},
        },
    }

    result = evaluate(
        php,
        {"active_services": ["php-fpm"], "config_files": []},
    )

    finding = next(
        x for x in result if x["rule_id"] == "OPC-007"
    )

    assert finding["severity"] == "INFO"
    assert finding["status"] == "NEEDS_REVIEW"
    assert "opcache.validate_permission=0" in finding["evidence"]


def test_opc_007_does_not_flag_enabled_permission_validation():
    php = {
        "available": True,
        "opcache": {
            "Zend OPcache": {"available": True},
            "configuration": {
                "opcache.validate_permission": "1",
            },
        },
        "mysql": {
            "mysqli": {"available": True},
            "pdo_mysql": {"available": True},
        },
    }

    result = evaluate(
        php,
        {"active_services": ["php-fpm"], "config_files": []},
    )

    assert not any(
        x["rule_id"] == "OPC-007" for x in result
    )


def test_opc_007_ignores_empty_permission_validation():
    php = {
        "available": True,
        "opcache": {
            "Zend OPcache": {"available": True},
            "configuration": {
                "opcache.validate_permission": "",
            },
        },
        "mysql": {
            "mysqli": {"available": True},
            "pdo_mysql": {"available": True},
        },
    }

    result = evaluate(
        php,
        {"active_services": ["php-fpm"], "config_files": []},
    )

    assert not any(
        x["rule_id"] == "OPC-007" for x in result
    )


def test_opc_007_ignores_missing_permission_validation():
    php = {
        "available": True,
        "opcache": {
            "Zend OPcache": {"available": True},
            "configuration": {},
        },
        "mysql": {
            "mysqli": {"available": True},
            "pdo_mysql": {"available": True},
        },
    }

    result = evaluate(
        php,
        {"active_services": ["php-fpm"], "config_files": []},
    )

    assert not any(
        x["rule_id"] == "OPC-007" for x in result
    )


def test_opc_007_ignores_invalid_permission_validation():
    php = {
        "available": True,
        "opcache": {
            "Zend OPcache": {"available": True},
            "configuration": {
                "opcache.validate_permission": "invalid",
            },
        },
        "mysql": {
            "mysqli": {"available": True},
            "pdo_mysql": {"available": True},
        },
    }

    result = evaluate(
        php,
        {"active_services": ["php-fpm"], "config_files": []},
    )

    assert not any(
        x["rule_id"] == "OPC-007" for x in result
    )


def test_opc_007_does_not_flag_when_opcache_is_unavailable():
    php = {
        "available": True,
        "opcache": {
            "Zend OPcache": {"available": False},
            "configuration": {
                "opcache.validate_permission": "0",
            },
        },
        "mysql": {
            "mysqli": {"available": True},
            "pdo_mysql": {"available": True},
        },
    }

    result = evaluate(
        php,
        {"active_services": ["php-fpm"], "config_files": []},
    )

    assert not any(
        x["rule_id"] == "OPC-007" for x in result
    )


def test_opc_008_detects_disabled_validate_root_in_chroot_pool():
    php = {
        "available": True,
        "opcache": {
            "Zend OPcache": {"available": True},
            "configuration": {
                "opcache.validate_root": "0",
            },
        },
        "mysql": {
            "mysqli": {"available": True},
            "pdo_mysql": {"available": True},
        },
    }

    fpm = {
        "active_services": ["php-fpm"],
        "config_files": [{
            "path": "/etc/php-fpm.conf",
            "error": None,
            "include_errors": [],
            "settings": [{
                "key": "chroot",
                "value": "/srv/www",
                "section": "www",
                "source": "/etc/php-fpm.d/www.conf",
            }],
        }],
    }

    result = evaluate(php, fpm)

    finding = next(
        x for x in result if x["rule_id"] == "OPC-008"
    )

    assert finding["severity"] == "INFO"
    assert finding["status"] == "NEEDS_REVIEW"
    assert "chroot='/srv/www'" in finding["evidence"]
    assert "opcache.validate_root=0" in finding["evidence"]


def test_opc_008_does_not_flag_enabled_validate_root():
    php = {
        "available": True,
        "opcache": {
            "Zend OPcache": {"available": True},
            "configuration": {
                "opcache.validate_root": "1",
            },
        },
    }

    fpm = {
        "config_files": [{
            "path": "/etc/php-fpm.conf",
            "error": None,
            "include_errors": [],
            "settings": [{
                "key": "chroot",
                "value": "/srv/www",
                "section": "www",
                "source": "/etc/php-fpm.d/www.conf",
            }],
        }],
    }

    result = evaluate(php, fpm)

    assert not any(x["rule_id"] == "OPC-008" for x in result)


def test_opc_008_does_not_flag_without_chroot():
    php = {
        "available": True,
        "opcache": {
            "Zend OPcache": {"available": True},
            "configuration": {
                "opcache.validate_root": "0",
            },
        },
    }

    fpm = {
        "config_files": [{
            "path": "/etc/php-fpm.conf",
            "error": None,
            "include_errors": [],
            "settings": [],
        }],
    }

    result = evaluate(php, fpm)

    assert not any(x["rule_id"] == "OPC-008" for x in result)


def test_opc_008_ignores_global_chroot_setting():
    php = {
        "available": True,
        "opcache": {
            "Zend OPcache": {"available": True},
            "configuration": {
                "opcache.validate_root": "0",
            },
        },
    }

    fpm = {
        "config_files": [{
            "path": "/etc/php-fpm.conf",
            "error": None,
            "include_errors": [],
            "settings": [{
                "key": "chroot",
                "value": "/srv/www",
                "section": None,
                "source": "/etc/php-fpm.conf",
            }],
        }],
    }

    result = evaluate(php, fpm)

    assert not any(x["rule_id"] == "OPC-008" for x in result)


def test_opc_008_ignores_incomplete_fpm_configuration():
    php = {
        "available": True,
        "opcache": {
            "Zend OPcache": {"available": True},
            "configuration": {
                "opcache.validate_root": "0",
            },
        },
    }

    fpm = {
        "config_files": [{
            "path": "/etc/php-fpm.conf",
            "error": None,
            "include_errors": [{
                "path": "/etc/php-fpm.d/missing.conf",
                "message": "Include file not found",
            }],
            "settings": [{
                "key": "chroot",
                "value": "/srv/www",
                "section": "www",
                "source": "/etc/php-fpm.d/www.conf",
            }],
        }],
    }

    result = evaluate(php, fpm)

    assert not any(x["rule_id"] == "OPC-008" for x in result)


def test_opc_008_does_not_flag_when_opcache_is_unavailable():
    php = {
        "available": True,
        "opcache": {
            "Zend OPcache": {"available": False},
            "configuration": {
                "opcache.validate_root": "0",
            },
        },
    }

    fpm = {
        "config_files": [{
            "path": "/etc/php-fpm.conf",
            "error": None,
            "include_errors": [],
            "settings": [{
                "key": "chroot",
                "value": "/srv/www",
                "section": "www",
                "source": "/etc/php-fpm.d/www.conf",
            }],
        }],
    }

    result = evaluate(php, fpm)

    assert not any(x["rule_id"] == "OPC-008" for x in result)


def test_opc_008_does_not_flag_when_php_cli_is_unavailable():
    php = {
        "available": False,
        "opcache": {
            "Zend OPcache": {"available": True},
            "configuration": {
                "opcache.validate_root": "0",
            },
        },
    }

    fpm = {
        "config_files": [{
            "path": "/etc/php-fpm.conf",
            "error": None,
            "include_errors": [],
            "settings": [{
                "key": "chroot",
                "value": "/srv/www",
                "section": "www",
                "source": "/etc/php-fpm.d/www.conf",
            }],
        }],
    }

    result = evaluate(php, fpm)

    assert not any(x["rule_id"] == "OPC-008" for x in result)


def test_opc_008_ignores_fpm_configuration_read_error():
    php = {
        "available": True,
        "opcache": {
            "Zend OPcache": {"available": True},
            "configuration": {
                "opcache.validate_root": "0",
            },
        },
    }

    fpm = {
        "config_files": [{
            "path": "/etc/php-fpm.conf",
            "error": "Permission denied",
            "include_errors": [],
            "settings": [{
                "key": "chroot",
                "value": "/srv/www",
                "section": "www",
                "source": "/etc/php-fpm.d/www.conf",
            }],
        }],
    }

    result = evaluate(php, fpm)

    assert not any(x["rule_id"] == "OPC-008" for x in result)


def test_opc_008_ignores_missing_validate_root():
    php = {
        "available": True,
        "opcache": {
            "Zend OPcache": {"available": True},
            "configuration": {},
        },
    }

    fpm = {
        "config_files": [{
            "path": "/etc/php-fpm.conf",
            "error": None,
            "include_errors": [],
            "settings": [{
                "key": "chroot",
                "value": "/srv/www",
                "section": "www",
                "source": "/etc/php-fpm.d/www.conf",
            }],
        }],
    }

    result = evaluate(php, fpm)

    assert not any(x["rule_id"] == "OPC-008" for x in result)


def test_opc_008_checks_multiple_pools_without_duplicates():
    php = {
        "available": True,
        "opcache": {
            "Zend OPcache": {"available": True},
            "configuration": {
                "opcache.validate_root": "0",
            },
        },
    }

    source = "/etc/php-fpm.d/pools.conf"

    fpm = {
        "config_files": [{
            "path": "/etc/php-fpm.conf",
            "error": None,
            "include_errors": [],
            "settings": [
                {
                    "key": "chroot",
                    "value": "/srv/www1",
                    "section": "www1",
                    "source": source,
                },
                {
                    "key": "chroot",
                    "value": "/srv/www1",
                    "section": "www1",
                    "source": source,
                },
                {
                    "key": "chroot",
                    "value": "/srv/www2",
                    "section": "www2",
                    "source": source,
                },
            ],
        }],
    }

    result = evaluate(php, fpm)

    findings = [
        x for x in result
        if x["rule_id"] == "OPC-008"
    ]

    assert len(findings) == 2
    assert any("www1" in x["evidence"] for x in findings)
    assert any("www2" in x["evidence"] for x in findings)
