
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


def _opcache_php(preload_metadata, available=True):
    return {
        "available": True,
        "opcache": {
            "Zend OPcache": {"available": available},
            "configuration": {
                "opcache.preload": preload_metadata.get("path", ""),
            },
            "preload_script": preload_metadata,
        },
        "mysql": {
            "mysqli": {"available": True},
            "pdo_mysql": {"available": True},
        },
    }


def test_opc_009_detects_world_writable_preload_script():
    php = _opcache_php({
        "path": "/srv/app/preload.php",
        "exists": True,
        "is_file": True,
        "mode": "0o666",
        "owner_uid": 0,
        "group_gid": 0,
        "parent_directories": [{
            "path": "/srv/app",
            "is_directory": True,
            "mode": "0o755",
            "error": None,
        }],
        "error": None,
    })

    result = evaluate(
        php,
        {"active_services": ["php-fpm"], "config_files": []},
    )

    findings = [x for x in result if x["rule_id"] == "OPC-009"]
    assert len(findings) == 1
    finding = findings[0]
    assert finding["severity"] == "MEDIUM"
    assert finding["status"] == "NEEDS_REVIEW"
    assert finding["title"] == (
        "OPcache preload script permissions require review"
    )
    assert "/srv/app/preload.php" in finding["evidence"]
    assert "0o666" in finding["evidence"]
    assert "PHP CLI" in finding["recommendation"]
    assert "trusted administrators" in finding["recommendation"]
    assert "PHP-FPM" in finding["recommendation"]


def test_opc_009_detects_world_writable_parent_without_sticky_bit():
    php = _opcache_php({
        "path": "/srv/app/preload.php",
        "exists": True,
        "is_file": True,
        "mode": "0o644",
        "owner_uid": 0,
        "group_gid": 0,
        "parent_directories": [{
            "path": "/srv/app",
            "is_directory": True,
            "mode": "0o777",
            "error": None,
        }],
        "error": None,
    })

    result = evaluate(
        php,
        {"active_services": ["php-fpm"], "config_files": []},
    )

    findings = [x for x in result if x["rule_id"] == "OPC-009"]
    assert len(findings) == 1
    assert findings[0]["severity"] == "MEDIUM"
    assert "/srv/app" in findings[0]["evidence"]
    assert "0o777" in findings[0]["evidence"]


def test_opc_009_ignores_world_writable_parent_with_sticky_bit():
    php = _opcache_php({
        "path": "/srv/app/preload.php",
        "exists": True,
        "is_file": True,
        "mode": "0o644",
        "owner_uid": 0,
        "group_gid": 0,
        "parent_directories": [{
            "path": "/srv/app",
            "is_directory": True,
            "mode": "0o1777",
            "error": None,
        }],
        "error": None,
    })

    result = evaluate(
        php,
        {"active_services": ["php-fpm"], "config_files": []},
    )

    assert not any(x["rule_id"] == "OPC-009" for x in result)


def test_opc_009_does_not_flag_secure_preload_permissions():
    php = _opcache_php({
        "path": "/srv/app/preload.php",
        "exists": True,
        "is_file": True,
        "mode": "0o640",
        "owner_uid": 0,
        "group_gid": 1000,
        "parent_directories": [{
            "path": "/srv/app",
            "is_directory": True,
            "mode": "0o750",
            "error": None,
        }],
        "error": None,
    })

    result = evaluate(
        php,
        {"active_services": ["php-fpm"], "config_files": []},
    )

    assert not any(x["rule_id"] == "OPC-009" for x in result)


def test_opc_009_ignores_empty_or_missing_preload_configuration():
    for configuration in ({}, {"opcache.preload": ""}):
        result = evaluate(
            {
                "available": True,
                "opcache": {
                    "Zend OPcache": {"available": True},
                    "configuration": configuration,
                    "preload_script": None,
                },
            },
            {"active_services": ["php-fpm"], "config_files": []},
        )

        assert not any(x["rule_id"] == "OPC-009" for x in result)


def test_opc_009_reports_missing_preload_script():
    php = _opcache_php({
        "path": "/srv/app/missing.php",
        "exists": False,
        "is_file": False,
        "mode": None,
        "owner_uid": None,
        "group_gid": None,
        "parent_directories": [{
            "path": "/srv/app",
            "is_directory": True,
            "mode": "0o755",
            "error": None,
        }],
        "error": "Configured preload script does not exist.",
    })

    result = evaluate(
        php,
        {"active_services": ["php-fpm"], "config_files": []},
    )

    finding = next(x for x in result if x["rule_id"] == "OPC-009")
    assert finding["severity"] == "INFO"
    assert finding["status"] == "NEEDS_REVIEW"
    assert "/srv/app/missing.php" in finding["evidence"]


def test_opc_009_reports_non_regular_preload_path():
    php = _opcache_php({
        "path": "/srv/app/preload-dir",
        "exists": True,
        "is_file": False,
        "mode": "0o755",
        "owner_uid": 0,
        "group_gid": 0,
        "parent_directories": [],
        "error": None,
    })

    result = evaluate(
        php,
        {"active_services": ["php-fpm"], "config_files": []},
    )

    finding = next(x for x in result if x["rule_id"] == "OPC-009")
    assert finding["severity"] == "INFO"
    assert finding["status"] == "NEEDS_REVIEW"
    assert "/srv/app/preload-dir" in finding["evidence"]
    assert "not a regular file" in finding["evidence"]


def test_opc_009_reports_preload_inspection_error():
    php = _opcache_php({
        "path": "/srv/app/preload.php",
        "exists": None,
        "is_file": None,
        "mode": None,
        "owner_uid": None,
        "group_gid": None,
        "parent_directories": [],
        "error": "Permission denied",
    })

    result = evaluate(
        php,
        {"active_services": ["php-fpm"], "config_files": []},
    )

    finding = next(x for x in result if x["rule_id"] == "OPC-009")
    assert finding["severity"] == "INFO"
    assert finding["status"] == "NEEDS_REVIEW"
    assert "/srv/app/preload.php" in finding["evidence"]
    assert "Permission denied" in finding["evidence"]


def test_opc_009_does_not_flag_when_opcache_is_unavailable():
    php = _opcache_php(
        {
            "path": "/srv/app/preload.php",
            "exists": True,
            "is_file": True,
            "mode": "0o666",
            "owner_uid": 0,
            "group_gid": 0,
            "parent_directories": [],
            "error": None,
        },
        available=False,
    )

    result = evaluate(
        php,
        {"active_services": ["php-fpm"], "config_files": []},
    )

    assert not any(x["rule_id"] == "OPC-009" for x in result)


def test_opc_009_reports_parent_directory_inspection_error():
    php = _opcache_php({
        "path": "/srv/app/preload.php",
        "is_symlink": False,
        "resolved_path": "/srv/app/preload.php",
        "exists": True,
        "is_file": True,
        "mode": "0o644",
        "owner_uid": 0,
        "group_gid": 0,
        "parent_directories": [{
            "path": "/srv/app",
            "is_directory": False,
            "mode": None,
            "error": "Permission denied",
        }],
        "symlink_parent_directories": [],
        "error": None,
    })

    result = evaluate(
        php,
        {"active_services": ["php-fpm"], "config_files": []},
    )

    findings = [x for x in result if x["rule_id"] == "OPC-009"]
    assert len(findings) == 1
    finding = findings[0]
    assert finding["severity"] == "INFO"
    assert finding["status"] == "NEEDS_REVIEW"
    assert "/srv/app" in finding["evidence"]
    assert "Permission denied" in finding["evidence"]


def test_opc_009_detects_world_writable_symlink_directory():
    php = _opcache_php({
        "path": "/srv/links/preload.php",
        "is_symlink": True,
        "resolved_path": "/srv/real/preload.php",
        "exists": True,
        "is_file": True,
        "mode": "0o644",
        "owner_uid": 0,
        "group_gid": 0,
        "parent_directories": [{
            "path": "/srv/real",
            "is_directory": True,
            "mode": "0o755",
            "error": None,
        }],
        "symlink_parent_directories": [{
            "path": "/srv/links",
            "is_directory": True,
            "mode": "0o777",
            "error": None,
        }],
        "error": None,
    })

    result = evaluate(
        php,
        {"active_services": ["php-fpm"], "config_files": []},
    )

    findings = [x for x in result if x["rule_id"] == "OPC-009"]
    assert len(findings) == 1
    assert findings[0]["severity"] == "MEDIUM"
    assert "/srv/links" in findings[0]["evidence"]
    assert "symlink directory" in findings[0]["evidence"]


def test_opc_009_evaluates_symlink_and_target_parents_separately():
    php = _opcache_php({
        "path": "/srv/links/preload.php",
        "is_symlink": True,
        "resolved_path": "/srv/real/preload.php",
        "exists": True,
        "is_file": True,
        "mode": "0o644",
        "owner_uid": 0,
        "group_gid": 0,
        "parent_directories": [{
            "path": "/srv/real",
            "is_directory": True,
            "mode": "0o777",
            "error": None,
        }],
        "symlink_parent_directories": [{
            "path": "/srv/links",
            "is_directory": True,
            "mode": "0o777",
            "error": None,
        }],
        "error": None,
    })

    result = evaluate(
        php,
        {"active_services": ["php-fpm"], "config_files": []},
    )

    findings = [x for x in result if x["rule_id"] == "OPC-009"]
    assert len(findings) == 2
    assert any("/srv/real" in x["evidence"] for x in findings)
    assert any("/srv/links" in x["evidence"] for x in findings)


def test_opc_009_file_finding_does_not_prevent_parent_error_finding():
    php = _opcache_php({
        "path": "/srv/app/preload.php",
        "is_symlink": False,
        "resolved_path": "/srv/app/preload.php",
        "exists": True,
        "is_file": True,
        "mode": "0o666",
        "owner_uid": 0,
        "group_gid": 0,
        "parent_directories": [{
            "path": "/srv/app",
            "is_directory": False,
            "mode": None,
            "error": "Permission denied",
        }],
        "symlink_parent_directories": [],
        "error": None,
    })

    result = evaluate(
        php,
        {"active_services": ["php-fpm"], "config_files": []},
    )

    findings = [x for x in result if x["rule_id"] == "OPC-009"]
    assert len(findings) == 2
    assert any(
        x["severity"] == "MEDIUM"
        and "/srv/app/preload.php" in x["evidence"]
        for x in findings
    )
    assert any(
        x["severity"] == "INFO"
        and "/srv/app" in x["evidence"]
        and "Permission denied" in x["evidence"]
        for x in findings
    )


def test_opc_009_file_finding_does_not_prevent_symlink_directory_finding():
    php = _opcache_php({
        "path": "/srv/links/preload.php",
        "is_symlink": True,
        "resolved_path": "/srv/real/preload.php",
        "exists": True,
        "is_file": True,
        "mode": "0o666",
        "owner_uid": 0,
        "group_gid": 0,
        "parent_directories": [{
            "path": "/srv/real",
            "is_directory": True,
            "mode": "0o755",
            "error": None,
        }],
        "symlink_parent_directories": [{
            "path": "/srv/links",
            "is_directory": True,
            "mode": "0o777",
            "error": None,
        }],
        "error": None,
    })

    result = evaluate(
        php,
        {"active_services": ["php-fpm"], "config_files": []},
    )

    findings = [x for x in result if x["rule_id"] == "OPC-009"]
    assert len(findings) == 2
    assert all(x["severity"] == "MEDIUM" for x in findings)
    assert any(
        "/srv/links" in x["evidence"]
        and "symlink directory" in x["evidence"]
        for x in findings
    )
    assert any(
        "/srv/links/preload.php" in x["evidence"]
        for x in findings
    )


def test_opc_009_broken_symlink_still_assesses_symlink_directory():
    php = _opcache_php({
        "path": "/srv/links/preload.php",
        "is_symlink": True,
        "resolved_path": "/srv/missing/preload.php",
        "exists": False,
        "is_file": False,
        "mode": None,
        "owner_uid": None,
        "group_gid": None,
        "parent_directories": [],
        "symlink_parent_directories": [{
            "path": "/srv/links",
            "is_directory": True,
            "mode": "0o777",
            "error": None,
        }],
        "error": (
            "Configured preload symbolic link target "
            "does not exist."
        ),
    })

    result = evaluate(
        php,
        {"active_services": ["php-fpm"], "config_files": []},
    )

    findings = [x for x in result if x["rule_id"] == "OPC-009"]
    assert len(findings) == 2
    assert any(
        x["severity"] == "INFO"
        and "/srv/links/preload.php" in x["evidence"]
        for x in findings
    )
    assert any(
        x["severity"] == "MEDIUM"
        and "/srv/links" in x["evidence"]
        and "symlink directory" in x["evidence"]
        for x in findings
    )


def test_opc_009_broken_symlink_reports_uninspectable_directory():
    php = _opcache_php({
        "path": "/srv/links/preload.php",
        "is_symlink": True,
        "resolved_path": "/srv/missing/preload.php",
        "exists": False,
        "is_file": False,
        "mode": None,
        "owner_uid": None,
        "group_gid": None,
        "parent_directories": [],
        "symlink_parent_directories": [{
            "path": "/srv/links",
            "is_directory": False,
            "mode": None,
            "error": "Permission denied",
        }],
        "error": (
            "Configured preload symbolic link target "
            "does not exist."
        ),
    })

    result = evaluate(
        php,
        {"active_services": ["php-fpm"], "config_files": []},
    )

    findings = [x for x in result if x["rule_id"] == "OPC-009"]
    assert len(findings) == 2
    assert all(x["severity"] == "INFO" for x in findings)
    assert any(
        "/srv/links" in x["evidence"]
        and "Permission denied" in x["evidence"]
        for x in findings
    )


def test_opc_009_deduplicates_equivalent_paths_without_hiding_error():
    php = _opcache_php({
        "path": "/srv/links/preload.php",
        "is_symlink": True,
        "resolved_path": "/srv/app/preload.php",
        "exists": True,
        "is_file": True,
        "mode": "0o644",
        "owner_uid": 0,
        "group_gid": 0,
        "parent_directories": [{
            "path": "/srv/app/",
            "is_directory": True,
            "mode": "0o755",
            "error": None,
        }],
        "symlink_parent_directories": [{
            "path": "/srv/app",
            "is_directory": False,
            "mode": None,
            "error": "Permission denied",
        }],
        "error": None,
    })

    result = evaluate(
        php,
        {"active_services": ["php-fpm"], "config_files": []},
    )

    findings = [x for x in result if x["rule_id"] == "OPC-009"]
    assert len(findings) == 1
    assert findings[0]["severity"] == "INFO"
    assert "Permission denied" in findings[0]["evidence"]


def _opc010_php(preload, preload_user, available=True):
    configuration = {}

    if preload is not None:
        configuration["opcache.preload"] = preload

    if preload_user is not None:
        configuration["opcache.preload_user"] = preload_user

    return {
        "available": available,
        "opcache": {
            "Zend OPcache": {"available": True},
            "configuration": configuration,
        },
        "mysql": {
            "mysqli": {"available": True},
            "pdo_mysql": {"available": True},
        },
    }


def test_opc_010_detects_root_preload_user():
    result = evaluate(
        _opc010_php("/srv/app/preload.php", "root"),
        {"active_services": ["php-fpm"], "config_files": []},
    )

    findings = [x for x in result if x["rule_id"] == "OPC-010"]
    assert len(findings) == 1
    finding = findings[0]
    assert finding["severity"] == "MEDIUM"
    assert finding["status"] == "NEEDS_REVIEW"
    assert finding["title"] == (
        "OPcache preload is configured to run as root"
    )
    assert "/srv/app/preload.php" in finding["evidence"]
    assert "opcache.preload_user=root" in finding["evidence"]
    assert "PHP CLI configuration" in finding["evidence"]
    assert "not verified actual preload execution" in finding["recommendation"]
    assert "PHP-FPM" in finding["recommendation"]


def test_opc_010_ignores_empty_preload_with_root_user():
    result = evaluate(
        _opc010_php("", "root"),
        {"active_services": ["php-fpm"], "config_files": []},
    )

    assert not any(x["rule_id"] == "OPC-010" for x in result)


def test_opc_010_ignores_missing_preload_with_root_user():
    result = evaluate(
        _opc010_php(None, "root"),
        {"active_services": ["php-fpm"], "config_files": []},
    )

    assert not any(x["rule_id"] == "OPC-010" for x in result)


def test_opc_010_ignores_missing_preload_user():
    result = evaluate(
        _opc010_php("/srv/app/preload.php", None),
        {"active_services": ["php-fpm"], "config_files": []},
    )

    assert not any(x["rule_id"] == "OPC-010" for x in result)


def test_opc_010_ignores_non_root_preload_user():
    result = evaluate(
        _opc010_php("/srv/app/preload.php", "www-data"),
        {"active_services": ["php-fpm"], "config_files": []},
    )

    assert not any(x["rule_id"] == "OPC-010" for x in result)


def test_opc_010_normalizes_preload_user_whitespace_and_case():
    for user_value in (" ROOT ", "Root", " root\n"):
        result = evaluate(
            _opc010_php("/srv/app/preload.php", user_value),
            {"active_services": ["php-fpm"], "config_files": []},
        )

        assert any(x["rule_id"] == "OPC-010" for x in result)


def test_opc_010_does_not_flag_when_opcache_is_unavailable():
    php = _opc010_php("/srv/app/preload.php", "root")
    php["opcache"]["Zend OPcache"]["available"] = False

    result = evaluate(
        php,
        {"active_services": ["php-fpm"], "config_files": []},
    )

    assert not any(x["rule_id"] == "OPC-010" for x in result)


def test_opc_010_does_not_flag_when_php_cli_is_unavailable():
    result = evaluate(
        _opc010_php(
            "/srv/app/preload.php",
            "root",
            available=False,
        ),
        {"active_services": ["php-fpm"], "config_files": []},
    )

    assert not any(x["rule_id"] == "OPC-010" for x in result)


def _db001_php(mysql, available=True):
    php = {
        "available": available,
        "opcache": {"Zend OPcache": {"available": True}},
    }

    if mysql is not ...:
        php["mysql"] = mysql

    return php


def _db001_findings(php):
    result = evaluate(
        php,
        {"active_services": ["php-fpm"], "config_files": []},
    )

    return [x for x in result if x["rule_id"] == "DB-001"]


def test_db_001_detects_both_mysql_drivers_unavailable():
    findings = _db001_findings(
        _db001_php({
            "mysqli": {"available": False},
            "pdo_mysql": {"available": False},
        })
    )

    assert len(findings) == 1
    finding = findings[0]
    assert finding["severity"] == "INFO"
    assert finding["status"] == "NEEDS_REVIEW"
    assert finding["title"] == "No MySQL PHP driver detected"
    assert finding["evidence"] == (
        "Neither mysqli nor pdo_mysql was reported by PHP CLI."
    )
    assert "Install only the database driver required" in (
        finding["recommendation"]
    )


def test_db_001_does_not_flag_when_only_mysqli_available():
    findings = _db001_findings(
        _db001_php({
            "mysqli": {"available": True},
            "pdo_mysql": {"available": False},
        })
    )

    assert findings == []


def test_db_001_does_not_flag_when_only_pdo_mysql_available():
    findings = _db001_findings(
        _db001_php({
            "mysqli": {"available": False},
            "pdo_mysql": {"available": True},
        })
    )

    assert findings == []


def test_db_001_does_not_flag_when_both_mysql_drivers_available():
    findings = _db001_findings(
        _db001_php({
            "mysqli": {"available": True},
            "pdo_mysql": {"available": True},
        })
    )

    assert findings == []


def test_db_001_does_not_flag_when_php_cli_unavailable():
    findings = _db001_findings(
        _db001_php(
            {
                "mysqli": {"available": False},
                "pdo_mysql": {"available": False},
            },
            available=False,
        )
    )

    assert findings == []


def test_db_001_ignores_missing_mysql_inventory_when_php_available():
    assert _db001_findings(_db001_php(...)) == []
    assert _db001_findings(_db001_php(None)) == []
    assert _db001_findings(_db001_php({})) == []
    assert _db001_findings(
        _db001_php({"mysqli": {"available": False}})
    ) == []
    assert _db001_findings(
        _db001_php({"mysqli": {}, "pdo_mysql": {}})
    ) == []


def test_db_001_ignores_malformed_mysql_data_without_raising():
    malformed_roots = (
        None,
        [],
        "invalid",
    )

    for mysql in malformed_roots:
        assert _db001_findings(_db001_php(mysql)) == []

    malformed_drivers = (
        {
            "mysqli": None,
            "pdo_mysql": {"available": False},
        },
        {
            "mysqli": {"available": "false"},
            "pdo_mysql": {"available": False},
        },
        {
            "mysqli": {"available": False, "indeterminate": "yes"},
            "pdo_mysql": {"available": False},
        },
        {
            "mysqli": ["invalid"],
            "pdo_mysql": {"available": False},
        },
    )

    for mysql in malformed_drivers:
        assert _db001_findings(_db001_php(mysql)) == []


def test_db_001_does_not_flag_when_either_mysql_inspection_indeterminate():
    for mysql in (
        {
            "mysqli": {
                "available": False,
                "summary": None,
                "indeterminate": True,
                "error": "timed out",
            },
            "pdo_mysql": {"available": False, "summary": None},
        },
        {
            "mysqli": {"available": False, "summary": None},
            "pdo_mysql": {
                "available": False,
                "summary": None,
                "indeterminate": True,
                "error": "No such file or directory",
            },
        },
        {
            "mysqli": {
                "available": False,
                "summary": None,
                "indeterminate": True,
                "error": "Extension query failed",
            },
            "pdo_mysql": {
                "available": False,
                "summary": None,
                "indeterminate": True,
                "error": "Extension query failed",
            },
        },
    ):
        assert _db001_findings(_db001_php(mysql)) == []


def _db002_php(postgresql=..., available=True, mysql=None):
    php = {
        "available": available,
        "opcache": {"Zend OPcache": {"available": True}},
        "mysql": (
            {
                "mysqli": {"available": True},
                "pdo_mysql": {"available": True},
            }
            if mysql is None
            else mysql
        ),
    }

    if postgresql is not ...:
        php["postgresql"] = postgresql

    return php


def _db002_findings(php):
    result = evaluate(
        php,
        {"active_services": ["php-fpm"], "config_files": []},
    )

    return [x for x in result if x["rule_id"] == "DB-002"]


def test_db_002_detects_both_postgresql_drivers_confirmed_absent():
    findings = _db002_findings(
        _db002_php({
            "pgsql": {"available": False, "summary": None},
            "pdo_pgsql": {"available": False, "summary": None},
        })
    )

    assert len(findings) == 1
    finding = findings[0]
    assert finding["severity"] == "INFO"
    assert finding["status"] == "NEEDS_REVIEW"
    assert finding["title"] == "No PostgreSQL PHP driver detected"
    assert finding["evidence"] == (
        "Neither pgsql nor pdo_pgsql was detected by PHP CLI."
    )
    assert finding["recommendation"] == (
        "Install only the PostgreSQL PHP driver "
        "required by the application."
    )


def test_db_002_does_not_flag_when_pgsql_available():
    findings = _db002_findings(
        _db002_php({
            "pgsql": {"available": True, "summary": "enabled"},
            "pdo_pgsql": {"available": False, "summary": None},
        })
    )

    assert findings == []


def test_db_002_does_not_flag_when_pdo_pgsql_available():
    findings = _db002_findings(
        _db002_php({
            "pgsql": {"available": False, "summary": None},
            "pdo_pgsql": {"available": True, "summary": "enabled"},
        })
    )

    assert findings == []


def test_db_002_does_not_flag_when_both_postgresql_drivers_available():
    findings = _db002_findings(
        _db002_php({
            "pgsql": {"available": True, "summary": "enabled"},
            "pdo_pgsql": {"available": True, "summary": "enabled"},
        })
    )

    assert findings == []


def test_db_002_does_not_flag_when_php_cli_unavailable():
    findings = _db002_findings(
        _db002_php(
            {
                "pgsql": {"available": False, "summary": None},
                "pdo_pgsql": {"available": False, "summary": None},
            },
            available=False,
        )
    )

    assert findings == []


def test_db_002_does_not_flag_indeterminate_inspection():
    for postgresql in (
        {
            "pgsql": {
                "available": False,
                "summary": None,
                "indeterminate": True,
            },
            "pdo_pgsql": {"available": False, "summary": None},
        },
        {
            "pgsql": {"available": False, "summary": None},
            "pdo_pgsql": {
                "available": False,
                "summary": None,
                "indeterminate": True,
            },
        },
        {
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
        },
    ):
        assert _db002_findings(_db002_php(postgresql)) == []


def test_db_002_ignores_missing_postgresql_inventory():
    assert _db002_findings(_db002_php(...)) == []
    assert _db002_findings(_db002_php(None)) == []
    assert _db002_findings(_db002_php({})) == []
    assert _db002_findings(
        _db002_php({
            "pgsql": {"available": False, "summary": None},
        })
    ) == []


def test_db_002_ignores_malformed_postgresql_inventory_safely():
    malformed_values = (
        None,
        [],
        "invalid",
        {
            "pgsql": None,
            "pdo_pgsql": {"available": False, "summary": None},
        },
        {
            "pgsql": {"available": "false"},
            "pdo_pgsql": {"available": False, "summary": None},
        },
        {
            "pgsql": {"available": False, "indeterminate": "yes"},
            "pdo_pgsql": {"available": False, "summary": None},
        },
    )

    for postgresql in malformed_values:
        assert _db002_findings(_db002_php(postgresql)) == []


def test_db_001_behavior_remains_unchanged_with_postgresql_inventory():
    findings = evaluate(
        _db002_php(
            {
                "pgsql": {"available": True, "summary": "enabled"},
                "pdo_pgsql": {"available": True, "summary": "enabled"},
            },
            mysql={
                "mysqli": {"available": False},
                "pdo_mysql": {"available": False},
            },
        ),
        {"active_services": ["php-fpm"], "config_files": []},
    )

    db_001 = [x for x in findings if x["rule_id"] == "DB-001"]
    assert len(db_001) == 1
    assert db_001[0]["severity"] == "INFO"
    assert db_001[0]["status"] == "NEEDS_REVIEW"
    assert db_001[0]["title"] == "No MySQL PHP driver detected"
    assert not any(x["rule_id"] == "DB-002" for x in findings)
