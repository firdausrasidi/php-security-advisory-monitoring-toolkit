from psamt.rules import evaluate

def test_display_errors_creates_medium_finding():
    php = {
        "available": True,
        "directives": {"display_errors": "1"},
        "opcache": {"Zend OPcache": {"available": True}},
        "mysql": {"mysqli": {"available": True}, "pdo_mysql": {"available": True}}
    }
    result = evaluate(php, {"active_services": ["php-fpm"], "config_files": []})
    assert any(x["rule_id"] == "PHP-004" and x["severity"] == "MEDIUM" for x in result)

def test_no_php_cli_is_reported():
    result = evaluate({"available": False}, {})
    assert result[0]["rule_id"] == "PHP-000"
