def evaluate(php: dict, fpm: dict):
    findings = []
    def add(rule_id, severity, title, evidence, recommendation, status="OPEN"):
        findings.append({
            "rule_id": rule_id, "severity": severity, "title": title,
            "evidence": str(evidence), "recommendation": recommendation,
            "status": status
        })

    if not php.get("available"):
        add("PHP-000", "HIGH", "PHP CLI not detected",
            "No PHP CLI binary found in PATH.",
            "Verify the PHP runtime used by the web server; CLI absence does not prove web PHP is absent.")
        return findings

    directives = php.get("directives", {})
    if directives.get("expose_php", "").lower() in ("1", "on", "true"):
        add("PHP-003", "LOW", "expose_php is enabled", directives["expose_php"],
            "Consider disabling version disclosure where operationally appropriate.")
    if directives.get("display_errors", "").lower() in ("1", "on", "true"):
        add("PHP-004", "MEDIUM", "display_errors is enabled",
            directives["display_errors"],
            "For production web workloads, disable display_errors and log errors securely.")
    if directives.get("allow_url_include", "").lower() in ("1", "on", "true"):
        add("PHP-005", "HIGH", "allow_url_include is enabled",
            directives["allow_url_include"],
            "Disable allow_url_include unless a documented compatibility requirement exists.")
    if not php.get("opcache", {}).get("Zend OPcache", {}).get("available"):
        add("OPC-001", "INFO", "OPcache not detected",
            "Zend OPcache module was not reported by PHP CLI.",
            "Confirm whether OPcache is enabled in the actual web SAPI; CLI and FPM may differ.",
            status="NEEDS_REVIEW")
    if not php.get("mysql", {}).get("mysqli", {}).get("available") and not php.get("mysql", {}).get("pdo_mysql", {}).get("available"):
        add("DB-001", "INFO", "No MySQL PHP driver detected",
            "Neither mysqli nor pdo_mysql was reported by PHP CLI.",
            "Install only the database driver required by the application.",
            status="NEEDS_REVIEW")
    if not fpm.get("active_services") and not fpm.get("config_files"):
        add("FPM-000", "INFO", "PHP-FPM not detected",
            "No known active FPM service or common configuration file was found.",
            "Check whether the web workload uses Apache mod_php, another FPM service name, or a custom installation.",
            status="NEEDS_REVIEW")
    for cfg in fpm.get("config_files", []):
        for setting in cfg.get("settings", []):
            if setting["key"] == "listen" and setting["value"].startswith(("0.0.0.0:", "[::]:")):
                add("FPM-002", "HIGH", "PHP-FPM listens on a wildcard address",
                    f'{cfg["path"]}: listen={setting["value"]}',
                    "Restrict FPM to a protected Unix socket or explicitly controlled private interface; verify firewall and trust boundaries.")
    return findings
