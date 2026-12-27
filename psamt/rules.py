from pathlib import Path


def is_world_writable(mode):
    """
    Check whether filesystem permission mode allows
    write access to everyone.

    Accepts octal strings such as '0o666' and '666'.
    Returns False when the mode is unavailable or invalid.
    """
    if not isinstance(mode, str):
        return False

    normalized_mode = mode.strip().lower()

    if normalized_mode.startswith("0o"):
        normalized_mode = normalized_mode[2:]

    try:
        permission_bits = int(normalized_mode, 8)
    except ValueError:
        return False

    if not 0 <= permission_bits <= 0o7777:
        return False

    return bool(permission_bits & 0o002)


def _has_sticky_bit(mode):
    if not isinstance(mode, str):
        return False

    normalized_mode = mode.strip().lower()

    if normalized_mode.startswith("0o"):
        normalized_mode = normalized_mode[2:]

    try:
        permission_bits = int(normalized_mode, 8)
    except ValueError:
        return False

    return bool(permission_bits & 0o1000)


def _normalized_path_key(path):
    if not isinstance(path, str):
        return str(path)

    try:
        return str(Path(path).resolve(strict=False))
    except (OSError, RuntimeError):
        return path.rstrip("/") or path


def _parent_inspection_error(parent):
    if not isinstance(parent, dict):
        return "Directory metadata unavailable"

    error = parent.get("error")

    if error:
        return str(error)

    if parent.get("is_directory") is not True:
        return "Directory permissions could not be verified"

    if parent.get("mode") is None:
        return "Directory permissions could not be verified"

    return None


def is_root_user(value):
    """
    Identify PHP-FPM pool user values that explicitly
    refer to the root account or UID 0.

    Returns False for missing or invalid values.
    """
    if not isinstance(value, str):
        return False

    normalized = value.strip().lower()

    if normalized == "root":
        return True

    if normalized.isdigit():
        try:
            return int(normalized) == 0
        except ValueError:
            return False

    return False


def is_false_boolean(value):
    """
    Identify string values interpreted as false
    by PHP-FPM boolean configuration directives.
    """
    if not isinstance(value, str):
        return False

    normalized = value.strip().lower()

    return normalized in {
        "",
        "0",
        "no",
        "none",
        "false",
        "off",
    }


def evaluate(php: dict, fpm: dict):
    findings = []
    fpm_005_seen = set()
    fpm_006_seen = set()
    fpm_007_seen = set()
    fpm_008_seen = set()

    def add(
        rule_id,
        severity,
        title,
        evidence,
        recommendation,
        status="OPEN",
    ):
        findings.append({
            "rule_id": rule_id,
            "severity": severity,
            "title": title,
            "evidence": str(evidence),
            "recommendation": recommendation,
            "status": status,
        })

    # ---------------------------------------------------------
    # PHP CLI checks
    # ---------------------------------------------------------
    if not php.get("available"):
        add(
            "PHP-000",
            "HIGH",
            "PHP CLI not detected",
            "No PHP CLI binary found in PATH.",
            "Verify the PHP runtime used by the web server; "
            "CLI absence does not prove web PHP is absent.",
        )
    else:
        directives = php.get("directives", {})

        if directives.get("expose_php", "").lower() in (
            "1", "on", "true"
        ):
            add(
                "PHP-003",
                "LOW",
                "expose_php is enabled",
                directives["expose_php"],
                "Consider disabling version disclosure where "
                "operationally appropriate.",
            )

        if directives.get("display_errors", "").lower() in (
            "1", "on", "true"
        ):
            add(
                "PHP-004",
                "MEDIUM",
                "display_errors is enabled",
                directives["display_errors"],
                "For production web workloads, disable "
                "display_errors and log errors securely.",
            )

        if directives.get("allow_url_include", "").lower() in (
            "1", "on", "true"
        ):
            add(
                "PHP-005",
                "HIGH",
                "allow_url_include is enabled",
                directives["allow_url_include"],
                "Disable allow_url_include unless a documented "
                "compatibility requirement exists.",
            )

        if not php.get("opcache", {}).get(
            "Zend OPcache", {}
        ).get("available"):
            add(
                "OPC-001",
                "INFO",
                "OPcache not detected",
                "Zend OPcache module was not reported by PHP CLI.",
                "Confirm whether OPcache is enabled in the actual "
                "web SAPI; CLI and FPM may differ.",
                status="NEEDS_REVIEW",
            )

        opcache = php.get("opcache", {})
        opcache_config = opcache.get("configuration", {})

        # OPC-002: Review disabled OPcache timestamp validation.
        validate_timestamps = opcache_config.get(
            "opcache.validate_timestamps"
        )

        if (
            opcache.get("Zend OPcache", {}).get("available")
            and isinstance(validate_timestamps, str)
            and validate_timestamps.strip().lower()
            in {"0", "off", "false", "no"}
        ):
            add(
                "OPC-002",
                "INFO",
                "OPcache timestamp validation is disabled",
                (
                    "opcache.validate_timestamps="
                    f"{validate_timestamps!r} "
                    "(PHP CLI configuration)"
                ),
                "Review whether disabling timestamp validation "
                "is intentional. Ensure the deployment process "
                "invalidates OPcache or restarts the relevant PHP "
                "runtime after code changes. Verify the effective "
                "setting in the web SAPI or PHP-FPM configuration.",
                status="NEEDS_REVIEW",
            )

        # OPC-003: Review OPcache disabled for PHP CLI.
        enabled_for_cli = opcache.get("enabled_for_cli")

        if (
            opcache.get("Zend OPcache", {}).get("available")
            and enabled_for_cli is False
        ):
            add(
                "OPC-003",
                "INFO",
                "OPcache is not enabled for PHP CLI",
                (
                    "OPcache is available but not enabled "
                    "for PHP CLI."
                ),
                "Review whether OPcache is required for CLI "
                "workloads. PHP CLI commonly runs without OPcache. "
                "This finding does not indicate the OPcache state "
                "of PHP-FPM or the web SAPI.",
                status="NEEDS_REVIEW",
            )

        # OPC-004: Review OPcache capacity at minimum values.
        memory_value = opcache_config.get(
            "opcache.memory_consumption"
        )
        files_value = opcache_config.get(
            "opcache.max_accelerated_files"
        )

        capacity_limits = []

        try:
            memory_mb = int(memory_value)
        except (TypeError, ValueError):
            memory_mb = None

        try:
            accelerated_files = int(files_value)
        except (TypeError, ValueError):
            accelerated_files = None

        if memory_mb is not None and memory_mb <= 8:
            capacity_limits.append(
                f"opcache.memory_consumption={memory_mb} MB"
            )

        if accelerated_files is not None and accelerated_files <= 200:
            capacity_limits.append(
                "opcache.max_accelerated_files="
                f"{accelerated_files}"
            )

        if (
            opcache.get("Zend OPcache", {}).get("available")
            and capacity_limits
        ):
            add(
                "OPC-004",
                "INFO",
                "OPcache capacity is configured at minimum limits",
                "; ".join(capacity_limits)
                + " (PHP CLI configuration)",
                "Review OPcache capacity against the application's "
                "number of PHP scripts and memory requirements. "
                "The minimum values are not necessarily inadequate. "
                "Verify the effective configuration in PHP-FPM "
                "or the web SAPI before making changes.",
                status="NEEDS_REVIEW",
            )

        # OPC-005: Review unrestricted OPcache API access.
        restrict_api = opcache_config.get(
            "opcache.restrict_api"
        )

        if (
            opcache.get("Zend OPcache", {}).get("available")
            and isinstance(restrict_api, str)
            and not restrict_api.strip()
        ):
            add(
                "OPC-005",
                "INFO",
                "OPcache API path restriction is not configured",
                (
                    "opcache.restrict_api is empty "
                    "(PHP CLI configuration)."
                ),
                "Review whether OPcache API functions are used "
                "by administrative scripts. If appropriate, "
                "configure opcache.restrict_api to restrict "
                "access to trusted script paths. Verify the "
                "effective configuration in PHP-FPM or the "
                "web SAPI before making changes.",
                status="NEEDS_REVIEW",
            )

        # OPC-006: Review world-writable OPcache file cache directory.
        file_cache = opcache.get("file_cache_directory")

        if (
            opcache.get("Zend OPcache", {}).get("available")
            and isinstance(file_cache, dict)
            and file_cache.get("exists") is True
            and file_cache.get("is_directory") is True
            and file_cache.get("world_writable") is True
            and is_world_writable(file_cache.get("mode"))
        ):
            add(
                "OPC-006",
                "MEDIUM",
                "OPcache file cache directory is world-writable",
                (
                    f'{file_cache.get("path", "Unknown path")}: '
                    f'mode={file_cache.get("mode")} '
                    "(PHP CLI configuration)"
                ),
                "Review the directory owner and permissions. "
                "Restrict write access to trusted users and "
                "ensure untrusted local users cannot modify "
                "OPcache file cache contents. Verify the "
                "effective configuration and directory used "
                "by PHP-FPM or the web SAPI.",
                status="NEEDS_REVIEW",
            )

        # OPC-007: Review disabled OPcache permission validation.
        validate_permission = opcache_config.get(
            "opcache.validate_permission"
        )

        if (
            opcache.get("Zend OPcache", {}).get("available")
            and isinstance(validate_permission, str)
            and validate_permission.strip() == "0"
        ):
            add(
                "OPC-007",
                "INFO",
                "OPcache file permission validation is disabled",
                (
                    "opcache.validate_permission=0 "
                    "(PHP CLI configuration)."
                ),
                "Review whether the PHP environment shares "
                "OPcache across different system users. "
                "Consider enabling opcache.validate_permission "
                "where appropriate. Verify the effective "
                "configuration in PHP-FPM or the web SAPI "
                "before making changes.",
                status="NEEDS_REVIEW",
            )

        # OPC-009: Review OPcache preload script permissions.
        preload_script = opcache.get("preload_script")

        if (
            opcache.get("Zend OPcache", {}).get("available")
            and isinstance(preload_script, dict)
        ):
            preload_path = preload_script.get(
                "path",
                opcache_config.get(
                    "opcache.preload",
                    "Unknown path",
                ),
            )
            preload_mode = preload_script.get("mode")
            preload_error = preload_script.get("error")

            preload_recommendation = (
                "Review the preload script and its parent directory "
                "ownership and permissions. Preload scripts execute "
                "during PHP server startup and should be writable "
                "only by trusted administrators. The collected "
                "configuration represents PHP CLI evidence, not "
                "verified PHP-FPM or web SAPI runtime configuration."
            )

            if (
                preload_script.get("exists") is not True
                or preload_error
            ):
                add(
                    "OPC-009",
                    "INFO",
                    "OPcache preload script permissions require review",
                    (
                        f"{preload_path}: mode={preload_mode}, "
                        f"error={preload_error!r} "
                        "(PHP CLI configuration)"
                    ),
                    preload_recommendation,
                    status="NEEDS_REVIEW",
                )
            elif preload_script.get("is_file") is not True:
                add(
                    "OPC-009",
                    "INFO",
                    "OPcache preload script permissions require review",
                    (
                        f"{preload_path}: mode={preload_mode}, "
                        "path is not a regular file "
                        "(PHP CLI configuration)"
                    ),
                    preload_recommendation,
                    status="NEEDS_REVIEW",
                )
            elif is_world_writable(preload_mode):
                resolved_path = preload_script.get("resolved_path")

                if (
                    preload_script.get("is_symlink") is True
                    and isinstance(resolved_path, str)
                    and resolved_path != preload_path
                ):
                    preload_evidence = (
                        f"{preload_path} -> {resolved_path}: "
                        f"mode={preload_mode} "
                        "(PHP CLI configuration)"
                    )
                else:
                    preload_evidence = (
                        f"{preload_path}: mode={preload_mode} "
                        "(PHP CLI configuration)"
                    )

                add(
                    "OPC-009",
                    "MEDIUM",
                    "OPcache preload script permissions require review",
                    preload_evidence,
                    preload_recommendation,
                    status="NEEDS_REVIEW",
                )

            parent_candidates = []

            parent_directories = preload_script.get(
                "parent_directories", []
            )

            if parent_directories:
                parent_candidates.append(
                    ("target", parent_directories[0])
                )

            if preload_script.get("is_symlink") is True:
                symlink_parent_directories = preload_script.get(
                    "symlink_parent_directories", []
                )

                if symlink_parent_directories:
                    parent_candidates.append(
                        (
                            "symlink",
                            symlink_parent_directories[0],
                        )
                    )

            grouped_parents = {}

            for role, parent in parent_candidates:
                parent_path = (
                    parent.get("path", "Unknown path")
                    if isinstance(parent, dict)
                    else "Unknown path"
                )
                path_key = _normalized_path_key(parent_path)
                existing = grouped_parents.get(path_key)

                if existing is None:
                    grouped_parents[path_key] = (role, parent)
                    continue

                existing_parent = existing[1]

                if (
                    _parent_inspection_error(existing_parent) is None
                    and _parent_inspection_error(parent) is not None
                ):
                    grouped_parents[path_key] = (role, parent)

            for role, parent in grouped_parents.values():
                parent_path = (
                    parent.get("path", "Unknown path")
                    if isinstance(parent, dict)
                    else "Unknown path"
                )
                parent_mode = (
                    parent.get("mode")
                    if isinstance(parent, dict)
                    else None
                )
                parent_error_message = _parent_inspection_error(parent)

                if parent_error_message is not None:
                    add(
                        "OPC-009",
                        "INFO",
                        "OPcache preload script permissions require review",
                        (
                            f"{parent_path}: "
                            f"error={parent_error_message!r}, "
                            f"preload={preload_path} "
                            "(PHP CLI configuration)"
                        ),
                        preload_recommendation,
                        status="NEEDS_REVIEW",
                    )
                elif (
                    is_world_writable(parent_mode)
                    and not _has_sticky_bit(parent_mode)
                ):
                    role_label = (
                        "symlink directory"
                        if role == "symlink"
                        else "parent directory"
                    )

                    add(
                        "OPC-009",
                        "MEDIUM",
                        "OPcache preload script permissions require review",
                        (
                            f"{parent_path}: "
                            f"mode={parent_mode}, "
                            f"{role_label}, "
                            f"preload={preload_path} "
                            "(PHP CLI configuration)"
                        ),
                        preload_recommendation,
                        status="NEEDS_REVIEW",
                    )

        # OPC-010: Review OPcache preload configured to run as root.
        preload = opcache_config.get("opcache.preload")
        preload_user = opcache_config.get(
            "opcache.preload_user"
        )

        if (
            php.get("available") is True
            and opcache.get("Zend OPcache", {}).get("available")
            and isinstance(preload, str)
            and preload.strip()
            and isinstance(preload_user, str)
            and preload_user.strip().lower() == "root"
        ):
            add(
                "OPC-010",
                "MEDIUM",
                "OPcache preload is configured to run as root",
                (
                    f"opcache.preload={preload.strip()!r}, "
                    "opcache.preload_user=root "
                    "(PHP CLI configuration)"
                ),
                "PHP documentation disallows preloading as root "
                "by default for security reasons unless explicitly "
                "configured through opcache.preload_user. Review "
                "whether running preload code as root is genuinely "
                "necessary. Verify the actual server startup "
                "configuration and effective PHP-FPM or web SAPI "
                "behavior. PSAMT has not verified actual preload "
                "execution or runtime identity.",
                status="NEEDS_REVIEW",
            )

        mysql = php.get("mysql")

        if isinstance(mysql, dict):
            mysqli = mysql.get("mysqli")
            pdo_mysql = mysql.get("pdo_mysql")

            if (
                isinstance(mysqli, dict)
                and isinstance(pdo_mysql, dict)
                and mysqli.get("available") is False
                and pdo_mysql.get("available") is False
                and not mysqli.get("indeterminate")
                and not pdo_mysql.get("indeterminate")
            ):
                add(
                    "DB-001",
                    "INFO",
                    "No MySQL PHP driver detected",
                    "Neither mysqli nor pdo_mysql was reported by PHP CLI.",
                    "Install only the database driver required by "
                    "the application.",
                    status="NEEDS_REVIEW",
                )

        postgresql = php.get("postgresql")

        if isinstance(postgresql, dict):
            pgsql = postgresql.get("pgsql")
            pdo_pgsql = postgresql.get("pdo_pgsql")

            if (
                isinstance(pgsql, dict)
                and isinstance(pdo_pgsql, dict)
                and pgsql.get("available") is False
                and pdo_pgsql.get("available") is False
                and not pgsql.get("indeterminate")
                and not pdo_pgsql.get("indeterminate")
            ):
                add(
                    "DB-002",
                    "INFO",
                    "No PostgreSQL PHP driver detected",
                    (
                        "Neither pgsql nor pdo_pgsql was detected "
                        "by PHP CLI."
                    ),
                    "Install only the PostgreSQL PHP driver "
                    "required by the application.",
                    status="NEEDS_REVIEW",
                )

    # ---------------------------------------------------------
    # PHP-FPM checks - independent of PHP CLI availability
    # ---------------------------------------------------------
    services = fpm.get("services", [])
    active_services = fpm.get("active_services", [])
    config_files = fpm.get("config_files", [])

    if not services and not active_services and not config_files:
        add(
            "FPM-000",
            "INFO",
            "PHP-FPM not detected",
            "No recognised PHP-FPM systemd service or common "
            "configuration file was found.",
            "Check whether the web workload uses Apache mod_php, "
            "a custom FPM service name, or a non-standard "
            "configuration path.",
            status="NEEDS_REVIEW",
        )

    elif services and not active_services:
        add(
            "FPM-001",
            "INFO",
            "PHP-FPM service is not active",
            "; ".join(
                f'{service["name"]}: {service["active_state"]}'
                for service in services
            ),
            "Verify whether PHP-FPM is expected to be running "
            "on this server.",
            status="NEEDS_REVIEW",
        )

    # Check configuration files.
    for cfg in config_files:
        if cfg.get("error"):
            add(
                "FPM-003",
                "INFO",
                "PHP-FPM configuration could not be read",
                f'{cfg["path"]}: {cfg["error"]}',
                "Check file permissions and verify that the "
                "configuration file is accessible to the scanner.",
                status="NEEDS_REVIEW",
            )
            continue

        for include_error in cfg.get("include_errors", []):
            add(
                "FPM-004",
                "INFO",
                "PHP-FPM include configuration requires review",
                (
                    f'{include_error.get("path")}: '
                    f'{include_error.get("message")}'
                ),
                "Verify the include path, file permissions, "
                "and configuration file references.",
                status="NEEDS_REVIEW",
            )

        # OPC-008: Review OPcache root validation in chroot pools.
        #
        # Only use complete FPM configuration evidence.
        # PHP CLI configuration is not proof of the effective
        # PHP-FPM configuration.
        opcache = php.get("opcache", {})
        opcache_available = (
            opcache.get("Zend OPcache", {}).get("available")
        )
        opcache_config = opcache.get("configuration", {})
        validate_root = opcache_config.get(
            "opcache.validate_root"
        )

        if (
            not cfg.get("error")
            and not cfg.get("include_errors")
            and php.get("available") is True
            and opcache_available is True
            and isinstance(validate_root, str)
            and validate_root.strip() == "0"
        ):
            for setting in cfg.get("settings", []):
                if setting.get("key") != "chroot":
                    continue

                pool_name = setting.get("section")
                chroot_path = setting.get("value")

                # Only evaluate explicitly configured named pools.
                if (
                    not isinstance(pool_name, str)
                    or not pool_name.strip()
                    or not isinstance(chroot_path, str)
                    or not chroot_path.strip()
                ):
                    continue

                source = setting.get(
                    "source",
                    cfg.get("path", "Unknown"),
                )

                finding_key = (
                    source,
                    pool_name.strip(),
                )

                if finding_key in fpm_008_seen:
                    continue

                fpm_008_seen.add(finding_key)

                add(
                    "OPC-008",
                    "INFO",
                    "OPcache root validation is disabled "
                    "while a PHP-FPM pool uses chroot",
                    (
                        f"Pool: {pool_name}, "
                        f"chroot={chroot_path!r}, "
                        "opcache.validate_root=0 "
                        "(PHP CLI configuration), "
                        f"source={source}"
                    ),
                    "Review whether the PHP-FPM pool uses "
                    "a chroot environment. PHP documentation "
                    "recommends enabling opcache.validate_root "
                    "in chroot environments to prevent file "
                    "name collisions and access outside the "
                    "chroot. Verify the effective OPcache "
                    "configuration in PHP-FPM or the web SAPI "
                    "before making changes.",
                    status="NEEDS_REVIEW",
                )

        # FPM-005: Review world-writable configuration permissions.
        for metadata in cfg.get("file_metadata", []):
            file_path = metadata.get("path", "Unknown path")
            file_mode = metadata.get("mode")

            # Check configuration file permissions.
            if is_world_writable(file_mode):
                finding_key = ("file", file_path)

                if finding_key not in fpm_005_seen:
                    fpm_005_seen.add(finding_key)

                    add(
                        "FPM-005",
                        "MEDIUM",
                        "PHP-FPM configuration file is world-writable",
                        (
                            f'{file_path}: '
                            f'mode={file_mode}'
                        ),
                        "Review the file owner and permissions. "
                        "Restrict write access to trusted administrators "
                        "and ensure PHP-FPM configuration files cannot "
                        "be modified by untrusted local users.",
                        status="NEEDS_REVIEW",
                    )

            # Check the immediate parent directory.
            parent_directories = metadata.get(
                "parent_directories", []
            )

            if not parent_directories:
                continue

            parent = parent_directories[0]

            if (
                parent.get("is_directory")
                and is_world_writable(parent.get("mode"))
            ):
                directory_path = parent.get(
                    "path", "Unknown directory"
                )

                finding_key = ("directory", directory_path)

                if finding_key not in fpm_005_seen:
                    fpm_005_seen.add(finding_key)

                    add(
                        "FPM-005",
                        "MEDIUM",
                        "PHP-FPM configuration directory is world-writable",
                        (
                            f'{directory_path}: '
                            f'mode={parent.get("mode")}, '
                            f'configuration={file_path}'
                        ),
                        "Review the directory owner and permissions. "
                        "Ensure untrusted local users cannot create, "
                        "replace or manipulate PHP-FPM configuration "
                        "files in this directory.",
                        status="NEEDS_REVIEW",
                    )

        # FPM-006: Review PHP-FPM pools running as root.
        for setting in cfg.get("settings", []):
            if setting.get("key") != "user":
                continue

            pool_name = setting.get("section")
            user_value = setting.get("value", "")

            # Only evaluate settings belonging to a named pool.
            if not isinstance(pool_name, str) or not pool_name.strip():
                continue

            if not is_root_user(user_value):
                continue

            source = setting.get("source", cfg.get("path", "Unknown"))

            finding_key = (source, pool_name.strip())

            if finding_key in fpm_006_seen:
                continue

            fpm_006_seen.add(finding_key)

            add(
                "FPM-006",
                "HIGH",
                "PHP-FPM pool is configured to run as root",
                (
                    f"Pool: {pool_name}, "
                    f"user={user_value}, "
                    f"source={source}"
                ),
                "Review the PHP-FPM pool identity. "
                "Use a dedicated unprivileged Unix account "
                "with only the permissions required by the application. "
                "Verify the effective runtime identity and whether "
                "PHP-FPM explicitly permits pools to run as root.",
                status="NEEDS_REVIEW",
            )

        # FPM-007: Review pools that do not clear inherited environment.
        for setting in cfg.get("settings", []):
            if setting.get("key") != "clear_env":
                continue

            pool_name = setting.get("section")

            # Only evaluate settings belonging to a named pool.
            if not isinstance(pool_name, str) or not pool_name.strip():
                continue

            value = setting.get("value")

            if not is_false_boolean(value):
                continue

            source = setting.get("source", cfg.get("path", "Unknown"))

            finding_key = (source, pool_name.strip())

            if finding_key in fpm_007_seen:
                continue

            fpm_007_seen.add(finding_key)

            add(
                "FPM-007",
                "MEDIUM",
                "PHP-FPM pool does not clear inherited environment",
                (
                    f"Pool: {pool_name}, "
                    f"clear_env={value!r}, "
                    f"source={source}"
                ),
                "Review the environment variables inherited by "
                "PHP-FPM workers. Enable clear_env unless there "
                "is a documented requirement otherwise. "
                "Pass only explicitly required variables through "
                "the pool env[] configuration and avoid exposing "
                "unnecessary secrets to worker processes.",
                status="NEEDS_REVIEW",
            )

        # FPM-002: Review wildcard listener configuration.
        for setting in cfg.get("settings", []):
            if setting.get("key") != "listen":
                continue

            value = setting["value"].strip()
            is_wildcard = (
                value.startswith("0.0.0.0:")
                or value.startswith("[::]:")
                or value.startswith("*:")
                or value == "*"
                or value == "0.0.0.0"
                or value == "[::]"
            )

            if is_wildcard:
                add(
                    "FPM-002",
                    "HIGH",
                    "PHP-FPM may listen on a wildcard address",
                    (
                        f'{cfg["path"]}: '
                        f'section={setting.get("section")}, '
                        f'listen={value}'
                    ),
                    "Verify the network exposure, firewall rules "
                    "and trust boundaries. Prefer a protected "
                    "Unix socket or a specifically controlled "
                    "private interface where appropriate.",
                    status="NEEDS_REVIEW",
                )

    return findings
