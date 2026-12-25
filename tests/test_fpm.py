
from pathlib import Path

from psamt.inspectors import fpm


def test_recognises_common_php_fpm_service_names():
    assert fpm.is_php_fpm_unit("php-fpm.service")
    assert fpm.is_php_fpm_unit("php8.4-fpm.service")
    assert fpm.is_php_fpm_unit("php8.3-fpm.service")


def test_recognises_remi_php_fpm_service_names():
    assert fpm.is_php_fpm_unit("php84-php-fpm.service")
    assert fpm.is_php_fpm_unit("php83-php-fpm.service")


def test_rejects_non_php_fpm_service_names():
    assert not fpm.is_php_fpm_unit("apache2.service")
    assert not fpm.is_php_fpm_unit("mariadb.service")
    assert not fpm.is_php_fpm_unit("php-fpm-custom.service")


def test_discovers_remi_fpm_service(monkeypatch):
    def fake_which(command):
        return "/usr/bin/systemctl"

    def fake_run_readonly(args, timeout=8):
        if args[1] == "list-unit-files":
            return {
                "returncode": 0,
                "stdout": (
                    "php84-php-fpm.service enabled\n"
                    "httpd.service enabled\n"
                ),
                "stderr": "",
            }

        if args[1] == "show":
            if "--property=ActiveState" in args:
                return {
                    "returncode": 0,
                    "stdout": "active",
                    "stderr": "",
                }

            if "--property=ExecStart" in args:
                return {
                    "returncode": 0,
                    "stdout": "",
                    "stderr": "",
                }

            if "--property=User" in args:
                return {
                    "returncode": 0,
                    "stdout": (
                        "User=\n"
                        "Group=\n"
                        "SupplementaryGroups=\n"
                        "DynamicUser=no\n"
                    ),
                    "stderr": "",
                }

        raise AssertionError(f"Unexpected command: {args}")

    monkeypatch.setattr(fpm.shutil, "which", fake_which)
    monkeypatch.setattr(fpm, "run_readonly", fake_run_readonly)

    result = fpm.discover_fpm_services()

    assert len(result) == 1
    assert result[0]["name"] == "php84-php-fpm.service"
    assert result[0]["active"] is True
    assert result[0]["active_state"] == "active"
    assert result[0]["identity"]["available"] is True
    assert result[0]["identity"]["dynamic_user"] is False


def test_discovers_remi_configuration_paths(monkeypatch, tmp_path):
    config_dir = tmp_path / "etc" / "opt" / "remi" / "php84"
    pool_dir = config_dir / "php-fpm.d"
    pool_dir.mkdir(parents=True)

    main_config = config_dir / "php-fpm.conf"
    pool_config = pool_dir / "www.conf"

    main_config.write_text("[global]\n")
    pool_config.write_text("[www]\nlisten = /run/php-fpm/www.sock\n")

    monkeypatch.setattr(
        fpm,
        "FPM_CONFIGS",
        [
            str(main_config),
            str(pool_dir / "*.conf"),
        ],
    )

    result = fpm.discover_fpm_configs([])

    assert str(main_config) in result
    assert str(pool_config) in result


def test_reads_pool_settings_and_include(tmp_path):
    config_file = tmp_path / "www.conf"

    config_file.write_text(
        """
[www]
user = apache
group = apache
listen = 127.0.0.1:9000
listen.owner = apache
listen.group = apache
listen.mode = 0660
pm = dynamic
pm.max_children = 20
clear_env = yes
include = extra.conf
"""
    )

    result = fpm.inspect_config_file(str(config_file))

    assert result["error"] is None
    assert result["section"] == "www"
    assert result["mode"] is not None

    settings = {
        item["key"]: item
        for item in result["settings"]
    }

    assert settings["listen"]["value"] == "127.0.0.1:9000"
    assert settings["listen"]["section"] == "www"
    assert settings["listen.mode"]["value"] == "0660"
    assert settings["pm.max_children"]["value"] == "20"

    assert result["includes"][0]["value"] == "extra.conf"


def test_reads_included_file_recursively(tmp_path):
    root = tmp_path / "php-fpm.conf"
    pool_dir = tmp_path / "php-fpm.d"
    pool_dir.mkdir()

    pool = pool_dir / "www.conf"
    extra = pool_dir / "extra.conf"

    root.write_text(
        "[global]\n"
        "include = php-fpm.d/*.conf\n"
    )

    pool.write_text(
        "[www]\n"
        "listen = 127.0.0.1:9000\n"
        "include = extra.conf\n"
    )

    extra.write_text(
        "pm = dynamic\n"
        "pm.max_children = 25\n"
    )

    result = fpm.inspect_config_file(str(root))

    settings = {
        (item["source"], item["key"]): item
        for item in result["settings"]
    }

    assert str(pool.resolve()) in result["included_files"]
    assert str(extra.resolve()) in result["included_files"]

    assert any(
        item["key"] == "listen"
        and item["section"] == "www"
        and item["value"] == "127.0.0.1:9000"
        for item in result["settings"]
    )

    assert any(
        item["key"] == "pm.max_children"
        and item["value"] == "25"
        for item in result["settings"]
    )


def test_relative_include_is_resolved_from_parent_directory(tmp_path):
    root = tmp_path / "php-fpm.conf"
    child = tmp_path / "pool.conf"

    root.write_text("include = pool.conf\n")
    child.write_text("[www]\nlisten = /run/php-fpm/www.sock\n")

    result = fpm.inspect_config_file(str(root))

    assert str(child.resolve()) in result["included_files"]
    assert any(
        item["key"] == "listen"
        and item["value"] == "/run/php-fpm/www.sock"
        for item in result["settings"]
    )


def test_include_cycle_is_detected(tmp_path):
    first = tmp_path / "first.conf"
    second = tmp_path / "second.conf"

    first.write_text("include = second.conf\n")
    second.write_text("include = first.conf\n")

    result = fpm.inspect_config_file(str(first))

    assert any(
        "cycle" in item["message"].lower()
        for item in result["include_errors"]
    )


def test_unmatched_include_is_reported(tmp_path):
    root = tmp_path / "php-fpm.conf"
    root.write_text("include = missing/*.conf\n")

    result = fpm.inspect_config_file(str(root))

    assert any(
        "matched no files" in item["message"].lower()
        for item in result["include_errors"]
    )


def test_include_depth_limit_is_enforced(tmp_path):
    first = tmp_path / "first.conf"
    second = tmp_path / "second.conf"

    first.write_text("include = second.conf\n")
    second.write_text("[www]\nlisten = 127.0.0.1:9000\n")

    result = fpm.inspect_config_file(
        str(first),
        max_depth=0,
    )

    assert any(
        "maximum include depth" in item["message"].lower()
        for item in result["include_errors"]
    )


def test_inspect_config_file_handles_missing_file(tmp_path):
    missing_file = tmp_path / "missing.conf"

    result = fpm.inspect_config_file(str(missing_file))

    assert result["error"] is not None
    assert result["settings"] == []


def test_unincluded_pool_config_is_still_inspected(
    tmp_path,
    monkeypatch,
):
    root = tmp_path / "php-fpm.conf"
    pool = tmp_path / "www.conf"

    root.write_text(
        "[global]\n"
        "pid = /run/php-fpm.pid\n"
    )

    pool.write_text(
        "[www]\n"
        "listen = 127.0.0.1:9000\n"
    )

    monkeypatch.setattr(
        fpm,
        "discover_fpm_services",
        lambda: [],
    )

    monkeypatch.setattr(
        fpm,
        "discover_fpm_configs",
        lambda services: [str(root), str(pool)],
    )

    result = fpm.inspect_fpm()

    assert len(result["config_files"]) == 2


def test_discover_fpm_configs_returns_main_config_only(
    tmp_path,
    monkeypatch,
):
    main_config = tmp_path / "php-fpm.conf"
    pool_dir = tmp_path / "php-fpm.d"
    pool_dir.mkdir()

    pool_config = pool_dir / "www.conf"

    main_config.write_text(
        "[global]\n"
        "include=php-fpm.d/*.conf\n"
    )
    pool_config.write_text(
        "[www]\n"
        "listen=127.0.0.1:9000\n"
    )

    monkeypatch.setattr(
        fpm,
        "FPM_CONFIGS",
        [str(main_config)],
    )

    result = fpm.discover_fpm_configs([])

    assert result == [str(main_config)]
    assert str(pool_config) not in result


def test_inspect_fpm_keeps_multiple_root_configs_using_shared_include(
    tmp_path,
    monkeypatch,
):
    shared_pool = tmp_path / "shared-pool.conf"
    root_one = tmp_path / "php-fpm-one.conf"
    root_two = tmp_path / "php-fpm-two.conf"

    shared_pool.write_text(
        "[www]\n"
        "listen=127.0.0.1:9000\n"
    )

    root_one.write_text(
        f"include={shared_pool}\n"
    )

    root_two.write_text(
        f"include={shared_pool}\n"
    )

    monkeypatch.setattr(
        fpm,
        "discover_fpm_services",
        lambda: [],
    )

    monkeypatch.setattr(
        fpm,
        "discover_fpm_configs",
        lambda services: [
            str(root_one),
            str(root_two),
        ],
    )

    result = fpm.inspect_fpm()

    configs = result["config_files"]

    assert len(configs) == 2

    config_paths = {
        Path(config["path"]).resolve()
        for config in configs
    }

    assert root_one.resolve() in config_paths
    assert root_two.resolve() in config_paths

    for config in configs:
        included_paths = {
            Path(path).resolve()
            for path in config["included_files"]
        }

        assert shared_pool.resolve() in included_paths


def test_extract_fpm_config_path_with_long_option():
    result = fpm.extract_fpm_config_path(
        "{ path=/usr/sbin/php-fpm ; "
        "argv[]=/usr/sbin/php-fpm --nodaemonize "
        "--fpm-config /opt/custom/php-fpm.conf ; "
        "ignore_errors=no ; }"
    )

    assert result == "/opt/custom/php-fpm.conf"


def test_extract_fpm_config_path_with_short_option():
    result = fpm.extract_fpm_config_path(
        "{ path=/usr/sbin/php-fpm ; "
        "argv[]=/usr/sbin/php-fpm -y "
        "/opt/remi/php84/etc/php-fpm.conf ; "
        "ignore_errors=no ; }"
    )

    assert result == "/opt/remi/php84/etc/php-fpm.conf"


def test_extract_fpm_config_path_with_equals_option():
    result = fpm.extract_fpm_config_path(
        "{ path=/usr/sbin/php-fpm ; "
        "argv[]=/usr/sbin/php-fpm "
        "--fpm-config=/opt/custom/php-fpm.conf ; "
        "ignore_errors=no ; }"
    )

    assert result == "/opt/custom/php-fpm.conf"


def test_extract_fpm_config_path_ignores_relative_path():
    result = fpm.extract_fpm_config_path(
        "{ path=/usr/sbin/php-fpm ; "
        "argv[]=/usr/sbin/php-fpm -y php-fpm.conf ; "
        "ignore_errors=no ; }"
    )

    assert result is None


def test_extract_fpm_config_path_handles_missing_exec_start():
    assert fpm.extract_fpm_config_path(None) is None
    assert fpm.extract_fpm_config_path("") is None


def test_extract_fpm_config_path_returns_none_when_not_explicitly_set():
    exec_start = (
        "{ path=/usr/sbin/php-fpm ; "
        "argv[]=/usr/sbin/php-fpm --nodaemonize ; "
        "ignore_errors=no ; start_time=[n/a] ; "
        "stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }"
    )

    assert fpm.extract_fpm_config_path(exec_start) is None


def test_strip_inline_comment():
    assert fpm._strip_inline_comment(
        "/etc/php-fpm.d/*.conf ; load pool files"
    ) == "/etc/php-fpm.d/*.conf"

    assert fpm._strip_inline_comment(
        "/etc/php-fpm.d/*.conf # load pool files"
    ) == "/etc/php-fpm.d/*.conf"


def test_strip_inline_comment_preserves_quoted_markers():
    assert fpm._strip_inline_comment(
        'value="example;value" ; comment'
    ) == 'value="example;value"'

    assert fpm._strip_inline_comment(
        'value="example#value" # comment'
    ) == 'value="example#value"'


def test_reads_include_with_inline_comment(tmp_path):
    root = tmp_path / "php-fpm.conf"
    pool_dir = tmp_path / "php-fpm.d"
    pool_dir.mkdir()

    pool = pool_dir / "www.conf"

    root.write_text(
        "include=php-fpm.d/*.conf ; load pool files\n"
    )

    pool.write_text(
        "[www]\n"
        "listen=127.0.0.1:9000\n"
    )

    result = fpm.inspect_config_file(root)

    assert result["include_errors"] == []

    assert any(
        item["key"] == "listen"
        and item["value"] == "127.0.0.1:9000"
        for item in result["settings"]
    )

    assert result["includes"][0]["value"] == "php-fpm.d/*.conf"


def test_inspect_file_metadata_returns_permissions(tmp_path):
    config_file = tmp_path / "php-fpm.conf"
    config_file.write_text("[global]\n")

    config_file.chmod(0o640)

    result = fpm.inspect_file_metadata(config_file)

    assert result["mode"] == "0o640"
    assert result["owner_uid"] is not None
    assert result["group_gid"] is not None
    assert result["scanner_readable"] is True
    assert result["error"] is None




def test_inspect_directory_metadata_returns_permissions(tmp_path):
    result = fpm.inspect_directory_metadata(tmp_path)

    assert result["is_directory"] is True
    assert result["mode"] is not None
    assert result["owner_uid"] is not None
    assert result["group_gid"] is not None
    assert result["scanner_searchable"] is True
    assert result["error"] is None


def test_inspect_file_metadata_collects_parent_directories(
    tmp_path,
):
    config_file = tmp_path / "php-fpm.conf"
    config_file.write_text("[global]\n")

    result = fpm.inspect_file_metadata(config_file)

    parent_paths = [
        item["path"]
        for item in result["parent_directories"]
    ]

    assert str(tmp_path) in parent_paths
    assert "/" in parent_paths

    assert all(
        item["is_directory"] is True
        for item in result["parent_directories"]
    )


def test_inspect_file_metadata_includes_scanner_writable(
    tmp_path,
):
    config_file = tmp_path / "php-fpm.conf"
    config_file.write_text("[global]\n")

    result = fpm.inspect_file_metadata(config_file)

    assert "scanner_writable" in result
    assert result["scanner_writable"] is True

def test_inspect_config_file_collects_metadata_for_included_files(
    tmp_path,
):
    root = tmp_path / "php-fpm.conf"
    pool = tmp_path / "www.conf"

    root.write_text(f"include={pool}\n")
    pool.write_text(
        "[www]\n"
        "listen=127.0.0.1:9000\n"
    )

    result = fpm.inspect_config_file(root)

    metadata_paths = {
        item["path"]
        for item in result["file_metadata"]
    }

    assert str(root.resolve()) in metadata_paths
    assert str(pool.resolve()) in metadata_paths
    assert len(result["file_metadata"]) == 2


def test_root_mode_matches_root_file_metadata(tmp_path):
    root = tmp_path / "php-fpm.conf"
    root.write_text("[global]\n")
    root.chmod(0o600)

    result = fpm.inspect_config_file(root)

    assert result["mode"] == "0o600"


def test_inspect_fpm_service_identity(monkeypatch):
    def fake_run_readonly(args, timeout=8):
        return {
            "returncode": 0,
            "stdout": (
                "User=apache\n"
                "Group=apache\n"
                "SupplementaryGroups=wheel nginx\n"
                "DynamicUser=no\n"
            ),
            "stderr": "",
        }

    monkeypatch.setattr(fpm, "run_readonly", fake_run_readonly)

    result = fpm.inspect_fpm_service_identity(
        "php-fpm.service"
    )

    assert result["available"] is True
    assert result["user"] == "apache"
    assert result["group"] == "apache"
    assert result["supplementary_groups"] == ["wheel", "nginx"]
    assert result["dynamic_user"] is False
    assert result["error"] is None


def test_inspect_fpm_service_identity_with_default_user(monkeypatch):
    def fake_run_readonly(args, timeout=8):
        return {
            "returncode": 0,
            "stdout": (
                "User=\n"
                "Group=\n"
                "SupplementaryGroups=\n"
                "DynamicUser=no\n"
            ),
            "stderr": "",
        }

    monkeypatch.setattr(fpm, "run_readonly", fake_run_readonly)

    result = fpm.inspect_fpm_service_identity(
        "php-fpm.service"
    )

    assert result["available"] is True
    assert result["user"] is None
    assert result["group"] is None
    assert result["supplementary_groups"] == []
    assert result["dynamic_user"] is False


def test_inspect_fpm_service_identity_handles_command_failure(monkeypatch):
    def fake_run_readonly(args, timeout=8):
        return {
            "returncode": 1,
            "stdout": "",
            "stderr": "Access denied",
        }

    monkeypatch.setattr(fpm, "run_readonly", fake_run_readonly)

    result = fpm.inspect_fpm_service_identity(
        "php-fpm.service"
    )

    assert result["available"] is False
    assert result["user"] is None
    assert result["error"] == "Access denied"


def test_inspect_fpm_service_identity_handles_dynamic_user(monkeypatch):
    def fake_run_readonly(args, timeout=8):
        return {
            "returncode": 0,
            "stdout": (
                "User=\n"
                "Group=\n"
                "SupplementaryGroups=\n"
                "DynamicUser=yes\n"
            ),
            "stderr": "",
        }

    monkeypatch.setattr(fpm, "run_readonly", fake_run_readonly)

    result = fpm.inspect_fpm_service_identity(
        "php-fpm.service"
    )

    assert result["available"] is True
    assert result["dynamic_user"] is True


def test_inspect_directory_metadata_reports_world_writable(
    tmp_path,
):
    directory = tmp_path / "world-writable"
    directory.mkdir()
    directory.chmod(0o777)

    result = fpm.inspect_directory_metadata(directory)

    assert result["mode"] == "0o777"
    assert result["scanner_writable"] is True


def test_inspect_directory_metadata_reports_restricted_directory(
    tmp_path,
):
    directory = tmp_path / "restricted"
    directory.mkdir()
    directory.chmod(0o700)

    result = fpm.inspect_directory_metadata(directory)

    assert result["mode"] == "0o700"
    assert result["scanner_searchable"] is True


def test_inspect_directory_metadata_handles_missing_directory(
    tmp_path,
):
    directory = tmp_path / "missing"

    result = fpm.inspect_directory_metadata(directory)

    assert result["is_directory"] is False
    assert result["mode"] is None
    assert result["error"] is not None


def test_inspect_directory_metadata_preserves_sticky_bit(
    tmp_path,
):
    directory = tmp_path / "sticky-directory"
    directory.mkdir()
    directory.chmod(0o1777)

    result = fpm.inspect_directory_metadata(directory)

    assert result["mode"] == "0o1777"


def test_reads_chroot_setting_from_pool(tmp_path):
    config_file = tmp_path / "php-fpm.conf"

    config_file.write_text(
        "include = pool.conf\n"
    )

    pool_file = tmp_path / "pool.conf"

    pool_file.write_text(
        "[www]\n"
        "user = www-data\n"
        "group = www-data\n"
        "chroot = /srv/www\n"
    )

    result = fpm.inspect_config_file(str(config_file))

    chroot_settings = [
        item for item in result["settings"]
        if item["key"] == "chroot"
    ]

    assert len(chroot_settings) == 1
    assert chroot_settings[0]["value"] == "/srv/www"
    assert chroot_settings[0]["section"] == "www"
    assert chroot_settings[0]["source"] == str(pool_file.resolve())
