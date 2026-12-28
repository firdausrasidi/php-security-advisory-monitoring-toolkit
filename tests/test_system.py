import pytest

from psamt.inspectors import system


def patch_system_checks(monkeypatch, release_path):
    monkeypatch.setattr(
        system.socket,
        "gethostname",
        lambda: "test-host",
    )
    monkeypatch.setattr(
        system.platform,
        "release",
        lambda: "6.8.0-test",
    )
    monkeypatch.setattr(
        system.platform,
        "machine",
        lambda: "x86_64",
    )
    monkeypatch.setattr(
        system.platform,
        "platform",
        lambda: "Linux-test",
    )
    monkeypatch.setattr(
        system,
        "Path",
        lambda value: release_path,
    )


def run_with_os_release(monkeypatch, tmp_path, content):
    release_file = tmp_path / "os-release"
    release_file.write_text(content)
    patch_system_checks(monkeypatch, release_file)
    return system.inspect_system()


@pytest.mark.parametrize(
    ("content", "expected"),
    [
        (
            'NAME="AlmaLinux"\n'
            'ID="almalinux"\n'
            'VERSION_ID="9.4"\n'
            'PRETTY_NAME="AlmaLinux 9.4 (Emerald Puma)"\n',
            {
                "os_id": "almalinux",
                "os_version_id": "9.4",
                "os_pretty_name": "AlmaLinux 9.4 (Emerald Puma)",
            },
        ),
        (
            'NAME="Rocky Linux"\n'
            'ID="rocky"\n'
            'VERSION_ID="9.4"\n'
            'PRETTY_NAME="Rocky Linux 9.4 (Blue Onyx)"\n',
            {
                "os_id": "rocky",
                "os_version_id": "9.4",
                "os_pretty_name": "Rocky Linux 9.4 (Blue Onyx)",
            },
        ),
        (
            'NAME="Red Hat Enterprise Linux"\n'
            'ID="rhel"\n'
            'VERSION_ID="9.4"\n'
            'PRETTY_NAME="Red Hat Enterprise Linux 9.4"\n',
            {
                "os_id": "rhel",
                "os_version_id": "9.4",
                "os_pretty_name": "Red Hat Enterprise Linux 9.4",
            },
        ),
        (
            'NAME="Ubuntu"\n'
            'ID=ubuntu\n'
            'VERSION_ID="24.04"\n'
            'PRETTY_NAME="Ubuntu 24.04 LTS"\n',
            {
                "os_id": "ubuntu",
                "os_version_id": "24.04",
                "os_pretty_name": "Ubuntu 24.04 LTS",
            },
        ),
        (
            'NAME="Debian GNU/Linux"\n'
            'ID=debian\n'
            'VERSION_ID="12"\n'
            'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\n',
            {
                "os_id": "debian",
                "os_version_id": "12",
                "os_pretty_name": "Debian GNU/Linux 12 (bookworm)",
            },
        ),
    ],
)
def test_parses_representative_os_release_fixtures(
    monkeypatch,
    tmp_path,
    content,
    expected,
):
    result = run_with_os_release(monkeypatch, tmp_path, content)

    assert result == {
        "hostname": "test-host",
        "kernel": "6.8.0-test",
        "architecture": "x86_64",
        "platform": "Linux-test",
        **expected,
    }


def test_missing_os_release_returns_defaults(monkeypatch, tmp_path):
    missing = tmp_path / "missing-os-release"
    patch_system_checks(monkeypatch, missing)

    result = system.inspect_system()

    assert result == {
        "hostname": "test-host",
        "kernel": "6.8.0-test",
        "architecture": "x86_64",
        "platform": "Linux-test",
        "os_pretty_name": "Unknown",
        "os_id": "unknown",
        "os_version_id": "unknown",
    }


def test_empty_os_release_returns_defaults(monkeypatch, tmp_path):
    result = run_with_os_release(monkeypatch, tmp_path, "")

    assert result["os_pretty_name"] == "Unknown"
    assert result["os_id"] == "unknown"
    assert result["os_version_id"] == "unknown"


def test_malformed_and_missing_keys_are_ignored_conservatively(
    monkeypatch,
    tmp_path,
):
    content = (
        "not-a-key-value-line\n"
        "=missing-key\n"
        'NAME="Ignored Name"\n'
        "ID=unknown-distro\n"
        'PRETTY_NAME="Custom OS 1.0"\n'
    )

    result = run_with_os_release(monkeypatch, tmp_path, content)

    assert result["os_id"] == "unknown-distro"
    assert result["os_pretty_name"] == "Custom OS 1.0"
    assert result["os_version_id"] == "unknown"


def test_duplicate_keys_use_last_value(monkeypatch, tmp_path):
    content = (
        'ID="first"\n'
        'ID="second"\n'
        'VERSION_ID="1"\n'
        'VERSION_ID="2"\n'
        'PRETTY_NAME="First OS"\n'
        'PRETTY_NAME="Final OS"\n'
    )

    result = run_with_os_release(monkeypatch, tmp_path, content)

    assert result["os_id"] == "second"
    assert result["os_version_id"] == "2"
    assert result["os_pretty_name"] == "Final OS"


def test_double_quoted_values_are_unquoted(monkeypatch, tmp_path):
    content = (
        'PRETTY_NAME="Quoted OS"\n'
        'ID="quoted-id"\n'
        'VERSION_ID="24.04"\n'
    )

    result = run_with_os_release(monkeypatch, tmp_path, content)

    assert result["os_pretty_name"] == "Quoted OS"
    assert result["os_id"] == "quoted-id"
    assert result["os_version_id"] == "24.04"


def test_single_quoted_values_remain_quoted_under_current_parser(
    monkeypatch,
    tmp_path,
):
    content = (
        "PRETTY_NAME='Single Quoted OS'\n"
        "ID='single-id'\n"
        "VERSION_ID='24.04'\n"
    )

    result = run_with_os_release(monkeypatch, tmp_path, content)

    assert result["os_pretty_name"] == "'Single Quoted OS'"
    assert result["os_id"] == "'single-id'"
    assert result["os_version_id"] == "'24.04'"


def test_permission_error_reading_os_release_returns_defaults(
    monkeypatch,
):
    class DeniedPath:
        def read_text(self, errors="replace"):
            raise PermissionError("denied")

    patch_system_checks(monkeypatch, DeniedPath())

    result = system.inspect_system()

    assert result["os_pretty_name"] == "Unknown"
    assert result["os_id"] == "unknown"
    assert result["os_version_id"] == "unknown"
