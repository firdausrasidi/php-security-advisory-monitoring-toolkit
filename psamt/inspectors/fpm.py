import glob
import shutil
import subprocess
from pathlib import Path

FPM_CONFIGS = [
    "/etc/php-fpm.conf", "/etc/php-fpm.d/*.conf",
    "/etc/php/*/fpm/php-fpm.conf", "/etc/php/*/fpm/pool.d/*.conf",
    "/etc/php-fpm.d/*.conf",
]

def inspect_fpm():
    services = []
    for service in ["php-fpm", "php8.5-fpm", "php8.4-fpm", "php8.3-fpm", "php8.2-fpm"]:
        if shutil.which("systemctl"):
            try:
                p = subprocess.run(
                    ["systemctl", "is-active", service],
                    capture_output=True, text=True, timeout=4, check=False
                )
                if p.returncode == 0:
                    services.append(service)
            except (OSError, subprocess.TimeoutExpired):
                pass

    files = sorted({f for pattern in FPM_CONFIGS for f in glob.glob(pattern)})
    configs = []
    keys = ("listen", "user", "group", "pm", "pm.max_children",
            "pm.start_servers", "pm.min_spare_servers", "pm.max_spare_servers",
            "pm.max_requests", "request_terminate_timeout",
            "security.limit_extensions")
    for filename in files:
        path = Path(filename)
        try:
            content = path.read_text(errors="replace")
            selected = []
            for raw in content.splitlines():
                line = raw.strip()
                if not line or line.startswith((";", "#")) or "=" not in line:
                    continue
                k, v = [x.strip() for x in line.split("=", 1)]
                if k in keys:
                    selected.append({"key": k, "value": v})
            configs.append({
                "path": filename,
                "mode": oct(path.stat().st_mode & 0o777),
                "settings": selected
            })
        except OSError as exc:
            configs.append({"path": filename, "error": str(exc)})
    return {"active_services": services, "config_files": configs}
