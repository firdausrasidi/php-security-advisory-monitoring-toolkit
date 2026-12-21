import platform
import socket
from pathlib import Path

def inspect_system():
    data = {
        "hostname": socket.gethostname(),
        "kernel": platform.release(),
        "architecture": platform.machine(),
        "platform": platform.platform(),
        "os_pretty_name": "Unknown",
        "os_id": "unknown",
        "os_version_id": "unknown",
    }
    try:
        for line in Path("/etc/os-release").read_text(errors="replace").splitlines():
            if "=" not in line:
                continue
            key, value = line.split("=", 1)
            value = value.strip().strip('"')
            if key == "PRETTY_NAME":
                data["os_pretty_name"] = value
            elif key == "ID":
                data["os_id"] = value
            elif key == "VERSION_ID":
                data["os_version_id"] = value
    except OSError:
        pass
    return data
