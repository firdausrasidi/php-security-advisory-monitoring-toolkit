import re
import shutil
import subprocess

def run_readonly(args, timeout=8):
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=False)
        return {"returncode": p.returncode, "stdout": p.stdout.strip(), "stderr": p.stderr.strip()}
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"returncode": None, "stdout": "", "stderr": str(exc)}

def inspect_php():
    binary = shutil.which("php")
    result = {
        "available": bool(binary),
        "binary": binary,
        "version": None,
        "version_full": None,
        "sapi": None,
        "loaded_ini": None,
        "scanned_ini": None,
        "extensions": [],
        "directives": {},
        "mysql": {},
        "opcache": {},
        "errors": [],
    }
    if not binary:
        result["errors"].append("PHP CLI binary not found in PATH")
        return result

    v = run_readonly([binary, "-v"])
    result["version_full"] = v["stdout"].splitlines()[0] if v["stdout"] else None
    match = re.search(r"PHP\s+(\d+\.\d+\.\d+)", v["stdout"])
    result["version"] = match.group(1) if match else None

    ini = run_readonly([binary, "--ini"])
    for line in ini["stdout"].splitlines():
        if "Loaded Configuration File:" in line:
            value = line.split(":", 1)[1].strip()
            result["loaded_ini"] = None if value == "(none)" else value
        elif "Scan for additional .ini files in:" in line:
            value = line.split(":", 1)[1].strip()
            result["scanned_ini"] = None if value == "(none)" else value

    info = run_readonly([binary, "-i"])
    for line in info["stdout"].splitlines():
        if line.lower().startswith("server api =>"):
            result["sapi"] = line.split("=>", 1)[1].strip()
            break

    modules = run_readonly([binary, "-m"])
    result["extensions"] = sorted({
        line.strip() for line in modules["stdout"].splitlines()
        if line.strip() and not line.startswith("[")
    })

    for key in [
        "expose_php", "display_errors", "display_startup_errors",
        "allow_url_include", "allow_url_fopen", "cgi.fix_pathinfo",
        "disable_functions", "open_basedir", "log_errors"
    ]:
        r = run_readonly([binary, "-r", f'echo ini_get("{key}");'])
        if r["returncode"] == 0:
            result["directives"][key] = r["stdout"]

    for ext in ["mysqli", "pdo_mysql", "Zend OPcache"]:
        r = run_readonly([binary, "--ri", ext])
        result["mysql" if ext in ("mysqli", "pdo_mysql") else "opcache"][ext] = {
            "available": r["returncode"] == 0,
            "summary": r["stdout"][:1200] if r["returncode"] == 0 else None
        }
    return result
