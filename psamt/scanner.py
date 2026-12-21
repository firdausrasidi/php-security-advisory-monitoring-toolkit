from datetime import datetime, timezone
from psamt.inspectors.system import inspect_system
from psamt.inspectors.php import inspect_php
from psamt.inspectors.fpm import inspect_fpm
from psamt.rules import evaluate
from psamt.db import save_scan

def run_scan(persist=True):
    system = inspect_system()
    php = inspect_php()
    fpm = inspect_fpm()
    findings = evaluate(php, fpm)
    payload = {
        "schema_version": "1.0",
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "system": system,
        "php": php,
        "fpm": fpm,
        "findings": findings,
        "limitations": [
            "PHP CLI may differ from PHP-FPM or Apache mod_php runtime.",
            "FPM configuration inspection does not prove effective runtime values.",
            "CVE keyword discovery is not proof of affected status.",
            "Vendor backport verification is not implemented in this MVP."
        ]
    }
    if persist:
        payload["scan_id"] = save_scan(payload)
    return payload
