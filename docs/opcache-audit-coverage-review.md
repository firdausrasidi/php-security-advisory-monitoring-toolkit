# OPcache Audit Coverage Review

**Review date:** 2026-12-25  
**Scope:** `psamt/inspectors/php.py`, `psamt/rules.py`, `tests/test_php.py`, `tests/test_rules.py`, `docs/06-opcache-audit.md`  
**Review type:** Read-only technical and documentation review. No application source code or tests were modified.

> **Evidence convention used in this report**
>
> - **Verified (repository):** observed directly in the current PSAMT implementation or tests.
> - **Verified (PHP manual):** stated in the current official PHP documentation referenced in this report.
> - **Assumption/limitation:** not proven by the current inspector; must not be treated as verified runtime fact.
>
> All findings are based on PHP CLI configuration collection or filesystem metadata unless explicitly stated otherwise. They do **not** prove the effective configuration or runtime state of PHP-FPM, Apache mod_php, or another web SAPI.

---

## 1. Executive Summary

PSAMT currently implements OPcache rules `OPC-001` through `OPC-009`. The inspector collects selected PHP CLI OPcache directives using `ini_get()`, OPcache extension availability via `php --ri "Zend OPcache"`, and filesystem metadata for `opcache.file_cache` and `opcache.preload`.

### Overall assessment

All nine existing rules are technically understandable and have a defensible review purpose. However, they are not all security-vulnerability rules:

| Rule | Primary nature | Current severity/status | Assessment |
|---|---|---|---|
| OPC-001 | Visibility / availability | INFO / NEEDS_REVIEW | Limited but useful baseline evidence; not a vulnerability by itself. |
| OPC-002 | Operational / update hygiene | INFO / NEEDS_REVIEW | Documented stale-code risk; valid review signal, not proof of compromise. |
| OPC-003 | Operational / performance | INFO / NEEDS_REVIEW | PHP CLI commonly runs without OPcache; valid informational note. |
| OPC-004 | Performance / operational | INFO / NEEDS_REVIEW | Useful capacity review, not a security finding. |
| OPC-005 | Security hardening | INFO / NEEDS_REVIEW | Defensible least-privilege/API-exposure review. |
| OPC-006 | Security (filesystem permissions) | MEDIUM / NEEDS_REVIEW | Credible unsafe-write concern, but evidence is incomplete around symlinks, parent directories, and PHP 8.5 file-cache read-only mode. |
| OPC-007 | Security hardening (context-dependent) | INFO / NEEDS_REVIEW | Justified only where OPcache may be shared across different system users; current rule cannot confirm that condition. |
| OPC-008 | Security hardening (context-dependent) | INFO / NEEDS_REVIEW | Directly supported by PHP's chroot warning for `opcache.validate_root`; relies on CLI value to assess FPM configuration. |
| OPC-009 | Security (filesystem permissions) | MEDIUM or INFO / NEEDS_REVIEW | Strongest preload-related permission check currently present; does not inspect `opcache.preload_user` or files loaded by the preload script. |

### Main coverage gap

The clearest meaningful unimplemented security check is **OPcache preload execution identity**:

- `opcache.preload` is collected.
- `opcache.preload_user` is **not** collected or evaluated.
- Official PHP documentation states that preloading as root is not allowed by default for security reasons, but `opcache.preload_user=root` explicitly permits it on server SAPIs. PHP 8.3+ also permits root preloading without setting `opcache.preload_user` for CLI/phpdbg SAPIs.

This supports a narrow, evidence-based **OPC-010** candidate: flag explicit root preload identity only when a preload script is configured. Details are in Section 4.

### Final decision

**OPC-010 is justified**, limited to explicit `opcache.preload_user=root` combined with a non-empty `opcache.preload`, with `NEEDS_REVIEW` status and careful CLI-versus-FPM wording. Other candidate areas should first be handled as evidence improvements or contextual/operational warnings rather than new standalone security rules.

---

## 2. Review of OPC-001 through OPC-009

### OPC-001 — OPcache Not Detected

**Current implementation — Verified (repository)**

- The inspector determines `Zend OPcache.available` from the return code of `php --ri "Zend OPcache"`.
- OPC-001 is emitted only inside the `php.get("available")` branch when `available` is false.
- Severity: `INFO`; status: `NEEDS_REVIEW`.

**Technical and security justification — Verified (PHP manual)**

- OPcache is bundled with PHP and improves performance by caching compiled bytecode.
- A missing CLI OPcache report is primarily a visibility/availability signal. It does not prove the web runtime lacks OPcache; CLI and PHP-FPM/web SAPI may differ.
- PHP 8.5 change: OPcache is now always built into the PHP binary and always loaded; `opcache.enable` and `opcache.enable_cli` are still honored. Therefore OPC-001's meaning as a "not installed" signal is even weaker on PHP 8.5+.

**Classification:** Availability/visibility, with operational implications; not a security vulnerability by itself.

**False-positive and evidence risks**

- CLI PHP may not have OPcache enabled or available while PHP-FPM does.
- The recommendation correctly says to confirm in the actual web SAPI, which is appropriate.
- If `php` CLI is unavailable, only `PHP-000` is emitted, not OPC-001; this should not be confused with "OPcache verified absent".

**Version notes:** PHP 8.5+ always bundles and loads OPcache; detection still depends on `php --ri` command behavior, which this review did not execute against a PHP 8.5 binary.

**Verdict:** Valid informational check; keep severity `INFO` and avoid vulnerability wording.

---

### OPC-002 — OPcache Timestamp Validation Is Disabled

**Current implementation — Verified (repository)**

- Triggers when OPcache is available and `opcache.validate_timestamps` is a string whose stripped lowercase value is one of `0`, `off`, `false`, `no`.
- Severity: `INFO`; status: `NEEDS_REVIEW`.
- Evidence and recommendation explicitly identify PHP CLI configuration and require verification in the web SAPI/FPM.

**Technical and security justification — Verified (PHP manual)**

- `opcache.validate_timestamps` controls whether OPcache checks for updated scripts every `opcache.revalidate_freq` seconds.
- When disabled, changes require manual cache reset/invalidation or restart.
- Official documentation also notes compile-time timestamp checks can still occur when `opcache.file_update_protection` or `opcache.max_file_size` is non-zero.

**Classification:** Operational/update hygiene with security-adjacent stale-code risk. Disabling it is a common, intentional production deployment pattern when releases restart PHP or invalidate the cache.

**False-positive and evidence risks**

- Very common intentional configuration; reporting it as `MEDIUM`/`HIGH` would be noisy and unjustified.
- Current `INFO` + `NEEDS_REVIEW` is appropriate.
- `opcache.enable_file_override=1` is explicitly documented as risking stale `file_exists()`/`is_file()`/`is_readable()` results when timestamps are disabled; the current rule does not connect these two collected directives.

**Version notes:** Directive behavior documented for current PHP versions; no special PHP 8.5 change identified in the reviewed manual.

**Verdict:** Valid review signal; keep as informational/operational unless combined with stronger deployment evidence.

---

### OPC-003 — OPcache Is Not Enabled for PHP CLI

**Current implementation — Verified (repository)**

- `enabled_for_cli` is true only when both `opcache.enable` and `opcache.enable_cli` parse as enabled values (`1`, `on`, `yes`, `true`).
- OPC-003 triggers when OPcache is available and `enabled_for_cli is False`; `None`/unknown does not trigger.
- Severity: `INFO`; status: `NEEDS_REVIEW`.

**Technical and security justification — Verified (PHP manual)**

- `opcache.enable_cli` defaults to `0`; PHP CLI commonly runs without OPcache.
- The finding explicitly disclaims conclusions about PHP-FPM/web SAPI state.

**Classification:** Operational/performance configuration.

**False-positive and evidence risks**

- Default PHP CLI installation will often produce this finding; that is expected and correctly informational.
- The check is CLI-only and says nothing about production web request performance or security.
- Does not treat ambiguous values as enabled; conservative and safe.

**Version notes:** PHP 8.5 still honors both enable directives. No security-specific version exception identified.

**Verdict:** Valid informational check; low security value but low noise because severity is `INFO`.

---

### OPC-004 — OPcache Capacity Is Configured at Minimum Limits

**Current implementation — Verified (repository)**

- Checks `opcache.memory_consumption <= 8` MB and/or `opcache.max_accelerated_files <= 200`.
- Reports one combined `INFO` / `NEEDS_REVIEW` finding when OPcache is available and either non-numeric-safe threshold is met.
- Evidence explicitly labels values as PHP CLI configuration.

**Technical and security justification — Verified (PHP manual)**

- Official documentation states the minimum allowed `opcache.memory_consumption` is `8` MB, enforced if a smaller value is set.
- Minimum allowed `opcache.max_accelerated_files` is `200`; values outside the range are clamped.
- Official documentation explicitly warns there is no universally correct memory allocation or revalidation frequency.

**Classification:** Performance/operational capacity review, **not a security finding**. The recommendation appropriately calls the minimum values "not necessarily inadequate".

**False-positive and evidence risks**

- Small applications can legitimately function at minimum values.
- This measures configured capacity, not cache hit rate, cache restarts, or actual application script count.
- PHP 8.5 change — Verified (PHP manual): changing `opcache.memory_consumption` after OPcache shared memory is set up now fails and logs a warning (for example via FPM pool `php_admin_value`) instead of being silently ignored. This reinforces that CLI values must not be treated as effective FPM runtime values.

**Version notes:** Minimums and clamping are current documented behavior; PHP 8.5 adds runtime-change warning behavior for memory consumption.

**Verdict:** Valid informational operational check; do not elevate to security severity.

---

### OPC-005 — OPcache API Path Restriction Is Not Configured

**Current implementation — Verified (repository)**

- Triggers when OPcache is available and `opcache.restrict_api` is a string that becomes empty after stripping.
- Severity: `INFO`; status: `NEEDS_REVIEW`.
- Recommendation advises reviewing whether OPcache API functions are used by administrative scripts and configuring restriction if appropriate.

**Technical and security justification — Verified (PHP manual)**

- `opcache.restrict_api` restricts OPcache API functions to scripts whose main-script path starts with the specified string.
- Official documentation lists restricted functions including `opcache_get_status()`, `opcache_get_configuration()`, `opcache_reset()`, `opcache_invalidate()`, `opcache_is_script_cached()`, and — new in PHP 8.5 — `opcache_is_script_cached_in_file_cache()`.
- An empty value means no restriction. This can expose cache status/control functions to PHP code paths that can call them, though exploitation requires script execution/access in the relevant environment.
- The manual notes the comparison is a plain case-sensitive prefix match with no path normalization; `/var/www/admin` also matches `/var/www/administrator`, so a trailing directory separator matters.

**Classification:** Security hardening / least privilege, context-dependent.

**False-positive and evidence risks**

- Many applications never expose OPcache API functions or administrative script execution; empty restriction is common and not automatically vulnerable.
- Current recommendation could be strengthened by warning about the prefix-match behavior and trailing directory separator.
- `INFO` + `NEEDS_REVIEW` is appropriately conservative.

**Version notes:** Directive has been available well before PHP 8.5; PHP 8.5 adds `opcache_is_script_cached_in_file_cache()` to the restricted API set. CLI resolves symlinks in main-script path before restriction checks — Verified (PHP manual); this is another CLI/FPM nuance.

**Verdict:** Defensible informational hardening check; keep `INFO` and avoid claiming active exposure.

---

### OPC-006 — OPcache File Cache Directory Is World-Writable

**Current implementation — Verified (repository)**

- Inspector collects `opcache.file_cache` string via `ini_get()`.
- If non-empty, `inspect_opcache_file_cache()` uses `Path.stat()` on the configured path and records existence, directory status, mode, and world-writable flag.
- Rule triggers when OPcache is available, metadata is a dict, `exists is True`, `is_directory is True`, `world_writable is True`, and `is_world_writable(mode)` is true.
- Severity: `MEDIUM`; status: `NEEDS_REVIEW`.
- Only the immediate configured path is inspected; no parent-directory chain, symlink distinction, cache file inspection, or related directive collection.

**Technical and security justification — Verified (PHP manual)**

- `opcache.file_cache` enables a second-level file cache directory; `opcache.file_cache_consistency_checks` controls checksum validation when loading from file cache.
- If an untrusted local user can write to a cache directory used by PHP, that is a credible unsafe-write condition; correctness/security impact increases if file-cache integrity checks are disabled or cache files can be altered.
- Severity `MEDIUM` with `NEEDS_REVIEW` is reasonable for credible world-writable access without claiming confirmed code execution.

**False-positive and evidence risks**

- World-writable directory does not by itself prove PHP uses it or that an attacker can exploit cache contents; checksum validation and filesystem ownership matter.
- As with FPM file checks, world-writable directory with sticky bit is not automatically equivalent to a non-sticky world-writable directory, but OPC-006 currently flags any world-writable directory regardless of sticky bit. This may be noisy for unusual shared directories; requires review rather than automatic severity escalation.
- The inspector does not collect `opcache.file_cache_only`, `opcache.file_cache_consistency_checks`, `opcache.file_cache_fallback`, or PHP 8.5's `opcache.file_cache_read_only`.
- PHP 8.5 adds `opcache.file_cache_read_only` for read-only file systems (e.g. read-only containers), best used with `validate_timestamps=0`, `enable_file_override=1`, and `file_cache_consistency_checks=0`. Without collecting this flag, OPC-006 cannot distinguish an intentionally read-only deployment context and may produce misleading permission findings on unusual filesystem mounts.
- Symlink handling and parent-directory permissions are not assessed for the file cache path unlike OPC-009's preload handling.

**Version notes:** `opcache.file_cache_read_only` is available as of PHP 8.5.0. Existing `file_cache_consistency_checks` default is `1`; PHP 8.0+ note: file cache is not populated with newly compiled scripts if JIT is enabled. No execution of PHP runtime was performed in this review.

**Verdict:** Valid security-review rule; keep `MEDIUM`/`NEEDS_REVIEW`, but enhance evidence before adding related sub-findings.

---

### OPC-007 — OPcache File Permission Validation Is Disabled

**Current implementation — Verified (repository)**

- Triggers when OPcache is available and `opcache.validate_permission` string, after stripping, equals `"0"`.
- Does not trigger for `"off"`, `"false"`, `"no"`, empty, missing, or non-string values.
- Severity: `INFO`; status: `NEEDS_REVIEW`.
- Recommendation correctly frames the question around sharing OPcache across different system users and requires verification in FPM/web SAPI.

**Technical and security justification — Verified (PHP manual)**

- `opcache.validate_permission` validates cached file permissions against the current user; default is `0` (disabled); available as of PHP 7.0.14.
- If OPcache is shared across users with differing filesystem access, disabled permission validation can allow cached bytecode access decisions to not reflect current file permissions. In a typical single-user FPM pool, default disabled is common and not necessarily a finding.

**Classification:** Security hardening, highly context-dependent.

**False-positive and evidence risks**

- Default `0` is common; without evidence of cross-user OPcache sharing, this is a review prompt, not proof of exposure.
- Exact `"0"` matching is narrower than OPC-002's boolean interpretation; if future config uses `off`/`false`/`no`, current rule would not flag it. This is a potential false negative in evidence handling, not a safety risk.
- CLI configuration does not prove FPM/web SAPI configuration; multiple pools/users and shared memory arrangement are not confirmed.

**Version notes:** Available since PHP 7.0.14; still documented with default `0` in current manual. No PHP 8.5 behavioral change found in reviewed docs.

**Verdict:** Defensible `INFO`/`NEEDS_REVIEW` check; improve boolean parsing and add explicit "cross-user sharing unverified" wording if refined.

---

### OPC-008 — OPcache Root Validation Is Disabled in FPM Chroot Pool

**Current implementation — Verified (repository)**

- Evaluated inside the FPM configuration loop, not inside the PHP CLI block.
- Requires: FPM config has no `error`, no `include_errors`, `php.available is True`, OPcache available, `opcache.validate_root` equals `"0"` after strip, and a `chroot` setting belonging to a named pool section.
- Deduplicates by `(source, pool_name)`.
- Severity: `INFO`; status: `NEEDS_REVIEW`.
- Evidence labels `opcache.validate_root=0` as "(PHP CLI configuration)" while combining it with FPM config `chroot` evidence.

**Technical and security justification — Verified (PHP manual)**

- Official documentation states `opcache.validate_root` prevents name collisions in chrooted environments and **should be enabled in all chrooted environments to prevent access to files outside the chroot**.
- Available as of PHP 7.0.14; default `0`.
- PHP manual's preloading/FPM architecture notes imply configuration must be checked in the relevant environment; current rule correctly refuses incomplete FPM config evidence.

**Classification:** Security hardening, context-dependent on actual chroot deployment.

**False-positive and evidence risks**

- This is one of the strongest official security statements in the OPcache manual, so an `INFO`/`NEEDS_REVIEW` check is reasonable.
- Critical limitation: `opcache.validate_root` is read from **PHP CLI**, while `chroot` is read from FPM configuration files. The rule explicitly notes CLI configuration is not proof of effective FPM configuration. FPM may load different INI values; PHP 8.5 `php_admin_value` behavior can cause runtime warnings/failures rather than silently changed values.
- Does not verify FPM runtime `chroot()` syscall, effective pool config overrides, or whether master process has chroot active.
- Ignores `include_errors`, which is conservative and correct because incomplete include evidence could hide a chroot setting.

**Version notes:** `validate_root` available since PHP 7.0.14; no PHP 8.5-specific change found. PHP 8.5 memory-change warning behavior reinforces avoiding CLI-to-FPM equivalence claims.

**Verdict:** Technically well-justified security check; keep severity `INFO`/`NEEDS_REVIEW` and clearly state CLI/FPM evidence limitation.

---

### OPC-009 — OPcache Preload Script Permissions Require Review

**Current implementation — Verified (repository)**

- `opcache.preload` is collected by `ini_get()`.
- If non-empty, `inspect_opcache_preload()` collects:
  - original configured path
  - symlink status and resolved target path
  - target existence, regular-file status, mode (including special bits), UID/GID
  - target parent-directory metadata and separate symlink-containing directory metadata
  - errors for missing/broken symlink, resolution/stat failures
- Rule behavior:
  - file missing/uninspectable/non-regular: `INFO` / `NEEDS_REVIEW`
  - world-writable preload file: `MEDIUM` / `NEEDS_REVIEW`
  - immediate target parent or symlink-containing directory uninspectable: `INFO` / `NEEDS_REVIEW`
  - world-writable immediate parent without sticky bit: `MEDIUM` / `NEEDS_REVIEW`
  - world-writable parent with sticky bit (`0o1777`): not automatically flagged
  - file findings and directory findings are independent; broken symlinks still assess symlink-containing directory
  - group-writable permissions and scanner write access are not treated as automatic findings
  - deduplicates equivalent paths without hiding inspection errors

**Technical and security justification — Verified (PHP manual)**

- `opcache.preload` specifies a PHP script compiled and executed at server startup; preloaded files become available to all requests until shutdown.
- Running preloading as root is not allowed by default for security reasons; `opcache.preload_user=root` explicitly permits it on server SAPIs.
- Because the preload script executes at server startup, write access by an untrusted local user to the script (or its containing directory) is a credible integrity/security risk.
- Read-only metadata collection and `NEEDS_REVIEW` framing are appropriate; filesystem permission metadata never proves actual runtime execution or effective FPM user.

**False-positive and evidence risks**

- Relative `opcache.preload` paths: inspector calls `Path(filename)` relative to the PSAMT scanner process working directory, not necessarily the PHP server working directory. Official preloading example uses a relative path (`opcache.preload=preload.php`). This can produce false missing/file-report evidence if server cwd differs. This is a significant evidence-accuracy limitation.
- Does not collect `opcache.preload_user`, so it cannot distinguish preload run as root versus unprivileged user.
- Does not inspect files included/compiled by the preload script (`include`/`opcache_compile_file`), which also get loaded into persistent memory at startup.
- Only immediate parent directories (target and symlink-containing) are inspected; higher ancestors, ACLs, SELinux contexts, group-writable files, and `scanner_writable` are intentionally not treated as automatic findings.
- PHP 8.3+ note — Verified (PHP manual): `opcache.preload_user` does not need to be set to allow preloading while running as root when using CLI SAPI or phpdbg SAPI. This affects any root-preload rule, not OPC-009's permission scanning.
- Preloading is not supported on Windows per manual; target project is Linux-oriented.

**Version notes:** `opcache.preload` and `opcache.preload_user` available as of PHP 7.4.0; root preload exception for CLI/phpdbg as of PHP 8.3.0. No PHP 8.5 preload-specific change identified in reviewed documentation.

**Verdict:** Strongest current OPcache file-permission rule; technically justified. Remaining evidence gaps are relative path handling, missing preload user, and content/included files.

---

## 3. Identified Coverage Gaps

### 3.1 Meaningful security-related gaps

| Priority | Gap | Why it matters | Current evidence status |
|---|---|---|---|
| High | `opcache.preload_user` is not collected or evaluated | Official PHP manual explicitly states root preloading is disallowed by default for security reasons and `opcache.preload_user=root` allows it. | Inspector collects `opcache.preload` but not `opcache.preload_user`. |
| Medium | Preload script can load other files via `include`/`require`/`opcache_compile_file()` | Preloading executes at startup and persists declarations globally; permissions of referenced files are not inspected. | OPC-009 inspects only configured entry path and immediate parents. |
| Medium | Relative preload paths not resolved against PHP server working directory | Can cause false missing-file findings or wrong filesystem metadata; manual example uses relative path. | Inspector uses process cwd implicitly via `Path(path)`. |
| Medium | PHP 8.5 `opcache.file_cache_read_only` not collected | OPC-006 may misclassify read-only/container file-cache setups and cannot document read-only intent; official manual describes read-only file systems and companion settings. | Not in `OPCACHE_DIRECTIVES`. |
| Medium | File cache integrity/permission context incomplete | `opcache.file_cache_consistency_checks`, `file_cache_only`, `file_cache_fallback` not collected; OPC-006 checks only immediate directory path and does not handle sticky/symlink/parent context like OPC-009. | Not collected/evaluated. |
| Low–Medium | `opcache.enable_file_override=1` combined with disabled timestamp validation | Official manual explicitly warns file override risks returning stale data if `validate_timestamps` is disabled. | Both directives collected, but no combined rule or recommendation. |
| Low | `opcache.validate_permission` boolean parsing is narrower than OPC-002 | `off`/`false`/`no` would not trigger OPC-007 though they are false-like values; affects consistency of evidence. | Rule checks exact `"0"` only. |
| Low | `opcache.use_cwd=0` and `opcache.revalidate_path=0` are not collected | Manual documents relative-include key collisions and symlink/path-change behavior; these are mostly correctness/operational concerns requiring application context. | Not collected. |

### 3.2 Documentation gap — Verified (repository)

`docs/06-opcache-audit.md` currently documents only through `OPC-007`, and its directive list omits newer collected directives `opcache.validate_root` and `opcache.preload`. It also does not document `OPC-008` or `OPC-009`. This is an existing documentation drift issue separate from rule logic; this review does not modify that file.

### 3.3 PHP 8.5+ considerations — Verified (PHP manual)

- OPcache is always built into PHP and always loaded as of PHP 8.5; `--enable-opcache`/`--disable-opcache` build flags removed; `zend_extension=opcache.so`/DLL directives emit warning. OPC-001 "not detected" is therefore less likely to mean "not installed" on 8.5+, though `php --ri` behavior itself was not executed in this review.
- `opcache.file_cache_read_only` is new in PHP 8.5 and changes intended file-cache operation for read-only filesystems/containers.
- `opcache.memory_consumption` changes after OPcache shared memory setup now fail/log warning instead of silently doing nothing; reinforces CLI/FPM configuration divergence caution, especially with FPM pool `php_admin_value`.
- `opcache.restrict_api` now also restricts `opcache_is_script_cached_in_file_cache()` in PHP 8.5; OPC-005 remains valid and recommendation can mention this.
- `opcache.jit` default was `tracing` before PHP 8.4 and is `disable` as of PHP 8.4; `opcache.jit_hot_loop` default changed to 61 in PHP 8.5. These are performance/JIT tuning concerns, not standalone security rules.
- `opcache.validate_permission` and `opcache.validate_root` are available since PHP 7.0.14; `opcache.preload`/`preload_user` since PHP 7.4.0; PHP 8.3 changed root preload allowance for CLI/phpdbg SAPIs.

### 3.4 Areas intentionally not proposed as security rules

These are performance, operational, debugging, or application-compatibility settings. They should not become findings solely because they differ from defaults:

- `opcache.jit`, JIT tuning directives (`jit_buffer_size`, `jit_hot_loop`, etc.) — performance; enabling JIT is not inherently insecure per official docs.
- `opcache.save_comments=0` — documented application compatibility risk (annotations/frameworks), not a security finding.
- `opcache.optimization_level` unsafe debug bits — debugging/optimizer tuning; not default-production security posture without more evidence.
- `opcache.protect_memory`, `preferred_memory_model`, `mmap_base`, `huge_code_pages`, `lockfile_path` — debugging/platform/performance.
- `opcache.max_wasted_percentage`, `force_restart_timeout`, `max_file_size`, `blacklist_filename`, `file_update_protection`, `max_file_size` — capacity/availability/operational caching; partial-file caching risk is deployment-dependent.
- `opcache.error_log`, `log_verbosity_level`, `record_warnings` — logging/observability.
- `opcache.revalidate_freq` alone — ignored when timestamp validation is disabled; no universal correct value.
- `opcache.file_update_protection=0` — operational integrity tradeoff; not inherently a security vulnerability.
- `opcache.file_cache_read_only=0` or `1` alone — deployment/filesystem mode choice; only meaningful in combination with file-cache permissions and integrity context.
- Windows-only directives (`opcache.cache_id`, `opcache.file_cache_fallback`, `opcache.mmap_base`) — not applicable to current Linux target; preloading unsupported on Windows per manual.

---

## 4. Prioritised Candidate Rules

### Candidate 1 (Recommended) — OPC-010: OPcache Preload Configured to Run as Root

**Directive/configuration area**

- `opcache.preload` (must be non-empty/configured)
- `opcache.preload_user` (explicit `root` value)
- Optionally PHP CLI version/SAPI context to qualify PHP 8.3+ CLI/phpdbg exception

**Security rationale — Verified (PHP manual)**

Running preloading as root is disallowed by default for security reasons. Setting `opcache.preload_user=root` explicitly permits preload code to execute with root privileges on server SAPIs. Preload scripts run once at server startup and can define globally available classes/functions and execute code; a root compromise of the preload path/process has high impact. This is a configuration-evidence finding, not proof the preload path is writable or currently exploited.

**Applicable PHP versions**

- `opcache.preload` and `opcache.preload_user`: PHP 7.4.0+.
- PHP 8.3.0+: `opcache.preload_user` need not be set to allow preloading as root when using CLI SAPI or phpdbg SAPI. This exception must be reflected in evidence/recommendation to avoid overstating root-preload exposure for CLI config.
- Preloading is not supported on Windows per manual.

**Relevant official references**

- PHP Manual — OPcache Runtime Configuration: `opcache.preload`, `opcache.preload_user`  
  https://www.php.net/manual/en/opcache.configuration.php
- PHP Manual — Preloading  
  https://www.php.net/manual/en/opcache.preloading.php

**Required inspection evidence**

1. Add `"opcache.preload_user"` to `OPCACHE_DIRECTIVES` so CLI `ini_get()` value is collected.
2. Trigger only when:
   - PHP CLI is available,
   - Zend OPcache is available (or at minimum collected configuration evidence exists),
   - `opcache.preload` is a non-empty string, and
   - `opcache.preload_user` is a string whose normalized value is `root` (case-insensitive; consider trimming).
3. Include the configured preload path, `opcache.preload_user` value, and explicit "(PHP CLI configuration)" wording in evidence.
4. Recommendation should state that the collected configuration is PHP CLI evidence, not verified PHP-FPM/web SAPI runtime configuration, and require verification in actual FPM/web SAPI.
5. If numeric UID `"0"` is considered later, document whether PHP accepts numeric UID for `preload_user`; do not assume without source/manual verification. The manual currently documents a system username value (`root`), so initial rule should target `root`.

**Severity and status recommendation**

- **Severity:** `MEDIUM` by default; `HIGH` only if organizational policy treats any explicitly permitted root preload as critical. `MEDIUM` avoids asserting active root compromise while still surfacing the explicit opt-in.
- **Status:** `NEEDS_REVIEW`
- **Title suggestion:** `OPcache preload is configured to run as root`

**Potential false positives**

- Containers or intentionally root-run startup environments where root preload is deliberate and constrained.
- CLI SAPI/PHP 8.3+ exception: root preloading may be allowed for CLI/phpdbg without `preload_user`; conversely explicit `root` may be less meaningful if only CLI used.
- CLI `php.ini` value may differ from FPM/web SAPI value; `opcache.preload_user` is `INI_SYSTEM` and may be overridden at service/pool level.
- `opcache.preload_user=root` alone does not prove preload script is writable by untrusted users; combine with OPC-009 evidence if evaluating actual permission risk.
- Empty/absent `opcache.preload`: must not emit finding even if `preload_user=root` is configured.

**Proposed test scenarios**

- `opcache.preload="/srv/app/preload.php"` and `opcache.preload_user="root"` → one OPC-010 finding; evidence includes path and `root`; status `NEEDS_REVIEW`.
- `opcache.preload=""` and `opcache.preload_user="root"` → no OPC-010 finding.
- Missing `opcache.preload_user` with non-empty preload → no OPC-010 finding (default root preload disallowed on server SAPI; do not assume insecure).
- `opcache.preload_user="www-data"` (or other non-root) → no finding.
- Whitespace/case variations (`" ROOT "`, `"Root"`) → normalized root finding if implementation chooses trimming/lowercase; document behavior and test consistently.
- OPcache unavailable → no finding.
- PHP CLI unavailable → no finding (consistent with existing PHP/OPC guard behavior unless evidence deliberately handles absence).
- Ensure existing OPC-001..OPC-009 tests remain unchanged and pass.

**Complexity:** Low for directive collection and rule branch; Medium for accurately wording CLI/FPM/CLI-8.3-exception caveats. No filesystem permission changes or execution.

---

### Candidates evaluated but not recommended as standalone rules now

These are coverage gaps, but the evidence or context needed for an evidence-based rule is missing or better handled by enhancing existing rules:

1. **File cache integrity/read-only context** — collect `opcache.file_cache_consistency_checks`, `opcache.file_cache_only`, `opcache.file_cache_fallback`, and `opcache.file_cache_read_only` (PHP 8.5+) before changing OPC-006. A standalone "consistency checks disabled" rule would false-positive where file cache is absent/unused or directory is protected/read-only; better as conditional enhancement to OPC-006 and inspect full directory context.
2. **`enable_file_override=1` + `validate_timestamps=0` stale-data combination** — official manual documents risk, but this is primarily operational/stale-code correctness; if added later, `INFO`/`NEEDS_REVIEW` only after validating deployment context. It requires no new inspection evidence (both directives already collected).
3. **`use_cwd=0` relative path collision** — official manual documents collision/security-adjacent wrong-script behavior, but impacting multiple apps/shared hosting requires application context not currently collected; avoid flagging default/low-context configs.
4. **Preload included/compiled dependent files permissions** — potentially high impact because preload can execute/load additional files, but requires PHP source/static analysis or runtime instrumentation; high false-positive/complexity risk. Document as future enhancement, not OPC-010.
5. **Preload relative path resolution** — fix evidence accuracy first (known server cwd or mark unresolved/INFO) rather than create a rule based on scanner cwd.
6. **`opcache.revalidate_path=0` symlink path staleness** — default behavior and largely deployment/operational; no universal security finding without symlink/deployment evidence.
7. **JIT/optimizer/debug/logging directives** — performance/debugging/observability, not security rules per current official documentation.

---

## 5. False-Positive and Implementation Complexity Assessment

| Area | False-positive risk | Evidence sufficiency | Implementation complexity | Notes |
|---|---|---|---|---|
| OPC-001 | Medium | Insufficient to prove web runtime | Low | CLI `--ri` return code; PHP 8.5 always bundled/loaded weakens "not installed" inference. |
| OPC-002 | High (intentional production pattern) | Sufficient for CLI config only | Low | Boolean parsing already broad (`0/off/false/no`). Keep INFO. |
| OPC-003 | High (CLI default disabled) | Sufficient for CLI state only | Low | Correctly INFO; no FPM conclusion. |
| OPC-004 | Medium (small apps legitimate) | Capacity config only; no runtime metrics | Low | Official manual says no universal correct values; PHP 8.5 runtime-change warning caveat. |
| OPC-005 | Medium (no API usage) | CLI directive only; no call-site usage | Low | Prefix-match nuance and PHP 8.5 added restricted function should inform recommendation wording. |
| OPC-006 | Medium–High (read-only/containers, sticky, parent context) | Partial; no related directives/symlinks/parents | Low–Medium | PHP 8.5 `file_cache_read_only` should be collected before refining rule. |
| OPC-007 | High (default `0` common) | Partial; no cross-user sharing evidence; exact `"0"` only | Low | Keep INFO; consider false-like values and explicit unknown-context wording. |
| OPC-008 | Medium (CLI/FPM divergence, chroot evidence) | Good config evidence but CLI value for validate_root; FPM config completeness check | Medium | Official manual strongly supports validate_root in chroot; keep INFO/NEEDS_REVIEW. |
| OPC-009 | Medium (relative path, ACL/SELinux, parent scope) | Good metadata for entry path/symlinks; missing preload_user/included files | Medium | Strong permission design; relative path and preload user gaps. |
| Proposed OPC-010 | Medium (intentional root, CLI 8.3 exception, INI_SYSTEM/FPM differences) | Low-complexity additional directive; requires preload + preload_user evidence | Low–Medium | Justified if scoped narrowly to non-empty preload + explicit `root`; avoid claiming runtime compromise. |

### Cross-cutting evidence limitations

- `inspect_opcache()` invokes the inspected PHP **CLI** binary and queries `ini_get()`; it does not query PHP-FPM master/workers, Apache mod_php, or another web SAPI.
- Configuration files are read-only evidence; `opcache.preload` script execution, loaded FPM pools, effective overrides, and cache contents are not verified.
- Filesystem metadata checks are point-in-time snapshots and do not account for ACLs, SELinux/AppArmor, mount-level restrictions, or process-specific access.
- No changes to runtime configuration or filesystem state occur during inspection; this matches PSAMT's read-only principle.

---

## 6. Recommendations for Future Improvements

1. **Implement OPC-010 narrowly** after adding `opcache.preload_user` to `OPCACHE_DIRECTIVES`; trigger only on non-empty `opcache.preload` + explicit normalized `root`, with `MEDIUM`/`NEEDS_REVIEW` (or policy-defined severity) and explicit PHP CLI / not-verified-FPM wording.
2. **Rework OPcache documentation (`docs/06-opcache-audit.md`)** to include `opcache.validate_root`, `opcache.preload`, `opcache.preload_user`, OPC-008, OPC-009, PHP 8.5 notes, and CLI/FPM limitations. (Documentation drift is verified; not changed in this review.)
3. **Enhance file-cache evidence** before adding rules: collect `opcache.file_cache_read_only` (8.5+), `opcache.file_cache_consistency_checks`, `opcache.file_cache_only`, `opcache.file_cache_fallback`; consider symlink/parent/sticky metadata parity with OPC-009 and clarify OPC-006 findings for read-only deployments.
4. **Improve OPC-007 boolean handling** to recognize documented false-like values consistently with OPC-002, and make evidence state that cross-user OPcache sharing is not verified.
5. **Improve OPC-009 evidence** for relative preload paths (do not silently resolve against scanner cwd as if it were server cwd) and document that only the configured entry file/immediate parents are assessed; consider future source-level inspection of preload includes as a separate high-complexity feature.
6. **Treat stale-cache combinations as operational/contextual warnings**: `enable_file_override=1` with `validate_timestamps=0` is explicitly documented as stale-data risk; if desired, add an `INFO`/`NEEDS_REVIEW` note without claiming security compromise.
7. **Keep performance/operational directives out of security severity** (`memory_consumption`, `max_accelerated_files`, `jit*`, `save_comments`, `protect_memory`, etc.) unless combined with concrete security context.
8. **If real PHP-FPM/web SAPI assurance is required**, add a separately secured diagnostic mechanism in future scope; do not describe current CLI/config-file evidence as verified runtime configuration.

---

## 7. Final Decision: Is OPC-010 Justified?

**Yes — OPC-010 is justified, with narrow scope.**

- **Directive/configuration area:** `opcache.preload` + `opcache.preload_user`.
- **Trigger condition:** Zend OPcache evidence available, PHP CLI available, `opcache.preload` non-empty, and `opcache.preload_user` explicitly configured as `root` (normalized).
- **Rationale:** Official PHP manual states preloading as root is disallowed by default for security reasons and `opcache.preload_user=root` explicitly permits it; preload scripts execute at server startup.
- **Recommended severity/status:** `MEDIUM` / `NEEDS_REVIEW` (or policy-defined `HIGH` if root preload is categorically critical).
- **Material limitations:** CLI configuration only; not verified PHP-FPM/web SAPI; PHP 8.3+ CLI/phpdbg root preload exception; intentional root/container setups may be legitimate; `preload_user=root` alone does not prove preload script writability or active exploitation.
- **Other candidates:** Not justified as new standalone rules now; prioritize evidence collection/enhancements to OPC-006, OPC-007, OPC-009 and documentation updates first.

No application code, tests, dependencies, commits, or pushes were changed during this review. Only this review document was created.
