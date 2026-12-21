# php-vuln-check

Read-only scanner for the three PHP CVE waves disclosed between October and
December 2026:

| Wave | Date | CVEs | Nickname |
|---|---|---|---|
| 1 | 2026-10-21 | CVE-2026-109618, CVE-2026-109619 | "PHP2Shell" |
| 2 | 2026-11-19 | CVE-2026-129289, CVE-2026-115560, CVE-2026-126714, CVE-2026-129481 | — |
| 3 | 2026-12-17 | 15 CVEs incl. CVE-2026-128988, CVE-2026-151070, CVE-2026-151113, CVE-2026-150630, CVE-2026-150691 | — |

Each wave's fix is a cumulative point release per branch (a later release
always includes the earlier waves' fixes too), so the script only has to
compare an installed PHP version against one small per-branch table to tell
you exposure to all three waves at once.

## What it checks

- Every `php`/`phpX.Y` CLI binary it can find (`/usr/bin`, `/usr/local/bin`,
  `/opt/*/bin`, Plesk's PHP handlers, `update-alternatives --list php`).
- Every `php-fpm`/`phpX.Y-fpm` binary it can find.
- Every **running** `php-fpm` master/worker process, resolved via
  `/proc/<pid>/exe` — this catches the case where a package was upgraded but
  the service was never restarted, so the binary on disk is patched but the
  process in memory is still running the old, vulnerable code (and flags it
  separately if the on-disk binary has since been deleted/replaced).

It does **not** exploit anything and does **not** change anything. The only
commands it runs are `php[-fpm] -v` and reads under `/proc`. All remediation
commands are printed for you to run yourself — nothing is executed
automatically.

## Usage

```sh
curl -fsSL https://raw.githubusercontent.com/aymenkmar/php-vuln-check/master/php-vuln-check.sh | sudo sh
```

Exit codes: `0` all patched, `1` vulnerable or EOL/no-fix found, `2` version
undetermined, `3` no PHP found or non-Linux host.

## Fixed versions this script checks against

| Branch | Wave 1 fix | Wave 2 fix | Wave 3 fix (latest) |
|---|---|---|---|
| 8.2 | 8.2.35 | 8.2.36 | 8.2.37 |
| 8.3 | 8.3.36 | 8.3.37 | 8.3.38 |
| 8.4 | 8.4.27 | 8.4.28 | 8.4.29 |
| 8.5 | 8.5.12 | 8.5.13 | 8.5.14 |
| 8.6 | n/a (didn't exist yet) | 8.6.0 | 8.6.1 |
| 8.1 and older | **EOL — no official fix for any wave**, migrate to 8.2+ | | |

PHP 8.2 itself reaches end-of-life for security support on 2026-12-31 — this
is likely its last upstream security release.

## Interim mitigations (if you can't upgrade immediately)

- **CVE-2026-129289** (PHP-FPM FastCGI request smuggling) only matters if the
  front end reuses FastCGI connections — disable `fastcgi_keep_conn` (nginx)
  or `enablereuse=on` (Apache `mod_proxy_fcgi`).
- **CVE-2026-115560** (session upload-progress RCE) — set
  `session.upload_progress.enabled = 0`.
- **CVE-2026-151113** / **CVE-2026-150630** only affect `mod_php`
  (`apache2handler` SAPI) — hosts running PHP only via `php-fpm`/`php-cgi`
  aren't exposed to these two.
- **CVE-2026-150691** (OPcache JIT) only applies when `opcache.jit` is
  enabled (off by default).

## Known gaps

- Containerized PHP (Docker/Kubernetes) is not scanned — run the script
  inside the container/pod separately.
- Distro-backported point releases are trusted at face value (same approach
  used for the PHP2Shell wave) — PHP's Sury/Debian/RHEL builds reliably bump
  the real upstream version number for these CVEs, unlike e.g. nginx, which
  needs changelog-level inspection.

## Testing

Classification logic was unit-tested against every branch/threshold
combination, and the full scan path (CLI, FPM binary, live-worker including
the "upgraded but not restarted" stale-binary case) was verified end-to-end
on a disposable Ubuntu 24.04 VM with php8.1 (EOL)/php8.2/php8.4 installed
side by side.
