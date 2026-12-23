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
  separately if the on-disk binary has since been deleted/replaced). This
  includes workers running **inside a container** (Docker, Podman,
  containerd, a Kubernetes pod — any runtime): the script `chroot`s into
  `/proc/<pid>/root` to read the real version from the container's own
  filesystem, with no `docker`/`kubectl`/`crictl` needed.
- Containers with **no live `php-fpm` worker right now** (a PHP-CLI-only
  image, or FPM not started yet) — via `docker`/`podman ps` + `exec`, when
  one of those CLIs is usable as the user running the script. A raw
  containerd/CRI-O node with neither CLI installed, and nothing currently
  running, still needs a manual check inside that specific container.

It does **not** exploit anything and does **not** change anything. The only
commands it runs are `php[-fpm] -v` (on the host, or inside a container via
`chroot`/`exec`) and reads under `/proc`. All remediation commands are
printed for you to run yourself — nothing is executed automatically.

## Usage

```sh
curl -fsSL https://raw.githubusercontent.com/aymenkmar/php-vuln-check/master/php-vuln-check.sh | sudo sh
```

Exit codes: `0` all patched (including EOL branches confirmed/likely patched
via a distro backport), `1` vulnerable or EOL/no-fix found, `2` version
undetermined, `3` no PHP found or non-Linux host. The final `RESULT:` line
breaks down every PHP branch found individually (e.g.
`RESULT: LIKELY_PATCHED (php8.2:PATCHED php8.1:EOL_LIKELY_PATCHED)`), since
one host commonly runs several branches side by side with different status.

## Fixed versions this script checks against

| Branch | Wave 1 fix | Wave 2 fix | Wave 3 fix (latest) |
|---|---|---|---|
| 8.2 | 8.2.35 | 8.2.36 | 8.2.37 |
| 8.3 | 8.3.36 | 8.3.37 | 8.3.38 |
| 8.4 | 8.4.27 | 8.4.28 | 8.4.29 |
| 8.5 | 8.5.12 | 8.5.13 | 8.5.14 |
| 8.6 | n/a (didn't exist yet) | 8.6.0 | 8.6.1 |
| 8.1 and older | **EOL upstream — php.net ships no official fix**, see below | | |

PHP 8.2 itself reaches end-of-life for security support on 2026-12-31 — this
is likely its last upstream security release.

## EOL branches (8.1 and older): checking for a distro backport

Upstream php.net truly ships nothing for EOL branches, but distro packagers
(Sury, Canonical/Ubuntu, Debian, etc.) routinely keep backporting CVE fixes
into EOL branches on their own, independent of upstream — this is normal,
established practice (e.g. Debian LTS), not a one-off. An EOL install is
reported as `EOL_LIKELY_PATCHED` instead of a flat `EOL_NO_FIX`/`VULNERABLE`
when the script finds evidence of this, with two tiers of confidence:

1. **Changelog-confirmed (strongest).** The script reads the installed
   package's own `changelog.Debian.gz`
   (`/usr/share/doc/phpX.Y-common/changelog.Debian.gz`) and checks whether
   it explicitly lists one of this wave's CVE IDs as backported. This is a
   first-party, on-host fact — whichever packager maintains the installed
   build (Sury, Canonical, Debian, ...) ships this file and tags each
   security fix by CVE ID in it. Reported as "CONFIRMED patched".
2. **Revision-floor fallback (weaker).** If no changelog file is present,
   the script instead compares the installed Sury-style package revision
   (e.g. `8.1.34-20`) against a revision floor sourced from a third-party
   advisory, **not independently confirmed** against Sury's own changelog.
   Reported as "likely already patched... verify yourself".

If neither check finds anything, the branch stays `EOL_NO_FIX` and the only
real fix is migrating to a supported branch (8.2+).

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

- A container's PHP that has **no live `php-fpm` worker right now** AND is
  on a host with neither `docker` nor `podman` usable (e.g. a bare
  containerd/CRI-O node) isn't scanned — run the script inside that
  container/pod separately.
- For a containerized install, the EOL changelog/revision-floor check (see
  below) only reads the **host's own** package database/changelog, never
  the container's — an EOL branch found inside a container always reports
  as `EOL_NO_FIX` unless the host happens to carry matching data, even if
  the container's own distro packager backported a fix. Run the script
  inside the container directly for a real answer in that case.
- Distro-backported point releases on supported branches (8.2+) are trusted
  at face value (same approach used for the PHP2Shell wave) — Sury/Debian/
  RHEL builds reliably bump the real upstream version number for these
  CVEs, unlike e.g. nginx, which needs changelog-level inspection.
- Remi-repo RHEL-family hosts (versioned PHP collections under
  `/opt/remi/phpXY/`, package names like `php84-php-fpm` instead of
  `php8.4-fpm`) are not recognized by the apt/dnf candidate-version or
  restart-command logic yet — only host-level PHP via the Sury/Debian or
  stock-distro naming convention is covered so far.

## Testing

Classification logic was unit-tested against every branch/threshold
combination, and the full scan path (CLI, FPM binary, live-worker including
the "upgraded but not restarted" stale-binary case) was verified end-to-end
on disposable Ubuntu 24.04/22.04 VMs with multiple PHP branches installed
side by side, covering: a Sury-sourced EOL branch with changelog-confirmed
and revision-floor-only patch detection, a stock-Ubuntu-archive EOL branch
(different upstream versioning scheme entirely) also changelog-confirmed,
and the not-yet-patched / mixed-branch-on-one-host reporting path.

Container scanning was verified end-to-end on a disposable Ubuntu 24.04 VM
with Docker installed, running three containers side by side: an EOL,
vulnerable `php:8.1-fpm` (live worker), a non-EOL, already-patched
`php:8.3-fpm` (live worker), and an EOL, vulnerable `php:7.4-cli` with no
FPM process at all — alongside a host-level `php8.3-fpm` install, to confirm
containerized and host-level detection don't interfere with each other and
the same container isn't reported twice by both detection paths.
