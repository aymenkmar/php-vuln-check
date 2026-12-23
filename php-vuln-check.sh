#!/bin/sh
# php-vuln-check.sh
#
# Read-only scanner for the three PHP CVE waves disclosed Oct-Dec 2026:
#   Wave 1 - "PHP2Shell"  (2026-10-21): CVE-2026-109618, CVE-2026-109619
#   Wave 2 - Nov 2026 set (2026-11-19): CVE-2026-129289 (PHP-FPM FastCGI
#            request smuggling / RCE), CVE-2026-115560 (session
#            upload_progress deserialization RCE), CVE-2026-126714 (session
#            file-handler race -> object injection), CVE-2026-129481
#            (session-shutdown use-after-free, incomplete fix for
#            CVE-2026-109619, does not affect 8.2)
#   Wave 3 - Dec 2026 set (2026-12-17): 15 CVEs incl. 5 critical, notably
#            CVE-2026-151113 and CVE-2026-150630 (mod_php / apache2handler
#            only - PHP-FPM and CGI are not affected by these two) and
#            CVE-2026-150691 (OPcache JIT stale-pointer, only when
#            opcache.jit is enabled)
#
# Each wave's fix is a cumulative point release per branch (a later release
# always includes the earlier waves' fixes too), so comparing the installed
# version against ONE per-branch table tells you exposure to all three waves
# at once - no changelog/backport guessing needed (unlike e.g. nginx, PHP's
# fixed version number is the real signal here).
#
# EOL branches (pre-8.2) get no official upstream fix, but Sury
# (packages.sury.org) has a track record of independently backporting CVE
# fixes into EOL branches via packaging-only patches (same upstream X.Y.Z,
# higher distro revision suffix) - confirmed for the Oct-2026 wave, and for
# the Dec-2026 wave this script checks for directly: Sury's own installed
# package changelog (/usr/share/doc/phpX.Y-*/changelog.Debian.gz) lists the
# exact CVE IDs it backports per revision, so when that file is present and
# names one of this wave's CVEs, that is a first-party, on-host confirmation
# - not a guess. Only when that changelog is unavailable does the script
# fall back to comparing the installed revision against a third-party-claimed
# floor, which is a weaker, unverified signal. Branches classified this way
# print as EOL_LIKELY_PATCHED, distinct from a genuinely unpatched EOL_NO_FIX.
#
# Containerized PHP is also covered, two ways:
#   - Any LIVE php-fpm worker anywhere on the host - including inside a
#     Docker/Podman/containerd/Kubernetes-pod container - is still found by
#     walking /proc, same as any other process on the node. A containerized
#     process's /proc/<pid>/exe only resolves to a path string that exists
#     INSIDE its own mount namespace, not on the host, so the version is
#     read by chroot-ing into /proc/<pid>/root (which gives host-side access
#     to that namespace's files) and running the binary from there - this
#     needs no docker/kubectl/crictl at all, and works for any container
#     runtime, since it's a plain /proc + chroot trick.
#   - Containers with no live php-fpm worker right now (php-cli-only images,
#     or fpm not started yet) are found separately via `docker`/`podman ps`
#     + `exec`, when either CLI is present and usable as this (root) user.
#     Raw containerd/CRI-O nodes with neither CLI installed aren't covered
#     by this second method - only by the live-worker /proc walk above.
#
# This script does NOT exploit anything and does NOT modify anything. It
# only runs `php -v` / `php-fpm -v` (or the equivalent already-resolved
# binary, on the host or inside a container via exec) and reads /proc.
# It prints the exact manual remediation commands at the end - nothing is
# executed automatically.
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/aymenkmar/php-vuln-check/master/php-vuln-check.sh | sudo sh
#
# Exit codes: 0 all patched (or EOL-likely-patched via distro backport),
#             1 vulnerable/EOL-no-fix found, 2 unknown, 3 no PHP found / not applicable

set -u

# Force C locale for every command below: several distros (notably French
# installs - confirmed on a real host where "Candidate:" is printed as
# "Candidat :") localize apt/dpkg/dnf output, which silently breaks the
# English-string parsing used for candidate-version lookups further down.
export LC_ALL=C LANG=C

RED=""; YEL=""; GRN=""; CYN=""; BOLD=""; RST=""
if [ -t 1 ]; then
  RED='\033[31m'; YEL='\033[33m'; GRN='\033[32m'; CYN='\033[36m'; BOLD='\033[1m'; RST='\033[0m'
fi

FOUND_PATHS=""
SEEN_LIVE=""
VULN_BRANCHES=""
# branch:version pairs for EOL branches, e.g. "8.1:8.1.34" - set from
# report_install() (runs in the main shell) rather than from inside
# classify() (runs inside a `$(...)` subshell, so its own variable writes
# never reach the parent shell - print_remediation() needs this to recheck
# the real installed version, not just assume the branch's final release).
EOL_BRANCH_VER=""
# distinct branches seen (insertion order) and their worst status each,
# "br:status" pairs - used to print a per-branch RESULT breakdown, since one
# host commonly runs several PHP branches side by side with different status.
BRANCH_LIST=""
BRANCH_STATUS=""
# container IDs already reported via a live-worker /proc hit - scan_containers
# skips these so the same container's PHP isn't printed twice.
CTR_SEEN=""
UNKNOWN_VER_COUNT=0
OVERALL="PATCHED"
ANY_FOUND=0

# --- per-branch fixed versions: "<php2shell_fix> <nov_fix> <dec_fix>" ---
# php2shell_fix of "0" means the branch did not exist yet in Oct 2026 (8.6),
# so wave 1 does not apply to it.
branch_fixes() {
  case "$1" in
    8.2) echo "8.2.35 8.2.36 8.2.37" ;;
    8.3) echo "8.3.36 8.3.37 8.3.38" ;;
    8.4) echo "8.4.27 8.4.28 8.4.29" ;;
    8.5) echo "8.5.12 8.5.13 8.5.14" ;;
    8.6) echo "0 8.6.0 8.6.1" ;;
    *) echo "" ;;
  esac
}

# $1 < $2 for plain X.Y.Z version strings (no GNU sort -V dependency)
ver_lt() {
  a1=$(echo "$1" | cut -d. -f1); a2=$(echo "$1" | cut -d. -f2); a3=$(echo "$1" | cut -d. -f3)
  b1=$(echo "$2" | cut -d. -f1); b2=$(echo "$2" | cut -d. -f2); b3=$(echo "$2" | cut -d. -f3)
  a1=${a1:-0}; a2=${a2:-0}; a3=${a3:-0}
  b1=${b1:-0}; b2=${b2:-0}; b3=${b3:-0}
  if [ "$a1" -ne "$b1" ]; then [ "$a1" -lt "$b1" ]; return $?; fi
  if [ "$a2" -ne "$b2" ]; then [ "$a2" -lt "$b2" ]; return $?; fi
  [ "$a3" -lt "$b3" ]
}

branch_of() {
  echo "$1" | awk -F. '{print $1"."$2}'
}

# prints "<STATUS> <waves>" for a bare X.Y.Z php version
classify() {
  ver="$1"
  br="$(branch_of "$ver")"
  fixes="$(branch_fixes "$br")"
  if [ -z "$fixes" ]; then
    pstatus="$(eol_patch_status_for_branch "$br" "$ver")"
    case "$pstatus" in
      LIKELY_PATCHED:*) echo "EOL_LIKELY_PATCHED -" ;;
      *) echo "EOL_NO_FIX -" ;;
    esac
    return
  fi
  set -- $fixes
  f1=$1; f2=$2; f3=$3
  if [ "$f1" != "0" ] && ver_lt "$ver" "$f1"; then
    echo "VULNERABLE wave1+wave2+wave3"
  elif ver_lt "$ver" "$f2"; then
    echo "VULNERABLE wave2+wave3"
  elif ver_lt "$ver" "$f3"; then
    echo "VULNERABLE wave3"
  else
    echo "PATCHED -"
  fi
}

add_found() {
  rp="$1"
  case " $FOUND_PATHS " in
    *" $rp "*) return 1 ;;
  esac
  FOUND_PATHS="$FOUND_PATHS $rp"
  return 0
}

get_version() {
  # $1 = executable path, prints bare X.Y.Z (or nothing on failure)
  [ -x "$1" ] || return 1
  "$1" -v 2>/dev/null | head -n1 | sed -n 's/^PHP \([0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\).*/\1/p'
}

worse() {
  case "$1 $2" in
    *VULNERABLE*) echo VULNERABLE ;;
    *EOL_NO_FIX*) echo EOL_NO_FIX ;;
    *UNKNOWN*) echo UNKNOWN ;;
    *EOL_LIKELY_PATCHED*) echo EOL_LIKELY_PATCHED ;;
    *) echo PATCHED ;;
  esac
}

# $1 = branch, $2 = status -> merges into BRANCH_STATUS (worst status wins
# if the branch was already seen via another install, e.g. cli vs live-worker)
update_branch_status() {
  br="$1"; status="$2"
  old=""
  for tok in $BRANCH_STATUS; do
    case "$tok" in "${br}:"*) old="${tok#${br}:}" ;; esac
  done
  if [ -z "$old" ]; then
    BRANCH_LIST="$BRANCH_LIST $br"
    new="$status"
  else
    new="$(worse "$old" "$status")"
  fi
  newlist=""
  for tok in $BRANCH_STATUS; do
    case "$tok" in "${br}:"*) : ;; *) newlist="$newlist $tok" ;; esac
  done
  BRANCH_STATUS="$newlist ${br}:${new}"
}

report_install() {
  kind="$1"; path="$2"; ver="$3"; extra="$4"
  ANY_FOUND=1
  if [ -z "$ver" ]; then
    printf "${YEL}%-11s${RST} %-16s %s (could not determine version)%s\n" "UNKNOWN" "$kind" "$path" "$extra"
    OVERALL="$(worse "$OVERALL" "UNKNOWN")"
    UNKNOWN_VER_COUNT=$((UNKNOWN_VER_COUNT + 1))
    return
  fi
  result="$(classify "$ver")"
  status="${result%% *}"
  case "$status" in
    VULNERABLE) col="$RED" ;;
    EOL_NO_FIX) col="$YEL" ;;
    EOL_LIKELY_PATCHED) col="$CYN" ;;
    *) col="$GRN" ;;
  esac
  printf "${col}%-11s${RST} %-16s php=%-9s %s%s\n" "$status" "$kind" "$ver" "$path" "$extra"
  OVERALL="$(worse "$OVERALL" "$status")"
  br="$(branch_of "$ver")"
  update_branch_status "$br" "$status"
  case "$status" in
    VULNERABLE|EOL_NO_FIX|EOL_LIKELY_PATCHED)
      case " $VULN_BRANCHES " in
        *" $br "*) ;;
        *) VULN_BRANCHES="$VULN_BRANCHES $br" ;;
      esac
      case "$status" in
        EOL_NO_FIX|EOL_LIKELY_PATCHED)
          case " $EOL_BRANCH_VER " in
            *" ${br}:"*) ;;
            *) EOL_BRANCH_VER="$EOL_BRANCH_VER ${br}:${ver}" ;;
          esac
          ;;
      esac
      ;;
  esac
}

scan_cli() {
  candidates=""
  for d in /usr/bin /usr/local/bin /opt/*/bin /opt/plesk/php/*/bin; do
    for f in "$d"/php "$d"/php[0-9].[0-9] "$d"/php[0-9][0-9].[0-9]; do
      [ -x "$f" ] && candidates="$candidates $f"
    done
  done
  if command -v php >/dev/null 2>&1; then
    candidates="$candidates $(command -v php)"
  fi
  if command -v update-alternatives >/dev/null 2>&1; then
    alt="$(update-alternatives --list php 2>/dev/null)"
    [ -n "$alt" ] && candidates="$candidates $alt"
  fi

  for f in $candidates; do
    [ -x "$f" ] || continue
    rp="$(readlink -f "$f" 2>/dev/null)"
    [ -z "$rp" ] && rp="$f"
    add_found "$rp" || continue
    ver="$(get_version "$rp")"
    report_install "cli" "$f" "$ver" ""
  done
}

scan_fpm_binaries() {
  for d in /usr/sbin /usr/local/sbin /opt/*/sbin; do
    for f in "$d"/php-fpm "$d"/php[0-9].[0-9]-fpm "$d"/php-fpm[0-9].[0-9]; do
      [ -x "$f" ] || continue
      rp="$(readlink -f "$f" 2>/dev/null)"
      [ -z "$rp" ] && rp="$f"
      add_found "$rp" || continue
      ver="$(get_version "$rp")"
      report_install "fpm-binary" "$f" "$ver" ""
    done
  done
}

# $1 = pid -> prints the 64-hex container id this process's cgroup belongs
# to, or nothing if it isn't containerized (or the host doesn't use cgroup
# paths that embed one, e.g. no container runtime at all). Pure /proc read,
# no side effects - safe to call from inside a $(...) capture.
container_id_for_pid() {
  grep -oE '[0-9a-f]{64}' "/proc/$1/cgroup" 2>/dev/null | tail -n1
}

# $1 = pid, $2 = path inside that process's own root (its /proc/<pid>/exe
# readlink target) -> prints the bare X.Y.Z version, or nothing. Plain
# execve of /proc/<pid>/exe directly resolves the right INODE even across a
# mount namespace, but then runs in the CALLER's (host's) library search
# path - which fails with "error while loading shared libraries" for a
# dynamically-linked binary whose libs only exist inside the container
# (confirmed 2026-12-23 against a real php:8.1-fpm container: libonig.so.5
# not found on the host). chroot-ing into /proc/<pid>/root first makes the
# container's own libraries resolve, with no docker/nsenter needed.
get_version_in_pid_root() {
  chroot "/proc/$1/root" "$2" -v 2>/dev/null | head -n1 | sed -n 's/^PHP \([0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\).*/\1/p'
}

# $1 = container id -> prints " (docker: name [image])"/" (podman: ...)" if
# resolvable via a CLI present on this host, else nothing. Best-effort only -
# no label does not mean the process isn't containerized.
container_label_for_id() {
  cid="$1"
  for rt in docker podman; do
    command -v "$rt" >/dev/null 2>&1 || continue
    name="$("$rt" inspect -f '{{.Name}}' "$cid" 2>/dev/null)"
    [ -z "$name" ] && continue
    img="$("$rt" inspect -f '{{.Config.Image}}' "$cid" 2>/dev/null)"
    echo " ($rt: ${name#/} [$img])"
    return
  done
}

# Catches the documented fleet gotcha: a package upgrade swaps the on-disk
# binary, but already-running php-fpm master/worker processes keep serving
# the OLD code in memory until the service is actually restarted.
scan_live_workers() {
  [ -d /proc ] || return
  for pdir in /proc/[0-9]*; do
    [ -d "$pdir" ] || continue
    pid="${pdir#/proc/}"
    comm="$(cat "$pdir/comm" 2>/dev/null)"
    cmdline="$(tr '\0' ' ' < "$pdir/cmdline" 2>/dev/null)"
    case "$comm $cmdline" in
      *-fpm*) ;;
      *) continue ;;
    esac
    linktarget="$(readlink "$pdir/exe" 2>/dev/null)"
    [ -z "$linktarget" ] && continue
    exe="$(readlink -f "$pdir/exe" 2>/dev/null)"
    extra=""
    case "$linktarget" in
      *"(deleted)") extra=" [stale: binary deleted from disk since this process started - upgrade applied but service never restarted]" ;;
    esac

    if [ -n "$exe" ] && [ -x "$exe" ]; then
      key="$exe"; label="$exe"
      ver="$(get_version "$exe")"
    else
      # Containerized: $linktarget only exists inside this process's OWN
      # mount namespace, so the host can't open the resolved path string.
      # /proc/<pid>/exe itself is a magic symlink the kernel still
      # dereferences correctly when executed directly though - use that to
      # get the real version instead of giving up (this is what used to
      # report UNKNOWN - confirmed on mailcow's php-fpm container, 2026-12-22,
      # see project memory).
      key="pid:$pid"; label="$linktarget"
      ver="$(get_version_in_pid_root "$pid" "$linktarget")"
      cid="$(container_id_for_pid "$pid")"
      if [ -n "$cid" ]; then
        case " $CTR_SEEN " in
          *" $cid "*) ;;
          *) CTR_SEEN="$CTR_SEEN $cid" ;;
        esac
        extra="$extra [containerized$(container_label_for_id "$cid")]"
      else
        extra="$extra [containerized]"
      fi
    fi
    case " $SEEN_LIVE " in
      *" $key "*) continue ;;
    esac
    SEEN_LIVE="$SEEN_LIVE $key"
    report_install "live-worker" "pid $pid -> $label" "$ver" "$extra"
  done
}

# $1 = runtime (docker|podman), $2 = container id, $3 = binary name -> prints
# the first "PHP X.Y.Z ..." line from running "$3 -v" inside that container,
# or nothing if that binary isn't there / isn't PHP.
container_php_version_line() {
  "$1" exec "$2" "$3" -v </dev/null 2>/dev/null | sed -n '1{/^PHP [0-9]/p}'
}

# Covers containers that have NO live php-fpm worker right now (a php-cli-only
# image, or fpm not started yet) - the /proc walk in scan_live_workers can't
# see those. Needs docker or podman's CLI usable as this (root) user; a raw
# containerd/CRI-O node with neither installed isn't covered by this part
# (only by the live-worker /proc check above, for whatever IS running).
scan_containers() {
  for rt in docker podman; do
    command -v "$rt" >/dev/null 2>&1 || continue
    # --no-trunc: must match container_id_for_pid's full 64-hex id, or the
    # CTR_SEEN dedup against an already-reported live-worker never matches
    # (confirmed 2026-12-23: plain "ps -q" truncates to 12 chars and the
    # same vuln-fpm container got reported twice).
    ids="$("$rt" ps -q --no-trunc 2>/dev/null)"
    [ -z "$ids" ] && continue
    for cid in $ids; do
      case " $CTR_SEEN " in
        *" $cid "*) continue ;;
      esac
      line=""
      for bin in php php-fpm; do
        line="$(container_php_version_line "$rt" "$cid" "$bin")"
        [ -n "$line" ] && break
      done
      if [ -z "$line" ]; then
        # Debian/Ubuntu/Sury-packaged images commonly only ship the
        # versioned binary name, no unversioned php/php-fpm alias.
        for v in 8.5 8.4 8.3 8.2 8.1 8.0 7.4 7.3 7.2 7.1 7.0 5.6; do
          for bin in "php$v" "php$v-fpm"; do
            line="$(container_php_version_line "$rt" "$cid" "$bin")"
            [ -n "$line" ] && break 2
          done
        done
      fi
      [ -z "$line" ] && continue
      ver="$(echo "$line" | sed -n 's/^PHP \([0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\).*/\1/p')"
      name="$("$rt" inspect -f '{{.Name}}' "$cid" 2>/dev/null)"; name="${name#/}"
      img="$("$rt" inspect -f '{{.Config.Image}}' "$cid" 2>/dev/null)"
      [ -z "$name" ] && name="$cid"
      report_install "container" "$rt:$name [$img]" "$ver" ""
      CTR_SEEN="$CTR_SEEN $cid"
    done
  done
}

extract_bare_ver() {
  echo "$1" | sed -n 's/^\([0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\).*/\1/p'
}

# $1 = branch (e.g. 8.2) -> prints the apt candidate's bare X.Y.Z, or nothing
apt_candidate_for_branch() {
  br="$1"
  for pkg in "php${br}-common" "php${br}-cli" "php${br}-fpm"; do
    cand="$(apt-cache policy "$pkg" 2>/dev/null | awk '/Candidate:/{print $2; exit}')"
    if [ -n "$cand" ] && [ "$cand" != "(none)" ]; then
      bare="$(extract_bare_ver "$cand")"
      [ -n "$bare" ] && { echo "$bare|$cand"; return; }
    fi
  done
}

# $1 = branch, $2 = dnf|yum -> prints the candidate's bare X.Y.Z, or nothing
dnf_candidate_for_branch() {
  br="$1"; pm="$2"
  for pkg in "php${br}-common" "php${br}-cli" "php${br}-fpm"; do
    line="$($pm list --showduplicates "$pkg" 2>/dev/null | tail -n 1)"
    full="$(echo "$line" | awk '{print $2}')"
    if [ -n "$full" ]; then
      bare="$(extract_bare_ver "$full")"
      [ -n "$bare" ] && { echo "$bare|$full"; return; }
    fi
  done
}

# --- EOL (pre-8.2) branches ---
# php.net itself ships no new release for these, but Sury (packages.sury.org)
# has a track record of independently backporting CVE fixes into EOL
# branches via packaging-only patches: same upstream X.Y.Z version string,
# higher distro package "-NN" revision suffix. Confirmed for the Oct-2026
# "PHP2Shell" wave (Sury shipped backports for every branch back to 5.6).
# The revision floors below are what a third-party Dec-2026 advisory claims
# Sury used for THIS wave - NOT independently confirmed against Sury's own
# changelog text, so treat this as a strong-but-unverified floor, not a
# certainty. Always suggest the user double-check their distro's changelog.
eol_final_upstream() {
  case "$1" in
    8.1) echo "8.1.34" ;;
    8.0) echo "8.0.30" ;;
    7.4) echo "7.4.33" ;;
    7.3) echo "7.3.33" ;;
    7.2) echo "7.2.34" ;;
    7.1) echo "7.1.33" ;;
    7.0) echo "7.0.33" ;;
    5.6) echo "5.6.40" ;;
    *) echo "" ;;
  esac
}

eol_patched_revision() {
  case "$1" in
    8.1) echo "20" ;;
    8.0) echo "37" ;;
    7.4) echo "43" ;;
    7.3) echo "47" ;;
    7.2) echo "76" ;;
    7.1) echo "91" ;;
    7.0) echo "102" ;;
    5.6) echo "114" ;;
    *) echo "" ;;
  esac
}

# $1 = full package version string (e.g. "1:8.0.30-37+ubuntu24.04.1+deb.sury.org+1")
# -> prints the bare "-NN" distro revision number, or nothing
extract_revision() {
  echo "$1" | sed -n 's/^.*-\([0-9][0-9]*\).*/\1/p'
}

# $1 = branch -> prints the INSTALLED package's distro revision number, or nothing
apt_installed_revision_for_branch() {
  br="$1"
  for pkg in "php${br}-common" "php${br}-cli" "php${br}-fpm"; do
    full="$(dpkg-query -W -f='${Version}\n' "$pkg" 2>/dev/null)"
    if [ -n "$full" ]; then
      rev="$(extract_revision "$full")"
      [ -n "$rev" ] && { echo "$rev"; return; }
    fi
  done
}

dnf_installed_revision_for_branch() {
  br="$1"
  for pkg in "php${br}-common" "php${br}-cli" "php${br}-fpm"; do
    full="$(rpm -q --qf '%{VERSION}-%{RELEASE}\n' "$pkg" 2>/dev/null)"
    case "$full" in *"is not installed"*|"") continue ;; esac
    rev="$(extract_revision "$full")"
    [ -n "$rev" ] && { echo "$rev"; return; }
  done
}

# $1 = branch -> path to the installed package's own Debian changelog, or
# nothing. This is the strongest available signal: Sury's changelog lists
# the exact CVE IDs each revision backports, shipped on-disk with the
# package itself - not a third-party claim.
find_changelog_for_branch() {
  br="$1"
  for pkg in "php${br}-common" "php${br}-cli" "php${br}-fpm" "php${br}"; do
    for f in "/usr/share/doc/${pkg}/changelog.Debian.gz" "/usr/share/doc/${pkg}/changelog.gz"; do
      [ -f "$f" ] && { echo "$f"; return; }
    done
  done
}

# $1 = branch, $2 = installed bare X.Y.Z version -> prints "STATE:REASON"
# STATE is LIKELY_PATCHED or NO. REASON is changelog, revision, or nodata.
# Deliberately uncached: classify() calls this from inside a `$(...)`
# subshell, so any cache written there would never be visible to the main
# shell anyway - recomputing is cheap (one zcat/grep or dpkg-query).
#
# IMPORTANT: the changelog check runs regardless of the installed version
# string, NOT only when it matches Sury's known final EOL release. Ubuntu's
# own archive-maintained PHP (distinct from both upstream php.net and Sury)
# keeps its upstream version frozen forever (e.g. "8.1.2" on 22.04, bumping
# only the "-1ubuntuX.YY" suffix as Canonical backports fixes) - it ships
# the exact same changelog.Debian.gz mechanism, so gating on a Sury-specific
# version string would skip the strongest check entirely on those hosts
# (confirmed missed on a real stock-Ubuntu-archive host, mercure-storage,
# 2026-12-22, before this fix).
eol_patch_status_for_branch() {
  br="$1"; ver="$2"
  result="NO:nodata"
  cl="$(find_changelog_for_branch "$br")"
  if [ -n "$cl" ]; then
    if zcat "$cl" 2>/dev/null | grep -qE 'CVE-2026-(151113|150630|151070|150691|128988)'; then
      result="LIKELY_PATCHED:changelog"
    else
      result="NO:changelog"
    fi
  else
    final="$(eol_final_upstream "$br")"
    if [ -n "$final" ] && [ "$ver" = "$final" ]; then
      floor="$(eol_patched_revision "$br")"
      if [ -n "$floor" ]; then
        inst_rev=""
        if command -v dpkg-query >/dev/null 2>&1; then
          inst_rev="$(apt_installed_revision_for_branch "$br")"
        fi
        if [ -z "$inst_rev" ] && command -v rpm >/dev/null 2>&1; then
          inst_rev="$(dnf_installed_revision_for_branch "$br")"
        fi
        if [ -n "$inst_rev" ]; then
          if [ "$inst_rev" -ge "$floor" ] 2>/dev/null; then
            result="LIKELY_PATCHED:revision"
          else
            result="NO:revision"
          fi
        fi
      fi
    fi
  fi
  echo "$result"
}

# $1 = branch -> prints the real installed version recorded for it during
# scanning (set in report_install(), which runs in the main shell - see
# EOL_BRANCH_VER's comment above), or nothing if somehow not recorded.
installed_ver_for_branch() {
  br="$1"
  for tok in $EOL_BRANCH_VER; do
    case "$tok" in "${br}:"*) echo "${tok#${br}:}"; return ;; esac
  done
}

# prints the human-readable explanation block for one EOL branch
print_eol_branch_note() {
  br="$1"
  ver="$(installed_ver_for_branch "$br")"
  pstatus="$(eol_patch_status_for_branch "$br" "$ver")"
  state="${pstatus%%:*}"; reason="${pstatus#*:}"
  echo "  php${br}: EOL upstream (php.net ships no official release for this branch)."
  case "$state:$reason" in
    LIKELY_PATCHED:changelog)
      echo "            CONFIRMED patched - this host's own installed package"
      echo "            changelog (changelog.Debian.gz) explicitly lists one of"
      echo "            the Dec-2026 wave-3 CVE fixes as backported by your"
      echo "            distro's own packager (Sury, Canonical/Ubuntu, Debian,"
      echo "            etc. - whichever maintains the package actually installed)."
      ;;
    LIKELY_PATCHED:revision)
      floor="$(eol_patched_revision "$br")"; final="$(eol_final_upstream "$br")"
      echo "            Likely already patched - no on-host changelog was found to"
      echo "            confirm it directly, but the installed revision meets a"
      echo "            third-party-claimed floor (${final}-${floor}+, NOT"
      echo "            independently confirmed against Sury's own changelog)."
      ;;
    NO:changelog)
      echo "            NOT yet patched - this host's own installed package"
      echo "            changelog does not yet list the Dec-2026 wave-3 fix."
      echo "            Upgrading below should pick it up once your distro's"
      echo "            packager publishes it."
      ;;
    NO:revision)
      floor="$(eol_patched_revision "$br")"; final="$(eol_final_upstream "$br")"
      echo "            NOT yet patched per a third-party-claimed revision floor"
      echo "            (${final}-${floor}+, NOT independently confirmed against"
      echo "            Sury's own changelog). Upgrading below may pick it up."
      ;;
    *)
      echo "            No distro-backport data available for this branch (no"
      echo "            on-host changelog, no known revision floor). The only"
      echo "            real fix is migrating to a supported branch (8.2+)."
      ;;
  esac
}

print_mitigations() {
  echo "${BOLD}Interim mitigations (only if you cannot upgrade right now):${RST}"
  echo "  - Wave 2 / CVE-2026-129289 (PHP-FPM FastCGI request smuggling): only"
  echo "    exploitable when the front end reuses FastCGI connections. Disable"
  echo "    that: nginx -> turn off 'fastcgi_keep_conn' on the proxy_pass block;"
  echo "    Apache mod_proxy_fcgi -> remove 'enablereuse=on' from the handler."
  echo "  - Wave 2 / CVE-2026-115560 (session.upload_progress RCE): set"
  echo "    'session.upload_progress.enabled = 0' in php.ini and reload php-fpm."
  echo "  - Wave 3 / CVE-2026-151113 + CVE-2026-150630: only affect the Apache"
  echo "    in-process module (mod_php / apache2handler SAPI) - hosts running"
  echo "    PHP only via php-fpm or php-cgi are not exposed to these two."
  echo "  - Wave 3 / CVE-2026-150691 (OPcache JIT): only applies when"
  echo "    'opcache.jit' is enabled (disabled by default) - check with"
  echo "    'php -i | grep opcache.jit'; setting it back to 'disable' removes"
  echo "    the exposure without an upgrade."
  echo
}

print_remediation() {
  echo "${BOLD}Remediation - run manually, nothing below was executed by this script:${RST}"

  # branches that actually have an official upstream fix (not EOL)
  upgrade_branches=""
  # EOL branches with known data (changelog or revision floor) showing they
  # are NOT yet patched - these still get an upgrade command
  eol_upgrade_branches=""
  for br in $VULN_BRANCHES; do
    fixes="$(branch_fixes "$br")"
    if [ -n "$fixes" ]; then
      upgrade_branches="$upgrade_branches $br"
      continue
    fi
    pstatus="$(eol_patch_status_for_branch "$br" "$(installed_ver_for_branch "$br")")"
    case "$pstatus" in
      LIKELY_PATCHED:*) ;;   # already fine - no upgrade command needed
      NO:nodata) ;;          # no known mechanism to act on
      *) eol_upgrade_branches="$eol_upgrade_branches $br" ;;
    esac
  done

  if command -v apt-get >/dev/null 2>&1; then
    echo "  sudo apt-get update"
    echo
    for br in $upgrade_branches; do
      set -- $(branch_fixes "$br"); f3=$3
      info="$(apt_candidate_for_branch "$br")"
      bare="${info%%|*}"; full="${info#*|}"
      if [ -n "$bare" ]; then
        if ver_lt "$bare" "$f3"; then
          echo "  php${br}: apt candidate is $full - does NOT include the fix yet"
          echo "            (need $f3+). Not published for this host/repo yet -"
          echo "            re-run 'sudo apt-get update' and re-check later."
        else
          echo "  php${br}: will upgrade to $full (bare $bare, meets the $f3+ fix)"
        fi
      else
        echo "  php${br}: could not determine the apt candidate version"
      fi
    done
    for br in $VULN_BRANCHES; do
      fixes="$(branch_fixes "$br")"
      [ -n "$fixes" ] && continue
      print_eol_branch_note "$br"
    done
    echo
    if [ -n "$upgrade_branches$eol_upgrade_branches" ]; then
      printf "  sudo apt-get install --only-upgrade -y"
      for br in $upgrade_branches $eol_upgrade_branches; do printf " 'php%s-*'" "$br"; done
      printf '\n'
    fi
    for br in $VULN_BRANCHES; do
      svc="php${br}-fpm"
      if command -v systemctl >/dev/null 2>&1 && systemctl list-unit-files 2>/dev/null | grep -q "^${svc}\.service"; then
        echo "  sudo systemctl restart $svc"
      fi
    done
    if command -v systemctl >/dev/null 2>&1 && systemctl list-unit-files 2>/dev/null | grep -qi '^apache2\.service'; then
      echo "  sudo systemctl restart apache2   # mod_php runs in-process - see mitigation notes above"
    fi
  elif command -v dnf >/dev/null 2>&1 || command -v yum >/dev/null 2>&1; then
    pm="dnf"; command -v dnf >/dev/null 2>&1 || pm="yum"
    for br in $upgrade_branches; do
      set -- $(branch_fixes "$br"); f3=$3
      info="$(dnf_candidate_for_branch "$br" "$pm")"
      bare="${info%%|*}"; full="${info#*|}"
      if [ -n "$bare" ]; then
        if ver_lt "$bare" "$f3"; then
          echo "  php${br}: $pm candidate is $full - does NOT include the fix yet"
          echo "            (need $f3+). On RHEL/CentOS-family hosts the AppStream"
          echo "            module stream can stay behind indefinitely - verify"
          echo "            against your distro's own CVE/errata tracker, not just"
          echo "            whether a newer build exists."
        else
          echo "  php${br}: will upgrade to $full (bare $bare, meets the $f3+ fix)"
        fi
      else
        echo "  php${br}: could not determine the $pm candidate version"
      fi
    done
    for br in $VULN_BRANCHES; do
      fixes="$(branch_fixes "$br")"
      [ -n "$fixes" ] && continue
      print_eol_branch_note "$br"
    done
    echo
    if [ -n "$upgrade_branches$eol_upgrade_branches" ]; then
      printf "  sudo %s upgrade -y" "$pm"
      for br in $upgrade_branches $eol_upgrade_branches; do printf " 'php%s-*'" "$br"; done
      printf '\n'
    fi
    for br in $VULN_BRANCHES; do
      for svc in "php${br}-fpm" "php-fpm"; do
        if command -v systemctl >/dev/null 2>&1 && systemctl list-unit-files 2>/dev/null | grep -q "^${svc}\.service"; then
          echo "  sudo systemctl restart $svc"
        fi
      done
    done
    if command -v systemctl >/dev/null 2>&1 && systemctl list-unit-files 2>/dev/null | grep -qi '^httpd\.service'; then
      echo "  sudo systemctl restart httpd   # mod_php runs in-process - see mitigation notes above"
    fi
  else
    echo "  Use this host's package manager to upgrade every installed php*/php*-fpm"
    echo "  package to its branch's latest point release, then restart every"
    echo "  phpX.Y-fpm service and any web server using mod_php (apache2/httpd)."
  fi
  echo
  echo "  A package upgrade alone does NOT restart already-running php-fpm"
  echo "  workers - re-run this script afterwards and confirm no 'live-worker'"
  echo "  line still shows the old version or a '[stale: ...]' marker."
  echo
  echo "  Note: this also covers PHP inside containers - any live php-fpm"
  echo "  worker is found via /proc regardless of container runtime (Docker,"
  echo "  Podman, containerd, Kubernetes pods - no docker/kubectl/crictl"
  echo "  needed for that part), and 'docker'/'podman ps'+'exec' additionally"
  echo "  catch containers with no live worker right now (php-cli-only"
  echo "  images, or fpm not started yet), when one of those CLIs is usable"
  echo "  as this user. A raw containerd/CRI-O node with neither CLI"
  echo "  installed, and no live fpm worker, still needs a manual check (run"
  echo "  this script, or 'php -v', inside that container directly)."
}

echo "${BOLD}php-vuln-check${RST} - PHP2Shell / Nov-2026 / Dec-2026 CVE wave scanner"
echo "Covers: CVE-2026-109618, CVE-2026-109619 (PHP2Shell, Oct 2026)"
echo "        CVE-2026-129289, CVE-2026-115560, CVE-2026-126714, CVE-2026-129481 (Nov 2026)"
echo "        CVE-2026-128988, CVE-2026-151070, CVE-2026-151113, CVE-2026-150630, CVE-2026-150691 + 10 more (Dec 2026)"
echo

if [ "$(uname -s 2>/dev/null)" != "Linux" ]; then
  echo "RESULT: not-applicable (non-Linux host - this script only scans Linux package/process state)"
  exit 3
fi

scan_cli
scan_fpm_binaries
scan_live_workers
scan_containers

if [ "$ANY_FOUND" -eq 0 ]; then
  echo "RESULT: no-php-found (no php/php-fpm binaries or processes detected on this host)"
  exit 3
fi

echo
case "$OVERALL" in
  VULNERABLE|EOL_NO_FIX) print_mitigations ;;
esac
print_remediation

echo
breakdown=""
for br in $BRANCH_LIST; do
  st=""
  for tok in $BRANCH_STATUS; do
    case "$tok" in "${br}:"*) st="${tok#${br}:}" ;; esac
  done
  breakdown="$breakdown php${br}:${st}"
done
if [ "$UNKNOWN_VER_COUNT" -gt 0 ]; then
  breakdown="$breakdown unknown-version:${UNKNOWN_VER_COUNT}"
fi
breakdown="${breakdown# }"

case "$OVERALL" in
  VULNERABLE|EOL_NO_FIX) echo "RESULT: VULNERABLE ($breakdown)"; exit 1 ;;
  UNKNOWN) echo "RESULT: UNKNOWN ($breakdown)"; exit 2 ;;
  EOL_LIKELY_PATCHED) echo "RESULT: LIKELY_PATCHED ($breakdown) - EOL branch(es) likely patched via distro backport, verify if you need certainty"; exit 0 ;;
  *) echo "RESULT: PATCHED ($breakdown)"; exit 0 ;;
esac
