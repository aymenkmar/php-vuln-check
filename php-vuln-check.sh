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
# This script does NOT exploit anything and does NOT modify anything. It
# only runs `php -v` / `php-fpm -v` (or the equivalent already-resolved
# binary) and reads /proc. It prints the exact manual remediation commands
# at the end - nothing is executed automatically.
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/aymenkmar/php-vuln-check/master/php-vuln-check.sh | sudo sh
#
# Exit codes: 0 all patched, 1 vulnerable/EOL-no-fix found, 2 unknown, 3 no PHP found / not applicable

set -u

# Force C locale for every command below: several distros (notably French
# installs - confirmed on a real host where "Candidate:" is printed as
# "Candidat :") localize apt/dpkg/dnf output, which silently breaks the
# English-string parsing used for candidate-version lookups further down.
export LC_ALL=C LANG=C

RED=""; YEL=""; GRN=""; BOLD=""; RST=""
if [ -t 1 ]; then
  RED='\033[31m'; YEL='\033[33m'; GRN='\033[32m'; BOLD='\033[1m'; RST='\033[0m'
fi

FOUND_PATHS=""
SEEN_LIVE=""
VULN_BRANCHES=""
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
    echo "EOL_NO_FIX -"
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
    *) echo PATCHED ;;
  esac
}

report_install() {
  kind="$1"; path="$2"; ver="$3"; extra="$4"
  ANY_FOUND=1
  if [ -z "$ver" ]; then
    printf "${YEL}%-11s${RST} %-16s %s (could not determine version)%s\n" "UNKNOWN" "$kind" "$path" "$extra"
    OVERALL="$(worse "$OVERALL" "UNKNOWN")"
    return
  fi
  result="$(classify "$ver")"
  status="${result%% *}"
  case "$status" in
    VULNERABLE) col="$RED" ;;
    EOL_NO_FIX) col="$YEL" ;;
    *) col="$GRN" ;;
  esac
  printf "${col}%-11s${RST} %-16s php=%-9s %s%s\n" "$status" "$kind" "$ver" "$path" "$extra"
  OVERALL="$(worse "$OVERALL" "$status")"
  if [ "$status" = "VULNERABLE" ] || [ "$status" = "EOL_NO_FIX" ]; then
    br="$(branch_of "$ver")"
    case " $VULN_BRANCHES " in
      *" $br "*) ;;
      *) VULN_BRANCHES="$VULN_BRANCHES $br" ;;
    esac
  fi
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
    exe="$(readlink -f "$pdir/exe" 2>/dev/null)"
    [ -z "$exe" ] && continue
    extra=""
    case "$linktarget" in
      *"(deleted)") extra=" [stale: binary deleted from disk since this process started - upgrade applied but service never restarted]" ;;
    esac
    key="$exe"
    case " $SEEN_LIVE " in
      *" $key "*) continue ;;
    esac
    SEEN_LIVE="$SEEN_LIVE $key"
    if [ -x "$exe" ]; then
      ver="$(get_version "$exe")"
    else
      ver=""
    fi
    report_install "live-worker" "pid $pid -> $exe" "$ver" "$extra"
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

  # branches that actually have an official fix (i.e. not EOL) - these are
  # the only ones we build an upgrade command for
  upgrade_branches=""
  for br in $VULN_BRANCHES; do
    fixes="$(branch_fixes "$br")"
    [ -z "$fixes" ] && continue
    upgrade_branches="$upgrade_branches $br"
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
    echo
    if [ -n "$upgrade_branches" ]; then
      printf "  sudo apt-get install --only-upgrade -y"
      for br in $upgrade_branches; do printf " 'php%s-*'" "$br"; done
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
    echo
    if [ -n "$upgrade_branches" ]; then
      printf "  sudo %s upgrade -y" "$pm"
      for br in $upgrade_branches; do printf " 'php%s-*'" "$br"; done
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
  for br in $VULN_BRANCHES; do
    fixes="$(branch_fixes "$br")"
    if [ -z "$fixes" ]; then
      echo "  NOTE: PHP $br is EOL - the PHP project ships no fix for these CVEs on it."
      echo "        The only real fix is migrating that site to a supported branch (8.2+)."
    fi
  done
  echo
  echo "  Note: this script only checks host-level PHP (OS packages / manual"
  echo "  installs). PHP running inside a Docker container or a Kubernetes pod"
  echo "  needs to be checked separately (run this script inside the container/"
  echo "  pod, or exec 'php -v' there directly)."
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
case "$OVERALL" in
  VULNERABLE|EOL_NO_FIX) echo "RESULT: VULNERABLE"; exit 1 ;;
  UNKNOWN) echo "RESULT: UNKNOWN"; exit 2 ;;
  *) echo "RESULT: PATCHED"; exit 0 ;;
esac
