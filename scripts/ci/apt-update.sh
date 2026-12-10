#!/usr/bin/env bash
# Refresh the apt package lists on a GitHub-hosted Ubuntu runner.
#
# Some ubuntu-26.04 runner instances come up with no Ubuntu archive source
# configured: `apt-get update` then reads only packages.microsoft.com and
# every later install of an Ubuntu package fails with "Unable to locate
# package". When the release's universe component is not configured, add
# the standard deb822 sources for the release (archive or ports mirror,
# signed by the Ubuntu archive keyring) before updating. Then run
# `apt-get update`, retrying the whole update when the mirror serves an
# inconsistent index (for example "Mirror sync in progress?").
#
# The same broken instances carry a packages.microsoft.com source for the
# release that the server refuses (403, "is no longer signed"), which fails
# the whole update. The CI jobs install only Ubuntu packages, so after a
# failed update every source on a host outside ubuntu.com is disabled
# (renamed to *.disabled, or commented out in sources.list) before the next
# attempt. A runner whose update succeeds keeps all its sources.
#
# Run as root (`sudo scripts/ci/apt-update.sh`).
set -euo pipefail

. /etc/os-release
if [[ "${ID:-}" != ubuntu || -z "${VERSION_CODENAME:-}" ]]; then
  echo "apt-update.sh: not an Ubuntu host (${PRETTY_NAME:-unknown})" >&2
  exit 1
fi
codename="${VERSION_CODENAME}"

if ! apt-get indextargets --no-release-info --format '$(RELEASE) $(COMPONENT)' \
  | grep -qx "${codename} universe"; then
  case "$(dpkg --print-architecture)" in
    amd64 | i386)
      archive=http://archive.ubuntu.com/ubuntu/
      security=http://security.ubuntu.com/ubuntu/
      ;;
    *)
      archive=http://ports.ubuntu.com/ubuntu-ports/
      security="${archive}"
      ;;
  esac
  keyring=/usr/share/keyrings/ubuntu-archive-keyring.gpg
  if [[ ! -r "${keyring}" ]]; then
    echo "apt-update.sh: ${keyring} is missing" >&2
    exit 1
  fi
  echo "apt-update.sh: no Ubuntu ${codename} universe source configured;" \
    "adding /etc/apt/sources.list.d/ubuntu-ci.sources" >&2
  cat > /etc/apt/sources.list.d/ubuntu-ci.sources <<EOF
Types: deb
URIs: ${archive}
Suites: ${codename} ${codename}-updates ${codename}-backports
Components: main restricted universe multiverse
Signed-By: ${keyring}

Types: deb
URIs: ${security}
Suites: ${codename}-security
Components: main restricted universe multiverse
Signed-By: ${keyring}
EOF
fi

# Print the hosts outside ubuntu.com that the uncommented lines of source
# file $1 name.
foreign_hosts() {
  { grep -Ev '^[[:space:]]*#' "$1" || true; } \
    | { grep -Eo '[a-z+]+://[^/[:space:]]+' || true; } \
    | { grep -Ev '://([a-z0-9-]+\.)*ubuntu\.com$' || true; }
}

disable_foreign_sources() {
  local file
  for file in /etc/apt/sources.list.d/*.list \
    /etc/apt/sources.list.d/*.sources; do
    [[ -f "${file}" ]] || continue
    if [[ -n "$(foreign_hosts "${file}")" ]]; then
      echo "apt-update.sh: disabling non-Ubuntu source ${file}" >&2
      mv "${file}" "${file}.disabled"
    fi
  done
  file=/etc/apt/sources.list
  if [[ -f "${file}" && -n "$(foreign_hosts "${file}")" ]]; then
    echo "apt-update.sh: commenting out non-Ubuntu lines of ${file}" >&2
    sed -E -i \
      '/^[[:space:]]*deb/{/:\/\/([a-z0-9-]+\.)*ubuntu\.com\//!s/^/# /}' \
      "${file}"
  fi
}

for attempt in 1 2 3; do
  if apt-get -qq -o Acquire::Retries=3 update; then
    exit 0
  fi
  echo "apt-update.sh: apt-get update failed (attempt ${attempt} of 3)" >&2
  if [[ "${attempt}" == 1 ]]; then
    disable_foreign_sources
  fi
  sleep $((attempt * 15))
done
exit 1
