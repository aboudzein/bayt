#!/bin/sh
# Runs once from cloud-init: sets up the encrypted data volume when asked, then installs (and
# optionally joins) opensecond-server. The settings file holds the join code, so it is deleted
# whatever happens. The outcome lands in /var/lib/opensecond-bootstrap.status (`ok` or
# `failed <exit code>`) for a health probe that can read it over SSH.
#
# The opensecond-provisioner crate renders this script and embeds it in its cloud-init.
set -eu

settings=/etc/opensecond/bootstrap.env
status=/var/lib/opensecond-bootstrap.status
lib=/usr/local/lib/opensecond

# shellcheck disable=SC1090
. "$settings"

run() {
  if [ "${OPENSECOND_ENCRYPT_DATA:-0}" = 1 ]; then
    "$lib/setup-data-volume.sh" || return $?
  fi
  "$lib/install-server.sh"
}

rc=0
run || rc=$?
rm -f "$settings"
if [ "$rc" = 0 ]; then
  echo ok > "$status"
else
  echo "failed $rc" > "$status"
fi
exit "$rc"
