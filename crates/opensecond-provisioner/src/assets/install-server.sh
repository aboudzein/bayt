#!/bin/sh
# Installs opensecond-server on a Linux or macOS machine, optionally joins it to an existing
# primary server, and starts it as a system service:
#
#   curl -fsSL https://github.com/opensecond/opensecond/releases/latest/download/install-server.sh | sudo sh -s -- [--version V] [--join-primary CODE]
#
# Options (or the environment variable in brackets):
#   --version V            the release to install (default: the newest)     [OPENSECOND_VERSION]
#   --join-primary CODE    the one-time code from the primary server        [OPENSECOND_JOIN_PRIMARY]
#
# OPENSECOND_SERVER_DOWNLOADS replaces https://github.com/opensecond/opensecond/releases/download,
# for a mirror holding the same v<version>/ folders.
#
# It downloads the release's server build for this machine, checks it against the release's
# SHA256SUMS, unpacks it into /usr/local/lib/opensecond-server/versions/<version>, points
# /usr/local/lib/opensecond-server/current at it and links /usr/local/bin/opensecond-server to it.
# On Linux it runs the server as the `opensecond` system user under systemd, with its data in
# /var/lib/opensecond; on macOS it runs as the account that called sudo, under launchd.
#
# The opensecond-provisioner crate renders this script and embeds it in its cloud-init.
set -eu
umask 022

REPO="opensecond/opensecond"
version="${OPENSECOND_VERSION:-}"
code="${OPENSECOND_JOIN_PRIMARY:-}"
downloads="${OPENSECOND_SERVER_DOWNLOADS:-https://github.com/$REPO/releases/download}"
prefix=/usr/local/lib/opensecond-server
bin=/usr/local/bin/opensecond-server

say() { printf 'install-server: %s\n' "$*"; }
fail() {
  printf 'install-server: %s\n' "$*" >&2
  exit 1
}
supports_join() {
  "$1" --help 2>&1 | grep -q -e '--join-primary'
}
needs_value() {
  [ $# -ge 2 ] && [ -n "$2" ] || fail "$1 needs a value"
}

while [ $# -gt 0 ]; do
  case "$1" in
    --version) needs_value "$@"; version="$2"; shift 2 ;;
    --join-primary) needs_value "$@"; code="$2"; shift 2 ;;
    -h | --help)
      say "usage: install-server.sh [--version V] [--join-primary CODE]"
      exit 0
      ;;
    *) fail "unknown option $1 (see --help)" ;;
  esac
done

[ "$(id -u)" = 0 ] || fail "run this as root (for example through sudo)"
case "$code" in
  *[!0-9A-Za-z_-]*) fail "the join code holds a character no join code has" ;;
esac

case "$(uname -s)" in
  Linux) os=linux ;;
  Darwin) os=macos ;;
  *) fail "there is no server build for $(uname -s)" ;;
esac
if [ "$os" = linux ]; then
  case "$(uname -m)" in
    x86_64 | amd64) target=linux-x64 ;;
    aarch64 | arm64) target=linux-arm64 ;;
    *) fail "there is no server build for $(uname -m)" ;;
  esac
  command -v systemctl > /dev/null 2>&1 || fail "the server service needs systemd"
else
  target=macos-universal
fi

if command -v curl > /dev/null 2>&1; then
  fetch() { curl -fsSL --proto '=https' --tlsv1.2 --retry 3 -o "$2" "$1"; }
elif command -v wget > /dev/null 2>&1; then
  fetch() { wget -q --https-only -O "$2" "$1"; }
else
  fail "needs curl or wget"
fi
if command -v sha256sum > /dev/null 2>&1; then
  sha256() { sha256sum "$1" | cut -d' ' -f1; }
else
  sha256() { shasum -a 256 "$1" | cut -d' ' -f1; }
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM

if [ -z "$version" ]; then
  # /releases/latest skips pre-releases, so read the newest entry of the whole list instead.
  fetch "https://api.github.com/repos/$REPO/releases?per_page=1" "$tmp/newest.json" ||
    fail "can't find the newest release; name one with --version"
  version=$(sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' "$tmp/newest.json" | head -n 1)
  [ -n "$version" ] || fail "can't read the newest release's version; name one with --version"
fi
version="${version#v}"
case "$version" in
  *[!0-9A-Za-z.+-]* | "") fail "not a version: $version" ;;
esac

base="$downloads/v$version"
file="opensecond-server-$version-$target.tar.gz"
say "Downloading opensecond-server $version for $target..."
fetch "$base/SHA256SUMS" "$tmp/SHA256SUMS" || fail "release v$version has no SHA256SUMS (is it published?)"
want=$(awk -v f="$file" '$2 == f || $2 == "*" f { print $1; exit }' "$tmp/SHA256SUMS")
[ -n "$want" ] || fail "release v$version has no server build for $target"
fetch "$base/$file" "$tmp/$file" || fail "can't download $base/$file"
got=$(sha256 "$tmp/$file")
[ "$want" = "$got" ] || fail "$file's SHA-256 is $got, not the $want the release lists"

dest="$prefix/versions/$version"
mkdir -p "$prefix/versions"
rm -rf "$dest.new"
mkdir -p "$dest.new"
tar -xzf "$tmp/$file" -C "$dest.new" --strip-components 1
[ -x "$dest.new/opensecond-server" ] || fail "$file holds no opensecond-server"
rm -rf "$dest"
mv "$dest.new" "$dest"
ln -sfn "$dest" "$prefix/current"
mkdir -p "$(dirname "$bin")"
ln -sfn "$prefix/current/opensecond-server" "$bin"
say "Installed opensecond-server $version in $dest."

if [ "$os" = linux ]; then
  data=/var/lib/opensecond
  if ! id opensecond > /dev/null 2>&1; then
    useradd --system --home-dir "$data" --no-create-home --shell /usr/sbin/nologin opensecond
  fi
  mkdir -p "$data"
  chown opensecond:opensecond "$data"
  chmod 0750 "$data"
  unit=/etc/systemd/system/opensecond-server.service
  cat > "$unit.new" << 'UNIT'
[Unit]
Description=OpenSecond server
Documentation=https://github.com/opensecond/opensecond
After=network-online.target
Wants=network-online.target
RequiresMountsFor=/var/lib/opensecond

[Service]
User=opensecond
Group=opensecond
WorkingDirectory=/var/lib/opensecond
ExecStart=/usr/local/bin/opensecond-server serve
# SIGTERM to the server alone, so running agent turns drain; SIGKILL to the rest after the timeout.
KillMode=mixed
TimeoutStopSec=240
Restart=on-failure
RestartSec=5
AmbientCapabilities=CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
UNIT
  mv "$unit.new" "$unit"
  if [ -n "$code" ]; then
    supports_join "$bin" || fail "opensecond-server $version cannot join a primary server (no --join-primary); install a release that can, or leave the join code out"
    say "Joining the primary server..."
    (cd "$data" && runuser -u opensecond -- "$bin" --join-primary "$code") ||
      fail "joining the primary server failed"
  fi
  systemctl daemon-reload
  systemctl enable opensecond-server.service
  systemctl restart opensecond-server.service
  say "opensecond-server is running (systemctl status opensecond-server)."
else
  user="${SUDO_USER:-}"
  [ -n "$user" ] && [ "$user" != root ] ||
    fail "on macOS, run this through sudo from the account the server should run as"
  case "$user" in
    *[!0-9A-Za-z._-]*) fail "unexpected account name: $user" ;;
  esac
  label=dev.opensecond.server
  plist="/Library/LaunchDaemons/$label.plist"
  logs=/Library/Logs/OpenSecond
  mkdir -p "$logs"
  chown "$user" "$logs"
  cat > "$plist.new" << PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>$label</string>
  <key>UserName</key><string>$user</string>
  <key>ProgramArguments</key>
  <array><string>$bin</string><string>serve</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
  <key>ExitTimeOut</key><integer>240</integer>
  <key>StandardOutPath</key><string>$logs/server.log</string>
  <key>StandardErrorPath</key><string>$logs/server.log</string>
</dict>
</plist>
PLIST
  chmod 0644 "$plist.new"
  mv "$plist.new" "$plist"
  if [ -n "$code" ]; then
    supports_join "$bin" || fail "opensecond-server $version cannot join a primary server (no --join-primary); install a release that can, or leave the join code out"
    say "Joining the primary server..."
    sudo -u "$user" -H "$bin" --join-primary "$code" || fail "joining the primary server failed"
  fi
  launchctl bootout "system/$label" > /dev/null 2>&1 || true
  launchctl bootstrap system "$plist"
  say "opensecond-server is running (sudo launchctl print system/$label)."
fi
