#!/bin/sh
# Puts /var/lib/opensecond on a LUKS2-encrypted volume backed by a preallocated file, opened at
# every boot through /etc/crypttab. Runs once: a second run finds the volume and stops.
#
# The key is 64 random bytes in /etc/opensecond/data-volume.key (root only, 0400) on the root
# disk. That protects a copy of the volume file taken on its own, not a copy of the whole disk:
# keep the key elsewhere (or switch to a passphrase) when the disk itself is the threat.
#
# The opensecond-provisioner crate renders this script and embeds it in its cloud-init.
set -eu
umask 077

name=opensecond-data
image=/var/lib/opensecond-data.luks
key=/etc/opensecond/data-volume.key
mount_point=/var/lib/opensecond
# Share of the free space on /var/lib the volume takes.
percent=60

say() { printf 'setup-data-volume: %s\n' "$*"; }
fail() {
  printf 'setup-data-volume: %s\n' "$*" >&2
  exit 1
}

[ "$(id -u)" = 0 ] || fail "run this as root"
command -v cryptsetup > /dev/null 2>&1 || fail "needs cryptsetup"
if [ -e "$image" ]; then
  say "$image already exists; leaving it alone."
  exit 0
fi

mkdir -p "$(dirname "$key")" "$mount_point"
[ -z "$(ls -A "$mount_point")" ] || fail "$mount_point is not empty; refusing to hide its files"
head -c 64 /dev/urandom > "$key.new"
chmod 0400 "$key.new"
mv "$key.new" "$key"

free_kb=$(df -Pk /var/lib | awk 'NR == 2 { print $4 }')
size_mb=$((free_kb * percent / 100 / 1024))
[ "$size_mb" -ge 1024 ] || fail "only ${size_mb} MiB to spare; the volume needs at least 1024"
say "Creating a ${size_mb} MiB encrypted volume at $image..."
fallocate -l "${size_mb}M" "$image"
cryptsetup luksFormat --type luks2 --batch-mode --key-file "$key" "$image"
cryptsetup open --key-file "$key" "$image" "$name"
mkfs.ext4 -q -L "$name" "/dev/mapper/$name"
printf '%s %s %s luks\n' "$name" "$image" "$key" >> /etc/crypttab
printf '/dev/mapper/%s %s ext4 defaults,nofail 0 2\n' "$name" "$mount_point" >> /etc/fstab
systemctl daemon-reload
mount "$mount_point"
say "Mounted the encrypted volume at $mount_point."
