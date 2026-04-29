#!/bin/bash
set -eux

# Step 1: Check SELinux status and kernel/overlay support
getenforce
sestatus
cat /etc/fedora-release
uname -r
cat /sys/module/overlay/parameters/metacopy 2>/dev/null || echo 'metacopy param not found'

# Step 2: Create a test squashfs (simulating a snap)
dnf install -y squashfs-tools attr

mkdir -p /tmp/snap-root/bin /tmp/snap-root/lib /tmp/snap-root/data
cp /usr/bin/cat /tmp/snap-root/bin/cat
cp /usr/bin/touch /tmp/snap-root/bin/touch
echo "readable content" > /tmp/snap-root/data/readme.txt
echo "writable content" > /tmp/snap-root/data/config.txt
mksquashfs /tmp/snap-root /tmp/test-snap.squashfs -noappend -no-progress
ls -la /tmp/test-snap.squashfs

# Step 3: Mount squashfs + tmpfs overlayfs with metacopy=on
mkdir -p /tmp/snap-lower /tmp/snap-upper /tmp/snap-work /tmp/snap-merged

mount -t squashfs /tmp/test-snap.squashfs /tmp/snap-lower -o ro
mount -t tmpfs tmpfs /tmp/snap-upper
mkdir -p /tmp/snap-upper/upper /tmp/snap-upper/work

mount -t overlay overlay /tmp/snap-merged \
  -o lowerdir=/tmp/snap-lower,upperdir=/tmp/snap-upper/upper,workdir=/tmp/snap-upper/work,metacopy=on

echo "=== Mount info ==="
mount | grep snap
