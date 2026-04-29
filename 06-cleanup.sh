#!/bin/bash
set -eux

# Remove the policy module
semodule -r snap_test || true

# Tear down mounts
umount /tmp/snap-merged || true
umount /tmp/snap-upper || true
umount /tmp/snap-lower || true
rm -rf /tmp/snap-root /tmp/snap-lower /tmp/snap-upper /tmp/snap-work /tmp/snap-merged
rm -f /tmp/test-snap.squashfs /tmp/snap_test.cil
