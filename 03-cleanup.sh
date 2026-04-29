#!/bin/bash
set -eux

umount /tmp/snap-merged || true
umount /tmp/snap-upper || true
umount /tmp/snap-lower || true
rm -rf /tmp/snap-root /tmp/snap-lower /tmp/snap-upper /tmp/snap-work /tmp/snap-merged
rm -f /tmp/test-snap.squashfs
