#!/bin/bash
set -eux

# Step 4: Set SELinux labels on the overlaid files
echo "=== Labels before chcon ==="
ls -laZ /tmp/snap-merged/bin/
ls -laZ /tmp/snap-merged/data/

chcon -t bin_t /tmp/snap-merged/bin/cat
chcon -t etc_t /tmp/snap-merged/data/readme.txt
chcon -t usr_t /tmp/snap-merged/bin
chcon -t var_t /tmp/snap-merged/data

echo "=== Labels after chcon (merged view) ==="
ls -laZ /tmp/snap-merged/bin/
ls -laZ /tmp/snap-merged/data/

echo "=== Lower layer (should be unchanged) ==="
ls -laZ /tmp/snap-lower/bin/
ls -laZ /tmp/snap-lower/data/

# Step 5: Verify metacopy behavior - only metadata copied, no data
echo "=== Upper layer contents ==="
ls -laR /tmp/snap-upper/upper/
du -sh /tmp/snap-upper/upper/

echo "=== Blocks allocated (0 = metacopy working, no data copied) ==="
stat -c "%-30n blocks=%b size=%s" \
  /tmp/snap-upper/upper/bin/cat \
  /tmp/snap-upper/upper/data/readme.txt \
  /tmp/snap-upper/upper/bin \
  /tmp/snap-upper/upper/data

echo "=== Extended attributes on upper files ==="
getfattr -d -m . /tmp/snap-upper/upper/bin/cat
getfattr -d -m . /tmp/snap-upper/upper/data/readme.txt
getfattr -d -m . /tmp/snap-upper/upper/bin
getfattr -d -m . /tmp/snap-upper/upper/data
