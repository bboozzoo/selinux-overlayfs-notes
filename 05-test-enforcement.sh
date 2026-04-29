#!/bin/bash
set -eux

# Step 9: Test enforcement with runcon
# Switch to enforcing, run tests, switch back to permissive

setenforce 1
echo "Mode: $(getenforce)"

echo ""
echo "=== Test 1: Read snap_test_read_t (expect: success) ==="
runcon -t snap_test_process_t -- cat /tmp/snap-merged/data/readme.txt
echo "Exit: $?"

echo ""
echo "=== Test 2: Write snap_test_read_t (expect: DENIED) ==="
runcon -t snap_test_process_t -- sh -c "echo hacked > /tmp/snap-merged/data/readme.txt" || true
echo "Exit: ${PIPESTATUS[0]:-$?}"

echo ""
echo "=== Test 3: Read snap_test_rw_t (expect: success) ==="
runcon -t snap_test_process_t -- cat /tmp/snap-merged/data/config.txt
echo "Exit: $?"

echo ""
echo "=== Test 4: Write snap_test_rw_t (expect: success) ==="
runcon -t snap_test_process_t -- sh -c "echo updated > /tmp/snap-merged/data/config.txt"
echo "Exit: $?"

echo ""
echo "=== Verify write persisted ==="
cat /tmp/snap-merged/data/config.txt

# Restore permissive immediately
setenforce 0
echo ""
echo "Restored: $(getenforce)"

# Step 10: Check audit logs for AVC denials
echo ""
echo "=== AVC denials ==="
ausearch -m AVC -ts recent 2>/dev/null | grep snap_test || \
  grep "snap_test" /var/log/audit/audit.log | tail -20
