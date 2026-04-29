#!/bin/bash
set -eux

# ==========================================================================
# Step 6: Write CIL Policy Module
# ==========================================================================
#
# We write the policy as Common Intermediate Language (CIL), which is the
# native policy language of the SELinux userspace since version 2.4.
# CIL advantages over the older .te/.if/.fc format:
#   - Set expressions: (and file_type (not X)) for selective denial
#   - No compilation step: semodule compiles CIL directly
#   - Cleaner syntax for dynamic policy generation (what snapd would do)
#
# This policy:
#   - Defines snap_test_process_t (confined process domain)
#   - Defines snap_test_read_t (read-only file type)
#   - Defines snap_test_rw_t (read-write file type)
#   - Grants read to ALL file_type (including snap_test_read_t)
#   - Grants write only to (file_type - snap_test_read_t) via set subtraction
#   - Uses explicit runcon transition (NO typetransition rule)
#
# The policy file is written to /tmp and loaded as a module at priority 400
# (the default for semodule -i). It can be removed cleanly with
# "semodule -r snap_test".

cat > /tmp/snap_test.cil << 'CILEOF'
; ============================================================================
; SELinux CIL Policy Module: snap_test
;
; Purpose: Proof-of-concept policy demonstrating that SELinux enforcement
; works with labels applied via OverlayFS on top of read-only SquashFS.
;
; Architecture:
;   - snap_test_process_t: A confined domain for the snap process
;   - snap_test_read_t: File label granting read-only access
;   - snap_test_rw_t: File label granting read-write access
;
; The key technique: we grant read access to ALL file types, but grant
; write access to all file types EXCEPT snap_test_read_t, using CIL's
; set expression: (and file_type (not snap_test_read_t))
; ============================================================================

; === Type Declarations ===
; Every SELinux subject (process) and object (file) needs a type.
; These are the three custom types for our test scenario.

; The process domain type - any process running as this type is confined
; by the rules below. In the real snapd backend, each snap would get its
; own process type (e.g., snap_firefox_process_t).
(type snap_test_process_t)

; File type for read-only content. Files labeled with this type can be
; read but not written by snap_test_process_t. In the real backend, this
; maps to the "snap_base_read_t" concept from the AppArmor transpiler -
; files where AppArmor grants only 'r' permission.
(type snap_test_read_t)

; File type for read-write content. Files labeled with this type can be
; both read and written. Maps to "snap_base_rw_t" - files where AppArmor
; grants 'rw' or 'w' permission.
(type snap_test_rw_t)

; === Set Subtraction Attribute ===
; CIL allows defining type attributes as set expressions over other
; attributes. Here we define an attribute that covers ALL file types
; EXCEPT snap_test_read_t. This is the mechanism that makes selective
; denial work without needing explicit deny rules (which SELinux doesn't
; have - it's default-deny, so we simply don't grant write to
; snap_test_read_t).
;
; This is a powerful CIL feature not available in the older .te/.if
; policy language. It means we can write a single "allow write" rule
; covering thousands of types while precisely excluding specific ones.
(typeattribute snap_test_writable_t)
(typeattributeset snap_test_writable_t (and file_type (not snap_test_read_t)))

; === Role Assignments ===
; SELinux uses Role-Based Access Control (RBAC) on top of Type
; Enforcement. Every type must be assigned to at least one role.

; File types are always assigned to object_r (the universal object role).
(roletype object_r snap_test_read_t)
(roletype object_r snap_test_rw_t)

; Process types need roles that actual users/processes can assume.
; system_r: used by system daemons (snapd would launch snaps this way)
; unconfined_r: used by the root user (needed for runcon to work)
(roletype system_r snap_test_process_t)
(roletype unconfined_r snap_test_process_t)

; === Type Attribute Membership ===
; SELinux groups types into attributes for writing broad rules.

; "domain" attribute: marks a type as a process domain. Required for the
; kernel to allow process-level operations (fork, exec, signal, etc.).
; Without this, the type can't be used as a process context at all.
(typeattributeset domain (snap_test_process_t))

; "file_type" attribute: marks types as file object types. Required for
; the kernel to allow file-level operations and for our set subtraction
; (snap_test_writable_t) to include these types in its base set.
(typeattributeset file_type (snap_test_read_t snap_test_rw_t))

; === Process Self-Permissions ===
; A domain needs permission to perform basic process operations on itself.
; Without these, even fork() or receiving signals from child processes
; would be denied.
(allow snap_test_process_t self (process (fork transition sigchld setexec)))

; Allow the process to use its own file descriptors (inherited from
; parent or created by itself). Needed for basic I/O to work.
(allow snap_test_process_t self (fd (use)))

; Allow read/write on its own pipes (fifo_file). When sh runs
; "echo foo > file", the shell uses pipes internally. Without this,
; shell pipelines and redirections fail.
(allow snap_test_process_t self (fifo_file (read write getattr ioctl)))

; === File Read Access: ALL file_type ===
; Grant read access to every type in the file_type attribute, which
; includes snap_test_read_t and snap_test_rw_t as well as all system
; file types (bin_t, lib_t, etc.). This is the "unconfined baseline"
; approach - we're not trying to restrict reads in this test, only
; writes.
;
; In the real snapd backend, this would be more selective - the
; transpiler would only grant read to types that correspond to paths
; the AppArmor profile allows reading.

; "execute" + "execute_no_trans": allows executing binaries without a
;   domain transition (staying in snap_test_process_t). Needed to run
;   /bin/cat, /bin/sh, etc.
; "map": allows memory-mapping files (needed for loading shared libraries)
(allow snap_test_process_t file_type (file (open read getattr execute execute_no_trans map ioctl lock)))

; Directory read/search - needed to traverse any directory path.
(allow snap_test_process_t file_type (dir (open read search getattr)))

; Symlink traversal - many system paths use symlinks (/bin -> /usr/bin).
(allow snap_test_process_t file_type (lnk_file (open read getattr)))

; Filesystem getattr - needed for statfs() calls that some programs make.
(allow snap_test_process_t file_type (filesystem (getattr)))

; === File Write Access: ONLY snap_test_writable_t ===
; This is the critical restriction. Write access is granted to the
; snap_test_writable_t attribute, which by definition EXCLUDES
; snap_test_read_t. So:
;   - snap_test_rw_t: IS in snap_test_writable_t -> write ALLOWED
;   - snap_test_read_t: is NOT in snap_test_writable_t -> write DENIED
;   - bin_t, lib_t, etc.: ARE in snap_test_writable_t -> write allowed
;     (we don't care about restricting these for this test)
(allow snap_test_process_t snap_test_writable_t (file (write append setattr create rename unlink)))
(allow snap_test_process_t snap_test_writable_t (dir (write add_name remove_name create rmdir setattr)))

; === Terminal/PTY Access ===
; Processes need to read/write their controlling terminal to produce
; output. SSH allocates a pseudo-terminal (pty), which may be labeled
; as devpts_t or user_devpts_t depending on the system configuration.
; We allow several pty types to cover different scenarios.
(allow snap_test_process_t devpts_t (chr_file (open read write getattr ioctl)))
(allow snap_test_process_t user_devpts_t (chr_file (open read write getattr ioctl)))
(allow snap_test_process_t console_device_t (chr_file (open read write getattr ioctl)))
(allow snap_test_process_t ptmx_t (chr_file (open read write getattr ioctl)))
(allow snap_test_process_t devtty_t (chr_file (open read write getattr ioctl)))

; === /proc Access ===
; Processes commonly read /proc/self/* for process info (e.g., glibc
; reads /proc/self/maps). Without these, even basic C programs may fail
; during startup.
(allow snap_test_process_t proc_t (file (open read getattr)))
(allow snap_test_process_t proc_t (dir (open read search getattr)))
(allow snap_test_process_t proc_t (lnk_file (read getattr)))

; === Null/Zero Devices ===
; /dev/null and /dev/zero are used pervasively (e.g., redirecting
; unwanted output, allocating zero-filled memory).
(allow snap_test_process_t null_device_t (chr_file (open read write getattr)))
(allow snap_test_process_t zero_device_t (chr_file (open read write getattr)))

; === Domain Transition via runcon ===
; These rules allow an unconfined process (root's shell) to explicitly
; transition into snap_test_process_t using runcon(1).
;
; IMPORTANT: There is NO typetransition rule here. This means the
; transition only happens when explicitly requested via setexeccon()
; (which runcon calls internally). Normal shell execution from
; unconfined_t stays unconfined_t. This avoids the footgun of
; accidentally confining the login shell (which bricked our first VM).
;
; In the real snapd backend, snap-confine would call setexeccon() to
; transition into the snap's domain before exec'ing snap-exec, similar
; to what the existing sc_selinux_set_snap_execcon() does today
; (see cmd/snap-confine/selinux-support.c).

; Allow unconfined_t to transition to snap_test_process_t.
; Without this, runcon gets "permission denied" on the transition.
(allow unconfined_t snap_test_process_t (process (transition)))

; Entrypoint rules: define which executable types can be used to "enter"
; this domain. A process can only transition into snap_test_process_t by
; executing a binary labeled shell_exec_t or bin_t. This is a security
; boundary - it prevents arbitrary code from being injected into the
; domain.
; shell_exec_t: /usr/bin/bash, /usr/bin/sh (runcon runs "sh -c ...")
; bin_t: /usr/bin/cat, /usr/bin/runcon, and most system binaries
(allow snap_test_process_t shell_exec_t (file (entrypoint)))
(allow snap_test_process_t bin_t (file (entrypoint)))
CILEOF

# ==========================================================================
# Step 7: Load the Policy Module
# ==========================================================================
#
# semodule -i compiles the CIL into binary policy and merges it into the
# running kernel policy. This is an atomic operation - either the entire
# module loads or none of it does. On a modern system this takes ~1-5s.
#
# In the real snapd backend, this would happen during snap install. The
# CIL module would be generated dynamically based on the snap's connected
# interfaces, then loaded via libsemanage (the C library behind semodule).
semodule -i /tmp/snap_test.cil
semodule -l | grep snap_test

# ==========================================================================
# Step 8: Label Overlay Files with Custom Types
# ==========================================================================
#
# Now we relabel files on the overlay mount with our custom types.
# chcon writes the security.selinux xattr. Because the overlay has
# metacopy=on, this triggers a metadata-only copy-up: the xattr is
# stored in the tmpfs upper layer while the file data stays in the
# squashfs lower layer.
#
# In the real snapd backend, this is the "flash-labeling" pass: after
# mounting the overlay, snapd would traverse it and apply labels derived
# from the AppArmor transpiler output.
#
# readme.txt -> snap_test_read_t (our process can read but NOT write)
# config.txt -> snap_test_rw_t   (our process can read AND write)
chcon -t snap_test_read_t /tmp/snap-merged/data/readme.txt
chcon -t snap_test_rw_t /tmp/snap-merged/data/config.txt
echo "=== Labels ==="
ls -Z /tmp/snap-merged/data/
