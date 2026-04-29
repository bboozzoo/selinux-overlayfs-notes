# SELinux + OverlayFS Label Override: Findings

## Test Environment

- **OS**: Fedora 42
- **Kernel**: 6.19.14-100.fc42.x86_64
- **SELinux**: enabled, targeted policy, tested in both permissive and enforcing modes
- **Test scripts**: `01-setup-env.sh` through `06-cleanup.sh` in this directory

## Summary

The "Ephemeral Overlay Injection" architecture proposed in `selinux-findings.md`
is viable. All core assumptions have been empirically validated.

## Finding 1: OverlayFS Label Override Works

Setting SELinux labels via `chcon` on an overlayfs merged view successfully
overrides labels for files and directories originating from a read-only squashfs
lower layer. The original squashfs is completely untouched.

- Labels are stored exclusively in the tmpfs upper layer as `security.selinux` xattrs
- Both files and directories can be relabeled
- The merged view shows the new labels; the lower layer retains original labels

## Finding 2: metacopy=on Avoids Data Copy-Up

With the `metacopy=on` mount option, changing a file's SELinux label triggers
metadata-only copy-up. Verified via:

- `stat` shows `blocks=0` on upper layer files (no data allocated)
- `trusted.overlay.metacopy=""` xattr present on upper files
- `du -sh` on upper layer shows 0 bytes

This means labeling an entire base snap (thousands of files) costs only a few KB
of RAM for xattrs in the tmpfs. File data is read directly from the squashfs.

## Finding 3: metacopy=on Works Under Enforcing Mode

Critically, `metacopy=on` works correctly when SELinux is in enforcing mode:

- Overlay mounts successfully with `metacopy=on,seclabel` while enforcing
- `chcon` performed under enforcing mode still triggers metadata-only copy-up
- `blocks=0` and `trusted.overlay.metacopy` xattr confirmed after labeling in enforcing mode

This was a key concern because some older kernels historically disabled metacopy
when SELinux was enforcing. On kernel 6.19 (Fedora 42), this is not an issue.

## Finding 4: SELinux Enforcement Respects Overlay Labels

With SELinux in enforcing mode, the kernel uses overlay-applied labels for
access control decisions:

| Test                         | Result      | Exit Code |
|------------------------------|-------------|-----------|
| Read `snap_test_read_t` file | **Allowed** | 0         |
| Write `snap_test_read_t` file| **Denied**  | non-zero  |
| Read `snap_test_rw_t` file   | **Allowed** | 0         |
| Write `snap_test_rw_t` file  | **Allowed** | 0         |

AVC denial from audit log:
```
avc:  denied  { write } for  pid=974 comm="sh" name="readme.txt" dev="overlay" ino=6
  scontext=unconfined_u:unconfined_r:snap_test_process_t:s0-s0:c0.c1023
  tcontext=unconfined_u:object_r:snap_test_read_t:s0
  tclass=file permissive=0
```

Note: `dev="overlay"` confirms SELinux identifies the filesystem correctly and
`permissive=0` confirms this was a real enforced denial.

## Finding 5: CIL Set Expressions Enable Selective Denial

CIL's `typeattributeset` with set expressions allows defining "all file types
except X" as a single attribute:

```cil
(typeattribute snap_test_writable_t)
(typeattributeset snap_test_writable_t (and file_type (not snap_test_read_t)))
```

This enables granting write to everything except specific read-only types in a
single rule. This feature is only available in CIL, not the older `.te/.if`
policy language.

**Caveat**: The set expression is evaluated at policy compile time. New types
added to `file_type` by other modules automatically become members of the
writable set after recompilation. For production, the explicit-grants approach
(default-deny, enumerate allowed types) is safer.

## Finding 6: Domain Transition Must Be Explicit

Using `typetransition` rules to automatically transition processes into a snap
domain is dangerous. A rule like:

```cil
(typetransition unconfined_t shell_exec_t process snap_test_process_t)
```

Catches ALL shell launches from the unconfined domain, including SSH login
shells. This bricked our first test VM (could not run admin commands, could not
remove the policy, required hard reboot).

The correct approach is explicit transition via `setexeccon()` (no
`typetransition` rule). Only these rules are needed:

```cil
(allow source_domain_t snap_process_t (process (transition)))
(allow snap_process_t snap_exec_t (file (entrypoint)))
```

The transition happens only when snap-confine explicitly calls `setexeccon()`
before `execve()`. This is consistent with what snap-confine already does today
in `sc_selinux_set_snap_execcon()` (`cmd/snap-confine/selinux-support.c`).

`runcon` also uses `setexeccon()` internally, making it suitable for testing.

## Finding 7: CIL Block Namespacing

CIL `(block ...)` statements provide namespace isolation for snap types:

```cil
(block snap
  (block myapp
    (type process_t)    ; fully qualified: snap.myapp.process_t
    (type data_t)       ; fully qualified: snap.myapp.data_t
  )
)
```

- Prevents name collisions between snaps and with system policy
- Combined with `neverallow` rules, provides compile-time guarantees that
  non-snap domains cannot write to snap-owned types
- `neverallow` causes `semodule` to reject any module that contradicts the
  guard, including modules generated by `audit2allow`

## Finding 8: SELinux Booleans for Interface Toggling

CIL supports conditional rules via booleans:

```cil
(boolean snap.myapp.connect_home false)
(booleanif snap.myapp.connect_home
  (true
    (allow process_t user_home_t (file (open read write ...)))
  )
)
```

`snap connect` would flip the boolean via `setsebool` (instant, no policy
recompilation). `snap disconnect` flips it back. Only `snap install`/`remove`
requires the slower `semodule` load (~1-5s).

## Production Policy Architecture

For a shipping backend, the policy structure would be:

```
snap-base.cil          Per-snapd: shared types, attributes, neverallow guards
snap-<name>.cil        Per-snap: process domain, file types, interface booleans
```

Each per-snap policy uses explicit grants (default-deny):
- Only snap-specific types and enumerated system types are accessible
- Interface permissions are wrapped in booleans for instant toggling
- `neverallow` guards prevent external modules from granting unauthorized access
- Domain entry restricted to snap-confine via entrypoint rules

## Runtime Feature Check

A lightweight check snapd can run at startup to verify the system supports
overlayfs + metacopy + SELinux labeling, without loading custom policy:

1. Create temp dirs, write a small test file as "lower"
2. Mount overlayfs with `metacopy=on`
3. `chcon -t etc_t` on the merged file (uses a type guaranteed to exist)
4. Verify upper file has `blocks=0` and `trusted.overlay.metacopy` xattr
5. Verify label visible on merged view
6. Tear down

No custom policy module, no enforcing mode switch, completes in milliseconds.

## Open Questions

- **Minimum kernel version**: What is the oldest kernel where metacopy=on works
  with SELinux enforcing? Needs testing on RHEL 8/9 and Ubuntu kernels.
- **Flash-labeling performance**: How long does relabeling a full base snap
  (thousands of files) take? Likely fast (tmpfs xattr writes) but needs
  measurement.
- **Network/device interfaces**: Interfaces like `network` and `audio-playback`
  map to socket/device permissions, not file labels. Need to verify the CIL
  boolean approach works for these.
- **Mount namespace interaction**: The design relies on mount namespace filters
  for fine-grained hiding (e.g., dotfiles in $HOME). Needs verification that
  this composes correctly with overlay labels.
- **Real snap testing**: End-to-end test with a real snap (e.g., hello-world)
  to validate the full pipeline: squashfs mount → overlay → flash-label → confine → run.
