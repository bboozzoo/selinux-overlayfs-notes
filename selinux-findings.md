Here is a comprehensive summary of the architecture we have brainstormed for implementing a native SELinux backend in `snapd`. 

This design bridges `snapd`'s path-based AppArmor logic with SELinux's label-based enforcement, entirely without modifying host filesystem labels or breaking the read-only nature of Snap images.

### 1. The Filesystem Layer: "Ephemeral Overlay Injection"
Because a Snap is a read-only SquashFS image and SELinux relies on extended attributes (`xattrs`) for labels, we cannot label the Snap directly. 

* **The Solution:** `snapd` creates an OverlayFS mount for the snap. 
    * **LowerDir:** The read-only SquashFS.
    * **UpperDir:** A RAM-based `tmpfs` layer.
    * **Feature:** `metacopy=on` ensures that writing a label to a file only copies the metadata to RAM, not the file contents, keeping memory overhead negligible.
* **Flash-Labeling:** During snap setup, `snapd` traverses the mounted OverlayFS and writes the necessary SELinux labels. These labels live exclusively in the `tmpfs` and vanish when the snap is unmounted or updated.



### 2. The Labeling Strategy: The "AppArmor Transpiler"
Instead of maintaining a separate list of SELinux labels for every binary in a base snap, we translate the existing, highly-tuned AppArmor templates directly into SELinux File Contexts (`.fc`).

* **The Mapping Logic:**
    * AppArmor `r` (Read) $\rightarrow$ **`snap_base_read_t`**
    * AppArmor `ix`, `m` (Exec/Map) $\rightarrow$ **`snap_base_exec_t`**
    * AppArmor `w`, `rw` (Write) $\rightarrow$ **`snap_base_rw_t`**
* **Conflict Resolution:** If the base template grants `r` but a connected interface grants `rw` to the same path, the transpiler resolves this to `snap_base_rw_t` (Least Upper Bound) during the Flash-Labeling phase.

### 3. The Policy Architecture: Macros and Booleans
To avoid generating massive, complex SELinux policies from scratch for every snap, the backend relies on a composable "LEGO block" architecture using Common Intermediate Language (CIL).

* **Static Templates (Macros):** `snapd` ships with a static CIL file containing generic macros for every interface (e.g., `interface_home`, `interface_network`). 
* **Dynamic Glue:** When a snap is installed, `snapd` generates a tiny CIL module that creates a unique process type for the snap (e.g., `snap_myapp.process`) and calls the necessary interface macros.
* **Instant Toggles (Booleans):** Interfaces like `home` are wrapped in SELinux conditionals. When a user runs `snap connect myapp:home`, `snapd` simply flips an SELinux Boolean (e.g., `snap_myapp.connect_home = 1`). This applies the policy instantly without requiring a slow recompilation.

### 4. The End-to-End Backend Workflow
When a snap is installed and run, the SELinux backend executes the following lifecycle:

1.  **Transpile:** Read the snap's AppArmor profiles and convert the path rules into an in-memory SELinux File Contexts map.
2.  **Generate & Load Policy:** Generate the tiny CIL "Glue" module defining the snap's process type and booleans, compile it, and load it into the kernel via `libsemanage`.
3.  **Mount:** Create the SquashFS + `tmpfs` OverlayFS (`metacopy=on`).
4.  **Label:** Apply the transpiled contexts to the overlay in a flash-labeling pass.
5.  **Execute:** `snap-confine` triggers a domain transition from `unconfined_t` into the dynamically generated `snap_myapp.process` domain.

### 5. Edge Cases and Exceptions handled
* **Pseudo Filesystems (`/proc`, `/sys`):** These cannot be relabeled in an overlay. The generated SELinux policy must include static rules allowing the snap process to access the system's native `proc_t` and `sysfs_t` labels, relying on the mount namespace to restrict visibility.
* **Dotfiles in `/home`:** SELinux generically labels both public and hidden home files as `user_home_t`. To maintain AppArmor's strictness (blocking access to `.ssh`, `.config`), the system relies on `snapd`'s Mount Namespace filters to hide these files from the snap entirely. SELinux serves as the broad gatekeeper; the namespace serves as the fine filter.

This architecture creates a robust SELinux backend that remains mathematically synchronized with `snapd`'s existing AppArmor profiles while honoring SELinux best practices on RHEL/Fedora systems. 
