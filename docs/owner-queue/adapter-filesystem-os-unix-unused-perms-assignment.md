# Fix `unused_assignments` Warnings on `perms` Under Linux and macOS in `adapter-filesystem-os`

- **Kind:** `proposed correction`
- **Status:** `open`
- **Source:** Owner CI/CD report on Linux & macOS (`build.warnings` denied, exit code 101; Windows passes):
  ```text
  warning: value assigned to `perms` is never read
  Warning:    --> packages/adapter-filesystem-os/src/adapter/test.rs:103:25
      |
  103 |         let mut perms = meta.permissions();
      |                         ^^^^^^^^^^^^^^^^^^ this value is reassigned later and never used
  ...
  109 |             perms = std::fs::Permissions::from_mode(0o600);
      |             ---------------------------------------------- `perms` is overwritten here before the previous value is read
      |
      = note: `#[warn(unused_assignments)]` (part of `#[warn(unused)]`) on by default

  warning: value assigned to `perms` is never read
  Warning:    --> packages/adapter-filesystem-os/src/adapter/test_confinement_and_deadline.rs:249:25
      |
  249 |         let mut perms = meta.permissions();
      |                         ^^^^^^^^^^^^^^^^^^ this value is reassigned later and never used
  ...
  255 |             perms = std::fs::Permissions::from_mode(0o600);
      |             ---------------------------------------------- `perms` is overwritten here before the previous value is read

  error: `adapter-filesystem-os` (lib test) generated 2 warnings
  error: warnings are denied by `build.warnings` configuration
  Error: Process completed with exit code 101.
  ```
- **Blocks:** `packages/adapter-filesystem-os/src/adapter`

## Root Cause (Verified on Disk)

In both test files, `let mut perms = meta.permissions();` is initialized unconditionally before `#[cfg(not(unix))]` mutates it via `super::fs_perms::set_non_unix_readonly_flag(&mut perms, false)` and `#[cfg(unix)]` overwrites it completely with `std::fs::Permissions::from_mode(0o600)`. On Unix targets (Linux and macOS), the initial assignment is never read, triggering `unused_assignments` under `build.warnings` deny.

## Proposed Fix

1. **`packages/adapter-filesystem-os/src/adapter/test.rs` (lines 103–111):**
   Keep `meta` (still used by `meta.is_dir()` above line 103). Replace `let mut perms = meta.permissions();` and the two `#[cfg]` blocks with:
   ```rust
   #[cfg(not(unix))]
   let perms = {
       let mut perms = meta.permissions();
       super::fs_perms::set_non_unix_readonly_flag(&mut perms, false);
       perms
   };
   #[cfg(unix)]
   let perms = {
       use std::os::unix::fs::PermissionsExt;
       std::fs::Permissions::from_mode(0o600)
   };
   ```
2. **`packages/adapter-filesystem-os/src/adapter/test_confinement_and_deadline.rs` (lines 248–257):**
   Move `let meta = std::fs::metadata(&ro_disk).expect("ro file exists");` inside `#[cfg(not(unix))]` so `meta` does not become an unused variable on Unix:
   ```rust
   #[cfg(not(unix))]
   let perms = {
       let meta = std::fs::metadata(&ro_disk).expect("ro file exists");
       let mut perms = meta.permissions();
       super::fs_perms::set_non_unix_readonly_flag(&mut perms, false);
       perms
   };
   #[cfg(unix)]
   let perms = {
       use std::os::unix::fs::PermissionsExt;
       std::fs::Permissions::from_mode(0o600)
   };
   ```

## Reach and Coupled Revision Set

- **Affected files:** `packages/adapter-filesystem-os/src/adapter/test.rs`, `packages/adapter-filesystem-os/src/adapter/test_confinement_and_deadline.rs`.
- **Unaffected sibling and downstream folders:** All production code, `Cargo.toml`, and sibling folders in `packages/adapter-filesystem-os`.
- **Coupled revision set:** None.
