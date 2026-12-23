# Proposed Correction: Remove Unused `std::io::Error` Confinement Items from `adapter-clock-os/src/error`

- **Kind:** proposed correction
- **Source:** `correction` run `44cc7eb6-ad8a-4aab-9f1c-20ec6fe2dd2b` (`corr-clock-error` on built folder `packages/adapter-clock-os/src/error`, routed from `implement` run `26ec49a9` on `packages/adapter-clock-os/src/adapter`):

> ### Proposed Planning Update (Owner Queue — `proposed correction`)
>
> **Discovery basis:** `implement` (`26ec49a9`) and `run-checks` (`a1bc3fa6`) on final folder `packages/adapter-clock-os/src/adapter` report three crate-internal `-W dead_code` warnings in built sibling folder `packages/adapter-clock-os/src/error` (`OsClockError::from_os_io_error` at `mod.rs:299`, `OsClockSyscallDiagnostic::OsIo` at `interface.rs:192`, and `OsClockIoErrorParams` at `interface.rs:209`) because `std::time::SystemTime::now()`, `tokio::time::Instant::now()`, and `tokio::time::sleep_until` produce no `std::io::Error`. Under strict `-D dead_code` denial once `adapter-clock-os` holds zero plan-only folders, those unused crate-internal `std::io::Error` confinement items fail package checks, and source-level `#[allow(dead_code)]` is prohibited.
>
> #### 1. Planning Documents (`docs/planning`) and Research-Area Files (`docs/research`)
> - `docs/planning`: **none required.** All planning documents (`docs/planning/tech-stack.md`, `docs/planning/dependency-map/process-and-custody-adapters.md`, `docs/planning/technical-requirements/remaining-os-saga-custody-adapters-and-cryptographic-cipher-delivery-thin-concrete-packages.md`, `docs/planning/milestones/remaining-os-saga-custody-adapters-and-cryptographic-cipher-delivery-thin-concrete-packages.md`) already specify stdlib wall-clock/monotonic time and `OsClockError` without requiring `std::io::Error` confinement.
> - `docs/research`: **none required.**
>
> #### 2. Package Build Manifests and Package Roots
> - `packages/adapter-clock-os/Cargo.toml`: **no changes required.**
> - `packages/adapter-clock-os/src/lib.rs`: **no changes required.**
>
> #### 3. Built Folder Module-Documentation Update: `packages/adapter-clock-os/src/error`
> Target file: `packages/adapter-clock-os/src/error/mod.rs` (module documentation only; subsequent `revise` removes the corresponding code, `#[cfg(test)]` `OsClockIoErrorParamsOverrides`/`build_os_clock_io_error_params`, `std::io` imports, and `from_os_io_error` test cases while retaining `OsClockFailureKind::TimerUnavailable`, `OsClockErrorDetail::TimerUnavailable`, `OsClockError::from_system_time_error`, `OsClockSystemTimeErrorParams`, `OsClockSyscallDiagnostic::SystemTimeUnderflow`, `OsClockError::syscall_diagnostic`, and the entire public surface unchanged).
>
> - **Cross-references:** unchanged (`[`crate::declaration`]`, `[`clock_port::declaration`]`, `[`clock_port::error`]`).
> - **`Requirements:` tags:** unchanged (`XA-06`, `XA-10`).
> - **Module-documentation prose updates (tautological, in place):**
>   - Under `pub(crate) enum OsClockSyscallDiagnostic`: remove the `OsIo { raw_os_error: Option<i32> }` bullet, keeping only `SystemTimeUnderflow { underflow_millis: u64 }`, and update the Rationale to state that it confines the non-`PartialEq`, non-`Copy` stdlib handle (`std::time::SystemTimeError`) inside `adapter-clock-os` as a closed internal diagnostic enum so OS wall-clock underflow diagnostics remain available to package-internal instrumentation without crossing the public error boundary or weakening `OsClockError` equality.
>   - Under package-internal OS constructor-parameter structs: replace the two-item list with the single struct `pub(crate) struct OsClockSystemTimeErrorParams<'a>` (`Clone`, `Copy`, `Debug`, omitted from the public surface) holding `pub(crate) operation: ClockOperationKind` and `pub(crate) source: &'a std::time::SystemTimeError` (removing `OsClockIoErrorParams<'a>`).
>   - Under `OsClockError` construction: remove `and pub(crate) fn from_os_io_error(params: OsClockIoErrorParams<'_>) -> OsClockError`, leaving package-internal total producer `pub(crate) fn from_system_time_error(params: OsClockSystemTimeErrorParams<'_>) -> OsClockError`.
>   - Under `#[cfg(any(test, feature = "test-support"))]` builders: remove unit-test-only `OsClockIoErrorParamsOverrides` and `build_os_clock_io_error_params`, retaining `OsClockSystemTimeErrorParamsOverrides` and `build_os_clock_system_time_error_params`.
> - **Branch contract tag changes:**
>   - **Removed:** `BRANCH-OS-CLOCK-ERROR-FROM-OS-IO-ERROR` (remove the entire `Branches (OsClockError::from_os_io_error):` section).
>   - **Versioned:** `BRANCH-OS-CLOCK-ERROR-DEBUG` -> `BRANCH-OS-CLOCK-ERROR-DEBUG@v2`:
>     - Decision updated from `"while omitting private syscall_diagnostic so internal OS errno and underflow diagnostics never cross the public surface"` to `"while omitting private syscall_diagnostic so internal OS underflow diagnostics never cross the public surface"`.
>   - **Unchanged:** `BRANCH-OS-CLOCK-DOMAIN-SPELLING`, `BRANCH-OS-CLOCK-FAILURE-KIND-SPELLING`, `BRANCH-OS-CLOCK-FAILURE-KIND-VALUE-REFUSAL`, `BRANCH-OS-CLOCK-FAILURE-KIND-PRE-EFFECT`, `BRANCH-OS-CLOCK-ERROR-DETAIL-KIND`, `BRANCH-OS-CLOCK-ERROR-NEW`, `BRANCH-OS-CLOCK-ERROR-FROM-SYSTEM-TIME-UNDERFLOW`, `BRANCH-OS-CLOCK-ERROR-MEMBER-IDENTIFIER`, `BRANCH-OS-CLOCK-ERROR-INSPECT-DETAIL`, `BRANCH-OS-CLOCK-ERROR-INSPECT-KIND`, `BRANCH-OS-CLOCK-ERROR-INSPECT-DISPOSITION`, `BRANCH-OS-CLOCK-ERROR-OPERATION-SOME`, `BRANCH-OS-CLOCK-ERROR-OPERATION-NONE`, `BRANCH-OS-CLOCK-ERROR-SYSCALL-DIAGNOSTIC-SOME`, `BRANCH-OS-CLOCK-ERROR-SYSCALL-DIAGNOSTIC-NONE`, `BRANCH-OS-CLOCK-ERROR-INTO-CLOCK-ERROR`, `BRANCH-OS-CLOCK-ERROR-FROM-CLOCK-DECLARATION`, `BRANCH-CLOCK-ERROR-FROM-OS-CLOCK-ERROR`, `BRANCH-OS-CLOCK-ERROR-EQ`, `BRANCH-OS-CLOCK-ERROR-DISPLAY`, `BRANCH-OS-CLOCK-ERROR-SOURCE-CLOCK-DECLARATION`, `BRANCH-OS-CLOCK-ERROR-SOURCE-NONE`, and `BRANCH-CLOSED-SET-ORDER`.
>
> #### 4. Plan-Only Dependent Folder Module-Documentation Alignment: `packages/adapter-clock-os/src/adapter`
> Target file: `packages/adapter-clock-os/src/adapter/mod.rs` (plan-only; no `@vN` tag versioning applies).
>
> - **Cross-references:** unchanged.
> - **`Requirements:` tags:** unchanged (`XA-06`, `XA-10`).
> - **Branch contract alignment (`BRANCH-OS-CLOCK-INVOKE-TIMER-UNAVAILABLE`):**
>   - Condition: `accept_clock_forms` and `request_product.decode_receipt` succeed, and OS clock or timer sampling encounters monotonic clock regression (`checked_duration_since` returning `None`) or a timer subsystem fault.
>   - Decision: constructs `OsClockError::new` with `OsClockErrorDetail::TimerUnavailable { domain, operation }` and maps it via `OsClockError::into_clock_error`.
>   - Dependency: `OsClockError::new`, `OsClockError::into_clock_error`, `tracing::info_span!`, `tracing::Instrument::instrument`, and `tracing::warn!` (removing `OsClockError::from_os_io_error` and `std::io::Error`).
>   - Outcome: unchanged.
>
> #### 5. Coupled Revision Set
> - **Not a coupled revision set.** Only one built folder (`packages/adapter-clock-os/src/error`) is affected; `packages/adapter-clock-os/src/adapter` is plan-only and no other built folder depends on `packages/adapter-clock-os/src/error` or calls the removed `pub(crate)` items. No `Coupled:` line is added.

- **Blocks:** `packages/adapter-clock-os/src/error` (strict `-D dead_code` whole-package seal of `adapter-clock-os`).
- **Owner answer:** `"approved, released"`
- **Status:** `released`
- **Resolution:** released by owner for `correction` (`.cursor/commands/applyCorrection.prompt.md`).
