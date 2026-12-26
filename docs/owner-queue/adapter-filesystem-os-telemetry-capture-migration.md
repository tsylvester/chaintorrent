# Remove `duration_micros` / `Instant` Telemetry and Fix `telemetry_capture::capture` Cross-Reference in `adapter-filesystem-os/adapter`

- **Kind:** `correction`
- **Status:** `released` (validated by `validate-discovery` run `1048a22c`; held until Step 2 planning-document pass lands)
- **Created by:** `correction`
- **Target role:** `correction`
- **Target selection:** `packages/adapter-filesystem-os/src/adapter`
- **Held paths:** `packages/adapter-filesystem-os/src/adapter`
- **Raised from:** `packages/adapter-filesystem-os` (Story 1 `US-DEV-SELF-HOST` Ring 3a adapter `telemetry-capture` audit, restated to resolve `validate-discovery` run `df882b18` against `docs/agents/standards/code/instrumentation/required-instrumentation.md`, `docs/agents/standards/testing/tests/telemetry-capture.md`, `docs/agents/standards/structure/workplan-structure/edges.md`, and `docs/planning/dependency-map/process-and-custody-adapters.md`)

## Rules Basis

- Adapters report what built code does (`docs/agents/standards/code/instrumentation/required-instrumentation.md`): every port operation an adapter performs and every call it makes into the application runs inside a span carrying each identifier the call names, emits a structured outcome event in that span (carrying disposition and refusal detail as identifiers and form descriptors), and emits a structured event naming the governing setting on every elapsed deadline, retry, reached bound, or lapsed lease.
- The collector timestamps the start of every span and every event; a duration is the difference between two timestamps, calculated by whoever reads them. **No adapter code measures, stores, or reports a duration** (no `std::time::Instant::now()`, `.elapsed()`, or `duration_micros` fields in telemetry).
- Tests prove required adapter instrumentation exclusively through `telemetry-capture/capture` (`[dev-dependencies]`, `features = ["test-support"]`) with zero local `tracing::Subscriber`, `set_global_default`, `set_default`, `with_default`, or `rebuild_interest_cache` calls (`docs/agents/standards/testing/tests/telemetry-capture.md`).
- Module documentation cross-references every folder it depends on by module path (`#![cfg_attr(test, doc = "- [`telemetry_capture::capture`]")]` for `#[cfg(test)]` dev-dependency edges) rather than plain backticks (`docs/agents/standards/structure/workplan-structure/edges.md`).

## Discovery Finding (Verified on Disk)

- **Governing planning sources:** `docs/planning/dependency-map/process-and-custody-adapters.md` (`### Import: telemetry-capture`, line 22, and Components table row line 61) already declares `[telemetry-capture](#import-telemetry-capture) (`test-support`)` on `adapter-filesystem-os/adapter` alone. `packages/adapter-filesystem-os/Cargo.toml` already declares `telemetry-capture = { path = "../telemetry-capture", features = ["test-support"] }` in `[dev-dependencies]` and has zero unused crate dependencies. Zero local `tracing::Subscriber` exists anywhere in `packages/adapter-filesystem-os`.
- **Non-defective sibling folders (`settings`, `declaration`, `error`):**
  - `packages/adapter-filesystem-os/src/settings` and `packages/adapter-filesystem-os/src/declaration` perform pure JSON admission and static declaration construction with zero OS I/O, zero port operations, and zero calls into the application. Neither `docs/agents/standards/code/instrumentation/required-instrumentation.md` nor `docs/planning/dependency-map/process-and-custody-adapters.md` requires `settings` or `declaration` to emit `tracing` spans/events or be verified via `telemetry-capture/capture`. Their existing incidental non-duration `tracing` calls (`src/settings/mod.rs:530–556`, `src/declaration/mod.rs:323–354`) are outside required port-operation instrumentation and require zero planning, module-documentation, or test changes.
  - `packages/adapter-filesystem-os/src/error` emits zero `tracing` and requires zero changes.
- **Defects verified in `packages/adapter-filesystem-os/src/adapter` (built):**
  1. **Plain-backtick module-documentation cross-reference:** `packages/adapter-filesystem-os/src/adapter/mod.rs:25` references `telemetry_capture::capture` in plain backticks (`//! - \`telemetry_capture::capture\` ...`) instead of a verified rustdoc cross-reference (`#![cfg_attr(test, doc = "- [`telemetry_capture::capture`]")]`).
  2. **Prohibited `Instant::now()` / `.elapsed()` / `duration_micros` telemetry measurement across module documentation, implementation, and tests:**
     - `packages/adapter-filesystem-os/src/adapter/mod.rs:53`: documents `"emits secret-free outcome events with write-only monotonic duration_micros: u64, FilesystemDisposition::name, and canonical cause/refusal/form-descriptor spellings"`.
     - `packages/adapter-filesystem-os/src/adapter/invoke.rs:4`: imports `std::time::Instant`.
     - `packages/adapter-filesystem-os/src/adapter/invoke.rs:142–144`: defines `fn elapsed_micros_u64(started: Instant) -> u64` calling `started.elapsed().as_micros()`.
     - `packages/adapter-filesystem-os/src/adapter/invoke.rs:152`: captures `let started = Instant::now();` at the entry of `IFilesystemPort::invoke`.
     - `packages/adapter-filesystem-os/src/adapter/invoke.rs:182, 350, 380, 416, 445, 469, 490`: passes `elapsed_micros_u64(started)` into `emit_err_outcome_event` on all 7 error-return paths of `IFilesystemPort::invoke`.
     - `packages/adapter-filesystem-os/src/adapter/invoke.rs:498`: passes `elapsed_micros_u64(started)` into `emit_ok_outcome_event` on the success-return path of `IFilesystemPort::invoke`.
     - `packages/adapter-filesystem-os/src/adapter/telemetry_and_errors.rs:184, 188`: `emit_ok_outcome_event` accepts `duration_micros: u64` and emits `duration_micros = duration_micros`.
     - `packages/adapter-filesystem-os/src/adapter/telemetry_and_errors.rs:195, 199`: `emit_err_outcome_event` accepts `duration_micros: u64` and emits `duration_micros = duration_micros`.
     - `packages/adapter-filesystem-os/src/adapter/test_intake_and_confinement.rs:236`: asserts `e.field("duration_micros").is_some()` on captured error outcome events.

## Planning-Document and Research-Area Edits Required

- **`docs/planning/dependency-map/process-and-custody-adapters.md`:** None required (`adapter-filesystem-os/adapter` already carries `[telemetry-capture](#import-telemetry-capture) (`test-support`)` on lines 22 and 61; `settings` and `declaration` do not take `telemetry-capture` edges).
- **`docs/research`:** None required.

## Package Build-Manifest and Package-Root Updates Required

- **`packages/adapter-filesystem-os/Cargo.toml`, `fuzz/Cargo.toml`, and `src/lib.rs`:** None required.

## Module-Documentation Updates for Built Folder (`packages/adapter-filesystem-os/src/adapter/mod.rs`)

1. **Dependencies cross-reference (line 25):**
   - Replace `//! - \`telemetry_capture::capture\` (\`#[cfg(test)]\` via \`telemetry-capture\` \`[dev-dependencies]\` with \`features = ["test-support"]\`)` with:
     `#![cfg_attr(test, doc = "- [`telemetry_capture::capture`]")]`
2. **Instrumentation specification (line 53):**
   - Remove the `"write-only monotonic duration_micros: u64"` obligation from `src/adapter/mod.rs:53` and state explicitly that `IFilesystemPort::invoke` emits secret-free outcome events carrying `FilesystemDisposition::name` and canonical cause/refusal/form-descriptor spellings with **zero** adapter-measured durations or timers (`Instant::now()`, `.elapsed()`, or `duration_micros` fields — the collector timestamps span and event starts).
3. **Versioned `Requirements:` tags (lines 28–29):**
   - `SI-05@v2`
   - `PR-04@v2`
4. **Versioned `BRANCH-INVOKE-*` contract tags (all 15 `IFilesystemPort::invoke` branches whose outcome-event instrumentation drops `duration_micros` / `Instant`):**
   - `BRANCH-INVOKE-READ-ONLY-RESUME-OR-EXECUTION-CONTEXT-REFUSED@v2`
   - `BRANCH-INVOKE-SLOT-OR-STAGE-ACCEPTANCE-REFUSED@v2`
   - `BRANCH-INVOKE-RECEIPT-DECODE-BOUND-OR-CROSS-SLOT-REFUSED@v2`
   - `BRANCH-INVOKE-SYMLINK-ESCAPE-OR-PERMISSION-POSTURE-REFUSED@v2`
   - `BRANCH-INVOKE-DEADLINE-OR-BLOCKING-TASK-FAILURE@v2`
   - `BRANCH-INVOKE-ENSURE-SCOPED-DIRECTORY@v2`
   - `BRANCH-INVOKE-READ-COMMITTED-ENTRY-ABSENT-OR-DIRECTORY@v2`
   - `BRANCH-INVOKE-READ-COMMITTED-ENTRY-REGULAR-FILE-AND-INTEGRITY@v2`
   - `BRANCH-INVOKE-ATOMIC-WRITE-FRESH-CONFLICT-OR-IDEMPOTENT-MATCH@v2`
   - `BRANCH-INVOKE-ATOMIC-WRITE-FRESH-STAGED-AND-RENAMED@v2`
   - `BRANCH-INVOKE-ATOMIC-WRITE-RESUME-BY-KEY-PROMOTE-OR-CONVERGE@v2`
   - `BRANCH-INVOKE-ATOMIC-WRITE-IO-OR-CROSS-VOLUME-FAILURE@v2`
   - `BRANCH-INVOKE-FINALIZE-PROVISIONAL-WRITE@v2`
   - `BRANCH-INVOKE-COMPENSATE-PROVISIONAL-WRITE@v2`
   - `BRANCH-INVOKE-REMOVE-SCOPED-ENTRY@v2`
   (Non-invoke branches `BRANCH-ADAPTER-TRY-NEW-*`, `BRANCH-CLOSED-SET-ORDER`, `BRANCH-CONTRACT-*`, and `BRANCH-TEST-SUPPORT-ADAPTER-BUILDERS` perform no `invoke` telemetry and remain unversioned.)
5. **Follow-on `revise` obligations (`packages/adapter-filesystem-os/src/adapter`):**
   - Remove `std::time::Instant`, `elapsed_micros_u64`, `let started = Instant::now();`, and all `elapsed_micros_u64(started)` arguments from `src/adapter/invoke.rs` (lines 4, 142–144, 152, 182, 350, 380, 416, 445, 469, 490, 498).
   - Remove `duration_micros: u64` parameters and `duration_micros = duration_micros` fields from `emit_ok_outcome_event` and `emit_err_outcome_event` in `src/adapter/telemetry_and_errors.rs` (lines 184, 188, 195, 199).
   - Replace the `e.field("duration_micros").is_some()` assertion in `src/adapter/test_intake_and_confinement.rs:236` with an assertion that outcome events carry `outcome`, `disposition`, `cause_kind`, `refusal_kind`, and **omit** `duration_micros`, and update affected `Covers:` headers in `src/adapter/test_*.rs` to `SI-05@v2`, `PR-04@v2`, and the 15 `BRANCH-INVOKE-*@v2` tags.

## Reach and Coupled Revision Set

- **Affected built folder:** `packages/adapter-filesystem-os/src/adapter`.
- **Unchanged sibling folders (zero edits, zero re-validation triggered):** `packages/adapter-filesystem-os/src/settings`, `packages/adapter-filesystem-os/src/declaration`, `packages/adapter-filesystem-os/src/error` (none cross-reference `crate::adapter`).
- **Downstream workspace folders:** Zero downstream workspace packages on disk depend on or cross-reference `adapter-filesystem-os`.
- **Coupled revision set:** None (zero local `tracing::Subscriber`, zero public type or signature changes; add no `Coupled:` line).
