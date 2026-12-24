# Remove the observed-cancellation classification from the clock family and the OS clock adapter

- **Kind:** `correction`
- **Status:** `released`
- **Source:** the `correction` run of 2026-12-24 whose proposal follows, raised from the validate runs of `packages/adapter-clock-os/src/adapter` (`e4320c67`) and the fix run of `packages/clock-port/src/port`
- **Created by:** `correction`
- **Target role:** `correction`
- **Target selection:** `packages/clock-port/src/port`, `packages/clock-port/src/error`, `packages/clock-port/src/port_substitute`, `packages/adapter-clock-os/src/declaration`, `packages/adapter-clock-os/src/error`
- **Blocks:** the same five folders

## Discovery finding (verified on disk)

- Cancelling an `IClockPort::invoke` call means dropping its `ClockCallFuture`. A dropped future returns nothing, so no member can classify the cancellation.
- `ClockPortParams` and `ClockPortPayload` carry no cancellation token or other cancel signal.
- `docs/agents/standards/families/bounded-calls.md` ("Cancel safety"), NF-R12 and `technical-approach.md` require only that a cancelled call leave no effect and no custody, and that inner calls be cancelled with it. None asks for a disposition.
- The OS adapter states the drop behaviour in `BRANCH-OS-CLOCK-INVOKE-OPERATION-CANCELLED@v2` ("returns no value"). Its backend constructs `TimerUnavailable`, `CallDeadlineExceeded`, `WallClockBeforeUnixEpoch` and `ReadingOutOfRange`, and nothing for cancellation.

**Instances, all wrong:**

1. `clock-port/port`: `mod.rs` line 27 requires every member to classify "pre-completion cancellation".
2. `clock-port/error`: `mod.rs` line 8 and the comment at `interface.rs` line 43.
3. `clock-port/port_substitute`: the `WaitCancelled` fault and the runner's branch text (details below).
4. `adapter-clock-os/declaration`: `mod.rs` line 7 and the comment at `interface.rs` line 28.
5. `adapter-clock-os/error`: `OsClockFailureKind::OperationCancelled` and `OsClockErrorDetail::OperationCancelled` describe a cancelled invocation that returns an error. No code outside this folder constructs or matches either one, including its sibling adapter.

**`WaitCancelled` is removed, not renamed.** It claims to simulate something no member can return.

- A dropped Tokio sleep returns nothing, and `sleep_until` has no cancelled result.
- An operating-system timer that fails or is interrupted underneath a member is a clock or timer fault. `SourceUnavailable` ("clock/timer unavailability") already simulates that.
- `WaitCancelled` behaves exactly like `SourceUnavailable` and `DeadlineElapsed` except for its spelling.
- No package outside `clock-port` names it. The external users of `ClockSubstituteFault` (`adapter-at-rest-cipher-aes-gcm`, `adapter-idempotency-store-redb`, `adapter-operator-escalation-ipc`, `chain-port/quorum_view`) use only `SourceUnavailable`.
- No external code reads either `ALL` array.
- The port-contract runner code never probes cancellation. It only checks `PreEffectFailure` on the fault port it is given.

**Right as they stand:** every "cancel-safe" statement; `adapter-clock-os/adapter` (line 21 and `...CANCELLED@v2`); the "cancellation bounds" text in `adapter-clock-os/settings`; `clock-port/call` and `clock-port/declaration`.

## Planning-document, research, manifest and package-root edits

None. The dependency-map and technical-requirement rows say only "cancel-safe".

## Module-documentation updates

Line numbers are for the files at `e4320c67`.

### 1. `packages/clock-port/src/port/mod.rs`

Line 27, replace

```
classifying an elapsed operational deadline, pre-completion cancellation, or OS clock/timer fault as `Err(ClockError)` with `ClockDisposition::PreEffectFailure` and `ClockErrorCause::from_member_error` (leaving zero irreversible effect and zero store custody, and never emitting `SettledPostEffectFailure` or `AmbiguousInFlightFailure`);
```

with

```
classifying an elapsed operational deadline or OS clock/timer fault as `Err(ClockError)` with `ClockDisposition::PreEffectFailure` and `ClockErrorCause::from_member_error` (leaving zero irreversible effect and zero store custody, and never emitting `SettledPostEffectFailure` or `AmbiguousInFlightFailure`), while a caller that drops the pending `ClockCallFuture` cancels the call, which returns no value and leaves zero irreversible effect and zero store custody;
```

### 2. `packages/clock-port/src/error/mod.rs`

Line 8, replace `and deadline, cancellation, or operating-system clock faults as` with `and deadline or operating-system clock faults as`.

### 3. `packages/clock-port/src/port_substitute/mod.rs`

- **Line 13:** delete the whole `WaitCancelled` (`"wait_cancelled"`) bullet.
- **Line 15:** replace ``mapping `SourceUnavailable`, `DeadlineElapsed`, and `WaitCancelled` to`` with ``mapping `SourceUnavailable` and `DeadlineElapsed` to``.
- **Line 17:** replace `yielding five distinct canonical spellings across the five state values` with `yielding four distinct canonical spellings across the four state values`.
- **Line 31:** replace `` `SourceUnavailable`, `DeadlineElapsed`, or `WaitCancelled` fault rejected`` with `` `SourceUnavailable` or `DeadlineElapsed` fault rejected``.
- **Line 85:**
  - Replace `` `BRANCH-SUBSTITUTE-FAULT-SPELLING` `` with `` `BRANCH-SUBSTITUTE-FAULT-SPELLING@v2` ``.
  - Replace ``(`SourceUnavailable`, `DeadlineElapsed`, `WaitCancelled`, or `ReadingCorrupted`)`` with ``(`SourceUnavailable`, `DeadlineElapsed`, or `ReadingCorrupted`)``.
  - Replace `` `"source_unavailable"`, `"deadline_elapsed"`, `"wait_cancelled"`, or `"reading_corrupted"` `` with `` `"source_unavailable"`, `"deadline_elapsed"`, or `"reading_corrupted"` ``.
- **Line 88:**
  - Replace `` `BRANCH-SUBSTITUTE-FAULT-PRE-EFFECT-DISPOSITION` `` with `` `BRANCH-SUBSTITUTE-FAULT-PRE-EFFECT-DISPOSITION@v2` ``.
  - Replace `` `self` is `SourceUnavailable`, `DeadlineElapsed`, or `WaitCancelled`.`` with `` `self` is `SourceUnavailable` or `DeadlineElapsed`.``
  - Replace `classifies outer-edge OS clock/timer unavailability, elapsed operational deadline, and pre-completion cancellation as` with `classifies outer-edge OS clock/timer unavailability and elapsed operational deadline as`.
- **Line 93:**
  - Replace `` `BRANCH-SUBSTITUTE-SERVICE-STATE-FAULT-LATCH` `` with `` `BRANCH-SUBSTITUTE-SERVICE-STATE-FAULT-LATCH@v2` ``.
  - Replace `` `"deadline_elapsed"`, `"wait_cancelled"`, or `"reading_corrupted"` `` with `` `"deadline_elapsed"`, or `"reading_corrupted"` ``.
- **Line 159:**
  - Replace `` `BRANCH-SUBSTITUTE-INVOKE-PRE-EFFECT-FAULT` `` with `` `BRANCH-SUBSTITUTE-INVOKE-PRE-EFFECT-FAULT@v2` ``.
  - Replace `` `ClockSubstituteFault::SourceUnavailable`, `ClockSubstituteFault::DeadlineElapsed`, or `ClockSubstituteFault::WaitCancelled` `` with `` `ClockSubstituteFault::SourceUnavailable` or `ClockSubstituteFault::DeadlineElapsed` ``.
- **Line 233:** replace `` `BRANCH-PORT-CONTRACT-OUTER-EDGE-FAULT-MISCLASSIFIED` `` with `` `BRANCH-PORT-CONTRACT-OUTER-EDGE-FAULT-MISCLASSIFIED@v2` ``.
- **Line 234:** replace `process-boundary unavailability, deadline expiry, or pre-completion cancellation as` with `process-boundary unavailability or deadline expiry as`.

### 4. `packages/adapter-clock-os/src/declaration/mod.rs`

Line 7, replace `operational call-deadline expiry, cancellation, or receipt-decode value refusals` with `operational call-deadline expiry, or receipt-decode value refusals`.

### 5. `packages/adapter-clock-os/src/error/mod.rs`

- **Line 7:**
  - Delete `` `OperationCancelled` (`"operation_cancelled"`), ``.
  - Replace `` `ALL: [Self; 8]` `` with `` `ALL: [Self; 7]` ``.
  - Replace `` `CallDeadlineExceeded`, `OperationCancelled`, `WallClockBeforeUnixEpoch` `` with `` `CallDeadlineExceeded`, `WallClockBeforeUnixEpoch` ``.
- **Line 8:** replace `(operational deadline expiry, cancellation, or confined OS clock/timer fault)` with `(operational deadline expiry or confined OS clock/timer fault)`.
- **Line 14:** delete the whole `OperationCancelled { operation: ClockOperationKind }` bullet.
- **Line 47:**
  - Replace `` `BRANCH-OS-CLOCK-FAILURE-KIND-SPELLING` `` with `` `BRANCH-OS-CLOCK-FAILURE-KIND-SPELLING@v2` ``.
  - Delete `` `OperationCancelled`, ``.
- **Line 48:** delete `` `"operation_cancelled"`, ``.
- **Line 55:**
  - Replace `` `BRANCH-OS-CLOCK-FAILURE-KIND-PRE-EFFECT` `` with `` `BRANCH-OS-CLOCK-FAILURE-KIND-PRE-EFFECT@v2` ``.
  - Delete `` `OperationCancelled`, ``.
- **Line 56:** replace `operational call-deadline expiry, cancellation, and confined OS clock/timer faults` with `operational call-deadline expiry and confined OS clock/timer faults`.
- **Line 60:** replace `` `BRANCH-OS-CLOCK-ERROR-DETAIL-KIND` `` with `` `BRANCH-OS-CLOCK-ERROR-DETAIL-KIND@v2` ``.
- **Line 61:** delete `` `OperationCancelled { .. }`, ``.
- **Line 95:**
  - Replace `` `BRANCH-OS-CLOCK-ERROR-OPERATION-SOME` `` with `` `BRANCH-OS-CLOCK-ERROR-OPERATION-SOME@v2` ``.
  - Delete `` `OperationCancelled`, ``.

## Tags

The nine `@v2` bumps above are each on a branch whose closed set or rejected failure classes shrink. The bump is what makes the walk require the `Covers:` headers and assertions to follow.

- **`...OUTER-EDGE-FAULT-MISCLASSIFIED@v2`:** the runner code and its assertions don't change. It is bumped because the stated obligation on a member narrows.
- **Not bumped:** `XA-06` and `XA-10` (the requirements don't change); `BRANCH-SUBSTITUTE-ERROR-DISPLAY`, `BRANCH-OS-CLOCK-ERROR-DISPLAY`, `...SOURCE-NONE` and `BRANCH-CLOSED-SET-ORDER` (their text names no removed variant).
- **`clock-port/port` and `clock-port/error`:** they have no branch contract that mentions cancellation, so no tag changes there.

## Edits the `validate` runs make

`clock-port/error` and `adapter-clock-os/declaration` gain no new or `@vN` tag, so no `revise` run is dispatched for them. Each folder's `validate` run in this unit applies its comment edit.

- **`packages/clock-port/src/error/interface.rs` line 43:** replace `/// Elapsed operational deadline, pre-completion cancellation, or OS clock/timer fault before any irreversible effect.` with `/// Elapsed operational deadline or OS clock/timer fault before any irreversible effect.`
- **`packages/adapter-clock-os/src/declaration/interface.rs` line 28:** replace `operational call-deadline expiry, cancellation, or receipt-decode value refusals` with `operational call-deadline expiry, or receipt-decode value refusals`.

## What the later `revise` runs change

`clock-port/port` has no source change and is `validate` only.

### `clock-port/port_substitute`

**Code:**

- `interface.rs` lines 79-80: delete the `WaitCancelled` variant and its comment.
- `mod.rs` line 327: `all four closed` to `all three closed`.
- `mod.rs` line 328: `[Self; 4]` to `[Self; 3]`; delete line 331.
- `mod.rs` lines 341 and 350: remove the variant from the `name` and `disposition` matches.
- `mod.rs` line 359: `all five closed` to `all four closed`.
- `mod.rs` line 360: `[Self; 5]` to `[Self; 4]`; delete line 364.
- `substitute_invoke.rs` line 363: remove the match arm alternative.

**Tests in `test.rs`:**

- Line 42: `all four ClockSubstituteFault variants, all five ClockSubstituteServiceState values` to `all three ClockSubstituteFault variants, all four ClockSubstituteServiceState values`.
- Line 44: `all five service-state spellings` to `all four service-state spellings`, and `the four fault names` to `the three fault names`.
- Lines 54, 60, 70, 76, 89, 97 and 108: remove the cancelled binding and its entry from each array (line 97 is one of the three `PreEffectFailure` entries).
- Line 112: `5_usize` to `4_usize`.
- Lines 218, 227, 428-430, 446, 476 and 514: use `DeadlineElapsed` in place of `WaitCancelled`.
- Line 545: `"wait_cancelled"` to `"deadline_elapsed"`.
- Line 548: `"WaitCancelled"` to `"DeadlineElapsed"`.

**Tests in `test_invoke.rs`** (the queue keeps two distinct faults, so its counts don't change):

- Line 219: `SourceUnavailable, DeadlineElapsed, and WaitCancelled faults` to `DeadlineElapsed and SourceUnavailable faults`.
- Line 220: `[DeadlineElapsed, WaitCancelled]` to `[DeadlineElapsed, SourceUnavailable]`.
- Line 222: `DeadlineElapsed then WaitCancelled` to `DeadlineElapsed then SourceUnavailable`.
- Lines 233 and 279: `WaitCancelled` to `SourceUnavailable`.

**`Covers:` headers for the bumped tags:** `interface.rs` line 35, `test.rs` line 40, `test_invoke.rs` line 218 and `test_port_contract_violations.rs` line 261.

### `adapter-clock-os/error`

**Code:**

- `interface.rs`: delete both `OperationCancelled` variants and their comments (lines 92-93 and 156-160).
- `mod.rs` line 202: `all eight closed` to `all seven closed`.
- `mod.rs` line 203: `[Self; 8]` to `[Self; 7]`.
- `mod.rs` lines 208, 222, 237, 254, 324, 411-415 and 444: remove the variant from `ALL` and from the `name`, `disposition`, `kind`, `operation`, `Display` and `source` matches.

**Tests in `test.rs`:**

- Lines 61, 62, 64, 192 and 194: `eight` to `seven`.
- Lines 66 and 154, and lines 196 and 272: `all_eight_variants` to `all_seven_variants` in the two test names and their closing comments.
- Lines 146 and 271: `8` to `7`.
- Lines 93-98, 140 and 230-236: remove the two rows and the array entry.

**Tests in `test_accessors_and_conversions.rs`:**

- Line 160: `all eight` to `all seven`.
- Lines 78-85 and 225-231: remove the two rows.

**Tests in `test_diagnostics_and_traits.rs`:**

- Line 232: `all eight` to `all seven`.
- Lines 344, 345 and 347: `all seven local` to `all six local`.
- Lines 284-293 and 393-401: remove the two rows.

**`Covers:` headers and row case names for the four bumped branches:** including `interface.rs` lines 49, 107 and 213, `test.rs` lines 60 and 190, and `test_accessors_and_conversions.rs` line 158.

### Other packages

No change. The clock fuzz targets use neither the substitute nor the OS error.

## Reach and coupled revision set

- **Affected built folders:** the five named above.
- **Coupled revision set:** none, so add no `Coupled:` line. No folder uses a removed variant from another folder, so each can be revised and committed alone.
