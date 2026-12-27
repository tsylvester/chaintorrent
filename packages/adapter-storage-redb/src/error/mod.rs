//! Uniquely owned thread-safe `RedbStorageError`, move-only `StorageUnconsumedInputs` recovery envelope, and `StorageError` lifting contract confining `redb` vendor handles locally while preserving inner `FilesystemError`, `FilesystemDeclarationError`, `StorageDeclarationError`, and `RedbStorageDeclarationError` causes unchanged over [`crate::declaration`], [`filesystem_port::declaration`], [`filesystem_port::error`], [`storage_port::declaration`], and [`storage_port::error`].
//!
//! This adapter error folder sits directly above [`crate::declaration`] inside `adapter-storage-redb` with zero `redb` vendor types or runtime handles exposed on its public surface and zero `Arc` or `Rc` reference sharing.
//! It owns the member error surface for `StorageIdentifier::Redb` (`XA-03@v2`, `XA-04@v4`), mapping local `redb` engine, deadline, scope, table-invariant, and checkpoint failures onto closed application-owned identifiers while preserving inner declaration and `FilesystemError` causes intact and lifting every failure into concrete-independent [`storage_port::error`] `StorageError` values with by-move `StorageUnconsumedInputs` recovery on pre-custody dispositions.
//!
//! Requirements:
//! - `XA-03@v2`
//! - `XA-04@v4`
//!
//! Architectural surface and owned types (with zero shared word prefix or suffix across any closed enum's variants, zero production `Default` implementations, and zero `redb` vendor types on the public surface):
//! - Closed failure-classification identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`), each exposing `ALL` in strictly ascending `Ord` order and total lowercase snake-case `const fn name(self) -> &'static str`, omitting wire codes because member errors are strictly in-memory failure values that are never persisted in durable outcome records (`XA-03@v2`):
//!   - `RedbEngineFailureStage` (`ALL: [Self; 6]`; `DatabaseOpen` `"database_open"`, `TransactionBegin` `"transaction_begin"`, `TableAccess` `"table_access"`, `CommitSync` `"commit_sync"`, `SavepointRestore` `"savepoint_restore"`, `Compaction` `"compaction"`).
//!   - `RedbEngineFailureKind` (`ALL: [Self; 7]`; `IoFailure` `"io_failure"`, `CorruptedStore` `"corrupted_store"`, `LockContention` `"lock_contention"`, `SchemaMismatch` `"schema_mismatch"`, `PreviousTransactionUncommitted` `"previous_transaction_uncommitted"`, `OutOfSpace` `"out_of_space"`, `UpgradeRequired` `"upgrade_required"`).
//!   - `RedbCommitPhase` (`ALL: [Self; 3]`; `PreDurableWrite` `"pre_durable_write"`, `InFlightCommit` `"in_flight_commit"`, `PostSettlement` `"post_settlement"`), exposing `const fn into_disposition(self) -> StorageDisposition` mapping `PreDurableWrite` to `PreEffectFailure`, `InFlightCommit` to `AmbiguousInFlightFailure`, and `PostSettlement` to `SettledPostEffectFailure`.
//!   - `RedbTableInvariantViolation` (`ALL: [Self; 6]`; `KeyEncodingMalformed` `"key_encoding_malformed"`, `ValueEncodingMalformed` `"value_encoding_malformed"`, `CompareAndSwapConflict` `"compare_and_swap_conflict"`, `BudgetDomainViolation` `"budget_domain_violation"`, `ObligatedHoldingEvictionRefused` `"obligated_holding_eviction_refused"`, `PersistedErrorForbidden` `"persisted_error_forbidden"`).
//! - Uniquely owned secret-free thread-safe adapter member error `RedbStorageError` (`!Clone`, `!Copy`, `Debug`, `Display`, `PartialEq`, `Eq`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc` handles, zero raw secret bytes, zero `redb` vendor types):
//!   - Upstream declaration error variants (carrying each upstream error unchanged inside a uniquely owned `Box<...>`):
//!     - `Declaration(Box<RedbStorageDeclarationError>)` from [`crate::declaration`];
//!     - `StorageDeclaration(Box<StorageDeclarationError>)` from [`storage_port::declaration`];
//!     - `FilesystemDeclaration(Box<FilesystemDeclarationError>)` from [`filesystem_port::declaration`].
//!   - Inner family collaborator error variant (preserving the declared `ScopedFilesystem` inner family error unchanged inside a uniquely owned `Box<...>`):
//!     - `Filesystem(Box<FilesystemError>)` from [`filesystem_port::error`].
//!   - Adapter-originated refusal and vendor-confined engine variants (typed strictly through closed identifiers from [`storage_port::declaration`] and this folder, confining all `redb` vendor error handles locally with zero vendor type or prose leakage):
//!     - `StoreRootOutOfScope { store_root: StorageRootIdentifier }` (holder-scoped least-authority refusal when an operation targets a store root outside the admitted `RedbStorageDeclaration` scope);
//!     - `TableInvariant { table_id: StorageTableId, violation: RedbTableInvariantViolation }` (table key/value framing corruption, compare-and-swap conflict, `PlaintextCas` vs `CiphertextStore` budget breach, obligated holding eviction refusal, or attempted error persistence under `XA-03@v2`);
//!     - `CheckpointPrecondition { store_root: StorageRootIdentifier, operation_kind: StorageCheckpointOperationKind }` (checkpoint verification mismatch, absent checkpoint target, or schema migration precondition refusal prior to mutation);
//!     - `CallDeadlineExceeded { store_root: StorageRootIdentifier, phase: RedbCommitPhase, deadline_millis: u64 }` (operational call deadline exceeded during pre-write setup, in-flight commit sync, or post-settlement completion);
//!     - `Engine { store_root: StorageRootIdentifier, stage: RedbEngineFailureStage, kind: RedbEngineFailureKind, phase: RedbCommitPhase }` (vendor-confined `redb` database, transaction, table, commit, savepoint, or compaction failure translated into closed stage, kind, and commit-phase identifiers).
//!   - Rationales:
//!     - Boxing each carried upstream error inside uniquely owned `Box<...>` keeps every enum variant balanced and `RedbStorageError` compact under `-D clippy::large_enum_variant` and `-D clippy::result_large_err` with zero `Arc`/`Rc` sharing while surfacing every inner error intact via `std::error::Error::source` and typed reference accessors.
//!     - Translating `redb` vendor errors into closed `RedbEngineFailureStage`, `RedbEngineFailureKind`, and `RedbCommitPhase` fields confines `redb` handles strictly inside `adapter-storage-redb` so no vendor error type, file descriptor, or OS path string escapes across `StorageError` or `std::error::Error::source`.
//!     - Unconditional outer `PartialEq` and `Eq` delegates directly to `PartialEq::eq` on `RedbStorageDeclarationError`, `StorageDeclarationError`, `FilesystemDeclarationError`, `FilesystemError` (whose own outer `PartialEq`/`Eq` matches opaque member sources at the boundary without reading secret bytes), and every closed adapter-originated field, keeping equality total across both production and `test-support` builds.
//!     - Mirroring `FilesystemDisposition` 1-to-1 onto `StorageDisposition` and projecting `RedbCommitPhase` onto `PreEffectFailure`, `AmbiguousInFlightFailure`, or `SettledPostEffectFailure` preserves exact pre-custody versus post-custody finality semantics for `adapter-storage-redb`'s ACID resumable contract (`XA-04@v4`).
//!   - Exposes `disposition(&self) -> StorageDisposition`, non-consuming typed inner-error accessors (`declaration_error(&self) -> Option<&RedbStorageDeclarationError>`, `storage_declaration_error(&self) -> Option<&StorageDeclarationError>`, `filesystem_declaration_error(&self) -> Option<&FilesystemDeclarationError>`, and `filesystem_error(&self) -> Option<&FilesystemError>`), `std::error::Error::source(&self) -> OptionalStdErrorSource<'_>` (from [`storage_port::error`]), and secret-free `std::fmt::Display`.
//! - Move-only single-use recovery envelope `RedbStorageFailure` (`!Clone`, `!Copy`, `Debug`, `Display`, `PartialEq`, `Eq`, `Send + Sync + 'static`, zero `Arc`/`Rc` handles, zero raw secret bytes, private `error: RedbStorageError` and private `unconsumed_inputs: StorageUnconsumedInputs` from [`storage_port::error`]):
//!   - Enforces by construction that `self.unconsumed_inputs.is_empty() || self.error.disposition().admits_unconsumed_single_use_recovery()` so post-custody failures (`SettledPostEffectFailure`, `AmbiguousInFlightFailure`) never carry unconsumed single-use inputs while pre-custody failures (`ValueRefusal`, `PreEffectFailure`) preserve `0..=MAX_UNCONSUMED_SINGLE_USE_INPUTS` inputs intact by move.
//!   - Parameter, parts, and recovery-preserving construction-error types (all move-only `!Clone`, `!Copy`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`, with unconditional outer `PartialEq`/`Eq` delegating to `RedbStorageError::eq` and `StorageUnconsumedInputs::eq` and descriptor-only diagnostics):
//!     - `RedbStorageFailureParams { pub error: RedbStorageError, pub unconsumed_inputs: StorageUnconsumedInputs }`;
//!     - `RedbStorageFailureParts { pub error: RedbStorageError, pub unconsumed_inputs: StorageUnconsumedInputs }`;
//!     - `RedbStorageFailureConstructionError` (`Display`, `std::error::Error`): raised when `RedbStorageFailure::try_new` receives non-empty `unconsumed_inputs` paired with a post-custody `RedbStorageError`, keeping private `disposition: StorageDisposition`, `error: RedbStorageError`, and `unconsumed_inputs: StorageUnconsumedInputs` intact with `disposition(&self) -> StorageDisposition`, `error(&self) -> &RedbStorageError`, `unconsumed_inputs(&self) -> &StorageUnconsumedInputs`, `into_parts(self) -> RedbStorageFailureParts`, `into_unconsumed_inputs(self) -> StorageUnconsumedInputs`, and `std::error::Error::source(&self) -> OptionalStdErrorSource<'_>` returning `Some(&self.error)`;
//!     - `RedbStorageFailureTryNewReturn = Result<RedbStorageFailure, RedbStorageFailureConstructionError>`.
//!   - Constructors: `RedbStorageFailure::try_new(params: RedbStorageFailureParams) -> RedbStorageFailureTryNewReturn` and infallible `RedbStorageFailure::without_unconsumed_inputs(error: RedbStorageError) -> Self`.
//!   - Non-consuming inspection: `error(&self) -> &RedbStorageError`, `disposition(&self) -> StorageDisposition`, `has_unconsumed_inputs(&self) -> bool`, and `unconsumed_inputs(&self) -> &StorageUnconsumedInputs`.
//!   - Consuming by-move recovery and family lifting: `into_unconsumed_inputs(self) -> StorageUnconsumedInputs`, `into_parts(self) -> RedbStorageFailureParts`, and `into_storage_error(self, context: Option<StorageFailureContext>) -> StorageError`.
//! - Primary standalone four-slot lifting function and named aliases:
//!   - `LiftRedbStorageErrorDeps {}` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): fieldless dependency struct.
//!     - Rationale: preserves the four-slot standalone signature while holding zero collaborator handles because lifting a member failure and its unconsumed single-use inputs into `StorageError` performs no I/O and invokes no runtime family port.
//!   - `LiftRedbStorageErrorParams { pub context: Option<StorageFailureContext> }` (`Clone`, `Debug`, `PartialEq`, `Eq`) over [`storage_port::error`].
//!     - Rationale: `StorageError` attributes `member_id: StorageIdentifier::Redb` solely on `StorageErrorCause::MemberSource` while `StorageFailureContext` omits `member_id`, preventing duplicate or conflicting member attribution.
//!   - `LiftRedbStorageErrorPayload { pub failure: RedbStorageFailure }` (`!Clone`, `!Copy`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`).
//!   - `LiftRedbStorageErrorReturn = StorageError`.
//!     - Rationale: lifting is total because `RedbStorageFailure` enforces pre-custody recovery eligibility at construction, allowing `adapter` to lift any member failure into `StorageError` without fallible error-of-error recursion or workspace-denied `unwrap`/`expect`.
//!   - `LiftRedbStorageErrorFn = fn(&LiftRedbStorageErrorDeps, LiftRedbStorageErrorParams, LiftRedbStorageErrorPayload) -> LiftRedbStorageErrorReturn`.
//!   - `lift_redb_storage_error(deps: &LiftRedbStorageErrorDeps, params: LiftRedbStorageErrorParams, payload: LiftRedbStorageErrorPayload) -> LiftRedbStorageErrorReturn`: delegates directly to `payload.failure.into_storage_error(params.context)`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Standard `<Type>Overrides` (`Default`) and `build_<type>` builders for `LiftRedbStorageErrorDeps`, `LiftRedbStorageErrorParams`, `LiftRedbStorageErrorPayload`, `RedbStorageFailureParams`, `RedbStorageFailureParts`, `RedbStorageFailure`, and `RedbStorageFailureConstructionError`, plus `mock_lift_redb_storage_error` matching `LiftRedbStorageErrorFn`.
//!
//! Branches (`RedbEngineFailureStage`, `RedbEngineFailureKind`, `RedbCommitPhase`, `RedbTableInvariantViolation`, and `LiftRedbStorageErrorDeps` canonical `Ord`, `ALL`, `name`, and `Display`):
//! - `BRANCH-CLOSED-SET-ORDER`:
//!   Condition: `RedbEngineFailureStage::ALL`, `RedbEngineFailureKind::ALL`, `RedbCommitPhase::ALL`, and `RedbTableInvariantViolation::ALL` are inspected across adjacent pairs and `BTreeSet` insertion, and `LiftRedbStorageErrorDeps` values are compared via `PartialOrd` / `Ord`.
//!   Decision: derived total `Ord` ranks every parameterless closed set strictly in ascending `ALL` declaration order without hash iteration (`XA-03@v2`).
//!   Dependency: `Ord::cmp`.
//!   Outcome: `ALL` and `BTreeSet` iteration match in strictly ascending order and return deterministic `std::cmp::Ordering`.
//! - `BRANCH-CLASSIFICATION-SPELLING-AND-DISPLAY`:
//!   Condition: any closed variant of `RedbEngineFailureStage`, `RedbEngineFailureKind`, `RedbCommitPhase`, or `RedbTableInvariantViolation` is queried via `name(self)` or formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct canonical lowercase snake-case `&'static str` spelling, and `Display::fmt` writes `self.name()` directly (`XA-03@v2`, `XA-04@v4`).
//!   Dependency: `std::fmt::Formatter::write_str`.
//!   Outcome: returns the variant's distinct static `&'static str` spelling or writes it returning `std::fmt::Result`.
//!
//! Branches (`RedbCommitPhase::into_disposition` and `RedbStorageError::disposition`):
//! - `BRANCH-DISPOSITION-VALUE-REFUSAL-DECLARATION-AND-INVARIANT`:
//!   Condition: `self` is `Declaration`, `StorageDeclaration`, `FilesystemDeclaration`, `StoreRootOutOfScope`, `TableInvariant`, or `CheckpointPrecondition`.
//!   Decision: exhaustive `match` classifies static declaration refusals, holder-scoped store-root refusals, table-invariant refusals, and pre-mutation checkpoint precondition refusals as zero-effect `StorageDisposition::ValueRefusal` (`XA-03@v2`, `XA-04@v4`).
//!   Dependency: none.
//!   Outcome: returns `StorageDisposition::ValueRefusal`.
//! - `BRANCH-DISPOSITION-INNER-FILESYSTEM-MIRROR`:
//!   Condition: `self` is `Filesystem(err)` carrying an inner `FilesystemError` from [`filesystem_port::error`].
//!   Decision: exhaustive `match` reads `err.disposition()` and mirrors `FilesystemDisposition::{ValueRefusal, PreEffectFailure, SettledPostEffectFailure, AmbiguousInFlightFailure}` 1-to-1 onto `StorageDisposition::{ValueRefusal, PreEffectFailure, SettledPostEffectFailure, AmbiguousInFlightFailure}` while keeping `err` unchanged (`XA-04@v4`).
//!   Dependency: `FilesystemError::disposition` from [`filesystem_port::error`].
//!   Outcome: returns the exact matching `StorageDisposition`.
//! - `BRANCH-DISPOSITION-COMMIT-PHASE-MAPPING`:
//!   Condition: `RedbCommitPhase::into_disposition(self)` is called directly, or `RedbStorageError::disposition` inspects `CallDeadlineExceeded { phase, .. }` or `Engine { phase, .. }`.
//!   Decision: exhaustive `match` maps `RedbCommitPhase::PreDurableWrite` onto `StorageDisposition::PreEffectFailure`, `RedbCommitPhase::InFlightCommit` onto `StorageDisposition::AmbiguousInFlightFailure`, and `RedbCommitPhase::PostSettlement` onto `StorageDisposition::SettledPostEffectFailure` (`XA-03@v2`, `XA-04@v4`).
//!   Dependency: `RedbCommitPhase::into_disposition`.
//!   Outcome: returns the matching `StorageDisposition`.
//!
//! Branches (`RedbStorageError` typed inner-error accessors and `std::error::Error::source`):
//! - `BRANCH-INNER-ERROR-ACCESSORS-AND-SOURCE-UPSTREAM`:
//!   Condition: `self` is `Declaration(inner)`, `StorageDeclaration(inner)`, `FilesystemDeclaration(inner)`, or `Filesystem(inner)` queried via its typed accessor or `std::error::Error::source`.
//!   Decision: exhaustive `match` borrows the uniquely owned inner error in place (`inner.as_ref()`) on its matching typed accessor and on `std::error::Error::source`, returning `None` on every non-matching typed accessor while preserving intact nested opaque-source downcasting across `FilesystemError` (`XA-04@v4`).
//!   Dependency: none.
//!   Outcome: matching typed accessor returns `Some(&InnerError)`, non-matching typed accessors return `None`, and `std::error::Error::source` returns `Some(inner)` downcasting by reference to the exact carried upstream error type.
//! - `BRANCH-INNER-ERROR-ACCESSORS-AND-SOURCE-ADAPTER-ORIGINATED`:
//!   Condition: `self` is `StoreRootOutOfScope`, `TableInvariant`, `CheckpointPrecondition`, `CallDeadlineExceeded`, or `Engine` queried via any typed upstream accessor or `std::error::Error::source`.
//!   Decision: exhaustive `match` reports no lower upstream error source so zero `redb` vendor handles escape via `std::error::Error::source` (`XA-03@v2`, `XA-04@v4`).
//!   Dependency: none.
//!   Outcome: every typed upstream accessor and `std::error::Error::source` return `None`.
//!
//! Branches (`RedbStorageError` `PartialEq`/`Eq`, `Display`, and `Debug`):
//! - `BRANCH-MEMBER-ERROR-EQUALITY`:
//!   Condition: two `RedbStorageError` values are compared via `PartialEq::eq`.
//!   Decision: derived or exhaustive pair comparison evaluates variant discriminant and carried fields unconditionally across production and `test-support` builds, delegating to `PartialEq::eq` on `RedbStorageDeclarationError`, `StorageDeclarationError`, `FilesystemDeclarationError`, `FilesystemError` (outer boundary equality without opaque-source or secret-byte comparison), and closed adapter-originated identifiers (`XA-04@v4`).
//!   Dependency: `PartialEq::eq` on carried upstream errors and closed identifiers.
//!   Outcome: returns `true` when variant and outer fields match, and `false` otherwise.
//! - `BRANCH-MEMBER-ERROR-DISPLAY-SECRET-FREE`:
//!   Condition: any of the nine `RedbStorageError` variants is formatted via `std::fmt::Display` or `std::fmt::Debug`.
//!   Decision: exhaustive `match` in `Display::fmt` prefixes `StorageIdentifier::Redb.name()` (`"redb"`) and renders only closed identifier spellings (`StorageRootIdentifier::name`, `StorageTableId::name`, `StorageCheckpointOperationKind::name`, `RedbEngineFailureStage::name`, `RedbEngineFailureKind::name`, `RedbCommitPhase::name`, `RedbTableInvariantViolation::name`), declared numeric `deadline_millis`, or upstream secret-free `Display` output without emitting database paths, raw secret bytes, or `redb` vendor prose (`XA-03@v2`, `XA-04@v4`).
//!   Dependency: `StorageIdentifier::name`, `StorageRootIdentifier::name`, `StorageTableId::name`, and `StorageCheckpointOperationKind::name` from [`storage_port::declaration`], inner error `Display` implementations, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.
//!
//! Branches (`RedbStorageFailure` construction, inspection, diagnostics, and by-move single-use recovery, plus `RedbStorageFailureConstructionError`):
//! - `BRANCH-FAILURE-TRY-NEW-PRE-CUSTODY-OR-EMPTY`:
//!   Condition: `RedbStorageFailure::try_new(params)` receives `params.unconsumed_inputs.is_empty()` for any `RedbStorageError` disposition, or receives non-empty `params.unconsumed_inputs` paired with a pre-custody `RedbStorageError` (`ValueRefusal` or `PreEffectFailure`).
//!   Decision: checks `params.unconsumed_inputs.is_empty() || params.error.disposition().admits_unconsumed_single_use_recovery()` and moves `params.error` and `params.unconsumed_inputs` into private `!Clone` custody without copying or reading wrapped secret bytes (`XA-03@v2`, `XA-04@v4`).
//!   Dependency: `RedbStorageError::disposition`, `StorageDisposition::admits_unconsumed_single_use_recovery` and `StorageUnconsumedInputs::is_empty` from [`storage_port::error`].
//!   Outcome: returns `Ok(RedbStorageFailure)`.
//! - `BRANCH-FAILURE-TRY-NEW-POST-CUSTODY-WITH-INPUTS-REFUSED`:
//!   Condition: `RedbStorageFailure::try_new(params)` receives non-empty `params.unconsumed_inputs` paired with a post-custody `RedbStorageError` (`SettledPostEffectFailure` or `AmbiguousInFlightFailure`).
//!   Decision: rejects the post-custody recovery pairing fail-closed and moves both `params.error` and `params.unconsumed_inputs` intact into `RedbStorageFailureConstructionError` so zero single-use inputs are dropped, surfacing `Some(&self.error)` from `std::error::Error::source` and supporting `disposition`, `error`, `unconsumed_inputs`, `into_parts`, and `into_unconsumed_inputs` (`XA-04@v4`).
//!   Dependency: `RedbStorageError::disposition`, `StorageDisposition::admits_unconsumed_single_use_recovery` and `StorageUnconsumedInputs::is_empty` from [`storage_port::error`].
//!   Outcome: returns `Err(RedbStorageFailureConstructionError)` preserving both `error` and `unconsumed_inputs` by move.
//! - `BRANCH-FAILURE-WITHOUT-UNCONSUMED-INPUTS`:
//!   Condition: `RedbStorageFailure::without_unconsumed_inputs(error)` is invoked for any `RedbStorageError` (pre-custody or post-custody).
//!   Decision: binds `StorageUnconsumedInputs::from_empty(EmptyStorageUnconsumedInputsParams)` beside `error` with zero runtime checks (`XA-04@v4`).
//!   Dependency: `StorageUnconsumedInputs::from_empty` from [`storage_port::error`].
//!   Outcome: returns `RedbStorageFailure` with `has_unconsumed_inputs() == false` and `unconsumed_inputs().is_empty() == true`.
//! - `BRANCH-FAILURE-INSPECT-DIAGNOSTICS-AND-BY-MOVE-RECOVERY`:
//!   Condition: `RedbStorageFailure`, `RedbStorageFailureParams`, `RedbStorageFailureParts`, or `RedbStorageFailureConstructionError` is inspected via `error`, `disposition`, `has_unconsumed_inputs`, `unconsumed_inputs`, `PartialEq`, `Debug`, or `Display`, or consumed via `into_unconsumed_inputs` or `into_parts`.
//!   Decision: borrows private state without cloning, delegates `PartialEq` to `RedbStorageError::eq` and `StorageUnconsumedInputs::eq`, formats secret-free descriptor-only `Debug` and `Display`, and moves `unconsumed_inputs` (and `error` on `into_parts`) out intact by value (`XA-03@v2`, `XA-04@v4`).
//!   Dependency: `RedbStorageError::disposition`, `StorageUnconsumedInputs::{is_empty, eq, fmt}` from [`storage_port::error`], and `std::fmt::Formatter`.
//!   Outcome: returns inspected metadata, equality boolean, secret-free diagnostic formatting, `StorageUnconsumedInputs`, or `RedbStorageFailureParts`.
//!
//! Branches (`lift_redb_storage_error` and `RedbStorageFailure::into_storage_error`):
//! - `BRANCH-LIFT-PRE-CUSTODY-MEMBER-WITH-RECOVERY`:
//!   Condition: `payload.failure.disposition().classify_custody()` yields `StorageCustodyDisposition::PreCustody(pre_disposition)` (`ValueRefusal` or `PreEffectFailure`, carrying `0..=MAX_UNCONSUMED_SINGLE_USE_INPUTS` unconsumed single-use inputs such as `SingleUseStorageCheckpointTicket`).
//!   Decision: boxes `self.error` unchanged as `BoxedStorageMemberError` and constructs `StorageError` via `StorageError::from_pre_custody_member(PreCustodyMemberStorageErrorParams { disposition: pre_disposition, member_id: StorageIdentifier::Redb, source, context: params.context, unconsumed_single_use_inputs: self.unconsumed_inputs })` with zero runtime checks (`XA-03@v2`, `XA-04@v4`).
//!   Dependency: `RedbStorageError::disposition`, `StorageDisposition::classify_custody`, and `StorageError::from_pre_custody_member` from [`storage_port::error`].
//!   Outcome: returns `StorageError` with `member_id() == Some(StorageIdentifier::Redb)`, `disposition()` matching `pre_disposition`, intact reference downcasting via `downcast_member_source::<RedbStorageError>()`, and moved `unconsumed_inputs` recoverable via `into_unconsumed_inputs()`.
//! - `BRANCH-LIFT-POST-CUSTODY-MEMBER-WITHOUT-RECOVERY`:
//!   Condition: `payload.failure.disposition().classify_custody()` yields `StorageCustodyDisposition::PostCustody(post_disposition)` (`SettledPostEffectFailure` or `AmbiguousInFlightFailure`, guaranteed empty `unconsumed_inputs` by `RedbStorageFailure`).
//!   Decision: boxes `self.error` unchanged as `BoxedStorageMemberError` and constructs `StorageError` via `StorageError::from_post_custody_member(PostCustodyMemberStorageErrorParams { disposition: post_disposition, member_id: StorageIdentifier::Redb, source, context: params.context })` with zero runtime checks (`XA-03@v2`, `XA-04@v4`).
//!   Dependency: `RedbStorageError::disposition`, `StorageDisposition::classify_custody`, and `StorageError::from_post_custody_member` from [`storage_port::error`].
//!   Outcome: returns `StorageError` with `member_id() == Some(StorageIdentifier::Redb)`, `disposition()` matching `post_disposition`, intact reference downcasting via `downcast_member_source::<RedbStorageError>()`, and `has_unconsumed_single_use_inputs() == false`.

mod interface;
mod member_error;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_failure_and_lift;
#[cfg(test)]
mod test_member_error_eq_and_display;

use std::error::Error;
use std::fmt;

use storage_port::declaration::StorageIdentifier;
use storage_port::error::{
    BoxedStorageMemberError, EmptyStorageUnconsumedInputsParams, OptionalStdErrorSource,
    PostCustodyMemberStorageErrorParams, PreCustodyMemberStorageErrorParams,
    StorageCustodyDisposition, StorageDisposition, StorageError, StorageFailureContext,
    StorageUnconsumedInputs,
};

pub use self::interface::{
    LiftRedbStorageErrorDeps, LiftRedbStorageErrorFn, LiftRedbStorageErrorParams,
    LiftRedbStorageErrorPayload, LiftRedbStorageErrorReturn, RedbCommitPhase,
    RedbEngineFailureKind, RedbEngineFailureStage, RedbStorageError, RedbStorageFailure,
    RedbStorageFailureConstructionError, RedbStorageFailureParams, RedbStorageFailureParts,
    RedbStorageFailureTryNewReturn, RedbTableInvariantViolation,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    LiftRedbStorageErrorDepsOverrides, LiftRedbStorageErrorParamsOverrides,
    LiftRedbStorageErrorPayloadOverrides, RedbStorageFailureConstructionErrorOverrides,
    RedbStorageFailureOverrides, RedbStorageFailureParamsOverrides,
    RedbStorageFailurePartsOverrides, build_lift_redb_storage_error_deps,
    build_lift_redb_storage_error_params, build_lift_redb_storage_error_payload,
    build_redb_storage_failure, build_redb_storage_failure_construction_error,
    build_redb_storage_failure_params, build_redb_storage_failure_parts,
    mock_lift_redb_storage_error,
};

impl RedbStorageFailureConstructionError {
    /// Returns the post-custody [`StorageDisposition`] that forbade carrying non-empty unconsumed single-use inputs.
    #[must_use]
    pub const fn disposition(&self) -> StorageDisposition {
        self.disposition
    }

    /// Borrows the preserved [`RedbStorageError`] without consuming `self`.
    #[must_use]
    pub const fn error(&self) -> &RedbStorageError {
        &self.error
    }

    /// Borrows the preserved [`StorageUnconsumedInputs`] without consuming `self`.
    #[must_use]
    pub const fn unconsumed_inputs(&self) -> &StorageUnconsumedInputs {
        &self.unconsumed_inputs
    }

    /// Consumes `self` by value and moves out [`RedbStorageFailureParts`] intact (`XA-04@v4`).
    #[must_use]
    pub fn into_parts(self) -> RedbStorageFailureParts {
        RedbStorageFailureParts {
            error: self.error,
            unconsumed_inputs: self.unconsumed_inputs,
        }
    }

    /// Consumes `self` by value and moves out [`StorageUnconsumedInputs`] intact (`XA-04@v4`).
    #[must_use]
    pub fn into_unconsumed_inputs(self) -> StorageUnconsumedInputs {
        self.unconsumed_inputs
    }
}

impl fmt::Display for RedbStorageFailureConstructionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} post-custody disposition {} forbids non-empty unconsumed inputs ({}): {}",
            StorageIdentifier::Redb.name(),
            self.disposition.name(),
            self.unconsumed_inputs,
            self.error
        )
    }
}

impl Error for RedbStorageFailureConstructionError {
    fn source(&self) -> OptionalStdErrorSource<'_> {
        Some(&self.error)
    }
}

impl fmt::Display for RedbStorageFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} (unconsumed_inputs={})",
            self.error, self.unconsumed_inputs
        )
    }
}

impl RedbStorageFailure {
    /// Constructs a move-only [`RedbStorageFailure`] enforcing pre-custody eligibility for non-empty [`StorageUnconsumedInputs`] (`XA-03@v2`, `XA-04@v4`).
    pub fn try_new(params: RedbStorageFailureParams) -> RedbStorageFailureTryNewReturn {
        let disposition = params.error.disposition();
        if params.unconsumed_inputs.is_empty()
            || disposition.admits_unconsumed_single_use_recovery()
        {
            Ok(Self {
                error: params.error,
                unconsumed_inputs: params.unconsumed_inputs,
            })
        } else {
            Err(RedbStorageFailureConstructionError {
                disposition,
                error: params.error,
                unconsumed_inputs: params.unconsumed_inputs,
            })
        }
    }

    /// Constructs a move-only [`RedbStorageFailure`] paired with empty [`StorageUnconsumedInputs`] for any [`RedbStorageError`] disposition (`XA-04@v4`).
    #[must_use]
    pub fn without_unconsumed_inputs(error: RedbStorageError) -> Self {
        Self {
            error,
            unconsumed_inputs: StorageUnconsumedInputs::from_empty(
                EmptyStorageUnconsumedInputsParams,
            ),
        }
    }

    /// Borrows the preserved [`RedbStorageError`] without consuming `self`.
    #[must_use]
    pub const fn error(&self) -> &RedbStorageError {
        &self.error
    }

    /// Projects the preserved [`RedbStorageError`] onto its exact [`StorageDisposition`].
    #[must_use]
    pub fn disposition(&self) -> StorageDisposition {
        self.error.disposition()
    }

    /// Returns `true` when this failure carries one or more unconsumed single-use inputs.
    #[must_use]
    pub fn has_unconsumed_inputs(&self) -> bool {
        !self.unconsumed_inputs.is_empty()
    }

    /// Borrows the preserved [`StorageUnconsumedInputs`] without consuming `self`.
    #[must_use]
    pub const fn unconsumed_inputs(&self) -> &StorageUnconsumedInputs {
        &self.unconsumed_inputs
    }

    /// Consumes `self` by value and moves out [`StorageUnconsumedInputs`] intact (`XA-03@v2`, `XA-04@v4`).
    #[must_use]
    pub fn into_unconsumed_inputs(self) -> StorageUnconsumedInputs {
        self.unconsumed_inputs
    }

    /// Consumes `self` by value and moves out [`RedbStorageFailureParts`] intact (`XA-03@v2`, `XA-04@v4`).
    #[must_use]
    pub fn into_parts(self) -> RedbStorageFailureParts {
        RedbStorageFailureParts {
            error: self.error,
            unconsumed_inputs: self.unconsumed_inputs,
        }
    }

    /// Lifts `self` into concrete-independent [`StorageError`] attributed to [`StorageIdentifier::Redb`] (`XA-03@v2`, `XA-04@v4`).
    #[must_use]
    pub fn into_storage_error(self, context: Option<StorageFailureContext>) -> StorageError {
        let custody = self.error.disposition().classify_custody();
        let source: BoxedStorageMemberError = Box::new(self.error);
        match custody {
            StorageCustodyDisposition::PreCustody(pre_disposition) => {
                StorageError::from_pre_custody_member(PreCustodyMemberStorageErrorParams {
                    disposition: pre_disposition,
                    member_id: StorageIdentifier::Redb,
                    source,
                    context,
                    unconsumed_single_use_inputs: self.unconsumed_inputs,
                })
            }
            StorageCustodyDisposition::PostCustody(post_disposition) => {
                StorageError::from_post_custody_member(PostCustodyMemberStorageErrorParams {
                    disposition: post_disposition,
                    member_id: StorageIdentifier::Redb,
                    source,
                    context,
                })
            }
        }
    }
}

/// Four-slot standalone lifting function delegating `payload.failure.into_storage_error(params.context)` (`XA-03@v2`, `XA-04@v4`).
#[must_use]
pub fn lift_redb_storage_error(
    deps: &LiftRedbStorageErrorDeps,
    params: LiftRedbStorageErrorParams,
    payload: LiftRedbStorageErrorPayload,
) -> LiftRedbStorageErrorReturn {
    let LiftRedbStorageErrorDeps {} = deps;
    payload.failure.into_storage_error(params.context)
}
