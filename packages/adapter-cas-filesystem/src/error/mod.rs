//! Uniquely owned thread-safe `FilesystemCasError` preserving inner `FilesystemError`, `IdempotencyStoreError`, `HashingError`, and `StorageError` with single-use ticket recovery over [`crate::declaration`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`filesystem_port::declaration`], [`filesystem_port::error`], [`idempotency_store_port::declaration`], [`idempotency_store_port::error`], [`hashing_port::declaration`], [`hashing_port::error`], [`storage_port::declaration`], [`storage_port::error`], [`cas_port::declaration`], [`cas_port::error`], and [`cas_port::port`].
//!
//! This adapter-error folder sits directly above [`crate::declaration`] inside `adapter-cas-filesystem` with zero OS handle, filesystem path, or vendor error leakage across the `cas-port` boundary.
//! It owns the uniquely owned, thread-safe member error `FilesystemCasError` (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`) for `FILESYSTEM_CAS_IDENTIFIER` (`CasIdentifier::Filesystem` from [`crate::declaration`] and [`cas_port::declaration`]), preserving inner `FilesystemError` (from [`filesystem_port::error`] over [`filesystem_port::declaration`]), `IdempotencyStoreError` (from [`idempotency_store_port::error`] over [`idempotency_store_port::declaration`]), `HashingError` (from [`hashing_port::error`] over [`hashing_port::declaration`]), `StorageError` (from [`storage_port::error`] over [`storage_port::declaration`]), and `CasPortValidationError` (from [`cas_port::port`]) unchanged for standard error-trait downcasting and inner-error inspection.
//! Every `FilesystemCasError` maps inner dispositions deterministically into `CasDisposition`, carries unconsumed `SingleUseWrapper` tickets (from [`boundary_wrappers::single_use_wrapper`]) by move solely on `CasPreEffectDisposition` (`ValueRefusal` and `PreEffectFailure`), forbids unconsumed tickets on `CasPostCustodyDisposition` (`SettledPostEffectFailure` and `AmbiguousInFlightFailure`) and post-custody dispositions on read-only operations (`ServeHit` and `InspectCachePolicy`), lifts cleanly into `CasError` (from [`cas_port::error`]) without losing inner-error downcasting or ticket recovery, and renders secret-free `XA-04` diagnostics with explicit `CasRecoveryAction` spellings and form-descriptor-only secret rendering over [`boundary_wrappers::secret_wrapper`] and [`boundary_wrappers::idempotency_primitives`] (`PR-04`, `PR-05`, `PR-06`, `XA-04`).
//!
//! Dependencies:
//! - [`crate::declaration`]
//! - [`boundary_wrappers::idempotency_primitives`]
//! - [`boundary_wrappers::secret_wrapper`]
//! - [`boundary_wrappers::single_use_wrapper`]
//! - [`filesystem_port::declaration`]
//! - [`filesystem_port::error`]
//! - [`idempotency_store_port::declaration`]
//! - [`idempotency_store_port::error`]
//! - [`hashing_port::declaration`]
//! - [`hashing_port::error`]
//! - [`storage_port::declaration`]
//! - [`storage_port::error`]
//! - [`cas_port::declaration`]
//! - [`cas_port::error`]
//! - [`cas_port::port`]
//!
//! Requirements:
//! - `PR-04`
//! - `PR-05`
//! - `PR-06`
//! - `XA-04`
//!
//! Architectural surface and owned types:
//! - Named return alias:
//!   - `FilesystemCasErrorTryNewReturn = Result<FilesystemCasError, FilesystemCasErrorConstructorError>`.
//! - Closed unit classification identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`), each declaring `ALL` in strictly ascending `Ord` order and total canonical lowercase snake-case `const fn name(self) -> &'static str` (zero wire codes because adapter member errors are strictly in-memory diagnostic and recovery values, never persisted or reconstructed from data-only outcome records):
//!   - `FilesystemCasErrorCauseKind` (`ALL: [Self; 7]`; `Filesystem`, `IdempotencyStore`, `Hashing`, `Storage`, `PortValidation`, `SecretMaterialForbidden`, `BoundaryFailure`; spellings `"filesystem"`, `"idempotency_store"`, `"hashing"`, `"storage"`, `"port_validation"`, `"secret_material_forbidden"`, `"boundary_failure"`).
//!   - `FilesystemCasBoundaryFailureKind` (`ALL: [Self; 10]`; `SymlinkDetected`, `IncompleteStagedStream`, `TarballCeilingExceeded`, `MerkleRootMismatch`, `PlaintextQuotaExhausted`, `NonReauthorizableEvictionBlocked`, `LiveProjectPinViolation`, `LocalArtifactAbsent`, `CallDeadlineExpired`, `ProvisionalCommitNotFinalized`; canonical snake-case spellings):
//!     - `PR-04` atomic commit, content addressing, tarball ceiling, and zero-symlink failures: `SymlinkDetected`, `IncompleteStagedStream`, `TarballCeilingExceeded`, `MerkleRootMismatch`, and `ProvisionalCommitNotFinalized`.
//!     - `PR-05` plaintext quota, non-re-authorizable eviction, and live-project pinning failures (never touching obligated `seed-host-port` ciphertext): `PlaintextQuotaExhausted`, `NonReauthorizableEvictionBlocked`, and `LiveProjectPinViolation`.
//!     - `PR-06` zero-network local CAS miss: `LocalArtifactAbsent`.
//!     - Bounded process-boundary deadline refusal: `CallDeadlineExpired`.
//! - Closed inner-family disposition mapping functions (pure total exhaustive matches with zero wildcard arms):
//!   - `map_filesystem_disposition(disposition: FilesystemDisposition) -> CasDisposition` over [`filesystem_port::error`] and [`cas_port::error`].
//!   - `map_idempotency_store_disposition(disposition: IdempotencyStoreDisposition) -> CasDisposition` over [`idempotency_store_port::error`] and [`cas_port::error`].
//!   - `map_hashing_disposition(disposition: HashingDisposition) -> CasDisposition` over [`hashing_port::error`] and [`cas_port::error`].
//!   - `map_storage_disposition(disposition: StorageDisposition) -> CasDisposition` over [`storage_port::error`] and [`cas_port::error`].
//! - Closed seven-arm member error cause `FilesystemCasErrorCause` (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`, `Debug`, `Display`, `PartialEq`, `Eq`), preserving every inner family error unchanged inside uniquely owned `Box<...>` (avoiding large enum stack inflation while keeping zero shared ownership):
//!   - `Filesystem(Box<FilesystemError>)` preserving inner `FilesystemError` (and its `FilesystemStageErrorContext`, `FilesystemHolderScope`, `FilesystemOperationKind`, `StageIdempotencyKey`, `FencingToken`, and opaque OS member source) unchanged from [`filesystem_port::error`], [`filesystem_port::declaration`], and [`boundary_wrappers::idempotency_primitives`].
//!   - `IdempotencyStore(Box<IdempotencyStoreError>)` preserving inner `IdempotencyStoreError` (and its `IdempotencyStoreOperationKind`, `IdempotencyStoreRefusalDetail`, `ObservedSettlementOutcomeRecord`, and opaque store member source) unchanged from [`idempotency_store_port::error`], [`idempotency_store_port::declaration`], and [`boundary_wrappers::idempotency_primitives`].
//!   - `Hashing(Box<HashingError>)` preserving inner `HashingError` (and its `HashingOperationKind`, `HashingRefusalDetail`, and opaque hashing concrete source) unchanged from [`hashing_port::error`] and [`hashing_port::declaration`].
//!   - `Storage(Box<StorageError>)` preserving inner `StorageError` (and its `StorageFailureContext`, `StorageTableId`, `StorageRootIdentifier`, `StorageRefusalDetail`, and opaque storage member source) unchanged from [`storage_port::error`] and [`storage_port::declaration`].
//!   - `PortValidation(Box<CasPortValidationError>)` preserving `CasPortValidationError` unchanged from [`cas_port::port`].
//!   - `SecretMaterialForbidden { secret_form: SecretFormDescriptor }` carrying the refused closed `SecretFormDescriptor` from [`boundary_wrappers::secret_wrapper`] without reading or exposing raw secret bytes (`PR-04`, `XA-04`).
//!   - `BoundaryFailure { kind: FilesystemCasBoundaryFailureKind }` carrying a secret-free adapter-local `PR-04`, `PR-05`, `PR-06`, or deadline boundary classification.
//!   - Exposes `const fn cause_kind(&self) -> FilesystemCasErrorCauseKind`.
//! - Construction parameter structs, invariant-violation reason, and move-only construction refusal:
//!   - `FilesystemCasPreEffectErrorParams` (`!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug`; `{ pub disposition: CasPreEffectDisposition, pub operation: CasOperationKind, pub cause: FilesystemCasErrorCause, pub unconsumed_single_use_ticket: Option<SingleUseWrapper> }`) over [`cas_port::declaration`], [`cas_port::error`], and [`boundary_wrappers::single_use_wrapper`].
//!   - `FilesystemCasPostCustodyErrorParams` (`!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug`; `{ pub disposition: CasPostCustodyDisposition, pub operation: CasIrreversibleOperationTarget, pub cause: FilesystemCasErrorCause }`) making post-custody errors on read-only operations and residual single-use tickets on post-custody failures unrepresentable by construction.
//!   - `FilesystemCasErrorConstructorParams` (`!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug`; `{ pub disposition: CasDisposition, pub operation: CasOperationKind, pub cause: FilesystemCasErrorCause, pub unconsumed_single_use_ticket: Option<SingleUseWrapper> }`).
//!   - Secret-free invariant-violation reason `FilesystemCasErrorInvariantViolation` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`): `PostCustodyOnReadOnlyOperation { disposition: CasPostCustodyDisposition, operation: CasReadOnlyOperationKind }` and `SingleUseTicketOnPostCustody { disposition: CasPostCustodyDisposition }`.
//!   - Move-only boundary construction refusal `FilesystemCasErrorConstructorError` (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`, form-descriptor-only `Debug` and `Display`, `std::error::Error` with `source` returning `Some(&self.reason)`, and `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`) carrying private `reason: FilesystemCasErrorInvariantViolation` and `unconsumed_single_use_ticket: Option<SingleUseWrapper>`, exposing `const fn reason(&self) -> FilesystemCasErrorInvariantViolation`, `unconsumed_single_use_ticket(&self) -> Option<&SingleUseWrapper>`, and consuming `into_unconsumed_single_use_ticket(self) -> Option<SingleUseWrapper>` so rejected boundary construction never strands a move-only single-use ticket.
//! - Uniquely owned thread-safe member error `FilesystemCasError` and consuming recovery split `FilesystemCasErrorRecoverySplit`:
//!   - `FilesystemCasError` (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`, form-descriptor-only `Debug`, `XA-04` `Display`, `std::error::Error`, `PartialEq`, `Eq`) holds private narrowed execution state (`PreEffect { disposition: CasPreEffectDisposition, operation: CasOperationKind, unconsumed_single_use_ticket: Option<SingleUseWrapper> }` or `PostCustody { disposition: CasPostCustodyDisposition, operation: CasIrreversibleOperationTarget }`) alongside private `cause: FilesystemCasErrorCause`.
//!   - Infallible production constructors `FilesystemCasError::from_pre_effect(params: FilesystemCasPreEffectErrorParams) -> FilesystemCasError` and `FilesystemCasError::from_post_custody(params: FilesystemCasPostCustodyErrorParams) -> FilesystemCasError`, paired with fallible boundary validator `FilesystemCasError::try_new(params: FilesystemCasErrorConstructorParams) -> FilesystemCasErrorTryNewReturn`.
//!   - Non-consuming inspectors: `const fn member_identifier(&self) -> CasIdentifier` (returning `FILESYSTEM_CAS_IDENTIFIER`), `const fn operation(&self) -> CasOperationKind`, `const fn disposition(&self) -> CasDisposition`, `const fn cause(&self) -> &FilesystemCasErrorCause`, `const fn cause_kind(&self) -> FilesystemCasErrorCauseKind`, `filesystem_error(&self) -> Option<&FilesystemError>`, `idempotency_store_error(&self) -> Option<&IdempotencyStoreError>`, `hashing_error(&self) -> Option<&HashingError>`, `storage_error(&self) -> Option<&StorageError>`, `port_validation_error(&self) -> Option<&CasPortValidationError>`, `const fn secret_material_form(&self) -> Option<SecretFormDescriptor>`, `const fn boundary_failure_kind(&self) -> Option<FilesystemCasBoundaryFailureKind>`, `const fn recovery_action(&self) -> CasRecoveryAction`, `unconsumed_single_use_ticket(&self) -> Option<&SingleUseWrapper>`, and `unconsumed_single_use_ticket_form(&self) -> Option<SingleUseFormDescriptor>`.
//!   - Consuming single-use recovery and family-error lifting:
//!     - `into_unconsumed_single_use_ticket(self) -> Option<SingleUseWrapper>`.
//!     - `into_recovery_split(self) -> FilesystemCasErrorRecoverySplit` over move-only `FilesystemCasErrorRecoverySplit { pub error: FilesystemCasError, pub unconsumed_single_use_ticket: Option<SingleUseWrapper> }` (`!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug`, `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`), lifting `Option<SingleUseWrapper>` out by move while retaining `FilesystemCasError` and its intact inner family error.
//!     - `into_cas_error(self) -> CasError` infallibly lifting `self` into `CasError::from_pre_effect_member` (moving `unconsumed_single_use_ticket` to `CasError` and boxing the ticket-free `FilesystemCasError` as `CasMemberErrorSource` under `FILESYSTEM_CAS_IDENTIFIER`) or `CasError::from_post_custody_member` (boxing `self` under `FILESYSTEM_CAS_IDENTIFIER`), so `CasError::downcast_member_source::<FilesystemCasError>()` always recovers `&FilesystemCasError` and its inner family errors unchanged.
//!   - Rationale for unconditional outer `PartialEq` and `Eq` on `FilesystemCasError`: every inner family error (`FilesystemError`, `IdempotencyStoreError`, `HashingError`, `StorageError`, `CasPortValidationError`) implements `PartialEq` and `Eq` across all build configurations without comparing raw secret bytes; comparing `unconsumed_single_use_ticket` by `SingleUseWrapper::form_descriptor` outside `test`/`test-support` and by constant-time `SingleUseWrapper::eq` under `#[cfg(any(test, feature = "test-support"))]` keeps production code free of secret-byte comparisons while enabling deterministic adapter assertions.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Standard `<Type>Overrides` and `build_<type>` builders for every owned struct and constructor-params struct (with zero builders on closed-set or sum enums): `FilesystemCasPreEffectErrorParamsOverrides` / `build_filesystem_cas_pre_effect_error_params`, `FilesystemCasPostCustodyErrorParamsOverrides` / `build_filesystem_cas_post_custody_error_params`, `FilesystemCasErrorConstructorParamsOverrides` / `build_filesystem_cas_error_constructor_params`, `FilesystemCasErrorOverrides` / `build_filesystem_cas_error`, `FilesystemCasErrorRecoverySplitOverrides` / `build_filesystem_cas_error_recovery_split`, and `FilesystemCasErrorConstructorErrorOverrides` / `build_filesystem_cas_error_constructor_error`.
//!
//! Branches (closed-set canonical `Ord`, `ALL`, `name`, and `std::fmt::Display` across `FilesystemCasErrorCauseKind` and `FilesystemCasBoundaryFailureKind`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `FilesystemCasErrorCauseKind::ALL` (`7` variants) and `FilesystemCasBoundaryFailureKind::ALL` (`10` variants) are compared across adjacent pairs and `BTreeSet` insertion.
//!   Decision: derived `Ord` ranks every `ALL` slice in strictly ascending variant order so `ALL` and `BTreeSet` iteration order agree identically.
//!   Dependency: `Ord::cmp`.
//!   Outcome: returns strictly ascending `std::cmp::Ordering` matching `ALL` and `BTreeSet` iteration order.
//! - `BRANCH-CLOSED-IDENTIFIER-SPELLING-AND-DISPLAY`: Condition: any closed variant of `FilesystemCasErrorCauseKind` or `FilesystemCasBoundaryFailureKind` is queried via `name(self)` or formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` with zero wildcard arms maps each variant to its distinct canonical lowercase snake-case `&'static str` spelling and writes that spelling directly in `Display::fmt`.
//!   Dependency: `std::fmt::Formatter::write_str`.
//!   Outcome: returns the variant's distinct static spelling or `Ok(())` from `std::fmt::Result`.
//!
//! Branches (`map_filesystem_disposition`, `map_idempotency_store_disposition`, `map_hashing_disposition`, and `map_storage_disposition`):
//! - `BRANCH-MAP-FILESYSTEM-DISPOSITION`: Condition: `disposition` is any closed `FilesystemDisposition` variant (`ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, or `AmbiguousInFlightFailure`) from [`filesystem_port::error`].
//!   Decision: exhaustive four-arm `match` with zero wildcard arms maps each `FilesystemDisposition` variant one-to-one onto its identical `CasDisposition` counterpart from [`cas_port::error`].
//!   Dependency: none.
//!   Outcome: returns the matching `CasDisposition` variant.
//! - `BRANCH-MAP-IDEMPOTENCY-STORE-DISPOSITION`: Condition: `disposition` is any closed `IdempotencyStoreDisposition` variant (`ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, or `AmbiguousInFlightFailure`) from [`idempotency_store_port::error`].
//!   Decision: exhaustive four-arm `match` with zero wildcard arms maps each `IdempotencyStoreDisposition` variant one-to-one onto its identical `CasDisposition` counterpart from [`cas_port::error`].
//!   Dependency: none.
//!   Outcome: returns the matching `CasDisposition` variant.
//! - `BRANCH-MAP-HASHING-DISPOSITION`: Condition: `disposition` is any closed `HashingDisposition` variant (`ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, or `AmbiguousInFlightFailure`) from [`hashing_port::error`].
//!   Decision: exhaustive four-arm `match` with zero wildcard arms maps each `HashingDisposition` variant one-to-one onto its identical `CasDisposition` counterpart from [`cas_port::error`].
//!   Dependency: none.
//!   Outcome: returns the matching `CasDisposition` variant.
//! - `BRANCH-MAP-STORAGE-DISPOSITION`: Condition: `disposition` is any closed `StorageDisposition` variant (`ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, or `AmbiguousInFlightFailure`) from [`storage_port::error`].
//!   Decision: exhaustive four-arm `match` with zero wildcard arms maps each `StorageDisposition` variant one-to-one onto its identical `CasDisposition` counterpart from [`cas_port::error`].
//!   Dependency: none.
//!   Outcome: returns the matching `CasDisposition` variant.
//!
//! Branches (`FilesystemCasErrorCause::cause_kind`):
//! - `BRANCH-CAUSE-KIND-PROJECTION`: Condition: `self` is any of the seven closed `FilesystemCasErrorCause` variants (`Filesystem`, `IdempotencyStore`, `Hashing`, `Storage`, `PortValidation`, `SecretMaterialForbidden`, or `BoundaryFailure`).
//!   Decision: exhaustive seven-arm `match` with zero wildcard arms maps each variant to its corresponding `FilesystemCasErrorCauseKind`.
//!   Dependency: none.
//!   Outcome: returns the matching `FilesystemCasErrorCauseKind` variant.
//!
//! Branches (`FilesystemCasError::from_pre_effect`, `FilesystemCasError::from_post_custody`, and `FilesystemCasError::try_new`):
//! - `BRANCH-ERROR-FROM-PRE-EFFECT`: Condition: `FilesystemCasError::from_pre_effect(params: FilesystemCasPreEffectErrorParams)` is invoked for any `CasPreEffectDisposition`, `CasOperationKind`, `FilesystemCasErrorCause`, and `Option<SingleUseWrapper>`.
//!   Decision: stores `PreEffect { disposition: params.disposition, operation: params.operation, unconsumed_single_use_ticket: params.unconsumed_single_use_ticket }` alongside `params.cause` directly with zero runtime checks, zero `unwrap`, `expect`, or `panic!`.
//!   Dependency: none.
//!   Outcome: returns `FilesystemCasError` preserving the inner cause and any unconsumed `SingleUseWrapper` by move.
//! - `BRANCH-ERROR-FROM-POST-CUSTODY`: Condition: `FilesystemCasError::from_post_custody(params: FilesystemCasPostCustodyErrorParams)` is invoked for any `CasPostCustodyDisposition`, `CasIrreversibleOperationTarget`, and `FilesystemCasErrorCause`.
//!   Decision: stores `PostCustody { disposition: params.disposition, operation: params.operation }` alongside `params.cause` directly with zero runtime checks and zero residual single-use ticket.
//!   Dependency: none.
//!   Outcome: returns `FilesystemCasError` carrying `None` for `unconsumed_single_use_ticket` and preserving the inner cause intact.
//! - `BRANCH-ERROR-TRY-NEW-READ-ONLY-POST-CUSTODY`: Condition: `params.disposition.into_narrowing()` is `CasDispositionNarrowing::PostCustody(post_custody)` and `params.operation` is read-only (`CasOperationKind::ServeHit` or `CasOperationKind::InspectCachePolicy`).
//!   Decision: exhaustive `match` narrows `params.operation` to `CasReadOnlyOperationKind`, refuses post-custody disposition on a side-effect-free read-only CAS operation, and moves `params.unconsumed_single_use_ticket` intact into `FilesystemCasErrorConstructorError`.
//!   Dependency: `CasDisposition::into_narrowing` from [`cas_port::error`].
//!   Outcome: returns `Err(FilesystemCasErrorConstructorError)` with `reason: FilesystemCasErrorInvariantViolation::PostCustodyOnReadOnlyOperation { disposition: post_custody, operation }` and preserved `Option<SingleUseWrapper>`.
//! - `BRANCH-ERROR-TRY-NEW-POST-CUSTODY-WITH-TICKET`: Condition: `params.disposition.into_narrowing()` is `CasDispositionNarrowing::PostCustody(post_custody)`, `params.operation` is a mutating CAS operation, and `params.unconsumed_single_use_ticket.is_some()`.
//!   Decision: refuses an unconsumed single-use ticket on a post-custody failure and moves `params.unconsumed_single_use_ticket` intact into `FilesystemCasErrorConstructorError`.
//!   Dependency: `CasDisposition::into_narrowing` from [`cas_port::error`].
//!   Outcome: returns `Err(FilesystemCasErrorConstructorError)` with `reason: FilesystemCasErrorInvariantViolation::SingleUseTicketOnPostCustody { disposition: post_custody }` and preserved `Option<SingleUseWrapper>`.
//! - `BRANCH-ERROR-TRY-NEW-VALID`: Condition: either `params.disposition.into_narrowing()` is `CasDispositionNarrowing::PreEffect(pre_effect)`, or `params.disposition.into_narrowing()` is `CasDispositionNarrowing::PostCustody(post_custody)` paired with a mutating `CasOperationKind` and `params.unconsumed_single_use_ticket.is_none()`.
//!   Decision: delegates pre-effect inputs to `FilesystemCasError::from_pre_effect` and mutating ticketless post-custody inputs (narrowing `CasOperationKind` via exhaustive `match` onto `CasIrreversibleOperationTarget`) to `FilesystemCasError::from_post_custody`.
//!   Dependency: `CasDisposition::into_narrowing` from [`cas_port::error`], `FilesystemCasError::from_pre_effect`, and `FilesystemCasError::from_post_custody`.
//!   Outcome: returns `Ok(FilesystemCasError)` preserving the inner cause and any pre-effect `SingleUseWrapper` by move.
//!
//! Branches (`FilesystemCasError` inspectors, `recovery_action`, and `std::error::Error::source`):
//! - `BRANCH-ERROR-INSPECT-INNER-FAMILY-AND-PORT-VALIDATION`: Condition: `self.cause` is `Filesystem`, `IdempotencyStore`, `Hashing`, `Storage`, or `PortValidation` and `self` is queried via `member_identifier`, `operation`, `disposition`, `cause`, `cause_kind`, `filesystem_error`, `idempotency_store_error`, `hashing_error`, `storage_error`, `port_validation_error`, `secret_material_form`, `boundary_failure_kind`, `unconsumed_single_use_ticket`, `unconsumed_single_use_ticket_form`, or `std::error::Error::source`.
//!   Decision: projects `FILESYSTEM_CAS_IDENTIFIER`, the widened `CasOperationKind` and `CasDisposition`, the exact borrowed inner error reference on its matching accessor and `Some(err.as_ref())` on `std::error::Error::source` (with `None` on every other cause-specific accessor), and borrowed `Option<&SingleUseWrapper>` / `Option<SingleUseFormDescriptor>` without consuming `self`.
//!   Dependency: `CasPreEffectDisposition::into_disposition`, `CasPostCustodyDisposition::into_disposition`, and `CasIrreversibleOperationTarget::into_operation_kind` from [`cas_port::error`], and `SingleUseWrapper::form_descriptor` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns the exact borrowed inner family or port-validation error reference (preserving full downstream downcasting) and non-consuming metadata.
//! - `BRANCH-ERROR-INSPECT-SECRET-AND-BOUNDARY-LEAF`: Condition: `self.cause` is `SecretMaterialForbidden { secret_form }` or `BoundaryFailure { kind }` and `self` is queried via the inspectors or `std::error::Error::source`.
//!   Decision: projects `Some(secret_form)` on `secret_material_form` (for `SecretMaterialForbidden`) or `Some(kind)` on `boundary_failure_kind` (for `BoundaryFailure`), returns `None` on all inner-family accessors and on `std::error::Error::source`, and borrows `Option<&SingleUseWrapper>` / `Option<SingleUseFormDescriptor>` without consuming `self`.
//!   Dependency: `CasPreEffectDisposition::into_disposition`, `CasPostCustodyDisposition::into_disposition`, and `CasIrreversibleOperationTarget::into_operation_kind` from [`cas_port::error`], and `SingleUseWrapper::form_descriptor` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns the closed `SecretFormDescriptor` or `FilesystemCasBoundaryFailureKind` and `None` from `std::error::Error::source`.
//! - `BRANCH-RECOVERY-ACTION-BOUNDARY-DISCARD-AND-REFETCH`: Condition: `self.cause` is `BoundaryFailure { kind }` with `kind` in `{SymlinkDetected, IncompleteStagedStream, TarballCeilingExceeded, MerkleRootMismatch, ProvisionalCommitNotFinalized}` (`PR-04`).
//!   Decision: exhaustive `match` directs discarding unverified, oversized, symlink-tainted, or unfinalized staged bytes and acquiring a verified tarball from a clean source without suggesting verification or symlink bypasses (`PR-04`, `XA-04`).
//!   Dependency: none.
//!   Outcome: returns `CasRecoveryAction::DiscardStagedBytesAndRefetchVerifiedSource`.
//! - `BRANCH-RECOVERY-ACTION-BOUNDARY-QUOTA-AND-PINNING`: Condition: `self.cause` is `BoundaryFailure { kind }` with `kind` in `{PlaintextQuotaExhausted, NonReauthorizableEvictionBlocked, LiveProjectPinViolation}` (`PR-05`).
//!   Decision: exhaustive `match` directs adjusting plaintext CAS quota or unpinning inactive projects without evicting obligated `seed-host-port` ciphertext (`PR-05`, `XA-04`).
//!   Dependency: none.
//!   Outcome: returns `CasRecoveryAction::AdjustPlaintextQuotaOrUnpinInactiveProjects`.
//! - `BRANCH-RECOVERY-ACTION-BOUNDARY-LOCAL-MISS`: Condition: `self.cause` is `BoundaryFailure { kind: FilesystemCasBoundaryFailureKind::LocalArtifactAbsent }` (`PR-06`).
//!   Decision: exhaustive `match` directs advancing to the next resolution source without initiating swarm, chain, entitlement, or decryption access inside the plaintext CAS (`PR-06`, `XA-04`).
//!   Dependency: none.
//!   Outcome: returns `CasRecoveryAction::AdvanceToNextResolutionSource`.
//! - `BRANCH-RECOVERY-ACTION-WIRING-AND-SECRET-EXCLUSION`: Condition: `self.cause` is `PortValidation(_)` or `SecretMaterialForbidden { .. }` (`PR-04`, `XA-04`).
//!   Decision: exhaustive `match` directs verifying stage plan, slot forms, and member wiring without suggesting secret-isolation or receipt-validation bypasses (`PR-04`, `XA-04`).
//!   Dependency: none.
//!   Outcome: returns `CasRecoveryAction::VerifyPlanAndMemberWiring`.
//! - `BRANCH-RECOVERY-ACTION-INNER-FAMILY-AND-DEADLINE`: Condition: `self.cause` is `Filesystem(_)`, `IdempotencyStore(_)`, `Hashing(_)`, `Storage(_)`, or `BoundaryFailure { kind: FilesystemCasBoundaryFailureKind::CallDeadlineExpired }`.
//!   Decision: exhaustive `match` on `self.disposition()` maps `ValueRefusal` and `PreEffectFailure` to `InspectMemberAdapterDiagnosticsAndRetryPreEffect`, `SettledPostEffectFailure` to `InspectSettledOutcomeAndCompensateOrEscalate`, and `AmbiguousInFlightFailure` to `AwaitActiveLeaseOrReconcileLapsedKey` (`XA-04`).
//!   Dependency: `FilesystemCasError::disposition`.
//!   Outcome: returns the disposition-aligned safe `CasRecoveryAction`.
//!
//! Branches (`FilesystemCasError::into_unconsumed_single_use_ticket`, `FilesystemCasError::into_recovery_split`, `FilesystemCasError::into_cas_error`, and `FilesystemCasErrorConstructorError` accessors and extractor):
//! - `BRANCH-EXTRACT-SINGLE-USE-DIRECT`: Condition: caller consumes `FilesystemCasError` via `into_unconsumed_single_use_ticket(self)`.
//!   Decision: exhaustive `match` moves `unconsumed_single_use_ticket` out on `PreEffect` and returns `None` on `PostCustody` without cloning or exposing payload bytes.
//!   Dependency: none.
//!   Outcome: returns `Option<SingleUseWrapper>` by move.
//! - `BRANCH-EXTRACT-RECOVERY-SPLIT`: Condition: caller consumes `FilesystemCasError` via `into_recovery_split(self)`.
//!   Decision: exhaustive `match` moves `unconsumed_single_use_ticket` into `FilesystemCasErrorRecoverySplit.unconsumed_single_use_ticket` and retains `FilesystemCasErrorRecoverySplit.error` with `None` ticket while keeping `operation`, `disposition`, and `cause` (including any inner family error) intact.
//!   Dependency: none.
//!   Outcome: returns `FilesystemCasErrorRecoverySplit` preserving both moved `Option<SingleUseWrapper>` recovery and inner-error inspection on `split.error`.
//! - `BRANCH-LIFT-INTO-CAS-ERROR-PRE-EFFECT`: Condition: `FilesystemCasError::into_cas_error(self)` is called on a `PreEffect` `FilesystemCasError`.
//!   Decision: splits `unconsumed_single_use_ticket` out via `into_recovery_split`, boxes the ticket-free `FilesystemCasError` into `CasMemberErrorSource`, and constructs `CasError` via `CasError::from_pre_effect_member` under `FILESYSTEM_CAS_IDENTIFIER` (`CasIdentifier::Filesystem`) with zero runtime checks.
//!   Dependency: `FilesystemCasError::into_recovery_split` and `CasError::from_pre_effect_member` from [`cas_port::error`].
//!   Outcome: returns `CasError` carrying the moved `Option<SingleUseWrapper>` and boxing `&FilesystemCasError` for `CasError::downcast_member_source::<FilesystemCasError>()`.
//! - `BRANCH-LIFT-INTO-CAS-ERROR-POST-CUSTODY`: Condition: `FilesystemCasError::into_cas_error(self)` is called on a `PostCustody` `FilesystemCasError`.
//!   Decision: boxes `self` directly into `CasMemberErrorSource` and constructs `CasError` via `CasError::from_post_custody_member` under `FILESYSTEM_CAS_IDENTIFIER` (`CasIdentifier::Filesystem`) with zero runtime checks.
//!   Dependency: `CasError::from_post_custody_member` from [`cas_port::error`].
//!   Outcome: returns `CasError` carrying `None` ticket and boxing `&FilesystemCasError` for `CasError::downcast_member_source::<FilesystemCasError>()`.
//! - `BRANCH-CONSTRUCTOR-ERROR-INSPECT-AND-EXTRACT`: Condition: caller inspects `FilesystemCasErrorConstructorError` via `reason(&self)`, `unconsumed_single_use_ticket(&self)`, or `std::error::Error::source(&self)`, or consumes it via `into_unconsumed_single_use_ticket(self)`.
//!   Decision: `reason` copies `self.reason`, `unconsumed_single_use_ticket` borrows `self.unconsumed_single_use_ticket.as_ref()`, `source` returns `Some(&self.reason)`, and `into_unconsumed_single_use_ticket` moves `self.unconsumed_single_use_ticket` out by value.
//!   Dependency: none.
//!   Outcome: returns `FilesystemCasErrorInvariantViolation`, borrowed `Option<&SingleUseWrapper>`, `Some(&self.reason)`, or moved `Option<SingleUseWrapper>`.
//!
//! Branches (secret-free `std::fmt::Debug` and `std::fmt::Display` across `FilesystemCasErrorInvariantViolation`, `FilesystemCasErrorConstructorError`, `FilesystemCasErrorCause`, `FilesystemCasError`, and `FilesystemCasErrorRecoverySplit`, and leaf `std::error::Error::source`):
//! - `BRANCH-DIAGNOSTICS-SECRET-FREE`: Condition: `FilesystemCasErrorInvariantViolation`, `FilesystemCasErrorConstructorError`, `FilesystemCasErrorCause`, `FilesystemCasError`, or `FilesystemCasErrorRecoverySplit` is formatted via `std::fmt::Debug` or `std::fmt::Display`, or `FilesystemCasErrorInvariantViolation` is queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` with zero wildcard arms renders capability `"cas"`, `FILESYSTEM_CAS_IDENTIFIER.name()` (`"filesystem"`), `CasOperationKind::name`, `CasDisposition::name`, `FilesystemCasErrorCauseKind::name`, `FilesystemCasBoundaryFailureKind::name`, `SecretFormDescriptor::fmt` (from [`boundary_wrappers::secret_wrapper`]), inner family error `Display`, form-descriptor-only `SingleUseWrapper` / `SingleUseFormDescriptor` summaries (from [`boundary_wrappers::single_use_wrapper`]), and `CasRecoveryAction::name` (from [`cas_port::error`]) with zero raw secret bytes and zero insecure bypass suggestions (`XA-04`), and returns `None` from `Error::source` on leaf `FilesystemCasErrorInvariantViolation`.
//!   Dependency: `CasIdentifier::name` and `CasOperationKind::name` from [`cas_port::declaration`], `CasDisposition::name` and `CasRecoveryAction::name` from [`cas_port::error`], `SecretFormDescriptor::fmt` from [`boundary_wrappers::secret_wrapper`], `SingleUseWrapper::fmt` and `SingleUseFormDescriptor::fmt` from [`boundary_wrappers::single_use_wrapper`], and inner error `Display` implementations.
//!   Outcome: writes a secret-free, actionable diagnostic string and returns `std::fmt::Result`, or returns `None` from `Error::source`.
//!
//! Branches (`PartialEq::eq` across `FilesystemCasError`, `FilesystemCasErrorRecoverySplit`, and `FilesystemCasErrorConstructorError`):
//! - `BRANCH-OUTER-EQ-MATCH`: Condition: two `FilesystemCasError` values carry equal `(operation, disposition, cause)` and equal `unconsumed_single_use_ticket` (by `SingleUseWrapper::form_descriptor` outside `test`/`test-support`, or constant-time `SingleUseWrapper::eq` under `#[cfg(any(test, feature = "test-support"))]`), or under `#[cfg(any(test, feature = "test-support"))]` two `FilesystemCasErrorRecoverySplit` or `FilesystemCasErrorConstructorError` values match across all fields with constant-time `SingleUseWrapper::eq`.
//!   Decision: compares all outer fields and delegates `Option<SingleUseWrapper>` comparison to `SingleUseWrapper::form_descriptor` in production and constant-time `SingleUseWrapper::eq` in test configurations without exposing raw secret bytes.
//!   Dependency: `FilesystemCasErrorCause::eq`, `SingleUseWrapper::form_descriptor`, and `SingleUseWrapper::eq` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `true`.
//! - `BRANCH-OUTER-EQ-MISMATCH`: Condition: two `FilesystemCasError` values differ in `operation`, `disposition`, `cause`, or `unconsumed_single_use_ticket` (presence, `SingleUseFormDescriptor`, or under `#[cfg(any(test, feature = "test-support"))]` constant-time payload bytes), or under `#[cfg(any(test, feature = "test-support"))]` two `FilesystemCasErrorRecoverySplit` or `FilesystemCasErrorConstructorError` values differ in any field.
//!   Decision: evaluates outer-field equality and build-configuration-scoped `Option<SingleUseWrapper>` equality.
//!   Dependency: `FilesystemCasErrorCause::eq`, `SingleUseWrapper::form_descriptor`, and `SingleUseWrapper::eq` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `false`.

mod cas_error;
mod diagnostics;
mod identifiers;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_inspection_and_recovery;
#[cfg(test)]
mod test_recovery_and_diagnostics;

pub use self::identifiers::{
    map_filesystem_disposition, map_hashing_disposition, map_idempotency_store_disposition,
    map_storage_disposition,
};
pub use self::interface::*;
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::*;
