//! Static `IdempotencyStoreDeclaration` for `IdempotencyStoreIdentifier::Redb` declaring inner `clock-port`, `filesystem-port`, and `at-rest-cipher-port` selections and narrowing holder-scoped authority bounds.
//!
//! Cross-references [`crate::settings`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::credential_forms`], [`protocol_products::intent_and_voucher_forms`], [`clock_port::declaration`], [`filesystem_port::declaration`], [`at_rest_cipher_port::declaration`], and [`idempotency_store_port::declaration`].
#![cfg_attr(
    test,
    doc = "",
    doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`)."
)]
//!
//! This declaration folder binds admitted holder settings from [`crate::settings`] to `IdempotencyStoreDeclaration` from [`idempotency_store_port::declaration`] for `IdempotencyStoreIdentifier::Redb`, declares the adapter's fixed least-authority inner family selections over [`clock_port::declaration`], [`filesystem_port::declaration`], and [`at_rest_cipher_port::declaration`], enforces monotonic holder-scope authority narrowing (never widening a holder's namespace, tables, operations, lease bounds, retention bounds, scan batch ceiling, or call deadline), and enforces mandatory at-rest encryption for custody-protected secret slots while refusing memory-only secret custody without leaking vendor `redb` types or mutating host state.
//!
//! Requirements:
//! - `XA-03@v2`
//! - `CR-07@v3`
//!
//! Declared capability, path-depth, I/O, and inner-selection constants (aligning directly with upstream family bounds so pre-fold checks use exact integer comparison with zero lossy casts):
//! - Store slot and saga ceilings:
//!   - `REDB_MAX_FINGERPRINT_SLOTS` (`16_usize`, equal to `MAX_INPUT_FINGERPRINT_SLOTS` in [`idempotency_store_port::declaration`]): admits the family's full per-record keyed-digest input-fingerprint slot ceiling.
//!   - `REDB_MAX_SINGLE_USE_CUSTODY_SLOTS` (`16_usize`, equal to `MAX_SINGLE_USE_CUSTODY_SLOTS` in [`idempotency_store_port::declaration`]): admits the family's full per-record move-only and at-rest-encrypted single-use custody slot ceiling.
//!   - `REDB_MAX_SAGA_COMPENSABLE_STAGES` (`64_u16`, matching `MAX_SAGA_STAGE_PROGRESS_ENTRIES = 64` in [`idempotency_store_port::declaration`]): covers the full ordered compensable stage checkpoint budget per `saga_runs` record in `u16` without numeric casts.
//! - Inner `filesystem-port` confinement ceilings:
//!   - `REDB_STORE_MAX_RELATIVE_PATH_DEPTH` (`2_u8`, inside `MIN_RELATIVE_PATH_DEPTH..=MAX_RELATIVE_PATH_DEPTH` (`1..=16`) from [`filesystem_port::declaration`]): bounds relative `redb` store entries beneath `FilesystemHolderScope::JobAndIdempotencyStore` to `stores/<namespace>.redb` while prohibiting deep traversal trees.
//!   - `REDB_INNER_FILESYSTEM_MAX_IO_BYTES` (`33_554_432_u64`, `32 MiB`, strictly inside `MIN_ATOMIC_WRITE_MAX_BYTES..=MAX_ATOMIC_WRITE_PAYLOAD_BYTES` (`1..=268_435_456`) from [`filesystem_port::declaration`]): accommodates `16 MiB` encrypted custody and outcome records alongside embedded B-tree page metadata while capping per-call host I/O below the full tarball ceiling.
//! - Fixed inner-selection cardinalities:
//!   - `REDB_INNER_CLOCK_REQUEST_FORMS_COUNT` (`2_usize`, `WallClockSample` and `MonotonicSample`), `REDB_INNER_FILESYSTEM_OPERATIONS_COUNT` (`4_usize`), `REDB_INNER_FILESYSTEM_PATH_FORMS_COUNT` (`6_usize`), `REDB_INNER_FILESYSTEM_PERMISSION_FORMS_COUNT` (`2_usize`), `REDB_INNER_AT_REST_PURPOSES_COUNT` (`2_usize`), `REDB_INNER_AT_REST_CONTEXT_FORMS_COUNT` (`6_usize`), and `REDB_INNER_AT_REST_TARGET_KINDS_COUNT` (`4_usize`).
//!
//! Architectural surface and owned types (with zero shared word prefix or suffix across any closed enum's variants, zero production `Default` implementations, and zero vendor `redb` types on the public surface):
//! - Closed-set identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, derived total order matching `ALL`, total lowercase snake-case `const fn name(self) -> &'static str`, boundary `try_from_name(name: &str) -> <Identifier>AdmissionReturn`, and `TryFrom<&str>`):
//!   - `RedbDeclarationDomain` (`RedbDeclarationDomainAdmissionReturn`; `ALL: [Self; 6]`; `Domain` (`"domain"`), `InnerFamily` (`"inner_family"`), `ScopeKind` (`"scope_kind"`), `Finality` (`"finality"`), `CrashBehavior` (`"crash_behavior"`), `CustodyPolicy` (`"custody_policy"`)), typing unknown-name boundary refusals without raw text domain names.
//!   - `RedbInnerFamilyKind` (`RedbInnerFamilyKindAdmissionReturn`; `ALL: [Self; 3]`; `Clock` (`"clock_port"`), `Filesystem` (`"filesystem_port"`), `AtRestCipher` (`"at_rest_cipher_port"`)), naming the adapter's three fixed inner family selections for pre-fold declaration-graph cycle checks and inner-selection verification.
//!   - `RedbDeclarationScopeKind` (`RedbDeclarationScopeKindAdmissionReturn`; `ALL: [Self; 2]`; `StaticFullCapability` (`"static_full_capability"`), `HolderScoped` (`"holder_scoped"`)), distinguishing unnarrowed static catalog declarations from holder-narrowed least-authority adapter declarations.
//!   - `RedbFinalityMode` (`RedbFinalityModeAdmissionReturn`; `ALL: [Self; 1]`; `Resumable` (`"resumable"`)), declaring that `adapter-idempotency-store-redb` executes durable ACID lease-fenced store mutations whose pre-commit refusals leave store state unchanged and whose settled outcomes replay idempotently by `StageIdempotencyKey`.
//!   - `RedbCrashRepetitionBehavior` (`RedbCrashRepetitionBehaviorAdmissionReturn`; `ALL: [Self; 1]`; `FencingTokenLeaseAndKeyReplay` (`"fencing_token_lease_and_key_replay"`)), declaring monotonic `FencingToken` lease fencing, live-lease conflict refusal, lapsed-lease reclamation, and data-only settled-outcome replay.
//!   - `RedbCustodyStoragePolicy` (`RedbCustodyStoragePolicyAdmissionReturn`; `ALL: [Self; 2]`; `AtRestEncryptedViaAes256Gcm` (`"at_rest_encrypted_via_aes_256_gcm"`), `CanonicalPublicBytes` (`"canonical_public_bytes"`)), classifying custody-eligible `SingleUseCustodySlotForm` entries into encrypted `at-rest-cipher-port` custody versus canonical public byte storage (`CR-07`).
//! - Fixed least-authority inner family selection descriptors (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, private fields, infallible typed-params constructors, fallible `try_new` boundary admission, accessors, and upstream declaration verification):
//!   - `RedbInnerClockSelection` over [`clock_port::declaration`]:
//!     - Holds private `identifier: ClockIdentifier` (`ClockIdentifier::OsClock`), `required_authority_scope: ClockAuthorityScope` (`ClockAuthorityScope::WallAndMonotonicReadOnly`, permitting Unix-millisecond lease/retention deadline timestamps and monotonic call-deadline ticks while denying retry-backoff sleep waits), and `required_request_forms: BTreeSet<ClockRequestForm>` (`{ WallClockSample, MonotonicSample }`, excluding `FreshnessWindowCheck` and `RetryBackoffWait`).
//!     - Constructed infallibly via `RedbInnerClockSelection::from_canonical(params: RedbCanonicalInnerClockParams) -> Self` (`RedbCanonicalInnerClockParams {}`, `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`) or fallibly via `RedbInnerClockSelection::try_new(params: RedbInnerClockSelectionConstructorParams) -> RedbInnerClockSelectionReturn`.
//!     - Exposes `const fn identifier(&self) -> ClockIdentifier`, `const fn required_authority_scope(&self) -> ClockAuthorityScope`, `fn required_request_forms(&self) -> &BTreeSet<ClockRequestForm>`, `fn expected_clock_declaration(&self) -> ClockDeclarationReturn` (delegating to `ClockDeclaration::try_new` with `can_raise_post_admission_refusal_or_failure: true`), and `fn verify_clock_declaration(&self, candidate: &ClockDeclaration) -> RedbInnerSelectionVerificationReturn`.
//!   - `RedbInnerFilesystemSelection` over [`filesystem_port::declaration`], [`boundary_wrappers::idempotency_primitives`], and [`protocol_products::merkle_commitment`]:
//!     - Holds private `identifier: FilesystemIdentifier` (`FilesystemIdentifier::Os`), `required_holder_scope: FilesystemHolderScope` (`FilesystemHolderScope::JobAndIdempotencyStore`, requiring strict owner-only principal access and permitting custody-protected secret envelopes while refusing content-addressed Merkle CAS/ciphertext paths), and `required_operations: BTreeSet<FilesystemOperationKind>` (`{ EnsureScopedDirectory, ReadCommittedEntry, AtomicTempThenRenameWrite, RemoveScopedEntry }`).
//!     - Holds private `required_path_forms: BTreeSet<FilesystemPathFormDescriptor>` (`RootDirectory { holder_scope: JobAndIdempotencyStore, includes_same_volume_staging_dir: true }`, `NamedRelativeEntry { holder_scope: JobAndIdempotencyStore, max_relative_depth: REDB_STORE_MAX_RELATIVE_PATH_DEPTH }`, and `SameVolumeStagingTemp { holder_scope: JobAndIdempotencyStore, scope_kind }` across `StageExecution`, `InnerFamilyCall`, `SagaCompensation`, and `SagaFinalizer`).
//!     - Holds private `required_permission_forms: BTreeSet<PrincipalPermissionFormDescriptor>` (`{ DirectoryExclusive, FileReadWrite }`, excluding `ProjectConfigReadWrite` and `ImmutableReadOnlyFile`), `required_finality_modes: BTreeSet<FilesystemFinalityMode>` (`{ FilesystemFinalityMode::Resumable }`), `max_required_io_bytes: u64` (`REDB_INNER_FILESYSTEM_MAX_IO_BYTES`), and `call_deadline_ceiling_millis: u64` (`MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS` from [`crate::settings`], strictly inside `MIN_FILESYSTEM_CALL_DEADLINE_MILLIS..=MAX_FILESYSTEM_CALL_DEADLINE_MILLIS`).
//!     - Constructed infallibly via `RedbInnerFilesystemSelection::from_static_ceiling(params: RedbStaticInnerFilesystemParams) -> Self` (`MAX_CALL_DEADLINE_MILLIS`) or `RedbInnerFilesystemSelection::from_settings(params: RedbScopedInnerFilesystemParams<'_>) -> Self` (`params.settings.call_deadline_millis()`), or fallibly via `RedbInnerFilesystemSelection::try_new(params: RedbInnerFilesystemSelectionConstructorParams) -> RedbInnerFilesystemSelectionReturn`.
//!     - Exposes field accessors (`identifier`, `required_holder_scope`, `required_operations`, `required_path_forms`, `required_permission_forms`, `required_finality_modes`, `max_required_io_bytes`, `call_deadline_ceiling_millis`) and `fn verify_filesystem_declaration(&self, candidate: &FilesystemDeclaration) -> RedbInnerSelectionVerificationReturn`.
//!   - `RedbInnerAtRestCipherSelection` over [`at_rest_cipher_port::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::credential_forms`], and [`protocol_products::intent_and_voucher_forms`]:
//!     - Holds private `identifier: AtRestCipherIdentifier` (`AtRestCipherIdentifier::Aes256Gcm`), `required_suite: AtRestCipherSuiteIdentifier` (`AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag`), `required_operations: BTreeSet<AtRestCipherOperation>` (`BTreeSet::from(AtRestCipherOperation::ALL)`: `{ Seal, Open, Erase }`), and `required_purposes: BTreeSet<AtRestCustodyPurpose>` (`{ InFlightLease, SettledOutcomeSlot }`, strictly excluding `HolderKeyring` and `PairwiseReaderSync`).
//!     - Holds private `required_context_forms: BTreeSet<AtRestContextFormDescriptor>` (`{ InFlightLeaseEvm, InFlightLeasePq, SettledOutcomeMultiUseEvm, SettledOutcomeMultiUsePq, SettledOutcomeSingleUseEvm, SettledOutcomeSingleUsePq }`, covering both `EvmBytes20` and `ProtocolBytes64` principals while excluding all keyring and `Q17g` pairwise sync contexts).
//!     - Holds private `required_plaintext_target_kinds: BTreeSet<AtRestPlaintextTargetKind>` (`{ SecretBuffer, SingleUseBuffer, EnvelopeSecretKey, IssuanceSecret }`, unconditionally refusing all five `is_always_memory_only()` targets `DecryptedCredential`, `ReissueWitness`, `EncapsulatedKey`, `PieceGroupKey`, and `WrapCoins` per `CR-07`, and excluding public single-use forms `AllocatedDeploymentId`, `SignedIntent`, and `ClaimVoucher` persisted as `CanonicalPublicBytes`), plus `max_required_plaintext_bytes: usize` (`MAX_AT_REST_PLAINTEXT_BYTES`, matching `MAX_SECRET_BYTE_LENGTH` and `MAX_SINGLE_USE_BYTE_LENGTH`).
//!     - Constructed infallibly via `RedbInnerAtRestCipherSelection::from_canonical(params: RedbCanonicalInnerAtRestCipherParams) -> Self` or fallibly via `RedbInnerAtRestCipherSelection::try_new(params: RedbInnerAtRestCipherSelectionConstructorParams) -> RedbInnerAtRestCipherSelectionReturn`.
//!     - Exposes field accessors (`identifier`, `required_suite`, `required_operations`, `required_purposes`, `required_context_forms`, `required_plaintext_target_kinds`, `max_required_plaintext_bytes`) and `fn verify_at_rest_cipher_declaration(&self, candidate: &AtRestCipherDeclaration) -> RedbInnerSelectionVerificationReturn`.
//!   - Aggregate `RedbInnerFamilySelections`:
//!     - Holds private `clock: RedbInnerClockSelection`, `filesystem: RedbInnerFilesystemSelection`, and `at_rest_cipher: RedbInnerAtRestCipherSelection`.
//!     - Constructed infallibly via `RedbInnerFamilySelections::from_static_ceiling(params: RedbStaticInnerSelectionsParams) -> Self`, `RedbInnerFamilySelections::from_settings(params: RedbScopedInnerSelectionsParams<'_>) -> Self`, or `RedbInnerFamilySelections::from_selections(params: RedbInnerFamilySelectionsParams) -> Self`.
//!     - Exposes `const fn clock(&self) -> &RedbInnerClockSelection`, `const fn filesystem(&self) -> &RedbInnerFilesystemSelection`, `const fn at_rest_cipher(&self) -> &RedbInnerAtRestCipherSelection`, `fn declared_inner_families(&self) -> BTreeSet<RedbInnerFamilyKind>` (`BTreeSet::from(RedbInnerFamilyKind::ALL)`), and `fn verify_inner_declarations(&self, params: VerifyRedbInnerDeclarationsParams<'_>) -> RedbInnerSelectionVerificationReturn` over `VerifyRedbInnerDeclarationsParams<'a> { pub clock: &'a ClockDeclaration, pub filesystem: &'a FilesystemDeclaration, pub at_rest_cipher: &'a AtRestCipherDeclaration }`.
//! - Adapter member declaration and monotonic authority-scope narrowing value object over [`idempotency_store_port::declaration`], [`crate::settings`], and [`boundary_wrappers::idempotency_primitives`]:
//!   - `RedbIdempotencyStoreDeclaration` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!     - Holds private `scope_kind: RedbDeclarationScopeKind`, `member_declaration: IdempotencyStoreDeclaration` (`identifier: IdempotencyStoreIdentifier::Redb`, `supported_record_versions: BTreeSet::from(SettlementOutcomeRecordVersion::ALL)`, `max_fingerprint_slots: REDB_MAX_FINGERPRINT_SLOTS`, `max_single_use_custody_slots: REDB_MAX_SINGLE_USE_CUSTODY_SLOTS`, `max_saga_compensable_stages: REDB_MAX_SAGA_COMPENSABLE_STAGES`, `enforces_at_rest_secret_encryption: true`, `can_raise_post_admission_failure: true`, plus static-ceiling or holder-narrowed `supported_tables`, `supported_operations`, `lease_duration_bounds`, `retention_bounds`, and `max_scan_batch_records`).
//!     - Also holds private `holder_plan_params: Option<IdempotencyStorePlanParams>`, `call_deadline_millis: u64`, `inner_selections: RedbInnerFamilySelections`, `performs_irreversible_side_effect: bool` (`true`), `finality_mode: RedbFinalityMode` (`Resumable`), `crash_repetition_behavior: RedbCrashRepetitionBehavior` (`FencingTokenLeaseAndKeyReplay`), and `can_refuse_after_irreversible_effect: bool` (`false`, because ACID `redb` transactions either commit atomically or fail before mutation while returning unconsumed single-use inputs by move).
//!     - Constructed at boundaries via `RedbIdempotencyStoreDeclaration::try_new(params: RedbIdempotencyStoreDeclarationConstructorParams) -> RedbIdempotencyStoreDeclarationReturn` or from validated state through `declare_redb_idempotency_store` and `narrow_for_holder_settings`.
//!     - Exposes field and invariant accessors (`scope_kind`, `member_identifier`, `member_declaration`, `holder_plan_params`, `call_deadline_millis`, `inner_selections`, `performs_irreversible_side_effect`, `finality_mode`, `crash_repetition_behavior`, `can_raise_post_admission_failure`, `can_refuse_after_irreversible_effect`, and `enforces_at_rest_secret_encryption`).
//!     - Exposes monotonic holder narrowing `fn narrow_for_holder_settings(&self, settings: &RedbIdempotencyStoreSettings) -> RedbIdempotencyStoreDeclarationReturn` and custody policy classification `fn admits_custody_slot_form(&self, slot_form: SingleUseCustodySlotForm) -> RedbCustodySlotAdmissionReturn` (`Result<RedbCustodyStoragePolicy, RedbDeclarationError>`, delegating `MemoryOnly` secret refusal to `SingleUseCustodySlotForm::validate_custody_eligibility` from [`idempotency_store_port::declaration`]).
//! - Distinct pre-fold declaration refusal error (separate from `IdempotencyStoreError`, `RedbSettingsAdmissionError`, `RedbIdempotencyStoreError`, and runtime value refusals):
//!   - `RedbDeclarationError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, `From<IdempotencyStoreDeclarationError>`, `From<ClockDeclarationError>`, `From<FilesystemDeclarationError>`, `From<AtRestCipherDeclarationError>`, uniquely owned with zero `Arc`/`Rc`, zero raw secrets, and zero vendor `redb` types; `std::error::Error::source` returns `Some(inner)` solely on `IdempotencyStore(inner)`, `Clock(inner)`, `Filesystem(inner)`, and `AtRestCipher(inner)`):
//!     - Upstream port declaration error wrappers: `IdempotencyStore(IdempotencyStoreDeclarationError)`, `Clock(ClockDeclarationError)`, `Filesystem(FilesystemDeclarationError)`, and `AtRestCipher(AtRestCipherDeclarationError)`.
//!     - Boundary identifier admission: `UnknownIdentifierName { domain: RedbDeclarationDomain, unrecognized_name: String }`.
//!     - Member declaration invariant refusals: `UnexpectedMemberIdentifier { actual_identifier: IdempotencyStoreIdentifier }`, `UnsupportedRecordVersionSet`, `MemberSlotOrStageCeilingMismatch`, `PostAdmissionFailureFlagRequired`, `IrreversibleEffectFlagRequired`, `PostEffectRefusalForbidden`, `ScopePlanParamsMismatch { scope_kind: RedbDeclarationScopeKind }`, `StaticCapabilitySetNarrowed`, `HolderCapabilitySetMismatch`, `CallDeadlineOutOfBounds { min_millis: u64, max_millis: u64, actual_millis: u64 }`, and `InnerDeadlineMismatch { declaration_deadline_millis: u64, filesystem_deadline_millis: u64 }`.
//!     - Inner `clock-port` selection and verification refusals: `UnexpectedInnerClockIdentifier { actual_identifier: ClockIdentifier }`, `InvalidInnerClockAuthorityScope { expected_scope: ClockAuthorityScope, actual_scope: ClockAuthorityScope }`, `MissingInnerClockRequestForm { missing_form: ClockRequestForm }`, and `UnexpectedInnerClockRequestForm { unexpected_form: ClockRequestForm }`.
//!     - Inner `filesystem-port` identity, operation, and path refusals: `UnexpectedInnerFilesystemIdentifier { actual_identifier: FilesystemIdentifier }`, `InvalidInnerFilesystemHolderScope { expected_scope: FilesystemHolderScope, actual_scope: FilesystemHolderScope }`, `MissingInnerFilesystemOperation { missing_operation: FilesystemOperationKind }`, `UnexpectedInnerFilesystemOperation { unexpected_operation: FilesystemOperationKind }`, `MissingInnerFilesystemPathForm { missing_path_form: FilesystemPathFormDescriptor }`, and `UnexpectedInnerFilesystemPathForm { unexpected_path_form: FilesystemPathFormDescriptor }`.
//!     - Inner `filesystem-port` permission, finality, and capacity refusals: `MissingInnerFilesystemPermissionForm { missing_permission: PrincipalPermissionFormDescriptor }`, `UnexpectedInnerFilesystemPermissionForm { unexpected_permission: PrincipalPermissionFormDescriptor }`, `InvalidInnerFilesystemFinalitySet`, `InnerFilesystemIoCeilingMismatch { expected_bytes: u64, actual_bytes: u64 }`, `InnerFilesystemCapacityInsufficient { required_bytes: u64, supported_bytes: u64 }`, and `InnerFilesystemDeadlineInsufficient { required_millis: u64, supported_millis: u64 }`.
//!     - Inner `at-rest-cipher-port` selection and verification refusals: `UnexpectedInnerAtRestIdentifier { actual_identifier: AtRestCipherIdentifier }`, `InvalidInnerAtRestSuite { expected_suite: AtRestCipherSuiteIdentifier, actual_suite: AtRestCipherSuiteIdentifier }`, `MissingInnerAtRestOperation { missing_operation: AtRestCipherOperation }`, `DisallowedInnerAtRestPurpose { disallowed_purpose: AtRestCustodyPurpose }`, `MissingInnerAtRestPurpose { missing_purpose: AtRestCustodyPurpose }`, `DisallowedInnerAtRestContextForm { disallowed_form: AtRestContextFormDescriptor }`, `MissingInnerAtRestContextForm { missing_form: AtRestContextFormDescriptor }`, `MemoryOnlyAtRestTargetForbidden { target_kind: AtRestPlaintextTargetKind }`, `DisallowedInnerAtRestTargetKind { disallowed_target: AtRestPlaintextTargetKind }`, `MissingInnerAtRestTargetKind { missing_target: AtRestPlaintextTargetKind }`, and `InnerAtRestPlaintextCeilingInsufficient { required_bytes: usize, supported_bytes: usize }`.
//!     - Monotonic holder-scope authority narrowing refusals: `NamespaceNarrowingMismatch`, `TableScopeWideningRefused { disallowed_table: IdempotencyRecordTableKind }`, `OperationScopeWideningRefused { disallowed_operation: IdempotencyStoreOperationKind }`, `LeaseBoundsWideningRefused { parent_min_millis: u64, parent_max_millis: u64, requested_min_millis: u64, requested_max_millis: u64 }`, `RetentionBoundsWideningRefused { parent_min_millis: u64, parent_max_millis: u64, requested_min_millis: u64, requested_max_millis: u64 }`, `ScanBatchWideningRefused { parent_max_records: u16, requested_max_records: u16 }`, and `CallDeadlineWideningRefused { parent_deadline_millis: u64, requested_deadline_millis: u64 }`.
//! - Primary standalone four-slot function and named return/function aliases:
//!   - Named return aliases: `RedbInnerClockSelectionReturn = Result<RedbInnerClockSelection, RedbDeclarationError>`, `RedbInnerFilesystemSelectionReturn = Result<RedbInnerFilesystemSelection, RedbDeclarationError>`, `RedbInnerAtRestCipherSelectionReturn = Result<RedbInnerAtRestCipherSelection, RedbDeclarationError>`, `RedbInnerSelectionVerificationReturn = Result<(), RedbDeclarationError>`, `RedbCustodySlotAdmissionReturn = Result<RedbCustodyStoragePolicy, RedbDeclarationError>`, `RedbIdempotencyStoreDeclarationReturn = Result<RedbIdempotencyStoreDeclaration, RedbDeclarationError>`, and `DeclareRedbIdempotencyStoreReturn = Result<RedbIdempotencyStoreDeclaration, RedbDeclarationError>`.
//!   - `DeclareRedbIdempotencyStoreDeps {}` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, fieldless because pre-fold declaration construction and narrowing invoke zero runtime collaborators) and `DeclareRedbIdempotencyStoreParams {}` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, fieldless because the declaration scope and optional holder settings travel inside the closed payload sum so illegal scope-settings pairs are unrepresentable).
//!   - Closed payload sum `DeclareRedbIdempotencyStorePayload` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): `StaticFullCapability` (unnarrowed static `IdempotencyStoreIdentifier::Redb` capability ceiling) and `HolderScoped(RedbIdempotencyStoreSettings)` (holder-narrowed least-authority declaration bound to admitted settings from [`crate::settings`]).
//!   - `DeclareRedbIdempotencyStoreFn = fn(&DeclareRedbIdempotencyStoreDeps, DeclareRedbIdempotencyStoreParams, DeclareRedbIdempotencyStorePayload) -> DeclareRedbIdempotencyStoreReturn`, implemented by `pub fn declare_redb_idempotency_store(deps: &DeclareRedbIdempotencyStoreDeps, params: DeclareRedbIdempotencyStoreParams, payload: DeclareRedbIdempotencyStorePayload) -> DeclareRedbIdempotencyStoreReturn`.
//!   - Emits secret-free direct `tracing` adapter events only (zero durations or timers) naming `IdempotencyStoreIdentifier::Redb.name()` and the governing closed identifier spelling whenever a holder-scope narrowing widening attempt or inner-selection bound mismatch is refused, without logging raw secrets or untrusted strings, verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm` against `"adapter_idempotency_store_redb::declaration"` with bounded `max_records` and zero local subscriber, harness, lock, or warm-up.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `<Type>Overrides` (`Default`) and `build_<type>` builders for function slots and inner selections (`DeclareRedbIdempotencyStoreDeps`, `DeclareRedbIdempotencyStoreParams`, `RedbCanonicalInnerClockParams`, `RedbInnerClockSelectionConstructorParams` / `RedbInnerClockSelection`, `RedbStaticInnerFilesystemParams`, `RedbScopedInnerFilesystemParams` taking handed `&'a RedbIdempotencyStoreSettings` ahead of `overrides`, `RedbInnerFilesystemSelectionConstructorParams` / `RedbInnerFilesystemSelection`, `RedbCanonicalInnerAtRestCipherParams`, and `RedbInnerAtRestCipherSelectionConstructorParams` / `RedbInnerAtRestCipherSelection`).
//!   - Owned-object `<Type>Overrides` (`Default`) and `build_<type>` builders for aggregate inner selections, verification params, and member declarations (`RedbStaticInnerSelectionsParams`, `RedbScopedInnerSelectionsParams` taking handed `&'a RedbIdempotencyStoreSettings` ahead of `overrides`, `RedbInnerFamilySelectionsParams` / `RedbInnerFamilySelections`, `VerifyRedbInnerDeclarationsParams` taking handed `&'a ClockDeclaration`, `&'a FilesystemDeclaration`, and `&'a AtRestCipherDeclaration` ahead of `overrides`, and `RedbIdempotencyStoreDeclarationConstructorParams` / `RedbIdempotencyStoreDeclaration`).
//!   - Function mock `mock_declare_redb_idempotency_store` matching `DeclareRedbIdempotencyStoreFn`, and multi-sample seeded `proptest` strategy `arb_redb_idempotency_store_declaration` generating both `StaticFullCapability` and `HolderScoped` declarations over `arb_redb_idempotency_store_settings` from [`crate::settings`].
//!
//! Branches (`name`, `try_from_name`, and `TryFrom<&str>` across `RedbDeclarationDomain`, `RedbInnerFamilyKind`, `RedbDeclarationScopeKind`, `RedbFinalityMode`, `RedbCrashRepetitionBehavior`, and `RedbCustodyStoragePolicy`):
//! - `BRANCH-IDENTIFIER-SPELLING`: Condition: any closed variant of `RedbDeclarationDomain`, `RedbInnerFamilyKind`, `RedbDeclarationScopeKind`, `RedbFinalityMode`, `RedbCrashRepetitionBehavior`, or `RedbCustodyStoragePolicy` is queried via `name(self)`.
//!   Decision: exhaustive `match` with zero wildcard arms maps each variant to its distinct canonical lowercase snake-case `&'static str` spelling. Dependency: none.
//!   Outcome: returns the variant's distinct `&'static str` spelling.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary `name` matches one variant spelling in the target identifier's `ALL` slice (`TryFrom<&str>` delegates to `try_from_name`).
//!   Decision: total spelling scan across `ALL` locates the unique closed variant owning `name`. Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches no spelling in the target identifier's `ALL` slice.
//!   Decision: spelling scan exhausts `ALL` without a match and fails closed at the text boundary. Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(RedbDeclarationError::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//!
//! Branches (canonical closed-set and ordered-record ordering across `RedbDeclarationDomain`, `RedbInnerFamilyKind`, `RedbDeclarationScopeKind`, `RedbFinalityMode`, `RedbCrashRepetitionBehavior`, `RedbCustodyStoragePolicy`, `DeclareRedbIdempotencyStorePayload`, `RedbInnerClockSelection`, `RedbInnerFilesystemSelection`, `RedbInnerAtRestCipherSelection`, `RedbInnerFamilySelections`, and `RedbIdempotencyStoreDeclaration`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: closed-set identifiers (`ALL` slices), closed payload sum `DeclareRedbIdempotencyStorePayload`, inner selection descriptors, and `RedbIdempotencyStoreDeclaration` values are compared through `PartialOrd` or `Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` (with zero hand-written `Ord` implementations) orders every unit closed-set enum strictly in declaration order matching its `ALL` slice, orders `DeclareRedbIdempotencyStorePayload` by variant (`StaticFullCapability` ahead of `HolderScoped`) then carried settings, and orders inner selection and declaration structs lexicographically by declared fields. Dependency: `Ord::cmp`.
//!   Outcome: returns deterministic `std::cmp::Ordering` with every `ALL` slice and single-field variation strictly ascending.
//!
//! Branches (`RedbInnerClockSelection::from_canonical`, `try_new`, accessors, `expected_clock_declaration`, and `verify_clock_declaration`):
//! - `BRANCH-INNER-CLOCK-CANONICAL-AND-VALID`: Condition: `from_canonical` is called with `RedbCanonicalInnerClockParams {}`, or `try_new` receives `ClockIdentifier::OsClock`, `ClockAuthorityScope::WallAndMonotonicReadOnly`, and exact `required_request_forms == { ClockRequestForm::WallClockSample, ClockRequestForm::MonotonicSample }`.
//!   Decision: constructs `RedbInnerClockSelection` directly in `from_canonical` (with zero runtime check) or admits validated fields in `try_new`, exposing `identifier`, `required_authority_scope`, and `required_request_forms`. Dependency: none.
//!   Outcome: returns `RedbInnerClockSelection` or `Ok(RedbInnerClockSelection)` (and each accessor returns its stored field).
//! - `BRANCH-INNER-CLOCK-TRY-NEW-INVALID`: Condition: `try_new` receives `identifier != ClockIdentifier::OsClock`, `required_authority_scope != ClockAuthorityScope::WallAndMonotonicReadOnly`, a missing form from `{ WallClockSample, MonotonicSample }`, or any extra form outside `{ WallClockSample, MonotonicSample }` (such as `FreshnessWindowCheck` or `RetryBackoffWait`).
//!   Decision: enforces exact least-authority OS clock selection and fails closed on widened scope or unrequested forms. Dependency: none.
//!   Outcome: returns `Err(UnexpectedInnerClockIdentifier)`, `Err(InvalidInnerClockAuthorityScope)`, `Err(MissingInnerClockRequestForm)`, or `Err(UnexpectedInnerClockRequestForm)`.
//! - `BRANCH-INNER-CLOCK-EXPECTED-AND-VERIFY-VALID`: Condition: `expected_clock_declaration` constructs the expected `ClockDeclaration` via `ClockDeclaration::try_new`, or `verify_clock_declaration` inspects a `candidate: &ClockDeclaration` whose `identifier() == ClockIdentifier::OsClock`, `granted_authority_scope().permits_scope(WallAndMonotonicReadOnly)` holds, and `accepts_request_form` returns `true` for both `WallClockSample` and `MonotonicSample`.
//!   Decision: delegates expected-declaration construction to `ClockDeclaration::try_new` in [`clock_port::declaration`] and verifies candidate coverage of identifier, authority scope, and required request forms. Dependency: `ClockDeclaration::try_new`, `ClockDeclaration::{identifier, granted_authority_scope, accepts_request_form}`, and `ClockAuthorityScope::permits_scope` in [`clock_port::declaration`].
//!   Outcome: returns `Ok(ClockDeclaration)` or `Ok(())`.
//! - `BRANCH-INNER-CLOCK-VERIFY-REFUSED@v2`: Condition: `verify_clock_declaration` inspects a `candidate: &ClockDeclaration` whose `identifier() != self.identifier`, `!candidate.granted_authority_scope().permits_scope(self.required_authority_scope)`, or `!candidate.accepts_request_form(form)` for a required form.
//!   Decision: refuses insufficient inner clock declaration and emits a secret-free `tracing` bound-mismatch event naming `RedbInnerFamilyKind::Clock.name()`. Dependency: `ClockDeclaration::{identifier, granted_authority_scope, accepts_request_form}`, `ClockAuthorityScope::permits_scope`, and `tracing`.
//!   Outcome: returns `Err(UnexpectedInnerClockIdentifier)`, `Err(InvalidInnerClockAuthorityScope)`, or `Err(MissingInnerClockRequestForm)`.
//!
//! Branches (`RedbInnerFilesystemSelection::from_static_ceiling`, `from_settings`, `try_new`, accessors, and `verify_filesystem_declaration`):
//! - `BRANCH-INNER-FILESYSTEM-CANONICAL-AND-VALID`: Condition: `from_static_ceiling` uses `MAX_CALL_DEADLINE_MILLIS`, `from_settings` uses `params.settings.call_deadline_millis()`, or `try_new` receives `FilesystemIdentifier::Os`, `FilesystemHolderScope::JobAndIdempotencyStore`, exact required operations `{ EnsureScopedDirectory, ReadCommittedEntry, AtomicTempThenRenameWrite, RemoveScopedEntry }`, exact six required path forms (including four non-`SagaRun` `SameVolumeStagingTemp` variants), exact permission set `{ DirectoryExclusive, FileReadWrite }`, exact finality set `{ Resumable }`, `max_required_io_bytes == REDB_INNER_FILESYSTEM_MAX_IO_BYTES`, and `call_deadline_ceiling_millis` in `MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS`.
//!   Decision: constructs `RedbInnerFilesystemSelection` infallibly from static ceiling or admitted `RedbIdempotencyStoreSettings` (with zero runtime check) or admits validated fields in `try_new`, exposing every field accessor. Dependency: `RedbIdempotencyStoreSettings::call_deadline_millis` in [`crate::settings`].
//!   Outcome: returns `RedbInnerFilesystemSelection` or `Ok(RedbInnerFilesystemSelection)` (and each accessor returns its stored value).
//! - `BRANCH-INNER-FILESYSTEM-TRY-NEW-INVALID`: Condition: `try_new` receives an unexpected `identifier`, non-`JobAndIdempotencyStore` `required_holder_scope`, missing or extra operation, path form, permission form, or finality mode, `max_required_io_bytes != REDB_INNER_FILESYSTEM_MAX_IO_BYTES`, or `call_deadline_ceiling_millis` outside `MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS`.
//!   Decision: enforces strict `JobAndIdempotencyStore` least-authority confinement (excluding `ProjectConfigReadWrite`, content-addressed Merkle paths, `SagaRun` staging temps, and unrequested operations) and refuses out-of-bounds deadlines. Dependency: none.
//!   Outcome: returns `Err(RedbDeclarationError)` (`UnexpectedInnerFilesystemIdentifier`, `InvalidInnerFilesystemHolderScope`, `MissingInnerFilesystemOperation`, `UnexpectedInnerFilesystemOperation`, `MissingInnerFilesystemPathForm`, `UnexpectedInnerFilesystemPathForm`, `MissingInnerFilesystemPermissionForm`, `UnexpectedInnerFilesystemPermissionForm`, `InvalidInnerFilesystemFinalitySet`, `InnerFilesystemIoCeilingMismatch`, or `CallDeadlineOutOfBounds`).
//! - `BRANCH-INNER-FILESYSTEM-VERIFY-VALID`: Condition: `verify_filesystem_declaration` inspects a `candidate: &FilesystemDeclaration` matching `FilesystemIdentifier::Os` and `FilesystemHolderScope::JobAndIdempotencyStore`, containing every required operation, path form, permission form, and `Resumable` finality mode, and supporting `max_supported_io_bytes() >= self.max_required_io_bytes` and `max_supported_deadline_millis() >= self.call_deadline_ceiling_millis`.
//!   Decision: confirms the inner `filesystem-port` member declaration satisfies every holder-scoped path, permission, finality, I/O, and deadline requirement of `adapter-idempotency-store-redb`. Dependency: `FilesystemDeclaration` and `FilesystemFinalityDeclaration` accessors in [`filesystem_port::declaration`].
//!   Outcome: returns `Ok(())`.
//! - `BRANCH-INNER-FILESYSTEM-VERIFY-REFUSED@v2`: Condition: `verify_filesystem_declaration` finds mismatched identifier or holder scope, a missing required operation, path form, permission form, or `Resumable` finality mode, or insufficient `max_supported_io_bytes` or `max_supported_deadline_millis`.
//!   Decision: refuses the incompatible inner filesystem declaration and emits a secret-free `tracing` bound-mismatch event naming `RedbInnerFamilyKind::Filesystem.name()`. Dependency: `FilesystemDeclaration` accessors and `tracing`.
//!   Outcome: returns `Err(RedbDeclarationError)` (`UnexpectedInnerFilesystemIdentifier`, `InvalidInnerFilesystemHolderScope`, `MissingInnerFilesystemOperation`, `MissingInnerFilesystemPathForm`, `MissingInnerFilesystemPermissionForm`, `InvalidInnerFilesystemFinalitySet`, `InnerFilesystemCapacityInsufficient`, or `InnerFilesystemDeadlineInsufficient`).
//!
//! Branches (`RedbInnerAtRestCipherSelection::from_canonical`, `try_new`, accessors, and `verify_at_rest_cipher_declaration`):
//! - `BRANCH-INNER-AT-REST-CANONICAL-AND-VALID`: Condition: `from_canonical` is called with `RedbCanonicalInnerAtRestCipherParams {}`, or `try_new` receives `AtRestCipherIdentifier::Aes256Gcm`, `AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag`, all `AtRestCipherOperation::ALL` operations, exact purposes `{ InFlightLease, SettledOutcomeSlot }`, exact six lease/outcome `AtRestContextFormDescriptor` variants, exact four custody-protected target kinds `{ SecretBuffer, SingleUseBuffer, EnvelopeSecretKey, IssuanceSecret }`, and `max_required_plaintext_bytes == MAX_AT_REST_PLAINTEXT_BYTES`.
//!   Decision: constructs `RedbInnerAtRestCipherSelection` infallibly in `from_canonical` or admits validated fields in `try_new`, exposing every field accessor. Dependency: none.
//!   Outcome: returns `RedbInnerAtRestCipherSelection` or `Ok(RedbInnerAtRestCipherSelection)` (and each accessor returns its stored value).
//! - `BRANCH-INNER-AT-REST-TRY-NEW-MEMORY-ONLY-REFUSED`: Condition: `try_new` receives any `AtRestPlaintextTargetKind` with `target.is_always_memory_only() == true` (`DecryptedCredential`, `ReissueWitness`, `EncapsulatedKey`, `PieceGroupKey`, or `WrapCoins`).
//!   Decision: unconditionally refuses memory-only secret targets ahead of inner-selection admission (`CR-07`). Dependency: `AtRestPlaintextTargetKind::is_always_memory_only` in [`at_rest_cipher_port::declaration`].
//!   Outcome: returns `Err(RedbDeclarationError::MemoryOnlyAtRestTargetForbidden { target_kind })`.
//! - `BRANCH-INNER-AT-REST-TRY-NEW-INVALID`: Condition: `try_new` receives a non-`Aes256Gcm` identifier, suite mismatch, missing operation in `AtRestCipherOperation::ALL`, disallowed or missing purpose (`HolderKeyring` or `PairwiseReaderSync` refused), disallowed or missing context form, disallowed public single-use target (`AllocatedDeploymentId`, `SignedIntent`, or `ClaimVoucher`) or missing custody-protected target, or `max_required_plaintext_bytes != MAX_AT_REST_PLAINTEXT_BYTES`.
//!   Decision: enforces strict `InFlightLease` and `SettledOutcomeSlot` least-authority confinement and full `MAX_AT_REST_PLAINTEXT_BYTES` custody capacity. Dependency: `AtRestPlaintextTargetKind::is_always_memory_only` in [`at_rest_cipher_port::declaration`].
//!   Outcome: returns `Err(RedbDeclarationError)` (`UnexpectedInnerAtRestIdentifier`, `InvalidInnerAtRestSuite`, `MissingInnerAtRestOperation`, `DisallowedInnerAtRestPurpose`, `MissingInnerAtRestPurpose`, `DisallowedInnerAtRestContextForm`, `MissingInnerAtRestContextForm`, `DisallowedInnerAtRestTargetKind`, `MissingInnerAtRestTargetKind`, or `InnerAtRestPlaintextCeilingInsufficient`).
//! - `BRANCH-INNER-AT-REST-VERIFY-VALID`: Condition: `verify_at_rest_cipher_declaration` inspects a `candidate: &AtRestCipherDeclaration` matching `Aes256Gcm` and `Aes256Gcm96Nonce128Tag`, admitting all six required context forms and all four required custody-protected target kinds, and supporting `max_plaintext_bytes() >= self.max_required_plaintext_bytes` (relying on validated `AtRestCipherDeclaration` for cohesive `AtRestCipherOperation::ALL` coverage and `is_always_memory_only()` exclusion per `CR-07`).
//!   Decision: confirms the inner `at-rest-cipher-port` member declaration satisfies every required member, suite, context-form, target-kind, and plaintext-ceiling bound (`CR-07`). Dependency: `AtRestCipherDeclaration` accessors, `admits_context_form`, and `admits_plaintext_target_kind` in [`at_rest_cipher_port::declaration`].
//!   Outcome: returns `Ok(())`.
//! - `BRANCH-INNER-AT-REST-VERIFY-REFUSED@v2`: Condition: `verify_at_rest_cipher_declaration` finds mismatched member identifier or suite, unadmitted required context form or custody-protected target kind, or `candidate.max_plaintext_bytes() < self.max_required_plaintext_bytes`.
//!   Decision: refuses the incompatible inner at-rest cipher declaration and emits a secret-free `tracing` bound-mismatch event naming `RedbInnerFamilyKind::AtRestCipher.name()`. Dependency: `AtRestCipherDeclaration` accessors, `admits_context_form`, `admits_plaintext_target_kind`, and `tracing`.
//!   Outcome: returns `Err(RedbDeclarationError)` (`UnexpectedInnerAtRestIdentifier`, `InvalidInnerAtRestSuite`, `MissingInnerAtRestContextForm`, `MissingInnerAtRestTargetKind`, or `InnerAtRestPlaintextCeilingInsufficient`).
//!
//! Branches (`RedbInnerFamilySelections::from_static_ceiling`, `from_settings`, `from_selections`, accessors, `declared_inner_families`, and `verify_inner_declarations`):
//! - `BRANCH-INNER-SELECTIONS-CONSTRUCT-AND-ACCESS`: Condition: `from_static_ceiling`, `from_settings`, `from_selections`, field accessors (`clock`, `filesystem`, `at_rest_cipher`), or `declared_inner_families` is called.
//!   Decision: binds all three validated inner selections (`clock`, `filesystem`, `at_rest_cipher`) infallibly from static ceiling, `&RedbIdempotencyStoreSettings`, or `RedbInnerFamilySelectionsParams` (since each component already carries its invariants with zero runtime check) and returns `BTreeSet::from(RedbInnerFamilyKind::ALL)` from `declared_inner_families`. Dependency: `RedbInnerClockSelection::from_canonical`, `RedbInnerFilesystemSelection::{from_static_ceiling, from_settings}`, and `RedbInnerAtRestCipherSelection::from_canonical`.
//!   Outcome: returns `RedbInnerFamilySelections`, `&RedbInner*Selection`, or `BTreeSet<RedbInnerFamilyKind>`.
//! - `BRANCH-INNER-SELECTIONS-VERIFY-ALL-VALID`: Condition: `verify_inner_declarations` receives `VerifyRedbInnerDeclarationsParams { clock, filesystem, at_rest_cipher }` where all three inner verification calls return `Ok(())`.
//!   Decision: verifies `clock`, `filesystem`, and `at_rest_cipher` in canonical `RedbInnerFamilyKind::ALL` order. Dependency: `RedbInnerClockSelection::verify_clock_declaration`, `RedbInnerFilesystemSelection::verify_filesystem_declaration`, and `RedbInnerAtRestCipherSelection::verify_at_rest_cipher_declaration`.
//!   Outcome: returns `Ok(())`.
//! - `BRANCH-INNER-SELECTIONS-VERIFY-REFUSED`: Condition: any of `verify_clock_declaration`, `verify_filesystem_declaration`, or `verify_at_rest_cipher_declaration` returns `Err(error)`.
//!   Decision: fails closed at the earliest failing inner family in `RedbInnerFamilyKind::ALL` order and propagates `error` unchanged. Dependency: `RedbInnerClockSelection::verify_clock_declaration`, `RedbInnerFilesystemSelection::verify_filesystem_declaration`, and `RedbInnerAtRestCipherSelection::verify_at_rest_cipher_declaration`.
//!   Outcome: returns `Err(error)`.
//!
//! Branches (`RedbIdempotencyStoreDeclaration::try_new`, accessors, `narrow_for_holder_settings`, and `admits_custody_slot_form`):
//! - `BRANCH-DECLARATION-TRY-NEW-MEMBER-OR-FLAGS-INVALID`: Condition: `member_declaration.identifier() != IdempotencyStoreIdentifier::Redb`, `member_declaration.supported_record_versions() != &BTreeSet::from(SettlementOutcomeRecordVersion::ALL)`, `member_declaration.max_fingerprint_slots() != REDB_MAX_FINGERPRINT_SLOTS`, `member_declaration.max_single_use_custody_slots() != REDB_MAX_SINGLE_USE_CUSTODY_SLOTS`, `member_declaration.max_saga_compensable_stages() != REDB_MAX_SAGA_COMPENSABLE_STAGES`, `!member_declaration.can_raise_post_admission_failure()`, `!params.performs_irreversible_side_effect`, or `params.can_refuse_after_irreversible_effect`.
//!   Decision: enforces `IdempotencyStoreIdentifier::Redb` identity, retained `SettlementOutcomeRecordVersion` coverage, fixed adapter slot and saga-stage ceilings, post-admission failure reporting, irreversible ACID store classification, and zero post-effect refusals (relying on validated `IdempotencyStoreDeclaration` for mandatory at-rest encryption `CR-07`). Dependency: `IdempotencyStoreDeclaration` accessors in [`idempotency_store_port::declaration`].
//!   Outcome: returns `Err(UnexpectedMemberIdentifier)`, `Err(UnsupportedRecordVersionSet)`, `Err(MemberSlotOrStageCeilingMismatch)`, `Err(PostAdmissionFailureFlagRequired)`, `Err(IrreversibleEffectFlagRequired)`, or `Err(PostEffectRefusalForbidden)`.
//! - `BRANCH-DECLARATION-TRY-NEW-DEADLINE-OR-SCOPE-INVALID`: Condition: `params.call_deadline_millis` lies outside `MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS`, `params.call_deadline_millis != params.inner_selections.filesystem().call_deadline_ceiling_millis()`, `StaticFullCapability` carries `Some(_)` `holder_plan_params` or narrowed capability/bound/scan/deadline values below the static ceiling, or `HolderScoped` carries `None` `holder_plan_params`, mismatched `admitted_tables`/`admitted_operations`, or a `timing_policy` failing `validate_against_bounds(lease_duration_bounds, retention_bounds)`.
//!   Decision: enforces exact agreement between `scope_kind`, `member_declaration`, `holder_plan_params`, `call_deadline_millis`, and inner `filesystem-port` deadline ceiling. Dependency: `RetentionAndLeasePolicy::validate_against_bounds` and `IdempotencyStorePlanParams` / `IdempotencyStoreDeclaration` accessors in [`idempotency_store_port::declaration`].
//!   Outcome: returns `Err(CallDeadlineOutOfBounds)`, `Err(InnerDeadlineMismatch)`, `Err(ScopePlanParamsMismatch)`, `Err(StaticCapabilitySetNarrowed)`, `Err(HolderCapabilitySetMismatch)`, or `Err(IdempotencyStore(declaration_error))`.
//! - `BRANCH-DECLARATION-TRY-NEW-VALID-AND-ACCESSORS`: Condition: `params` satisfies all member-identity, mandatory at-rest encryption, finality/refusal-flag, deadline, inner-selection, and static-versus-holder scope invariants.
//!   Decision: constructs validated `RedbIdempotencyStoreDeclaration` and exposes every stored field and invariant accessor (`scope_kind`, `member_identifier`, `member_declaration`, `holder_plan_params`, `call_deadline_millis`, `inner_selections`, `performs_irreversible_side_effect`, `finality_mode`, `crash_repetition_behavior`, `can_raise_post_admission_failure`, `can_refuse_after_irreversible_effect`, `enforces_at_rest_secret_encryption`). Dependency: `IdempotencyStoreDeclaration` and `IdempotencyStorePlanParams` accessors in [`idempotency_store_port::declaration`].
//!   Outcome: returns `Ok(RedbIdempotencyStoreDeclaration)` (and each accessor returns its stored value or constant invariant).
//! - `BRANCH-NARROW-FOR-HOLDER-NAMESPACE-MISMATCH@v2`: Condition: `self.holder_plan_params` is `Some(existing)` and `settings.plan_params().namespace() != existing.namespace()`.
//!   Decision: refuses cross-namespace reassignment on an already holder-scoped declaration and emits a secret-free `tracing` bound-reached event naming `IdempotencyStoreIdentifier::Redb.name()`. Dependency: `RedbIdempotencyStoreSettings::plan_params` in [`crate::settings`] and `tracing`.
//!   Outcome: returns `Err(RedbDeclarationError::NamespaceNarrowingMismatch)`.
//! - `BRANCH-NARROW-FOR-HOLDER-CAPABILITY-WIDENING-REFUSED@v2`: Condition: namespace check passes, and `settings.plan_params().admitted_tables()` contains a table absent from `self.member_declaration.supported_tables()` or `settings.plan_params().admitted_operations()` contains an operation absent from `self.member_declaration.supported_operations()`.
//!   Decision: rejects any holder table or operation outside `self`'s admitted authority sets and emits a secret-free `tracing` bound-reached event naming the offending closed identifier. Dependency: `RedbIdempotencyStoreSettings::plan_params` and `tracing`.
//!   Outcome: returns `Err(RedbDeclarationError::TableScopeWideningRefused { disallowed_table })` or `Err(RedbDeclarationError::OperationScopeWideningRefused { disallowed_operation })`.
//! - `BRANCH-NARROW-FOR-HOLDER-BOUNDS-OR-DEADLINE-WIDENING-REFUSED@v2`: Condition: table and operation subsets hold, and `settings.lease_duration_bounds()` widens `[min_millis, max_millis]` outside `self`, `settings.retention_bounds()` widens `[min_millis, max_millis]` outside `self`, `settings.max_scan_batch_records() > self.member_declaration.max_scan_batch_records()`, or `settings.call_deadline_millis() > self.call_deadline_millis`.
//!   Decision: rejects any widening of lease bounds, retention bounds, scan-batch ceiling, or operational call deadline and emits a secret-free `tracing` bound-reached event naming `IdempotencyStoreIdentifier::Redb.name()`. Dependency: `RedbIdempotencyStoreSettings` accessors in [`crate::settings`], `LeaseDurationBounds` / `RetentionBounds` accessors in [`idempotency_store_port::declaration`], and `tracing`.
//!   Outcome: returns `Err(LeaseBoundsWideningRefused)`, `Err(RetentionBoundsWideningRefused)`, `Err(ScanBatchWideningRefused)`, or `Err(CallDeadlineWideningRefused)`.
//! - `BRANCH-NARROW-FOR-HOLDER-VALID`: Condition: `settings` satisfies namespace match (when `self` is `HolderScoped`) and monotonically narrows or preserves every table set, operation set, lease window, retention window, scan-batch ceiling, and call deadline relative to `self`.
//!   Decision: builds the narrowed `IdempotencyStoreDeclaration` via `IdempotencyStoreDeclaration::try_new` preserving `enforces_at_rest_secret_encryption: true` (`CR-07`), narrows inner `filesystem-port` deadline via `RedbInnerFamilySelections::from_settings`, and returns the `HolderScoped` `RedbIdempotencyStoreDeclaration`. Dependency: `IdempotencyStoreDeclaration::try_new` in [`idempotency_store_port::declaration`] and `RedbInnerFamilySelections::from_settings`.
//!   Outcome: returns `Ok(RedbIdempotencyStoreDeclaration)` with `scope_kind() == RedbDeclarationScopeKind::HolderScoped`.
//! - `BRANCH-CUSTODY-SLOT-MEMORY-ONLY-OR-INVALID-REFUSED`: Condition: `slot_form.validate_custody_eligibility()` returns `Err(declaration_error)` (including any `SecretCustodyClass::MemoryOnly` `SecretFormDescriptor` variant such as `DecryptedCredential`, `PieceGroupKey`, or `ProtocolWitness`, or out-of-bounds byte length).
//!   Decision: fails closed on memory-only secret custody (`CR-07`) or invalid slot bounds and propagates `declaration_error` intact. Dependency: `SingleUseCustodySlotForm::validate_custody_eligibility` in [`idempotency_store_port::declaration`].
//!   Outcome: returns `Err(RedbDeclarationError::IdempotencyStore(declaration_error))`.
//! - `BRANCH-CUSTODY-SLOT-ENCRYPTED-AT-REST`: Condition: `slot_form.validate_custody_eligibility()` succeeds and `slot_form.requires_at_rest_encryption()` is `true` (`IssuanceSecret` or secret-backed `CustodyProtected` `RawWrapper`).
//!   Decision: routes the custody slot exclusively through inner `at-rest-cipher-port` `Aes256Gcm` encryption (`CR-07`). Dependency: `SingleUseCustodySlotForm::{validate_custody_eligibility, requires_at_rest_encryption}` in [`idempotency_store_port::declaration`].
//!   Outcome: returns `Ok(RedbCustodyStoragePolicy::AtRestEncryptedViaAes256Gcm)`.
//! - `BRANCH-CUSTODY-SLOT-CANONICAL-PUBLIC`: Condition: `slot_form.validate_custody_eligibility()` succeeds and `slot_form.requires_at_rest_encryption()` is `false` (`PublicUnscoped` `RawWrapper`, `DeploymentAllocation`, `SignedIntent`, or `ClaimVoucher`).
//!   Decision: classifies non-secret single-use protocol artifacts for canonical public byte storage without conflating them with secret-bearing custody slots. Dependency: `SingleUseCustodySlotForm::{validate_custody_eligibility, requires_at_rest_encryption}` in [`idempotency_store_port::declaration`].
//!   Outcome: returns `Ok(RedbCustodyStoragePolicy::CanonicalPublicBytes)`.
//!
//! Branches (`declare_redb_idempotency_store`):
//! - `BRANCH-DECLARE-STATIC-FULL-CAPABILITY`: Condition: `payload` is `DeclareRedbIdempotencyStorePayload::StaticFullCapability`.
//!   Decision: constructs full-ceiling `LeaseDurationBounds` (`MIN_LEASE_DURATION_MILLIS..=MAX_LEASE_DURATION_MILLIS`), `RetentionBounds` (`MIN_RETENTION_DURATION_MILLIS..=MAX_RETENTION_DURATION_MILLIS`), full `IdempotencyStoreDeclaration` (`IdempotencyStoreIdentifier::Redb`, all tables, all eight operations, all retained record versions, `REDB_MAX_FINGERPRINT_SLOTS`, `REDB_MAX_SINGLE_USE_CUSTODY_SLOTS`, `REDB_MAX_SAGA_COMPENSABLE_STAGES`, `MAX_SCAN_BATCH_RECORDS`, `enforces_at_rest_secret_encryption: true`, `can_raise_post_admission_failure: true`), and static-ceiling `RedbInnerFamilySelections`, assembling `RedbIdempotencyStoreDeclaration` directly from that validated state without redundant `RedbIdempotencyStoreDeclaration::try_new` re-validation. Dependency: `LeaseDurationBounds::try_new`, `RetentionBounds::try_new`, `IdempotencyStoreDeclaration::try_new`, and `RedbInnerFamilySelections::from_static_ceiling`.
//!   Outcome: returns `Ok(RedbIdempotencyStoreDeclaration)` with `scope_kind() == RedbDeclarationScopeKind::StaticFullCapability` and `holder_plan_params().is_none()`.
//! - `BRANCH-DECLARE-HOLDER-SCOPED`: Condition: `payload` is `DeclareRedbIdempotencyStorePayload::HolderScoped(settings)`.
//!   Decision: derives the static full-capability declaration and delegates monotonic holder-scope narrowing to `narrow_for_holder_settings(&settings)` so holder tables, operations, lease/retention bounds, scan batch ceiling, and inner `filesystem-port` call deadline narrow strictly inside the static ceiling while preserving mandatory at-rest secret encryption (`CR-07`). Dependency: `RedbIdempotencyStoreDeclaration::narrow_for_holder_settings` and `RedbIdempotencyStoreSettings` in [`crate::settings`].
//!   Outcome: returns `Ok(RedbIdempotencyStoreDeclaration)` with `scope_kind() == RedbDeclarationScopeKind::HolderScoped` and `holder_plan_params() == Some(settings.plan_params())`.
//!
//! Branches (`RedbDeclarationError::fmt` for `std::fmt::Display` and `RedbDeclarationError::source` for `std::error::Error`):
//! - `BRANCH-ERROR-DISPLAY-SECRET-FREE`: Condition: any `RedbDeclarationError` variant is formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` formats closed identifier spellings (`name()`), numeric bounds, or delegated upstream port declaration diagnostics without reading or emitting raw secret bytes (`CR-07`). Dependency: `<Identifier>::name` and upstream error `Display` implementations.
//!   Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.
//! - `BRANCH-ERROR-SOURCE-DELEGATE`: Condition: `self` is `IdempotencyStore(inner)`, `Clock(inner)`, `Filesystem(inner)`, or `AtRestCipher(inner)` queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` exposes the carried upstream port declaration error reference as the underlying cause. Dependency: none.
//!   Outcome: returns `Some(inner)`.
//! - `BRANCH-ERROR-SOURCE-NONE`: Condition: `self` is any local validation, inner-selection, or authority-narrowing variant of `RedbDeclarationError` queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` reports no lower error source. Dependency: none.
//!   Outcome: returns `None`.

mod impls_declaration;
mod impls_error;
mod impls_identifiers;
mod impls_inner_cipher;
mod impls_inner_selections;
mod interface;
mod interface_error;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_declaration;
#[cfg(test)]
mod test_inner_cipher;
#[cfg(test)]
mod test_inner_selections;
#[cfg(test)]
mod test_narrow_and_custody;

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
use idempotency_store_port::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreDeclaration,
    IdempotencyStoreDeclarationConstructorParams, IdempotencyStoreIdentifier,
    IdempotencyStoreOperationKind, LeaseDurationBounds, LeaseDurationBoundsConstructorParams,
    MAX_LEASE_DURATION_MILLIS, MAX_RETENTION_DURATION_MILLIS, MAX_SCAN_BATCH_RECORDS,
    MIN_LEASE_DURATION_MILLIS, MIN_RETENTION_DURATION_MILLIS, RetentionBounds,
    RetentionBoundsConstructorParams,
};

use crate::settings::MAX_CALL_DEADLINE_MILLIS;

pub use self::interface::{
    DeclareRedbIdempotencyStoreDeps, DeclareRedbIdempotencyStoreFn,
    DeclareRedbIdempotencyStoreParams, DeclareRedbIdempotencyStorePayload,
    DeclareRedbIdempotencyStoreReturn, REDB_INNER_AT_REST_CONTEXT_FORMS_COUNT,
    REDB_INNER_AT_REST_PURPOSES_COUNT, REDB_INNER_AT_REST_TARGET_KINDS_COUNT,
    REDB_INNER_CLOCK_REQUEST_FORMS_COUNT, REDB_INNER_FILESYSTEM_MAX_IO_BYTES,
    REDB_INNER_FILESYSTEM_OPERATIONS_COUNT, REDB_INNER_FILESYSTEM_PATH_FORMS_COUNT,
    REDB_INNER_FILESYSTEM_PERMISSION_FORMS_COUNT, REDB_MAX_FINGERPRINT_SLOTS,
    REDB_MAX_SAGA_COMPENSABLE_STAGES, REDB_MAX_SINGLE_USE_CUSTODY_SLOTS,
    REDB_STORE_MAX_RELATIVE_PATH_DEPTH, RedbCanonicalInnerAtRestCipherParams,
    RedbCanonicalInnerClockParams, RedbCrashRepetitionBehavior,
    RedbCrashRepetitionBehaviorAdmissionReturn, RedbCustodySlotAdmissionReturn,
    RedbCustodyStoragePolicy, RedbCustodyStoragePolicyAdmissionReturn, RedbDeclarationDomain,
    RedbDeclarationDomainAdmissionReturn, RedbDeclarationError, RedbDeclarationScopeKind,
    RedbDeclarationScopeKindAdmissionReturn, RedbFinalityMode, RedbFinalityModeAdmissionReturn,
    RedbIdempotencyStoreDeclaration, RedbIdempotencyStoreDeclarationConstructorParams,
    RedbIdempotencyStoreDeclarationReturn, RedbInnerAtRestCipherSelection,
    RedbInnerAtRestCipherSelectionConstructorParams, RedbInnerAtRestCipherSelectionReturn,
    RedbInnerClockSelection, RedbInnerClockSelectionConstructorParams,
    RedbInnerClockSelectionReturn, RedbInnerFamilyKind, RedbInnerFamilyKindAdmissionReturn,
    RedbInnerFamilySelections, RedbInnerFamilySelectionsParams, RedbInnerFilesystemSelection,
    RedbInnerFilesystemSelectionConstructorParams, RedbInnerFilesystemSelectionReturn,
    RedbInnerSelectionVerificationReturn, RedbScopedInnerFilesystemParams,
    RedbScopedInnerSelectionsParams, RedbStaticInnerFilesystemParams,
    RedbStaticInnerSelectionsParams, VerifyRedbInnerDeclarationsParams,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    DeclareRedbIdempotencyStoreDepsOverrides, DeclareRedbIdempotencyStoreParamsOverrides,
    RedbCanonicalInnerAtRestCipherParamsOverrides, RedbCanonicalInnerClockParamsOverrides,
    RedbIdempotencyStoreDeclarationConstructorParamsOverrides,
    RedbIdempotencyStoreDeclarationOverrides,
    RedbInnerAtRestCipherSelectionConstructorParamsOverrides,
    RedbInnerAtRestCipherSelectionOverrides, RedbInnerClockSelectionConstructorParamsOverrides,
    RedbInnerClockSelectionOverrides, RedbInnerFamilySelectionsOverrides,
    RedbInnerFamilySelectionsParamsOverrides,
    RedbInnerFilesystemSelectionConstructorParamsOverrides, RedbInnerFilesystemSelectionOverrides,
    RedbScopedInnerFilesystemParamsOverrides, RedbScopedInnerSelectionsParamsOverrides,
    RedbStaticInnerFilesystemParamsOverrides, RedbStaticInnerSelectionsParamsOverrides,
    VerifyRedbInnerDeclarationsParamsOverrides, build_declare_redb_idempotency_store_deps,
    build_declare_redb_idempotency_store_params, build_redb_canonical_inner_at_rest_cipher_params,
    build_redb_canonical_inner_clock_params, build_redb_idempotency_store_declaration,
    build_redb_idempotency_store_declaration_constructor_params,
    build_redb_inner_at_rest_cipher_selection,
    build_redb_inner_at_rest_cipher_selection_constructor_params, build_redb_inner_clock_selection,
    build_redb_inner_clock_selection_constructor_params, build_redb_inner_family_selections,
    build_redb_inner_family_selections_params, build_redb_inner_filesystem_selection,
    build_redb_inner_filesystem_selection_constructor_params,
    build_redb_scoped_inner_filesystem_params, build_redb_scoped_inner_selections_params,
    build_redb_static_inner_filesystem_params, build_redb_static_inner_selections_params,
    build_verify_redb_inner_declarations_params, mock_declare_redb_idempotency_store,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_proptest::arb_redb_idempotency_store_declaration;

fn build_static_full_capability_declaration() -> DeclareRedbIdempotencyStoreReturn {
    let lease_duration_bounds =
        LeaseDurationBounds::try_new(LeaseDurationBoundsConstructorParams {
            min_millis: MIN_LEASE_DURATION_MILLIS,
            max_millis: MAX_LEASE_DURATION_MILLIS,
        })?;
    let retention_bounds = RetentionBounds::try_new(RetentionBoundsConstructorParams {
        min_millis: MIN_RETENTION_DURATION_MILLIS,
        max_millis: MAX_RETENTION_DURATION_MILLIS,
    })?;
    let member_declaration =
        IdempotencyStoreDeclaration::try_new(IdempotencyStoreDeclarationConstructorParams {
            identifier: IdempotencyStoreIdentifier::Redb,
            supported_tables: BTreeSet::from(IdempotencyRecordTableKind::ALL),
            supported_operations: BTreeSet::from(IdempotencyStoreOperationKind::ALL),
            supported_record_versions: BTreeSet::from(SettlementOutcomeRecordVersion::ALL),
            lease_duration_bounds,
            retention_bounds,
            max_fingerprint_slots: REDB_MAX_FINGERPRINT_SLOTS,
            max_single_use_custody_slots: REDB_MAX_SINGLE_USE_CUSTODY_SLOTS,
            max_saga_compensable_stages: REDB_MAX_SAGA_COMPENSABLE_STAGES,
            max_scan_batch_records: MAX_SCAN_BATCH_RECORDS,
            enforces_at_rest_secret_encryption: true,
            can_raise_post_admission_failure: true,
        })?;
    let inner_selections =
        RedbInnerFamilySelections::from_static_ceiling(RedbStaticInnerSelectionsParams {});

    Ok(RedbIdempotencyStoreDeclaration {
        scope_kind: RedbDeclarationScopeKind::StaticFullCapability,
        member_declaration,
        holder_plan_params: None,
        call_deadline_millis: MAX_CALL_DEADLINE_MILLIS,
        inner_selections,
        performs_irreversible_side_effect: true,
        finality_mode: RedbFinalityMode::Resumable,
        crash_repetition_behavior: RedbCrashRepetitionBehavior::FencingTokenLeaseAndKeyReplay,
        can_refuse_after_irreversible_effect: false,
    })
}

/// Constructs either the unnarrowed static full-capability [`RedbIdempotencyStoreDeclaration`] or a holder-narrowed least-authority declaration bound to admitted [`crate::settings::RedbIdempotencyStoreSettings`] (`XA-03`, `CR-07`).
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v2, CR-07@v3, BRANCH-DECLARE-STATIC-FULL-CAPABILITY, BRANCH-DECLARE-HOLDER-SCOPED, BRANCH-CUSTODY-SLOT-ENCRYPTED-AT-REST, BRANCH-CUSTODY-SLOT-CANONICAL-PUBLIC
/// // Contract: declare_redb_idempotency_store produces both StaticFullCapability and HolderScoped declarations enforcing mandatory at-rest encryption and classifying secret versus public custody slots.
/// // Arrange: fieldless deps/params, admitted holder settings with 4_000 ms call deadline, one IssuanceSecret custody slot, and one DeploymentAllocation slot.
/// // Act: invoke declare_redb_idempotency_store for StaticFullCapability and HolderScoped and classify both custody slots via admits_custody_slot_form.
/// // Assert: static declaration has no holder_plan_params, holder declaration narrows call_deadline_millis to 4_000 ms, IssuanceSecret requires Aes256Gcm encryption, and DeploymentAllocation uses CanonicalPublicBytes.
/// use adapter_idempotency_store_redb::declaration::{
///     DeclareRedbIdempotencyStoreDeps, DeclareRedbIdempotencyStoreParams,
///     DeclareRedbIdempotencyStorePayload, RedbCustodyStoragePolicy, RedbDeclarationError,
///     RedbDeclarationScopeKind, declare_redb_idempotency_store,
/// };
/// use adapter_idempotency_store_redb::settings::{
///     AdmitRedbIdempotencyStoreSettingsDeps, AdmitRedbIdempotencyStoreSettingsParams,
///     admit_redb_idempotency_store_settings,
/// };
/// use idempotency_store_port::declaration::SingleUseCustodySlotForm;
/// use protocol_products::credential_forms::IssuanceSecretFormDescriptor;
/// use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
///
/// // Arrange
/// let deps = DeclareRedbIdempotencyStoreDeps {};
/// let params = DeclareRedbIdempotencyStoreParams {};
/// let settings = admit_redb_idempotency_store_settings(
///     &AdmitRedbIdempotencyStoreSettingsDeps {},
///     AdmitRedbIdempotencyStoreSettingsParams {},
///     serde_json::json!({
///         "namespace": "surface.holder.stage",
///         "admitted_tables": ["stage_leases_and_outcomes"],
///         "admitted_operations": ["acquire_stage_lease", "settle_stage_outcome"],
///         "call_deadline_millis": 4000
///     }),
/// )
/// .expect("valid settings JSON admits cleanly");
/// let secret_slot = SingleUseCustodySlotForm::IssuanceSecret(
///     IssuanceSecretFormDescriptor::C12MpCat5Asset,
/// );
/// let public_slot = SingleUseCustodySlotForm::DeploymentAllocation(
///     DeploymentIdFormDescriptor::CanonicalBytes64,
/// );
///
/// // Act
/// let static_decl = declare_redb_idempotency_store(
///     &deps,
///     params,
///     DeclareRedbIdempotencyStorePayload::StaticFullCapability,
/// )?;
/// let holder_decl = declare_redb_idempotency_store(
///     &deps,
///     params,
///     DeclareRedbIdempotencyStorePayload::HolderScoped(settings),
/// )?;
/// let secret_policy = holder_decl.admits_custody_slot_form(secret_slot)?;
/// let public_policy = holder_decl.admits_custody_slot_form(public_slot)?;
///
/// // Assert
/// assert_eq!(
///     static_decl.scope_kind(),
///     RedbDeclarationScopeKind::StaticFullCapability
/// );
/// assert!(static_decl.holder_plan_params().is_none());
/// assert_eq!(
///     holder_decl.scope_kind(),
///     RedbDeclarationScopeKind::HolderScoped
/// );
/// assert_eq!(holder_decl.call_deadline_millis(), 4_000);
/// assert!(holder_decl.enforces_at_rest_secret_encryption());
/// assert_eq!(
///     secret_policy,
///     RedbCustodyStoragePolicy::AtRestEncryptedViaAes256Gcm
/// );
/// assert_eq!(public_policy, RedbCustodyStoragePolicy::CanonicalPublicBytes);
/// # Ok::<(), RedbDeclarationError>(())
/// ```
pub fn declare_redb_idempotency_store(
    deps: &DeclareRedbIdempotencyStoreDeps,
    params: DeclareRedbIdempotencyStoreParams,
    payload: DeclareRedbIdempotencyStorePayload,
) -> DeclareRedbIdempotencyStoreReturn {
    let DeclareRedbIdempotencyStoreDeps {} = *deps;
    let DeclareRedbIdempotencyStoreParams {} = params;

    match payload {
        DeclareRedbIdempotencyStorePayload::StaticFullCapability => {
            build_static_full_capability_declaration()
        }
        DeclareRedbIdempotencyStorePayload::HolderScoped(settings) => {
            let static_declaration = build_static_full_capability_declaration()?;
            static_declaration.narrow_for_holder_settings(&settings)
        }
    }
}
