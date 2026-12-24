//! Stateful in-memory `ICustodyPort` substitute simulating locked keyrings, failed upgrade decryption checks, and fresh-profile recovery alongside the reusable port-contract runner over [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], [`crate::call`], [`crate::reconcile`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], [`idempotency_store_port::declaration`], [`idempotency_store_port::error`], [`idempotency_store_port::port`], [`idempotency_store_port::acceptance`], [`idempotency_store_port::call`], and [`idempotency_store_port::port_substitute`].
//!
//! This `test-support` family-port folder sits at the top of `custody-port` behind `#[cfg(any(test, feature = "test-support"))]` with zero concrete, adapter, OS keystore, filesystem, or vendor dependencies, zero direct operating-system entropy reads, zero direct operating-system clock reads for any domain timestamp or branch decision (the monotonic `std::time::Instant` behind `duration_micros` times only the instrumentation, off `wasm32`), zero mock variants added to `CustodyIdentifier`, and zero `unsafe`, `panic!`, `unwrap`, or `expect` calls so `--features test-support` library targets lint clean.
//! It provides `CustodyPortSubstitute`, an explicit-state `ICustodyPort` substitute enforcing `DeviceRole::Root` confinement of `holder_seed`, root authority keys, publisher derivation seeds, and `R_Z`-erased single-use `IssuanceSecretProduct` material, encrypting stored secrets at rest via `KMAC256` authenticated ciphertexts scrubbed in place with `0_u8` on purge or replacement, rejecting `SecretCustodyClass::MemoryOnly` secrets and `Q17g` pairwise pairing algebras, verifying `IW-02`/`IW-04` re-derived commitments and held-envelope decryption before staging or retiring old blobs, and enforcing `IW-05` fresh-profile `Root` recovery and missing-envelope signaling.
//! Its per-key idempotency and in-flight `ResumeByKey` tables run inside synchronous single-mutex critical sections that drop the lock before returning ready futures so zero lock guard ever spans `.await`, paired with `CustodySubstituteSubjectFactory` and the reusable `run_custody_port_contract` runner verifying `CustodyPortSubstitute`, `adapter-custody-keyring` against deterministic fixtures and live keyrings, and end-to-end `XA-03` lapsed-lease reconciliation through `reconcile_custody` over `idempotency_store_port::call` and `IdempotencyStorePortSubstitute`.
#![cfg_attr(
    test,
    doc = "",
    doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`)."
)]
//!
//! Requirements:
//! - `IW-02@v2`
//! - `IW-04@v2`
//! - `IW-05@v2`
//! - `CR-07@v2`
//! - `XA-03@v2`
//!
//! Architectural surface and owned types (with zero shared word prefix or suffix across every closed enum's variants and zero per-function return wrapper on port methods):
//! - Wrapping-key, authentication-tag, `KMAC256` domain-separation, and port-contract timing constants:
//!   - `CUSTODY_SUBSTITUTE_WRAPPING_KEY_BYTES` (`32_usize`, fixed `256`-bit `SecretFormDescriptor::WrappingKey` byte length required by `CustodyPortSubstitute` and `CustodySubstituteSubjectFactory`) and `CUSTODY_SUBSTITUTE_AUTH_TAG_BYTES` (`16_usize`, `128`-bit `KMAC256` authentication tag width appended to every encrypted at-rest secret and `IssuanceSecretProduct` ciphertext).
//!   - `NIST SP 800-185` `KMAC256` customization tags within `MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH` (`256`) from [`boundary_wrappers::secret_wrapper`]: `CUSTODY_SUBSTITUTE_KEYSTREAM_CUSTOMIZATION` (`b"chaintorrent.custody-substitute.at-rest-stream.v1"`), `CUSTODY_SUBSTITUTE_TAG_CUSTOMIZATION` (`b"chaintorrent.custody-substitute.at-rest-tag.v1"`), `CUSTODY_SUBSTITUTE_DERIVATION_CUSTOMIZATION` (`b"chaintorrent.custody-substitute.derivation.v1"`), and `CUSTODY_SUBSTITUTE_FINGERPRINT_CUSTOMIZATION` (`b"chaintorrent.custody-substitute.fingerprint.v1"`), isolating at-rest counter-mode keystream blocks, authentication tags, deterministic public-commitment derivations, and per-key `InputFingerprint` digests.
//!   - `DEFAULT_CUSTODY_PORT_CONTRACT_SAMPLE_COUNT` (`4_u32`, within `MIN_CUSTODY_CONTRACT_SAMPLE_COUNT..=MAX_CUSTODY_CONTRACT_SAMPLE_COUNT` from [`crate::call`]), `CUSTODY_PORT_CONTRACT_LEASE_DURATION_MILLIS` (`60_000_u64`), and `CUSTODY_PORT_CONTRACT_RETENTION_DURATION_MILLIS` (`300_000_u64`, deterministic virtual-clock `RetentionAndLeasePolicy` durations driving `IdempotencyStorePortSubstitute` during `XA-03` reconciliation checks without wall-clock sleeps).
//! - Closed unit service-state and port-contract check identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in strictly ascending `Ord` order and total lowercase snake-case `const fn name(self) -> &'static str` via exhaustive `match`:
//!   - `CustodySubstituteState` (`Healthy`, `LockedKeyring`, `UpgradeIdentityMismatch`, `HeldEnvelopeDecryptionFailed`, `RecoveryPrincipalConflict`, `InterruptedInFlight`, `ContendedLease`, `BackingStoreOffline`, spellings `"healthy"`, `"locked_keyring"`, `"upgrade_identity_mismatch"`, `"held_envelope_decryption_failed"`, `"recovery_principal_conflict"`, `"interrupted_in_flight"`, `"contended_lease"`, and `"backing_store_offline"`), declaring explicit initial and transitionable outer-edge refusal, upgrade-verification failure, recovery conflict, and in-flight crash states that no valid request payload reaches on its own without adding mock variants to `CustodyIdentifier`.
//!   - `CustodyPortContractCheck` (`ProducerBaseline`, `ConsumerRefusals`, `RootRoleConfinement`, `SingleUseIssuanceStorage`, `EntitlementEnvelopePersistence`, `InPlaceUpgradeRollbackAndFinalization`, `FreshProfileRootRecovery`, `RevokedDeviceLocalPurge`, `OuterEdgeFaultHandling`, `LapsedLeaseReconciliation`, spellings `"producer_baseline"`, `"consumer_refusals"`, `"root_role_confinement"`, `"single_use_issuance_storage"`, `"entitlement_envelope_persistence"`, `"in_place_upgrade_rollback_and_finalization"`, `"fresh_profile_root_recovery"`, `"revoked_device_local_purge"`, `"outer_edge_fault_handling"`, and `"lapsed_lease_reconciliation"`).
//! - Uniquely owned secret-free thread-safe error types and named two-arm return aliases (`Send + Sync + 'static`, holding zero `Arc` or `Rc` handles and zero raw secret bytes):
//!   - `CustodySubstituteSetupError` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `source()` returning `None`), enumerating `InvalidWrappingKeyForm { actual_form: SecretFormDescriptor }` (over [`boundary_wrappers::secret_wrapper`]), `AllZeroWrappingKeyMaterial`, and `ZeroInitialTimestamp`, paired with `CustodyPortSubstituteTryNewReturn` (`Result<CustodyPortSubstitute, CustodySubstituteSetupError>`) and `CustodySubstituteSubjectFactoryTryNewReturn` (`Result<CustodySubstituteSubjectFactory, CustodySubstituteSetupError>`).
//!   - `CustodySubstituteMemberError` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `source()` returning `None`), boxed as `OpaqueMemberError` inside `CustodyError` from [`crate::error`] (recoverable by reference via `CustodyError::downcast_member_source::<CustodySubstituteMemberError>()` and `std::error::Error::source` downcasting):
//!     Enumerates `KeyringLocked { operation_kind: CustodyOperationKind, user_presence_mode: CustodyUserPresenceMode }`, `BackingStoreUnavailable { operation_kind: CustodyOperationKind }`, `InFlightMutationInterrupted { operation_kind: CustodyOperationKind }`, `MissingCustodiedRecord { device_role: DeviceRole, record_kind: CustodyRecordKind }`, `CipherIntegrityCorrupted { record_kind: CustodyRecordKind }`, `KeyGenerationOverflow { last_generation: u64 }`, and `FencingSequenceExhausted { last_token: FencingToken }` over [`crate::declaration`] and [`boundary_wrappers::idempotency_primitives`].
//!   - `CustodyPortContractError` (move-only `!Clone`, `!Copy`, form-descriptor-only `Debug` and `Display`, `PartialEq`, `Eq`, `std::error::Error`, `Send + Sync + 'static`, boxing multi-field callee errors and unconsumed wrapper containers below Clippy's `result_large_err` and `large_enum_variant` ceilings), paired with `CustodyPortContractReturn` (`Result<CustodyPortContractReport, CustodyPortContractError>`):
//!     - Parameter, setup, and delegated-contract variants: `SampleCountOutOfBounds { actual_count: u32, min_count: u32, max_count: u32 }`, `ZeroInitialTimestamp`, `SubjectSetup { check: CustodyPortContractCheck, source: CustodyError }`, `ProducerBaseline(Box<CustodyProducerContractError>)` ([`crate::call`]), `ConsumerRefusals(Box<CustodyConsumerContractError>)` ([`crate::call`]), `PortCall { check: CustodyPortContractCheck, operation_kind: CustodyOperationKind, source: CustodyError }` ([`crate::error`]), `ReconcileCall { check: CustodyPortContractCheck, source: Box<CustodyReconcileError> }` ([`crate::reconcile`]), and `IdempotencyStoreSetup { check: CustodyPortContractCheck, source: Box<IdempotencyStoreError> }` ([`idempotency_store_port::error`]).
//!     - Refusal-classification, single-use move-recovery, and state-invariant variants: `ExpectedRefusalAbsent { check: CustodyPortContractCheck, operation_kind: CustodyOperationKind, expected_detail_kind: CustodyRefusalDetailKind }`, `DispositionOrDetailMismatch { check: CustodyPortContractCheck, operation_kind: CustodyOperationKind, expected_disposition: CustodyDisposition, actual_disposition: CustodyDisposition, expected_detail_kind: Option<CustodyRefusalDetailKind>, actual_detail_kind: Option<CustodyRefusalDetailKind> }`, `UnconsumedRecoveryMismatch { check: CustodyPortContractCheck, operation_kind: CustodyOperationKind, expected_inputs: Box<CustodyUnconsumedInputs>, actual_inputs: Box<CustodyUnconsumedInputs> }`, and `StateInvariantBroken { check: CustodyPortContractCheck, operation_kind: CustodyOperationKind }`.
//! - Stateful in-memory substitute `CustodyPortSubstitute` (`Clone`, metadata-only `std::fmt::Debug`, `Send + Sync + 'static`) implementing `ICustodyPort` from [`crate::port`]:
//!   - Constructed at unvalidated setup boundaries via `CustodyPortSubstitute::try_new(params: CustodyPortSubstituteConstructorParams) -> CustodyPortSubstituteTryNewReturn` (`CustodyPortSubstituteConstructorParams { pub declaration: CustodyMemberDeclaration, pub initial_state: CustodySubstituteState, pub initial_unix_millis: u64, pub wrapping_key: SecretWrapper }`, `Clone`, form-descriptor-only `Debug`, `PartialEq`, `Eq`), and infallibly from a validated factory via `CustodyPortSubstitute::from_subject_factory(params: CustodySubstituteFromFactoryParams) -> Self` (`CustodySubstituteFromFactoryParams { pub factory: CustodySubstituteSubjectFactory, pub initial_state: CustodySubstituteState, pub initial_unix_millis: std::num::NonZeroU64 }`, `Clone`, form-descriptor-only `Debug`, `PartialEq`, `Eq`).
//!   - Synchronizes mutable keyring, staged-upgrade, entitlement-envelope, encrypted-issuance-secret, and per-key idempotency/in-flight tables behind one `Arc<std::sync::Mutex<...>>` (recovering poisoned guards via `std::sync::PoisonError::into_inner` and dropping the guard ahead of returning `Box::pin(std::future::ready(...))` so zero lock guard ever spans `.await`), maintaining deterministic `BTreeMap` and `BTreeSet` collections keyed by `DeviceRole`, `RecipientEnvelopeAlgebra`, `CustodyBlobHeader`, `StageIdempotencyKey`, and canonical identity bytes (zero `HashMap` or `HashSet`).
//!   - Encrypts custodied secret buffers and committed `IssuanceSecretProduct` bytes at rest via counter-mode `KMAC256` keystream blocks and a `16`-byte `KMAC256` authentication tag derived through `wrapping_key.keyed_digest`, commits move-only `IssuanceSecretProduct` and `SingleUseWrapper` presence-confirmation nonces via `SingleUseCommitMode::DurableStoreCustody` only after every pre-custody check succeeds, and overwrites replaced or purged secret buffers and ciphertexts in place with `0_u8` (`IW-04`, `CR-07`).
//!   - Fixed three-argument control and snapshot methods (`(&self, params, payload)`):
//!     - `transition_service_state(&self, params: TransitionCustodySubstituteStateParams, payload: TransitionCustodySubstituteStatePayload) -> CustodySubstituteStateTransitioned` (`TransitionCustodySubstituteStateParams { pub target_state: CustodySubstituteState }`, fieldless `TransitionCustodySubstituteStatePayload`, returning `CustodySubstituteStateTransitioned { pub previous_state: CustodySubstituteState, pub active_state: CustodySubstituteState }`).
//!     - `inspect_snapshot(&self, params: InspectCustodySubstituteSnapshotParams, payload: InspectCustodySubstituteSnapshotPayload) -> CustodySubstituteSnapshot` (fieldless `InspectCustodySubstituteSnapshotParams` and `InspectCustodySubstituteSnapshotPayload`, returning `CustodySubstituteSnapshot { pub declaration: CustodyMemberDeclaration, pub active_state: CustodySubstituteState, pub active_wrapping_key_generation: u64, pub retired_wrapping_key_count: u32, pub active_blob_count: usize, pub staged_upgrade_blob_count: usize, pub entitlement_envelope_count: usize, pub encrypted_issuance_secret_count: u32, pub erased_secret_buffer_count: u32, pub in_flight_key_count: usize, pub settled_key_count: usize }` with zero raw secret or principal bytes).
//!   - Direct workspace `tracing` instrumentation runs every `ICustodyPort::invoke`, including every irreversible effect it simulates, inside `tracing::info_span!("custody_substitute_invoke", ...)` (`CR-07`, `XA-03`).
//!     The span carries `run_key` (lowercase hex of `payload.idempotency_key.correlation_id()`), `stage_identifier` (lowercase hex of `payload.idempotency_key.stage_identity_digest()`), the member identifier `member = declaration.identifier().name()`, `operation = params.plan_params.operation_kind().name()`, `device_role = params.plan_params.device_role().name()`, `is_resume_by_key = payload.envelope.is_resume_by_key()`, and `active_state = active_state.name()`.
//!     Every exit branch emits one structured outcome event inside that span carrying `operation` and `duration_micros`, the elapsed time of the invocation measured with `std::time::Instant` off `wasm32` and `0_u64` on `wasm32`. The success event also carries `outcome = "ok"`.
//!     Every error event also carries `disposition`, `refusal_detail_kind`, `refusal_detail` (the `CustodyRefusalDetail` rendered as identifiers and form descriptors), `failed_capability`, and `recovery_action`. For a member-source error `refusal_detail_kind` and `refusal_detail` are `"member_source"`, and the source's own text is never emitted.
//!     A refusal on a reached bound also emits a structured event naming the governing bound in its `setting` field: `MAX_CUSTODY_OPERATION_BLOB_HEADERS`, `MAX_CUSTODY_UPGRADE_HELD_ENVELOPES`, or `MAX_CUSTODY_RECOVERY_ENVELOPES` for a collection, `MIN_SECRET_BYTE_LENGTH` or `MAX_SECRET_BYTE_LENGTH` for a secret byte length, and `MIN_SINGLE_USE_BYTE_LENGTH` or `MAX_SINGLE_USE_BYTE_LENGTH` for a single-use byte length.
//!     `#[cfg(test)]` verification of the span, every outcome event, and every `setting` event is exclusively via `telemetry_capture::capture::arm`, with zero local subscriber, warm-up loop, or harness.
//! - Cohesive `dyn`-compatible port-contract subject harness, `CustodySubstituteSubjectFactory`, reusable `run_custody_port_contract`, and `mock.rs` builders:
//!   - `ICustodyPortContractFaultController: Send + Sync` (`SharedCustodyPortContractFaultController = std::sync::Arc<dyn ICustodyPortContractFaultController>`) declaring fixed three-argument `fn set_fault_state(&self, params: SetCustodyContractFaultStateParams, payload: SetCustodyContractFaultStatePayload) -> SetCustodyContractFaultStateReturn` (`Result<CustodySubstituteState, CustodyError>` over `SetCustodyContractFaultStateParams { pub target_state: CustodySubstituteState }` and fieldless `SetCustodyContractFaultStatePayload`).
//!   - `PreparedCustodyPortContractSubject` (`Clone`, metadata-only `std::fmt::Debug`, `Send + Sync + 'static`, `{ pub member: CustodyCallMember, pub fault_controller: Option<SharedCustodyPortContractFaultController> }` over [`crate::call`]).
//!     Rationale: keeping `fault_controller` optional allows `CustodyPortSubstitute` and deterministic fixture-backed `adapter-custody-keyring` harnesses to execute injected outer-edge fault states while live OS keystore verification passes `None` and proves all healthy, invalid-input, upgrade, recovery, purge, and reconciliation contracts without simulating impossible keystore hardware faults.
//!   - `ICustodyPortContractSubjectFactory: Send + Sync` (`SharedCustodyPortContractSubjectFactory = std::sync::Arc<dyn ICustodyPortContractSubjectFactory>`) declaring fixed three-argument `fn prepare_port_contract_subject(&self, params: PrepareCustodyPortContractSubjectParams, payload: PrepareCustodyPortContractSubjectPayload) -> PrepareCustodyPortContractSubjectReturn` (`Result<PreparedCustodyPortContractSubject, CustodyError>` over `PrepareCustodyPortContractSubjectParams { pub initial_state: CustodySubstituteState, pub initial_unix_millis: u64 }` and fieldless `PrepareCustodyPortContractSubjectPayload`).
//!   - `CustodySubstituteSubjectFactory` (`Clone`, form-descriptor-only `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`), constructed via `CustodySubstituteSubjectFactory::try_new(params: CustodySubstituteSubjectFactoryConstructorParams) -> CustodySubstituteSubjectFactoryTryNewReturn` (`{ pub declaration: CustodyMemberDeclaration, pub default_initial_unix_millis: u64, pub wrapping_key: SecretWrapper }`), exposing `declaration(&self) -> &CustodyMemberDeclaration`, `const fn default_initial_unix_millis(&self) -> u64`, `const fn default_initial_nonzero_unix_millis(&self) -> std::num::NonZeroU64`, and implementing `ICustodyPortContractSubjectFactory`.
//!   - Four-slot asynchronous reusable port-contract runner (returning `CustodyPortContractFuture<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = CustodyPortContractReturn> + Send + 'a>>` so `run_custody_port_contract` composes directly with `call_custody`, `run_custody_producer_contract`, `run_custody_consumer_contract`, `reconcile_custody`, and `call_idempotency_store` across `.await` without a custom thread-park executor):
//!     - `CustodyPortContractDeps` (`Clone`, metadata-only `std::fmt::Debug`, `Send + Sync + 'static`, `{ pub subject_factory: SharedCustodyPortContractSubjectFactory }`), `CustodyPortContractParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `{ pub seed: u64, pub sample_count: u32, pub initial_unix_millis: u64 }`), fieldless `CustodyPortContractPayload` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), `CustodyPortContractReport` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `{ pub member_identifier: CustodyIdentifier, pub verified_check_count: u16, pub verified_case_count: u32, pub outer_edge_fault_checks_executed: bool }`), and `RunCustodyPortContractFn` (`for<'a> fn(&'a CustodyPortContractDeps, CustodyPortContractParams, CustodyPortContractPayload) -> CustodyPortContractFuture<'a>`).
//!     - `pub fn run_custody_port_contract<'a>(deps: &'a CustodyPortContractDeps, params: CustodyPortContractParams, payload: CustodyPortContractPayload) -> CustodyPortContractFuture<'a>`.
//!   - Owned-object `*Overrides` (`#[derive(Default)]`) and `build_*` builders plus standalone function mock in `mock.rs` (with zero enum builders on closed sums):
//!     - Substitute and control builders: `CustodyPortSubstituteConstructorParams`, `build_custody_port_substitute` (real substitute instance), `CustodySubstituteFromFactoryParams`, `CustodySubstituteSubjectFactoryConstructorParams`, `build_custody_substitute_subject_factory` (real factory instance), `TransitionCustodySubstituteStateParams`, `TransitionCustodySubstituteStatePayload`, `CustodySubstituteStateTransitioned`, `InspectCustodySubstituteSnapshotParams`, `InspectCustodySubstituteSnapshotPayload`, and `CustodySubstituteSnapshot`.
//!     - Harness and runner builders: `SetCustodyContractFaultStateParams`, `SetCustodyContractFaultStatePayload`, `PrepareCustodyPortContractSubjectParams`, `PrepareCustodyPortContractSubjectPayload`, `PreparedCustodyPortContractSubject` (taking handed `member: CustodyCallMember` ahead of `overrides`), `CustodyPortContractDeps` (taking handed `subject_factory: SharedCustodyPortContractSubjectFactory` ahead of `overrides`), `CustodyPortContractParams`, `CustodyPortContractPayload`, and `CustodyPortContractReport`.
//!     - Standalone function mock `mock_run_custody_port_contract` implementing `RunCustodyPortContractFn` with identical signature, zero extra parameters, and zero call-recording state, returning a boxed ready `Send` future resolving to `Ok(CustodyPortContractReport)` built from default valid values.
//!
//! Branches (`CustodySubstituteState`, `CustodyPortContractCheck`, and ordered contract records canonical `Ord` ordering and identifier spelling):
//! - `BRANCH-SUBSTITUTE-CLOSED-SET-ORDER-AND-SPELLING`:
//!   Condition: `ALL` on `CustodySubstituteState` and `CustodyPortContractCheck` is queried via `name(self)` and compared across adjacent pairs and `BTreeSet` insertion, and ordered records (`TransitionCustodySubstituteStateParams`, `TransitionCustodySubstituteStatePayload`, `CustodySubstituteStateTransitioned`, `InspectCustodySubstituteSnapshotParams`, `InspectCustodySubstituteSnapshotPayload`, `SetCustodyContractFaultStateParams`, `SetCustodyContractFaultStatePayload`, `PrepareCustodyPortContractSubjectParams`, `PrepareCustodyPortContractSubjectPayload`, `CustodyPortContractParams`, `CustodyPortContractPayload`, `CustodyPortContractReport`) are compared across single-field differences and `BTreeSet` insertion.
//!   Decision: exhaustive `match` maps each closed variant to its distinct canonical lowercase snake-case `&'static str` spelling, and derived `Ord` ranks `ALL` in strictly ascending declaration order and orders every record deterministically by fields in declared order without `HashSet` or `HashMap`.
//!   Dependency: `Ord::cmp` and `<Identifier>::name`.
//!   Outcome: returns distinct static spellings, and `ALL` and `BTreeSet` iteration orders match deterministically across runs.
//!
//! Branches (secret-free `Debug`, `Display`, and `std::error::Error::source` across substitute, factory, harness, snapshot, and error types):
//! - `BRANCH-SUBSTITUTE-DIAGNOSTICS-SECRET-FREE`:
//!   Condition: `CustodyPortSubstitute`, `CustodyPortSubstituteConstructorParams`, `CustodySubstituteFromFactoryParams`, `CustodySubstituteSubjectFactory`, `CustodySubstituteSubjectFactoryConstructorParams`, `CustodySubstituteSnapshot`, `PreparedCustodyPortContractSubject`, `CustodyPortContractDeps`, `CustodySubstituteSetupError`, `CustodySubstituteMemberError`, or `CustodyPortContractError` is formatted via `std::fmt::Debug` or `std::fmt::Display`.
//!   Decision: formats `CustodyMemberDeclaration`, closed state/check/operation/role/disposition spellings (`name()`), `SecretWrapper::form_descriptor`, form-descriptor-only `CustodyUnconsumedInputs`, and numeric counters or timestamps alone without requiring `Debug` on trait objects and without reading or emitting any raw secret byte (`CR-07`).
//!   Dependency: `CustodySubstituteState::name`, `CustodyPortContractCheck::name`, `SecretWrapper::form_descriptor` from [`boundary_wrappers::secret_wrapper`], `CustodyError::fmt` from [`crate::error`], and `std::fmt::Formatter::debug_struct`.
//!   Outcome: writes secret-free diagnostic text and returns `std::fmt::Result`.
//! - `BRANCH-SUBSTITUTE-ERROR-SOURCE-DELEGATION`:
//!   Condition: `std::error::Error::source(&self)` is called on `CustodySubstituteSetupError`, `CustodySubstituteMemberError`, or any variant of `CustodyPortContractError`.
//!   Decision: exhaustive `match` returns `None` on `CustodySubstituteSetupError`, `CustodySubstituteMemberError`, and local `CustodyPortContractError` variants (`SampleCountOutOfBounds`, `ZeroInitialTimestamp`, `ExpectedRefusalAbsent`, `DispositionOrDetailMismatch`, `UnconsumedRecoveryMismatch`, `StateInvariantBroken`), and returns `Some(source)` on callee-error variants (`SubjectSetup`, `ProducerBaseline`, `ConsumerRefusals`, `PortCall`, `ReconcileCall`, `IdempotencyStoreSetup`) preserving typed reference downcasting without altering opaque sources.
//!   Dependency: `std::error::Error` across [`crate::error`], [`crate::call`], [`crate::reconcile`], and [`idempotency_store_port::error`].
//!   Outcome: returns `Some(&dyn std::error::Error)` on callee-error arms and `None` on local arms.
//!
//! Branches (`CustodyPortSubstitute::try_new`, `CustodyPortSubstitute::from_subject_factory`, and `CustodySubstituteSubjectFactory::try_new`):
//! - `BRANCH-SETUP-REFUSE-ZERO-INITIAL-TIMESTAMP`:
//!   Condition: `params.initial_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS` (`0_u64`) on `CustodyPortSubstitute::try_new`, or `params.default_initial_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS` (`0_u64`) on `CustodySubstituteSubjectFactory::try_new`.
//!   Decision: rejects uninitialized zero initial timestamp ahead of wrapping-key inspection and drops `params.wrapping_key` with zeroize-on-drop scrubbing (`CR-07`, `XA-03`).
//!   Dependency: `MIN_ISSUED_AT_UNIX_MILLIS` from [`boundary_wrappers::idempotency_primitives`] and `SecretWrapper::drop` from [`boundary_wrappers::secret_wrapper`].
//!   Outcome: returns `Err(CustodySubstituteSetupError::ZeroInitialTimestamp)`.
//! - `BRANCH-SETUP-REFUSE-INVALID-WRAPPING-KEY-FORM`:
//!   Condition: initial timestamp is `>= MIN_ISSUED_AT_UNIX_MILLIS`, and `params.wrapping_key.form_descriptor() != SecretFormDescriptor::WrappingKey { declared_byte_length: CUSTODY_SUBSTITUTE_WRAPPING_KEY_BYTES }`.
//!   Decision: refuses non-`WrappingKey`, `MemoryOnly`, or wrong-width wrapping keys ahead of reading key bytes and drops `params.wrapping_key` with zeroization (`IW-02`, `CR-07`).
//!   Dependency: `SecretWrapper::form_descriptor` and `SecretFormDescriptor::WrappingKey` from [`boundary_wrappers::secret_wrapper`].
//!   Outcome: returns `Err(CustodySubstituteSetupError::InvalidWrappingKeyForm { actual_form })`.
//! - `BRANCH-SETUP-REFUSE-ALL-ZERO-WRAPPING-KEY`:
//!   Condition: initial timestamp and wrapping-key form hold, and every byte of `params.wrapping_key.expose_secret_bytes()` equals `0_u8`.
//!   Decision: refuses all-zero degenerate wrapping-key material so at-rest `KMAC256` custody encryption never runs under a cleared key (`CR-07`).
//!   Dependency: `SecretWrapper::expose_secret_bytes` from [`boundary_wrappers::secret_wrapper`].
//!   Outcome: returns `Err(CustodySubstituteSetupError::AllZeroWrappingKeyMaterial)`.
//! - `BRANCH-SETUP-VALID-CONSTRUCTED`:
//!   Condition: initial timestamp is `>= MIN_ISSUED_AT_UNIX_MILLIS`, `params.wrapping_key` is a non-zero `32`-byte `SecretFormDescriptor::WrappingKey` (or `from_subject_factory` receives a validated `CustodySubstituteSubjectFactory` and `std::num::NonZeroU64`).
//!   Decision: initializes `CustodyPortSubstitute` at `MIN_CUSTODY_KEY_GENERATION` (`1_u64`) with empty deterministic `BTreeMap`/`BTreeSet` custody tables and `initial_state` behind one `Arc<std::sync::Mutex<...>>` (or stores validated fields inside `CustodySubstituteSubjectFactory`).
//!   Dependency: `MIN_CUSTODY_KEY_GENERATION` from [`crate::declaration`].
//!   Outcome: returns `Ok(CustodyPortSubstitute)` / `Ok(CustodySubstituteSubjectFactory)` (or `CustodyPortSubstitute` directly from `from_subject_factory`).
//!
//! Branches (`CustodyPortSubstitute::transition_service_state` and `CustodyPortSubstitute::inspect_snapshot`):
//! - `BRANCH-CONTROL-TRANSITION-STATE-AND-SNAPSHOT`:
//!   Condition: `transition_service_state(&self, params, payload)` or `inspect_snapshot(&self, params, payload)` is called on a `CustodyPortSubstitute` handle.
//!   Decision: acquires the single mutex synchronously (recovering poisoned guards via `std::sync::PoisonError::into_inner`), swaps `active_state` to `params.target_state` on transition or aggregates non-secret counts and active wrapping-key generation into `CustodySubstituteSnapshot` on snapshot, and releases the lock before returning (`IW-02`, `CR-07`).
//!   Dependency: `std::sync::Mutex::lock` and `std::sync::PoisonError::into_inner`.
//!   Outcome: returns `CustodySubstituteStateTransitioned` or secret-free `CustodySubstituteSnapshot`.
//!
//! Branches (`CustodySubstituteSubjectFactory` accessors, `ICustodyPortContractSubjectFactory::prepare_port_contract_subject`, and `ICustodyPortContractFaultController::set_fault_state`):
//! - `BRANCH-FACTORY-REFUSE-ZERO-INITIAL-TIMESTAMP`:
//!   Condition: `prepare_port_contract_subject(&self, params, payload)` is called on `CustodySubstituteSubjectFactory` with `params.initial_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS` (`0_u64`).
//!   Decision: refuses zero initial timestamp fail-closed before constructing a substitute instance (`XA-03`).
//!   Dependency: `MIN_ISSUED_AT_UNIX_MILLIS` from [`boundary_wrappers::idempotency_primitives`] and `CustodyError::new` from [`crate::error`].
//!   Outcome: returns `Err(CustodyError)` (`CustodyDisposition::ValueRefusal`, `CustodyFailedCapability::IdempotencyLeaseAndOutcome`, opaque `CustodySubstituteSetupError::ZeroInitialTimestamp` member source, empty `CustodyUnconsumedInputs`).
//! - `BRANCH-FACTORY-PREPARE-SUBJECT-AND-FAULT-CONTROLLER`:
//!   Condition: `prepare_port_contract_subject` receives `params.initial_unix_millis >= MIN_ISSUED_AT_UNIX_MILLIS`, or `set_fault_state` is called on the returned `SharedCustodyPortContractFaultController`, or `declaration`, `default_initial_unix_millis`, or `default_initial_nonzero_unix_millis` is queried on `CustodySubstituteSubjectFactory`.
//!   Decision: constructs an isolated `CustodyPortSubstitute` via `CustodyPortSubstitute::from_subject_factory` wrapped in `CustodyCallMember { declaration, port }` alongside `Some(fault_controller)` delegating `set_fault_state` to `transition_service_state` (`IW-02`, `XA-03`).
//!   Dependency: `CustodyPortSubstitute::from_subject_factory`, `CustodyPortSubstitute::transition_service_state`, and `CustodyCallMember` from [`crate::call`].
//!   Outcome: returns `Ok(PreparedCustodyPortContractSubject)` or `Ok(previous_state)` (or the requested factory accessor borrow/value).
//!
//! Branches (`ICustodyPort::invoke` on `CustodyPortSubstitute`):
//! Every branch below emits its outcome event, and any `setting` event, inside `"custody_substitute_invoke"` as the substitute's instrumentation contract states, verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm`.
//! - `BRANCH-INVOKE-REFUSE-INVALID-KEY-SCOPE@v2`:
//!   Condition: `params.plan_params.execution_scope()` is `Some(expected_scope)` with `payload.idempotency_key.scope_kind() != expected_scope.into_scope_kind()`, or `execution_scope()` is `None` (`ReadCustodiedMaterial`) with `payload.idempotency_key.scope_kind()` equal to `SagaRun`, `SagaCompensation`, or `SagaFinalizer`.
//!   Decision: refuses scope-mismatched or run-level `SagaRun` idempotency keys ahead of state mutation and recovers all unconsumed secret and single-use wrappers from `payload` by move (`IW-02`, `CR-07`, `XA-03`).
//!   Dependency: `StageIdempotencyKey::scope_kind` and `ExecutionIdempotencyScopeKind::into_scope_kind` from [`boundary_wrappers::idempotency_primitives`], `CustodyPortPayload::into_unconsumed_inputs` from [`crate::port`], and `CustodyError::new` from [`crate::error`].
//!   Outcome: returns ready `CustodyCallFuture` resolving to `Err(CustodyError)` (`CustodyDisposition::ValueRefusal`, `CustodyRefusalDetail::InvalidExecutionIdempotencyKey { key }`, moved `CustodyUnconsumedInputs`).
//! - `BRANCH-INVOKE-REFUSE-OUTER-EDGE-KEYRING-LOCKED-OR-OFFLINE@v2`:
//!   Condition: key scope holds and `active_state` is `CustodySubstituteState::LockedKeyring` or `CustodySubstituteState::BackingStoreOffline` (or `InterruptedInFlight` on non-irreversible `ReadCustodiedMaterial`).
//!   Decision: simulates a locked OS keyring / withheld user presence or offline backing store prior to any irreversible effect, boxing `CustodySubstituteMemberError::KeyringLocked` or `BackingStoreUnavailable` as `OpaqueMemberError` with `CustodyFailedCapability::WrappingKeyAndUserPresence` and `CustodyRecoveryAction::UnlockKeystoreOrConfirmPresence`, leaving keyring state untouched and returning all unconsumed secret and single-use wrappers by move (`IW-02`, `CR-07`).
//!   Dependency: `CustodyPortPayload::into_unconsumed_inputs` from [`crate::port`] and `CustodyError::new` (`CustodyErrorSpec::PreCustodyMemberSource`, `PreCustodyDisposition::PreEffectFailure`) from [`crate::error`].
//!   Outcome: returns ready `CustodyCallFuture` resolving to `Err(CustodyError)` (`CustodyDisposition::PreEffectFailure`, opaque `CustodySubstituteMemberError`, moved `CustodyUnconsumedInputs`).
//! - `BRANCH-INVOKE-REFUSE-OUTER-EDGE-CONTENDED-LEASE@v2`:
//!   Condition: key scope holds and either `active_state` is `CustodySubstituteState::ContendedLease` on an irreversible operation or `payload.idempotency_key` already holds an active contended lease record in the substitute's key table.
//!   Decision: refuses overlapping execution under an active lease without mutating blobs or retiring wrapping keys, recovering all unconsumed wrappers from `payload` by move (`XA-03`, `CR-07`).
//!   Dependency: `FencingToken` from [`boundary_wrappers::idempotency_primitives`], `CustodyPortPayload::into_unconsumed_inputs` from [`crate::port`], and `CustodyError::new` (`PreCustodyDisposition::PreEffectFailure`, `PreCustodyRefusalDetail::LiveLeaseConflict`) from [`crate::error`].
//!   Outcome: returns ready `CustodyCallFuture` resolving to `Err(CustodyError)` (`CustodyDisposition::PreEffectFailure`, `CustodyRefusalDetail::LiveLeaseConflict { key, active_fencing_token }`, moved `CustodyUnconsumedInputs`).
//! - `BRANCH-INVOKE-REFUSE-OUTER-EDGE-IN-FLIGHT-INTERRUPTED@v2`:
//!   Condition: key scope holds, `params.plan_params.operation_kind()` is irreversible, and `active_state` is `CustodySubstituteState::InterruptedInFlight` (after `Fresh` receipt validation passes, or directly on `ResumeByKey`).
//!   Decision: on a valid `Fresh` call, advances the substitute's `FencingToken` via `FencingToken::advance` (refusing `u64::MAX` overflow with `PreEffectFailure`, opaque `CustodySubstituteMemberError::FencingSequenceExhausted { last_token }`, and moved `CustodyUnconsumedInputs`), stages an unsettled in-flight record under `payload.idempotency_key` (retaining the pre-validated pending outcome so later `ResumeByKey` reconciliation succeeds once `Healthy` resumes), and drops moved single-use inputs into simulated in-flight custody; on both `Fresh` and `ResumeByKey`, returns `AmbiguousInFlightFailure` with opaque `CustodySubstituteMemberError::InFlightMutationInterrupted`, `CustodyRecoveryAction::AwaitActiveLeaseOrReconcileByKey`, and empty `CustodyUnconsumedInputs` (`XA-03`, `IW-02`, `IW-04`).
//!   Dependency: `FencingToken::advance` from [`boundary_wrappers::idempotency_primitives`], `CustodyPortPayload::into_unconsumed_inputs` from [`crate::port`], and `CustodyError::new` (`PreCustodyMemberSource` on overflow, `PostCustodyMemberSource` with `PostCustodyDisposition::AmbiguousInFlight` on interruption) from [`crate::error`].
//!   Outcome: returns ready `CustodyCallFuture` resolving to `Err(CustodyError)` (`CustodyDisposition::AmbiguousInFlightFailure`, opaque `CustodySubstituteMemberError::InFlightMutationInterrupted`, empty `CustodyUnconsumedInputs`; or `PreEffectFailure` with `FencingSequenceExhausted` and moved `CustodyUnconsumedInputs` on fencing-sequence overflow).
//! - `BRANCH-INVOKE-REFUSE-FRESH-FORM-ACCEPTANCE-OR-RECEIPT-DECODE@v2`:
//!   Condition: `payload.envelope` is `CustodyInvocationEnvelope::Fresh(input)`, and either `input.project_input_form(...)` fails, `accept_custody(&CustodyAcceptanceDeps, ...)` against `declaration` fails, any supplied `SecretWrapper` or `SingleUseWrapper` fails `expose_for_custody` / `inspect_for_receipt`, or any supplied boundary product (`PrincipalId`, `DeploymentId`, `ParameterSetDigest`, `EntitlementId`, `IntervalIndex`, `HandshakeKeyCommitment`, `PqKeyCommitment`, `IssuanceSecretProduct`, `EnvelopePublicKeyProduct`, `EnvelopeSecretKeyProduct`, `EnvelopeProduct`) fails borrow-only `decode_receipt` (including `PersistEntitlementEnvelope` whose decoded `parameter_set_digest` disagrees with `request.parameter_set_digest`).
//!   Decision: fails closed before committing any single-use wrapper or mutating keyring custody, preserving projected `CustodyRefusalDetail` or mapping acceptance and receipt-decode errors onto `CustodyRefusalDetail::Declaration` or `ReceiptFormRefusal` while returning all unconsumed secret and single-use wrappers by move (`IW-02`, `IW-04`, `IW-05`, `CR-07`).
//!   Dependency: `CustodyFamilyInput::project_input_form` from [`crate::port`], `accept_custody` from [`crate::acceptance`], `SecretWrapper::expose_for_custody` from [`boundary_wrappers::secret_wrapper`], `SingleUseWrapper::inspect_for_receipt` and `expose_for_custody` from [`boundary_wrappers::single_use_wrapper`], product `decode_receipt` across [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], and [`protocol_products::envelope_and_pop_forms`], and `CustodyError::new` from [`crate::error`].
//!   Outcome: returns ready `CustodyCallFuture` resolving to `Err(CustodyError)` (`CustodyDisposition::ValueRefusal`, intact refusal detail, moved `CustodyUnconsumedInputs`).
//! - `BRANCH-INVOKE-REFUSE-KEY-PAYLOAD-MISMATCH-OR-REPLAYED-FAILURE@v2`:
//!   Condition: `Fresh` receipt validation passes on an irreversible operation, and `payload.idempotency_key` already exists as a settled record whose recorded `InputFingerprint` differs from the presented request's `KMAC256` `InputFingerprint` (checked first), or whose recorded `InputFingerprint` matches a settled data-only `ObservedSettlementOutcome` record.
//!   Decision: refuses conflicting payload reuse under an occupied key with `KeyPayloadMismatch` returning moved `CustodyUnconsumedInputs`, and replays matching-fingerprint settled failures as `ReplayedFailure` with empty `CustodyUnconsumedInputs` (`XA-03`, `CR-07`).
//!   Dependency: `InputFingerprint::from_components` and `ObservedSettlementOutcome` from [`boundary_wrappers::idempotency_primitives`], `CustodyPortPayload::into_unconsumed_inputs` from [`crate::port`], and `CustodyError::new` (`PreCustodyRefusal` vs `ReplayOrClaimRefusal`) from [`crate::error`].
//!   Outcome: returns ready `CustodyCallFuture` resolving to `Err(CustodyError)` (`ValueRefusal`, `KeyPayloadMismatch` with moved unconsumed inputs or `ReplayedFailure` with empty unconsumed inputs).
//! - `BRANCH-INVOKE-FRESH-SETTLED-OUTPUT-REPLAY@v2`:
//!   Condition: `Fresh` receipt validation passes on an irreversible operation in `Healthy` state, and `payload.idempotency_key` already exists as a settled committed record whose recorded `InputFingerprint` matches the presented request's `KMAC256` `InputFingerprint`.
//!   Decision: replays the recorded committed `CustodyFamilyOutput` directly without repeating the irreversible custody mutation or advancing `active_wrapping_key_generation`, dropping any duplicate request wrappers with zeroize-on-drop scrubbing (`XA-03`, `IW-02`, `IW-04`, `IW-05`, `CR-07`).
//!   Dependency: `InputFingerprint::from_components` from [`boundary_wrappers::idempotency_primitives`] and `CustodyFamilyOutput` from [`crate::port`].
//!   Outcome: returns ready `CustodyCallFuture` resolving to `Ok(CustodyFamilyOutput)` with the recorded committed outcome.
//! - `BRANCH-INVOKE-PROVISION-ROOT-AND-DEVICE-SECRETS@v2`:
//!   Condition: `Fresh` `ProvisionRootAuthority` (`DeviceRole::Root`) or `ProvisionDeviceAndEnvelopeSecrets` (`Root` or `Reader`) passes validation in `Healthy` state.
//!   Decision: derives deterministic valid `PrincipalId`, `HandshakeKeyCommitment`, `PqKeyCommitment`, and `EnvelopePublicKeyProduct` bindings via `KMAC256` without leaking raw secret bytes, encrypts stored secret material at rest under `wrapping_key` alongside version-headed `CustodyBlobHeader`s at `declaration.emitted_blob_version()` and `active_wrapping_key_generation`, records the settled idempotency entry, and scrubs replaced buffers with `0_u8` (`IW-02`, `IW-04`, `IW-05`, `CR-07`).
//!   Dependency: `CustodyBlobHeader::new` from [`crate::declaration`], `SecretWrapper::keyed_digest` from [`boundary_wrappers::secret_wrapper`], product `try_new` across [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], and [`protocol_products::envelope_and_pop_forms`], and `CustodyFamilyOutput` from [`crate::port`].
//!   Outcome: returns ready `CustodyCallFuture` resolving to `Ok(CustodyFamilyOutput::ProvisionRootAuthority(..))` or `Ok(CustodyFamilyOutput::ProvisionDeviceAndEnvelopeSecrets(..))`.
//! - `BRANCH-INVOKE-STORE-ERASED-RZ-ISSUANCE-DIGEST-MISMATCH@v2`:
//!   Condition: `Fresh` `StoreErasedRzIssuanceSecret` passes form acceptance and borrow-only `IssuanceSecretProduct::decode_receipt`, and the decoded `IssuanceSecretView::parameter_set_digest()` differs from `request.expected_parameter_set_digest`.
//!   Decision: refuses persisting an issuance secret bound to the wrong parameter set ahead of single-use commit, returning the unconsumed move-only `IssuanceSecretProduct` and any `accompanying_single_use` wrapper intact by move (`IW-04`, `CR-07`).
//!   Dependency: `IssuanceSecretProduct::decode_receipt` from [`protocol_products::credential_forms`], `CustodyPortPayload::into_unconsumed_inputs` from [`crate::port`], and `CustodyError::new` (`PreCustodyRefusalDetail::IssuanceParameterSetDigestMismatch`) from [`crate::error`].
//!   Outcome: returns ready `CustodyCallFuture` resolving to `Err(CustodyError)` (`CustodyDisposition::ValueRefusal`, `CustodyRefusalDetail::IssuanceParameterSetDigestMismatch`, moved `CustodyUnconsumedInputs`).
//! - `BRANCH-INVOKE-STORE-ERASED-RZ-ISSUANCE-COMMITTED@v2`:
//!   Condition: `Fresh` `StoreErasedRzIssuanceSecret` passes validation and `parameter_set_digest` parity in `Healthy` state.
//!   Decision: encrypts the custody-protected `IssuanceSecretProduct` bytes via `KMAC256` counter-mode stream + `16`-byte authentication tag under `wrapping_key`, commits `erased_rz_issuance_secret` (and optional `accompanying_single_use`) via `SingleUseCommitMode::DurableStoreCustody` to emit the live `SingleUseCommitReceipt`, stores the encrypted ciphertext and `CustodyBlobHeader` under `(deployment_id, credential_form)`, and records the settled idempotency entry (`IW-02`, `IW-04`, `CR-07`).
//!   Dependency: `IssuanceSecretProduct::expose_for_custody` and `IssuanceSecretProduct::commit` from [`protocol_products::credential_forms`], `SingleUseWrapper::commit` and `SingleUseCommitMode::DurableStoreCustody` from [`boundary_wrappers::single_use_wrapper`], and `CustodyBlobHeader::new` from [`crate::declaration`].
//!   Outcome: returns ready `CustodyCallFuture` resolving to `Ok(CustodyFamilyOutput::StoreErasedRzIssuanceSecret(..))`.
//! - `BRANCH-INVOKE-PERSIST-AND-READ-ENTITLEMENT-OR-MISSING-ENVELOPE@v2`:
//!   Condition: `Fresh` `PersistEntitlementEnvelope` succeeds in `Healthy` state, or `ReadCustodiedMaterial` queries `CustodyReadQuery::EntitlementEnvelopeRecord { entitlement_id, expected_interval }` against a present or absent entitlement record.
//!   Decision: on persist, commits optional `presence_confirmation_nonce` via `SingleUseCommitMode::DurableStoreCustody`, stores `(entitlement_id, interval_index, parameter_set_digest, credential_form, envelope)` with its `CustodyBlobHeader` without persisting `DecryptedCredential` or `PieceGroupKey`, and records the settled idempotency entry; on read, returns the custodied `EntitlementEnvelopeRecord` view when present (matching `expected_interval` and `expected_blob_header` if supplied) or refuses missing envelopes with `CustodyRefusalDetail::MissingCustodiedEntitlementEnvelope` so callers recover them from chain history (`IW-04`, `IW-05`, `CR-07`).
//!   Dependency: `SingleUseWrapper::commit` from [`boundary_wrappers::single_use_wrapper`], `CustodyBlobHeader::new` from [`crate::declaration`], `CustodiedMaterialView::EntitlementEnvelopeRecord` from [`crate::port`], and `CustodyError::new` from [`crate::error`].
//!   Outcome: returns ready `CustodyCallFuture` resolving to `Ok(PersistEntitlementEnvelope(..))`, `Ok(ReadCustodiedMaterial(..))`, or `Err(CustodyError)` (`ValueRefusal`, `MissingCustodiedEntitlementEnvelope`, empty `CustodyUnconsumedInputs`).
//! - `BRANCH-INVOKE-VERIFY-UPGRADE-IDENTITY-OR-DECRYPTION-FAILURE@v2`:
//!   Condition: `VerifyAndStageInPlaceUpgrade` runs while `active_state` is `UpgradeIdentityMismatch` or `HeldEnvelopeDecryptionFailed`, or in `Healthy` state when expected principal, handshake commitment, PQ anchor commitment, or recipient envelope public keys disagree with active custodied bindings or any `HeldEnvelopeUpgradeTarget` fails transient memory-only decryption verification against active recipient keys and suites.
//!   Decision: stages zero new blobs and leaves all active blobs and `active_wrapping_key_generation` unretired (`IW-02`, `IW-04`); emits `CustodyRefusalDetail::UpgradeIdentityBindingMismatch` or `HeldEnvelopeUpgradeVerificationFailed` under `ValueRefusal` with moved unconsumed `presence_confirmation_nonce` on `Fresh`, or on `ResumeByKey` records a settled data-only `ObservedSettlementOutcome` (`ObservedSettlementFactKind::RevertedOnServiceState`, timestamped with `initial_unix_millis`, carrying zero error strings or error codes) under `payload.idempotency_key` and emits `SettledPostEffectFailure` with empty `CustodyUnconsumedInputs` (reflecting rolled-back staged artifacts).
//!   Dependency: `UpgradeIdentityComparison`, `PreCustodyRefusalDetail`, and `CustodyError::new` from [`crate::error`], `ObservedServiceSettlement::try_new`, `ObservedSettlementOutcome::try_new`, and `ObservedSettlementFactKind::RevertedOnServiceState` from [`boundary_wrappers::idempotency_primitives`], `CredentialProductFormDescriptor::from_credential_form` from [`protocol_products::credential_forms`], and `CustodyPortPayload::into_unconsumed_inputs` from [`crate::port`].
//!   Outcome: returns ready `CustodyCallFuture` resolving to `Err(CustodyError)` (`ValueRefusal` + moved unconsumed inputs on `Fresh`, or `SettledPostEffectFailure` + empty unconsumed inputs with settled data-only `ObservedSettlementOutcome` on `ResumeByKey`) with active custody unchanged.
//! - `BRANCH-INVOKE-VERIFY-UPGRADE-STAGED-AND-FINALIZED@v2`:
//!   Condition: `VerifyAndStageInPlaceUpgrade` passes identity and held-envelope verification in `Healthy` state, or `FinalizeVerifiedUpgrade` runs in `Healthy` state over valid `staged_blob_headers` and `superseded_blob_headers`.
//!   Decision: on `VerifyAndStageInPlaceUpgrade`, stages upgraded `CustodyBlobHeader`s at `target_blob_version` and checked `active_wrapping_key_generation + 1` in `staged_upgrades` while keeping all active blobs unretired and committing any `presence_confirmation_nonce`; on `FinalizeVerifiedUpgrade`, atomically activates staged headers, retires superseded blobs, scrubs retired key material, advances `active_wrapping_key_generation` (refusing `u64::MAX` overflow with `CustodySubstituteMemberError::KeyGenerationOverflow`), and records the settled idempotency entry (`IW-02`, `IW-04`, `CR-07`, `XA-03`).
//!   Dependency: `CustodyBlobHeader::new` and `CustodyBlobVersion::supports_upgrade_to` from [`crate::declaration`], `SingleUseWrapper::commit` from [`boundary_wrappers::single_use_wrapper`], and `CustodyFamilyOutput` from [`crate::port`].
//!   Outcome: returns ready `CustodyCallFuture` resolving to `Ok(VerifyAndStageInPlaceUpgrade(..))` or `Ok(FinalizeVerifiedUpgrade(..))` (or `PreEffectFailure` with `KeyGenerationOverflow` on generation overflow).
//! - `BRANCH-INVOKE-RECOVER-ROOT-BINDING-MISMATCH@v2`:
//!   Condition: `RecoverRootFromHolderSeed` runs while `active_state` is `RecoveryPrincipalConflict`, or in `Healthy` state under `CustodyRecoveryMode::PreserveBindings` when an active `Root` binding exists with a conflicting `PrincipalId` or conflicting `holder_seed` fingerprint.
//!   Decision: refuses silent principal creation without mutating active custody (`IW-05`), returning `CustodyRefusalDetail::RootRecoveryBindingMismatch` under `ValueRefusal` with moved unconsumed `holder_seed` and `publisher_derivation_seed` on `Fresh`, or on `ResumeByKey` recording a settled data-only `ObservedSettlementOutcome` (`ObservedSettlementFactKind::RevertedOnServiceState`, timestamped with `initial_unix_millis`, carrying zero error strings or error codes) under `payload.idempotency_key` and returning `SettledPostEffectFailure` with empty `CustodyUnconsumedInputs`.
//!   Dependency: `CustodyRecoveryMode` from [`crate::declaration`], `ObservedServiceSettlement::try_new`, `ObservedSettlementOutcome::try_new`, and `ObservedSettlementFactKind::RevertedOnServiceState` from [`boundary_wrappers::idempotency_primitives`], `CustodyPortPayload::into_unconsumed_inputs` from [`crate::port`], and `CustodyError::new` (`PreCustodyRefusalDetail::RootRecoveryBindingMismatch`) from [`crate::error`].
//!   Outcome: returns ready `CustodyCallFuture` resolving to `Err(CustodyError)` (`ValueRefusal` + moved unconsumed inputs on `Fresh`, or `SettledPostEffectFailure` + empty unconsumed inputs with settled data-only `ObservedSettlementOutcome` on `ResumeByKey`).
//! - `BRANCH-INVOKE-RECOVER-ROOT-FROM-HOLDER-SEED-SUCCESS@v2`:
//!   Condition: `Fresh` `RecoverRootFromHolderSeed` passes validation and binding checks in `Healthy` state (fresh profile, matching `PreserveBindings`, or `ML-DSA-87`-guarded `ExplicitRotation`).
//!   Decision: rebuilds `Root` custody (`holder_seed`, identity signing key, `ML-DSA-87` PQ anchor key, optional `publisher_derivation_seed`, and recipient envelope keys across `target_envelope_algebras`), restores every `RecoveredEntitlementEnvelope` from `chain_recovered_envelopes` into entitlement custody, and records the settled idempotency entry (`IW-02`, `IW-04`, `IW-05`, `CR-07`).
//!   Dependency: `CustodyBlobHeader::new` from [`crate::declaration`], `SecretWrapper::keyed_digest` from [`boundary_wrappers::secret_wrapper`], and `CustodyFamilyOutput::RecoverRootFromHolderSeed` from [`crate::port`].
//!   Outcome: returns ready `CustodyCallFuture` resolving to `Ok(CustodyFamilyOutput::RecoverRootFromHolderSeed(..))`.
//! - `BRANCH-INVOKE-PURGE-REVOKED-DEVICE-CUSTODY@v2`:
//!   Condition: `Fresh` `PurgeRevokedDeviceCustody` passes validation in `Healthy` state (with `entitlement_scope_filter: Some(_)` or `None`).
//!   Decision: scrubs removed secret buffers and encrypted ciphertexts in place with `0_u8`, removes matching entitlement envelopes (or purges all role blobs, staged upgrades, issuance secrets, and recipient keys while retiring the active wrapping key when `entitlement_scope_filter` is `None`), increments `erased_secret_buffer_count`, commits any `presence_confirmation_nonce`, and records the settled idempotency entry (`IW-05`, `CR-07`, `XA-03`).
//!   Dependency: `SingleUseWrapper::commit` from [`boundary_wrappers::single_use_wrapper`] and `CustodyFamilyOutput::PurgeRevokedDeviceCustody` from [`crate::port`].
//!   Outcome: returns ready `CustodyCallFuture` resolving to `Ok(CustodyFamilyOutput::PurgeRevokedDeviceCustody(..))`.
//! - `BRANCH-INVOKE-READ-CUSTODIED-MATERIAL-AND-MISSING-RECORD@v2`:
//!   Condition: `Fresh` `ReadCustodiedMaterial` passes validation in `Healthy` state for any non-entitlement `CustodyReadQuery` (`HolderSeed`, `RootIdentitySigningKey`, `RootPqAnchorKey`, `PublisherDerivationSeed`, `ErasedRzIssuanceSecret`, `DeviceMlDsa87SignerKey`, `RecipientEnvelopeSecret`).
//!   Decision: looks up the custodied record for `params.plan_params.device_role()` (checking optional `expected_blob_header`), decrypts and authenticates `KMAC256`-encrypted secret material (refusing tag corruption with `CustodySubstituteMemberError::CipherIntegrityCorrupted` under `PreEffectFailure`), and returns `CustodiedMaterialView` containing strictly `CustodyProtected` material — or refuses absent/mismatched records with `CustodySubstituteMemberError::MissingCustodiedRecord` under `ValueRefusal` (`IW-02`, `IW-04`, `IW-05`, `CR-07`).
//!   Dependency: `SecretWrapper::keyed_digest` and `SecretWrapper::try_new` from [`boundary_wrappers::secret_wrapper`], `IssuanceSecretProduct::try_new` from [`protocol_products::credential_forms`], `EnvelopeSecretKeyProduct::try_new` from [`protocol_products::envelope_and_pop_forms`], `CustodiedMaterialView` from [`crate::port`], and `CustodyError::new` from [`crate::error`].
//!   Outcome: returns ready `CustodyCallFuture` resolving to `Ok(CustodyFamilyOutput::ReadCustodiedMaterial(..))` or `Err(CustodyError)` (`ValueRefusal` with `MissingCustodiedRecord` or `PreEffectFailure` with `CipherIntegrityCorrupted`).
//! - `BRANCH-INVOKE-RESUME-BY-KEY-SETTLED-IN-FLIGHT-OR-MISSING@v2`:
//!   Condition: `payload.envelope` is `CustodyInvocationEnvelope::ResumeByKey` in `Healthy` state (after key-scope and outer-edge state checks).
//!   Decision: refuses `ReadCustodiedMaterial` and unknown keys with `MissingInFlightResumeRecord` under `ValueRefusal`, replays settled committed `CustodyFamilyOutput` on committed keys, replays settled data-only failures as `ReplayedFailure` with empty `CustodyUnconsumedInputs`, and completes staged in-flight operations by promoting their staged outcome to settled custody (`XA-03`, `IW-02`, `IW-04`, `IW-05`).
//!   Dependency: `CustodyOperationKind::effect_profile` from [`crate::declaration`], `CustodyError::new` (`PreCustodyRefusal` and `ReplayOrClaimRefusal`) from [`crate::error`], and `CustodyFamilyOutput` from [`crate::port`].
//!   Outcome: returns ready `CustodyCallFuture` resolving to `Ok(CustodyFamilyOutput)` or `Err(CustodyError)` (`ValueRefusal`, `MissingInFlightResumeRecord` or `ReplayedFailure`, empty `CustodyUnconsumedInputs`).
//!
//! Branches (`run_custody_port_contract`):
//! - `BRANCH-PORT-CONTRACT-REFUSE-INVALID-SAMPLE-COUNT-OR-TIMESTAMP`:
//!   Condition: `params.sample_count < MIN_CUSTODY_CONTRACT_SAMPLE_COUNT` (`0_u32`), `params.sample_count > MAX_CUSTODY_CONTRACT_SAMPLE_COUNT` (`> 64_u32`), or `params.initial_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS` (`0_u64`).
//!   Decision: refuses out-of-bounds sample budgets or zero initial timestamps ahead of subject preparation and contract execution (`XA-03`).
//!   Dependency: `MIN_CUSTODY_CONTRACT_SAMPLE_COUNT` and `MAX_CUSTODY_CONTRACT_SAMPLE_COUNT` from [`crate::call`], and `MIN_ISSUED_AT_UNIX_MILLIS` from [`boundary_wrappers::idempotency_primitives`].
//!   Outcome: returns `CustodyPortContractFuture` resolving to `Err(CustodyPortContractError::SampleCountOutOfBounds { .. })` or `Err(CustodyPortContractError::ZeroInitialTimestamp)`.
//! - `BRANCH-PORT-CONTRACT-SUBJECT-SETUP-FAILURE`:
//!   Condition: parameters are in bounds, and `deps.subject_factory.prepare_port_contract_subject(...)` returns `Err(err)` for any `CustodyPortContractCheck`.
//!   Decision: halts immediately and surfaces `err` unchanged alongside the failing `CustodyPortContractCheck`.
//!   Dependency: `ICustodyPortContractSubjectFactory::prepare_port_contract_subject`.
//!   Outcome: resolves to `Err(CustodyPortContractError::SubjectSetup { check, source: err })`.
//! - `BRANCH-PORT-CONTRACT-PRODUCER-OR-CONSUMER-BASELINE-FAILURE`:
//!   Condition: `ProducerBaseline` invokes `run_custody_producer_contract` or `ConsumerRefusals` invokes `run_custody_consumer_contract` over a fresh prepared subject, and either runner returns `Err(err)`.
//!   Decision: halts immediately and propagates the intact `CustodyProducerContractError` or `CustodyConsumerContractError` (`IW-02`, `IW-04`, `IW-05`, `CR-07`).
//!   Dependency: `run_custody_producer_contract` and `run_custody_consumer_contract` from [`crate::call`].
//!   Outcome: resolves to `Err(CustodyPortContractError::ProducerBaseline(Box::new(err)))` or `Err(CustodyPortContractError::ConsumerRefusals(Box::new(err)))`.
//! - `BRANCH-PORT-CONTRACT-ROLE-ISSUANCE-OR-ENTITLEMENT-VIOLATION`:
//!   Condition: during `RootRoleConfinement`, `SingleUseIssuanceStorage`, or `EntitlementEnvelopePersistence`, a valid `call_custody` invocation fails unexpectedly, an expected refusal (`RoleConfinementViolation`, `MemoryOnlySecretPersistenceForbidden`, `PairwisePairingMaterialForbidden`, `IssuanceParameterSetDigestMismatch`, `MissingCustodiedEntitlementEnvelope`) is absent or has a wrong disposition/detail kind, recovered unconsumed wrappers disagree under constant-time equality, or read-back material disagrees with stored custody (`IW-02`, `IW-04`, `IW-05`, `CR-07`).
//!   Decision: halts with the exact check and mismatch record without masking the failure.
//!   Dependency: `call_custody` from [`crate::call`], `CustodyError::into_unconsumed_inputs` from [`crate::error`], and `CustodyUnconsumedInputs::eq`.
//!   Outcome: resolves to `Err(CustodyPortContractError)` (`PortCall`, `ExpectedRefusalAbsent`, `DispositionOrDetailMismatch`, `UnconsumedRecoveryMismatch`, or `StateInvariantBroken`).
//! - `BRANCH-PORT-CONTRACT-UPGRADE-RECOVERY-OR-PURGE-VIOLATION`:
//!   Condition: during `InPlaceUpgradeRollbackAndFinalization`, `FreshProfileRootRecovery`, or `RevokedDeviceLocalPurge`, a failed `IW-02`/`IW-04` upgrade check (exercised unconditionally via mismatched expectations and additionally via `fault_controller` when `Some`) retires active blobs or fails to refuse, verified `FinalizeVerifiedUpgrade` fails to retire superseded blobs and advance generation, `RecoverRootFromHolderSeed` fails to restore `chain_recovered_envelopes` or fails to refuse conflicting `PreserveBindings` principal recovery (`IW-05`), or `PurgeRevokedDeviceCustody` fails to erase custodied records (`CR-07`).
//!   Decision: halts immediately with the owning check, operation kind, and intact error or invariant mismatch.
//!   Dependency: `call_custody` from [`crate::call`] and optional `ICustodyPortContractFaultController::set_fault_state`.
//!   Outcome: resolves to `Err(CustodyPortContractError)` (`PortCall`, `ExpectedRefusalAbsent`, `DispositionOrDetailMismatch`, `UnconsumedRecoveryMismatch`, or `StateInvariantBroken`).
//! - `BRANCH-PORT-CONTRACT-OUTER-EDGE-FAULT-OR-RECOVERY-VIOLATION`:
//!   Condition: `subject.fault_controller` is `Some(controller)` during `OuterEdgeFaultHandling`, and transitioning across `LockedKeyring`, `BackingStoreOffline`, `ContendedLease`, `InterruptedInFlight`, `UpgradeIdentityMismatch`, `HeldEnvelopeDecryptionFailed`, and `RecoveryPrincipalConflict` (plus `Healthy` `KeyPayloadMismatch` and `ReplayedFailure`) returns an unexpected `Ok(_)`, wrong `CustodyDisposition` or `CustodyRefusalDetailKind`, or mismatched `CustodyUnconsumedInputs` (including non-empty wrappers on `AmbiguousInFlightFailure`, `SettledPostEffectFailure`, or `ReplayedFailure`).
//!   Decision: halts immediately with the failing fault check and mismatch details (`IW-02`, `IW-04`, `IW-05`, `CR-07`, `XA-03`).
//!   Dependency: `ICustodyPortContractFaultController::set_fault_state`, `call_custody` from [`crate::call`], and `CustodyError::into_unconsumed_inputs` from [`crate::error`].
//!   Outcome: resolves to `Err(CustodyPortContractError)` (`PortCall`, `ExpectedRefusalAbsent`, `DispositionOrDetailMismatch`, `UnconsumedRecoveryMismatch`, or `StateInvariantBroken`).
//! - `BRANCH-PORT-CONTRACT-RECONCILE-OR-STORE-FAILURE`:
//!   Condition: during `LapsedLeaseReconciliation`, setting up `IdempotencyStorePortSubstitute` (`call_idempotency_store` `AcquireStageLease` + virtual-clock `advance_virtual_clock` lapse) fails, or `reconcile_custody` over the subject `ICustodyPort` fails to produce the expected unconditional outcomes (`ReconciledCommit`, `AlreadySettledReplay`, `DefinitiveNoEffectSettled` with single-use move release, and `OutputConformance` `UnresolvableInFlight`) or, when `subject.fault_controller` is `Some(controller)`, the expected fault-injected outcomes (`SettledPostEffectObserved`, `CustodyLiveLeaseConflict`, and `PortAmbiguous` `UnresolvableInFlight`) (`XA-03`).
//!   Decision: halts immediately and surfaces the intact `IdempotencyStoreError`, `CustodyReconcileError`, or `StateInvariantBroken` violation.
//!   Dependency: `reconcile_custody` from [`crate::reconcile`], optional `ICustodyPortContractFaultController::set_fault_state`, `call_idempotency_store` from [`idempotency_store_port::call`], and `IdempotencyStorePortSubstitute` from [`idempotency_store_port::port_substitute`].
//!   Outcome: resolves to `Err(CustodyPortContractError)` (`IdempotencyStoreSetup`, `ReconcileCall`, `PortCall`, or `StateInvariantBroken`).
//! - `BRANCH-PORT-CONTRACT-ALL-CHECKS-PASS`:
//!   Condition: all ten `CustodyPortContractCheck` checks succeed (`ProducerBaseline`, `ConsumerRefusals`, `RootRoleConfinement`, `SingleUseIssuanceStorage`, `EntitlementEnvelopePersistence`, `InPlaceUpgradeRollbackAndFinalization`, `FreshProfileRootRecovery`, `RevokedDeviceLocalPurge`, `OuterEdgeFaultHandling` — recording `outer_edge_fault_checks_executed` from whether `fault_controller.is_some()` — and `LapsedLeaseReconciliation`).
//!   Decision: accumulates verified check and case counts via checked `u16::checked_add` and `u32::checked_add` arithmetic (`IW-02`, `IW-04`, `IW-05`, `CR-07`, `XA-03`).
//!   Dependency: `run_custody_producer_contract`, `run_custody_consumer_contract`, and `call_custody` from [`crate::call`], `reconcile_custody` from [`crate::reconcile`], `call_idempotency_store` from [`idempotency_store_port::call`], and `IdempotencyStorePortSubstitute` from [`idempotency_store_port::port_substitute`].
//!   Outcome: resolves to `Ok(CustodyPortContractReport)`.

mod contract_checks_core;
mod contract_checks_faults_and_reconcile;
mod contract_checks_lifecycle;
mod contract_checks_purge_and_faults;
mod contract_checks_recovery;
mod contract_helpers;
mod contract_reconcile_store;
mod contract_runner;
mod crypto_and_codec;
mod crypto_derivation;
mod crypto_views;
mod identifiers_and_errors;
mod interface;
mod interface_contract;
mod interface_identifiers_and_errors;
mod interface_substitute;
mod invoke_dispatch;
mod invoke_fingerprint;
mod invoke_lifecycle;
mod invoke_provision_and_store;
mod invoke_reads;
mod invoke_receipts;
mod invoke_recovery_purge;
mod invoke_resume;
mod invoke_store;
mod invoke_validation;
mod mock;
mod mock_contract;
mod setup_and_control;

#[cfg(test)]
mod test;
#[cfg(test)]
mod test_error_sources;
#[cfg(test)]
mod test_invoke_custody_ops;
#[cfg(test)]
mod test_invoke_lifecycle_ops;
#[cfg(test)]
mod test_invoke_outer_and_intake;
#[cfg(test)]
mod test_invoke_recovery_and_purge;
#[cfg(test)]
mod test_invoke_resume_and_fingerprint;
#[cfg(test)]
mod test_port_contract;
#[cfg(test)]
mod test_setup_and_control;

pub use self::contract_runner::run_custody_port_contract;
pub use self::interface::{
    CUSTODY_PORT_CONTRACT_LEASE_DURATION_MILLIS, CUSTODY_PORT_CONTRACT_RETENTION_DURATION_MILLIS,
    CUSTODY_SUBSTITUTE_AUTH_TAG_BYTES, CUSTODY_SUBSTITUTE_DERIVATION_CUSTOMIZATION,
    CUSTODY_SUBSTITUTE_FINGERPRINT_CUSTOMIZATION, CUSTODY_SUBSTITUTE_KEYSTREAM_CUSTOMIZATION,
    CUSTODY_SUBSTITUTE_TAG_CUSTOMIZATION, CUSTODY_SUBSTITUTE_WRAPPING_KEY_BYTES,
    CustodyPortContractCheck, CustodyPortContractDeps, CustodyPortContractError,
    CustodyPortContractFuture, CustodyPortContractParams, CustodyPortContractPayload,
    CustodyPortContractReport, CustodyPortContractReturn, CustodyPortSubstitute,
    CustodyPortSubstituteConstructorParams, CustodyPortSubstituteTryNewReturn,
    CustodySubstituteFromFactoryParams, CustodySubstituteMemberError, CustodySubstituteSetupError,
    CustodySubstituteSnapshot, CustodySubstituteState, CustodySubstituteStateTransitioned,
    CustodySubstituteSubjectFactory, CustodySubstituteSubjectFactoryConstructorParams,
    CustodySubstituteSubjectFactoryTryNewReturn, DEFAULT_CUSTODY_PORT_CONTRACT_SAMPLE_COUNT,
    ICustodyPortContractFaultController, ICustodyPortContractSubjectFactory,
    InspectCustodySubstituteSnapshotParams, InspectCustodySubstituteSnapshotPayload,
    PrepareCustodyPortContractSubjectParams, PrepareCustodyPortContractSubjectPayload,
    PrepareCustodyPortContractSubjectReturn, PreparedCustodyPortContractSubject,
    RunCustodyPortContractFn, SetCustodyContractFaultStateParams,
    SetCustodyContractFaultStatePayload, SetCustodyContractFaultStateReturn,
    SharedCustodyPortContractFaultController, SharedCustodyPortContractSubjectFactory,
    TransitionCustodySubstituteStateParams, TransitionCustodySubstituteStatePayload,
};
pub use self::mock::{
    CustodyPortContractDepsOverrides, CustodyPortContractParamsOverrides,
    CustodyPortContractPayloadOverrides, CustodyPortContractReportOverrides,
    CustodyPortSubstituteConstructorParamsOverrides, CustodySubstituteFromFactoryParamsOverrides,
    CustodySubstituteSnapshotOverrides, CustodySubstituteStateTransitionedOverrides,
    CustodySubstituteSubjectFactoryConstructorParamsOverrides,
    InspectCustodySubstituteSnapshotParamsOverrides,
    InspectCustodySubstituteSnapshotPayloadOverrides,
    PrepareCustodyPortContractSubjectParamsOverrides,
    PrepareCustodyPortContractSubjectPayloadOverrides, PreparedCustodyPortContractSubjectOverrides,
    SetCustodyContractFaultStateParamsOverrides, SetCustodyContractFaultStatePayloadOverrides,
    TransitionCustodySubstituteStateParamsOverrides,
    TransitionCustodySubstituteStatePayloadOverrides, build_custody_port_contract_deps,
    build_custody_port_contract_params, build_custody_port_contract_payload,
    build_custody_port_contract_report, build_custody_port_substitute,
    build_custody_port_substitute_constructor_params, build_custody_substitute_from_factory_params,
    build_custody_substitute_snapshot, build_custody_substitute_state_transitioned,
    build_custody_substitute_subject_factory,
    build_custody_substitute_subject_factory_constructor_params,
    build_inspect_custody_substitute_snapshot_params,
    build_inspect_custody_substitute_snapshot_payload,
    build_prepare_custody_port_contract_subject_params,
    build_prepare_custody_port_contract_subject_payload,
    build_prepared_custody_port_contract_subject, build_set_custody_contract_fault_state_params,
    build_set_custody_contract_fault_state_payload,
    build_transition_custody_substitute_state_params,
    build_transition_custody_substitute_state_payload, mock_run_custody_port_contract,
};
