//! Lapsed-lease custody upgrade and rotation reconciliation entrypoint over [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], [`idempotency_store_port::declaration`], [`idempotency_store_port::error`], [`idempotency_store_port::port`], [`idempotency_store_port::acceptance`], and [`idempotency_store_port::call`].
#![cfg_attr(
    any(test, feature = "test-support"),
    doc = "",
    doc = " Also cross-references the stateful idempotency-store substitute in [`idempotency_store_port::port_substitute`]."
)]
#![cfg_attr(
    test,
    doc = "",
    doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`)."
)]
//!
//! This reconciliation folder of `custody-port` owns the sole lapsed-lease reconciliation entrypoint (`reconcile_custody`) for irreversible keyring custody, in-place upgrade staging and finalization, fresh-profile `Root` recovery, and revoked-device local custody purge, sitting above [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], and [`idempotency_store_port::call`] with zero concrete, adapter, OS keystore, filesystem, or vendor types.
//! Rationale: `reconcile_custody` reclaims lapsed stage leases in the caller's or background completer's holder-scoped `IdempotencyNamespace` via `call_idempotency_store` (`ResumeStageByKey`) — distinct from any adapter-internal holder namespace wired at composition time — before invoking `ICustodyPort::invoke` under `CustodyInvocationEnvelope::ResumeByKey`, so monotonic `FencingToken` advancement fences concurrent completers without colliding with an adapter's own holder-scoped store handle and keeps encrypted at-rest single-use custody persisted in [`idempotency_store_port::port`] until `SettleStageOutcome` commits or records a data-only `ObservedServiceSettlement`.
//! Every gate enforces `SecretCustodyClass::CustodyProtected` from [`boundary_wrappers::secret_wrapper`], keeps `holder_seed`, root authority keys, publisher derivation seeds, and `R_Z`-erased single-use `IssuanceSecretProduct` material confined to `DeviceRole::Root`, refuses `SecretCustodyClass::MemoryOnly` secrets (`DecryptedCredential`, `PieceGroupKey`, un-erased `C12-MP` `TrapdoorSetupIntermediate` setup `R_Z`, and `Q17g` `EphemeralPairingSecret` `dk_pair` and coin `m`) and `Q17g` pairwise pairing algebras across all custody slots, verifies `IW-02` and `IW-04` re-derived commitments and held-envelope decryption expectations before settling upgrade records or retiring old blobs, verifies `IW-05` principal and `ML-DSA-87` rotation-guarded anchor bindings on `Root` recovery, and leaves ambiguous or contract-drifted records unsettled for `plan-orchestrator` operator escalation (`XA-03`).
//!
//! Coupled: `crate::call`
//!
//! Requirements:
//! - `XA-03@v2`
//! - `IW-02@v2`
//! - `IW-04@v2`
//! - `IW-05@v2`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants):
//! - Named collaborator, map, two-arm return, `Send` future, and function-pointer aliases in `interface.rs` (eliminating inline `Arc<dyn ...>`, `BTreeMap<...>`, `Pin<Box<dyn Future<...>>>`, and composed `Result<...>` signatures):
//!   - `SharedCustodyPort` (`std::sync::Arc<dyn ICustodyPort>` over `ICustodyPort` from [`crate::port`]) and `CustodyReconcileMemberMap` (`std::collections::BTreeMap<CustodyIdentifier, CustodyReconcileMember>` over `CustodyIdentifier` from [`crate::declaration`], using ordered `BTreeMap` rather than `HashMap` for deterministic lookup and diagnostics).
//!   - `CustodyReconcileReturn` (`pub type CustodyReconcileReturn = Result<CustodyReconcileSuccessReturn, CustodyReconcileError>;`), `CustodyReconcileFuture<'a>` (`std::pin::Pin<Box<dyn std::future::Future<Output = CustodyReconcileReturn> + Send + 'a>>`), and `CustodyReconcileFn` (`for<'a> fn(&'a CustodyReconcileDeps, CustodyReconcileParams, CustodyReconcilePayload) -> CustodyReconcileFuture<'a>`).
//! - Production reconciliation collaborators, parameters, upgrade and recovery verification expectations, payload, and primary entrypoint:
//!   - `CustodyReconcileMember` (`Clone`, manual secret-free `std::fmt::Debug` formatting `declaration` alone without requiring `Debug` on `dyn ICustodyPort`, `Send + Sync + 'static`, omitting `Default` in production, `{ pub declaration: CustodyMemberDeclaration, pub port: SharedCustodyPort }` over [`crate::declaration`] and [`crate::port`]).
//!   - `CustodyReconcileDeps` (`Clone`, manual secret-free `std::fmt::Debug`, `Send + Sync + 'static`, omitting `Default` in production, `{ pub custody_members: CustodyReconcileMemberMap, pub idempotency_store: IdempotencyStoreCallDeps }` over [`idempotency_store_port::call`]), holding solely the custody port members and idempotency-store call dependencies invoked by `reconcile_custody`.
//!   - `CustodyReconcileParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `{ pub custody_identifier: CustodyIdentifier, pub custody_plan_params: CustodyStagePlanParams, pub store_params: IdempotencyStoreCallParams }` over [`crate::declaration`] and [`idempotency_store_port::call`]).
//!   - Upgrade and recovery verification expectation records and closed sum enforcing `IW-02`, `IW-04`, and `IW-05` prior to committing settled `OutputProducts`:
//!     - `UpgradeReconcileExpectation` (`Clone`, `Debug`, `PartialEq`, `Eq`, `{ pub expected_principal: PrincipalId, pub expected_handshake_commitment: HandshakeKeyCommitment, pub expected_pq_anchor_commitment: Option<PqKeyCommitment>, pub expected_envelope_public_keys: BTreeMap<RecipientEnvelopeAlgebra, EnvelopePublicKeyProduct>, pub expected_held_suites: BTreeSet<CredentialForm>, pub min_verified_held_envelope_count: u32 }` over [`crate::declaration`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], and [`protocol_products::envelope_and_pop_forms`]).
//!     - `FinalizeUpgradeReconcileExpectation` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `{ pub expected_principal: PrincipalId, pub expected_active_blob_version: CustodyBlobVersion }` over [`protocol_products::deployment_identity`] and [`crate::declaration`]).
//!     - `RootRecoveryReconcileExpectation` (`Clone`, `Debug`, `PartialEq`, `Eq`, `{ pub expected_recovery_mode: CustodyRecoveryMode, pub expected_principal: PrincipalId, pub expected_handshake_commitment: HandshakeKeyCommitment, pub expected_pq_anchor_commitment: PqKeyCommitment, pub expected_envelope_algebras: BTreeSet<RecipientEnvelopeAlgebra> }` over [`crate::declaration`], [`protocol_products::deployment_identity`], and [`protocol_products::key_commitment`]).
//!     - `CustodyReconcileVerificationExpectation` (`Clone`, `Debug`, `PartialEq`, `Eq`, arms `Unconstrained`, `InPlaceUpgrade(Box<UpgradeReconcileExpectation>)`, `FinalizeUpgrade(FinalizeUpgradeReconcileExpectation)`, and `RootRecovery(Box<RootRecoveryReconcileExpectation>)`, boxing multi-collection arms below Clippy's `large_enum_variant` ceiling).
//!   - `CustodyReconcilePayload` (`Clone`, `Debug`, `PartialEq`, `Eq`, `{ pub run_key: StageIdempotencyKey, pub stage_key: StageIdempotencyKey, pub reconcile_started_at_unix_millis: u64, pub expected_input_form: CustodyInputFormDescriptor, pub custodied_input_slots: Vec<SingleUseCustodySlotForm>, pub expected_fingerprint: Option<InputFingerprint>, pub expected_deduplication: Option<ServiceDeduplicationIdentity>, pub expected_outcome_form: IdempotencyOutcomeRecordForm, pub verification_expectation: CustodyReconcileVerificationExpectation }` over [`boundary_wrappers::idempotency_primitives`], [`crate::declaration`], and [`idempotency_store_port::declaration`], where `custodied_input_slots` is ordered by `0..slot_count` positional custody-slot index matching `ResumeStageByKey` with zero repeated `SingleUseCustodySlotForm` entries across admitted custody operations).
//!   - `pub fn reconcile_custody<'a>(deps: &'a CustodyReconcileDeps, params: CustodyReconcileParams, payload: CustodyReconcilePayload) -> CustodyReconcileFuture<'a>`:
//!     Runs every reconciliation, including its `ICustodyPort::invoke` port call and the irreversible effect behind it, inside a direct workspace `tracing::info_span!("custody_reconcile", ...)` (attached across `.await` via `tracing::Instrument::instrument` with zero non-`Send` span guard or lock guard held across `.await`) (`XA-03`).
//!     The span carries `run_key` (lowercase hex of `payload.run_key.correlation_id()`), `stage_identifier` (lowercase hex of `payload.stage_key.stage_identity_digest()`), `run_key_scope = payload.run_key.scope_kind().name()`, `run_key_issued_at_unix_millis = payload.run_key.issued_at_unix_millis()`, `stage_namespace = params.store_params.plan_params.namespace().as_str()`, `stage_operation = params.custody_plan_params.operation_kind().name()`, the member identifier `custody_member = params.custody_identifier.name()`, and `store_member = params.store_params.identifier.name()`.
//!     Every exit branch emits one structured outcome event inside that span carrying `duration_millis`, the elapsed time of the call measured with `std::time::Instant` off `wasm32` and `0_u64` on `wasm32`, independent of `reconcile_started_at_unix_millis` and every store timestamp, and `outcome_kind`.
//!     Every error event also carries `disposition` and `refusal_detail` as closed identifier spellings. For a member-source error `refusal_detail` is `"member_source"`, and the source's own text is never emitted.
//!     Every reclaimed lapsed lease emits an event whose `setting` field is `"timing_policy.lease_duration_millis"`, and a refusal of more than `MAX_SINGLE_USE_CUSTODY_SLOTS` custodied slots emits an event whose `setting` field is `"MAX_SINGLE_USE_CUSTODY_SLOTS"`.
//!     `#[cfg(test)]` verification of the span, every outcome event, and every `setting` event is exclusively via `telemetry_capture::capture::arm`, with zero local subscriber, warm-up loop, or harness.
//! - Closed escalation-reason identifier, reconciliation success outcomes, and secret-free thread-safe failure records (`Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and zero raw secret bytes):
//!   - `CustodyEscalationReason` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), exposing `ALL` in strictly ascending `Ord` order and total lowercase snake-case `const fn name(self) -> &'static str` across `AmbiguousPortFailure` (`"ambiguous_port_failure"`), `EmittedOutputFormRejected` (`"emitted_output_form_rejected"`), `OutputReceiptDecodeFailed` (`"output_receipt_decode_failed"`), `UpgradeBindingOrEnvelopeMismatch` (`"upgrade_binding_or_envelope_mismatch"`), and `RecoveryPrincipalOrAnchorMismatch` (`"recovery_principal_or_anchor_mismatch"`).
//!   - Discrete success outcomes nested inside `CustodyReconcileSuccessReturn` (move-only `!Clone`, `!Copy`, form-descriptor-only `Debug`, `#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]`, arms `AlreadySettledReplay(Box<CustodySettledReplayOutcome>)` and `ReconciledCommit(Box<CustodyReconciledCommitOutcome>)`):
//!     - `CustodySettledReplayOutcome` (`Clone`, `Debug`, `PartialEq`, `Eq`, `{ pub stage_key: StageIdempotencyKey, pub outcome_record: IdempotencyOutcomeRecord, pub retention_expires_at_unix_millis: u64, pub output_slot_statuses: Vec<SettledOutputSlotClaimEntry> }` over [`boundary_wrappers::idempotency_primitives`], [`idempotency_store_port::declaration`], and [`idempotency_store_port::port`], where `output_slot_statuses` is ordered by strictly ascending `declaration.slot_index` aligned element-for-element with `outcome_record.output_slot_declarations()` with zero repeated `SettledOutputSlotClaimEntry` entries).
//!     - `CustodyReconciledCommitOutcome` (move-only `!Clone`, `!Copy`, form-descriptor-only `Debug`, `#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]`, `{ pub stage_key: StageIdempotencyKey, pub custody_output: CustodyFamilyOutput, pub settled_fencing_token: FencingToken, pub previous_lapsed_token: FencingToken, pub settled_at_unix_millis: u64, pub retention_expires_at_unix_millis: u64 }` over [`boundary_wrappers::idempotency_primitives`] and [`crate::port`]).
//!   - `CustodyReconcileSlotRefusal` (`Clone`, `Debug`, `PartialEq`, `Eq`, `std::fmt::Display`, `std::error::Error`), enumerating `SlotCountExceedsMaximum { actual_count: usize, max_count: usize }`, `ForbiddenForOperation { operation: CustodyOperationKind, slot_form: SingleUseCustodySlotForm }`, `IssuanceFormMismatch { expected_form: IssuanceSecretFormDescriptor, actual_form: IssuanceSecretFormDescriptor }`, `DuplicatePresenceNonceSlot`, and `IdempotencyDeclaration(Box<IdempotencyStoreDeclarationError>)` ([`idempotency_store_port::declaration`]).
//!   - `CustodyOutputConformanceViolation` (`Debug`, `PartialEq`, `Eq`, `std::fmt::Display`, `std::error::Error`, `Send + Sync + 'static`, exposing `const fn escalation_reason(&self) -> CustodyEscalationReason`):
//!     - Projection, form-parity, and receipt-decoder arms (with callee-error arms named by each callee's distinguishing noun): `ProjectedForm(Box<CustodyRefusalDetail>)` ([`crate::error`]) and `ExpectedFormMismatch { expected_form: Box<CustodyOutputFormDescriptor>, actual_form: Box<CustodyOutputFormDescriptor> }` ([`crate::declaration`], both projecting `EmittedOutputFormRejected`), plus `BlobHeader(CustodyDeclarationError)` ([`crate::declaration`]), `DeploymentIdentity(Box<DeploymentIdentityError>)` ([`protocol_products::deployment_identity`]), `KeyCommitment(Box<KeyCommitmentError>)` ([`protocol_products::key_commitment`]), and `EnvelopeForms(Box<EnvelopeFormsError>)` ([`protocol_products::envelope_and_pop_forms`], all projecting `OutputReceiptDecodeFailed`).
//!     - `IW-02`, `IW-04`, and `IW-05` upgrade and recovery verification mismatch arms: `UpgradeExpectationMismatch { expected_principal: PrincipalId, actual_principal: PrincipalId, verified_held_envelope_count: u32, min_expected_count: u32 }` and `FinalizeExpectationMismatch { expected_principal: PrincipalId, actual_principal: PrincipalId, expected_active_version: CustodyBlobVersion, actual_active_version: CustodyBlobVersion, retired_wrapping_key_generation: u64 }` (both projecting `UpgradeBindingOrEnvelopeMismatch`), and `RootRecoveryExpectationMismatch { expected_principal: PrincipalId, actual_principal: PrincipalId, expected_mode: CustodyRecoveryMode, actual_mode: CustodyRecoveryMode }` (projecting `RecoveryPrincipalOrAnchorMismatch`).
//!   - `CustodyDefinitiveRefusalError` (move-only `!Clone`, `!Copy`, form-descriptor-only `Debug` and `Display`, `std::error::Error`, `#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]`, `{ pub stage_key: StageIdempotencyKey, pub settled_fencing_token: FencingToken, pub previous_lapsed_token: FencingToken, pub settled_at_unix_millis: u64, pub retention_expires_at_unix_millis: u64, pub released_single_use_inputs: RecoveredSingleUseInputs, pub custody_error: CustodyError }` over [`boundary_wrappers::idempotency_primitives`], [`idempotency_store_port::error`], and [`crate::error`]):
//!     Exposes consuming `into_released_single_use_inputs(self) -> RecoveredSingleUseInputs` and `into_parts(self) -> CustodyDefinitiveRefusalParts` (`{ pub stage_key, pub settled_fencing_token, pub previous_lapsed_token, pub settled_at_unix_millis, pub retention_expires_at_unix_millis, pub released_single_use_inputs, pub custody_error }`) while surfacing `Some(&self.custody_error)` from `Error::source`.
//!   - `CustodySettledPostEffectError` (move-only `!Clone`, `!Copy`, form-descriptor-only `Debug` and `Display`, `std::error::Error`, `#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]`, `{ pub stage_key: StageIdempotencyKey, pub settled_fencing_token: FencingToken, pub previous_lapsed_token: FencingToken, pub settled_at_unix_millis: u64, pub retention_expires_at_unix_millis: u64, pub custody_error: CustodyError }`, surfacing `Some(&self.custody_error)` from `Error::source`).
//!   - `CustodySettlementStoreFailure` (move-only `!Clone`, `!Copy`, form-descriptor-only `Debug` and `Display`, `std::error::Error`, `#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]`, `{ pub stage_key: StageIdempotencyKey, pub reclaimed_fencing_token: FencingToken, pub attempted_fact_kind: ObservedSettlementFactKind, pub custody_error: CustodyError, pub store_error: IdempotencyStoreError }`, preserving both `custody_error` and `store_error` unchanged when `SettleStageOutcome` fails after an `ICustodyPort` error and surfacing `Some(&self.store_error)` from `Error::source`).
//!   - `CustodyUnresolvableCause` (move-only `!Clone`, `!Copy`, form-descriptor-only `Debug` and `Display`, `#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]`, arms `PortAmbiguous(CustodyError)` projecting `CustodyEscalationReason::AmbiguousPortFailure` and `OutputConformance(Box<CustodyOutputConformanceViolation>)` delegating `CustodyOutputConformanceViolation::escalation_reason`, exposing `const fn escalation_reason(&self) -> CustodyEscalationReason`).
//!   - `CustodyUnresolvableReconcileError` (move-only `!Clone`, `!Copy`, form-descriptor-only `Debug` and `Display`, `std::error::Error`, `#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]`, `{ pub stage_key: StageIdempotencyKey, pub reclaimed_fencing_token: FencingToken, pub previous_lapsed_token: FencingToken, pub lease_expires_at_unix_millis: u64, pub cause: CustodyUnresolvableCause }`, exposing `const fn escalation_reason(&self) -> CustodyEscalationReason` and surfacing `Some(custody_error)` or `Some(violation.as_ref())` unconditionally from `Error::source` while leaving durable at-rest store custody persisted for operator escalation).
//!   - `CustodyReconcileError` (move-only `!Clone`, `!Copy`, form-descriptor-only `Debug` and `Display`, `std::error::Error`, `Send + Sync + 'static`, `#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]`, boxing multi-field payloads below Clippy's `result_large_err` and `large_enum_variant` ceilings):
//!     - Pre-dispatch validation and acceptance arms: `ZeroStartTimestamp`, `UnselectedCustodyMember { identifier: CustodyIdentifier }`, `ReadOnlyOperationUnsupported { operation: CustodyOperationKind }`, `ExecutionKeyScopeMismatch { expected_scope: ExecutionIdempotencyScopeKind, actual_scope: IdempotencyScopeKind }`, `VerificationExpectationOperationMismatch { operation: CustodyOperationKind }`, `CustodyAcceptance(Box<CustodyCompositionRefusal>)` ([`crate::acceptance`]), `IneligibleCustodiedSlot { slot_index: usize, reason: Box<CustodyReconcileSlotRefusal> }`, `IncompatibleExpectedOutcomeForm { stage_key: Box<StageIdempotencyKey> }`, and `UnsupportedOutcomeRecordVersion { record_version: SettlementOutcomeRecordVersion, identifier: CustodyIdentifier }`.
//!     - Store, deduplication, record-assembly, custody-settlement, and escalation arms: `UnexpectedStoreOutputVariant { expected_operation: IdempotencyStoreOperationKind, actual_operation: IdempotencyStoreOperationKind }`, `DeduplicationIdentityMismatch { stage_key: Box<StageIdempotencyKey> }`, `IdempotencyPrimitive(IdempotencyPrimitiveError)` ([`boundary_wrappers::idempotency_primitives`]), `IdempotencyDeclaration(Box<IdempotencyStoreDeclarationError>)` ([`idempotency_store_port::declaration`]), `IdempotencyStore(Box<IdempotencyStoreError>)` ([`idempotency_store_port::error`]), `CustodyLiveLeaseConflict(CustodyError)` ([`crate::error`]), `DefinitiveNoEffectSettled(Box<CustodyDefinitiveRefusalError>)`, `SettledPostEffectObserved(Box<CustodySettledPostEffectError>)`, `SettlementStoreAfterCustodyFailure(Box<CustodySettlementStoreFailure>)`, and `UnresolvableInFlight(Box<CustodyUnresolvableReconcileError>)`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `*Overrides` (`#[derive(Default)]`) and `build_*` builders in `mock.rs` for every owned struct declared in this folder (with zero enum builders on closed sums and zero stateless `ICustodyPort` stub because stateful `ICustodyPort` substitution lives in sibling `port_substitute`):
//!     - Collaborator, parameter, expectation, and payload builders: `CustodyReconcileMemberOverrides` and `build_custody_reconcile_member(port: SharedCustodyPort, overrides: CustodyReconcileMemberOverrides) -> CustodyReconcileMember` (taking handed `port: SharedCustodyPort` ahead of `overrides`), `CustodyReconcileDepsOverrides` and `build_custody_reconcile_deps` (defaulting `idempotency_store` via `build_idempotency_store_call_deps` from [`idempotency_store_port::call`]), `CustodyReconcileParamsOverrides` and `build_custody_reconcile_params`, `UpgradeReconcileExpectationOverrides` and `build_upgrade_reconcile_expectation`, `FinalizeUpgradeReconcileExpectationOverrides` and `build_finalize_upgrade_reconcile_expectation`, `RootRecoveryReconcileExpectationOverrides` and `build_root_recovery_reconcile_expectation`, and `CustodyReconcilePayloadOverrides` and `build_custody_reconcile_payload`.
//!     - Outcome and failure-record builders: `*Overrides` and `build_*` builders for `CustodySettledReplayOutcome`, `CustodyReconciledCommitOutcome`, `CustodyDefinitiveRefusalParts`, `CustodyDefinitiveRefusalError`, `CustodySettledPostEffectError`, `CustodySettlementStoreFailure`, and `CustodyUnresolvableReconcileError`.
//!   - Standalone function mock `mock_reconcile_custody` implementing `CustodyReconcileFn` with identical signature, zero extra parameters, and zero call-recording state, returning a boxed ready `Send` future resolving to `Ok(CustodyReconcileSuccessReturn::ReconciledCommit(...))` aligned with `params.custody_plan_params.operation_kind()` over [`crate::port`] response builders.
//!
//! Branches (`CustodyEscalationReason`, `CustodyReconcileParams`, and `FinalizeUpgradeReconcileExpectation` canonical `Ord` ordering and identifier spelling):
//! - `BRANCH-RECONCILE-CLOSED-SET-AND-PARAMS-ORDER`:
//!   Condition: `CustodyEscalationReason::ALL` is queried via `name(self)` and compared across adjacent pairs and `BTreeSet` insertion, and `CustodyReconcileParams` and `FinalizeUpgradeReconcileExpectation` instances differing across single fields are compared via `Ord::cmp` and inserted into `BTreeSet`.
//!   Decision: exhaustive `match` maps each `CustodyEscalationReason` variant to its distinct canonical lowercase snake-case `&'static str` spelling, and derived `Ord` orders `CustodyEscalationReason::ALL` in strictly ascending declaration order and orders `CustodyReconcileParams` and `FinalizeUpgradeReconcileExpectation` deterministically by fields in declared order without `HashSet` or `HashMap`.
//!   Dependency: `Ord::cmp` across [`crate::declaration`], [`protocol_products::deployment_identity`], and [`idempotency_store_port::call`].
//!   Outcome: returns distinct static spellings, and `ALL` and `BTreeSet` iteration orders match deterministically across runs.
//!
//! Branches (`CustodyReconcileMember`, `CustodyReconcileDeps`, outcomes, and error records secret-free `Debug` and `Display` formatting and test-configuration equality):
//! - `BRANCH-RECONCILE-DIAGNOSTICS-SECRET-FREE`:
//!   Condition: `CustodyReconcileMember`, `CustodyReconcileDeps`, `CustodyReconciledCommitOutcome`, `CustodyReconcileSuccessReturn`, `CustodyReconcileSlotRefusal`, `CustodyOutputConformanceViolation`, `CustodyDefinitiveRefusalError`, `CustodySettledPostEffectError`, `CustodySettlementStoreFailure`, `CustodyUnresolvableCause`, `CustodyUnresolvableReconcileError`, or `CustodyReconcileError` is formatted via `std::fmt::Debug` or `std::fmt::Display` (and move-only outcome or error types are compared under `#[cfg(any(test, feature = "test-support"))]` `PartialEq::eq`).
//!   Decision: formats `CustodyReconcileMember` and `CustodyReconcileDeps` from `CustodyMemberDeclaration`, `BTreeMap` `CustodyIdentifier` keys, and `IdempotencyStoreCallDeps` metadata without requiring `Debug` on `dyn ICustodyPort`, formats every outcome and error type from closed identifier spellings (`name()`), fencing tokens, timestamps, public commitments and blob headers, and form-descriptor-only wrapper summaries without reading or emitting any raw secret byte, and under test configuration compares wrapper-bearing outcomes and errors via constant-time equality (`IW-04`, `XA-03`).
//!   Dependency: closed identifier `name` methods across [`crate::declaration`], [`crate::error`], [`boundary_wrappers::idempotency_primitives`], and [`idempotency_store_port::declaration`], plus `CustodyError::fmt` and `IdempotencyStoreError::fmt`.
//!   Outcome: writes secret-free diagnostic text and evaluates deterministic test-configuration equality.
//!
//! Branches (`CustodyDefinitiveRefusalError::into_released_single_use_inputs` and `CustodyDefinitiveRefusalError::into_parts`):
//! - `BRANCH-RECONCILE-RECOVER-RELEASED-SINGLE-USE-INPUTS`:
//!   Condition: caller consumes `CustodyDefinitiveRefusalError` via `into_released_single_use_inputs(self)` or `into_parts(self)` after `reconcile_custody` settles a definitive no-effect refusal (`ObservedSettlementFactKind::NoEffectObserved`).
//!   Decision: moves `released_single_use_inputs` (`RecoveredSingleUseInputs` carrying any `IssuanceSecretProduct` or `SingleUseWrapper` presence-confirmation nonce released once by `SettleStageOutcome`) out by value, or decomposes all seven fields into `CustodyDefinitiveRefusalParts` preserving `custody_error` unchanged without copying secret buffers (`IW-04`, `XA-03`).
//!   Dependency: `RecoveredSingleUseInputs` from [`idempotency_store_port::error`] and `CustodyError` from [`crate::error`].
//!   Outcome: returns `RecoveredSingleUseInputs` or `CustodyDefinitiveRefusalParts` by move with every released single-use product and opaque member error intact.
//!
//! Branches (`CustodyEscalationReason` projection across `CustodyOutputConformanceViolation`, `CustodyUnresolvableCause`, and `CustodyUnresolvableReconcileError`, and `std::error::Error::source` delegation across `CustodyReconcileSlotRefusal`, `CustodyOutputConformanceViolation`, `CustodyDefinitiveRefusalError`, `CustodySettledPostEffectError`, `CustodySettlementStoreFailure`, `CustodyUnresolvableReconcileError`, and `CustodyReconcileError`):
//! - `BRANCH-RECONCILE-ERROR-SOURCE-DELEGATION`:
//!   Condition: `escalation_reason(&self)` is called on `CustodyOutputConformanceViolation`, `CustodyUnresolvableCause`, or `CustodyUnresolvableReconcileError`, or `std::error::Error::source(&self)` is called on any variant or record of the folder's error types.
//!   Decision: exhaustive `match` maps `CustodyUnresolvableCause` and `CustodyOutputConformanceViolation` onto their deterministic `CustodyEscalationReason`, surfaces `Some(callee_err)` from `Error::source` on every callee-error-carrying variant (`CustodyCompositionRefusal`, `IdempotencyStoreDeclarationError`, `IdempotencyPrimitiveError`, `IdempotencyStoreError`, `CustodyError`, `CustodyDeclarationError` including `ProjectedForm` carrying `CustodyRefusalDetail::Declaration`, `DeploymentIdentityError`, `KeyCommitmentError`, `EnvelopeFormsError`, and nested folder error records including both arms of `CustodyUnresolvableCause`) preserving typed reference downcasting without altering opaque sources, and returns `None` on data-only `ProjectedForm` refusal details and local precondition, expectation-mismatch, and unexpected-variant arms (`XA-03`, `IW-02`, `IW-04`, `IW-05`).
//!   Dependency: `std::error::Error::source` across [`crate::declaration`], [`crate::error`], [`crate::acceptance`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::envelope_and_pop_forms`], [`idempotency_store_port::declaration`], and [`idempotency_store_port::error`].
//!   Outcome: returns the deterministic `CustodyEscalationReason`, and returns `Some(&dyn std::error::Error)` on callee-error arms and `None` on data-only refusal and local arms.
//!
//! Branches (`reconcile_custody`):
//! Every branch below emits its outcome event, and any `setting` event, inside `"custody_reconcile"` as the `reconcile_custody` observability contract states, verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm`.
//! - `BRANCH-RECONCILE-REFUSE-ZERO-START-TIMESTAMP@v2`:
//!   Condition: `payload.reconcile_started_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS` (`0_u64`).
//!   Decision: rejects uninitialized zero reconciliation start timestamp ahead of member lookup, acceptance, or store calls and emits the error outcome `tracing` event inside `"custody_reconcile"`, verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm` (`XA-03`).
//!   Dependency: `MIN_ISSUED_AT_UNIX_MILLIS` from [`boundary_wrappers::idempotency_primitives`].
//!   Outcome: returns `CustodyReconcileFuture` resolving to `Err(CustodyReconcileError::ZeroStartTimestamp)`.
//! - `BRANCH-RECONCILE-REFUSE-UNSELECTED-CUSTODY-MEMBER@v2`:
//!   Condition: `payload.reconcile_started_at_unix_millis >= MIN_ISSUED_AT_UNIX_MILLIS`, and `deps.custody_members.get(&params.custody_identifier)` returns `None` or returns `Some(member)` with `member.declaration.identifier() != params.custody_identifier`.
//!   Decision: refuses reconciliation against an unregistered or miskeyed `CustodyIdentifier` ahead of any store or custody port call (`IW-02`, `XA-03`).
//!   Dependency: `BTreeMap::get` and `CustodyMemberDeclaration::identifier` from [`crate::declaration`].
//!   Outcome: returns `CustodyReconcileFuture` resolving to `Err(CustodyReconcileError::UnselectedCustodyMember { identifier: params.custody_identifier })`.
//! - `BRANCH-RECONCILE-REFUSE-READ-ONLY-OPERATION@v2`:
//!   Condition: `params.custody_identifier` resolves to a matching `CustodyReconcileMember`, and either `params.custody_plan_params.operation_kind().effect_profile()` is `CustodyOperationEffectProfile::ReadOnlyNoIrreversibleEffect` (`ReadCustodiedMaterial`) or `params.custody_plan_params.execution_scope()` is `None`.
//!   Decision: refuses reconciling non-irreversible read-only custody calls that never enter durable idempotency-store lease custody (`XA-03`).
//!   Dependency: `CustodyOperationKind::effect_profile` and `CustodyStagePlanParams` accessors from [`crate::declaration`].
//!   Outcome: returns `CustodyReconcileFuture` resolving to `Err(CustodyReconcileError::ReadOnlyOperationUnsupported { operation: params.custody_plan_params.operation_kind() })`.
//! - `BRANCH-RECONCILE-REFUSE-EXECUTION-KEY-SCOPE-MISMATCH@v2`:
//!   Condition: `params.custody_plan_params` names an irreversible custody operation with `Some(expected_scope)`, and `payload.stage_key.scope_kind() != expected_scope.into_scope_kind()` (including `IdempotencyScopeKind::SagaRun`).
//!   Decision: refuses run-level `SagaRun` keys and execution keys whose `IdempotencyScopeKind` disagrees with the stage's planned execution scope ahead of store reclamation (`XA-03`).
//!   Dependency: `StageIdempotencyKey::scope_kind` and `ExecutionIdempotencyScopeKind::into_scope_kind` from [`boundary_wrappers::idempotency_primitives`].
//!   Outcome: returns `CustodyReconcileFuture` resolving to `Err(CustodyReconcileError::ExecutionKeyScopeMismatch { expected_scope, actual_scope: payload.stage_key.scope_kind() })`.
//! - `BRANCH-RECONCILE-REFUSE-VERIFICATION-EXPECTATION-OPERATION-MISMATCH@v2`:
//!   Condition: execution key scope matches, and `payload.verification_expectation` is `InPlaceUpgrade(_)` when `operation_kind != CustodyOperationKind::VerifyAndStageInPlaceUpgrade`, `FinalizeUpgrade(_)` when `operation_kind != CustodyOperationKind::FinalizeVerifiedUpgrade`, or `RootRecovery(_)` when `operation_kind != CustodyOperationKind::RecoverRootFromHolderSeed`.
//!   Decision: refuses mismatched operation-specific upgrade or recovery verification expectations ahead of store or port calls (`IW-02`, `IW-04`, `IW-05`).
//!   Dependency: `CustodyStagePlanParams` operation accessor from [`crate::declaration`].
//!   Outcome: returns `CustodyReconcileFuture` resolving to `Err(CustodyReconcileError::VerificationExpectationOperationMismatch { operation: operation_kind })`.
//! - `BRANCH-RECONCILE-REFUSE-CUSTODY-ACCEPTANCE@v2`:
//!   Condition: pre-acceptance timestamp, member, irreversible-operation, key-scope, and expectation-kind checks hold, and `accept_custody(&CustodyAcceptanceDeps, CustodyAcceptanceParams { declaration: member.declaration.clone(), plan_params: params.custody_plan_params }, CustodyAcceptancePayload { input_form: payload.expected_input_form.clone(), observed_key_scope: Some(payload.stage_key.scope_kind()), secret_slot_forms: BTreeSet::new(), single_use_issuance_form: None, envelope_secret_key_forms: BTreeSet::new() })` returns `Err(composition_refusal)`.
//!   Decision: enforces pre-decode family acceptance against `member.declaration` and `params.custody_plan_params` (covering capability support, `DeviceRole::Root` confinement, `SecretCustodyClass::MemoryOnly` and `WrappingKey` exclusions, `Q17g` pairwise algebra exclusions, `ML-DSA-87` `RotationGuardedMlDsa87` explicit-rotation recovery guards, and `MayRepeatRequiresPlanAdmission` crash-repetition admission) before reclaiming any store lease (`IW-02`, `IW-04`, `IW-05`, `XA-03`).
//!   Dependency: `accept_custody` from [`crate::acceptance`].
//!   Outcome: returns `CustodyReconcileFuture` resolving to `Err(CustodyReconcileError::CustodyAcceptance(Box::new(composition_refusal)))`.
//! - `BRANCH-RECONCILE-REFUSE-INELIGIBLE-CUSTODIED-SLOT@v2`:
//!   Condition (slot count or custody eligibility): `accept_custody` succeeds, and `payload.custodied_input_slots.len() > MAX_SINGLE_USE_CUSTODY_SLOTS` (`16`) or any `slot_form` fails `SingleUseCustodySlotForm::validate_custody_eligibility()` (refusing `SecretCustodyClass::MemoryOnly` `RawWrapper` secrets such as `DecryptedCredential`, `PieceGroupKey`, `TrapdoorSetupIntermediate` `R_Z`, and `EphemeralPairingSecret` `dk_pair` or coin `m`).
//!   Condition (operation-slot parity): `ProvisionRootAuthority` / `ProvisionDeviceAndEnvelopeSecrets` / `RecoverRootFromHolderSeed` supplies non-empty `custodied_input_slots`, `PersistEntitlementEnvelope` / `VerifyAndStageInPlaceUpgrade` / `FinalizeVerifiedUpgrade` / `PurgeRevokedDeviceCustody` supplies `> 1` slot or any slot other than `RawWrapper(SingleUseFormDescriptor::PublicUnscoped { material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce, .. })`, or `StoreErasedRzIssuanceSecret` lacks its leading `SingleUseCustodySlotForm::IssuanceSecret(issuance_form)` matching `expected_input_form` (or supplies `> 2` slots or an ineligible accompanying slot).
//!   Decision: enforces operation-scoped single-use store custody invariants and `SecretCustodyClass::CustodyProtected` / `PresenceConfirmationNonce` discipline before reclaiming custody slots (`IW-04`, `IW-05`, `XA-03`).
//!   Dependency: `SingleUseCustodySlotForm::validate_custody_eligibility` and `MAX_SINGLE_USE_CUSTODY_SLOTS` from [`idempotency_store_port::declaration`], `SingleUseFormDescriptor` and `PublicSingleUseMaterialKind` from [`boundary_wrappers::single_use_wrapper`], and `SecretCustodyClass` from [`boundary_wrappers::secret_wrapper`].
//!   Outcome: returns `CustodyReconcileFuture` resolving to `Err(CustodyReconcileError::IneligibleCustodiedSlot { slot_index, reason: Box::new(slot_refusal) })`.
//! - `BRANCH-RECONCILE-REFUSE-INCOMPATIBLE-OUTCOME-FORM-OR-VERSION@v2`:
//!   Condition: `accept_custody` and `custodied_input_slots` hold, and either `!member.declaration.outcome_record_versions().contains(&payload.expected_outcome_form.minimum_record_version())` or `payload.expected_outcome_form.arm_form()` is `IdempotencyOutcomeArmForm::ObservedSettlement { .. }` or declares any `OutcomeOutputSlotDeclaration` with `custody_mode() != OutputSlotCustodyMode::PublicMultiUse`.
//!   Decision: refuses unsupported `SettlementOutcomeRecordVersion` tags and outcome schemas incompatible with irreversible custody responses (which emit only secret-free `PublicMultiUse` commitments, blob headers, and lifecycle receipts) ahead of store reclamation (`IW-02`, `IW-04`, `XA-03`).
//!   Dependency: `CustodyMemberDeclaration::outcome_record_versions` from [`crate::declaration`], `IdempotencyOutcomeRecordForm::minimum_record_version`, `IdempotencyOutcomeRecordForm::arm_form`, and `OutcomeOutputSlotDeclaration::custody_mode` from [`idempotency_store_port::declaration`], and `OutputSlotCustodyMode` from [`boundary_wrappers::idempotency_primitives`].
//!   Outcome: returns `CustodyReconcileFuture` resolving to `Err(CustodyReconcileError::UnsupportedOutcomeRecordVersion { record_version, identifier: params.custody_identifier })` or `Err(CustodyReconcileError::IncompatibleExpectedOutcomeForm { stage_key: Box::new(payload.stage_key) })`.
//! - `BRANCH-RECONCILE-PROPAGATE-RESUME-STORE-ERROR@v2`:
//!   Condition: pre-dispatch checks succeed, and `call_idempotency_store(&deps.idempotency_store, params.store_params.clone(), resume_call_payload).await` (`IdempotencyStoreOperationSlotForms::ResumeStageByKey` and `IdempotencyStoreInput::ResumeStageByKey`) returns `Err(store_error)` (covering `LiveLeaseConflict`, `RecordNotFound`, `KeyPayloadMismatch`, `ReplayedFailure` carrying data-only `ObservedSettlementOutcomeRecord`, `ReceiptFormRefusal`, and opaque store member errors).
//!   Decision: surfaces `store_error` unchanged without invoking `ICustodyPort` (`XA-03`).
//!   Dependency: `call_idempotency_store` from [`idempotency_store_port::call`], `IdempotencyStoreOperationSlotForms` from [`idempotency_store_port::acceptance`], and `IdempotencyStorePayload` from [`idempotency_store_port::port`].
//!   Outcome: resolves to `Err(CustodyReconcileError::IdempotencyStore(Box::new(store_error)))`.
//! - `BRANCH-RECONCILE-UNEXPECTED-STORE-OUTPUT-VARIANT@v2`:
//!   Condition: `call_idempotency_store` on `ResumeStageByKey` returns any of the seven `IdempotencyStoreOutput` variants other than `StageResumedOrReplay`, or `call_idempotency_store` on `SettleStageOutcome` returns any of the seven `IdempotencyStoreOutput` variants other than `StageOutcomeSettled`.
//!   Decision: exhaustive 8-arm `match` over `IdempotencyStoreOutput` (with zero wildcard arm) refuses mismatched store-output variants fail-closed (`XA-03`).
//!   Dependency: `call_idempotency_store` from [`idempotency_store_port::call`] and `IdempotencyStoreOutput` from [`idempotency_store_port::port`].
//!   Outcome: resolves to `Err(CustodyReconcileError::UnexpectedStoreOutputVariant { expected_operation, actual_operation })`.
//! - `BRANCH-RECONCILE-ALREADY-SETTLED-REPLAY@v2`:
//!   Condition: `call_idempotency_store` on `ResumeStageByKey` returns `Ok(IdempotencyStoreOutput::StageResumedOrReplay(resp))` with `StageResumeDecision::SettledReplay(settled_replay)`.
//!   Decision: verifies `member.declaration.outcome_record_versions().contains(&settled_replay.outcome_record.record_version())` (refusing unrecognized retained outcome record versions fail-closed with `UnsupportedOutcomeRecordVersion`) and returns the already-settled `OutputProducts` replay summary without re-invoking `ICustodyPort` (`XA-03`, `IW-02`).
//!   Dependency: `call_idempotency_store` from [`idempotency_store_port::call`], `IdempotencyOutcomeRecord::record_version` from [`idempotency_store_port::declaration`], and `CustodyMemberDeclaration::outcome_record_versions` from [`crate::declaration`].
//!   Outcome: resolves to `Ok(CustodyReconcileSuccessReturn::AlreadySettledReplay(Box::new(CustodySettledReplayOutcome { .. })))`, or `Err(CustodyReconcileError::UnsupportedOutcomeRecordVersion { .. })` when the retained record version is unsupported.
//! - `BRANCH-RECONCILE-REFUSE-RECLAIMED-DEDUPLICATION-MISMATCH@v2`:
//!   Condition: `call_idempotency_store` on `ResumeStageByKey` returns `StageResumeDecision::ReclaimedInFlight(resumed_stage)` (advancing `active_fencing_token` past `previous_lapsed_token` and emitting the `"timing_policy.lease_duration_millis"` `setting` event, verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm`), and either `payload.expected_deduplication` is `Some(ref expected_dedup)` with `resumed_stage.recorded_deduplication.as_ref() != Some(expected_dedup)` or `resumed_stage.recorded_deduplication` carries `ServiceDeduplicationIdentity::KeyRotation { signer_scheme, .. }` with `!signer_scheme.has_pq_rotation_and_migration_authority()`.
//!   Decision: refuses running `ICustodyPort` over a mismatched or non-`ML-DSA-87`-authoritative deduplication identity, dropping transient `in_flight_custody_slots` in memory while keeping durable at-rest custody persisted in [`idempotency_store_port::port`] (`IW-05`, `XA-03`).
//!   Dependency: `call_idempotency_store` from [`idempotency_store_port::call`], `ServiceDeduplicationIdentity` from [`idempotency_store_port::declaration`], and `SignatureSchemeId::has_pq_rotation_and_migration_authority` from [`protocol_products::key_commitment`].
//!   Outcome: resolves to `Err(CustodyReconcileError::DeduplicationIdentityMismatch { stage_key: Box::new(payload.stage_key) })`.
//! - `BRANCH-RECONCILE-CUSTODY-LIVE-LEASE-CONFLICT@v2`:
//!   Condition: `ReclaimedInFlight(resumed_stage)` deduplication checks pass, and `member.port.invoke(CustodyPortParams { plan_params: params.custody_plan_params }, CustodyPortPayload { idempotency_key: payload.stage_key, envelope: CustodyInvocationEnvelope::ResumeByKey }).await` returns `Err(custody_error)` with `custody_error.refusal_detail()` matching `Some(CustodyRefusalDetail::LiveLeaseConflict { .. })`.
//!   Decision: preserves active adapter-side lease isolation by writing zero settlement record to [`idempotency_store_port::call`] and surfacing `custody_error` unchanged (`XA-03`).
//!   Dependency: `ICustodyPort::invoke` from [`crate::port`] and `CustodyError::refusal_detail` from [`crate::error`].
//!   Outcome: resolves to `Err(CustodyReconcileError::CustodyLiveLeaseConflict(custody_error))`.
//! - `BRANCH-RECONCILE-DEFINITIVE-NO-EFFECT-SETTLED@v2`:
//!   Condition: `member.port.invoke(..., CustodyInvocationEnvelope::ResumeByKey).await` returns `Err(custody_error)` with `custody_error.disposition()` equal to `CustodyDisposition::ValueRefusal` or `CustodyDisposition::PreEffectFailure` (and `refusal_detail()` not `LiveLeaseConflict`), and `call_idempotency_store` (`SettleStageOutcome` under `resumed_stage.active_fencing_token` with data-only `ObservedServiceSettlement` carrying `ObservedSettlementFactKind::NoEffectObserved` and `[operation_kind.wire_code(), device_role.wire_code()]` — zero error strings or error codes) returns `Ok(IdempotencyStoreOutput::StageOutcomeSettled(settled_resp))`.
//!   Decision: settles the stage record as `NoEffectObserved`, erases durable at-rest custody in the store while releasing any unconsumed single-use inputs (`IssuanceSecretProduct` or `PresenceConfirmationNonce`) once by move into `CustodyDefinitiveRefusalError::released_single_use_inputs`, and surfaces `custody_error` unchanged (`IW-02`, `IW-04`, `IW-05`, `XA-03`).
//!   Dependency: `ICustodyPort::invoke` from [`crate::port`], `CustodyError::disposition` from [`crate::error`], `ObservedServiceSettlement::try_new`, `SettlementOutcomeEnvelope::try_new`, and `ObservedSettlementFactKind::NoEffectObserved` from [`boundary_wrappers::idempotency_primitives`], `IdempotencyOutcomeRecordForm::from_observed_settlement_form` and `IdempotencyOutcomeRecord::try_new` from [`idempotency_store_port::declaration`], and `call_idempotency_store` from [`idempotency_store_port::call`].
//!   Outcome: resolves to `Err(CustodyReconcileError::DefinitiveNoEffectSettled(Box::new(CustodyDefinitiveRefusalError { .. })))`.
//! - `BRANCH-RECONCILE-SETTLED-POST-EFFECT-OBSERVED@v2`:
//!   Condition: `member.port.invoke(..., CustodyInvocationEnvelope::ResumeByKey).await` returns `Err(custody_error)` with `custody_error.disposition() == CustodyDisposition::SettledPostEffectFailure` (such as an `IW-02` / `IW-04` upgrade binding or held-envelope decryption check failure where the custody service retained previous blobs and rolled back staged artifacts, or an `IW-05` recovery binding mismatch), and `call_idempotency_store` (`SettleStageOutcome` under `resumed_stage.active_fencing_token` with data-only `ObservedSettlementFactKind::RevertedOnServiceState`) returns `Ok(IdempotencyStoreOutput::StageOutcomeSettled(settled_resp))`.
//!   Decision: records the data-only `RevertedOnServiceState` settlement fact under the reclaimed fencing token, erases durable in-flight custody without releasing consumed single-use inputs, and surfaces `custody_error` unchanged (`IW-02`, `IW-04`, `IW-05`, `XA-03`).
//!   Dependency: `ICustodyPort::invoke` from [`crate::port`], `CustodyError::disposition` from [`crate::error`], `ObservedServiceSettlement::try_new`, `SettlementOutcomeEnvelope::try_new`, and `ObservedSettlementFactKind::RevertedOnServiceState` from [`boundary_wrappers::idempotency_primitives`], `IdempotencyOutcomeRecordForm::from_observed_settlement_form` and `IdempotencyOutcomeRecord::try_new` from [`idempotency_store_port::declaration`], and `call_idempotency_store` from [`idempotency_store_port::call`].
//!   Outcome: resolves to `Err(CustodyReconcileError::SettledPostEffectObserved(Box::new(CustodySettledPostEffectError { .. })))`.
//! - `BRANCH-RECONCILE-SETTLEMENT-STORE-FAILURE-AFTER-CUSTODY-ERROR@v2`:
//!   Condition: `member.port.invoke(..., CustodyInvocationEnvelope::ResumeByKey).await` returns `Err(custody_error)` (`ValueRefusal`, `PreEffectFailure`, or `SettledPostEffectFailure`), and either outcome-record assembly fails (`IdempotencyPrimitiveError` / `IdempotencyStoreDeclarationError`) or `call_idempotency_store` (`SettleStageOutcome` for `NoEffectObserved` or `RevertedOnServiceState`) returns `Err(store_error)` (including `SupersededFencingToken`).
//!   Decision: preserves both `custody_error` and `store_error` intact inside `CustodySettlementStoreFailure` (or surfaces the assembly error if construction failed ahead of the store call) so neither failure is swallowed (`XA-03`).
//!   Dependency: `ICustodyPort::invoke` from [`crate::port`] and `call_idempotency_store` from [`idempotency_store_port::call`].
//!   Outcome: resolves to `Err(CustodyReconcileError::SettlementStoreAfterCustodyFailure(Box::new(CustodySettlementStoreFailure { .. })))` (or `IdempotencyPrimitive` / `IdempotencyDeclaration` on pre-call record-assembly failure).
//! - `BRANCH-RECONCILE-UNRESOLVABLE-AMBIGUOUS-PORT-FAILURE@v2`:
//!   Condition: `member.port.invoke(..., CustodyInvocationEnvelope::ResumeByKey).await` returns `Err(custody_error)` with `custody_error.disposition() == CustodyDisposition::AmbiguousInFlightFailure` (locked keystore, elapsed adapter deadline in flight, or indeterminate crash state).
//!   Decision: writes zero settlement record so durable encrypted at-rest custody remains persisted in [`idempotency_store_port::port`] and packages `custody_error` unchanged under `CustodyEscalationReason::AmbiguousPortFailure` for `plan-orchestrator` retry or operator escalation (`XA-03`, `IW-02`, `IW-04`).
//!   Dependency: `ICustodyPort::invoke` from [`crate::port`] and `CustodyError::disposition` from [`crate::error`].
//!   Outcome: resolves to `Err(CustodyReconcileError::UnresolvableInFlight(Box::new(CustodyUnresolvableReconcileError { cause: CustodyUnresolvableCause::PortAmbiguous(custody_error), .. })))`.
//! - `BRANCH-RECONCILE-UNRESOLVABLE-OUTPUT-OR-EXPECTATION-VIOLATION@v2`:
//!   Condition (form projection or receipt decode): `member.port.invoke(..., CustodyInvocationEnvelope::ResumeByKey).await` returns `Ok(custody_output)`, and `custody_output.project_output_form(CustodyOutputFormProjectionParams { plan_params: params.custody_plan_params })` fails, `actual_output_form != expected_custody_output_form` (`EmittedOutputFormRejected`), any emitted `CustodyBlobHeader` fails `encode_wire` / `decode_wire` round-trip, or any emitted boundary product (`PrincipalId`, `DeploymentId`, `ParameterSetDigest`, `EntitlementId`, `IntervalIndex`, `HandshakeKeyCommitment`, `PqKeyCommitment`, `EnvelopePublicKeyProduct`) fails `decode_receipt` (`OutputReceiptDecodeFailed`).
//!   Condition (upgrade or recovery verification expectation): `InPlaceUpgrade` or `FinalizeUpgrade` disagrees with `VerifyAndStageInPlaceUpgradeResponse` or `FinalizeVerifiedUpgradeResponse` commitments, envelope public keys, held-envelope suites, `min_verified_held_envelope_count`, or `retired_wrapping_key_generation >= MIN_CUSTODY_KEY_GENERATION` (`UpgradeBindingOrEnvelopeMismatch`), or `RootRecovery` disagrees with `RecoverRootFromHolderSeedResponse` recovery mode, principal, commitments, or envelope algebras (`RecoveryPrincipalOrAnchorMismatch`).
//!   Decision: refuses committing drifted, malformed, unverified-upgrade, or wrong-principal outputs into `idempotency-store-port` — preventing premature retirement of old custody blobs (`IW-02`, `IW-04`) or silent principal drift (`IW-05`) — while keeping durable store custody unsettled for operator escalation (`XA-03`).
//!   Dependency: `CustodyFamilyOutput::project_output_form` from [`crate::port`], `CustodyBlobHeader::encode_wire`, `CustodyBlobHeader::decode_wire`, and `MIN_CUSTODY_KEY_GENERATION` from [`crate::declaration`], and `decode_receipt` across [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], and [`protocol_products::envelope_and_pop_forms`].
//!   Outcome: resolves to `Err(CustodyReconcileError::UnresolvableInFlight(Box::new(CustodyUnresolvableReconcileError { cause: CustodyUnresolvableCause::OutputConformance(Box::new(violation)), .. })))`.
//! - `BRANCH-RECONCILE-PROPAGATE-COMMIT-SETTLEMENT-STORE-ERROR@v2`:
//!   Condition: `custody_output` passes output-form projection, `accept_custody` output parity, header and product `decode_receipt` conformance, and any `IW-02` / `IW-04` upgrade or `IW-05` recovery verification expectation, and either `SettledOutputSlot::try_new` / `SettlementOutcomeEnvelope::try_new` / `IdempotencyOutcomeRecord::try_new` fails or `call_idempotency_store` (`SettleStageOutcome` under `resumed_stage.active_fencing_token`) returns `Err(store_error)` (including `SupersededFencingToken` or `RecordAlreadySettled`).
//!   Decision: surfaces the store or record-assembly error unchanged without falsely reporting commit completion (`XA-03`).
//!   Dependency: `SettledOutputSlot::try_new` and `SettlementOutcomeEnvelope::try_new` from [`boundary_wrappers::idempotency_primitives`], `IdempotencyOutcomeRecord::try_new` from [`idempotency_store_port::declaration`], and `call_idempotency_store` from [`idempotency_store_port::call`].
//!   Outcome: resolves to `Err(CustodyReconcileError::IdempotencyStore(Box::new(store_error)))` (or `IdempotencyPrimitive` / `IdempotencyDeclaration`).
//! - `BRANCH-RECONCILE-COMMITTED-SUCCESS@v2`:
//!   Condition: `ReclaimedInFlight(resumed_stage)` succeeds, `member.port.invoke(..., CustodyInvocationEnvelope::ResumeByKey).await` returns `Ok(custody_output)` passing output-form projection, `accept_custody` output parity, header and product `decode_receipt` conformance, and `payload.verification_expectation`, and `call_idempotency_store` (`SettleStageOutcome` under `resumed_stage.active_fencing_token` writing secret-free `PublicMultiUse` `SettledOutputSlot`s aligned with `payload.expected_outcome_form`) returns `Ok(IdempotencyStoreOutput::StageOutcomeSettled(settled_resp))`.
//!   Decision: erases durable in-flight single-use input custody in [`idempotency_store_port::port`], commits the data-only `IdempotencyOutcomeRecord` under the fenced token, emits the structured success outcome `tracing` event inside `"custody_reconcile"` (verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm`), and returns `CustodyReconciledCommitOutcome` holding `custody_output` and fencing and retention metadata (`XA-03`, `IW-02`, `IW-04`, `IW-05`).
//!   Dependency: `ICustodyPort::invoke` and `CustodyFamilyOutput::project_output_form` from [`crate::port`], `CustodyBlobHeader::decode_wire` from [`crate::declaration`], `decode_receipt` across [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], and [`protocol_products::envelope_and_pop_forms`], `SettledOutputSlot::try_new` and `SettlementOutcomeEnvelope::try_new` from [`boundary_wrappers::idempotency_primitives`], `IdempotencyOutcomeRecord::try_new` from [`idempotency_store_port::declaration`], and `call_idempotency_store` from [`idempotency_store_port::call`].
//!   Outcome: resolves to `Ok(CustodyReconcileSuccessReturn::ReconciledCommit(Box::new(CustodyReconciledCommitOutcome { .. })))`.

mod conformance;
mod diagnostics;
mod dispatch;
mod dispatch_validation;
mod interface;
mod interface_errors;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_outcomes;
#[cfg(test)]
mod test_commit_success;
#[cfg(test)]
mod test_conformance_and_commit;
#[cfg(test)]
mod test_error_sources;
#[cfg(test)]
mod test_port_errors;
#[cfg(test)]
mod test_pre_dispatch;
#[cfg(test)]
mod test_store_and_port;
#[cfg(test)]
mod test_support_ports;
#[cfg(test)]
mod test_types_and_errors;

pub use self::interface::{
    CustodyDefinitiveRefusalError, CustodyDefinitiveRefusalParts, CustodyEscalationReason,
    CustodyOutputConformanceViolation, CustodyReconcileDeps, CustodyReconcileError,
    CustodyReconcileFn, CustodyReconcileFuture, CustodyReconcileMember, CustodyReconcileMemberMap,
    CustodyReconcileParams, CustodyReconcilePayload, CustodyReconcileReturn,
    CustodyReconcileSlotRefusal, CustodyReconcileSuccessReturn,
    CustodyReconcileVerificationExpectation, CustodyReconciledCommitOutcome,
    CustodySettledPostEffectError, CustodySettledReplayOutcome, CustodySettlementStoreFailure,
    CustodyUnresolvableCause, CustodyUnresolvableReconcileError,
    FinalizeUpgradeReconcileExpectation, RootRecoveryReconcileExpectation, SharedCustodyPort,
    UpgradeReconcileExpectation,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    CustodyDefinitiveRefusalErrorOverrides, CustodyDefinitiveRefusalPartsOverrides,
    CustodyReconcileDepsOverrides, CustodyReconcileMemberOverrides,
    CustodyReconcileParamsOverrides, CustodyReconcilePayloadOverrides,
    CustodyReconciledCommitOutcomeOverrides, CustodySettledPostEffectErrorOverrides,
    CustodySettledReplayOutcomeOverrides, CustodySettlementStoreFailureOverrides,
    CustodyUnresolvableReconcileErrorOverrides, FinalizeUpgradeReconcileExpectationOverrides,
    RootRecoveryReconcileExpectationOverrides, UpgradeReconcileExpectationOverrides,
    build_custody_definitive_refusal_error, build_custody_definitive_refusal_parts,
    build_custody_reconcile_deps, build_custody_reconcile_member, build_custody_reconcile_params,
    build_custody_reconcile_payload, build_custody_reconciled_commit_outcome,
    build_custody_settled_post_effect_error, build_custody_settled_replay_outcome,
    build_custody_settlement_store_failure, build_custody_unresolvable_reconcile_error,
    build_finalize_upgrade_reconcile_expectation, build_root_recovery_reconcile_expectation,
    build_upgrade_reconcile_expectation, mock_reconcile_custody,
};

/// Lapsed-lease custody upgrade, rotation, and recovery reconciliation entrypoint over [`idempotency_store_port::call`] and [`crate::port::ICustodyPort`] (`XA-03`, `IW-02`, `IW-04`, `IW-05`).
///
/// # Examples
///
/// ```
/// // Covers: XA-03, IW-02, BRANCH-RECONCILE-REFUSE-ZERO-START-TIMESTAMP, BRANCH-RECONCILE-REFUSE-UNSELECTED-CUSTODY-MEMBER
/// // Contract: reconcile_custody refuses zero reconcile_started_at_unix_millis ahead of member lookup and refuses an unregistered CustodyIdentifier ahead of any store or custody port call.
/// // Arrange: empty CustodyReconcileDeps, default ProvisionRootAuthority params, one payload with reconcile_started_at_unix_millis == 0, and one with nonzero start timestamp.
/// // Act: invoke reconcile_custody on both payloads and poll the returned sendable futures.
/// // Assert: the zero-timestamp call resolves to ZeroStartTimestamp and the nonzero call resolves to UnselectedCustodyMember { identifier: Keyring }.
/// use std::collections::BTreeMap;
/// use std::future::Future;
/// use std::pin::Pin;
/// use std::task::{Context, Poll, Waker};
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, IdempotencyScopeKind,
///     OutputSlotCustodyMode, STAGE_IDENTITY_DIGEST_BYTE_LENGTH, SettlementOutcomeRecordVersion,
///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use custody_port::declaration::{
///     CustodyBlobVersion, CustodyIdentifier, CustodyInputFormDescriptor, CustodyKdfProfile,
///     CustodyStagePlanParams, CustodyStagePlanParamsInfallibleParams, CustodyUserPresenceMode,
///     RoleAndFinalityScopedOperationPlan, RootOnlyCompensableOperation, WrappingKeyProtectionKind,
/// };
/// use custody_port::reconcile::{
///     CustodyReconcileDeps, CustodyReconcileError, CustodyReconcileParams,
///     CustodyReconcilePayload, CustodyReconcileVerificationExpectation, reconcile_custody,
/// };
/// use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreCallParams};
/// use idempotency_store_port::declaration::{
///     DerivedTablePlanParams, IdempotencyNamespace, IdempotencyNamespaceConstructorParams,
///     IdempotencyOutcomeArmForm, IdempotencyOutcomeRecordForm,
///     IdempotencyOutcomeRecordFormConstructorParams, IdempotencyRecordTableKind,
///     IdempotencyStoreIdentifier, IdempotencyStoreOperationKind, IdempotencyStorePlanParams,
///     OutcomeOutputSlotDeclaration, OutcomeOutputSlotDeclarationConstructorParams,
///     RetentionAndLeasePolicy, RetentionAndLeasePolicyConstructorParams,
/// };
/// use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
/// use protocol_products::key_commitment::{
///     HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
/// };
///
/// // Arrange
/// let deps = CustodyReconcileDeps {
///     custody_members: BTreeMap::new(),
///     idempotency_store: IdempotencyStoreCallDeps {
///         members: BTreeMap::new(),
///     },
/// };
/// let store_params = IdempotencyStoreCallParams {
///     identifier: IdempotencyStoreIdentifier::Redb,
///     plan_params: IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
///         namespace: IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
///             namespace: "stage.custody.reconcile".to_owned(),
///         })?,
///         timing_policy: RetentionAndLeasePolicy::try_new(
///             RetentionAndLeasePolicyConstructorParams {
///                 lease_duration_millis: 5_000,
///                 retention_duration_millis: 60_000,
///             },
///         )?,
///         primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
///         additional_tables: std::collections::BTreeSet::new(),
///         primary_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
///         additional_operations: std::collections::BTreeSet::from([
///             IdempotencyStoreOperationKind::SettleStageOutcome,
///         ]),
///     }),
/// };
/// let params = CustodyReconcileParams {
///     custody_identifier: CustodyIdentifier::Keyring,
///     custody_plan_params: CustodyStagePlanParams::new(CustodyStagePlanParamsInfallibleParams {
///         operation_plan: RoleAndFinalityScopedOperationPlan::RootCompensable {
///             operation: RootOnlyCompensableOperation::ProvisionRootAuthority,
///             execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
///         },
///         expected_blob_version: CustodyBlobVersion::V1,
///         wrapping_key_protection: WrappingKeyProtectionKind::OsNativeKeystore,
///         kdf_profile: CustodyKdfProfile::Kmac256Sp800_185,
///         user_presence_mode: CustodyUserPresenceMode::InteractiveDaemonConfirmation,
///         admits_crash_repetition: false,
///     }),
///     store_params,
/// };
/// let run_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::SagaRun,
///     correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let stage_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x33_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let expected_outcome_form = IdempotencyOutcomeRecordForm::try_new(
///     IdempotencyOutcomeRecordFormConstructorParams {
///         minimum_record_version: SettlementOutcomeRecordVersion::V1,
///         arm_form: IdempotencyOutcomeArmForm::OutputProducts {
///             output_slots: vec![OutcomeOutputSlotDeclaration::try_new(
///                 OutcomeOutputSlotDeclarationConstructorParams {
///                     slot_index: 0,
///                     custody_mode: OutputSlotCustodyMode::PublicMultiUse,
///                     single_use_custody_form: None,
///                 },
///             )?],
///         },
///     },
/// )?;
/// let make_payload = |started_at: u64| CustodyReconcilePayload {
///     run_key,
///     stage_key,
///     reconcile_started_at_unix_millis: started_at,
///     expected_input_form: CustodyInputFormDescriptor::ProvisionRootAuthority {
///         blob_version: CustodyBlobVersion::V1,
///         principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
///         handshake_commitment_form:
///             HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
///         signing_scheme: SignatureSchemeId::MlDsa87,
///         pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
///     },
///     custodied_input_slots: Vec::new(),
///     expected_fingerprint: None,
///     expected_deduplication: None,
///     expected_outcome_form: expected_outcome_form.clone(),
///     verification_expectation: CustodyReconcileVerificationExpectation::Unconstrained,
/// };
///
/// // Act
/// let mut cx = Context::from_waker(Waker::noop());
/// let mut fut_zero = reconcile_custody(&deps, params.clone(), make_payload(0));
/// let Poll::Ready(out_zero) = Pin::as_mut(&mut fut_zero).poll(&mut cx) else {
///     return Err("ready reconcile future unexpectedly pending".into());
/// };
/// let mut fut_unselected = reconcile_custody(&deps, params, make_payload(1_700_000_010_000));
/// let Poll::Ready(out_unselected) = Pin::as_mut(&mut fut_unselected).poll(&mut cx) else {
///     return Err("ready reconcile future unexpectedly pending".into());
/// };
///
/// // Assert
/// assert!(matches!(out_zero, Err(CustodyReconcileError::ZeroStartTimestamp)));
/// assert!(matches!(
///     out_unselected,
///     Err(CustodyReconcileError::UnselectedCustodyMember {
///         identifier: CustodyIdentifier::Keyring,
///     })
/// ));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn reconcile_custody<'a>(
    deps: &'a CustodyReconcileDeps,
    params: CustodyReconcileParams,
    payload: CustodyReconcilePayload,
) -> CustodyReconcileFuture<'a> {
    self::dispatch::reconcile_custody_impl(deps, params, payload)
}
