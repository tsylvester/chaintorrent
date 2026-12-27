//! `Send`-future `IIdentityStagePort::invoke` (`Fresh` and `ResumeByKey`) concrete for `IdentityStageIdentifier::AccountLifecycle` across all `11` `IdentityStageOperationKind`s enforcing pre-decode acceptance, delegating `RecoverIdentity` to `restore_fsm`, coordinating `Q17g` pairing via `pairing-stage-port`, `EC-04` revoked-device local purge, `Compensable` `IW-02`/`IW-04` in-place custody upgrade, `IW-06` authority rotation, `X33` `ML-DSA-87` rotation guard, lease-fenced `idempotency-store-port`/`at-rest-cipher-port` custody, `IW-05` recovery ceremony entrypoints, and passing `identity-stage-port/call` producer/consumer contract runners.
//!
//! Cross-references:
//! - Intra-package: [`crate::settings`], [`crate::declaration`], [`crate::error`], [`crate::recovery_bundle`], [`crate::offline_kit`], [`crate::backup_policy`], [`crate::restore_fsm`]
//! - Shared products: [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::intent_and_voucher_forms`], [`protocol_products::compatibility_suite`]
//! - Owning family port: [`identity_stage_port::declaration`], [`identity_stage_port::error`], [`identity_stage_port::port`], [`identity_stage_port::acceptance`], [`identity_stage_port::call`], [`identity_stage_port::reconcile`]
//! - Process & custody inner ports: [`entropy_port::declaration`], [`entropy_port::error`], [`entropy_port::port`], [`entropy_port::acceptance`], [`entropy_port::call`], [`clock_port::declaration`], [`clock_port::error`], [`clock_port::port`], [`clock_port::acceptance`], [`clock_port::call`], [`idempotency_store_port::declaration`], [`idempotency_store_port::error`], [`idempotency_store_port::port`], [`idempotency_store_port::acceptance`], [`idempotency_store_port::call`], [`at_rest_cipher_port::declaration`], [`at_rest_cipher_port::error`], [`at_rest_cipher_port::port`], [`at_rest_cipher_port::acceptance`], [`at_rest_cipher_port::call`]
//! - Cryptographic inner ports: [`hashing_port::declaration`], [`hashing_port::error`], [`hashing_port::port`], [`hashing_port::acceptance`], [`hashing_port::call`], [`kdf_port::declaration`], [`kdf_port::error`], [`kdf_port::port`], [`kdf_port::acceptance`], [`kdf_port::call`], [`signature_port::declaration`], [`signature_port::error`], [`signature_port::port`], [`signature_port::acceptance`], [`signature_port::call`], [`chain_forms_port::declaration`], [`chain_forms_port::error`], [`chain_forms_port::port`], [`chain_forms_port::acceptance`], [`chain_forms_port::call`], [`envelope_port::declaration`], [`envelope_port::error`], [`envelope_port::port`], [`envelope_port::acceptance`], [`envelope_port::call`]
//! - Ledger inner port: [`chain_port::ledger_views`], [`chain_port::declaration`], [`chain_port::error`], [`chain_port::port`], [`chain_port::acceptance`], [`chain_port::call`], [`chain_port::quorum_view`]
//! - Custody & identity inner ports: [`custody_port::declaration`], [`custody_port::error`], [`custody_port::port`], [`custody_port::acceptance`], [`custody_port::call`], [`custody_port::reconcile`], [`pairing_stage_port::declaration`], [`pairing_stage_port::error`], [`pairing_stage_port::port`], [`pairing_stage_port::acceptance`], [`pairing_stage_port::call`], [`wallet_port::declaration`], [`wallet_port::error`], [`wallet_port::port`], [`wallet_port::acceptance`], [`wallet_port::call`], [`identity_port::declaration`], [`identity_port::error`], [`identity_port::port`], [`identity_port::acceptance`], [`identity_port::call`]
//! - Settlement inner port: [`submission_port::declaration`], [`submission_port::error`], [`submission_port::port`], [`submission_port::acceptance`], [`submission_port::call`], [`submission_port::reconcile`]
//!
//! This terminal entry folder of `concrete-identity-stage` carries zero sibling-concrete or peer-stage production dependencies, zero `tracing` or `telemetry-capture` dependencies (it measures, stores, and reports zero durations), zero public `argon2` or vendor error types, zero `Arc` or `Rc` handles on errors or single-use payloads, zero raw secret bytes in diagnostics, zero lock guards or borrowed cells held across `.await`, zero production `Default` implementations, zero wildcard match arms over closed sets, checked integer arithmetic on every production count or bound calculation, and zero additional fuzz targets (all four coverage-guided fuzz targets in `packages/concrete-identity-stage/fuzz/Cargo.toml` belong to [`crate::settings`], [`crate::recovery_bundle`], and [`crate::offline_kit`]).
//! It owns `AccountLifecycleStage`, the `'static` `Send + Sync` concrete implementing `IIdentityStagePort` from [`identity_stage_port::port`] for `IdentityStageIdentifier::AccountLifecycle` across all `11` `IdentityStageOperationKind`s (`BindIdentity`, `RegisterEnvelopeKeys`, `RotatePqKeyCommitment`, `CoordinateQ17gPairing`, `AdmitDevice`, `RescopeDevice`, `RevokeDevice`, `PurgeRevokedDeviceLocalState`, `UpgradeCustodyInPlace`, `RecoverIdentity`, and `RotateAuthority`), together with `KdfRecoveryBundleUnsealer` bridging `unseal_recovery_bundle` from [`crate::recovery_bundle`] onto `IRecoveryBundleUnsealer` from [`crate::backup_policy`].
//! It enforces pre-decode `admit_identity_stage_composition` from [`identity_stage_port::acceptance`] and owning product `decode_receipt` conformance ahead of any irreversible store, custody, or submission effect, enforces `SI-20` `BackupProfileMode::CacheOnly` isolation, and coordinates lease-fenced `idempotency-store-port` and `at-rest-cipher-port` custody using synchronous `read_clock` timestamps from [`clock_port::call`].
//! It preserves every inner port error unchanged inside `IdentityLifecycleError` from [`crate::error`] — recovering unconsumed single-use inputs via exact upstream extractors (`CustodyError::into_parts`, `IdempotencyStoreError::split_unconsumed_single_use_inputs`, `AtRestCipherError::split_unconsumed_input`, `SubmissionError::into_recovery_split`, `SignatureError::take_unconsumed_signing_material`, `into_parts` on `HashingError`/`KdfError`/`ChainFormsError`/`EnvelopeError`/`PairingStageError`/`WalletError`, and consuming `into_unconsumed_single_use_inputs` on `ChainError`/`IdentityError`) — and proves full producer and consumer conformance against `run_identity_stage_producer_contract` and `run_identity_stage_consumer_contract` from [`identity_stage_port::call`].
//!
//! Requirements:
//! - `IW-01@v3`
//! - `IW-02@v3`
//! - `IW-03@v3`
//! - `IW-04@v3`
//! - `IW-05@v3`
//! - `IW-06@v3`
//! - `IW-07@v3`
//! - `EC-04@v3`
//! - `LC-13@v3`
//! - `X33@v3`
//! - `XA-03@v4`
//! - `XA-04`
//! - `E-UX-05`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across any closed enum's variants and zero production `Default` implementations):
//! - Owned `'static` submission member map and `IRecoveryBundleUnsealer` bridge (`Send + Sync + 'static`):
//!   - `pub type OwnedSubmissionMemberMap = std::collections::BTreeMap<SubmissionIdentifier, SharedSubmissionPort>;` over `SubmissionIdentifier` ([`submission_port::declaration`]) and `SharedSubmissionPort` ([`submission_port::reconcile`]).
//!     Rationale: `SubmissionCallDeps<'a>` ([`submission_port::call`]) borrows `&'a dyn ISubmissionPort`; storing `OwnedSubmissionMemberMap` keeps `AccountLifecycleStage` `'static` for `Arc<dyn IIdentityStagePort>` (`identity-stage-port/call` and `identity-stage-port/reconcile`) while materializing stack-borrowed `SubmissionCallDeps<'_>` per invocation.
//!   - `KdfRecoveryBundleUnsealer` (`Clone`, secret-free `std::fmt::Debug`, `Send + Sync + 'static`; `{ pub kdf: KdfCallDeps }` over [`kdf_port::call`]): implements fixed 3-arity `IRecoveryBundleUnsealer::unseal(&self, params: RecoveryBundleUnsealerParams, payload: RecoveryBundleUnsealerPayload<'_>) -> RecoveryBundleUnsealReturn` from [`crate::backup_policy`] by delegating directly to `unseal_recovery_bundle` from [`crate::recovery_bundle`] under `params.execution_key.into_stage_idempotency_key()`.
//! - Post-fold collaborator bundle `AccountLifecycleDeps` (move-only `!Clone`, `!Copy`, secret-free metadata-only `std::fmt::Debug` rendering registered closed-set identifiers and presence flags without requiring `Debug` on trait objects or reading secret bytes, `Send + Sync + 'static`, with zero unused handles — every handle is invoked on at least one branch):
//!   - Process & custody inner call tables (`4`): `pub entropy: EntropyCallDeps` ([`entropy_port::call`]), `pub clock: CallClockDeps` ([`clock_port::call`]), `pub idempotency_store: IdempotencyStoreCallDeps` ([`idempotency_store_port::call`]), and `pub at_rest_cipher: AtRestCipherCallDeps` ([`at_rest_cipher_port::call`]).
//!   - Cryptographic inner call tables (`5`): `pub hashing: HashingCallDeps` ([`hashing_port::call`]), `pub kdf: KdfCallDeps` ([`kdf_port::call`]), `pub signature: SignatureCallDeps` ([`signature_port::call`]), `pub chain_forms: ChainFormsCallDeps` ([`chain_forms_port::call`]), and `pub envelope: EnvelopeCallDeps` ([`envelope_port::call`]).
//!   - Ledger, custody, identity, and settlement inner call tables (`6`): `pub quorum_view: ReadQuorumViewDeps` ([`chain_port::quorum_view`], encapsulating `ChainCallDeps` and `CallClockDeps` for 2-of-3 `XA-06` reads and `τ_soft` freshness), `pub custody: CustodyCallDeps` ([`custody_port::call`]), `pub pairing_stage: PairingStageCallDeps` ([`pairing_stage_port::call`]), `pub wallet: WalletCallDeps` ([`wallet_port::call`]), `pub identity: IdentityCallDeps` ([`identity_port::call`]), and `pub submission_members: OwnedSubmissionMemberMap`.
//!   - Optional `ResumeByKey` inner reconcilers (`2`): `pub custody_reconcile: Option<CustodyReconcileDeps>` ([`custody_port::reconcile`]) and `pub submission_reconcile: Option<SubmissionReconcileDeps>` ([`submission_port::reconcile`]).
//! - Post-fold runtime execution configuration `AccountLifecycleRuntimeConfig` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`):
//!   - Core custody, clock, and cryptographic selection fields: `pub profile_mode: BackupProfileMode` ([`crate::backup_policy`], enforcing `SI-20` `CacheOnly` vs `FullNetworked`), `pub run_key: StageIdempotencyKey` (`IdempotencyScopeKind::SagaRun` from [`boundary_wrappers::idempotency_primitives`]), `pub clock_read_params: CallClockParams` ([`clock_port::call`], admitting `ClockRequestForm::WallClockSample`), and `pub idempotency_store_params: IdempotencyStoreCallParams` ([`idempotency_store_port::call`], admitting `StageLeasesAndOutcomes` plus `AcquireStageLease`, `ResumeStageByKey`, and `SettleStageOutcome`).
//!   - Core inner member identifiers: `pub hashing_identifier: HashingIdentifier` ([`hashing_port::declaration`]), `pub chain_forms_identifier: ChainFormsIdentifier` ([`chain_forms_port::declaration`]), and `pub custody_identifier: CustodyIdentifier` ([`custody_port::declaration`]).
//!   - Optional inner-port call templates wired post-fold by composition roots: `pub at_rest_cipher_params: Option<AtRestCipherCallParams>` ([`at_rest_cipher_port::call`]), `pub envelope_params: Option<EnvelopeCallParams>` ([`envelope_port::call`]), `pub pairing_stage_params: Option<PairingStageCallParams>` ([`pairing_stage_port::call`]), `pub wallet_params: Option<WalletCallParams>` ([`wallet_port::call`]), `pub identity_params: Option<IdentityCallParams>` ([`identity_port::call`]), `pub submission_params: Option<SubmissionCallParams>` ([`submission_port::call`]), and `pub quorum_view_params: Option<ReadQuorumViewParams>` ([`chain_port::quorum_view`]).
//!   - Optional inner-reconcile templates and non-secret resume metadata: `pub custody_reconcile_config: Option<(CustodyReconcileParams, CustodyReconcilePayload)>` ([`custody_port::reconcile`]), `pub submission_reconcile_config: Option<(SubmissionReconcileParams, SubmissionReconcilePayload)>` ([`submission_port::reconcile`]), and `pub resume_defaults: AccountLifecycleResumeDefaults` (holding non-secret `PrincipalId`, `HandshakeKeyCommitment`, `PqKeyCommitment`, `DidDocumentAnchor`, `EnvelopePublicKeyProduct`, `EnvelopeProduct`, `ParameterSetDigest`, `CompatibilitySuiteId`, and `DeploymentId` metadata used strictly when `ResumeByKey` replays a data-only settled `OutputProducts` outcome without re-receiving moved `Fresh` inputs).
//!   - Rationale: `IIdentityStagePort::invoke` receives strictly `(IdentityStagePortParams, IdentityStagePayload)` so fold-admitted inner-port plan parameters belong in `AccountLifecycleRuntimeConfig` injected once at construction time by the composition root rather than leaking inner-port types across `identity-stage-port`.
//! - `IW-05` recovery ceremony parameter/output records and direct return aliases (zero secret bytes in outputs; zero vendor types):
//!   - `AccountLifecycleRecoveryExportParams<'a>` (`!Clone`, `!Copy`, form-descriptor-only `Debug`; `{ pub seal_params: SealRecoveryBundleParams<'a>, pub kit_kind: OfflineKitKind, pub qr_ec_level: QrErrorCorrectionLevel, pub storage_label: Option<&'a str> }` over [`crate::recovery_bundle`] and [`crate::offline_kit`]).
//!   - `AccountLifecycleRecoveryExportOutput` (`Clone`, `Debug`, `PartialEq`, `Eq`; `{ pub sealed_bundle: SealedRecoveryBundleOutput, pub companion_sheet: RenderedCompanionSheet, pub encrypted_paper_qr: Option<RenderedEncryptedPaperQrKit> }`), `AccountLifecycleRecoveryExportReturn = Result<AccountLifecycleRecoveryExportOutput, IdentityLifecycleError>`, and `AccountLifecycleRecoveryExportFuture<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = AccountLifecycleRecoveryExportReturn> + Send + 'a>>`.
//!   - `AccountLifecycleBackupVerifyParams<'a>` (`!Clone`, `!Copy`, form-descriptor-only `Debug`; `{ pub device_role: DeviceRole, pub custody_plan_params: CustodyStagePlanParams, pub execution_key: ExecutionStageIdempotencyKey, pub active_principal_form: PrincipalIdFormDescriptor, pub active_principal_bytes: &'a [u8], pub active_pq_anchor_commitment: [u8; BYTES64_IDENTIFIER_BYTES], pub has_active_publisher_derivation_seed: bool, pub re_read_bundle_json_bytes: &'a [u8], pub freshly_entered_unlock_secret: RecoveryUnlockSecret, pub presence_confirmation_nonce: SingleUseWrapper }`).
//!   - `AccountLifecycleBackupStatusOutput` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub backup_status: BackupStatus, pub gate_decision: ProgressiveGateDecision }`) and `AccountLifecycleBackupStatusReturn = Result<AccountLifecycleBackupStatusOutput, IdentityLifecycleError>`.
//! - Constructor parameters, return alias, and concrete identity stage:
//!   - `AccountLifecycleConstructorParams` (move-only `!Clone`, `!Copy`, secret-free `Debug`, `Send + Sync + 'static`): `{ pub settings: IdentityStageSettings, pub runtime_config: AccountLifecycleRuntimeConfig, pub deps: AccountLifecycleDeps }` over [`crate::settings`].
//!   - `AccountLifecycleConstructReturn = Result<AccountLifecycleStage, IdentityLifecycleError>` over [`crate::error`].
//!   - `AccountLifecycleStage` (secret-free `Debug`, `Send + Sync + 'static`, private validated `settings: IdentityStageSettings`, `declaration: IdentityStageMemberDeclaration`, `runtime_config: AccountLifecycleRuntimeConfig`, `deps: AccountLifecycleDeps`):
//!     - Constructed via `AccountLifecycleStage::try_new(params: AccountLifecycleConstructorParams) -> AccountLifecycleConstructReturn`, validating `account_lifecycle_member_declaration()` from [`crate::declaration`], `runtime_config.run_key.scope_kind() == IdempotencyScopeKind::SagaRun`, `runtime_config.clock_read_params.plan_params.requested_form.is_read()`, `runtime_config.idempotency_store_params` table/operation authority (`StageLeasesAndOutcomes`, `AcquireStageLease`, `ResumeStageByKey`, `SettleStageOutcome`), and member registration in `deps.idempotency_store.members` and `deps.clock.members`.
//!     - Exposes read-only accessors `pub const fn settings(&self) -> &IdentityStageSettings`, `pub const fn declaration(&self) -> &IdentityStageMemberDeclaration`, and `pub const fn runtime_config(&self) -> &AccountLifecycleRuntimeConfig`.
//!     - Implements `IIdentityStagePort` from [`identity_stage_port::port`] (`fn invoke<'a>(&'a self, params: IdentityStagePortParams, payload: IdentityStagePayload) -> IdentityStageCallFuture<'a>`) with fixed 3-arity signature, zero lock guard or borrowed cell across `.await`, synchronous `read_clock` timestamp reads, deterministic cancel safety, and zero raw secret bytes in errors or outputs.
//!     - Exposes cohesive `IW-05` ceremony methods for composition roots: `export_recovery_kit`, `verify_recovery_backup`, `evaluate_backup_status_and_gate`, `execute_fresh_profile_restore`, and `resume_interrupted_restore` (note: `HandshakeKeyCommitment` lacks `Ord`, so active-signer revocation commitments cross strictly as slices or `Vec<HandshakeKeyCommitment>`).
//!   - Contract-runner bound alignment rationale: `invoke` validates `admit_identity_stage_composition` ahead of product decoding and enforces `identity-stage-port` declared bounds (`revocation_view_age_seconds <= max_view_age_seconds <= MAX_REVOCATION_VIEW_AGE_SECONDS` on `PurgeRevokedDeviceLocalState`, `MIN_CUSTODY_ADAPTER_VERSION <= previous_adapter_version < target_adapter_version` on `UpgradeCustodyInPlace`, and `MIN_SINGLE_USE_BYTE_LENGTH..=MAX_SINGLE_USE_BYTE_LENGTH` on `PresenceConfirmationNonce`).
//!     In parallel, `admit_plan_parameters_for_settings` ([`crate::declaration`]) enforces stricter settings policy ceilings whenever `self.settings` narrows `max_revocation_view_age_seconds`, `minimum_revocation_tier`, or `max_target_custody_adapter_version`, so both `run_identity_stage_producer_contract` and `run_identity_stage_consumer_contract` pass across all `11` operations without false rejections at declared port bounds.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders in `mock.rs` for `KdfRecoveryBundleUnsealer`, `AccountLifecycleDeps`, `AccountLifecycleResumeDefaults`, `AccountLifecycleRuntimeConfig`, `AccountLifecycleConstructorParams`, `AccountLifecycleRecoveryExportOutput`, `AccountLifecycleBackupStatusOutput`, and `build_account_lifecycle_stage`, composing `crate::settings::build_identity_stage_settings`, `crate::declaration::account_lifecycle_member_declaration`, and upstream `test-support` builders with zero mock variants on `IdentityStageIdentifier`.
//!   - In-folder `#[cfg(test)]` suites prove every branch below and execute both `run_identity_stage_producer_contract` and `run_identity_stage_consumer_contract` from [`identity_stage_port::call`] wiring real declared inner in-process concretes (`concrete-hashing-ct-merkle`, `concrete-hashing-blake3-bao`, `concrete-kdf-kmac256`, `concrete-kdf-blake3-keyed`, `concrete-signature-ml-dsa-87`, `concrete-signature-ml-dsa-65`, `concrete-signature-secp256k1`, `concrete-signature-p256`, `concrete-chain-forms-evm`, `concrete-chain-forms-pq`, `concrete-envelope-mlwe-cat5`, `concrete-envelope-elgamal-bls12-381-arkworks`, and `concrete-identity-publisher-authority`) alongside OS and outside-service `port_substitute`s.
//!
//! Branches (`AccountLifecycleStage::try_new`):
//! - `BRANCH-NEW-INVALID-RUN-KEY-OR-CLOCK-CONFIG`: Condition: `params.runtime_config.run_key.scope_kind() != IdempotencyScopeKind::SagaRun`, `!params.runtime_config.clock_read_params.plan_params.requested_form.is_read()`, or `!params.deps.clock.members.contains_key(&params.runtime_config.clock_read_params.identifier)`.
//!   Decision: refuses non-`SagaRun` attribution, non-read clock plan forms, or unwired `clock-port` handles at construction time (`XA-03@v4`, `XA-04`).
//!   Dependency: `StageIdempotencyKey::scope_kind` ([`boundary_wrappers::idempotency_primitives`]), `ClockRequestForm::is_read` ([`clock_port::declaration`]), and `BTreeMap::contains_key`.
//!   Outcome: returns `Err(IdentityLifecycleError::LifecycleStage(LifecycleStageRefusal::MissingInFlightCheckpoint))`.
//! - `BRANCH-NEW-STORE-AUTHORITY-OR-MEMBER-MISSING`: Condition: prior checks pass and either `params.runtime_config.idempotency_store_params.plan_params.admitted_tables()` omits `IdempotencyRecordTableKind::StageLeasesAndOutcomes`, `admitted_operations()` omits `AcquireStageLease`, `ResumeStageByKey`, or `SettleStageOutcome`, or `params.deps.idempotency_store.members` omits `params.runtime_config.idempotency_store_params.identifier`.
//!   Decision: refuses under-authorized or unwired `idempotency-store-port` custody ahead of serving any stage invocation (`XA-03@v4`, `XA-04`).
//!   Dependency: `IdempotencyStorePlanParams::{admitted_tables, admitted_operations}` ([`idempotency_store_port::declaration`]) and `BTreeMap::contains_key`.
//!   Outcome: returns `Err(IdentityLifecycleError::LifecycleStage(LifecycleStageRefusal::MissingInFlightCheckpoint))`.
//! - `BRANCH-NEW-VALID`: Condition: `account_lifecycle_member_declaration()` succeeds and all run-key, clock-read, idempotency-store authority, and member-registration checks pass.
//!   Decision: seals `settings`, `declaration`, `runtime_config`, and `deps` inside `AccountLifecycleStage` (`IW-01@v3`–`IW-07@v3`, `EC-04@v3`, `LC-13@v3`, `X33@v3`, `XA-03@v4`).
//!   Dependency: `account_lifecycle_member_declaration` from [`crate::declaration`].
//!   Outcome: returns `Ok(AccountLifecycleStage)`.
//!
//! Branches (`KdfRecoveryBundleUnsealer::unseal`):
//! - `BRANCH-UNSEALER-DELEGATE`: Condition: `unseal(&self, params, payload)` is invoked by [`crate::backup_policy`] `verify_backup_round_trip` with `params.execution_key`, `payload.bundle`, and `payload.unlock_secret`.
//!   Decision: constructs `RecoveryBundleUnsealDeps { kdf_deps: &self.kdf }` and `UnsealRecoveryBundleParams { bundle: payload.bundle, unlock_secret: payload.unlock_secret, stage_key: params.execution_key.into_stage_idempotency_key() }` and delegates directly to `unseal_recovery_bundle` from [`crate::recovery_bundle`] (`IW-05@v3`).
//!   Dependency: `unseal_recovery_bundle` from [`crate::recovery_bundle`].
//!   Outcome: returns `Ok(RecoveryBundleSecretMaterial)` or propagates `Err(IdentityLifecycleError)` unchanged.
//!
//! Branches (`AccountLifecycleStage::invoke` — `Fresh` pre-decode acceptance, `SI-20` isolation, settings bounds, and receipt decoding):
//! - `BRANCH-INVOKE-CACHE-ONLY-ISOLATION-REFUSED`: Condition: `self.runtime_config.profile_mode == BackupProfileMode::CacheOnly` (on either `Fresh` or `ResumeByKey`).
//!   Decision: enforces `SI-20` `CacheOnly` zero-identity/zero-network isolation ahead of decoding or inner-port calls, moving any unconsumed single-use inputs out of `Fresh(input)` via `input.into_unconsumed_single_use_inputs()` and projecting `IdentityLifecycleError::RestoreFsm(RestoreFsmRefusal::CacheOnlyModeForbidden)` (`IW-05@v3`, `XA-04`).
//!   Dependency: `IdentityStageFreshInput::into_unconsumed_single_use_inputs` ([`identity_stage_port::declaration`]) and `IdentityLifecycleError::into_identity_stage_error` ([`crate::error`]).
//!   Outcome: resolves to `Err(IdentityStageError)` (`ValueRefusal`, opaque `IdentityLifecycleError` source, intact moved `IdentityStageUnconsumedInputs`).
//! - `BRANCH-INVOKE-FRESH-ACCEPTANCE-OR-SETTINGS-REFUSED`: Condition: `FullNetworked` mode holds, `payload.envelope` is `Fresh(input)`, and either `input.operation_kind() != params.plan_params.operation_kind()`, `admit_identity_stage_composition(IdentityStageAcceptanceParams { declaration: &self.declaration, plan_params: &params.plan_params, input_forms: input.input_form_bundle() })` returns `Err(composition_refusal)`, or `admit_plan_parameters_for_settings(AccountLifecyclePlanAdmissionParams { settings: &self.settings, plan_params: &params.plan_params })` returns `Err(decl_err)`.
//!   Decision: enforces pre-decode family acceptance and settings bounds ahead of decoding any product wrapper or mutating any port, moving all unconsumed single-use `SignedIntent` or `Q17g` `PairwisePairing` wrappers out via `input.into_unconsumed_single_use_inputs()` and projecting `IdentityLifecycleError::CompositionRefusal` or `IdentityLifecycleError::DeclarationPolicy` (`IW-01@v3`–`IW-07@v3`, `EC-04@v3`, `LC-13@v3`, `X33@v3`, `XA-04`).
//!   Dependency: `admit_identity_stage_composition` ([`identity_stage_port::acceptance`]), `admit_plan_parameters_for_settings` ([`crate::declaration`]), `IdentityStageFreshInput::into_unconsumed_single_use_inputs`, and `IdentityLifecycleError::into_identity_stage_error` ([`crate::error`]).
//!   Outcome: resolves to `Err(IdentityStageError)` (`ValueRefusal`, opaque `IdentityLifecycleError` source, intact moved `IdentityStageUnconsumedInputs`).
//! - `BRANCH-INVOKE-FRESH-RECEIPT-DECODE-OR-BOUND-REFUSED`: Condition: pre-decode acceptance and settings admission pass, and any received product wrapper fails its owning package's `decode_receipt` conformance check (`PrincipalId`, `ParameterSetDigest`, `CompatibilitySuiteId`, `DeploymentId`, `HandshakeKeyCommitment`, `PqKeyCommitment`, `DidDocumentAnchor`, `EnvelopePublicKeyProduct`, `PopStatementProduct`, `EnvelopeSecretKeyProduct`, `WrapCoinsProduct`, `SignedIntentProduct`, or `CompatibilityStatementProduct`).
//!   Also triggers when a cross-slot runtime invariant fails (`revocation_view_age_seconds > max_view_age_seconds` on `PurgeRevokedDeviceLocalState`, `previous_adapter_version >= target_adapter_version` or `validate_custody_upgrade_versions` refusal on `UpgradeCustodyInPlace`, `EnvelopeKeyDisjointFromWalletKey` overlap on `RegisterEnvelopeKeys`, `PqRotationSignedByExistingMlDsa87Anchor` anchor mismatch on `RotatePqKeyCommitment`, or `AuthorityRotationPreservesParameterSetAndAssetBinding` drift on `RotateAuthority`).
//!   Decision: fails closed ahead of lease acquisition or any irreversible port call, preserving every unconsumed single-use `SignedIntent` or `Q17g` `PairwisePairing` wrapper intact by move (`IW-01@v3`–`IW-07@v3`, `EC-04@v3`, `LC-13@v3`, `X33@v3`, `XA-04`).
//!   Dependency: owning product `decode_receipt` methods across [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`], `IdentityStageSettings::validate_custody_upgrade_versions` ([`crate::settings`]), `IdentityStageFreshInput::into_unconsumed_single_use_inputs`, and `IdentityStageError::pre_effect_refusal` / `IdentityLifecycleError::into_identity_stage_error`.
//!   Outcome: resolves to `Err(IdentityStageError)` (`ValueRefusal`, intact moved `IdentityStageUnconsumedInputs`).
//!
//! Branches (`AccountLifecycleStage::invoke` — `Fresh` lease acquisition, at-rest custody sealing, and settled replay):
//! - `BRANCH-INVOKE-FRESH-CLOCK-OR-LEASE-ACQUIRE-REFUSED-OR-REPLAYED`: Condition: pre-custody validation passes, synchronous `read_clock(&self.deps.clock, self.runtime_config.clock_read_params, clock_payload)` supplies `call_started_at_unix_millis` (failing into `IdentityLifecycleError::Clock` if `read_clock` errors), and `call_idempotency_store(&self.deps.idempotency_store, self.runtime_config.idempotency_store_params.clone(), acquire_payload).await` (`AcquireStageLease` on `StageLeasesAndOutcomes`) returns `Err(store_err)` or `StageLeaseAcquisitionDecision::SettledReplay(settled)`.
//!   Decision: maps `KeyPayloadMismatch` to `IdentityStageError::pre_effect_refusal(KeyPayloadMismatch)` and `LiveLeaseConflict` to `IdentityStageError::pre_effect_refusal(LiveLeaseConflictBeforeCustody)` with moved unconsumed inputs, and maps `ReplayedFailure(observed)` (or `SettledReplay` classifying via `ObservedSettlementOutcomeRecord::classify` as `ObservedSettlement(observed)`) to `IdentityStageError::settled_or_in_flight_refusal(ReplayedFailure { outcome })` with zero unconsumed inputs.
//!   Extracts unconsumed single-use wrappers via `IdempotencyStoreError::split_unconsumed_single_use_inputs()` on any other pre-effect `IdempotencyStoreError` while confining `IdempotencyStoreError` unchanged inside `IdentityLifecycleError::IdempotencyStore`, and on `SettledReplay` classifying as `OutputProducts(_)`, emits the idempotent settled `IdentityStageOutput` aligned with `account_lifecycle_output_form_bundle(&params.plan_params)` without duplicating irreversible effects (`XA-03@v4`, `XA-04`).
//!   Dependency: `read_clock` ([`clock_port::call`]), `call_idempotency_store` ([`idempotency_store_port::call`]), `ObservedSettlementOutcomeRecord::classify` ([`idempotency_store_port::declaration`]), `IdempotencyStoreError::{refusal_detail, split_unconsumed_single_use_inputs}` ([`idempotency_store_port::error`]), `account_lifecycle_output_form_bundle` ([`crate::declaration`]), and `IdentityLifecycleError::into_identity_stage_error` ([`crate::error`]).
//!   Outcome: resolves to `Ok(IdentityStageOutput)` on settled `OutputProducts` replay, or `Err(IdentityStageError)` preserving exact refusal detail, opaque source, and single-use recovery discipline.
//!
//! Branches (`AccountLifecycleStage::invoke` — `Fresh` execution across all `11` `IdentityStageOperationKind`s):
//! - `BRANCH-INVOKE-FRESH-BIND-IDENTITY`: Condition: stage lease is held and `input` is `IdentityStageFreshInput::BindIdentity(bind)`.
//!   Decision: verifies `SignedIntentProduct` transcript via `call_chain_forms` ([`chain_forms_port::call`]) and optional external-wallet signing session via `call_wallet` ([`wallet_port::call`]) when `signing_origin.is_external_wallet()`, validates publisher/DID anchor binding via `call_identity` ([`identity_port::call`]) when `identity_params` is configured, submits the `BindHandshakeKey` intent via stack-borrowed `SubmissionCallDeps<'_>` (`call_submission` from [`submission_port::call`]) when `submission_params` is configured, settles `OutputProducts` via `SettleStageOutcome`, and emits `IdentityStageOutput::BoundIdentity(BoundIdentityOutput)` aligned with `account_lifecycle_output_form_bundle` (`IW-01@v3`, `IW-03@v3`, `IW-07@v3`, `LC-13@v3`).
//!   Dependency: `call_chain_forms`, `call_wallet`, `call_identity`, `call_submission`, `call_idempotency_store`, and `account_lifecycle_output_form_bundle`.
//!   Outcome: resolves to `Ok(IdentityStageOutput::BoundIdentity(_))` or `Err(IdentityStageError)` confining the failing inner error unchanged (recovering `SignedIntent` via `SubmissionError::into_recovery_split` / `ChainFormsError::into_parts` / `WalletError::into_parts` on pre-effect failure).
//! - `BRANCH-INVOKE-FRESH-REGISTER-ENVELOPE-KEYS`: Condition: stage lease is held and `input` is `IdentityStageFreshInput::RegisterEnvelopeKeys(reg)`.
//!   Decision: enforces `EnvelopeKeyDisjointFromWalletKey` (`LifecycleStageRefusal::EnvelopeKeyOverlapsWalletKey`), verifies recipient-delivery `PopStatementProduct` via `call_envelope` (`VerifyPop` from [`envelope_port::call`]) when `envelope_params` is configured, verifies `SignedIntentProduct` via `call_chain_forms` and optional `call_wallet` / `call_submission`, settles `OutputProducts`, and emits `IdentityStageOutput::RegisteredEnvelopeKeys(RegisteredEnvelopeKeysOutput)` (`IW-01@v3`, `IW-03@v3`, `IW-07@v3`, `LC-13@v3`).
//!   Dependency: `call_envelope`, `call_chain_forms`, `call_wallet`, `call_submission`, `call_idempotency_store`, and `account_lifecycle_output_form_bundle`.
//!   Outcome: resolves to `Ok(IdentityStageOutput::RegisteredEnvelopeKeys(_))` or `Err(IdentityStageError)` confining the failing inner error unchanged.
//! - `BRANCH-INVOKE-FRESH-ROTATE-PQ-KEY-COMMITMENT`: Condition: stage lease is held and `input` is `IdentityStageFreshInput::RotatePqKeyCommitment(rot)`.
//!   Decision: enforces `X33@v3` `ML-DSA-87` rotation authority (`next_pq_key_commitment` form `RotationGuardedMlDsa87`, `previous_commitment` matching `current_pq_key_commitment` in constant time, `explicit_rotation_nonce >= 1`, zero `secp256k1` rotation authority; `LifecycleStageRefusal::PqRotationRequiresExistingAnchor` on drift), verifies rotation signature/intent via `call_signature` ([`signature_port::call`]) / `call_chain_forms` and submits via `call_submission` under `ReplayKeyingModeIdentifier::RotationCounter`, settles `OutputProducts`, and emits `IdentityStageOutput::RotatedPqKeyCommitment(RotatedPqKeyCommitmentOutput)` (`X33@v3`, `LC-13@v3`).
//!   Dependency: `PqKeyCommitment::decode_receipt` ([`protocol_products::key_commitment`]), `call_signature`, `call_chain_forms`, `call_submission`, `call_idempotency_store`, `subtle::ConstantTimeEq`, and `account_lifecycle_output_form_bundle`.
//!   Outcome: resolves to `Ok(IdentityStageOutput::RotatedPqKeyCommitment(_))` or `Err(IdentityStageError)` confining `SignatureError` (via `take_unconsumed_signing_material`), `ChainFormsError`, `SubmissionError`, or `LifecycleStageRefusal::PqRotationRequiresExistingAnchor`.
//! - `BRANCH-INVOKE-FRESH-COORDINATE-Q17G-PAIRING`: Condition: stage lease is held and `input` is `IdentityStageFreshInput::CoordinateQ17gPairing(pairing)`.
//!   Decision: coordinates `Q17g` pairwise reader `envelope_secrets` synchronization (`holder_seed` strictly excluded, `dk_pair` memory-only erased) via `invoke_pairing_stage` ([`pairing_stage_port::call`]) when `pairing_stage_params` is configured (or validates pairwise `EnvelopePublicKeyProduct`/`PopStatementProduct`/`WrapCoinsProduct`/`EnvelopeSecretKeyProduct` and commits `PresenceConfirmationNonce` once via `SingleUseWrapper::commit`), seals `PairedReaderEnvelopeSyncOutput::try_new`, settles `OutputProducts`, and returns `IdentityStageOutput::PairedReaderEnvelopeSync` (`IW-04@v3`, `IW-05@v3`, `X33@v3`).
//!   Dependency: `invoke_pairing_stage` ([`pairing_stage_port::call`]), `SingleUseWrapper::commit` ([`boundary_wrappers::single_use_wrapper`]), `PairedReaderEnvelopeSyncOutput::try_new` ([`identity_stage_port::declaration`]), `call_idempotency_store`, and `account_lifecycle_output_form_bundle`.
//!   Outcome: resolves to `Ok(IdentityStageOutput::PairedReaderEnvelopeSync(_))` or `Err(IdentityStageError)` preserving unconsumed `PairwisePairing` inputs on pre-effect refusal and confining `PairingStageError` unchanged via `PairingStageError::into_parts`.
//! - `BRANCH-INVOKE-FRESH-DEVICE-MUTATIONS`: Condition: stage lease is held and `input` is `IdentityStageFreshInput::AdmitDevice(dev)`, `RescopeDevice(dev)`, or `RevokeDevice(dev)`.
//!   Decision: enforces `Root` acting authority, chain-scoped `(scheme_id, key_commitment: bytes64)` admission excluding classical schemes on `ChainPq` (`X33@v3`), and role-admitted permissions excluding `ControlBranch` on `Reader` (`IW-05@v3`, `LC-13@v3`), dispatches intent verification/submission via `call_chain_forms` / optional `call_wallet` / `call_submission`, settles `OutputProducts`, and emits `AdmittedDevice`, `RescopedDevice`, or `RevokedDevice` aligned with `account_lifecycle_output_form_bundle`.
//!   Dependency: `call_chain_forms`, `call_wallet`, `call_submission`, `call_idempotency_store`, and `account_lifecycle_output_form_bundle`.
//!   Outcome: resolves to `Ok(IdentityStageOutput::{AdmittedDevice, RescopedDevice, RevokedDevice}(_))` or `Err(IdentityStageError)`.
//! - `BRANCH-INVOKE-FRESH-PURGE-REVOKED-DEVICE-LOCAL-STATE`: Condition: stage lease is held and `input` is `IdentityStageFreshInput::PurgeRevokedDeviceLocalState(purge)`.
//!   Decision: enforces `EC-04@v3` revocation-view freshness (`revocation_view_age_seconds <= max_view_age_seconds` and `<= settings.max_revocation_view_age_seconds()`, refusing stale views with `LifecycleStageRefusal::RevocationViewStale`), minimum settlement tier, and `RevokedDevicePurgeMatchesStateViewDevice`, invokes `call_custody` ([`custody_port::call`]) to purge both `PersistedEnvelopes` and `RecipientEnvelopeSecrets` (alongside any transient memory-only material), seals `PurgedRevokedDeviceOutput::try_new`, settles `OutputProducts`, and emits `IdentityStageOutput::PurgedRevokedDevice` (`EC-04@v3`, `IW-04@v3`, `IW-05@v3`).
//!   Dependency: `call_custody`, `PurgedRevokedDeviceOutput::try_new` ([`identity_stage_port::declaration`]), `call_idempotency_store`, and `account_lifecycle_output_form_bundle`.
//!   Outcome: resolves to `Ok(IdentityStageOutput::PurgedRevokedDevice(_))` or `Err(IdentityStageError)` confining `CustodyError` unchanged via `CustodyError::into_parts`.
//! - `BRANCH-INVOKE-FRESH-UPGRADE-CUSTODY-IN-PLACE`: Condition: stage lease is held and `input` is `IdentityStageFreshInput::UpgradeCustodyInPlace(upgrade)`.
//!   Decision: enforces `Compensable` finality (`IW-02@v3`, `IW-04@v3`), seals the `CustodyProtected` secret under the target wrapping key via `call_at_rest_cipher` ([`at_rest_cipher_port::call`]) when configured and upgrades local custody via `call_custody` ([`custody_port::call`]), and verifies re-derived public keys against on-chain registrations via `read_quorum_view` ([`chain_port::quorum_view`]) and held-envelope decryption via `call_envelope` ([`envelope_port::call`]) before retiring the prior custody blob and wrapping key.
//!   On post-write verification mismatch, invokes rollback compensation and returns `IdentityLifecycleError::LifecycleStage(LifecycleStageRefusal::CustodyUpgradeVerificationFailed { previous_version, target_version })` (`SettledPostEffectFailure`, `VerifyCustodyAndRollback`); on success, seals `UpgradedCustodyOutput::try_new`, settles `OutputProducts`, and emits `IdentityStageOutput::UpgradedCustody`.
//!   Dependency: `call_at_rest_cipher`, `call_custody`, `read_quorum_view`, `call_envelope`, `UpgradedCustodyOutput::try_new`, `call_idempotency_store`, and `account_lifecycle_output_form_bundle`.
//!   Outcome: resolves to `Ok(IdentityStageOutput::UpgradedCustody(_))` or `Err(IdentityStageError)` preserving exact `SettledPostEffectFailure` compensation posture on post-write failure.
//! - `BRANCH-INVOKE-FRESH-RECOVER-IDENTITY`: Condition: stage lease is held and `input` is `IdentityStageFreshInput::RecoverIdentity(rec)`.
//!   Decision: enforces `IdentityRecoveryMode` authority (`PreservePrincipalFromRootSeed` and `ExplicitBindingRotation` confined to `DeviceRole::Root` and delegating to [`crate::restore_fsm`] `S0`–`S9` continuity/quorum/custody/`E-UX-05` overflow backfill; `ChainHistoryEnvelopeRecovery` allowed on any device role without `holder_seed` over recipient-delivery algebras alone), settles `OutputProducts`, and emits `IdentityStageOutput::RecoveredIdentity(RecoveredIdentityOutput)` aligned with `account_lifecycle_output_form_bundle` (`IW-04@v3`, `IW-05@v3`, `E-UX-05`).
//!   Dependency: `execute_root_restore_fsm` ([`crate::restore_fsm`]), `read_quorum_view` ([`chain_port::quorum_view`]), `call_custody` ([`custody_port::call`]), `call_idempotency_store`, and `account_lifecycle_output_form_bundle`.
//!   Outcome: resolves to `Ok(IdentityStageOutput::RecoveredIdentity(_))` or `Err(IdentityStageError)` confining `IdentityLifecycleError` unchanged.
//! - `BRANCH-INVOKE-FRESH-ROTATE-AUTHORITY`: Condition: stage lease is held and `input` is `IdentityStageFreshInput::RotateAuthority(rot)`.
//!   Decision: enforces `DeploymentAuthorityPosture::ExplicitPublisher`, `current_authority != successor_authority`, and exact preservation of `ParameterSetDigest`, `CompatibilitySuiteId`, and `DeploymentId` (`LifecycleStageRefusal::AuthorityRotationBindingDrift` on drift), validates authority transition via `call_identity` / `call_chain_forms` / optional `call_wallet` / `call_submission`, seals `RotatedAuthorityOutput::try_new`, settles `OutputProducts`, and emits `IdentityStageOutput::RotatedAuthority` (`IW-06@v3`, `LC-13@v3`).
//!   Dependency: `call_identity`, `call_chain_forms`, `call_wallet`, `call_submission`, `RotatedAuthorityOutput::try_new`, `call_idempotency_store`, and `account_lifecycle_output_form_bundle`.
//!   Outcome: resolves to `Ok(IdentityStageOutput::RotatedAuthority(_))` or `Err(IdentityStageError)`.
//! - `BRANCH-INVOKE-FRESH-SETTLE-STAGE-OUTCOME-ERROR`: Condition: operation execution completes and `call_idempotency_store` (`SettleStageOutcome` under `active_fencing_token` with data-only `OutputProducts`) returns `Err(store_err)` (excluding `RecordAlreadySettled(ctx)` where `ctx.settled_fencing_token() == active_fencing_token`).
//!   Decision: confines `IdempotencyStoreError` unchanged inside `IdentityLifecycleError::IdempotencyStore` with zero unconsumed single-use inputs so duplicate single-use copies never escape (`XA-03@v4`, `XA-04`).
//!   Dependency: `call_idempotency_store` ([`idempotency_store_port::call`]), `IdempotencyStoreError::refusal_detail` ([`idempotency_store_port::error`]), and `IdentityLifecycleError::into_identity_stage_error` ([`crate::error`]).
//!   Outcome: resolves to `Err(IdentityStageError)` confining `IdempotencyStoreError` unchanged with `IdentityStageUnconsumedInputs::None`.
//!
//! Branches (`AccountLifecycleStage::invoke` — `ResumeByKey` lapsed-lease continuation and inner reconciliation):
//! - `BRANCH-INVOKE-RESUME-STORE-REFUSED-OR-REPLAYED`: Condition: `FullNetworked` mode holds, `payload.envelope` is `IdentityStageInvocationEnvelope::ResumeByKey`, synchronous `read_clock` supplies `call_started_at_unix_millis`, and `call_idempotency_store` (`ResumeStageByKey` for `payload.idempotency_key.into_stage_idempotency_key()`) returns `Err(store_err)` or `StageResumeDecision::SettledReplay(settled)`.
//!   Decision: maps `LiveLeaseConflict` to `IdentityStageError::settled_or_in_flight_refusal(LiveLeaseConflictInFlight)`, `ReplayedFailure(observed)` (or `SettledReplay` classifying as `ObservedSettlement(observed)`) to `IdentityStageError::settled_or_in_flight_refusal(ReplayedFailure { outcome })`, `KeyPayloadMismatch` to `IdentityStageError::pre_effect_refusal(KeyPayloadMismatch)` with `IdentityStageUnconsumedInputs::None`, and any other `IdempotencyStoreError` unchanged through `IdentityLifecycleError::IdempotencyStore`.
//!   On `SettledReplay` classifying as `OutputProducts(_)`, emits the idempotent settled `IdentityStageOutput` aligned with `account_lifecycle_output_form_bundle(&params.plan_params)` without re-executing mutations (`XA-03@v4`, `XA-04`).
//!   Dependency: `read_clock` ([`clock_port::call`]), `call_idempotency_store` ([`idempotency_store_port::call`]), `ObservedSettlementOutcomeRecord::classify` ([`idempotency_store_port::declaration`]), `account_lifecycle_output_form_bundle` ([`crate::declaration`]), and `IdentityStageError::{pre_effect_refusal, settled_or_in_flight_refusal}`.
//!   Outcome: resolves to `Ok(IdentityStageOutput)` on settled `OutputProducts` replay or `Err(IdentityStageError)` with `IdentityStageUnconsumedInputs::None`.
//! - `BRANCH-INVOKE-RESUME-RECLAIMED-FENCING-DRIFT`: Condition: `ResumeStageByKey` returns `StageResumeDecision::ReclaimedInFlight(reclaimed)` and `reclaimed.active_fencing_token <= reclaimed.previous_lapsed_token`.
//!   Decision: drops transient `reclaimed.in_flight_custody_slots` while leaving durable store custody intact and refuses non-monotonic fencing tokens fail-closed (`XA-03@v4`, `XA-04`).
//!   Dependency: `FencingToken::cmp` ([`boundary_wrappers::idempotency_primitives`]) and `IdentityStageError::settled_or_in_flight_refusal`.
//!   Outcome: resolves to `Err(IdentityStageError)` (`AmbiguousInFlightFailure`, `LiveLeaseConflict`, `IdentityStageUnconsumedInputs::None`).
//! - `BRANCH-INVOKE-RESUME-INNER-RECONCILE-ERROR`: Condition: `ReclaimedInFlight(reclaimed)` passes monotonic fencing checks and a configured inner reconciler fails:
//!   on `RecoverIdentity`, `UpgradeCustodyInPlace`, or `PurgeRevokedDeviceLocalState`, `reconcile_custody` ([`custody_port::reconcile`]: extracting `CustodyError` unchanged via `CustodyError::into_parts` or `IdempotencyStoreError` unchanged);
//!   on intent-bearing operations (`BindIdentity`, `RegisterEnvelopeKeys`, `RotatePqKeyCommitment`, `AdmitDevice`, `RescopeDevice`, `RevokeDevice`, `RotateAuthority`), `reconcile_submission_lapsed_lease` ([`submission_port::reconcile`]: extracting `SubmissionError` via `SubmissionError::into_recovery_split().error_without_input` or `IdempotencyStoreError` unchanged).
//!   Decision: confines every extracted inner port error unchanged inside `IdentityLifecycleError` without dropping opaque member sources and returns `IdentityStageUnconsumedInputs::None` (`XA-03@v4`, `XA-04`).
//!   Dependency: `reconcile_custody` ([`custody_port::reconcile`]), `reconcile_submission_lapsed_lease` ([`submission_port::reconcile`]), and `IdentityLifecycleError::into_identity_stage_error` ([`crate::error`]).
//!   Outcome: resolves to `Err(IdentityStageError)` carrying opaque `IdentityLifecycleError` source and `IdentityStageUnconsumedInputs::None`.
//! - `BRANCH-INVOKE-RESUME-COMPLETED-SUCCESS`: Condition: `ReclaimedInFlight(reclaimed)` passes monotonic fencing checks and any configured inner reconciliation, and `call_idempotency_store` (`SettleStageOutcome` with data-only `OutputProducts` under `reclaimed.active_fencing_token` using synchronous `read_clock` timestamp) succeeds (or observes `RecordAlreadySettled` under `reclaimed.active_fencing_token`).
//!   Decision: emits the conformant `IdentityStageOutput` aligned with `account_lifecycle_output_form_bundle(&params.plan_params)` and `reconcile_lapsed_identity_stage_leases` in [`identity_stage_port::reconcile`] (`IW-01@v3`–`IW-07@v3`, `EC-04@v3`, `LC-13@v3`, `X33@v3`, `XA-03@v4`).
//!   Dependency: `read_clock`, `call_idempotency_store`, `SettlementOutcomeEnvelope::try_new` ([`boundary_wrappers::idempotency_primitives`]), and `account_lifecycle_output_form_bundle` ([`crate::declaration`]).
//!   Outcome: resolves to `Ok(IdentityStageOutput)`.
//!
//! Branches (`IW-05` recovery ceremony methods on `AccountLifecycleStage` — `export_recovery_kit`, `verify_recovery_backup`, `evaluate_backup_status_and_gate`, `execute_fresh_profile_restore`, `resume_interrupted_restore`):
//! - `BRANCH-CEREMONY-EXPORT-RECOVERY-KIT`: Condition: `export_recovery_kit(&self, params, secrets)` is invoked in `FullNetworked` mode (refusing `CacheOnly` with `RestoreFsmRefusal::CacheOnlyModeForbidden`).
//!   Decision: delegates to `seal_recovery_bundle` ([`crate::recovery_bundle`]) over `(&self.deps.entropy, &self.deps.hashing, &self.deps.kdf, &self.deps.signature)`, then renders `C-KIT-COMPANION-SHEET` via `render_companion_sheet` or `C-KIT-ENCRYPTED-PAPER-QR` via `render_encrypted_paper_qr_kit` ([`crate::offline_kit`]) over `&self.deps.hashing` (`IW-05@v3`, `E-UX-05`).
//!   Dependency: `seal_recovery_bundle` ([`crate::recovery_bundle`]) and `render_companion_sheet` / `render_encrypted_paper_qr_kit` ([`crate::offline_kit`]).
//!   Outcome: resolves to `Ok(AccountLifecycleRecoveryExportOutput)` or `Err(IdentityLifecycleError)`.
//! - `BRANCH-CEREMONY-VERIFY-BACKUP-AND-STATUS-GATE`: Condition: `verify_recovery_backup(&self, params)` or `evaluate_backup_status_and_gate(&self, status_params, gate_params)` is invoked.
//!   Decision: `verify_recovery_backup` constructs `KdfRecoveryBundleUnsealer { kdf: self.deps.kdf.clone() }` implementing `IRecoveryBundleUnsealer` and delegates to `verify_backup_round_trip` ([`crate::backup_policy`]) using synchronous `read_clock` for `verified_at_utc_secs`; `evaluate_backup_status_and_gate` delegates to `derive_backup_status` and `evaluate_progressive_gate` ([`crate::backup_policy`]) (`IW-05@v3`, `E-UX-05`).
//!   Dependency: `read_clock` ([`clock_port::call`]), `KdfRecoveryBundleUnsealer`, and `verify_backup_round_trip` / `derive_backup_status` / `evaluate_progressive_gate` ([`crate::backup_policy`]).
//!   Outcome: resolves to `Ok(RoundTripVerificationOutput)` / `Ok(AccountLifecycleBackupStatusOutput)` or `Err(IdentityLifecycleError)`.
//! - `BRANCH-CEREMONY-RESTORE-AND-CRASH-RESUME`: Condition: `execute_fresh_profile_restore(&self, params, payload)` or `resume_interrupted_restore(&self, params, payload)` is invoked.
//!   Decision: `execute_fresh_profile_restore` materializes stack-borrowed `SubmissionCallDeps<'_>` from `self.deps.submission_members` and delegates to `execute_root_restore_fsm` ([`crate::restore_fsm`]); `resume_interrupted_restore` requires `self.deps.custody_reconcile.as_ref()` (refusing `None` with `LifecycleStageRefusal::MissingInFlightCheckpoint`) and delegates to `resume_interrupted_root_restore` ([`crate::restore_fsm`]) (`IW-05@v3`, `XA-03@v4`, `E-UX-05`).
//!   Dependency: `execute_root_restore_fsm` and `resume_interrupted_root_restore` ([`crate::restore_fsm`]).
//!   Outcome: resolves to `Ok(RestoreFsmOutput)` / `Ok(RestoreCrashResumeOutput)` or `Err(IdentityLifecycleError)`.
//!
//! Branches (`AccountLifecycleStage` read-only accessors `settings`, `declaration`, `runtime_config`, and secret-free `std::fmt::Debug` across `AccountLifecycleStage`, `AccountLifecycleDeps`, `AccountLifecycleConstructorParams`, and `KdfRecoveryBundleUnsealer`):
//! - `BRANCH-STAGE-ACCESSORS-AND-DEBUG-SECRET-FREE`: Condition: any read-only accessor (`settings`, `declaration`, `runtime_config`) is queried on `AccountLifecycleStage`, or any collaborator/stage type is formatted via `std::fmt::Debug`.
//!   Decision: accessors return immutable references directly with zero mutation or I/O, and `Debug::fmt` renders validated `IdentityStageSettings`, static `IdentityStageMemberDeclaration`, `AccountLifecycleRuntimeConfig`, and registered inner-family identifier sets and reconciler presence flags alone without requiring `Debug` on trait objects or emitting raw secret bytes (`IW-04@v3`, `IW-05@v3`, `XA-04`).
//!   Dependency: `IdentityStageSettings::fmt`, `IdentityStageMemberDeclaration::fmt`, `AccountLifecycleRuntimeConfig::fmt`, inner `CallDeps::fmt`, and `std::fmt::Formatter::debug_struct`.
//!   Outcome: returns the exact immutable reference or writes secret-free diagnostic output returning `std::fmt::Result`.

mod ceremony;
mod ceremony_types;
mod fresh_dispatch;
mod fresh_dispatch_custody;
mod fresh_dispatch_pairing;
mod fresh_ops;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_config;
mod replay_output;
mod resume_ops;
mod store_helpers;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_ceremony;
#[cfg(test)]
mod test_contracts;
#[cfg(test)]
mod test_contracts_cases;
#[cfg(test)]
mod test_dispatch_guards;
#[cfg(test)]
mod test_env;
#[cfg(test)]
mod test_fresh_lease;
#[cfg(test)]
mod test_operations;
#[cfg(test)]
mod test_resume_and_dispatch;
mod validation;

pub use self::ceremony_types::{
    AccountLifecycleBackupStatusOutput, AccountLifecycleBackupStatusReturn,
    AccountLifecycleBackupVerifyParams, AccountLifecycleRecoveryExportFuture,
    AccountLifecycleRecoveryExportOutput, AccountLifecycleRecoveryExportParams,
    AccountLifecycleRecoveryExportReturn,
};
pub use self::interface::{
    AccountLifecycleConstructReturn, AccountLifecycleConstructorParams, AccountLifecycleDeps,
    AccountLifecycleResumeDefaults, AccountLifecycleRuntimeConfig, AccountLifecycleStage,
    KdfRecoveryBundleUnsealer, OwnedSubmissionMemberMap,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    AccountLifecycleBackupStatusOutputOverrides, AccountLifecycleConstructorParamsOverrides,
    AccountLifecycleDepsOverrides, AccountLifecycleRecoveryExportOutputOverrides,
    AccountLifecycleResumeDefaultsOverrides, AccountLifecycleRuntimeConfigOverrides,
    KdfRecoveryBundleUnsealerOverrides, build_account_lifecycle_backup_status_output,
    build_account_lifecycle_constructor_params, build_account_lifecycle_deps,
    build_account_lifecycle_recovery_export_output, build_account_lifecycle_resume_defaults,
    build_account_lifecycle_runtime_config, build_account_lifecycle_stage,
    build_kdf_recovery_bundle_unsealer,
};

use identity_stage_port::declaration::{
    IdentityStageInvocationEnvelope, IdentityStagePayload, IdentityStagePortParams,
    IdentityStageUnconsumedInputs,
};
use identity_stage_port::port::{IIdentityStagePort, IdentityStageCallFuture};

use crate::backup_policy::BackupProfileMode;
use crate::error::{IdentityLifecycleError, IdentityLifecycleProjectionParams, RestoreFsmRefusal};

impl IIdentityStagePort for AccountLifecycleStage {
    fn invoke<'a>(
        &'a self,
        params: IdentityStagePortParams,
        payload: IdentityStagePayload,
    ) -> IdentityStageCallFuture<'a> {
        Box::pin(async move {
            let op = params.plan_params.operation_kind();
            match self.runtime_config.profile_mode {
                BackupProfileMode::CacheOnly => {
                    let unconsumed_inputs = match payload.envelope {
                        IdentityStageInvocationEnvelope::Fresh(input) => {
                            input.into_unconsumed_single_use_inputs()
                        }
                        IdentityStageInvocationEnvelope::ResumeByKey => {
                            IdentityStageUnconsumedInputs::None
                        }
                    };
                    return Err(IdentityLifecycleError::RestoreFsm(
                        RestoreFsmRefusal::CacheOnlyModeForbidden,
                    )
                    .into_identity_stage_error(
                        IdentityLifecycleProjectionParams {
                            operation: op,
                            unconsumed_inputs,
                        },
                    ));
                }
                BackupProfileMode::FullNetworked => {}
            }

            match payload.envelope {
                IdentityStageInvocationEnvelope::Fresh(input) => {
                    fresh_ops::execute_fresh_invocation(
                        self,
                        params.plan_params,
                        payload.idempotency_key,
                        *input,
                    )
                    .await
                }
                IdentityStageInvocationEnvelope::ResumeByKey => {
                    resume_ops::execute_resume_invocation(
                        self,
                        params.plan_params,
                        payload.idempotency_key,
                    )
                    .await
                }
            }
        })
    }
}
