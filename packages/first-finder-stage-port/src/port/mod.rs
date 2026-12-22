//! Dynamically dispatchable `Send`-future `IFirstFinderStagePort` trait running foreground CAS serve, state-locked `FF-04` `deployment_id` registration, `k_j`-zeroized encryption, race-safe escrow, seeding, and self-grant without leaking concrete or adapter types (`FF-01` to `FF-09`, `CR-05`).
//!
//! Cross-references [`crate::declaration`], [`crate::error`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::swarm_locators`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`].
//!
//! This family-port folder owns the dynamically dispatchable `Send`-future `IFirstFinderStagePort` trait, its call parameters, its move-only fresh and key-only resume invocation payloads, its typed foreground and durable bootstrap outputs, and its secret-free constructor validation error for `first-finder-stage-port` (declaring zero `port_substitute` and zero concrete, adapter, or vendor dependencies), consumed by `call`, `reconcile`, `concrete-first-finder-stage`, and `plan-orchestrator`.
//! Every port invocation takes call `params` and per-run execution `payload` and returns `Result<FirstFinderStageOutput, FirstFinderStageError>` directly inside `FirstFinderStageCallFuture<'a>` with zero per-function return wrapper, keeps secrets and move-only single-use inputs strictly inside [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], and `protocol-products` wrappers with form-descriptor-only diagnostic rendering, aligns every single-use collection bound with [`crate::error`] so pre-effect move recovery is lossless and infallible, and carries zero production `Default` implementations.
//!
//! Requirements:
//! - `FF-01`
//! - `FF-02`
//! - `FF-03`
//! - `FF-04`
//! - `FF-05`
//! - `FF-06`
//! - `FF-07`
//! - `FF-08`
//! - `FF-09`
//! - `CR-05`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across any closed enum's variants and zero production `Default` implementations):
//! - Bounded port-surface constants (reusing `MIN_FIRST_FINDER_TARBALL_BYTES` and `MAX_FIRST_FINDER_TARBALL_BYTES` from [`crate::declaration`], plus `MAX_RECOVERED_PIECE_GROUP_KEYS` (`1_024_usize`), `MAX_RECOVERED_ENCAPSULATED_KEYS` (`1_024_usize`), and `MAX_RECOVERED_SIGNED_INTENTS` (`16_usize`) from [`crate::error`] so every submitted single-use input fits losslessly into `FirstFinderStageUnconsumedInputs` on pre-effect refusal):
//!   - `MAX_UPSTREAM_PACKAGE_KEY_BYTES` (`256_usize`, bounding opaque upstream package alias keys such as `name@version` while refusing empty `0`-byte or whitespace-only keys under `FF-01`).
//!   - `MIN_BOOTSTRAP_DEPENDENCY_CLOSURE_ASSETS` (`1_usize`) and `MAX_BOOTSTRAP_DEPENDENCY_CLOSURE_ASSETS` (`1_024_usize`, bounding explicit-publisher dependency-closure asset-root lists under `FF-09` while requiring zero roots on `DirectOnMiss`).
//!   - `MAX_BOOTSTRAP_SWARM_LOCATORS` (`8_usize`, aligning with `MAX_LOCATORS_PER_SWARM_OBJECT` from [`protocol_products::compatibility_suite`] for ciphertext locators, sidecar locators, and optional initial candidate peer observations).
//!   - `MAX_BOOTSTRAP_SIDECAR_ENTRIES` (`1_024_usize`, aligning one-to-one with `MAX_RECOVERED_PIECE_GROUP_KEYS` and `MAX_RECOVERED_ENCAPSULATED_KEYS` from [`crate::error`] so capsules, encapsulated keys, wrapped keys, piece-group keys, and sidecar entries share one bounded ceiling).
//! - Closed port-level domain, lifecycle-action, invocation-kind, and output-kind identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in strictly ascending `Ord` and `wire_code` order, total lowercase snake-case `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str)` (delegated by `TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8` (`0_u8` reserved and refused so zero-initialized or scrubbed memory never aliases a valid variant), and boundary wire-code admission `try_from_wire_code(wire_code: u8)` (delegated by `TryFrom<u8>`) returning its public named two-arm admission return alias (`Result<Self, FirstFinderStagePortValidationError>`):
//!   - `FirstFinderStagePortDomain` (`FirstFinderStagePortDomainAdmissionReturn`; `Domain`, `LifecycleAction`, `InvocationKind`, `OutputKind`, spellings `"domain"`, `"lifecycle_action"`, `"invocation_kind"`, `"output_kind"`, wire codes `1_u8..=4_u8`) typing unknown-spelling and unknown-wire-code refusals without carrying closed-set names as text.
//!   - `FirstFinderStageLifecycleAction` (`FirstFinderStageLifecycleActionAdmissionReturn`; `Execute`, `FinalizeProvisional`, `CompensateProvisional`, spellings `"execute"`, `"finalize_provisional"`, `"compensate_provisional"`, wire codes `1_u8..=3_u8`):
//!     - Exposes `const fn admits_finality_mode(self, finality_mode: FirstFinderStageFinalityMode) -> bool` admitting all three modes (`Compensable`, `Terminal`, `Resumable`) on `Execute` while restricting `FinalizeProvisional` and `CompensateProvisional` exclusively to `FirstFinderStageFinalityMode::Compensable` (`requires_finalizer_and_compensation()`).
//!     - Exposes `const fn admits_idempotency_scope(self, scope: ExecutionIdempotencyScopeKind) -> bool` admitting `StageExecution` and `InnerFamilyCall` on `Execute`, `SagaFinalizer` solely on `FinalizeProvisional`, and `SagaCompensation` solely on `CompensateProvisional`.
//!   - `FirstFinderStageInvocationKind` (`FirstFinderStageInvocationKindAdmissionReturn`; `Fresh`, `ResumeByKey`, spellings `"fresh"`, `"resume_by_key"`, wire codes `1_u8`, `2_u8`) classifying `FirstFinderStageInvocationEnvelope` arms without inspecting private payload bytes.
//!   - `FirstFinderStageOutputKind` (`FirstFinderStageOutputKindAdmissionReturn`; `ForegroundCasServed`, `BootstrapCompleted`, `BootstrapCheckpointRecorded`, spellings `"foreground_cas_served"`, `"bootstrap_completed"`, `"bootstrap_checkpoint_recorded"`, wire codes `1_u8..=3_u8`) classifying `FirstFinderStageOutput` arms matching `FirstFinderStageOutputForm` in [`crate::declaration`].
//!   - Narrowed compensable-phase subset `FirstFinderCompensableBootstrapPhase` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `ForegroundCasServe`, `RegistryDeploymentAllocation`, `KemSetupAndEncryption`, spellings `"foreground_cas_serve"`, `"registry_deployment_allocation"`, `"kem_setup_and_encryption"`) exposing `ALL` in strictly ascending `Ord` order (matching widened `FirstFinderBootstrapPhase` order), total lowercase snake-case `const fn name(self) -> &'static str`, and total infallible widening `const fn into_phase(self) -> FirstFinderBootstrapPhase`.
//!   - Closed validated phase-action sum `FirstFinderValidatedPhaseAction` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `Execute { target_phase: FirstFinderBootstrapPhase }`, `FinalizeProvisional { target_phase: FirstFinderCompensableBootstrapPhase }`, `CompensateProvisional { target_phase: FirstFinderCompensableBootstrapPhase }`) making provisional finalization and compensation on `Terminal` and `Resumable` phases unrepresentable by construction.
//! - Validated call parameters `FirstFinderStagePortParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, private validated fields, `FirstFinderValidatedPortParams { pub plan_parameters: FirstFinderStagePlanParameters, pub phase_action: FirstFinderValidatedPhaseAction }`, `FirstFinderStagePortParamsConstructorParams { pub plan_parameters: FirstFinderStagePlanParameters, pub target_phase: FirstFinderBootstrapPhase, pub lifecycle_action: FirstFinderStageLifecycleAction }`, `FirstFinderStagePortParamsReturn = Result<FirstFinderStagePortParams, FirstFinderStagePortValidationError>`):
//!   - Infallible production constructor `FirstFinderStagePortParams::from_validated(params: FirstFinderValidatedPortParams) -> FirstFinderStagePortParams` performing an exhaustive mapping with zero runtime checks, `unwrap`, `expect`, or `panic!`, and boundary constructor `FirstFinderStagePortParams::try_new(params: FirstFinderStagePortParamsConstructorParams) -> FirstFinderStagePortParamsReturn` enforcing `lifecycle_action.admits_finality_mode(target_phase.finality_mode())` and delegating to `from_validated` so provisional finalization and compensation are unrepresentable on `Terminal` (`EscrowRaceRegistration`) and `Resumable` (`PersistentSeedAndSelfGrant`, `EscrowCustodyHandover`) phases.
//!   - Exposes `const fn plan_parameters(&self) -> FirstFinderStagePlanParameters`, `const fn target_phase(&self) -> FirstFinderBootstrapPhase`, `const fn finality_mode(&self) -> FirstFinderStageFinalityMode`, and `const fn lifecycle_action(&self) -> FirstFinderStageLifecycleAction`.
//! - Typed boundary input slot payloads aligning one-to-one with `FirstFinderStageInputForm` in [`crate::declaration`] and carrying all eight move-only single-use products recoverable in `FirstFinderStageUnconsumedInputs` from [`crate::error`] (every secret- or single-use-bearing struct and its `*ConstructorParams` / `*Params` / `*Parts` implementing form-descriptor-only `std::fmt::Debug` and `Display` rendering zero raw secret bytes, omitting `Clone` and `Copy`, holding zero `Arc`/`Rc`, and implementing `PartialEq` and `Eq` strictly under `#[cfg(any(test, feature = "test-support"))]`):
//!   - `ForegroundIngestInput` (`Clone`, `Debug`, `PartialEq`, `Eq`, private validated fields, `ForegroundIngestInputConstructorParams`, `ForegroundIngestInputReturn = Result<ForegroundIngestInput, FirstFinderStagePortValidationError>`, `FF-01`, `FF-02`):
//!     - Binds non-empty, non-whitespace-only `upstream_package_key: String` (`1..=MAX_UPSTREAM_PACKAGE_KEY_BYTES`), `plaintext_root: MerkleRootProduct` (requiring `MerkleRootForm::PlaintextPublic { .. }` universal `CT-MERKLE-512-4K-V1` `asset_root` from [`protocol_products::merkle_commitment`]), optional `plaintext_outboard: Option<MerkleOutboardProduct>` (requiring `MerkleOutboardForm::PlaintextPublic { codec_kind }` matching `plaintext_root.form().codec_kind()` when present), `upstream_attestation: HashCardUpstreamAttestationView` from [`protocol_products::compatibility_suite`] (requiring `SignatureSchemeId::EcdsaP256` on `SignedSourceStatement` or `RecordedAbsence`), and `tarball_byte_length: u64` (`MIN_FIRST_FINDER_TARBALL_BYTES..=MAX_FIRST_FINDER_TARBALL_BYTES`).
//!     - Exposes read-only accessors plus `plaintext_root_form(&self) -> MerkleRootForm`, `upstream_attestation_presence(&self) -> UpstreamAttestationPresence`, and `attestation_scheme(&self) -> Option<SignatureSchemeId>` without embedding runtime `tarball_byte_length` into pre-fold form descriptors.
//!   - `DeploymentBootstrapInput` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, private validated fields, `DeploymentBootstrapInputConstructorParams`, `DeploymentBootstrapInputReturn = Result<DeploymentBootstrapInput, FirstFinderStagePortValidationError>`, destructured via `into_parts(self) -> DeploymentBootstrapInputParts`, `FF-03`, `FF-04`, `FF-05`, `FF-09`, `CR-05`):
//!     - Binds `origin: FirstFinderBootstrapOrigin`, `compatibility_statement: CompatibilityStatementProduct` and `admitted_release_set: ReleaseCompatibilitySetProduct` from [`protocol_products::compatibility_suite`] (requiring `admitted_release_set.form_descriptor().admits_statement_form(compatibility_statement.form_descriptor())`), move-only `deployment_id_allocation: SingleUseDeploymentId` from [`protocol_products::deployment_identity`] (`FF-04`), and move-only `payload_cipher_iv: SingleUseWrapper` from [`boundary_wrappers::single_use_wrapper`] (requiring `SingleUseFormDescriptor::PublicUnscoped { material_kind: PublicSingleUseMaterialKind::PayloadCipherIv, declared_byte_length }` equal to `AES_CTR_64_IV_BYTES` (`8`) under `CounterLayout::SixtyFourIvSixtyFour` or `AES_CTR_96_IV_BYTES` (`12`) under `CounterLayout::NinetySixIvThirtyTwo`).
//!     - Binds `piece_geometry: PieceGeometryProduct` and non-empty `group_indices: Vec<GroupIndexProduct>` (`1..=MAX_RECOVERED_PIECE_GROUP_KEYS`, every entry matching `piece_geometry.form().wire_encoding()`) from [`protocol_products::piece_geometry`], `ciphertext_root: MerkleRootProduct` (`MerkleObjectRole::Ciphertext`) and `sidecar_root: MerkleRootProduct` (`MerkleObjectRole::Sidecar`, sharing ciphertext `CommitmentSchemeId`) from [`protocol_products::merkle_commitment`], `randomness_policy: FirstFinderRandomnessPolicy` (`CsprngOnly`), memory-only `SecretWrapper` fields `entropy_draw` (`SecretMaterialKind::EntropyDraw`), `cipher_state` (`SecretMaterialKind::CipherState`), and `trapdoor_intermediate: Option<SecretWrapper>` (`Some(SecretMaterialKind::TrapdoorSetupIntermediate)` iff `compatibility_statement.form_descriptor().uses_lattice_algebra()`, `None` otherwise) from [`boundary_wrappers::secret_wrapper`].
//!     - Holds validated move-only `piece_group_keys: NonEmptyRecoveredPieceGroupKeys` (built from `Vec<SingleUsePieceGroupKeyProduct>` via `NonEmptyRecoveredPieceGroupKeys::try_new` from [`crate::error`], matching `group_indices.len()` and `piece_geometry.form().counter_layout()` across [`protocol_products::capsule_and_key_forms`]) and `dependency_closure_asset_roots: Vec<MerkleRootProduct>` (empty on `DirectOnMiss`; `1..=MAX_BOOTSTRAP_DEPENDENCY_CLOSURE_ASSETS` universal `MerkleRootForm::PlaintextPublic { .. }` roots on `ExplicitPublisherDependencyClosure` under `FF-09`), exposing read-only accessors, validated `form_descriptor(&self) -> DeploymentBootstrapInputForm`, and `into_parts(self) -> DeploymentBootstrapInputParts`.
//!   - `EscrowKemAndDeliveryInput` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, private validated fields, `EscrowKemAndDeliveryInputConstructorParams`, `EscrowKemAndDeliveryInputReturn = Result<EscrowKemAndDeliveryInput, FirstFinderStagePortValidationError>`, destructured via `into_parts(self) -> EscrowKemAndDeliveryInputParts`, `FF-04`, `FF-06`, `FF-07`, `CR-05`):
//!     - Binds `parameter_set: ParameterSetProduct` (requiring `IdentityScope::Asset`), move-only `issuance_secret: IssuanceSecretProduct`, `self_grant_credential: CredentialProduct`, and move-only `mint_reissue_witness: ReissueWitnessProduct` (`WitnessOrigin::MintIssuance`), all sharing `parameter_set.form_descriptor().credential_form()` from [`protocol_products::credential_forms`].
//!     - Binds non-empty equal-length per-group collections (`1..=MAX_BOOTSTRAP_SIDECAR_ENTRIES` matching `MAX_RECOVERED_ENCAPSULATED_KEYS`): `capsules: Vec<CapsuleProduct>`, validated move-only `encapsulated_keys: NonEmptyRecoveredEncapsulatedKeys` (built from `Vec<SingleUseEncapsulatedKeyProduct>` via `NonEmptyRecoveredEncapsulatedKeys::try_new` from [`crate::error`]), `wrapped_piece_group_keys: Vec<WrappedPieceGroupKeyProduct>`, and `sidecar_entries: Vec<SidecarEntryProduct>` from [`protocol_products::capsule_and_key_forms`], enforcing matching `credential_form`, uniform `wrap_suite` admitting `credential_form`, and uniform `counter_layout`.
//!     - Binds `finder_envelope_public_key: EnvelopePublicKeyProduct`, `self_grant_envelope: EnvelopeProduct`, and move-only `self_grant_wrap_coins: WrapCoinsProduct` from [`protocol_products::envelope_and_pop_forms`], `self_grant_statement: DeliveryStatementProduct` (admitting `DeliveryPurpose::Mint`) and `self_grant_proof: DeliveryProofProduct` (matching `self_grant_statement.form_descriptor().expected_proof_form()`) from [`protocol_products::delivery_statements`], and `self_grant_interval: IntervalIndex` (`IntervalIndexFormDescriptor::GenesisZero`) from [`protocol_products::deployment_identity`], exposing read-only accessors, validated `form_descriptor(&self) -> EscrowKemAndDeliveryInputForm`, and `into_parts(self) -> EscrowKemAndDeliveryInputParts`.
//!   - `RegistrationAndSeedingInput` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, private validated fields, `RegistrationAndSeedingInputConstructorParams`, `RegistrationAndSeedingInputReturn = Result<RegistrationAndSeedingInput, FirstFinderStagePortValidationError>`, destructured via `into_parts(self) -> RegistrationAndSeedingInputParts`, `FF-03`, `FF-05`, `FF-06`, `FF-07`, `FF-08`):
//!     - Binds `hash_card: DeploymentHashCardProduct` (`DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic`) from [`protocol_products::compatibility_suite`], `suite_id: CompatibilitySuiteId`, `parameter_set_digest: ParameterSetDigest`, `finder_principal: PrincipalId`, `self_grant_entitlement: EntitlementId`, `min_settlement_tier: SettlementTierIdentifier`, and `content_terms: ContentTermsProduct` (`ContentTermsFormDescriptor::RightsHolder`) from [`protocol_products::deployment_identity`], plus `handshake_key_commitment: HandshakeKeyCommitment` and `authority_pq_anchor: PqKeyCommitment` (`PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor`) from [`protocol_products::key_commitment`].
//!     - Binds `caip2_chain_id: Caip2ChainId` and validated move-only `signed_intents: NonEmptyRecoveredSignedIntents` (built from `Vec<SignedIntentProduct>` via `NonEmptyRecoveredSignedIntents::try_new` from [`crate::error`], `1..=MAX_RECOVERED_SIGNED_INTENTS`, every intent sharing one `SignedIntentFormDescriptor` whose `caip2_namespace()` matches `caip2_chain_id.namespace()` and whose `principal_form()` matches `finder_principal.form_descriptor()`) from [`protocol_products::intent_and_voucher_forms`].
//!     - Binds `ciphertext_locators: Vec<SwarmLocatorProduct>` (`1..=MAX_BOOTSTRAP_SWARM_LOCATORS`, `SwarmLocatorScope::DeploymentCiphertext`, every entry sharing one uniform `SwarmLocatorForm`), `sidecar_locators: Vec<SwarmLocatorProduct>` (`1..=MAX_BOOTSTRAP_SWARM_LOCATORS`, `SwarmLocatorScope::DeploymentSidecar`, every entry sharing one uniform `SwarmLocatorForm` and ciphertext `CommitmentSchemeId`), and `initial_candidate_peers: Vec<CandidatePeerProduct>` (`0..=MAX_BOOTSTRAP_SWARM_LOCATORS`, sharing ciphertext `CommitmentSchemeId`) from [`protocol_products::swarm_locators`], plus `outcome_record_version: SettlementOutcomeRecordVersion` (`V1`), `idempotency_scope: ExecutionIdempotencyScopeKind` (`StageExecution`), and `output_slot_custody_mode: OutputSlotCustodyMode` from [`boundary_wrappers::idempotency_primitives`], exposing read-only accessors, validated `form_descriptor(&self) -> RegistrationAndSeedingInputForm`, and `into_parts(self) -> RegistrationAndSeedingInputParts`.
//!   - `FirstFinderDurableBootstrapInput` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, private validated fields, `FirstFinderDurableBootstrapInputConstructorParams`, `FirstFinderDurableBootstrapInputReturn = Result<FirstFinderDurableBootstrapInput, FirstFinderStagePortValidationError>`, destructured via `into_parts(self) -> FirstFinderDurableBootstrapInputParts`):
//!     - Pairs validated `foreground_ingest: ForegroundIngestInput`, `deployment_bootstrap: DeploymentBootstrapInput`, `escrow_kem_and_delivery: EscrowKemAndDeliveryInput`, and `registration_and_seeding: RegistrationAndSeedingInput`, enforcing cross-slot group-count agreement (`deployment_bootstrap.piece_group_keys().len() == escrow_kem_and_delivery.sidecar_entries().len()`), cross-slot counter-layout agreement (`deployment_bootstrap.piece_geometry().form().counter_layout() == escrow_kem_and_delivery.wrapped_piece_group_keys()[0].form_descriptor().counter_layout()`), and cross-slot `CommitmentSchemeId` agreement between `deployment_bootstrap.ciphertext_root()` and `registration_and_seeding.ciphertext_locators()`.
//!     - Exposes infallible pre-effect recovery conversion `into_unconsumed_inputs(self) -> FirstFinderStageUnconsumedInputs`, moving all eight single-use slots (`deployment_id_allocation`, `payload_cipher_iv`, `issuance_secret`, `mint_reissue_witness`, `self_grant_wrap_coins`, `piece_group_keys.into_bounded()`, `encapsulated_keys.into_bounded()`, `signed_intents.into_bounded()`) directly into `FirstFinderStageUnconsumedInputs::from_validated(FirstFinderValidatedUnconsumedInputsParams::DeploymentIdAllocation(Box::new(DeploymentIdAllocationUnconsumedInputs { ... })))` from [`crate::error`] with zero runtime failure path.
//! - Fresh input sum, key-only resume input, invocation envelope, and port payload:
//!   - Closed move-only sum `FirstFinderStageFreshInput` (`!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug` and `Display`, `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`, boxing both arms via uniquely owned `Box` with zero `Arc`/`Rc`): `ForegroundIngest(Box<ForegroundIngestInput>)` (synchronous `FF-01`/`FF-02` foreground serve requiring zero background single-use inputs) and `DurableBootstrap(Box<FirstFinderDurableBootstrapInput>)` (asynchronous durable `FF-03`–`FF-09`, `CR-05` bootstrap).
//!   - `FirstFinderStageResumeByKeyInput` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, private validated fields, `FirstFinderStageResumeByKeyInputParams { pub fencing_token: Option<FencingToken>, pub expected_input_fingerprint: Option<InputFingerprint>, pub last_observed_checkpoint: Option<FirstFinderCheckpointKind> }`): constructed infallibly via `FirstFinderStageResumeByKeyInput::from_validated(params: FirstFinderStageResumeByKeyInputParams) -> FirstFinderStageResumeByKeyInput` (every combination of typed optional metadata is valid by construction with zero runtime checks), carrying optional `reconcile`-acquired replacement `FencingToken`, optional store-recorded `InputFingerprint`, and optional observed `FirstFinderCheckpointKind` over [`boundary_wrappers::idempotency_primitives`] and [`crate::declaration`], exposing read-only accessors (`fencing_token`, `expected_input_fingerprint`, `last_observed_checkpoint`).
//!   - Closed move-only sum `FirstFinderStageInvocationEnvelope` (`!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug` and `Display`, `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`): `Fresh(FirstFinderStageFreshInput)` and `ResumeByKey(FirstFinderStageResumeByKeyInput)`, exposing `const fn kind(&self) -> FirstFinderStageInvocationKind`.
//!   - `FirstFinderStagePortPayload` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug` and `Display`, `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`, private validated fields, `FirstFinderStagePortPayloadParams { pub idempotency_key: ExecutionStageIdempotencyKey, pub envelope: FirstFinderStageInvocationEnvelope }`, destructured via `into_parts(self) -> FirstFinderStagePortPayloadParts`): constructed infallibly via `FirstFinderStagePortPayload::from_validated(params: FirstFinderStagePortPayloadParams) -> FirstFinderStagePortPayload` (both fields are already validated owned types with zero runtime checks), pairing narrowed non-`SagaRun` `ExecutionStageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`] with `FirstFinderStageInvocationEnvelope`, exposing `idempotency_key`, `invocation_kind`, `envelope`, and `into_parts`.
//! - Typed boundary output objects matching `FirstFinderStageOutputForm` in [`crate::declaration`] and carrying runtime `FirstFinderEscrowRaceDisposition`, `FirstFinderEscrowHandoverState`, and `FirstFinderCheckpointKind` values strictly on runtime outputs rather than pre-fold form descriptors:
//!   - `ForegroundCasServedOutput` (`Clone`, `Debug`, `PartialEq`, `Eq`, private validated fields, `ForegroundCasServedOutputConstructorParams`, `ForegroundCasServedOutputReturn = Result<ForegroundCasServedOutput, FirstFinderStagePortValidationError>`, `FF-01`, `FF-02`):
//!     - Binds non-empty, non-whitespace-only `upstream_package_key: String` (`1..=MAX_UPSTREAM_PACKAGE_KEY_BYTES`), `plaintext_root: MerkleRootProduct` (`MerkleRootForm::PlaintextPublic { .. }`), `upstream_attestation_presence: UpstreamAttestationPresence`, `committed_tarball_bytes: u64` (`MIN_FIRST_FINDER_TARBALL_BYTES..=MAX_FIRST_FINDER_TARBALL_BYTES`), and `served_before_background_bootstrap: bool` (requiring `true` under `FF-02`).
//!     - Exposes read-only accessors and `output_form(&self) -> FirstFinderStageOutputForm` projecting `FirstFinderStageOutputForm::ForegroundCasServed { plaintext_root_form, upstream_attestation_presence }`.
//!   - `BootstrapCompletedOutput` (`Clone`, `Debug`, `PartialEq`, `Eq`, private validated fields, `BootstrapCompletedOutputConstructorParams`, `BootstrapCompletedOutputReturn = Result<BootstrapCompletedOutput, FirstFinderStagePortValidationError>`, `FF-04` to `FF-08`, `CR-05`):
//!     - Binds committed `deployment_id: DeploymentId` (`CanonicalBytes64`) from [`protocol_products::deployment_identity`], `deployment_id_commit_receipt: SingleUseCommitReceipt` from [`boundary_wrappers::single_use_wrapper`] (requiring `form_descriptor == deployment_id.form_descriptor().single_use_form_descriptor()` and `commit_mode` in `{DurableStoreCustody, OutputEmission}`), `hash_card: DeploymentHashCardProduct` (`FirstFinderEscrowPublic`) from [`protocol_products::compatibility_suite`], `ciphertext_root: MerkleRootProduct` (`Ciphertext`) and `sidecar_root: MerkleRootProduct` (`Sidecar`, sharing ciphertext `CommitmentSchemeId`) from [`protocol_products::merkle_commitment`].
//!     - Binds non-empty `ciphertext_locators: Vec<SwarmLocatorProduct>` (`1..=MAX_BOOTSTRAP_SWARM_LOCATORS`, `DeploymentCiphertext`, uniform `SwarmLocatorForm`, sharing ciphertext `CommitmentSchemeId`) and `sidecar_locators: Vec<SwarmLocatorProduct>` (`1..=MAX_BOOTSTRAP_SWARM_LOCATORS`, `DeploymentSidecar`, uniform `SwarmLocatorForm`, sharing ciphertext `CommitmentSchemeId`) from [`protocol_products::swarm_locators`], plus `self_grant_envelope: EnvelopeProduct` from [`protocol_products::envelope_and_pop_forms`] and `self_grant_interval: IntervalIndex` (`GenesisZero`) from [`protocol_products::deployment_identity`].
//!     - Binds runtime `race_disposition: FirstFinderEscrowRaceDisposition`, `handover_state: FirstFinderEscrowHandoverState`, `persistent_seeding_active: bool`, `self_grant_settled: bool`, and `loser_material_zeroized: bool`, enforcing `loser_material_zeroized == race_disposition.requires_loser_material_zeroization()`, refusing `(RaceLoserZeroizedAndResolved, RetainedAwaitingClaim)` so race losers never retain escrow secrets (`FF-05`, `FF-06`), and requiring `persistent_seeding_active && self_grant_settled` on `CanonicalWinner` (`FF-07`, `FF-08`).
//!     - Exposes read-only accessors and `output_form(&self) -> FirstFinderStageOutputForm` projecting `FirstFinderStageOutputForm::BootstrapCompleted { deployment_id_form, hash_card_form, ciphertext_root_form, sidecar_root_form, ciphertext_locator_form, sidecar_locator_form, self_grant_envelope_form, self_grant_interval_form }`.
//!   - `BootstrapCheckpointRecordedOutput` (`Clone`, `Debug`, `PartialEq`, `Eq`, private validated fields, `FirstFinderValidatedCheckpointRecordedOutputParams { pub idempotency_key: ExecutionStageIdempotencyKey, pub checkpoint_kind: FirstFinderCheckpointKind, pub settlement_envelope: SettlementOutcomeEnvelope, pub output_slot_custody_mode: OutputSlotCustodyMode }`, `BootstrapCheckpointRecordedOutputConstructorParams`, `BootstrapCheckpointRecordedOutputReturn = Result<BootstrapCheckpointRecordedOutput, FirstFinderStagePortValidationError>`, `FF-03`, `FF-07`):
//!     - Infallible production constructor `BootstrapCheckpointRecordedOutput::from_validated(params: FirstFinderValidatedCheckpointRecordedOutputParams) -> BootstrapCheckpointRecordedOutput` taking `fencing_token` directly from `params.settlement_envelope.fencing_token()` with zero runtime checks, and boundary constructor `BootstrapCheckpointRecordedOutput::try_new(params: BootstrapCheckpointRecordedOutputConstructorParams) -> BootstrapCheckpointRecordedOutputReturn` verifying `params.settlement_envelope.fencing_token() == params.fencing_token` and delegating to `from_validated`.
//!     - Binds `idempotency_key: ExecutionStageIdempotencyKey`, authoritative `fencing_token: FencingToken`, runtime `checkpoint_kind: FirstFinderCheckpointKind`, data-only `settlement_envelope: SettlementOutcomeEnvelope` from [`boundary_wrappers::idempotency_primitives`] (enforcing `settlement_envelope.fencing_token() == fencing_token`), and `output_slot_custody_mode: OutputSlotCustodyMode`.
//!     - Exposes read-only accessors and `output_form(&self) -> FirstFinderStageOutputForm` projecting `FirstFinderStageOutputForm::BootstrapCheckpointRecorded { outcome_record_version, idempotency_scope, output_slot_custody_mode }`.
//!   - Closed output sum `FirstFinderStageOutput` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`, boxing each payload struct via uniquely owned `Box` with zero `Arc`/`Rc` to prevent `clippy::large_enum_variant`): `ForegroundCasServed(Box<ForegroundCasServedOutput>)`, `BootstrapCompleted(Box<BootstrapCompletedOutput>)`, and `BootstrapCheckpointRecorded(Box<BootstrapCheckpointRecordedOutput>)`, exposing `const fn kind(&self) -> FirstFinderStageOutputKind` and `fn output_form(&self) -> FirstFinderStageOutputForm`.
//! - Dynamically dispatchable `Send`-future port trait and return aliases:
//!   - `FirstFinderStagePortReturn = Result<FirstFinderStageOutput, FirstFinderStageError>` — direct two-arm family return carrying `FirstFinderStageError` from [`crate::error`] with zero per-function return wrapper.
//!   - `FirstFinderStageCallFuture<'a> = Pin<Box<dyn Future<Output = FirstFinderStagePortReturn> + Send + 'a>>` — heap-allocated, sendable future type named by `first-finder-stage-port` because its concrete makes direct and transitive inner calls to future-returning families (`ingest-port`, `cas-port`, `chain-port`, `submission-port`, `transport-port`, `discovery-port`, `custody-port`, `seed-host-port`, `idempotency-store-port`).
//!   - `pub trait IFirstFinderStagePort: Send + Sync`:
//!     - Declares `fn invoke<'a>(&'a self, params: FirstFinderStagePortParams, payload: FirstFinderStagePortPayload) -> FirstFinderStageCallFuture<'a>;`.
//!     - Cohesive and strictly `dyn`-compatible (`&dyn IFirstFinderStagePort`, `Box<dyn IFirstFinderStagePort>`): requires zero `Sized` supertrait bound, declares zero associated constants, zero associated types, zero generic methods, zero `async fn`, zero `impl Trait` return types, and zero concrete, adapter, or vendor types.
//!     - Implementations execute zero blocking work on async runtime threads, hold zero lock guards or borrowed cells across `.await` points, immediately zeroize transient `k_j` keys, `[MP12]` `R_Z` trapdoor intermediates, and loser material on drop or race loss (`FF-04`, `FF-05`, `CR-05`), and return all unconsumed single-use inputs by move inside `FirstFinderStageError` on `ValueRefusal` or `PreEffectFailure` prior to durable store custody.
//! - Uniquely owned secret-free thread-safe constructor validation error `FirstFinderStagePortValidationError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and zero raw secret bytes, with zero shared variant prefix or suffix, boxing inner validation errors via uniquely owned `Box` and delegating `std::error::Error::source` to `Some(inner)` on `Declaration` and `ErrorValidation` and `None` on all other variants):
//!   - Identifier and port-params variants: `UnknownIdentifierName { domain: FirstFinderStagePortDomain, unrecognized_name: String }`, `UnknownWireCode { domain: FirstFinderStagePortDomain, wire_code: u8 }`, and `LifecycleActionDisallowedForPhaseFinality { phase: FirstFinderBootstrapPhase, finality_mode: FirstFinderStageFinalityMode, lifecycle_action: FirstFinderStageLifecycleAction }`.
//!   - Foreground ingest variants: `InvalidUpstreamPackageKey { byte_length: usize, max_bytes: usize }`, `NonUniversalPlaintextRoot { actual_form: MerkleRootForm }`, `PlaintextOutboardFormDisagreement { expected_codec: MerkleCodecKind, actual_form: MerkleOutboardForm }`, `InvalidUpstreamAttestationScheme { presence: UpstreamAttestationPresence, actual_scheme: Option<SignatureSchemeId> }`, `TarballByteLengthOutOfBounds { actual_bytes: u64, min_bytes: u64, max_bytes: u64 }`, and `ForegroundServeMustPrecedeBackgroundBootstrap`.
//!   - Deployment bootstrap identity, geometry, and key variants: `ReleaseSetDisallowsStatementForm { release_form: ReleaseCompatibilitySetFormDescriptor, statement_form: CompatibilityStatementFormDescriptor }`, `InvalidPayloadCipherIvForm { expected_bytes: usize, actual_form: SingleUseFormDescriptor }`, `GroupIndexListOutOfBounds { actual_count: usize, max_count: usize }`, `PieceGeometryGroupIndexDisagreement { geometry_encoding: PieceGeometryWireEncoding, group_index_encoding: PieceGeometryWireEncoding }`, `PieceGroupKeyCountDisagreement { expected_count: usize, actual_count: usize }`, and `PieceGroupKeyCounterLayoutDisagreement { expected_layout: CounterLayout, actual_layout: CounterLayout }`.
//!   - Deployment bootstrap root, transient-secret, and closure variants: `InvalidBootstrapMerkleRoot { expected_role: MerkleObjectRole, actual_form: MerkleRootForm }`, `BootstrapCommitmentSchemeDisagreement { ciphertext_scheme: CommitmentSchemeId, sidecar_scheme: CommitmentSchemeId }`, `InvalidTransientSecret { expected_kind: SecretMaterialKind, actual_form: SecretFormDescriptor }`, `TrapdoorIntermediatePolicyDisagreement { uses_lattice: bool, has_trapdoor_intermediate: bool }`, `DependencyClosureRootsDisagreement { origin: FirstFinderBootstrapOrigin, actual_count: usize, max_count: usize }`, and `NonUniversalDependencyClosureRoot { actual_form: MerkleRootForm }`.
//!   - Escrow KEM and sidecar variants: `NonAssetEscrowParameterSet { actual_scope: IdentityScope }`, `EscrowCredentialFormDisagreement { expected_form: CredentialForm, actual_form: CredentialForm }`, `NonMintReissueWitness { actual_origin: WitnessOrigin }`, `SidecarCollectionOutOfBounds { actual_count: usize, max_count: usize }`, `SidecarCollectionArityDisagreement { capsule_count: usize, encapsulated_key_count: usize, wrapped_key_count: usize, sidecar_entry_count: usize }`, `SidecarWrapSuiteDisagreement { expected_suite: SidecarWrapSuiteIdentifier, actual_suite: SidecarWrapSuiteIdentifier }`, `WrappedPieceGroupKeyCounterLayoutDisagreement { expected_layout: CounterLayout, actual_layout: CounterLayout }`, and `IncompatibleSidecarWrapSuite { credential_form: CredentialForm, wrap_suite: SidecarWrapSuiteIdentifier }`.
//!   - Self-grant delivery variants: `IncompatibleSelfGrantEnvelopeOrCoins`, `SelfGrantStatementRefusesMint { statement_form: DeliveryStatementFormDescriptor }`, `IncompatibleSelfGrantDelivery { expected_proof_form: DeliveryProofFormDescriptor, actual_proof_form: DeliveryProofFormDescriptor }`, and `NonGenesisSelfGrantInterval { actual_form: IntervalIndexFormDescriptor }`.
//!   - Registration and signed-intent variants: `NonEscrowHashCard { actual_form: DeploymentHashCardFormDescriptor }`, `DisallowedEscrowContentTerms { actual_form: ContentTermsFormDescriptor }`, `NonInitialAuthorityPqAnchor { actual_form: PqKeyCommitmentFormDescriptor }`, and `SignedIntentChainOrPrincipalDisagreement { expected_namespace: Caip2ChainNamespace, actual_namespace: Caip2ChainNamespace, expected_principal_form: PrincipalIdFormDescriptor, actual_principal_form: PrincipalIdFormDescriptor }`.
//!   - Seeding locator and candidate-peer variants: `SwarmLocatorCollectionOutOfBounds { expected_scope: SwarmLocatorScope, actual_count: usize, max_count: usize }`, `SwarmLocatorScopeOrSchemeDisagreement { expected_scope: SwarmLocatorScope, expected_scheme: CommitmentSchemeId, actual_form: SwarmLocatorForm }`, `SwarmLocatorFormDisagreement { expected_form: SwarmLocatorForm, actual_form: SwarmLocatorForm }`, `CandidatePeerCollectionOutOfBounds { actual_count: usize, max_count: usize }`, and `CandidatePeerSchemeDisagreement { expected_scheme: CommitmentSchemeId, actual_scheme: CommitmentSchemeId }`.
//!   - Cross-slot, output, and inner-validation variants: `CrossSlotGroupCountDisagreement { deployment_group_count: usize, sidecar_group_count: usize }`, `CrossSlotCounterLayoutDisagreement { deployment_layout: CounterLayout, sidecar_layout: CounterLayout }`, `CrossSlotCommitmentSchemeDisagreement { deployment_scheme: CommitmentSchemeId, locator_scheme: CommitmentSchemeId }`, `InvalidDeploymentIdCommitReceipt { expected_form: SingleUseFormDescriptor, actual_form: SingleUseFormDescriptor, commit_mode: SingleUseCommitMode }`, `RaceLoserCannotRetainIssuanceSecret`, `RaceLoserRequiresMaterialZeroization`, `CanonicalWinnerRequiresSeedingAndSelfGrant`, `CheckpointFencingTokenDisagreement { expected_token: FencingToken, envelope_token: FencingToken }`, `Declaration(Box<FirstFinderStageDeclarationError>)`, and `ErrorValidation(Box<FirstFinderStageErrorValidationError>)`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders for params and slot inputs: `FirstFinderValidatedPortParams`, `FirstFinderStagePortParamsConstructorParams`, `FirstFinderStagePortParams`, `ForegroundIngestInputConstructorParams`, `ForegroundIngestInput`, `DeploymentBootstrapInputConstructorParams`, `DeploymentBootstrapInput`, `DeploymentBootstrapInputParts`, `EscrowKemAndDeliveryInputConstructorParams`, `EscrowKemAndDeliveryInput`, `EscrowKemAndDeliveryInputParts`, `RegistrationAndSeedingInputConstructorParams`, `RegistrationAndSeedingInput`, and `RegistrationAndSeedingInputParts`.
//!   - Owned-object `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders for payloads and outputs: `FirstFinderDurableBootstrapInputConstructorParams`, `FirstFinderDurableBootstrapInput`, `FirstFinderDurableBootstrapInputParts`, `FirstFinderStageResumeByKeyInputParams`, `FirstFinderStageResumeByKeyInput`, `FirstFinderStagePortPayloadParams`, `FirstFinderStagePortPayload`, `FirstFinderStagePortPayloadParts`, `ForegroundCasServedOutputConstructorParams`, `ForegroundCasServedOutput`, `BootstrapCompletedOutputConstructorParams`, `BootstrapCompletedOutput`, `FirstFinderValidatedCheckpointRecordedOutputParams`, `BootstrapCheckpointRecordedOutputConstructorParams`, and `BootstrapCheckpointRecordedOutput`.
//!   - Zero enum builders on closed sums (`FirstFinderValidatedPhaseAction`, `FirstFinderStageFreshInput`, `FirstFinderStageInvocationEnvelope`, `FirstFinderStageOutput`) and zero `port_substitute`.
//!
//! Branches (canonical `Ord` and `ALL` ordering across owned closed-set identifiers, narrowed phase subsets, and ordered port value objects):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `ALL` across `FirstFinderStagePortDomain`, `FirstFinderStageLifecycleAction`, `FirstFinderStageInvocationKind`, `FirstFinderStageOutputKind`, and `FirstFinderCompensableBootstrapPhase`, plus `FirstFinderValidatedPhaseAction`, `FirstFinderValidatedPortParams`, `FirstFinderStagePortParams`, and `FirstFinderStageResumeByKeyInput`, are inspected across adjacent pairs and `BTreeSet` insertion.
//!   Decision: derived `Ord` ranks every parameterless closed set in strictly ascending `ALL` order (matching ascending `wire_code` `1_u8..=N_u8` on wire-coded identifiers and widened `FirstFinderBootstrapPhase` order on `FirstFinderCompensableBootstrapPhase`) and orders `FirstFinderValidatedPhaseAction`, `FirstFinderValidatedPortParams`, `FirstFinderStagePortParams`, and `FirstFinderStageResumeByKeyInput` deterministically by variant then fields in declared order.
//!   Dependency: `Ord::cmp`, each wire-coded identifier's `wire_code`, and `FirstFinderCompensableBootstrapPhase::into_phase`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically with strictly ascending `wire_code` values and deterministic sum/struct ordering.
//!
//! Branches (`name`, `try_from_name`, and `TryFrom<&str>` across owned closed identifiers):
//! - `BRANCH-IDENTIFIER-SPELLING`: Condition: any closed variant of an owned port identifier enum is queried via `name(self)`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct canonical lowercase snake-case `&'static str` spelling.
//!   Dependency: none.
//!   Outcome: returns the variant's distinct static spelling.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary `name` matches one spelling in the target identifier's `ALL` slice.
//!   Decision: total spelling comparison locates the unique identifier variant owning `name`.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches no spelling in the target identifier's `ALL` slice.
//!   Decision: spelling scan exhausts `ALL` without a match.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(FirstFinderStagePortValidationError::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//!
//! Branches (`wire_code`, `try_from_wire_code`, and `TryFrom<u8>` across owned closed identifiers):
//! - `BRANCH-IDENTIFIER-WIRE-CODE`: Condition: any closed variant of an owned port identifier enum is queried via `wire_code(self)`.
//!   Decision: exhaustive `match` maps each variant to its distinct nonzero `u8` wire code (`0_u8` reserved against zero-initialized memory).
//!   Dependency: none.
//!   Outcome: returns the variant's nonzero `u8` wire code.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE`: Condition: boundary `wire_code` equals the declared nonzero `u8` code of a variant in the target identifier's `ALL` slice.
//!   Decision: exhaustive `match` maps `wire_code` to its owning variant.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE`: Condition: boundary `wire_code` matches no variant in the target identifier's `ALL` slice (including `0_u8` and out-of-range codes).
//!   Decision: boundary wire-code check fails closed on unrecognized `u8` code.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Err(FirstFinderStagePortValidationError::UnknownWireCode { domain, wire_code })`.
//!
//! Branches (`FirstFinderStageLifecycleAction::admits_finality_mode` and `admits_idempotency_scope`):
//! - `BRANCH-LIFECYCLE-ACTION-EXECUTE`: Condition: `self` equals `FirstFinderStageLifecycleAction::Execute`.
//!   Decision: exhaustive `match` admits every `FirstFinderStageFinalityMode` (`Compensable`, `Terminal`, `Resumable`) and restricts execution keys to `ExecutionIdempotencyScopeKind::StageExecution` or `InnerFamilyCall`.
//!   Dependency: none.
//!   Outcome: returns `true` for all finality modes and for `StageExecution`/`InnerFamilyCall`, and `false` for `SagaFinalizer`/`SagaCompensation`.
//! - `BRANCH-LIFECYCLE-ACTION-FINALIZE-PROVISIONAL`: Condition: `self` equals `FirstFinderStageLifecycleAction::FinalizeProvisional`.
//!   Decision: exhaustive `match` admits provisional finalization solely on `FirstFinderStageFinalityMode::Compensable` phases and solely under `ExecutionIdempotencyScopeKind::SagaFinalizer`.
//!   Dependency: `FirstFinderStageFinalityMode::requires_finalizer_and_compensation`.
//!   Outcome: returns `true` exclusively for `Compensable` finality and `SagaFinalizer` scope, and `false` otherwise.
//! - `BRANCH-LIFECYCLE-ACTION-COMPENSATE-PROVISIONAL`: Condition: `self` equals `FirstFinderStageLifecycleAction::CompensateProvisional`.
//!   Decision: exhaustive `match` admits provisional compensation solely on `FirstFinderStageFinalityMode::Compensable` phases and solely under `ExecutionIdempotencyScopeKind::SagaCompensation`.
//!   Dependency: `FirstFinderStageFinalityMode::requires_finalizer_and_compensation`.
//!   Outcome: returns `true` exclusively for `Compensable` finality and `SagaCompensation` scope, and `false` otherwise.
//!
//! Branches (`FirstFinderCompensableBootstrapPhase::name` / `into_phase`, `FirstFinderStagePortParams::from_validated`, and `FirstFinderStagePortParams::try_new`):
//! - `BRANCH-COMPENSABLE-PHASE-WIDENING-AND-SPELLING`: Condition: any closed variant of `FirstFinderCompensableBootstrapPhase` (`ForegroundCasServe`, `RegistryDeploymentAllocation`, or `KemSetupAndEncryption`) is queried via `name(self)` or widened via `into_phase(self)`.
//!   Decision: exhaustive `match` maps each compensable phase infallibly onto its canonical `FirstFinderBootstrapPhase` variant and matching static snake-case spelling.
//!   Dependency: `FirstFinderBootstrapPhase::name`.
//!   Outcome: returns the exact widened `FirstFinderBootstrapPhase` (with `finality_mode() == FirstFinderStageFinalityMode::Compensable`) and matching canonical `&'static str` spelling.
//! - `BRANCH-PORT-PARAMS-FROM-VALIDATED`: Condition: `FirstFinderStagePortParams::from_validated` receives `FirstFinderValidatedPortParams` carrying `FirstFinderValidatedPhaseAction::Execute`, `FinalizeProvisional`, or `CompensateProvisional`.
//!   Decision: exhaustive `match` maps `Execute` directly to `(target_phase, Execute)` and widens `FinalizeProvisional`/`CompensateProvisional` via `FirstFinderCompensableBootstrapPhase::into_phase` with zero runtime checks, `unwrap`, `expect`, or `panic!`.
//!   Dependency: `FirstFinderCompensableBootstrapPhase::into_phase`.
//!   Outcome: infallibly returns `FirstFinderStagePortParams`.
//! - `BRANCH-PORT-PARAMS-DISALLOWED-FINALITY-ACTION`: Condition: `!params.lifecycle_action.admits_finality_mode(params.target_phase.finality_mode())` (such as `FinalizeProvisional` or `CompensateProvisional` targeting `EscrowRaceRegistration`, `PersistentSeedAndSelfGrant`, or `EscrowCustodyHandover`).
//!   Decision: finality-action check refuses provisional finalizer or compensation actions on `Terminal` and `Resumable` phases.
//!   Dependency: `FirstFinderBootstrapPhase::finality_mode` and `FirstFinderStageLifecycleAction::admits_finality_mode`.
//!   Outcome: returns `Err(FirstFinderStagePortValidationError::LifecycleActionDisallowedForPhaseFinality { phase, finality_mode, lifecycle_action })`.
//! - `BRANCH-PORT-PARAMS-VALID`: Condition: `params.lifecycle_action.admits_finality_mode(params.target_phase.finality_mode())` holds in `FirstFinderStagePortParams::try_new`.
//!   Decision: narrows the admitted `(target_phase, lifecycle_action)` pair into `FirstFinderValidatedPortParams` and delegates to `FirstFinderStagePortParams::from_validated`.
//!   Dependency: `FirstFinderBootstrapPhase::finality_mode`, `FirstFinderStageLifecycleAction::admits_finality_mode`, and `FirstFinderStagePortParams::from_validated`.
//!   Outcome: returns `Ok(FirstFinderStagePortParams)`.
//!
//! Branches (`ForegroundIngestInput::try_new`):
//! - `BRANCH-FOREGROUND-INGEST-INVALID-PACKAGE-KEY`: Condition: `params.upstream_package_key.trim().is_empty()` or `params.upstream_package_key.len() > MAX_UPSTREAM_PACKAGE_KEY_BYTES`.
//!   Decision: boundary package-key check refuses empty, whitespace-only, or oversized upstream alias keys (`FF-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(FirstFinderStagePortValidationError::InvalidUpstreamPackageKey { byte_length, max_bytes: MAX_UPSTREAM_PACKAGE_KEY_BYTES })`.
//! - `BRANCH-FOREGROUND-INGEST-NON-UNIVERSAL-PLAINTEXT-ROOT`: Condition: `params.plaintext_root.form()` is not `MerkleRootForm::PlaintextPublic { .. }`.
//!   Decision: plaintext-root check requires universal `CT-MERKLE-512-4K-V1` `asset_root` form (`FF-01`, `FF-02`).
//!   Dependency: `MerkleRootProduct::form`.
//!   Outcome: returns `Err(FirstFinderStagePortValidationError::NonUniversalPlaintextRoot { actual_form })`.
//! - `BRANCH-FOREGROUND-INGEST-OUTBOARD-FORM-MISMATCH`: Condition: `params.plaintext_outboard` is `Some(outboard)` whose form is not `MerkleOutboardForm::PlaintextPublic { codec_kind }` matching `params.plaintext_root.form().codec_kind()`.
//!   Decision: outboard-form check refuses non-plaintext or codec-mismatched pre-computed outboards.
//!   Dependency: `MerkleOutboardProduct::form` and `MerkleRootProduct::form`.
//!   Outcome: returns `Err(FirstFinderStagePortValidationError::PlaintextOutboardFormDisagreement { expected_codec, actual_form })`.
//! - `BRANCH-FOREGROUND-INGEST-INVALID-ATTESTATION-SCHEME`: Condition: `params.upstream_attestation` is `SignedSourceStatement(view)` with `view.attestation_scheme != SignatureSchemeId::EcdsaP256`.
//!   Decision: upstream attestation check restricts signed npm release attestations to `EcdsaP256` while admitting explicit `RecordedAbsence` (`FF-01`).
//!   Dependency: `HashCardUpstreamAttestationView::presence`.
//!   Outcome: returns `Err(FirstFinderStagePortValidationError::InvalidUpstreamAttestationScheme { presence, actual_scheme })`.
//! - `BRANCH-FOREGROUND-INGEST-TARBALL-BOUNDS-VIOLATION`: Condition: `params.tarball_byte_length < MIN_FIRST_FINDER_TARBALL_BYTES` or `params.tarball_byte_length > MAX_FIRST_FINDER_TARBALL_BYTES`.
//!   Decision: tarball-bound check refuses empty `0`-byte and oversized upstream tarballs (`FF-01`, `FF-02`).
//!   Dependency: none.
//!   Outcome: returns `Err(FirstFinderStagePortValidationError::TarballByteLengthOutOfBounds { actual_bytes, min_bytes: MIN_FIRST_FINDER_TARBALL_BYTES, max_bytes: MAX_FIRST_FINDER_TARBALL_BYTES })`.
//! - `BRANCH-FOREGROUND-INGEST-VALID`: Condition: all five foreground ingest invariants hold.
//!   Decision: admits validated fields into `ForegroundIngestInput`.
//!   Dependency: none.
//!   Outcome: returns `Ok(ForegroundIngestInput)`.
//!
//! Branches (`DeploymentBootstrapInput::try_new` and `into_parts`):
//! - `BRANCH-DEPLOYMENT-BOOTSTRAP-DISALLOWED-STATEMENT-FORM`: Condition: `!params.admitted_release_set.form_descriptor().admits_statement_form(params.compatibility_statement.form_descriptor())`.
//!   Decision: release-set check refuses compatibility statements disallowed by the release compatibility set form.
//!   Dependency: `ReleaseCompatibilitySetFormDescriptor::admits_statement_form`.
//!   Outcome: returns `Err(FirstFinderStagePortValidationError::ReleaseSetDisallowsStatementForm { release_form, statement_form })`.
//! - `BRANCH-DEPLOYMENT-BOOTSTRAP-INVALID-IV-FORM`: Condition: `params.payload_cipher_iv.form_descriptor()` does not match `SingleUseFormDescriptor::PublicUnscoped { material_kind: PublicSingleUseMaterialKind::PayloadCipherIv, declared_byte_length }` for `piece_geometry.form().counter_layout()` (`8` or `12` bytes).
//!   Decision: single-use IV check enforces `FF-04` and `CR-05` single-use random IV width matching the cipher counter layout.
//!   Dependency: `SingleUseWrapper::form_descriptor` and `PieceGeometryProduct::form`.
//!   Outcome: returns `Err(FirstFinderStagePortValidationError::InvalidPayloadCipherIvForm { expected_bytes, actual_form })`.
//! - `BRANCH-DEPLOYMENT-BOOTSTRAP-INVALID-GROUP-INDICES`: Condition: `params.group_indices` is empty, exceeds `MAX_RECOVERED_PIECE_GROUP_KEYS`, or contains an entry whose `wire_encoding()` differs from `params.piece_geometry.form().wire_encoding()`.
//!   Decision: group-index check bounds group count and enforces wire-encoding parity with piece geometry.
//!   Dependency: `GroupIndexProduct::form` and `PieceGeometryProduct::form`.
//!   Outcome: returns `Err(FirstFinderStagePortValidationError::GroupIndexListOutOfBounds { .. })` or `PieceGeometryGroupIndexDisagreement { .. }`.
//! - `BRANCH-DEPLOYMENT-BOOTSTRAP-INVALID-PIECE-GROUP-KEYS`: Condition: `NonEmptyRecoveredPieceGroupKeys::try_new` rejects `params.piece_group_keys`, `piece_group_keys.len() != group_indices.len()`, or any key's `counter_layout()` differs from `piece_geometry.form().counter_layout()`.
//!   Decision: piece-group key check enforces `1..=MAX_RECOVERED_PIECE_GROUP_KEYS`, one-to-one group arity, and counter-layout parity (`FF-04`, `CR-05`).
//!   Dependency: `NonEmptyRecoveredPieceGroupKeys::try_new` and `SingleUsePieceGroupKeyProduct::form_descriptor`.
//!   Outcome: returns `Err(FirstFinderStagePortValidationError::ErrorValidation(_))`, `PieceGroupKeyCountDisagreement { .. }`, or `PieceGroupKeyCounterLayoutDisagreement { .. }`.
//! - `BRANCH-DEPLOYMENT-BOOTSTRAP-INVALID-ROOTS-OR-SCHEME`: Condition: `ciphertext_root` lacks `MerkleObjectRole::Ciphertext`, `sidecar_root` lacks `MerkleObjectRole::Sidecar`, or their `CommitmentSchemeId` values disagree.
//!   Decision: Merkle root check enforces deployment ciphertext and sidecar role and scheme parity (`FF-04`).
//!   Dependency: `MerkleRootProduct::form`.
//!   Outcome: returns `Err(FirstFinderStagePortValidationError::InvalidBootstrapMerkleRoot { .. })` or `BootstrapCommitmentSchemeDisagreement { .. }`.
//! - `BRANCH-DEPLOYMENT-BOOTSTRAP-INVALID-TRANSIENT-SECRETS`: Condition: `entropy_draw` is not memory-only `EntropyDraw`, `cipher_state` is not memory-only `CipherState`, or `trapdoor_intermediate` presence or `TrapdoorSetupIntermediate` kind mismatches `compatibility_statement.form_descriptor().uses_lattice_algebra()`.
//!   Decision: transient-secret check confines `CR-05` entropy draws, cipher state, and lattice `[MP12]` `R_Z` intermediates strictly to `MemoryOnly` zeroize-on-drop `SecretWrapper`s.
//!   Dependency: `SecretWrapper::form_descriptor` and `CompatibilityStatementFormDescriptor::uses_lattice_algebra`.
//!   Outcome: returns `Err(FirstFinderStagePortValidationError::InvalidTransientSecret { .. })` or `TrapdoorIntermediatePolicyDisagreement { .. }`.
//! - `BRANCH-DEPLOYMENT-BOOTSTRAP-INVALID-DEPENDENCY-CLOSURE`: Condition: `origin == DirectOnMiss` with non-empty `dependency_closure_asset_roots`, `origin == ExplicitPublisherDependencyClosure` with empty or `> MAX_BOOTSTRAP_DEPENDENCY_CLOSURE_ASSETS` roots, or any closure root lacks `MerkleRootForm::PlaintextPublic { .. }`.
//!   Decision: dependency-closure check enforces `FF-09` closure bounds and universal plaintext-root form.
//!   Dependency: `MerkleRootProduct::form`.
//!   Outcome: returns `Err(FirstFinderStagePortValidationError::DependencyClosureRootsDisagreement { .. })` or `NonUniversalDependencyClosureRoot { .. }`.
//! - `BRANCH-DEPLOYMENT-BOOTSTRAP-VALID`: Condition: all deployment-bootstrap invariants hold and `DeploymentBootstrapInputForm::try_new` admits the derived form descriptor.
//!   Decision: admits move-only fields into `DeploymentBootstrapInput` and projects `into_parts` by move on consumption.
//!   Dependency: `DeploymentBootstrapInputForm::try_new`.
//!   Outcome: returns `Ok(DeploymentBootstrapInput)` and `DeploymentBootstrapInputParts` from `into_parts`.
//!
//! Branches (`EscrowKemAndDeliveryInput::try_new` and `into_parts`):
//! - `BRANCH-ESCROW-KEM-NON-ASSET-SCOPE`: Condition: `params.parameter_set.form_descriptor().identity_scope() != IdentityScope::Asset`.
//!   Decision: scope check enforces asset-scoped First Finder escrow parameter sets (`FF-04`, `FF-06`).
//!   Dependency: `ParameterSetProduct::form_descriptor`.
//!   Outcome: returns `Err(FirstFinderStagePortValidationError::NonAssetEscrowParameterSet { actual_scope })`.
//! - `BRANCH-ESCROW-KEM-CREDENTIAL-FORM-MISMATCH`: Condition: `issuance_secret`, `self_grant_credential`, `mint_reissue_witness`, or `self_grant_statement` disagrees with `parameter_set`'s `CredentialForm`.
//!   Decision: credential-form check requires uniform escrow credential form across parameter set, issuance secret, self-grant credential, mint witness, and delivery statement.
//!   Dependency: `IssuanceSecretProduct::form_descriptor`, `CredentialProduct::form_descriptor`, `ReissueWitnessProduct::form_descriptor`, and `DeliveryStatementProduct::form_descriptor`.
//!   Outcome: returns `Err(FirstFinderStagePortValidationError::EscrowCredentialFormDisagreement { expected_form, actual_form })`.
//! - `BRANCH-ESCROW-KEM-NON-MINT-WITNESS`: Condition: `params.mint_reissue_witness.form_descriptor().witness_origin() != WitnessOrigin::MintIssuance`.
//!   Decision: witness-origin check refuses transfer witnesses on `FF-07` First Finder self-grant mint.
//!   Dependency: `ReissueWitnessProduct::form_descriptor`.
//!   Outcome: returns `Err(FirstFinderStagePortValidationError::NonMintReissueWitness { actual_origin })`.
//! - `BRANCH-ESCROW-KEM-INVALID-SIDECAR-COLLECTIONS`: Condition: `NonEmptyRecoveredEncapsulatedKeys::try_new` fails, any of `capsules`/`wrapped_piece_group_keys`/`sidecar_entries` is empty or exceeds `MAX_BOOTSTRAP_SIDECAR_ENTRIES`, their lengths differ, any item disagrees on `credential_form`/`wrap_suite`/`counter_layout`, or `wrap_suite` refuses `credential_form`.
//!   Decision: sidecar-collection check enforces `1..=MAX_BOOTSTRAP_SIDECAR_ENTRIES`, equal per-group arity, uniform forms, and wrap-suite compatibility (`FF-04`, `CR-05`).
//!   Dependency: `NonEmptyRecoveredEncapsulatedKeys::try_new` and `SidecarWrapSuiteIdentifier::admits_credential_form`.
//!   Outcome: returns `Err(FirstFinderStagePortValidationError::ErrorValidation(_))`, `SidecarCollectionOutOfBounds { .. }`, `SidecarCollectionArityDisagreement { .. }`, `EscrowCredentialFormDisagreement { .. }`, `SidecarWrapSuiteDisagreement { .. }`, `WrappedPieceGroupKeyCounterLayoutDisagreement { .. }`, or `IncompatibleSidecarWrapSuite { .. }`.
//! - `BRANCH-ESCROW-KEM-INCOMPATIBLE-SELF-GRANT-DELIVERY`: Condition: `finder_envelope_public_key`, `self_grant_envelope`, or `self_grant_wrap_coins` mismatches `self_grant_statement` or `WrapCoinsFormDescriptor::from_envelope_form`, `self_grant_statement` refuses `DeliveryPurpose::Mint`, or `self_grant_proof` mismatches `self_grant_statement.form_descriptor().expected_proof_form()`.
//!   Decision: self-grant delivery check enforces consistent `FF-07` mint statement, proof, recipient key, envelope, and single-use wrap-coins forms.
//!   Dependency: `DeliveryStatementFormDescriptor::admits_purpose`, `expected_proof_form`, and `WrapCoinsFormDescriptor::from_envelope_form`.
//!   Outcome: returns `Err(FirstFinderStagePortValidationError::IncompatibleSelfGrantEnvelopeOrCoins)`, `SelfGrantStatementRefusesMint { .. }`, or `IncompatibleSelfGrantDelivery { .. }`.
//! - `BRANCH-ESCROW-KEM-NON-GENESIS-INTERVAL`: Condition: `params.self_grant_interval.form_descriptor() != IntervalIndexFormDescriptor::GenesisZero`.
//!   Decision: interval check restricts initial `FF-07` First Finder self-grant mint to genesis interval `0`.
//!   Dependency: `IntervalIndex::form_descriptor`.
//!   Outcome: returns `Err(FirstFinderStagePortValidationError::NonGenesisSelfGrantInterval { actual_form })`.
//! - `BRANCH-ESCROW-KEM-VALID`: Condition: all escrow KEM and self-grant invariants hold and `EscrowKemAndDeliveryInputForm::try_new` admits the derived form descriptor.
//!   Decision: admits move-only fields into `EscrowKemAndDeliveryInput` and projects `into_parts` by move on consumption.
//!   Dependency: `EscrowKemAndDeliveryInputForm::try_new`.
//!   Outcome: returns `Ok(EscrowKemAndDeliveryInput)` and `EscrowKemAndDeliveryInputParts` from `into_parts`.
//!
//! Branches (`RegistrationAndSeedingInput::try_new` and `into_parts`):
//! - `BRANCH-REGISTRATION-SEEDING-INVALID-ESCROW-CARD-OR-TERMS`: Condition: `hash_card.form_descriptor() != DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic` or `content_terms.form_descriptor() != ContentTermsFormDescriptor::RightsHolder`.
//!   Decision: escrow-card and terms check restricts First Finder deployments to public escrow hash cards and rights-holder content terms (`FF-05`, `FF-07`).
//!   Dependency: `DeploymentHashCardProduct::form_descriptor` and `ContentTermsProduct::form_descriptor`.
//!   Outcome: returns `Err(FirstFinderStagePortValidationError::NonEscrowHashCard { .. })` or `DisallowedEscrowContentTerms { .. }`.
//! - `BRANCH-REGISTRATION-SEEDING-NON-INITIAL-PQ-ANCHOR`: Condition: `params.authority_pq_anchor.form_descriptor() != PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor`.
//!   Decision: post-quantum anchor check enforces initial `ML-DSA-87` Day-1 authority anchoring.
//!   Dependency: `PqKeyCommitment::form_descriptor`.
//!   Outcome: returns `Err(FirstFinderStagePortValidationError::NonInitialAuthorityPqAnchor { actual_form })`.
//! - `BRANCH-REGISTRATION-SEEDING-INVALID-SIGNED-INTENTS`: Condition: `NonEmptyRecoveredSignedIntents::try_new` rejects `params.signed_intents`, or any intent's `caip2_namespace()` differs from `params.caip2_chain_id.namespace()` or its `principal_form()` differs from `params.finder_principal.form_descriptor()`.
//!   Decision: signed-intent check bounds intents to `1..=MAX_RECOVERED_SIGNED_INTENTS` and enforces `CAIP-2` namespace and principal-width parity (`FF-05`, `FF-07`).
//!   Dependency: `NonEmptyRecoveredSignedIntents::try_new`, `SignedIntentProduct::form_descriptor`, `Caip2ChainId::namespace`, and `PrincipalId::form_descriptor`.
//!   Outcome: returns `Err(FirstFinderStagePortValidationError::ErrorValidation(_))` or `SignedIntentChainOrPrincipalDisagreement { .. }`.
//! - `BRANCH-REGISTRATION-SEEDING-INVALID-LOCATORS-OR-PEERS`: Condition: `ciphertext_locators` or `sidecar_locators` is empty or exceeds `MAX_BOOTSTRAP_SWARM_LOCATORS`, carries wrong `SwarmLocatorScope`, disagrees on `CommitmentSchemeId`, contains mixed `SwarmLocatorForm` entries within either locator list, or `initial_candidate_peers` exceeds `MAX_BOOTSTRAP_SWARM_LOCATORS` or disagrees on `CommitmentSchemeId`.
//!   Decision: locator and peer check enforces bounded scope-, form-, and scheme-aligned persistent seeding inputs (`FF-07`, `FF-08`).
//!   Dependency: `SwarmLocatorProduct::form` and `CandidatePeerProduct::form`.
//!   Outcome: returns `Err(FirstFinderStagePortValidationError::SwarmLocatorCollectionOutOfBounds { .. })`, `SwarmLocatorScopeOrSchemeDisagreement { .. }`, `SwarmLocatorFormDisagreement { .. }`, `CandidatePeerCollectionOutOfBounds { .. }`, or `CandidatePeerSchemeDisagreement { .. }`.
//! - `BRANCH-REGISTRATION-SEEDING-NON-STAGE-EXECUTION-SCOPE`: Condition: all preceding registration and seeding invariants hold while `params.idempotency_scope != ExecutionIdempotencyScopeKind::StageExecution`, causing `RegistrationAndSeedingInputForm::try_new` to refuse with `FirstFinderStageDeclarationError::NonStageExecutionIdempotencyScope`.
//!   Decision: durable stage-execution scope check refuses non-`StageExecution` idempotency scopes ahead of durable job registration (`FF-03`).
//!   Dependency: `RegistrationAndSeedingInputForm::try_new`.
//!   Outcome: returns `Err(FirstFinderStagePortValidationError::Declaration(Box::new(FirstFinderStageDeclarationError::NonStageExecutionIdempotencyScope { actual_scope })))`.
//! - `BRANCH-REGISTRATION-SEEDING-VALID`: Condition: all registration and seeding invariants hold (including `params.idempotency_scope == ExecutionIdempotencyScopeKind::StageExecution`) and `RegistrationAndSeedingInputForm::try_new` admits the derived form descriptor.
//!   Decision: admits move-only fields into `RegistrationAndSeedingInput` and projects `into_parts` by move on consumption.
//!   Dependency: `RegistrationAndSeedingInputForm::try_new`.
//!   Outcome: returns `Ok(RegistrationAndSeedingInput)` and `RegistrationAndSeedingInputParts` from `into_parts`.
//!
//! Branches (`FirstFinderDurableBootstrapInput::try_new`, `into_parts`, and `into_unconsumed_inputs`):
//! - `BRANCH-DURABLE-BOOTSTRAP-CROSS-SLOT-DISAGREEMENT`: Condition: `deployment_bootstrap` group count differs from `escrow_kem_and_delivery` sidecar count, `deployment_bootstrap` counter layout differs from `escrow_kem_and_delivery` wrapped-key counter layout, or `deployment_bootstrap.ciphertext_root()` `CommitmentSchemeId` differs from `registration_and_seeding.ciphertext_locators()`.
//!   Decision: cross-slot check rejects misaligned group arity, cipher layout, or commitment scheme ahead of stage execution.
//!   Dependency: slot read-only accessors across `DeploymentBootstrapInput`, `EscrowKemAndDeliveryInput`, and `RegistrationAndSeedingInput`.
//!   Outcome: returns `Err(FirstFinderStagePortValidationError::CrossSlotGroupCountDisagreement { .. })`, `CrossSlotCounterLayoutDisagreement { .. }`, or `CrossSlotCommitmentSchemeDisagreement { .. }`.
//! - `BRANCH-DURABLE-BOOTSTRAP-VALID`: Condition: all cross-slot group-count, counter-layout, and commitment-scheme checks pass.
//!   Decision: admits all four validated slot inputs into `FirstFinderDurableBootstrapInput` and projects `into_parts` by move on consumption.
//!   Dependency: none.
//!   Outcome: returns `Ok(FirstFinderDurableBootstrapInput)` and `FirstFinderDurableBootstrapInputParts` from `into_parts`.
//! - `BRANCH-DURABLE-BOOTSTRAP-RECOVER-UNCONSUMED-INPUTS`: Condition: caller invokes `into_unconsumed_inputs(self)` on a `ValueRefusal` or `PreEffectFailure` prior to durable store custody.
//!   Decision: moves all eight single-use inputs into `DeploymentIdAllocationUnconsumedInputs` via infallible `into_bounded` widenings and delegates to `FirstFinderStageUnconsumedInputs::from_validated` with zero runtime validation failure path.
//!   Dependency: `NonEmptyRecoveredPieceGroupKeys::into_bounded`, `NonEmptyRecoveredEncapsulatedKeys::into_bounded`, `NonEmptyRecoveredSignedIntents::into_bounded`, and `FirstFinderStageUnconsumedInputs::from_validated`.
//!   Outcome: returns `FirstFinderStageUnconsumedInputs` carrying all eight move-only single-use inputs unchanged by move.
//!
//! Branches (`FirstFinderStageResumeByKeyInput::from_validated`, `FirstFinderStageInvocationEnvelope::kind`, and `FirstFinderStagePortPayload::from_validated`):
//! - `BRANCH-RESUME-BY-KEY-VALID`: Condition: `FirstFinderStageResumeByKeyInput::from_validated` receives any typed `FirstFinderStageResumeByKeyInputParams` combination of `Option<FencingToken>`, `Option<InputFingerprint>`, and `Option<FirstFinderCheckpointKind>`.
//!   Decision: infallibly constructs validated resume-by-key metadata for caller retry or `reconcile` lapsed-lease recovery with zero runtime checks (`FF-03`, `FF-07`).
//!   Dependency: none.
//!   Outcome: returns `FirstFinderStageResumeByKeyInput`.
//! - `BRANCH-PORT-PAYLOAD-FRESH`: Condition: `params.envelope` is `FirstFinderStageInvocationEnvelope::Fresh(_)` in `FirstFinderStagePortPayload::from_validated`.
//!   Decision: infallibly pairs `idempotency_key` with the fresh invocation envelope with zero runtime checks and projects `FirstFinderStageInvocationKind::Fresh`.
//!   Dependency: `FirstFinderStageInvocationEnvelope::kind`.
//!   Outcome: returns `FirstFinderStagePortPayload` reporting `invocation_kind() == FirstFinderStageInvocationKind::Fresh`.
//! - `BRANCH-PORT-PAYLOAD-RESUME-BY-KEY`: Condition: `params.envelope` is `FirstFinderStageInvocationEnvelope::ResumeByKey(_)` in `FirstFinderStagePortPayload::from_validated`.
//!   Decision: infallibly pairs `idempotency_key` with the key-only resume envelope with zero runtime checks and projects `FirstFinderStageInvocationKind::ResumeByKey`.
//!   Dependency: `FirstFinderStageInvocationEnvelope::kind`.
//!   Outcome: returns `FirstFinderStagePortPayload` reporting `invocation_kind() == FirstFinderStageInvocationKind::ResumeByKey`.
//!
//! Branches (`ForegroundCasServedOutput::try_new` and `output_form`):
//! - `BRANCH-OUTPUT-FOREGROUND-CAS-INVALID`: Condition: `upstream_package_key` is empty, whitespace-only, or `> MAX_UPSTREAM_PACKAGE_KEY_BYTES`, `plaintext_root` lacks `MerkleRootForm::PlaintextPublic { .. }`, `committed_tarball_bytes` lies outside `MIN_FIRST_FINDER_TARBALL_BYTES..=MAX_FIRST_FINDER_TARBALL_BYTES`, or `!served_before_background_bootstrap`.
//!   Decision: foreground output check enforces `FF-01` and `FF-02` verified CAS commit and serving prior to background bootstrap completion.
//!   Dependency: `MerkleRootProduct::form`.
//!   Outcome: returns `Err(FirstFinderStagePortValidationError::InvalidUpstreamPackageKey { .. })`, `NonUniversalPlaintextRoot { .. }`, `TarballByteLengthOutOfBounds { .. }`, or `ForegroundServeMustPrecedeBackgroundBootstrap`.
//! - `BRANCH-OUTPUT-FOREGROUND-CAS-VALID`: Condition: all foreground CAS serve output invariants hold.
//!   Decision: admits validated fields and projects `FirstFinderStageOutputForm::ForegroundCasServed`.
//!   Dependency: `MerkleRootProduct::form`.
//!   Outcome: returns `Ok(ForegroundCasServedOutput)` whose `output_form()` yields `FirstFinderStageOutputForm::ForegroundCasServed { plaintext_root_form, upstream_attestation_presence }`.
//!
//! Branches (`BootstrapCompletedOutput::try_new` and `output_form`):
//! - `BRANCH-OUTPUT-BOOTSTRAP-COMPLETED-INVALID-COMMIT-OR-LOCATORS`: Condition: `deployment_id_commit_receipt` disagrees with `deployment_id.form_descriptor().single_use_form_descriptor()` or carries `SingleUseCommitMode::HolderAssistedGrantEmission`, `hash_card` lacks `FirstFinderEscrowPublic`, `ciphertext_root`/`sidecar_root` lack matching roles or `CommitmentSchemeId`, `ciphertext_locators`/`sidecar_locators` violate `1..=MAX_BOOTSTRAP_SWARM_LOCATORS`, scope/scheme parity, or uniform `SwarmLocatorForm` within either locator list, or `self_grant_interval` lacks `GenesisZero`.
//!   Decision: completion output check enforces committed `FF-04` `deployment_id`, escrow hash card, matching roots and uniform locators, and genesis self-grant interval (`FF-04`, `FF-05`, `FF-07`, `FF-08`).
//!   Dependency: `DeploymentIdFormDescriptor::single_use_form_descriptor`, `DeploymentHashCardProduct::form_descriptor`, `MerkleRootProduct::form`, `SwarmLocatorProduct::form`, and `IntervalIndex::form_descriptor`.
//!   Outcome: returns `Err(FirstFinderStagePortValidationError::InvalidDeploymentIdCommitReceipt { .. })`, `NonEscrowHashCard { .. }`, `InvalidBootstrapMerkleRoot { .. }`, `BootstrapCommitmentSchemeDisagreement { .. }`, `SwarmLocatorCollectionOutOfBounds { .. }`, `SwarmLocatorScopeOrSchemeDisagreement { .. }`, `SwarmLocatorFormDisagreement { .. }`, or `NonGenesisSelfGrantInterval { .. }`.
//! - `BRANCH-OUTPUT-BOOTSTRAP-COMPLETED-INVALID-RACE-OR-HANDOVER`: Condition: `race_disposition == RaceLoserZeroizedAndResolved` paired with `handover_state == RetainedAwaitingClaim`, `loser_material_zeroized != race_disposition.requires_loser_material_zeroization()`, or `race_disposition == CanonicalWinner` with `!persistent_seeding_active || !self_grant_settled`.
//!   Decision: race and custody check forbids loser issuance-secret retention, requires full loser zeroization on race loss (`FF-05`), enforces custodian retention/handover semantics (`FF-06`), and requires persistent seeding and self-grant completion on the canonical winner (`FF-07`, `FF-08`).
//!   Dependency: `FirstFinderEscrowRaceDisposition::requires_loser_material_zeroization`.
//!   Outcome: returns `Err(FirstFinderStagePortValidationError::RaceLoserCannotRetainIssuanceSecret)`, `RaceLoserRequiresMaterialZeroization`, or `CanonicalWinnerRequiresSeedingAndSelfGrant`.
//! - `BRANCH-OUTPUT-BOOTSTRAP-COMPLETED-VALID-WINNER`: Condition: all structural invariants hold with `race_disposition == CanonicalWinner`, `persistent_seeding_active == true`, `self_grant_settled == true`, and `loser_material_zeroized == false`.
//!   Decision: admits canonical winner completion output and projects `FirstFinderStageOutputForm::BootstrapCompleted`.
//!   Dependency: product form accessors.
//!   Outcome: returns `Ok(BootstrapCompletedOutput)` retaining runtime `CanonicalWinner` and `handover_state` (`RetainedAwaitingClaim` or `HandoverAcknowledgedErased`).
//! - `BRANCH-OUTPUT-BOOTSTRAP-COMPLETED-VALID-LOSER`: Condition: all structural invariants hold with `race_disposition == RaceLoserZeroizedAndResolved`, `handover_state == HandoverAcknowledgedErased`, and `loser_material_zeroized == true`.
//!   Decision: admits zeroized race-loser resolution output pointing to the canonical winner deployment and projects `FirstFinderStageOutputForm::BootstrapCompleted`.
//!   Dependency: product form accessors.
//!   Outcome: returns `Ok(BootstrapCompletedOutput)` retaining runtime `RaceLoserZeroizedAndResolved`, `HandoverAcknowledgedErased`, and `loser_material_zeroized == true`.
//!
//! Branches (`BootstrapCheckpointRecordedOutput::from_validated` / `try_new`, `FirstFinderStageOutput::kind`, and `output_form`):
//! - `BRANCH-OUTPUT-CHECKPOINT-FENCING-MISMATCH`: Condition: `params.settlement_envelope.fencing_token() != params.fencing_token` in `BootstrapCheckpointRecordedOutput::try_new`.
//!   Decision: lease-fencing check refuses checkpoint outputs whose envelope token disagrees with the authoritative lease grant (`FF-03`).
//!   Dependency: `SettlementOutcomeEnvelope::fencing_token`.
//!   Outcome: returns `Err(FirstFinderStagePortValidationError::CheckpointFencingTokenDisagreement { expected_token, envelope_token })`.
//! - `BRANCH-OUTPUT-CHECKPOINT-VALID`: Condition: `BootstrapCheckpointRecordedOutput::from_validated` receives `FirstFinderValidatedCheckpointRecordedOutputParams`, or `BootstrapCheckpointRecordedOutput::try_new` observes `params.settlement_envelope.fencing_token() == params.fencing_token` and delegates to `from_validated`.
//!   Decision: admits lease-fenced checkpoint output (taking `fencing_token` directly from `settlement_envelope.fencing_token()` in `from_validated` with zero runtime checks) and projects `FirstFinderStageOutputForm::BootstrapCheckpointRecorded` and matching `FirstFinderStageOutputKind`.
//!   Dependency: `SettlementOutcomeEnvelope::fencing_token`, `SettlementOutcomeEnvelope::record_version`, `ExecutionStageIdempotencyKey::execution_scope_kind`, and `BootstrapCheckpointRecordedOutput::from_validated`.
//!   Outcome: `from_validated` infallibly returns `BootstrapCheckpointRecordedOutput`, `try_new` returns `Ok(BootstrapCheckpointRecordedOutput)`, and `FirstFinderStageOutput::kind` / `output_form` project matching values across all three `FirstFinderStageOutput` arms.
//!
//! Branches (`IFirstFinderStagePort` dynamic dispatchability and async `Send`-future contract):
//! - `BRANCH-PORT-DYN-OBJECT-SAFETY`: Condition: `&dyn IFirstFinderStagePort` and `Box<dyn IFirstFinderStagePort>` are constructed over any `Send + Sync` implementer and invoked with `FirstFinderStagePortParams` and `FirstFinderStagePortPayload` across async worker threads.
//!   Decision: `IFirstFinderStagePort: Send + Sync` exposes `invoke<'a>(&'a self, params: FirstFinderStagePortParams, payload: FirstFinderStagePortPayload) -> FirstFinderStageCallFuture<'a>` with zero `Sized` bound, zero associated items, zero generic methods, and zero concrete or adapter type leakage.
//!   Dependency: `IFirstFinderStagePort::invoke`.
//!   Outcome: dynamically dispatched `Send` future resolves directly to `Ok(FirstFinderStageOutput)` or `Err(FirstFinderStageError)` with zero per-function return wrapper.
//!
//! Branches (secret-free form-descriptor-only `Debug` and `Display` on secret- and single-use-bearing port inputs and payloads):
//! - `BRANCH-PORT-SECRET-BEARING-DEBUG-DISPLAY-SECRET-FREE`: Condition: `DeploymentBootstrapInput`, `EscrowKemAndDeliveryInput`, `RegistrationAndSeedingInput`, `FirstFinderDurableBootstrapInput`, `FirstFinderStageFreshInput`, `FirstFinderStageInvocationEnvelope`, `FirstFinderStagePortPayload`, or any of their `*ConstructorParams`, `*Params`, or `*Parts` structs is formatted via `std::fmt::Debug` or `std::fmt::Display`.
//!   Decision: formats solely form descriptors, closed identifier spellings, and counts without reading, encoding, or emitting any raw secret bytes (`CR-05`).
//!   Dependency: contained product `form_descriptor` / `form` accessors and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a deterministic secret-free diagnostic string and returns `std::fmt::Result`.
//!
//! Branches (`FirstFinderStagePortValidationError::fmt` for `std::fmt::Display` and `std::error::Error::source`):
//! - `BRANCH-PORT-VALIDATION-ERROR-DISPLAY-SECRET-FREE`: Condition: any `FirstFinderStagePortValidationError` variant is formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` renders a deterministic diagnostic message solely from closed identifier canonical spellings (`name()`), form descriptors, bounds, and delegated inner validation display strings with zero raw secret bytes.
//!   Dependency: closed identifier `name()` accessors and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.
//! - `BRANCH-PORT-VALIDATION-ERROR-SOURCE-DELEGATED`: Condition: `std::error::Error::source` is called on `FirstFinderStagePortValidationError::Declaration(inner)` or `FirstFinderStagePortValidationError::ErrorValidation(inner)`.
//!   Decision: exhaustive `match` returns `Some(inner.as_ref())` preserving inner validation error causality intact.
//!   Dependency: none.
//!   Outcome: returns `Some(inner)` referencing the boxed inner validation error.
//! - `BRANCH-PORT-VALIDATION-ERROR-SOURCE-NONE`: Condition: `std::error::Error::source` is called on any `FirstFinderStagePortValidationError` variant originating directly in `port`.
//!   Decision: exhaustive `match` returns `None` for all direct port validation variants.
//!   Dependency: none.
//!   Outcome: returns `None`.

mod error_fmt;
mod fmt_secret_free;
mod identifiers;
mod inputs_durable_and_payload;
mod inputs_escrow_and_registration;
mod inputs_foreground_and_bootstrap;
mod inputs_registration;
mod interface;
mod interface_error;
mod interface_identifiers;
mod interface_inputs;
mod interface_outputs_and_port;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_escrow;
#[cfg(any(test, feature = "test-support"))]
mod mock_inputs;
#[cfg(any(test, feature = "test-support"))]
mod mock_outputs;
#[cfg(any(test, feature = "test-support"))]
mod mock_registration_and_durable;
mod outputs;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_durable_payload_and_outputs;
#[cfg(test)]
mod test_inputs_escrow_and_registration;
#[cfg(test)]
mod test_inputs_foreground_and_bootstrap;
#[cfg(test)]
mod test_inputs_registration;
#[cfg(test)]
mod test_outputs;
#[cfg(test)]
mod test_port_and_diagnostics;
#[cfg(test)]
mod test_secret_free_diagnostics;

pub use self::interface::{
    BootstrapCheckpointRecordedOutput, BootstrapCheckpointRecordedOutputConstructorParams,
    BootstrapCheckpointRecordedOutputReturn, BootstrapCompletedOutput,
    BootstrapCompletedOutputConstructorParams, BootstrapCompletedOutputReturn,
    DeploymentBootstrapInput, DeploymentBootstrapInputConstructorParams,
    DeploymentBootstrapInputParts, DeploymentBootstrapInputReturn, EscrowKemAndDeliveryInput,
    EscrowKemAndDeliveryInputConstructorParams, EscrowKemAndDeliveryInputParts,
    EscrowKemAndDeliveryInputReturn, FirstFinderCompensableBootstrapPhase,
    FirstFinderDurableBootstrapInput, FirstFinderDurableBootstrapInputConstructorParams,
    FirstFinderDurableBootstrapInputParts, FirstFinderDurableBootstrapInputReturn,
    FirstFinderStageCallFuture, FirstFinderStageFreshInput, FirstFinderStageInvocationEnvelope,
    FirstFinderStageInvocationKind, FirstFinderStageInvocationKindAdmissionReturn,
    FirstFinderStageLifecycleAction, FirstFinderStageLifecycleActionAdmissionReturn,
    FirstFinderStageOutput, FirstFinderStageOutputKind, FirstFinderStageOutputKindAdmissionReturn,
    FirstFinderStagePortDomain, FirstFinderStagePortDomainAdmissionReturn,
    FirstFinderStagePortParams, FirstFinderStagePortParamsConstructorParams,
    FirstFinderStagePortParamsReturn, FirstFinderStagePortPayload,
    FirstFinderStagePortPayloadParams, FirstFinderStagePortPayloadParts,
    FirstFinderStagePortReturn, FirstFinderStagePortValidationError,
    FirstFinderStageResumeByKeyInput, FirstFinderStageResumeByKeyInputParams,
    FirstFinderValidatedCheckpointRecordedOutputParams, FirstFinderValidatedPhaseAction,
    FirstFinderValidatedPortParams, ForegroundCasServedOutput,
    ForegroundCasServedOutputConstructorParams, ForegroundCasServedOutputReturn,
    ForegroundIngestInput, ForegroundIngestInputConstructorParams, ForegroundIngestInputReturn,
    IFirstFinderStagePort, MAX_BOOTSTRAP_DEPENDENCY_CLOSURE_ASSETS, MAX_BOOTSTRAP_SIDECAR_ENTRIES,
    MAX_BOOTSTRAP_SWARM_LOCATORS, MAX_UPSTREAM_PACKAGE_KEY_BYTES,
    MIN_BOOTSTRAP_DEPENDENCY_CLOSURE_ASSETS, RegistrationAndSeedingInput,
    RegistrationAndSeedingInputConstructorParams, RegistrationAndSeedingInputParts,
    RegistrationAndSeedingInputReturn,
};

#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    BootstrapCheckpointRecordedOutputConstructorParamsOverrides,
    BootstrapCheckpointRecordedOutputOverrides, BootstrapCompletedOutputConstructorParamsOverrides,
    BootstrapCompletedOutputOverrides, DeploymentBootstrapInputConstructorParamsOverrides,
    DeploymentBootstrapInputOverrides, DeploymentBootstrapInputPartsOverrides,
    EscrowKemAndDeliveryInputConstructorParamsOverrides, EscrowKemAndDeliveryInputOverrides,
    EscrowKemAndDeliveryInputPartsOverrides,
    FirstFinderDurableBootstrapInputConstructorParamsOverrides,
    FirstFinderDurableBootstrapInputOverrides, FirstFinderDurableBootstrapInputPartsOverrides,
    FirstFinderStagePortParamsConstructorParamsOverrides, FirstFinderStagePortParamsOverrides,
    FirstFinderStagePortPayloadOverrides, FirstFinderStagePortPayloadParamsOverrides,
    FirstFinderStagePortPayloadPartsOverrides, FirstFinderStageResumeByKeyInputOverrides,
    FirstFinderStageResumeByKeyInputParamsOverrides,
    FirstFinderValidatedCheckpointRecordedOutputParamsOverrides,
    FirstFinderValidatedPortParamsOverrides, ForegroundCasServedOutputConstructorParamsOverrides,
    ForegroundCasServedOutputOverrides, ForegroundIngestInputConstructorParamsOverrides,
    ForegroundIngestInputOverrides, RegistrationAndSeedingInputConstructorParamsOverrides,
    RegistrationAndSeedingInputOverrides, RegistrationAndSeedingInputPartsOverrides,
    build_bootstrap_checkpoint_recorded_output,
    build_bootstrap_checkpoint_recorded_output_constructor_params,
    build_bootstrap_completed_output, build_bootstrap_completed_output_constructor_params,
    build_deployment_bootstrap_input, build_deployment_bootstrap_input_constructor_params,
    build_deployment_bootstrap_input_parts, build_escrow_kem_and_delivery_input,
    build_escrow_kem_and_delivery_input_constructor_params,
    build_escrow_kem_and_delivery_input_parts, build_first_finder_durable_bootstrap_input,
    build_first_finder_durable_bootstrap_input_constructor_params,
    build_first_finder_durable_bootstrap_input_parts, build_first_finder_stage_port_params,
    build_first_finder_stage_port_params_constructor_params, build_first_finder_stage_port_payload,
    build_first_finder_stage_port_payload_params, build_first_finder_stage_port_payload_parts,
    build_first_finder_stage_resume_by_key_input,
    build_first_finder_stage_resume_by_key_input_params,
    build_first_finder_validated_checkpoint_recorded_output_params,
    build_first_finder_validated_port_params, build_foreground_cas_served_output,
    build_foreground_cas_served_output_constructor_params, build_foreground_ingest_input,
    build_foreground_ingest_input_constructor_params, build_registration_and_seeding_input,
    build_registration_and_seeding_input_constructor_params,
    build_registration_and_seeding_input_parts,
};
