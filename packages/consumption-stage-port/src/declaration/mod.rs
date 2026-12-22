//! Closed `ConsumptionStageIdentifier` member identifier (`read_path`), pre-decapsulation and piece acquisition receipt forms (`EC-01`, `EC-02`), `AttemptContext`, 2-of-3 quorum and `HARD`-tier zeroization forms, and non-irreversible static member declarations (zero `reconcile`, zero `port_substitute`) over [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::swarm_locators`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::envelope_and_pop_forms`], and [`protocol_products::compatibility_suite`].
//!
//! This root folder of the separated cohesive non-irreversible read-path `consumption-stage-port` family package owns the closed member identifier, pre-decapsulation and verified-streaming acquisition form descriptors, per-attempt 2-of-3 quorum authorization context and policy primitives, bounded `PENDING_SETTLEMENT` exponential-backoff settings, `HARD`-tier memory-only zeroization policy, fresh-only family input/output/payload carriers, and static member declaration consumed across `consumption-stage-port/{error,port,acceptance,call}`, `concrete-consumption-stage`, `plan-orchestrator`, and driving composition roots, with zero process-boundary dependencies, zero `reconcile`, zero `port_substitute`, zero `ResumeByKey` envelope, zero wire-frame encoding ownership (delegating every product encoding and receipt decoder to `protocol-products`), and zero leaked concrete, adapter, algebraic, or vendor types.
//!
//! Requirements:
//! - `EC-01`
//! - `EC-02`
//! - `EC-03`
//! - `EC-04`
//! - `EC-05`
//! - `EC-06`
//! - `EC-07`
//! - `EC-08`
//! - `CR-01`
//! - `CR-04`
//! - `CR-07`
//! - `CR-08`
//! - `XA-06`
//! - `XA-10`
//!
//! Architectural surface and owned types (with zero shared variant prefix or suffix across every closed enum):
//! - Quorum, freshness, backoff, batch, settlement-reference, and piece-range constants:
//!   - Quorum node and agreement bounds (`XA-06`): `MIN_QUORUM_CONFIGURED_NODES` (`3_u8`, requiring at least three configured nodes by default so one unreachable or stale node never denies an attempt), `MAX_QUORUM_CONFIGURED_NODES` (`64_u8`, bounding per-attempt quorum fan-out and node-tally intake while accommodating multi-region pools), and `MIN_QUORUM_REQUIRED_AGREEMENTS` (`2_u8`, ensuring no single faulty node authorizes an attempt).
//!   - Freshness and backoff bounds (`EC-04`, `EC-05`, `XA-10`): `MIN_ATTEMPT_FRESHNESS_WINDOW_SECONDS` (`1_u32`, refusing zero-second `τ_soft` or `τ_wallet` bounds that would imply unbounded windows or deny every attempt; upper-bounded by `MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS` = `86_400_u32` reused from [`protocol_products::compatibility_suite`]), `MIN_PENDING_SETTLEMENT_RETRY_ATTEMPTS` (`1_u16`), `MAX_PENDING_SETTLEMENT_RETRY_ATTEMPTS` (`64_u16`, preventing unbounded retry loops on stalled ledgers), `MIN_BACKOFF_DELAY_MILLIS` (`1_u64`), `MAX_BACKOFF_INITIAL_DELAY_MILLIS` (`60_000_u64`), `MAX_BACKOFF_CEILING_DELAY_MILLIS` (`300_000_u64`), `MAX_PENDING_SETTLEMENT_DEADLINE_MILLIS` (`900_000_u64`, accommodating `Base` and `Chain_PQ` confirmation windows under an explicit ceiling), and `MIN_JITTER_BASIS_POINTS` (`1_u16`) / `MAX_JITTER_BASIS_POINTS` (`10_000_u16`, requiring non-zero jitter per `XA-10` up to `100%`).
//!   - Batch, settlement-reference, and seekable piece-range bounds (`EC-05`, `EC-07`, `CR-01`): `MIN_ATTEMPT_BATCH_SIZE` (`1_u16`) and `MAX_ATTEMPT_BATCH_SIZE` (`256_u16`, bounding paginated `evaluateAuthorizationBatch` slices while covering multi-group and dependency-tree reads), `MIN_SETTLEMENT_REFERENCE_ORDINAL` (`1_u64`, refusing zero uninitialized reference ordinals), `SETTLEMENT_REFERENCE_DIGEST_BYTES` (`BYTES64_IDENTIFIER_BYTES` = `64` reused from [`protocol_products::deployment_identity`]), `MIN_DECRYPT_PIECE_RANGE_COUNT` (`1_u32`), and `MAX_DECRYPT_PIECE_RANGE_COUNT` (`1_024_u32`, bounding per-call seekable piece requests and live single-use input batches).
//! - Closed domain, member, operation, lifecycle, quorum, and slot identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each declaring `ALL` in strictly ascending derived `Ord` order, total lowercase snake-case `const fn name(self) -> &'static str`, and boundary text admission `try_from_name(name: &str) -> <Identifier>AdmissionReturn` (`Result<Self, ConsumptionDeclarationError>`, delegated by `TryFrom<&str>`):
//!   - `ConsumptionDeclarationDomain` (`Domain`, `Member`, `Operation`, `EffectClassification`, `CrashRepetition`, `PostAdmissionRefusal`, `InnerFamily`, `CrossSlotRelation`, `AuthorizationDecision`, `QuorumOutcome`, `DeviceStatus`, `ZeroizationAction`, `AcquisitionSource`, `InputSlot`, `OutputSlot`; spellings `"domain"`, `"member"`, `"operation"`, `"effect_classification"`, `"crash_repetition"`, `"post_admission_refusal"`, `"inner_family"`, `"cross_slot_relation"`, `"authorization_decision"`, `"quorum_outcome"`, `"device_status"`, `"zeroization_action"`, `"acquisition_source"`, `"input_slot"`, `"output_slot"`; admission return `ConsumptionDeclarationDomainAdmissionReturn`) typing unknown-spelling refusals without holding closed-set names as text.
//!   - `ConsumptionStageIdentifier` (`ReadPath`; `ALL = [Self::ReadPath]`; `name() -> "read_path"`; admission return `ConsumptionStageIdentifierAdmissionReturn`) naming the sole production read-path consumption stage member (zero mock or test variants in production identifiers).
//!   - `ConsumptionOperationKind` (`AuthorizeAttempt`, `UnwrapCredentialAndDecryptGroup`, `EvaluateIntervalZeroization`; spellings `"authorize_attempt"`, `"unwrap_credential_and_decrypt_group"`, `"evaluate_interval_zeroization"`; admission return `ConsumptionOperationKindAdmissionReturn`) separating never-skipped per-attempt 2-of-3 quorum authorization (`EC-03`, `EC-04`, `EC-05`, `XA-06`), recipient envelope unwrap + `checkCredential` + `checkCapsule` + piece-group key unwrap + streaming `AES-256-CTR` decrypt + Option C1 plaintext verification (`EC-01`, `EC-02`, `EC-06`, `EC-07`, `CR-01`, `CR-04`, `CR-07`, `CR-08`), and interval-end stop / `HARD`-tier zeroization (`EC-08`, `CR-07`) without merging write-path entitlement acquisition (`EC-03`).
//!   - `ConsumptionEffectClassification` (`NonIrreversibleReadOnly`; `name() -> "non_irreversible_read_only"`; admission return `ConsumptionEffectClassificationAdmissionReturn`), `ConsumptionCrashRepetition` (`ReexecuteFromFreshStateView`; `name() -> "reexecute_from_fresh_state_view"`; admission return `ConsumptionCrashRepetitionAdmissionReturn`), and `ConsumptionPostAdmissionRefusal` (`CanRefuseWithoutIrreversibleEffect`; `name() -> "can_refuse_without_irreversible_effect"`; admission return `ConsumptionPostAdmissionRefusalAdmissionReturn`, exposing `const fn can_follow_own_irreversible_effect(self) -> bool` returning `false`), structurally proving that `consumption-stage-port` performs zero irreversible side effects, requires zero finality mode, registers zero `reconcile`, and can never raise a refusal after its own irreversible effect.
//!   - `ConsumptionInnerFamilyKind` (`ChainQuorumRead`, `ClockFreshness`, `DeviceSignature`, `SidecarPreDecapsulation`, `EnvelopeUnwrap`, `CredentialKem`, `KeyDerivation`, `PayloadCipher`, `MerkleHashing`, `CustodyRead`, `PlaintextCasCommit`; canonical snake-case spellings; admission return `ConsumptionInnerFamilyKindAdmissionReturn`) typing the fixed inner family selections declared by `ConsumptionStageMemberDeclaration` without importing sibling port or concrete crates, where `DeviceSignature` pairs with `CustodyRead`, `ClockFreshness`, and `ChainQuorumRead` to produce and verify the `τ_wallet`-fresh device-key wallet-control assertion against the identity's account in the same 2-of-3 quorum view (`EC-04`).
//!   - `ConsumptionCrossSlotRelation` (`HashCardMatchesSuiteAndReleaseSet`, `SidecarRootMatchesHashCardAndParameterSet`, `PieceGeometryMatchesCounterLayoutAndExtent`, `SwarmLocatorsShareAuthenticatedObjectRoot`, `AttemptContextMatchesCredentialIntervalAndHandshakeKey`, `QuorumViewFreshWithinTauSoftAndDeviceWithinTauWallet`, `EnvelopeAndRecipientKeyMatchCredentialFormAndPrincipal`, `CapsuleAndSidecarEntryMatchCredentialFormAndGroupIndex`, `PlaintextOutboardMatchesRootAndDisclosureMode`, `PlaintextMatchesOptionC1AssetRoot`, `DecryptMaterialMemoryOnlyAndZeroizedAtHardTier`; canonical snake-case spellings; admission return `ConsumptionCrossSlotRelationAdmissionReturn`) declaring every cross-slot invariant enforced across receipt and runtime validation.
//!   - `AuthorizationDecisionKind` (`Authorized`, `PendingSettlement`, `Denied`; spellings `"authorized"`, `"pending_settlement"`, `"denied"`; admission return `AuthorizationDecisionKindAdmissionReturn`, exposing `const fn permits_decapsulation(self) -> bool`, `const fn requires_bounded_backoff_retry(self) -> bool`, and `const fn is_terminal_refusal(self) -> bool`) separating `Authorized` (decapsulation), `PendingSettlement` (bounded backoff wait/retry), and `Denied` (terminal refusal) so `PendingSettlement` never collapses into `Denied` or `Authorized` (`EC-05`).
//!   - `QuorumAgreementOutcome` (`QuorumAgreed`, `DivergentStateAtCommonReference`, `InsufficientFreshReachableNodes`, `StaleViewExceedsTauSoft`, `InvalidChainPqProof`; canonical snake-case spellings; admission return `QuorumAgreementOutcomeAdmissionReturn`, exposing `const fn is_admitted_view(self) -> bool` returning `true` solely on `QuorumAgreed`) encoding the `XA-06` 2-of-3 quorum decision table.
//!   - `DeviceAuthorizationStatus` (`AdmittedWithinFreshnessWindow`, `AssertionExceedsTauWallet`, `AssertionMissing`, `RevokedPurgeRequired`; canonical snake-case spellings; admission return `DeviceAuthorizationStatusAdmissionReturn`, exposing `const fn permits_attempt(self) -> bool` and `const fn requires_local_envelope_purge(self) -> bool`) enforcing `τ_wallet` freshness and mandatory local purge of envelopes and envelope secrets when the state view shows the device key revoked (`EC-04`).
//!   - `IntervalZeroizationAction` (`ContinueAttempts`, `StopNewAttemptsRetainDecryptState`, `DestroyDecryptMaterialRetainPersistentCustody`, `PurgeEnvelopesAndDecryptMaterialForRevokedDevice`; canonical snake-case spellings; admission return `IntervalZeroizationActionAdmissionReturn`, exposing `fn resolve_for_transfer_tier(observed_transfer_out_tier: Option<SettlementTierIdentifier>, declared_min_tier: SettlementTierIdentifier, device_status: DeviceAuthorizationStatus) -> IntervalZeroizationAction`) preserving seller decrypt capability across reorganized transfers until `HARD`, stopping new attempts at `declared_min_tier`, destroying all decrypt-capable material at `HARD` while retaining persistent custody on normal interval end (`EC-08`, `CR-07`), and purging envelopes and envelope secrets immediately on device revocation (`EC-04`).
//!   - `AcquisitionSourceKind` (`LocalStorage`, `RemoteSwarmPeer`, `MultiHomedCombined`; spellings `"local_storage"`, `"remote_swarm_peer"`, `"multi_homed_combined"`; admission return `AcquisitionSourceKindAdmissionReturn`) classifying local, remote, and multi-homed ciphertext/sidecar retrievals sharing one authenticated object across compatible locators (`EC-02`).
//!   - `ConsumptionInputSlot` (`HashCard`, `CompatibilityStatement`, `ReleaseCompatibilitySet`, `PieceGeometry`, `GroupIndex`, `CiphertextSlice`, `SidecarSlice`, `MerkleRoot`, `PlaintextOutboard`, `VerificationSecret`, `SwarmLocator`, `AttemptContext`, `ParameterSet`, `Envelope`, `EnvelopeSecretKey`, `Credential`, `SidecarEntry`, `Capsule`, `SingleUseDecryptInput`; canonical snake-case spellings; admission return `ConsumptionInputSlotAdmissionReturn`) and `ConsumptionOutputSlot` (`AttemptAuthorizationView`, `DecryptedPlaintextSlice`, `IntervalZeroizationReceipt`; canonical snake-case spellings; admission return `ConsumptionOutputSlotAdmissionReturn`).
//! - Closed bounded form descriptors and output-field inheritance (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, computable strictly from declarations and plan parameters with zero runtime payload values):
//!   - `PreDecapsulationReceiptFormDescriptor` (`EC-01`, `CR-01`, `CR-08`): holds private `hash_card_form: DeploymentHashCardFormDescriptor`, `statement_form: CompatibilityStatementFormDescriptor`, `release_set_form: ReleaseCompatibilitySetFormDescriptor`, `piece_geometry_form: PieceGeometryForm`, `group_index_form: GroupIndexForm`, `sidecar_entry_form: SidecarEntryFormDescriptor`, `sidecar_root_form: MerkleRootForm`, and `chain_forms: SuiteChainFormsIdentifier`.
//!     Constructed via `PreDecapsulationReceiptFormDescriptor::try_new(params: PreDecapsulationReceiptFormParams) -> PreDecapsulationReceiptFormReturn` enforcing `release_set_form.admits_statement_form(statement_form)`, `CompatibilityStatementFormDescriptor::from_capability_choice(sidecar_entry_form.capability_choice()) == statement_form`, `chain_forms.admits_capability_choice(sidecar_entry_form.capability_choice())`, `sidecar_root_form` being `MerkleRootForm::Sidecar`, and matching `piece_geometry_form.wire_encoding()` and `group_index_form.wire_encoding()`.
//!   - `PieceAcquisitionReceiptFormDescriptor` (`EC-02`, `EC-07`): holds private `commitment_scheme: CommitmentSchemeId`, `plaintext_disclosure_mode: PlaintextRootDisclosureMode`, `ciphertext_slice_form: MerkleVerifiedSliceForm`, `sidecar_slice_form: MerkleVerifiedSliceForm`, `plaintext_root_form: MerkleRootForm`, `plaintext_outboard_form: Option<MerkleOutboardForm>`, `verification_secret_form: Option<MerkleVerificationSecretForm>`, `ciphertext_locator_form: SwarmLocatorForm`, `sidecar_locator_form: SwarmLocatorForm`, and `source_kind: AcquisitionSourceKind`.
//!     Constructed via `PieceAcquisitionReceiptFormDescriptor::try_new(params: PieceAcquisitionReceiptFormParams) -> PieceAcquisitionReceiptFormReturn` enforcing Option C1 (`Public` plaintext root using `MerkleRootForm::PlaintextPublic { codec_kind }` with `CtMerkle512_4kV1`, `Some(MerkleOutboardForm::PlaintextPublic { codec_kind })` with matching `codec_kind`, and `None` verification secret; `Keyed` using `MerkleRootForm::PlaintextKeyed { scheme_id, codec_kind }`, `Some(MerkleOutboardForm::PlaintextKeyed { scheme_id, codec_kind })`, and `Some(MerkleVerificationSecretForm)` all matching `commitment_scheme` with matching root/outboard `codec_kind`; `Absent` using `MerkleRootForm::PlaintextAbsent { .. }`, `None` plaintext outboard, and `None` verification secret), `Ciphertext` / `Sidecar` slice forms matching `commitment_scheme`, and `DeploymentCiphertext` / `DeploymentSidecar` locator forms matching `commitment_scheme`.
//!     Exposes getters plus `emitted_plaintext_output_form(&self) -> DecryptedPlaintextOutputForm` projecting the closed output form descriptor by disclosure mode from declarations and plan parameters alone (`VerifiedPublic`, `VerifiedKeyed`, or `UnverifiedAbsent`).
//!   - `DecryptedPlaintextOutputForm` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `EC-07`): closed output form sum by disclosure mode enumerating `VerifiedPublic { codec_kind: MerkleCodecKind }`, `VerifiedKeyed { scheme_id: CommitmentSchemeId, codec_kind: MerkleCodecKind }`, and `UnverifiedAbsent` (bounded by `MAX_VERIFIED_SLICE_BYTES` from [`protocol_products::merkle_commitment`], carrying zero `MerkleRootForm` and zero `MerkleVerifiedSliceForm`, and explicitly non-CAS-committable), exposing `const fn disclosure_mode(self) -> PlaintextRootDisclosureMode`, `const fn is_merkle_verified(self) -> bool`, `const fn is_cas_committable(self) -> bool` (`true` solely on `VerifiedPublic`), `const fn plaintext_root_form(self) -> Option<MerkleRootForm>`, and `const fn plaintext_slice_form(self) -> Option<MerkleVerifiedSliceForm>`.
//!   - `AttemptAuthorizationFormDescriptor` (`EC-03`, `EC-04`, `EC-05`, `XA-06`): holds private `chain_forms: SuiteChainFormsIdentifier`, `principal_form: PrincipalIdFormDescriptor`, `entitlement_form: EntitlementIdFormDescriptor`, `interval_form: IntervalIndexFormDescriptor`, `handshake_key_form: HandshakeKeyCommitmentFormDescriptor`, `device_key_form: HandshakeKeyCommitmentFormDescriptor`, `min_settlement_tier: SettlementTierIdentifier`, `is_priced: bool`, and `require_chain_pq_state_and_receipt_proofs: bool`.
//!     Constructed via `AttemptAuthorizationFormDescriptor::try_new(params: AttemptAuthorizationFormParams) -> AttemptAuthorizationFormReturn` enforcing `principal_form == chain_forms.principal_form()`, `entitlement_form == chain_forms.entitlement_form()`, `handshake_key_form` and `device_key_form` restricted to `PostQuantumOrHybridHandshake` on `SuiteChainFormsIdentifier::ChainPq` and `PostQuantumOrHybridHandshake | LaunchStageHandshake` on `SuiteChainFormsIdentifier::Evm` (refusing `AnySchemeSigner`), `min_settlement_tier.validate_for_deployment_pricing(is_priced)` (`>= Soft` when priced), and `require_chain_pq_state_and_receipt_proofs == matches!(chain_forms, SuiteChainFormsIdentifier::ChainPq)`.
//!   - `DecryptAndZeroizationFormDescriptor` (`EC-06`, `EC-07`, `EC-08`, `CR-01`, `CR-04`, `CR-07`, `CR-08`): holds private `credential_form: CredentialForm`, `envelope_form: EnvelopeProductFormDescriptor`, `envelope_secret_key_form: EnvelopeSecretKeyFormDescriptor`, `parameter_set_form: ParameterSetFormDescriptor`, `credential_product_form: CredentialProductFormDescriptor`, `capsule_form: CapsuleFormDescriptor`, `encapsulated_key_form: EncapsulatedKeyFormDescriptor`, `piece_group_key_form: PieceGroupKeyFormDescriptor`, `wrapped_key_form: WrappedPieceGroupKeyFormDescriptor`, `single_use_decrypt_input_form: SingleUseFormDescriptor`, `stop_attempts_tier: SettlementTierIdentifier`, and `zeroization_tier: SettlementTierIdentifier`.
//!     Constructed via `DecryptAndZeroizationFormDescriptor::try_new(params: DecryptAndZeroizationFormParams) -> DecryptAndZeroizationFormReturn` enforcing recipient-delivery-only envelope algebras (`envelope_form == EnvelopeProductFormDescriptor::from_credential_form(credential_form)`, `envelope_secret_key_form == EnvelopeSecretKeyFormDescriptor::from_algebra(envelope_form.envelope_algebra())`, `envelope_secret_key_form.custody_class() == SecretCustodyClass::CustodyProtected`, refusing `Q17g` pairwise algebras), exact `credential_form` parity across `parameter_set_form`, `credential_product_form`, `capsule_form`, and `encapsulated_key_form`, and `wrapped_key_form` alignment with `credential_form` and `piece_group_key_form.counter_layout()`.
//!     Also enforces strictly `SecretCustodyClass::MemoryOnly` `single_use_decrypt_input_form` (`PieceGroupKey` or `DerivedKeyMaterial`, refusing `PublicUnscoped` and `CustodyProtected`), `zeroization_tier == SettlementTierIdentifier::Hard`, and `stop_attempts_tier <= SettlementTierIdentifier::Hard`.
//!   - `ConsumptionOutputInheritance` (`pub deployment_id_slot: ConsumptionInputSlot`, `pub parameter_set_slot: ConsumptionInputSlot`, `pub piece_geometry_slot: ConsumptionInputSlot`, `pub credential_slot: ConsumptionInputSlot`, `pub attempt_context_slot: ConsumptionInputSlot`, `pub plaintext_root_slot: ConsumptionInputSlot`, `pub plaintext_outboard_slot: Option<ConsumptionInputSlot>`) declaring exact input-slot provenance for every inherited output property.
//!     Paired with closed `ConsumptionOutputFormDescriptor` (`AttemptAuthorization { authorization_form: AttemptAuthorizationFormDescriptor, inheritance: ConsumptionOutputInheritance }`, `DecryptedPieceGroup { acquisition_form: PieceAcquisitionReceiptFormDescriptor, decrypt_form: DecryptAndZeroizationFormDescriptor, piece_geometry_form: PieceGeometryForm, plaintext_output_form: DecryptedPlaintextOutputForm, inheritance: ConsumptionOutputInheritance }`, `IntervalZeroization { stop_attempts_tier: SettlementTierIdentifier, zeroization_tier: SettlementTierIdentifier, inheritance: ConsumptionOutputInheritance }`).
//! - Validated domain value objects, plan parameters, execution context, and static member declaration:
//!   - `SettlementReference` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): opaque, orderable settlement reference carrying zero chain-specific vocabulary (`ordinal: u64` `>= MIN_SETTLEMENT_REFERENCE_ORDINAL`, `opaque_digest: [u8; SETTLEMENT_REFERENCE_DIGEST_BYTES]` refusing `[0_u8; 64]`), constructed via `SettlementReference::try_new(params: SettlementReferenceConstructorParams) -> SettlementReferenceReturn` and exposing `const fn ordinal(&self) -> u64` and `const fn opaque_digest(&self) -> &[u8; SETTLEMENT_REFERENCE_DIGEST_BYTES]`.
//!   - `AttemptContext` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`; `EC-03`, `EC-04`, `EC-05`, `XA-06`): holds private validated `asset_root: MerkleRoot`, `deployment_id: DeploymentId`, `parameter_set_digest: ParameterSetDigest`, `group_index: GroupIndex`, `entitlement_contract: PrincipalId`, `entitlement_id: EntitlementId`, `holder_identity: PrincipalId`, `bound_handshake_key: HandshakeKeyCommitment`, `device_key_commitment: HandshakeKeyCommitment`, `interval_index: IntervalIndex`, `declared_tier: SettlementTierIdentifier`, and `settlement_reference: SettlementReference`.
//!     Constructed via `AttemptContext::try_new(params: AttemptContextConstructorParams) -> AttemptContextReturn` enforcing exact `PrincipalIdFormDescriptor` parity between `entitlement_contract` and `holder_identity`, exact `EntitlementIdFormDescriptor` alignment (`EvmBytes20` with `EvmUint256`; `ProtocolBytes64` with `ProtocolBytes64`), and `holder_identity != entitlement_contract`, exposing getters and `form_summary(&self) -> AttemptContextFormSummary`.
//!     `AttemptContextFormSummary` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) carries closed form descriptors alone (`pub asset_root_scheme: CommitmentSchemeId`, `pub deployment_id_form: DeploymentIdFormDescriptor`, `pub parameter_set_digest_form: ParameterSetDigestFormDescriptor`, `pub entitlement_contract_form: PrincipalIdFormDescriptor`, `pub entitlement_id_form: EntitlementIdFormDescriptor`, `pub holder_identity_form: PrincipalIdFormDescriptor`, `pub bound_handshake_key_form: HandshakeKeyCommitmentFormDescriptor`, `pub device_key_commitment_form: HandshakeKeyCommitmentFormDescriptor`, `pub interval_index_form: IntervalIndexFormDescriptor`, `pub declared_tier: SettlementTierIdentifier`).
//!   - `QuorumViewPolicy` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `XA-06`, `EC-04`): holds private `configured_node_count: u8` (`3..=64`), `required_agreement_count: u8` (`2..=configured_node_count`), `tau_soft_seconds: u32` (`1..=MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS`), `tau_wallet_seconds: u32` (`1..=MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS`), and `require_chain_pq_proofs: bool`.
//!     Constructed via `QuorumViewPolicy::try_new(params: QuorumViewPolicyConstructorParams) -> QuorumViewPolicyReturn` and exposing getters plus `evaluate_node_tallies(&self, params: QuorumNodeTallyParams) -> QuorumTallyEvaluationReturn` (`Result<QuorumAgreementOutcome, ConsumptionDeclarationError>`) over `QuorumNodeTallyParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub agreeing_nodes: u8, pub divergent_nodes: u8, pub stale_or_unreachable_nodes: u8, pub view_age_seconds: u32, pub chain_pq_proofs_valid: bool }`) using checked integer arithmetic (`u16::from`, `checked_add`) to enforce the `XA-06` 2-of-3 decision table.
//!   - `PendingSettlementBackoffBounds` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `EC-05`, `XA-10`): holds private `max_attempts: u16` (`1..=64`), `initial_delay_millis: u64` (`1..=60_000`), `max_delay_millis: u64` (`initial_delay_millis..=300_000`), `total_deadline_millis: u64` (`max_delay_millis..=900_000`), and `jitter_basis_points: u16` (`1..=10_000`); constructed via `PendingSettlementBackoffBounds::try_new(params: PendingSettlementBackoffParams) -> PendingSettlementBackoffReturn` and exposing getters plus `compute_retry_delay_ceiling_millis(&self, attempt_index: u16) -> RetryDelayCeilingReturn` (`Result<u64, ConsumptionDeclarationError>`) using checked shift/multiplication (`checked_shl`, `checked_mul`, saturating at `max_delay_millis` while refusing `attempt_index >= max_attempts`).
//!   - `HardZeroizationPolicy` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `EC-04`, `EC-08`, `CR-07`): holds private `stop_attempts_tier: SettlementTierIdentifier` (`<= Hard`), `destroy_decrypt_material_tier: SettlementTierIdentifier` (`Hard`), `retain_persistent_custody_on_interval_end: bool` (`true`), `purge_envelopes_on_device_revocation: bool` (`true`), and `memory_only_material_kinds: BTreeSet<SecretMaterialKind>` (requiring `DecryptedCredential`, `PieceGroupKey`, `CipherState`, and `DerivedKeyMaterial`, and refusing every `SecretCustodyClass::CustodyProtected` variant).
//!     Constructed via `HardZeroizationPolicy::try_new(params: HardZeroizationPolicyConstructorParams) -> HardZeroizationPolicyReturn` and exposing getters plus `evaluate_transition(&self, params: IntervalTransitionParams) -> IntervalZeroizationAction` over `IntervalTransitionParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub observed_transfer_out_tier: Option<SettlementTierIdentifier>, pub device_status: DeviceAuthorizationStatus }`).
//!   - `ConsumptionStagePlanParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): stage plan parameters admitted by the pre-run DAG fold holding private validated `operation: ConsumptionOperationKind`, `pre_decapsulation_form: PreDecapsulationReceiptFormDescriptor`, `acquisition_form: PieceAcquisitionReceiptFormDescriptor`, `authorization_form: AttemptAuthorizationFormDescriptor`, `decrypt_form: DecryptAndZeroizationFormDescriptor`, `quorum_policy: QuorumViewPolicy`, `pending_settlement_backoff: PendingSettlementBackoffBounds`, `zeroization_policy: HardZeroizationPolicy`, and `max_batch_size: u16` (`1..=MAX_ATTEMPT_BATCH_SIZE`).
//!     Constructed via `ConsumptionStagePlanParams::try_new(params: ConsumptionStagePlanParamsConstructorParams) -> ConsumptionStagePlanParamsReturn` enforcing cross-form coherence across commitment scheme, `pre_decapsulation_form.hash_card_form().admits_disclosure_mode(acquisition_form.plaintext_disclosure_mode())`, credential form, wrap suite, counter layout, chain forms, `min_settlement_tier == zeroization_policy.stop_attempts_tier()`, `authorization_form.require_chain_pq_state_and_receipt_proofs == quorum_policy.require_chain_pq_proofs()`, `decrypt_form.stop_attempts_tier == zeroization_policy.stop_attempts_tier()`, and `pre_decapsulation_form.sidecar_entry_form()` alignment with `decrypt_form`.
//!   - `ConsumptionStageMemberDeclaration` (`Clone`, `Debug`, `PartialEq`, `Eq`): static member declaration for `ConsumptionStageIdentifier` holding private `identifier`, non-empty accepted slot `BTreeSet`s (`accepted_operations`, `accepted_hash_card_forms`, `accepted_statement_forms`, `accepted_release_set_forms`, `accepted_piece_geometry_forms`, `accepted_group_index_forms`, `accepted_commitment_schemes`, `accepted_disclosure_modes`, `accepted_swarm_locator_forms`, `accepted_credential_forms`, `accepted_envelope_algebras` refusing `Q17g` pairwise algebras, `accepted_wrap_suites`, `accepted_chain_forms`, `accepted_handshake_key_forms`, and `accepted_single_use_decrypt_forms` restricted to `MemoryOnly` secret forms).
//!     Also holds `accepted_plaintext_outboard_forms` (required non-empty when `accepted_disclosure_modes` contains `Public` or `Keyed` and empty when `accepted_disclosure_modes` contains only `Absent`, restricted to `MerkleObjectRole::Plaintext` forms matching `accepted_disclosure_modes` and `accepted_commitment_schemes`).
//!     Also holds non-empty `required_cross_slot_relations` and `fixed_inner_families` (requiring `ChainQuorumRead`, `ClockFreshness`, `CustodyRead`, and `DeviceSignature` whenever `accepted_operations` contains `ConsumptionOperationKind::AuthorizeAttempt` so per-attempt `EC-04` 2-of-3 quorum and `τ_wallet` device-key assertion production/verification is always backed by declared inner families), non-irreversible classifications (`effect_classification`, `crash_repetition`, `post_admission_refusal`), and member policy ceilings (`min_quorum_configured_nodes`, `min_quorum_required_agreements`, `max_freshness_window_seconds`, `max_pending_settlement_attempts`, `max_batch_size`).
//!     Constructed via `ConsumptionStageMemberDeclaration::try_new(params: ConsumptionStageMemberDeclarationConstructorParams) -> ConsumptionStageMemberDeclarationReturn` and exposing getters plus `const fn performs_irreversible_side_effect(&self) -> bool` (`false`) and `const fn refusal_can_follow_own_irreversible_effect(&self) -> bool` (`false`).
//!   - `ConsumptionStageExecutionContext` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): per-run correlation context over [`boundary_wrappers::idempotency_primitives`] holding private `run_key: ExecutionStageIdempotencyKey` (guaranteed non-`SagaRun` by construction) and `input_fingerprint: InputFingerprint`, constructed via infallible `ConsumptionStageExecutionContext::new(params: ConsumptionStageExecutionContextParams) -> ConsumptionStageExecutionContext` over already-validated primitives and exposing `const fn run_key(&self) -> &ExecutionStageIdempotencyKey` and `const fn input_fingerprint(&self) -> &InputFingerprint`.
//!   - `UnverifiedAbsentPlaintextSlice` (`Clone`, `Debug`, `PartialEq`, `Eq`; `EC-07`): validated Option C1 `Absent`-mode decrypted plaintext value object owned by `consumption-stage-port/declaration` holding private `total_byte_length: u64`, `slice_start: u64`, and `plaintext_bytes: Vec<u8>`.
//!     Constructed exclusively via `UnverifiedAbsentPlaintextSlice::try_new(params: UnverifiedAbsentPlaintextSliceConstructorParams) -> UnverifiedAbsentPlaintextSliceReturn` (`Result<UnverifiedAbsentPlaintextSlice, ConsumptionDeclarationError>`) enforcing `0`-byte root-leaf (`total_byte_length == 0` requiring `slice_start == 0` and `plaintext_bytes.is_empty()`) versus non-empty ranges (`1..=MAX_VERIFIED_SLICE_BYTES` reused from [`protocol_products::merkle_commitment`], with `u64::try_from(plaintext_bytes.len())` and `slice_start.checked_add(slice_byte_length_u64)` yielding `Some(slice_end)` where `slice_end <= total_byte_length`), and exposing `const fn total_byte_length(&self) -> u64`, `const fn slice_start(&self) -> u64`, and `fn plaintext_bytes(&self) -> &[u8]`.
//! - Move-only single-use decrypt input carrier and fresh-only invocation input, output, and payload types (`Send + Sync + 'static`, zero `ResumeByKey` arm, `Debug` and `Display` output never emitting secret bytes; every move-only type declares form-descriptor-only `Debug` and `Display` and `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`):
//!   - `MemoryOnlySingleUseDecryptSecret` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug` and `Display`, test-only `PartialEq` and `Eq`): validated wrapper holding private `wrapper: SingleUseWrapper`, constructed exclusively via `MemoryOnlySingleUseDecryptSecret::try_new(params: MemoryOnlySingleUseDecryptSecretParams) -> MemoryOnlySingleUseDecryptSecretReturn` (`Result<MemoryOnlySingleUseDecryptSecret, MemoryOnlySingleUseDecryptSecretError>`) enforcing `wrapper.form_descriptor().custody_class() == Some(SecretCustodyClass::MemoryOnly)` and `matches!(wrapper.form_descriptor().material_kind(), Some(SecretMaterialKind::PieceGroupKey | SecretMaterialKind::DerivedKeyMaterial))`, exposing `form_descriptor(&self) -> SingleUseFormDescriptor` and `into_inner(self) -> SingleUseWrapper`.
//!   - `MemoryOnlySingleUseDecryptSecretError` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug` and `Display`, `std::error::Error`, test-only `PartialEq` and `Eq`): holds private `reason: ConsumptionDeclarationError` and `unconsumed: SingleUseWrapper`, exposing `reason(&self) -> &ConsumptionDeclarationError` and consuming `into_unconsumed(self) -> SingleUseWrapper` so a refused admission returns the single-use input by move (`CR-07`).
//!   - `ConsumptionDecryptSingleUseInputs` (move-only `!Clone`, `!Copy`): closed enum carrying `EncapsulatedKey(SingleUseEncapsulatedKeyProduct)`, `PieceGroupKey(SingleUsePieceGroupKeyProduct)`, or `RawMemoryOnlySecret(MemoryOnlySingleUseDecryptSecret)`, exposing `form_descriptor(&self) -> SingleUseFormDescriptor` so `consumption-stage-port/error` returns every unconsumed single-use decrypt input by move on `ValueRefusal` or `PreEffectFailure` (`CR-07`, `EC-08`).
//!   - Invocation inputs and payload:
//!     - `AuthorizeAttemptInput` (`Clone`, `Debug`, `PartialEq`, `Eq`): `{ pub attempt_contexts: Vec<AttemptContext>, pub page_offset: u32, pub page_limit: u16 }` (`attempt_contexts` ordered per-context slice preserving 1-to-1 caller binding order across single and paginated batch evaluation per `EC-05`, where repeated contexts are permitted in caller order and each `AttemptContext` binds `device_key_commitment: HandshakeKeyCommitment` whose `τ_wallet`-fresh wallet-control assertion is produced and verified via declared inner families `CustodyRead`, `DeviceSignature`, `ClockFreshness`, and `ChainQuorumRead` per `EC-04`).
//!     - `UnwrapAndDecryptGroupInput` (move-only `!Clone`, `!Copy`, form-descriptor-only `Debug` and `Display`, test-only `PartialEq` and `Eq`): holds pre-decapsulation and acquisition products (`pub attempt_context: AttemptContext`, `pub hash_card: DeploymentHashCardProduct`, `pub compatibility_statement: CompatibilityStatementProduct`, `pub release_compatibility_set: ReleaseCompatibilitySetProduct`, `pub piece_geometry: PieceGeometryProduct`, `pub group_index: GroupIndexProduct`, `pub ciphertext_slice: MerkleVerifiedSliceProduct`, `pub sidecar_slice: MerkleVerifiedSliceProduct`, `pub plaintext_root: MerkleRootProduct`, `pub plaintext_outboard: Option<MerkleOutboardProduct>`, `pub verification_secret: Option<MerkleVerificationSecretProduct>`, `pub ciphertext_locator: SwarmLocatorProduct`, `pub sidecar_locator: SwarmLocatorProduct`).
//!       `plaintext_outboard` supplies the `PlaintextPublic` or `PlaintextKeyed` Bao pre-order parent-node outboard required to verify decrypted plaintext and construct `proof_bytes` on `MerkleVerifiedSliceProduct` (`EC-07`), and is `None` in `Absent` mode.
//!       Also carries credential-unwrap and decrypt inputs (`pub parameter_set: ParameterSetProduct`, `pub envelope: EnvelopeProduct`, `pub envelope_secret_key: EnvelopeSecretKeyProduct`, `pub sidecar_entry: SidecarEntryProduct`, `pub single_use_decrypt_inputs: Vec<ConsumptionDecryptSingleUseInputs>`, `pub piece_range_count: u32`), with `single_use_decrypt_inputs` ordered by requested piece range.
//!     - `EvaluateIntervalZeroizationInput` (move-only `!Clone`, `!Copy`, form-descriptor-only `Debug` and `Display`, test-only `PartialEq` and `Eq`): `{ pub attempt_context: AttemptContext, pub observed_transfer_out_tier: Option<SettlementTierIdentifier>, pub device_status: DeviceAuthorizationStatus, pub live_single_use_inputs: Vec<ConsumptionDecryptSingleUseInputs> }` (`live_single_use_inputs` ordered by active decrypt input slot).
//!     - Move-only `!Clone` `ConsumptionStageInput` (`AuthorizeAttempt(AuthorizeAttemptInput)`, `UnwrapCredentialAndDecryptGroup(Box<UnwrapAndDecryptGroupInput>)`, `EvaluateIntervalZeroization(Box<EvaluateIntervalZeroizationInput>)`) paired with `ConsumptionStageExecutionContext` in move-only `ConsumptionStagePayload { pub execution_context: ConsumptionStageExecutionContext, pub input: ConsumptionStageInput }`.
//!   - Invocation outputs:
//!     - `AttemptAuthorizationResult` (`Clone`, `Debug`, `PartialEq`, `Eq`): `{ pub attempt_context: AttemptContext, pub decision: AuthorizationDecisionKind, pub quorum_outcome: QuorumAgreementOutcome, pub device_status: DeviceAuthorizationStatus, pub observed_tier: Option<SettlementTierIdentifier> }` and `AttemptAuthorizationOutput` (`Clone`, `Debug`, `PartialEq`, `Eq`): `{ pub results: Vec<AttemptAuthorizationResult>, pub page_offset: u32, pub has_more: bool }` preserving 1-to-1 per-context ordering across single and paginated batch evaluation (`EC-05`).
//!     - `DecryptedPlaintextOutput` (`Clone`, `Debug`, `PartialEq`, `Eq`; `EC-07`): closed output sum by Option C1 disclosure mode enumerating `VerifiedPublic { plaintext_root: CtMerkle512Root, plaintext_slice: MerkleVerifiedSliceProduct }` (`CtMerkle512_4kV1` `asset_root` + `PlaintextPublic` verified slice, CAS-committable), `VerifiedKeyed { plaintext_root: MerkleRoot, plaintext_slice: MerkleVerifiedSliceProduct }` (deployment-scheme keyed plaintext root + `PlaintextKeyed` verified slice), and `UnverifiedAbsent { plaintext_slice: UnverifiedAbsentPlaintextSlice }` (unverified `Absent`-mode plaintext bytes with zero plaintext root and zero Merkle proof, excluded from CAS commit), exposing `const fn disclosure_mode(&self) -> PlaintextRootDisclosureMode`, `const fn is_merkle_verified(&self) -> bool`, `const fn is_cas_committable(&self) -> bool`, `const fn plaintext_root(&self) -> Option<MerkleRoot>`, and `const fn verified_slice(&self) -> Option<&MerkleVerifiedSliceProduct>`.
//!     - `DecryptedPieceGroupOutput` (`Clone`, `Debug`, `PartialEq`, `Eq`): `{ pub deployment_id: DeploymentId, pub group_index: GroupIndex, pub plaintext: DecryptedPlaintextOutput, pub decrypted_piece_range_count: u32 }`.
//!     - `IntervalZeroizationOutput` (move-only `!Clone`, `!Copy`, form-descriptor-only `Debug` and `Display`, test-only `PartialEq` and `Eq`): closed enum `Continued { retained_single_use_inputs: Vec<ConsumptionDecryptSingleUseInputs> }`, `StoppedNewAttempts { retained_single_use_inputs: Vec<ConsumptionDecryptSingleUseInputs> }`, `DestroyedAtHardTier`, and `PurgedForRevokedDevice`, exposing `fn action(&self) -> IntervalZeroizationAction` so carrying decrypt material after `HARD` destruction or revoked-device purge is unrepresentable (`EC-04`, `EC-08`), wrapped inside `ConsumptionStageOutput` (`AttemptAuthorization(AttemptAuthorizationOutput)`, `DecryptedPieceGroup(DecryptedPieceGroupOutput)`, `IntervalZeroization(IntervalZeroizationOutput)`).
//! - Uniquely owned secret-free thread-safe validation error `ConsumptionDeclarationError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc`, zero raw secrets, delegating `std::error::Error::source` to `Some(inner)` on `DeploymentIdentity` and `None` on direct variants):
//!   - Identifier, reference, and attempt-context variants: `UnknownIdentifierName { domain: ConsumptionDeclarationDomain, unrecognized_name: String }`, `ZeroSettlementReferenceOrdinal`, `AllZeroSettlementReferenceDigest`, `PrincipalFormMismatch { expected_form: PrincipalIdFormDescriptor, actual_form: PrincipalIdFormDescriptor }`, `EntitlementFormMismatch { expected_form: EntitlementIdFormDescriptor, actual_form: EntitlementIdFormDescriptor }`, and `HolderIdentityEqualsEntitlementContract`.
//!   - Quorum, freshness, backoff, and batch-bound variants: `QuorumNodeCountOutOfBounds { actual_nodes: u8, min_nodes: u8, max_nodes: u8 }`, `QuorumAgreementCountOutOfBounds { actual_agreements: u8, min_agreements: u8, configured_nodes: u8 }`, `QuorumTallyExceedsConfiguredNodes { total_reported_nodes: u16, configured_nodes: u8 }`, `FreshnessWindowOutOfBounds { window_seconds: u32, min_seconds: u32, max_seconds: u32 }`, `RetryAttemptBoundOutOfBounds { actual_attempts: u16, min_attempts: u16, max_attempts: u16 }`, `BackoffDelayBoundsInvalid { initial_delay_millis: u64, max_delay_millis: u64, total_deadline_millis: u64 }`, `JitterBasisPointsOutOfBounds { actual_basis_points: u16 }`, `RetryBudgetExhausted { attempt_index: u16, max_attempts: u16 }`, and `BatchSizeOutOfBounds { actual_size: u16, max_size: u16 }`.
//!   - Zeroization, custody, and form-consistency variants: `ZeroizationTierMustBeHard { actual_tier: SettlementTierIdentifier }`, `StopAttemptsTierExceedsHard { actual_tier: SettlementTierIdentifier }`, `PersistentCustodyMustBeRetainedOnIntervalEnd`, `RevokedDevicePurgeMustBeEnabled`, `MemoryOnlyMaterialSetInvalid`, `NonMemoryOnlySingleUseFormRefused { actual_form: SingleUseFormDescriptor }`, `PairwiseEnvelopeAlgebraRefused { algebra: EnvelopeAlgebraIdentifier }`, `PreDecapsulationFormInconsistent`, `AcquisitionFormInconsistent`, `AuthorizationFormInconsistent`, `DecryptFormInconsistent`, and `PlanParamsFormInconsistent`.
//!   - Declaration, slice-bound, arithmetic, and callee variants: `EmptyDeclarationSet { slot: ConsumptionInputSlot }`, `EmptyDeclarationMetadata`, `MissingRequiredInnerFamily { inner_family: ConsumptionInnerFamilyKind }`, `UnverifiedPlaintextSliceOutOfBounds { total_byte_length: u64, slice_start: u64, slice_byte_length: usize }`, `ArithmeticOverflow`, and `DeploymentIdentity(DeploymentIdentityError)`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`: owned-object `<Type>Overrides` and `build_<type>` builders for every owned struct and validated value, form-descriptor, plan-parameter, declaration, execution-context, unverified-plaintext-slice, input, output, and payload object (with zero enum builders for closed enums such as `DecryptedPlaintextOutputForm`, `DecryptedPlaintextOutput`, `ConsumptionOutputFormDescriptor`, `ConsumptionDecryptSingleUseInputs`, `ConsumptionStageInput`, `IntervalZeroizationOutput`, and `ConsumptionStageOutput` whose arm structs/types have their own builders, and zero `port_substitute` or `reconcile`).
//!
//! Branches (closed-set canonical `Ord` and `ALL` ordering across `ConsumptionDeclarationDomain`, `ConsumptionStageIdentifier`, `ConsumptionOperationKind`, `ConsumptionEffectClassification`, `ConsumptionCrashRepetition`, `ConsumptionPostAdmissionRefusal`, `ConsumptionInnerFamilyKind`, `ConsumptionCrossSlotRelation`, `AuthorizationDecisionKind`, `QuorumAgreementOutcome`, `DeviceAuthorizationStatus`, `IntervalZeroizationAction`, `AcquisitionSourceKind`, `ConsumptionInputSlot`, `ConsumptionOutputSlot`, `DecryptedPlaintextOutputForm`, and `ConsumptionOutputFormDescriptor`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `ALL` on every parameterless closed identifier enum is inspected across adjacent pairs and `BTreeSet` insertion, and `DecryptedPlaintextOutputForm` and `ConsumptionOutputFormDescriptor` variants are compared across distinct arms and fields.
//!   Decision: derived `Ord` ranks every parameterless closed identifier in strictly ascending `ALL` order and orders `DecryptedPlaintextOutputForm` and `ConsumptionOutputFormDescriptor` deterministically by variant then carried fields. Dependency: `Ord::cmp`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically in strictly ascending order with deterministic form-descriptor ordering.
//!
//! Branches (`name` across all closed identifier enums):
//! - `BRANCH-IDENTIFIER-SPELLING`: Condition: any closed variant of an owned identifier enum (`ConsumptionDeclarationDomain`..=`ConsumptionOutputSlot`, including `ConsumptionStageIdentifier::ReadPath`) is queried via `name(self)`.
//!   Decision: exhaustive `match` maps each variant to its distinct canonical lowercase snake-case `&'static str` spelling (`"read_path"` for `ConsumptionStageIdentifier::ReadPath`). Dependency: none.
//!   Outcome: returns the variant's distinct static `&'static str` spelling.
//!
//! Branches (`try_from_name` and `TryFrom<&str>` across all closed identifier enums):
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary `name` matches one spelling in the target identifier enum's `ALL` slice.
//!   Decision: total spelling comparison locates the unique variant owning `name`. Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches no spelling in the target identifier enum's `ALL` slice.
//!   Decision: spelling scan exhausts `ALL` without a match. Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(ConsumptionDeclarationError::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//!
//! Branches (`AuthorizationDecisionKind::permits_decapsulation`, `AuthorizationDecisionKind::requires_bounded_backoff_retry`, and `AuthorizationDecisionKind::is_terminal_refusal`):
//! - `BRANCH-AUTH-DECISION-AUTHORIZED`: Condition: `self` equals `AuthorizationDecisionKind::Authorized`.
//!   Decision: exhaustive `match` admits decapsulation and disables retry and terminal refusal. Dependency: none.
//!   Outcome: `permits_decapsulation` returns `true`; `requires_bounded_backoff_retry` and `is_terminal_refusal` return `false`.
//! - `BRANCH-AUTH-DECISION-PENDING-SETTLEMENT`: Condition: `self` equals `AuthorizationDecisionKind::PendingSettlement`.
//!   Decision: exhaustive `match` routes pending settlement to bounded exponential backoff retry without permitting decapsulation or collapsing into terminal refusal. Dependency: none.
//!   Outcome: `requires_bounded_backoff_retry` returns `true`; `permits_decapsulation` and `is_terminal_refusal` return `false`.
//! - `BRANCH-AUTH-DECISION-DENIED`: Condition: `self` equals `AuthorizationDecisionKind::Denied`.
//!   Decision: exhaustive `match` marks denial terminal without permitting decapsulation or retry. Dependency: none.
//!   Outcome: `is_terminal_refusal` returns `true`; `permits_decapsulation` and `requires_bounded_backoff_retry` return `false`.
//!
//! Branches (`QuorumAgreementOutcome::is_admitted_view`):
//! - `BRANCH-QUORUM-OUTCOME-AGREED`: Condition: `self` equals `QuorumAgreementOutcome::QuorumAgreed`.
//!   Decision: exhaustive `match` admits the 2-of-3 quorum state view for attempt evaluation. Dependency: none.
//!   Outcome: returns `true`.
//! - `BRANCH-QUORUM-OUTCOME-FAIL-CLOSED`: Condition: `self` is `DivergentStateAtCommonReference`, `InsufficientFreshReachableNodes`, `StaleViewExceedsTauSoft`, or `InvalidChainPqProof`.
//!   Decision: exhaustive `match` refuses non-quorum, divergent, stale, or proof-invalid state views fail-closed. Dependency: none.
//!   Outcome: returns `false`.
//!
//! Branches (`DeviceAuthorizationStatus::permits_attempt` and `DeviceAuthorizationStatus::requires_local_envelope_purge`):
//! - `BRANCH-DEVICE-STATUS-ADMITTED`: Condition: `self` equals `DeviceAuthorizationStatus::AdmittedWithinFreshnessWindow`.
//!   Decision: exhaustive `match` permits attempt evaluation with zero envelope purge. Dependency: none.
//!   Outcome: `permits_attempt` returns `true`; `requires_local_envelope_purge` returns `false`.
//! - `BRANCH-DEVICE-STATUS-FRESHNESS-OR-MISSING-DENIED`: Condition: `self` equals `DeviceAuthorizationStatus::AssertionExceedsTauWallet` or `DeviceAuthorizationStatus::AssertionMissing`.
//!   Decision: exhaustive `match` denies the attempt fail-closed without purging persistent custody for an unrevoked device. Dependency: none.
//!   Outcome: `permits_attempt` returns `false`; `requires_local_envelope_purge` returns `false`.
//! - `BRANCH-DEVICE-STATUS-REVOKED-PURGE`: Condition: `self` equals `DeviceAuthorizationStatus::RevokedPurgeRequired`.
//!   Decision: exhaustive `match` denies the attempt and mandates immediate local purge of envelopes and envelope secrets (`EC-04`). Dependency: none.
//!   Outcome: `permits_attempt` returns `false`; `requires_local_envelope_purge` returns `true`.
//!
//! Branches (`IntervalZeroizationAction::resolve_for_transfer_tier`):
//! - `BRANCH-ZEROIZATION-REVOKED-DEVICE-PURGE`: Condition: `device_status` equals `DeviceAuthorizationStatus::RevokedPurgeRequired`.
//!   Decision: device revocation takes precedence over transfer tier observation and triggers immediate purge of envelopes, envelope secrets, and memory-only decrypt state (`EC-04`). Dependency: `DeviceAuthorizationStatus::requires_local_envelope_purge`.
//!   Outcome: returns `IntervalZeroizationAction::PurgeEnvelopesAndDecryptMaterialForRevokedDevice`.
//! - `BRANCH-ZEROIZATION-HARD-OR-SETTLED-DESTROY`: Condition: `device_status` is not revoked and `observed_transfer_out_tier` is `Some(tier)` with `tier.satisfies_minimum(SettlementTierIdentifier::Hard)`.
//!   Decision: `HARD`-finalized transfer out destroys decrypted credentials, piece-group keys, expanded cipher state, buffered keystream, and live contexts while retaining persistent custody (`EC-08`, `CR-07`). Dependency: `SettlementTierIdentifier::satisfies_minimum`.
//!   Outcome: returns `IntervalZeroizationAction::DestroyDecryptMaterialRetainPersistentCustody`.
//! - `BRANCH-ZEROIZATION-DECLARED-TIER-STOP-ATTEMPTS`: Condition: `device_status` is not revoked and `observed_transfer_out_tier` is `Some(tier)` with `tier.satisfies_minimum(declared_min_tier)` and `!tier.satisfies_minimum(SettlementTierIdentifier::Hard)`.
//!   Decision: stops new attempts at the declared tier while preserving decrypt material until `HARD` so a reorganized transfer never strands a still-owner (`EC-08`). Dependency: `SettlementTierIdentifier::satisfies_minimum`.
//!   Outcome: returns `IntervalZeroizationAction::StopNewAttemptsRetainDecryptState`.
//! - `BRANCH-ZEROIZATION-CONTINUE-ATTEMPTS`: Condition: `device_status` is not revoked and `observed_transfer_out_tier` is `None` or strictly below `declared_min_tier`.
//!   Decision: keeps attempts eligible with zero premature destruction. Dependency: `SettlementTierIdentifier::satisfies_minimum`.
//!   Outcome: returns `IntervalZeroizationAction::ContinueAttempts`.
//!
//! Branches (`ConsumptionPostAdmissionRefusal::can_follow_own_irreversible_effect`, `ConsumptionStageMemberDeclaration::performs_irreversible_side_effect`, and `ConsumptionStageMemberDeclaration::refusal_can_follow_own_irreversible_effect`):
//! - `BRANCH-NON-IRREVERSIBLE-NO-EFFECT`: Condition: any `ConsumptionPostAdmissionRefusal` or `ConsumptionStageMemberDeclaration` is queried for irreversible side effects or post-effect refusals.
//!   Decision: non-irreversible read-path classification proves structurally that no irreversible effect is performed and no refusal can follow an irreversible effect. Dependency: none.
//!   Outcome: returns `false`.
//!
//! Branches (`SettlementReference::try_new`):
//! - `BRANCH-SETTLEMENT-REF-ZERO-ORDINAL`: Condition: `params.ordinal < MIN_SETTLEMENT_REFERENCE_ORDINAL` (`0`).
//!   Decision: refuses zero uninitialized settlement reference ordinals. Dependency: none.
//!   Outcome: returns `Err(ConsumptionDeclarationError::ZeroSettlementReferenceOrdinal)`.
//! - `BRANCH-SETTLEMENT-REF-ALL-ZERO-DIGEST`: Condition: `params.ordinal >= MIN_SETTLEMENT_REFERENCE_ORDINAL` and `params.opaque_digest == [0_u8; SETTLEMENT_REFERENCE_DIGEST_BYTES]`.
//!   Decision: refuses all-zero settlement reference digests so uninitialized buffers never pass as quorum references. Dependency: none.
//!   Outcome: returns `Err(ConsumptionDeclarationError::AllZeroSettlementReferenceDigest)`.
//! - `BRANCH-SETTLEMENT-REF-VALID`: Condition: `params.ordinal >= MIN_SETTLEMENT_REFERENCE_ORDINAL` and `params.opaque_digest != [0_u8; SETTLEMENT_REFERENCE_DIGEST_BYTES]`.
//!   Decision: admits opaque orderable settlement reference without chain-specific vocabulary. Dependency: none.
//!   Outcome: returns `Ok(SettlementReference)`.
//!
//! Branches (`AttemptContext::try_new` and `AttemptContext::form_summary`):
//! - `BRANCH-ATTEMPT-CONTEXT-PRINCIPAL-FORM-MISMATCH`: Condition: `params.holder_identity.form_descriptor() != params.entitlement_contract.form_descriptor()`.
//!   Decision: refuses cross-chain principal mismatch between entitlement contract and holder identity (`EC-04`). Dependency: `PrincipalId::form_descriptor`.
//!   Outcome: returns `Err(ConsumptionDeclarationError::PrincipalFormMismatch { expected_form, actual_form })`.
//! - `BRANCH-ATTEMPT-CONTEXT-ENTITLEMENT-FORM-MISMATCH`: Condition: principal forms match, and `(params.entitlement_contract.form_descriptor(), params.entitlement_id.form_descriptor())` is neither `(EvmBytes20, EvmUint256)` nor `(ProtocolBytes64, ProtocolBytes64)`.
//!   Decision: refuses mismatched chain entitlement identifier width relative to contract principal width (`EC-04`). Dependency: `PrincipalId::form_descriptor` and `EntitlementId::form_descriptor`.
//!   Outcome: returns `Err(ConsumptionDeclarationError::EntitlementFormMismatch { expected_form, actual_form })`.
//! - `BRANCH-ATTEMPT-CONTEXT-HOLDER-EQUALS-CONTRACT`: Condition: principal and entitlement forms align and `params.holder_identity == params.entitlement_contract`.
//!   Decision: refuses degenerate context claiming the entitlement contract itself as the consuming holder identity. Dependency: `PartialEq::eq`.
//!   Outcome: returns `Err(ConsumptionDeclarationError::HolderIdentityEqualsEntitlementContract)`.
//! - `BRANCH-ATTEMPT-CONTEXT-VALID`: Condition: all form descriptors align across `entitlement_contract`, `holder_identity`, and `entitlement_id`, and `holder_identity != entitlement_contract`.
//!   Decision: constructs complete validated `AttemptContext` binding asset root, deployment, parameter set, group index, contract, token, holder, bound handshake key, device key, interval, tier, and settlement reference (`EC-04`). Dependency: `PrincipalId::form_descriptor` and `EntitlementId::form_descriptor`.
//!   Outcome: returns `Ok(AttemptContext)` whose `form_summary` projects closed form descriptors alone without exposing payload values.
//!
//! Branches (`QuorumViewPolicy::try_new`):
//! - `BRANCH-QUORUM-POLICY-NODE-COUNT-OUT-OF-BOUNDS`: Condition: `params.configured_node_count < MIN_QUORUM_CONFIGURED_NODES` (`3`) or `params.configured_node_count > MAX_QUORUM_CONFIGURED_NODES` (`64`).
//!   Decision: refuses fewer than three configured nodes (`XA-06`) or counts above the bounded fan-out ceiling. Dependency: none.
//!   Outcome: returns `Err(ConsumptionDeclarationError::QuorumNodeCountOutOfBounds { actual_nodes, min_nodes: MIN_QUORUM_CONFIGURED_NODES, max_nodes: MAX_QUORUM_CONFIGURED_NODES })`.
//! - `BRANCH-QUORUM-POLICY-AGREEMENT-COUNT-OUT-OF-BOUNDS`: Condition: configured node count is in bounds and `params.required_agreement_count < MIN_QUORUM_REQUIRED_AGREEMENTS` (`2`) or `params.required_agreement_count > params.configured_node_count`.
//!   Decision: refuses single-node authorization (`< 2`) or unattainable agreement thresholds exceeding configured nodes (`XA-06`). Dependency: none.
//!   Outcome: returns `Err(ConsumptionDeclarationError::QuorumAgreementCountOutOfBounds { actual_agreements, min_agreements: MIN_QUORUM_REQUIRED_AGREEMENTS, configured_nodes })`.
//! - `BRANCH-QUORUM-POLICY-TAU-SOFT-OUT-OF-BOUNDS`: Condition: node and agreement counts are valid and `params.tau_soft_seconds < MIN_ATTEMPT_FRESHNESS_WINDOW_SECONDS` (`1`) or `params.tau_soft_seconds > MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS` (`86_400`).
//!   Decision: refuses zero or unbounded `τ_soft` state-view freshness windows (`EC-04`, `XA-06`). Dependency: none.
//!   Outcome: returns `Err(ConsumptionDeclarationError::FreshnessWindowOutOfBounds { window_seconds: params.tau_soft_seconds, min_seconds: MIN_ATTEMPT_FRESHNESS_WINDOW_SECONDS, max_seconds: MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS })`.
//! - `BRANCH-QUORUM-POLICY-TAU-WALLET-OUT-OF-BOUNDS`: Condition: node counts and `τ_soft` are valid and `params.tau_wallet_seconds < MIN_ATTEMPT_FRESHNESS_WINDOW_SECONDS` (`1`) or `params.tau_wallet_seconds > MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS` (`86_400`).
//!   Decision: refuses zero or unbounded `τ_wallet` device-assertion freshness windows (`EC-04`). Dependency: none.
//!   Outcome: returns `Err(ConsumptionDeclarationError::FreshnessWindowOutOfBounds { window_seconds: params.tau_wallet_seconds, min_seconds: MIN_ATTEMPT_FRESHNESS_WINDOW_SECONDS, max_seconds: MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS })`.
//! - `BRANCH-QUORUM-POLICY-VALID`: Condition: node counts and both `τ_soft` and `τ_wallet` freshness windows lie within declared bounds.
//!   Decision: admits validated 2-of-3 quorum view policy (`XA-06`, `EC-04`). Dependency: none.
//!   Outcome: returns `Ok(QuorumViewPolicy)`.
//!
//! Branches (`QuorumViewPolicy::evaluate_node_tallies`):
//! - `BRANCH-QUORUM-TALLY-EXCEEDS-CONFIGURED`: Condition: checked sum `u16::from(params.agreeing_nodes).checked_add(u16::from(params.divergent_nodes)).and_then(|s| s.checked_add(u16::from(params.stale_or_unreachable_nodes)))` overflows or exceeds `u16::from(self.configured_node_count)`.
//!   Decision: refuses inconsistent node tallies reporting more responses than configured quorum nodes. Dependency: `u16::checked_add`.
//!   Outcome: returns `Err(ConsumptionDeclarationError::QuorumTallyExceedsConfiguredNodes { total_reported_nodes, configured_nodes })` or `Err(ConsumptionDeclarationError::ArithmeticOverflow)`.
//! - `BRANCH-QUORUM-TALLY-DIVERGENT-FAIL-CLOSED`: Condition: tally total is within `configured_node_count` and `params.divergent_nodes > 0`.
//!   Decision: two nodes returning different state at one common reference fail closed unconditionally (`XA-06`). Dependency: none.
//!   Outcome: returns `Ok(QuorumAgreementOutcome::DivergentStateAtCommonReference)`.
//! - `BRANCH-QUORUM-TALLY-INVALID-CHAIN-PQ-PROOF`: Condition: tally total is valid, `params.divergent_nodes == 0`, `self.require_chain_pq_proofs` is `true`, and `params.chain_pq_proofs_valid` is `false`.
//!   Decision: fails closed when `Chain_PQ` `ct_getProof` state proof or `receipts_root_64B` event proof verification fails against quorum headers (`XA-06`). Dependency: none.
//!   Outcome: returns `Ok(QuorumAgreementOutcome::InvalidChainPqProof)`.
//! - `BRANCH-QUORUM-TALLY-STALE-EXCEEDS-TAU-SOFT`: Condition: tally total is valid, zero divergence, proofs valid where required, and `params.view_age_seconds > self.tau_soft_seconds`.
//!   Decision: fails closed when quorum state view exceeds `τ_soft` freshness bound (`EC-04`, `XA-06`). Dependency: none.
//!   Outcome: returns `Ok(QuorumAgreementOutcome::StaleViewExceedsTauSoft)`.
//! - `BRANCH-QUORUM-TALLY-INSUFFICIENT-REACHABLE`: Condition: tally total is valid, zero divergence, proofs valid where required, `params.view_age_seconds <= self.tau_soft_seconds`, and `params.agreeing_nodes < self.required_agreement_count`.
//!   Decision: fails closed when fewer than `required_agreement_count` fresh reachable nodes agree at the common reference (`XA-06`). Dependency: none.
//!   Outcome: returns `Ok(QuorumAgreementOutcome::InsufficientFreshReachableNodes)`.
//! - `BRANCH-QUORUM-TALLY-AGREED`: Condition: tally total is valid, zero divergence, proofs valid where required, `params.view_age_seconds <= self.tau_soft_seconds`, and `params.agreeing_nodes >= self.required_agreement_count` (tolerating stale or unreachable nodes behind the common reference).
//!   Decision: admits the quorum state view (`XA-06`). Dependency: none.
//!   Outcome: returns `Ok(QuorumAgreementOutcome::QuorumAgreed)`.
//!
//! Branches (`PendingSettlementBackoffBounds::try_new`):
//! - `BRANCH-BACKOFF-ATTEMPTS-OUT-OF-BOUNDS`: Condition: `params.max_attempts < MIN_PENDING_SETTLEMENT_RETRY_ATTEMPTS` (`1`) or `params.max_attempts > MAX_PENDING_SETTLEMENT_RETRY_ATTEMPTS` (`64`).
//!   Decision: refuses zero or unbounded `PENDING_SETTLEMENT` retry attempt ceilings (`EC-05`, `XA-10`). Dependency: none.
//!   Outcome: returns `Err(ConsumptionDeclarationError::RetryAttemptBoundOutOfBounds { actual_attempts, min_attempts: MIN_PENDING_SETTLEMENT_RETRY_ATTEMPTS, max_attempts: MAX_PENDING_SETTLEMENT_RETRY_ATTEMPTS })`.
//! - `BRANCH-BACKOFF-DELAY-BOUNDS-INVALID`: Condition: `max_attempts` is valid and any of `initial_delay_millis < MIN_BACKOFF_DELAY_MILLIS`, `initial_delay_millis > MAX_BACKOFF_INITIAL_DELAY_MILLIS`, `max_delay_millis < initial_delay_millis`, `max_delay_millis > MAX_BACKOFF_CEILING_DELAY_MILLIS`, `total_deadline_millis < max_delay_millis`, or `total_deadline_millis > MAX_PENDING_SETTLEMENT_DEADLINE_MILLIS` holds.
//!   Decision: refuses inverted, zero, or over-ceiling backoff and deadline bounds (`XA-10`). Dependency: none.
//!   Outcome: returns `Err(ConsumptionDeclarationError::BackoffDelayBoundsInvalid { initial_delay_millis, max_delay_millis, total_deadline_millis })`.
//! - `BRANCH-BACKOFF-JITTER-OUT-OF-BOUNDS`: Condition: attempt and delay bounds are valid and `params.jitter_basis_points < MIN_JITTER_BASIS_POINTS` (`1`) or `params.jitter_basis_points > MAX_JITTER_BASIS_POINTS` (`10_000`).
//!   Decision: refuses unjittered (`0`) or `> 100%` jitter configurations (`XA-10`). Dependency: none.
//!   Outcome: returns `Err(ConsumptionDeclarationError::JitterBasisPointsOutOfBounds { actual_basis_points })`.
//! - `BRANCH-BACKOFF-VALID`: Condition: attempt, delay, deadline, and jitter bounds all satisfy declared ceilings and ordering.
//!   Decision: admits bounded exponential-backoff policy for `PENDING_SETTLEMENT` retries (`EC-05`, `XA-10`). Dependency: none.
//!   Outcome: returns `Ok(PendingSettlementBackoffBounds)`.
//!
//! Branches (`PendingSettlementBackoffBounds::compute_retry_delay_ceiling_millis`):
//! - `BRANCH-BACKOFF-BUDGET-EXHAUSTED`: Condition: `attempt_index >= self.max_attempts`.
//!   Decision: refuses retry past declared attempt ceiling so `PENDING_SETTLEMENT` retries terminate deterministically (`XA-10`). Dependency: none.
//!   Outcome: returns `Err(ConsumptionDeclarationError::RetryBudgetExhausted { attempt_index, max_attempts: self.max_attempts })`.
//! - `BRANCH-BACKOFF-EXPONENTIAL-CAPPED`: Condition: `attempt_index < self.max_attempts` and `1_u64.checked_shl(u32::from(attempt_index)).and_then(|factor| self.initial_delay_millis.checked_mul(factor))` yields `None` or a value `>= self.max_delay_millis`.
//!   Decision: clamps overflowed or over-ceiling exponential steps strictly to `self.max_delay_millis` without arithmetic overflow (`XA-10`). Dependency: `u64::checked_shl` and `u64::checked_mul`.
//!   Outcome: returns `Ok(self.max_delay_millis)`.
//! - `BRANCH-BACKOFF-EXPONENTIAL-UNCAPPED`: Condition: `attempt_index < self.max_attempts` and `1_u64.checked_shl(u32::from(attempt_index)).and_then(|factor| self.initial_delay_millis.checked_mul(factor))` yields `Some(delay)` with `delay < self.max_delay_millis`.
//!   Decision: emits the exact checked exponential backoff ceiling for `attempt_index` (`XA-10`). Dependency: `u64::checked_shl` and `u64::checked_mul`.
//!   Outcome: returns `Ok(delay)`.
//!
//! Branches (`HardZeroizationPolicy::try_new` and `HardZeroizationPolicy::evaluate_transition`):
//! - `BRANCH-HARD-POLICY-ZEROIZATION-TIER-NOT-HARD`: Condition: `params.destroy_decrypt_material_tier != SettlementTierIdentifier::Hard`.
//!   Decision: refuses premature or deferred destruction tiers other than `HARD` (`EC-08`). Dependency: none.
//!   Outcome: returns `Err(ConsumptionDeclarationError::ZeroizationTierMustBeHard { actual_tier: params.destroy_decrypt_material_tier })`.
//! - `BRANCH-HARD-POLICY-STOP-TIER-EXCEEDS-HARD`: Condition: `destroy_decrypt_material_tier == Hard` and `params.stop_attempts_tier > SettlementTierIdentifier::Hard`.
//!   Decision: refuses attempt-stop tiers deeper than `HARD` that would permit new attempts after `HARD` destruction (`EC-08`). Dependency: `Ord::cmp`.
//!   Outcome: returns `Err(ConsumptionDeclarationError::StopAttemptsTierExceedsHard { actual_tier: params.stop_attempts_tier })`.
//! - `BRANCH-HARD-POLICY-PERSISTENT-CUSTODY-NOT-RETAINED`: Condition: tiers are valid and `!params.retain_persistent_custody_on_interval_end`.
//!   Decision: refuses policy destroying persistent custody on normal interval end (`EC-08`). Dependency: none.
//!   Outcome: returns `Err(ConsumptionDeclarationError::PersistentCustodyMustBeRetainedOnIntervalEnd)`.
//! - `BRANCH-HARD-POLICY-REVOKED-PURGE-DISABLED`: Condition: tiers and interval-end retention are valid and `!params.purge_envelopes_on_device_revocation`.
//!   Decision: refuses policy omitting immediate envelope and envelope-secret purge on device revocation (`EC-04`). Dependency: none.
//!   Outcome: returns `Err(ConsumptionDeclarationError::RevokedDevicePurgeMustBeEnabled)`.
//! - `BRANCH-HARD-POLICY-MEMORY-ONLY-SET-INVALID`: Condition: tiers and retention flags are valid and `params.memory_only_material_kinds` lacks any of `{DecryptedCredential, PieceGroupKey, CipherState, DerivedKeyMaterial}` or contains any `SecretCustodyClass::CustodyProtected` kind.
//!   Decision: enforces that every decrypt-capable transient material kind is tracked as strictly `MemoryOnly` and never conflated with persistent custody material (`CR-07`, `EC-08`). Dependency: `SecretMaterialKind::custody_class`.
//!   Outcome: returns `Err(ConsumptionDeclarationError::MemoryOnlyMaterialSetInvalid)`.
//! - `BRANCH-HARD-POLICY-VALID`: Condition: all tier, retention, revocation-purge, and `MemoryOnly` material-set invariants hold.
//!   Decision: admits validated `HardZeroizationPolicy` (`EC-04`, `EC-08`, `CR-07`). Dependency: `SecretMaterialKind::custody_class`.
//!   Outcome: returns `Ok(HardZeroizationPolicy)`, whose `evaluate_transition` delegates deterministically to `IntervalZeroizationAction::resolve_for_transfer_tier`.
//!
//! Branches (`PreDecapsulationReceiptFormDescriptor::try_new`):
//! - `BRANCH-PRE-DECAP-FORM-INCONSISTENT`: Condition: any cross-descriptor invariant fails (`!release_set_form.admits_statement_form(statement_form)`, `CompatibilityStatementFormDescriptor::from_capability_choice(sidecar_entry_form.capability_choice()) != statement_form`, `!chain_forms.admits_capability_choice(sidecar_entry_form.capability_choice())`, `sidecar_root_form` is not `MerkleRootForm::Sidecar`, or `piece_geometry_form.wire_encoding() != group_index_form.wire_encoding()`).
//!   Decision: refuses incoherent pre-decapsulation receipt form combinations before any credential exercise (`EC-01`, `CR-01`, `CR-08`).
//!   Dependency: `ReleaseCompatibilitySetFormDescriptor::admits_statement_form`, `CompatibilityStatementFormDescriptor::from_capability_choice`, `SuiteChainFormsIdentifier::admits_capability_choice`, `PieceGeometryForm::wire_encoding`, and `GroupIndexForm::wire_encoding`.
//!   Outcome: returns `Err(ConsumptionDeclarationError::PreDecapsulationFormInconsistent)`.
//! - `BRANCH-PRE-DECAP-FORM-VALID`: Condition: all release-set, statement, chain-form, sidecar-entry, sidecar-root, and piece/group geometry wire-encoding invariants align.
//!   Decision: constructs closed bounded `PreDecapsulationReceiptFormDescriptor` (`EC-01`).
//!   Dependency: `ReleaseCompatibilitySetFormDescriptor::admits_statement_form`, `CompatibilityStatementFormDescriptor::from_capability_choice`, `SuiteChainFormsIdentifier::admits_capability_choice`, `PieceGeometryForm::wire_encoding`, and `GroupIndexForm::wire_encoding`.
//!   Outcome: returns `Ok(PreDecapsulationReceiptFormDescriptor)`.
//!
//! Branches (`PieceAcquisitionReceiptFormDescriptor::try_new` and `PieceAcquisitionReceiptFormDescriptor::emitted_plaintext_output_form`):
//! - `BRANCH-ACQUISITION-FORM-INCONSISTENT`: Condition: ciphertext or sidecar slice forms do not match `MerkleVerifiedSliceForm::{Ciphertext, Sidecar}` under `commitment_scheme`, locator forms do not match `SwarmLocatorScope::{DeploymentCiphertext, DeploymentSidecar}` under `commitment_scheme`, or Option C1 plaintext-root, plaintext-outboard, and verification-secret alignment fails (`Public` requires `PlaintextPublic { codec_kind }` root with `CtMerkle512_4kV1`, `Some(MerkleOutboardForm::PlaintextPublic { codec_kind })` with matching `codec_kind`, and `None` secret; `Keyed` requires `PlaintextKeyed { scheme_id, codec_kind }` root, `Some(MerkleOutboardForm::PlaintextKeyed { scheme_id, codec_kind })`, and `Some(MerkleVerificationSecretForm)` all matching `commitment_scheme` with matching root/outboard `codec_kind`; `Absent` requires `PlaintextAbsent` root, `None` outboard, and `None` secret).
//!   Decision: refuses incoherent acquisition or Option C1 Merkle verification receipt forms (`EC-02`, `EC-07`).
//!   Dependency: `MerkleVerifiedSliceForm::role`, `MerkleVerifiedSliceForm::scheme_id`, `MerkleRootForm::disclosure_mode`, `MerkleRootForm::scheme_id`, `MerkleRootForm::codec_kind`, `MerkleOutboardForm::disclosure_mode`, `MerkleOutboardForm::scheme_id`, `MerkleOutboardForm::codec_kind`, `SwarmLocatorForm::scope`, and `SwarmLocatorForm::scheme_id`.
//!   Outcome: returns `Err(ConsumptionDeclarationError::AcquisitionFormInconsistent)`.
//! - `BRANCH-ACQUISITION-FORM-VALID`: Condition: slice forms, Option C1 plaintext-root, plaintext-outboard, and verification-secret forms, and ciphertext/sidecar swarm locator forms align with `commitment_scheme` and `plaintext_disclosure_mode`.
//!   Decision: constructs closed bounded `PieceAcquisitionReceiptFormDescriptor` (`EC-02`, `EC-07`).
//!   Dependency: `MerkleVerifiedSliceForm::role`, `MerkleVerifiedSliceForm::scheme_id`, `MerkleRootForm::disclosure_mode`, `MerkleRootForm::scheme_id`, `MerkleRootForm::codec_kind`, `MerkleOutboardForm::disclosure_mode`, `MerkleOutboardForm::scheme_id`, `MerkleOutboardForm::codec_kind`, `SwarmLocatorForm::scope`, and `SwarmLocatorForm::scheme_id`.
//!   Outcome: returns `Ok(PieceAcquisitionReceiptFormDescriptor)`, whose `emitted_plaintext_output_form` projects `DecryptedPlaintextOutputForm::VerifiedPublic { codec_kind: self.plaintext_root_form.codec_kind() }` on `Public`, `DecryptedPlaintextOutputForm::VerifiedKeyed { scheme_id: self.commitment_scheme, codec_kind: self.plaintext_root_form.codec_kind() }` on `Keyed`, and `DecryptedPlaintextOutputForm::UnverifiedAbsent` on `Absent` strictly from `self`.
//!
//! Branches (`DecryptedPlaintextOutputForm::disclosure_mode`, `DecryptedPlaintextOutputForm::is_merkle_verified`, `DecryptedPlaintextOutputForm::is_cas_committable`, `DecryptedPlaintextOutputForm::plaintext_root_form`, and `DecryptedPlaintextOutputForm::plaintext_slice_form`):
//! - `BRANCH-PLAINTEXT-OUTPUT-FORM-PUBLIC`: Condition: `self` matches `DecryptedPlaintextOutputForm::VerifiedPublic { codec_kind }`.
//!   Decision: exhaustive `match` classifies `Public`-mode output as Merkle-verified under `CtMerkle512_4kV1`, eligible for atomic CAS commit, and carrying `PlaintextPublic { codec_kind }` root and verified-slice forms (`EC-07`).
//!   Dependency: none.
//!   Outcome: `disclosure_mode` returns `PlaintextRootDisclosureMode::Public`; `is_merkle_verified` and `is_cas_committable` return `true`; `plaintext_root_form` returns `Some(MerkleRootForm::PlaintextPublic { codec_kind })`; `plaintext_slice_form` returns `Some(MerkleVerifiedSliceForm::PlaintextPublic { codec_kind })`.
//! - `BRANCH-PLAINTEXT-OUTPUT-FORM-KEYED`: Condition: `self` matches `DecryptedPlaintextOutputForm::VerifiedKeyed { scheme_id, codec_kind }`.
//!   Decision: exhaustive `match` classifies `Keyed`-mode output as Merkle-verified under the deployment scheme, excluded from unkeyed public CAS commit, and carrying `PlaintextKeyed { scheme_id, codec_kind }` root and verified-slice forms (`EC-07`).
//!   Dependency: none.
//!   Outcome: `disclosure_mode` returns `PlaintextRootDisclosureMode::Keyed`; `is_merkle_verified` returns `true`; `is_cas_committable` returns `false`; `plaintext_root_form` returns `Some(MerkleRootForm::PlaintextKeyed { scheme_id, codec_kind })`; `plaintext_slice_form` returns `Some(MerkleVerifiedSliceForm::PlaintextKeyed { scheme_id, codec_kind })`.
//! - `BRANCH-PLAINTEXT-OUTPUT-FORM-ABSENT`: Condition: `self` matches `DecryptedPlaintextOutputForm::UnverifiedAbsent`.
//!   Decision: exhaustive `match` classifies `Absent`-mode output as unverified plaintext with zero Merkle root and zero verified-slice form, excluded from CAS commit (`EC-07`).
//!   Dependency: none.
//!   Outcome: `disclosure_mode` returns `PlaintextRootDisclosureMode::Absent`; `is_merkle_verified` and `is_cas_committable` return `false`; `plaintext_root_form` and `plaintext_slice_form` return `None`.
//!
//! Branches (`AttemptAuthorizationFormDescriptor::try_new`):
//! - `BRANCH-AUTHORIZATION-FORM-PRICING-TIER-REFUSED`: Condition: `params.min_settlement_tier.validate_for_deployment_pricing(params.is_priced)` returns `Err(err)` (for example `Included` on a priced deployment).
//!   Decision: propagates pricing-tier refusal unchanged from [`protocol_products::deployment_identity`] (`EC-04`).
//!   Dependency: `SettlementTierIdentifier::validate_for_deployment_pricing`.
//!   Outcome: returns `Err(ConsumptionDeclarationError::DeploymentIdentity(err))`.
//! - `BRANCH-AUTHORIZATION-FORM-INCONSISTENT`: Condition: pricing tier is valid, and `principal_form != chain_forms.principal_form()`, `entitlement_form != chain_forms.entitlement_form()`, `handshake_key_form` or `device_key_form` is `AnySchemeSigner` or equals `LaunchStageHandshake` on `SuiteChainFormsIdentifier::ChainPq`, or `require_chain_pq_state_and_receipt_proofs != matches!(chain_forms, SuiteChainFormsIdentifier::ChainPq)`.
//!   Decision: refuses cross-chain principal/entitlement width mismatch, non-handshake or classical-on-`Chain_PQ` handshake/device key forms, or `Chain_PQ` `ct_getProof`/`receipts_root_64B` proof omission (`EC-03`, `EC-04`, `XA-06`).
//!   Dependency: `SuiteChainFormsIdentifier::principal_form` and `SuiteChainFormsIdentifier::entitlement_form`.
//!   Outcome: returns `Err(ConsumptionDeclarationError::AuthorizationFormInconsistent)`.
//! - `BRANCH-AUTHORIZATION-FORM-VALID`: Condition: pricing tier, principal/entitlement widths, chain-admitted handshake and device key forms, and `Chain_PQ` proof requirement all align with `chain_forms`.
//!   Decision: constructs closed bounded `AttemptAuthorizationFormDescriptor` (`EC-03`, `EC-04`, `EC-05`, `XA-06`).
//!   Dependency: `SettlementTierIdentifier::validate_for_deployment_pricing`, `SuiteChainFormsIdentifier::principal_form`, and `SuiteChainFormsIdentifier::entitlement_form`.
//!   Outcome: returns `Ok(AttemptAuthorizationFormDescriptor)`.
//!
//! Branches (`DecryptAndZeroizationFormDescriptor::try_new`):
//! - `BRANCH-DECRYPT-FORM-PAIRWISE-ALGEBRA-REFUSED`: Condition: `params.envelope_form.envelope_algebra().is_pairwise_device_pairing_algebra()` or `params.envelope_secret_key_form.envelope_algebra().is_pairwise_device_pairing_algebra()`.
//!   Decision: refuses `Q17g` pairwise device-pairing algebras on read-path recipient credential unwrap (`CR-04`, `EC-06`).
//!   Dependency: `EnvelopeAlgebraIdentifier::is_pairwise_device_pairing_algebra`.
//!   Outcome: returns `Err(ConsumptionDeclarationError::PairwiseEnvelopeAlgebraRefused { algebra })`.
//! - `BRANCH-DECRYPT-FORM-NON-MEMORY-ONLY-SINGLE-USE-REFUSED`: Condition: recipient envelope algebras are valid and `params.single_use_decrypt_input_form.custody_class() != Some(SecretCustodyClass::MemoryOnly)` or its `material_kind()` is neither `Some(SecretMaterialKind::PieceGroupKey)` nor `Some(SecretMaterialKind::DerivedKeyMaterial)`.
//!   Decision: refuses public or custody-protected single-use forms for decrypt-capable read-path inputs (`CR-07`, `EC-08`).
//!   Dependency: `SingleUseFormDescriptor::custody_class` and `SingleUseFormDescriptor::material_kind`.
//!   Outcome: returns `Err(ConsumptionDeclarationError::NonMemoryOnlySingleUseFormRefused { actual_form: params.single_use_decrypt_input_form })`.
//! - `BRANCH-DECRYPT-FORM-ZEROIZATION-TIER-INVALID`: Condition: envelope algebras and single-use decrypt form are valid and `params.zeroization_tier != SettlementTierIdentifier::Hard` or `params.stop_attempts_tier > SettlementTierIdentifier::Hard`.
//!   Decision: enforces `HARD`-tier zeroization and `<= Hard` attempt-stop tiers (`EC-08`).
//!   Dependency: `Ord::cmp`.
//!   Outcome: returns `Err(ConsumptionDeclarationError::ZeroizationTierMustBeHard { actual_tier })` or `Err(ConsumptionDeclarationError::StopAttemptsTierExceedsHard { actual_tier })`.
//! - `BRANCH-DECRYPT-FORM-INCONSISTENT`: Condition: pairwise, memory-only, and tier checks pass, and any cross-form alignment fails across `credential_form`, `envelope_form`, `envelope_secret_key_form`, `parameter_set_form`, `credential_product_form`, `capsule_form`, `encapsulated_key_form`, `wrapped_key_form`, and `piece_group_key_form`.
//!   Decision: refuses mismatched cryptographic suite, wrap-suite, or counter-layout forms (`CR-01`, `CR-04`, `CR-08`, `EC-06`, `EC-07`).
//!   Dependency: `EnvelopeProductFormDescriptor::from_credential_form`, `EnvelopeSecretKeyFormDescriptor::from_algebra`, `SidecarWrapSuiteIdentifier::admits_credential_form`, `WrappedPieceGroupKeyFormDescriptor::counter_layout`, and `PieceGroupKeyFormDescriptor::counter_layout`.
//!   Outcome: returns `Err(ConsumptionDeclarationError::DecryptFormInconsistent)`.
//! - `BRANCH-DECRYPT-FORM-VALID`: Condition: all recipient-envelope, credential-KEM, wrap-suite, counter-layout, memory-only single-use, and `HARD`-zeroization invariants hold.
//!   Decision: constructs closed bounded `DecryptAndZeroizationFormDescriptor` (`EC-06`, `EC-07`, `EC-08`, `CR-01`, `CR-04`, `CR-07`, `CR-08`).
//!   Dependency: `EnvelopeProductFormDescriptor::from_credential_form`, `EnvelopeSecretKeyFormDescriptor::from_algebra`, `SingleUseFormDescriptor::custody_class`, and `SidecarWrapSuiteIdentifier::admits_credential_form`.
//!   Outcome: returns `Ok(DecryptAndZeroizationFormDescriptor)`.
//!
//! Branches (`ConsumptionStagePlanParams::try_new`):
//! - `BRANCH-PLAN-PARAMS-BATCH-SIZE-OUT-OF-BOUNDS`: Condition: `params.max_batch_size < MIN_ATTEMPT_BATCH_SIZE` (`1`) or `params.max_batch_size > MAX_ATTEMPT_BATCH_SIZE` (`256`).
//!   Decision: refuses zero or oversized attempt batch bounds (`EC-05`).
//!   Dependency: none.
//!   Outcome: returns `Err(ConsumptionDeclarationError::BatchSizeOutOfBounds { actual_size: params.max_batch_size, max_size: MAX_ATTEMPT_BATCH_SIZE })`.
//! - `BRANCH-PLAN-PARAMS-CROSS-FORM-INCONSISTENT`: Condition: batch size is in bounds and any cross-form check disagrees across `pre_decapsulation_form`, `acquisition_form`, `authorization_form`, `decrypt_form`, `quorum_policy`, and `zeroization_policy` (commitment scheme, `!pre_decapsulation_form.hash_card_form().admits_disclosure_mode(acquisition_form.plaintext_disclosure_mode())`, credential form, wrap suite, counter layout, chain forms, `min_settlement_tier == zeroization_policy.stop_attempts_tier()`, `authorization_form.require_chain_pq_state_and_receipt_proofs == quorum_policy.require_chain_pq_proofs()`, or `decrypt_form.stop_attempts_tier == zeroization_policy.stop_attempts_tier()`).
//!   Decision: refuses incoherent stage plan parameters prior to pre-run DAG fold admission (`EC-01`..`EC-08`, `CR-01`, `CR-04`, `CR-07`, `CR-08`, `XA-06`, `XA-10`).
//!   Dependency: `DeploymentHashCardFormDescriptor::admits_disclosure_mode` and sub-form accessors.
//!   Outcome: returns `Err(ConsumptionDeclarationError::PlanParamsFormInconsistent)`.
//! - `BRANCH-PLAN-PARAMS-VALID`: Condition: batch size is in bounds and every sub-form and policy aligns coherently.
//!   Decision: constructs validated `ConsumptionStagePlanParams`.
//!   Dependency: `DeploymentHashCardFormDescriptor::admits_disclosure_mode` and sub-form accessors.
//!   Outcome: returns `Ok(ConsumptionStagePlanParams)`.
//!
//! Branches (`ConsumptionStageMemberDeclaration::try_new`):
//! - `BRANCH-MEMBER-DECL-EMPTY-SLOT-SET`: Condition: any required accepted input-slot `BTreeSet` on `params` is empty, or `accepted_plaintext_outboard_forms` (for `ConsumptionInputSlot::PlaintextOutboard`) is empty while `accepted_disclosure_modes` contains `PlaintextRootDisclosureMode::Public` or `PlaintextRootDisclosureMode::Keyed`.
//!   Decision: refuses declarations accepting zero forms for a required read-path slot (`EC-02`, `EC-07`).
//!   Dependency: `BTreeSet::is_empty` and `BTreeSet::contains`.
//!   Outcome: returns `Err(ConsumptionDeclarationError::EmptyDeclarationSet { slot })`.
//! - `BRANCH-MEMBER-DECL-EMPTY-METADATA`: Condition: all required slot sets are non-empty and any of `accepted_operations`, `required_cross_slot_relations`, or `fixed_inner_families` is empty.
//!   Decision: refuses declarations omitting operations, cross-slot relations, or fixed inner family selections.
//!   Dependency: `BTreeSet::is_empty`.
//!   Outcome: returns `Err(ConsumptionDeclarationError::EmptyDeclarationMetadata)`.
//! - `BRANCH-MEMBER-DECL-PLAINTEXT-OUTBOARD-INCONSISTENT`: Condition: all required slot and metadata sets are non-empty and `accepted_plaintext_outboard_forms` contains a non-plaintext (`Ciphertext` or `Sidecar`) outboard form, contains a plaintext outboard form whose `disclosure_mode()` is absent from `accepted_disclosure_modes` (including any non-empty `accepted_plaintext_outboard_forms` when `accepted_disclosure_modes` contains only `Absent`), contains a `PlaintextKeyed` form whose `scheme_id()` is absent from `accepted_commitment_schemes`, omits any `PlaintextPublic` form while `accepted_disclosure_modes` contains `Public`, or omits any `PlaintextKeyed` form while `accepted_disclosure_modes` contains `Keyed`.
//!   Decision: refuses declarations whose plaintext outboard forms disagree with admitted Option C1 disclosure modes or commitment schemes (`EC-02`, `EC-07`).
//!   Dependency: `MerkleOutboardForm::role`, `MerkleOutboardForm::disclosure_mode`, `MerkleOutboardForm::scheme_id`, and `BTreeSet::contains`.
//!   Outcome: returns `Err(ConsumptionDeclarationError::AcquisitionFormInconsistent)`.
//! - `BRANCH-MEMBER-DECL-MISSING-REQUIRED-INNER-FAMILY`: Condition: sets and plaintext outboard admissions are valid, `accepted_operations` contains `ConsumptionOperationKind::AuthorizeAttempt`, and `fixed_inner_families` omits any of `ChainQuorumRead`, `ClockFreshness`, `CustodyRead`, or `DeviceSignature`.
//!   Decision: refuses declarations admitting per-attempt authorization without the inner quorum, clock, custody, and signature families required to evaluate `τ_soft` state views and produce/verify `τ_wallet`-fresh device-key wallet-control assertions (`EC-04`, `XA-06`).
//!   Dependency: `BTreeSet::contains`.
//!   Outcome: returns `Err(ConsumptionDeclarationError::MissingRequiredInnerFamily { inner_family })` naming the lowest missing `ConsumptionInnerFamilyKind` in ascending `Ord` order.
//! - `BRANCH-MEMBER-DECL-PAIRWISE-ALGEBRA-REFUSED`: Condition: sets, outboard admissions, and required inner families are valid and `accepted_envelope_algebras` contains `MlKem1024Pairwise` or `MlKem1024P384Pairwise`.
//!   Decision: refuses `Q17g` pairwise algebras in read-path consumption declarations (`CR-04`, `EC-06`).
//!   Dependency: `EnvelopeAlgebraIdentifier::is_pairwise_device_pairing_algebra`.
//!   Outcome: returns `Err(ConsumptionDeclarationError::PairwiseEnvelopeAlgebraRefused { algebra })`.
//! - `BRANCH-MEMBER-DECL-NON-MEMORY-ONLY-SINGLE-USE-REFUSED`: Condition: envelope algebras are recipient-only and `accepted_single_use_decrypt_forms` contains any form whose `custody_class()` is not `Some(SecretCustodyClass::MemoryOnly)` or whose `material_kind()` is neither `Some(SecretMaterialKind::PieceGroupKey)` nor `Some(SecretMaterialKind::DerivedKeyMaterial)`.
//!   Decision: refuses public or custody-protected single-use decrypt forms (`CR-07`, `EC-08`).
//!   Dependency: `SingleUseFormDescriptor::custody_class` and `SingleUseFormDescriptor::material_kind`.
//!   Outcome: returns `Err(ConsumptionDeclarationError::NonMemoryOnlySingleUseFormRefused { actual_form })`.
//! - `BRANCH-MEMBER-DECL-POLICY-BOUNDS-INVALID`: Condition: all sets are valid and any member policy ceiling violates quorum node/agreement bounds (`3..=64`, `2..=min_quorum_configured_nodes`), freshness bounds (`1..=86_400`), pending-settlement retry ceiling (`1..=64`), or batch ceiling (`1..=256`).
//!   Decision: refuses out-of-bounds member policy ceilings (`EC-04`, `EC-05`, `XA-06`, `XA-10`).
//!   Dependency: none.
//!   Outcome: returns the matching `QuorumNodeCountOutOfBounds`, `QuorumAgreementCountOutOfBounds`, `FreshnessWindowOutOfBounds`, `RetryAttemptBoundOutOfBounds`, or `BatchSizeOutOfBounds` error variant.
//! - `BRANCH-MEMBER-DECL-VALID`: Condition: all slot sets, metadata sets, plaintext outboard admissions, required inner families, recipient-only algebras, memory-only single-use decrypt forms, and policy ceilings satisfy declared bounds.
//!   Decision: constructs static non-irreversible `ConsumptionStageMemberDeclaration` for `ConsumptionStageIdentifier::ReadPath`.
//!   Dependency: `BTreeSet::is_empty`, `BTreeSet::contains`, `MerkleOutboardForm::role`, `EnvelopeAlgebraIdentifier::is_pairwise_device_pairing_algebra`, and `SingleUseFormDescriptor::custody_class`.
//!   Outcome: returns `Ok(ConsumptionStageMemberDeclaration)`.
//!
//! Branches (`UnverifiedAbsentPlaintextSlice::try_new`):
//! - `BRANCH-UNVERIFIED-PLAINTEXT-SLICE-OUT-OF-BOUNDS`: Condition: `params.total_byte_length == 0` with `params.slice_start != 0 || !params.plaintext_bytes.is_empty()`, OR `params.total_byte_length > 0` with `params.plaintext_bytes.is_empty()`, `params.plaintext_bytes.len() > MAX_VERIFIED_SLICE_BYTES`, or checked `u64::try_from(params.plaintext_bytes.len()).ok().and_then(|len| params.slice_start.checked_add(len))` yielding `None` or a value `> params.total_byte_length`.
//!   Decision: refuses empty non-zero-object slices, over-ceiling `Absent`-mode plaintext slices, or slice ranges overflowing or exceeding `total_byte_length` (`EC-07`).
//!   Dependency: `u64::try_from` and `u64::checked_add`.
//!   Outcome: returns `Err(ConsumptionDeclarationError::UnverifiedPlaintextSliceOutOfBounds { total_byte_length: params.total_byte_length, slice_start: params.slice_start, slice_byte_length: params.plaintext_bytes.len() })`.
//! - `BRANCH-UNVERIFIED-PLAINTEXT-SLICE-VALID`: Condition: either `params.total_byte_length == 0 && params.slice_start == 0 && params.plaintext_bytes.is_empty()`, or `params.total_byte_length > 0` with `1..=MAX_VERIFIED_SLICE_BYTES` `plaintext_bytes` and checked `slice_start + len <= total_byte_length`.
//!   Decision: admits bounded Option C1 `Absent`-mode decrypted plaintext slice carrying zero Merkle root (`EC-07`).
//!   Dependency: `u64::try_from` and `u64::checked_add`.
//!   Outcome: returns `Ok(UnverifiedAbsentPlaintextSlice)`.
//!
//! Branches (`DecryptedPlaintextOutput::disclosure_mode`, `DecryptedPlaintextOutput::is_merkle_verified`, `DecryptedPlaintextOutput::is_cas_committable`, `DecryptedPlaintextOutput::plaintext_root`, and `DecryptedPlaintextOutput::verified_slice`):
//! - `BRANCH-DECRYPTED-PLAINTEXT-OUTPUT-VERIFIED-PUBLIC`: Condition: `self` matches `DecryptedPlaintextOutput::VerifiedPublic { plaintext_root, plaintext_slice }`.
//!   Decision: exhaustive `match` exposes `Public` disclosure mode, `true` for Merkle verification and CAS committability, `Some(plaintext_root.into_merkle_root())`, and `Some(plaintext_slice)` (`EC-07`).
//!   Dependency: `CtMerkle512Root::into_merkle_root`.
//!   Outcome: returns `PlaintextRootDisclosureMode::Public`, `true`, `true`, `Some(plaintext_root.into_merkle_root())`, and `Some(plaintext_slice)`.
//! - `BRANCH-DECRYPTED-PLAINTEXT-OUTPUT-VERIFIED-KEYED`: Condition: `self` matches `DecryptedPlaintextOutput::VerifiedKeyed { plaintext_root, plaintext_slice }`.
//!   Decision: exhaustive `match` exposes `Keyed` disclosure mode, `true` for Merkle verification, `false` for unkeyed public CAS committability, `Some(*plaintext_root)`, and `Some(plaintext_slice)` (`EC-07`).
//!   Dependency: none.
//!   Outcome: returns `PlaintextRootDisclosureMode::Keyed`, `true`, `false`, `Some(*plaintext_root)`, and `Some(plaintext_slice)`.
//! - `BRANCH-DECRYPTED-PLAINTEXT-OUTPUT-UNVERIFIED-ABSENT`: Condition: `self` matches `DecryptedPlaintextOutput::UnverifiedAbsent { .. }`.
//!   Decision: exhaustive `match` exposes `Absent` disclosure mode, `false` for Merkle verification and CAS committability, `None` for `plaintext_root`, and `None` for `verified_slice` (`EC-07`).
//!   Dependency: none.
//!   Outcome: returns `PlaintextRootDisclosureMode::Absent`, `false`, `false`, `None`, and `None`.
//!
//! Branches (`ConsumptionStageExecutionContext::new`):
//! - `BRANCH-EXECUTION-CONTEXT-VALID`: Condition: called with already-validated `ExecutionStageIdempotencyKey` and `InputFingerprint` from [`boundary_wrappers::idempotency_primitives`].
//!   Decision: binds per-run non-`SagaRun` correlation key and secret-safe input fingerprint directly with zero fallible re-validation.
//!   Dependency: none.
//!   Outcome: returns `ConsumptionStageExecutionContext`.
//!
//! Branches (`MemoryOnlySingleUseDecryptSecret::try_new`, `form_descriptor`, and `into_inner`):
//! - `BRANCH-MEMORY-ONLY-SINGLE-USE-REFUSED`: Condition: `params.wrapper.form_descriptor().custody_class() != Some(SecretCustodyClass::MemoryOnly)` or `params.wrapper.form_descriptor().material_kind()` is neither `Some(SecretMaterialKind::PieceGroupKey)` nor `Some(SecretMaterialKind::DerivedKeyMaterial)`.
//!   Decision: refuses public, custody-protected, or non-decrypt single-use wrappers so illegal custody classes never enter `ConsumptionDecryptSingleUseInputs` (`CR-07`, `EC-08`).
//!   Dependency: `SingleUseWrapper::form_descriptor`, `SingleUseFormDescriptor::custody_class`, and `SingleUseFormDescriptor::material_kind`.
//!   Outcome: returns `Err(MemoryOnlySingleUseDecryptSecretError)` carrying `ConsumptionDeclarationError::NonMemoryOnlySingleUseFormRefused { actual_form }` and `params.wrapper` unconsumed.
//! - `BRANCH-MEMORY-ONLY-SINGLE-USE-VALID`: Condition: `params.wrapper.form_descriptor().custody_class() == Some(SecretCustodyClass::MemoryOnly)` and `params.wrapper.form_descriptor().material_kind()` is `Some(SecretMaterialKind::PieceGroupKey)` or `Some(SecretMaterialKind::DerivedKeyMaterial)`.
//!   Decision: admits move-only validated `MemoryOnlySingleUseDecryptSecret` exposing `form_descriptor` and `into_inner` without reading or copying secret bytes (`CR-07`, `EC-08`).
//!   Dependency: `SingleUseWrapper::form_descriptor`, `SingleUseFormDescriptor::custody_class`, and `SingleUseFormDescriptor::material_kind`.
//!   Outcome: returns `Ok(MemoryOnlySingleUseDecryptSecret)`.
//!
//! Branches (`MemoryOnlySingleUseDecryptSecretError::reason`, `into_unconsumed`, `fmt`, and `std::error::Error::source`):
//! - `BRANCH-MEMORY-ONLY-SINGLE-USE-ERROR-INTO-UNCONSUMED`: Condition: caller holds a `MemoryOnlySingleUseDecryptSecretError` and calls `into_unconsumed`.
//!   Decision: consumes the error by value and moves out `unconsumed` without cloning or exposing secret bytes (`CR-07`).
//!   Dependency: none.
//!   Outcome: returns the unconsumed `SingleUseWrapper` by move.
//! - `BRANCH-MEMORY-ONLY-SINGLE-USE-ERROR-DIAGNOSTIC`: Condition: `MemoryOnlySingleUseDecryptSecretError` is formatted via `Debug` or `Display`.
//!   Decision: renders `reason` and the form-descriptor-only rendering of `unconsumed` without reading or emitting secret bytes (`CR-07`).
//!   Dependency: `ConsumptionDeclarationError::fmt`, `SingleUseWrapper::fmt`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes secret-free diagnostic output and returns `std::fmt::Result`.
//! - `BRANCH-MEMORY-ONLY-SINGLE-USE-ERROR-SOURCE`: Condition: `MemoryOnlySingleUseDecryptSecretError` is queried via `reason` or `std::error::Error::source`.
//!   Decision: borrows the carried `reason` without touching `unconsumed`.
//!   Dependency: none.
//!   Outcome: returns `&ConsumptionDeclarationError` from `reason` and `Some(&self.reason)` from `source`.
//!
//! Branches (`ConsumptionDecryptSingleUseInputs::form_descriptor`, and `std::fmt::Debug` and `std::fmt::Display` on every move-only carrier):
//! - `BRANCH-SINGLE-USE-INPUTS-FORM-DESCRIPTOR-ONLY`: Condition: `ConsumptionDecryptSingleUseInputs` is queried via `form_descriptor(&self)`, or it or any other move-only carrier, input, output, or payload type of this folder is formatted via `Debug` or `Display` (including inside `consumption-stage-port/error`).
//!   Decision: exhaustive `match` projects the carried `SingleUseFormDescriptor` (mapping `EncapsulatedKey` via `IdentityScope::to_single_use_form_descriptor(SecretFormDescriptor::DerivedKeyMaterial { declared_byte_length })` using `BYTES64_ENCAPSULATED_KEY_ENCODED_BYTES`, `BLS12_381_ENCAPSULATED_KEY_ENCODED_BYTES`, or `BN254_ENCAPSULATED_KEY_ENCODED_BYTES` by `EncapsulatedKeyFormDescriptor`, `PieceGroupKey` via `SingleUseFormDescriptor::Unscoped { secret_form: SecretFormDescriptor::PieceGroupKey { declared_byte_length: PIECE_GROUP_KEY_ENCODED_BYTES } }`, and `RawMemoryOnlySecret` via `MemoryOnlySingleUseDecryptSecret::form_descriptor`) and renders only form-descriptor metadata without reading, copying, or emitting raw secret bytes (`CR-07`, `EC-08`).
//!   Dependency: `SingleUseEncapsulatedKeyProduct::form_descriptor`, `SingleUsePieceGroupKeyProduct::form_descriptor`, `EncapsulatedKeyFormDescriptor::identity_scope`, `IdentityScope::to_single_use_form_descriptor`, `MemoryOnlySingleUseDecryptSecret::form_descriptor`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: returns `SingleUseFormDescriptor` or writes form-descriptor-only diagnostic output and returns `std::fmt::Result`.
//!
//! Branches (`IntervalZeroizationOutput::action`):
//! - `BRANCH-INTERVAL-ZEROIZATION-OUTPUT-ACTION`: Condition: any `IntervalZeroizationOutput` variant (`Continued`, `StoppedNewAttempts`, `DestroyedAtHardTier`, `PurgedForRevokedDevice`) is queried via `action(&self)`.
//!   Decision: exhaustive `match` maps each variant to its matching `IntervalZeroizationAction` (`ContinueAttempts`, `StopNewAttemptsRetainDecryptState`, `DestroyDecryptMaterialRetainPersistentCustody`, `PurgeEnvelopesAndDecryptMaterialForRevokedDevice`) with zero retained decrypt material representable on `DestroyedAtHardTier` or `PurgedForRevokedDevice` (`EC-04`, `EC-08`).
//!   Dependency: none.
//!   Outcome: returns the matching `IntervalZeroizationAction`.
//!
//! Branches (`ConsumptionDeclarationError::fmt` for `std::fmt::Display`):
//! - `BRANCH-ERROR-DISPLAY-DELEGATED`: Condition: `self` equals `ConsumptionDeclarationError::DeploymentIdentity(inner)` formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` delegates formatting to `DeploymentIdentityError::fmt` without altering or dropping the callee diagnostic (`CR-07`).
//!   Dependency: `DeploymentIdentityError::fmt` and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes the delegated secret-free diagnostic message and returns `std::fmt::Result`.
//! - `BRANCH-ERROR-DISPLAY-DIRECT-SECRET-FREE`: Condition: `self` is any direct validation variant originating in `consumption-stage-port/declaration` formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` formats diagnostic text strictly from closed identifiers, form descriptors, and integer bounds without reading or emitting raw secret bytes (`CR-07`).
//!   Dependency: closed identifier `name`, `SingleUseFormDescriptor::fmt`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.
//!
//! Branches (`ConsumptionDeclarationError::source` for `std::error::Error`):
//! - `BRANCH-ERROR-SOURCE-DELEGATED`: Condition: `self` equals `ConsumptionDeclarationError::DeploymentIdentity(inner)`.
//!   Decision: exhaustive `match` exposes the underlying callee error unchanged via `std::error::Error::source`.
//!   Dependency: none.
//!   Outcome: returns `Some(inner)`.
//! - `BRANCH-ERROR-SOURCE-DIRECT`: Condition: `self` is any direct validation variant originating in `consumption-stage-port/declaration`.
//!   Decision: exhaustive `match` reports no inner error source.
//!   Dependency: none.
//!   Outcome: returns `None`.

mod carriers_and_error;
mod error_fmt;
mod forms;
mod forms_decrypt;
mod identifiers;
mod identifiers_policy_and_slots;
mod interface;
mod interface_carriers_and_error;
mod interface_context_and_plan;
mod interface_forms;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_carriers;
#[cfg(any(test, feature = "test-support"))]
mod mock_context_and_policies;
#[cfg(any(test, feature = "test-support"))]
mod mock_plan_and_declaration;
mod plan_and_declaration;
mod policies_and_context;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_backoff_and_zeroization;
#[cfg(test)]
mod test_carriers_and_error;
#[cfg(test)]
mod test_context_and_policies;
#[cfg(test)]
mod test_forms;
#[cfg(test)]
mod test_forms_auth_and_decrypt;
#[cfg(test)]
mod test_plan_and_declaration;

pub use self::interface::{
    AcquisitionSourceKind, AcquisitionSourceKindAdmissionReturn,
    AttemptAuthorizationFormDescriptor, AttemptAuthorizationFormParams,
    AttemptAuthorizationFormReturn, AttemptAuthorizationOutput, AttemptAuthorizationResult,
    AttemptContext, AttemptContextConstructorParams, AttemptContextFormSummary,
    AttemptContextReturn, AuthorizationDecisionKind, AuthorizationDecisionKindAdmissionReturn,
    AuthorizeAttemptInput, ConsumptionCrashRepetition, ConsumptionCrashRepetitionAdmissionReturn,
    ConsumptionCrossSlotRelation, ConsumptionCrossSlotRelationAdmissionReturn,
    ConsumptionDeclarationDomain, ConsumptionDeclarationDomainAdmissionReturn,
    ConsumptionDeclarationError, ConsumptionDecryptSingleUseInputs,
    ConsumptionEffectClassification, ConsumptionEffectClassificationAdmissionReturn,
    ConsumptionInnerFamilyKind, ConsumptionInnerFamilyKindAdmissionReturn, ConsumptionInputSlot,
    ConsumptionInputSlotAdmissionReturn, ConsumptionOperationKind,
    ConsumptionOperationKindAdmissionReturn, ConsumptionOutputFormDescriptor,
    ConsumptionOutputInheritance, ConsumptionOutputSlot, ConsumptionOutputSlotAdmissionReturn,
    ConsumptionPostAdmissionRefusal, ConsumptionPostAdmissionRefusalAdmissionReturn,
    ConsumptionStageExecutionContext, ConsumptionStageExecutionContextParams,
    ConsumptionStageIdentifier, ConsumptionStageIdentifierAdmissionReturn, ConsumptionStageInput,
    ConsumptionStageMemberDeclaration, ConsumptionStageMemberDeclarationConstructorParams,
    ConsumptionStageMemberDeclarationReturn, ConsumptionStageOutput, ConsumptionStagePayload,
    ConsumptionStagePlanParams, ConsumptionStagePlanParamsConstructorParams,
    ConsumptionStagePlanParamsReturn, DecryptAndZeroizationFormDescriptor,
    DecryptAndZeroizationFormParams, DecryptAndZeroizationFormReturn, DecryptedPieceGroupOutput,
    DecryptedPlaintextOutput, DecryptedPlaintextOutputForm, DeviceAuthorizationStatus,
    DeviceAuthorizationStatusAdmissionReturn, EvaluateIntervalZeroizationInput,
    HardZeroizationPolicy, HardZeroizationPolicyConstructorParams, HardZeroizationPolicyReturn,
    IntervalTransitionParams, IntervalZeroizationAction, IntervalZeroizationActionAdmissionReturn,
    IntervalZeroizationOutput, MAX_ATTEMPT_BATCH_SIZE, MAX_BACKOFF_CEILING_DELAY_MILLIS,
    MAX_BACKOFF_INITIAL_DELAY_MILLIS, MAX_DECRYPT_PIECE_RANGE_COUNT, MAX_JITTER_BASIS_POINTS,
    MAX_PENDING_SETTLEMENT_DEADLINE_MILLIS, MAX_PENDING_SETTLEMENT_RETRY_ATTEMPTS,
    MAX_QUORUM_CONFIGURED_NODES, MIN_ATTEMPT_BATCH_SIZE, MIN_ATTEMPT_FRESHNESS_WINDOW_SECONDS,
    MIN_BACKOFF_DELAY_MILLIS, MIN_DECRYPT_PIECE_RANGE_COUNT, MIN_JITTER_BASIS_POINTS,
    MIN_PENDING_SETTLEMENT_RETRY_ATTEMPTS, MIN_QUORUM_CONFIGURED_NODES,
    MIN_QUORUM_REQUIRED_AGREEMENTS, MIN_SETTLEMENT_REFERENCE_ORDINAL,
    MemoryOnlySingleUseDecryptSecret, MemoryOnlySingleUseDecryptSecretError,
    MemoryOnlySingleUseDecryptSecretParams, MemoryOnlySingleUseDecryptSecretReturn,
    PendingSettlementBackoffBounds, PendingSettlementBackoffParams, PendingSettlementBackoffReturn,
    PieceAcquisitionReceiptFormDescriptor, PieceAcquisitionReceiptFormParams,
    PieceAcquisitionReceiptFormReturn, PreDecapsulationReceiptFormDescriptor,
    PreDecapsulationReceiptFormParams, PreDecapsulationReceiptFormReturn, QuorumAgreementOutcome,
    QuorumAgreementOutcomeAdmissionReturn, QuorumNodeTallyParams, QuorumTallyEvaluationReturn,
    QuorumViewPolicy, QuorumViewPolicyConstructorParams, QuorumViewPolicyReturn,
    RetryDelayCeilingReturn, SETTLEMENT_REFERENCE_DIGEST_BYTES, SettlementReference,
    SettlementReferenceConstructorParams, SettlementReferenceReturn,
    UnverifiedAbsentPlaintextSlice, UnverifiedAbsentPlaintextSliceConstructorParams,
    UnverifiedAbsentPlaintextSliceReturn, UnwrapAndDecryptGroupInput,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    AttemptAuthorizationFormParamsOverrides, AttemptAuthorizationOutputOverrides,
    AttemptAuthorizationResultOverrides, AttemptContextConstructorParamsOverrides,
    AttemptContextFormSummaryOverrides, AuthorizeAttemptInputOverrides,
    ConsumptionOutputInheritanceOverrides, ConsumptionStageExecutionContextParamsOverrides,
    ConsumptionStageMemberDeclarationConstructorParamsOverrides, ConsumptionStagePayloadOverrides,
    ConsumptionStagePlanParamsConstructorParamsOverrides, DecryptAndZeroizationFormParamsOverrides,
    DecryptedPieceGroupOutputOverrides, EvaluateIntervalZeroizationInputOverrides,
    HardZeroizationPolicyConstructorParamsOverrides, IntervalTransitionParamsOverrides,
    MemoryOnlySingleUseDecryptSecretErrorOverrides,
    MemoryOnlySingleUseDecryptSecretParamsOverrides, PendingSettlementBackoffParamsOverrides,
    PieceAcquisitionReceiptFormParamsOverrides, PreDecapsulationReceiptFormParamsOverrides,
    QuorumNodeTallyParamsOverrides, QuorumViewPolicyConstructorParamsOverrides,
    SettlementReferenceConstructorParamsOverrides,
    UnverifiedAbsentPlaintextSliceConstructorParamsOverrides, UnwrapAndDecryptGroupInputOverrides,
    build_attempt_authorization_form_descriptor, build_attempt_authorization_form_params,
    build_attempt_authorization_output, build_attempt_authorization_result, build_attempt_context,
    build_attempt_context_constructor_params, build_attempt_context_form_summary,
    build_authorize_attempt_input, build_consumption_output_inheritance,
    build_consumption_stage_execution_context, build_consumption_stage_execution_context_params,
    build_consumption_stage_member_declaration,
    build_consumption_stage_member_declaration_constructor_params, build_consumption_stage_payload,
    build_consumption_stage_plan_params, build_consumption_stage_plan_params_constructor_params,
    build_decrypt_and_zeroization_form_descriptor, build_decrypt_and_zeroization_form_params,
    build_decrypted_piece_group_output, build_evaluate_interval_zeroization_input,
    build_hard_zeroization_policy, build_hard_zeroization_policy_constructor_params,
    build_interval_transition_params, build_memory_only_single_use_decrypt_secret,
    build_memory_only_single_use_decrypt_secret_error,
    build_memory_only_single_use_decrypt_secret_params, build_pending_settlement_backoff_bounds,
    build_pending_settlement_backoff_params, build_piece_acquisition_receipt_form_descriptor,
    build_piece_acquisition_receipt_form_params, build_pre_decapsulation_receipt_form_descriptor,
    build_pre_decapsulation_receipt_form_params, build_quorum_node_tally_params,
    build_quorum_view_policy, build_quorum_view_policy_constructor_params,
    build_settlement_reference, build_settlement_reference_constructor_params,
    build_unverified_absent_plaintext_slice,
    build_unverified_absent_plaintext_slice_constructor_params,
    build_unwrap_and_decrypt_group_input,
};
