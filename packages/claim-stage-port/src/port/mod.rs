//! Dynamically dispatchable `Send`-future `IClaimStagePort` trait, validated single-use and public input/output boundary envelopes, explicit-nonce deduplication identity, settlement-observation surface, and form-descriptor projections for First-Finder-independent `CT-CLAIM-VOUCHER-V1` escrow claim settlement, claimant parameter-set registration, zero-re-encryption sidecar addition, successor-deployment publication, voluntary credential migration, and zero-entitlement parameter-set retirement without leaking concrete or adapter types (`PC-03` to `PC-07`, `CD-06`, `LC-09`, `X33`).
//!
//! Cross-references [`crate::declaration`], [`crate::error`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::swarm_locators`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`].
//!
//! This family-port folder owns the cohesive dynamically dispatchable `Send`-future `IClaimStagePort` interface and every boundary parameter, payload, input, output, deduplication-identity, and settlement-observation type crossing between `claim-stage-port/call`, `claim-stage-port/reconcile`, stage concretes (`concrete-claim-stage`), and `plan-orchestrator`, with zero concrete, adapter, vendor, or process-boundary dependencies and zero `port_substitute` export (`claim-stage-port` is an in-process application stage family).
//! `IClaimStagePort` requires `Send + Sync`, imposes no `Sized` bound, declares no associated constants, associated types, generic methods, `async fn`, or `impl Trait` opaque returns, borrows `&self` by shared reference, takes only `(params, payload)` per call, and returns `ClaimStageOutput` or `ClaimStageSettlementObservation` vs `ClaimStageError` directly inside named heap-allocated `Send`-future aliases with no per-function return wrapper.
//! Every single-use input container (`ClaimEscrowInput`, `AddSidecarInput`, `PublishSuccessorInput`, `ReplaceCredentialInput`, `RetireParameterSetInput`, `ClaimStageInput`, `ClaimStageInvocationEnvelope`, `ClaimStagePayload`) is move-only (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`), renders form descriptors alone in `Debug` and `Display` without reading secret or single-use payload bytes, projects exact `BTreeMap<ClaimStageInputSlot, ClaimStageInputFormDescriptor>` maps from closed form descriptors alone without decoding runtime payloads, and recovers all moved single-use wrappers unchanged via `ClaimStageError` (`crate::error`) on every construction or pre-effect refusal.
//! Every claim execution and reconciliation identity (`ClaimStageDeduplicationIdentity`) keys anti-replay strictly on explicit `IntentNonce` and `(verifier_key_id, VoucherNonce)` identifiers (`X33`), never on signature bytes, and omits every First-Finder actor, portal component, or stored maintainer commitment or salt (`PC-04`).
//! No production type in this folder implements `Default`.
//!
//! Requirements:
//! - `PC-03`
//! - `PC-04`
//! - `PC-05`
//! - `PC-06`
//! - `PC-07`
//! - `CD-06`
//! - `LC-09`
//! - `X33`
//!
//! Architectural surface — bounds, closed observation identifier, validation error, and explicit-nonce deduplication identity (with zero shared prefix or suffix across any closed enum's variants):
//! - Bounds constants:
//!   - `MAX_SIDECAR_ENTRIES_PER_BUNDLE` (`usize = MAX_RECOVERED_PIECE_GROUP_KEYS`, `1_024_usize` reusing [`crate::error`]), bounding per-bundle `SidecarEntryProduct` heap allocation while providing fourfold headroom over a `1 GiB` deployment partitioned into `256` `4 MiB` `PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES` piece groups (`LC-09`).
//!   - `MAX_SUCCESSOR_SIDECAR_LOCATORS` (`usize = 256_usize`), matching `MAX_LIVE_PARAMETER_SETS_PER_ASSET * MAX_LOCATORS_PER_SWARM_OBJECT` (`32 * 8`) across [`crate::declaration`] and [`protocol_products::compatibility_suite`] to bound total reported sidecar locators on `SuccessorHashCardOutput` (`PC-05`, `CD-06`, `LC-09`).
//! - Closed observation-kind identifier `ClaimStageObservationKind` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `Unrecorded`, `SettledOutput`, `RefusedOutcome`):
//!   - Publishes `ALL: [Self; 3]` in strictly ascending derived `Ord` and nonzero `wire_code` order (`1_u8..=3_u8`, reserving `0_u8` outside `ALL` so zero-initialized memory and padding bytes never alias a valid variant), total lowercase snake-case `const fn name(self) -> &'static str` (`"unrecorded"`, `"settled_output"`, `"refused_outcome"`), boundary text admission `try_from_name(name: &str) -> ClaimStageObservationKindAdmissionReturn` (`TryFrom<&str>`), `const fn wire_code(self) -> u8`, and boundary wire-code admission `try_from_wire_code(wire_code: u8) -> ClaimStageObservationKindAdmissionReturn` (`TryFrom<u8>`, `ClaimStageObservationKindAdmissionReturn = Result<ClaimStageObservationKind, ClaimStagePortValidationError>`).
//! - Non-single-use value and output validation error `ClaimStagePortValidationError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc`, zero raw secret bytes, `std::error::Error::source` returning `None`):
//!   - Observation-kind and key-record variants: `UnrecognizedObservationKindName { unrecognized_name: String }`, `InvalidObservationKindWireCode { wire_code: u8 }`, `ZeroVerifierKeyId`, `DisallowedVerifierKeyScheme { form_descriptor: HandshakeKeyCommitmentFormDescriptor, scheme_id: SignatureSchemeId }`, and `InvalidVerifierKeyValidityWindow { valid_from_unix_seconds: u64, valid_until_unix_seconds: u64 }`.
//!   - Deduplication-identity, sidecar-bundle, and hash-card-slot variants: `PrincipalNamespaceMismatch { caip2_namespace: Caip2ChainNamespace, principal_form: PrincipalIdFormDescriptor }`, `MissingVoucherSpendKey`, `UnexpectedVoucherSpendKey { operation: ClaimStageOperation }`, `InvalidSidecarRootRole { actual_role: MerkleObjectRole }`, `LocatorCountOutOfBounds { min_count: usize, max_count: usize, actual_count: usize }`, `InvalidLocatorScope { expected_scope: SwarmLocatorScope, actual_scope: SwarmLocatorScope }`, `MixedSwarmLocatorForms`, `DuplicateSwarmLocator`, `SidecarEntryCountOutOfBounds { min_count: usize, max_count: usize, actual_count: usize }`, `MixedSidecarEntryForms`, and `HashCardDisclosureDisallowed { hash_card_form: DeploymentHashCardFormDescriptor, disclosure_mode: PlaintextRootDisclosureMode }`.
//!   - Output-validation variants (receipt and handover): `ZeroSettlementTimestamp`, `ClaimedDeploymentCountOutOfBounds { min_count: usize, max_count: usize, actual_count: usize }`, `DuplicateClaimedDeploymentId`, `InvalidClaimSetRootRole { actual_role: MerkleObjectRole }`, `LiveParameterSetCountOutOfBounds { actual_count: u16, min_count: u16, max_count: u16 }`, `InvalidHandoverAcceptancePolicy { actual_policy: IssuanceHandoverPolicy }`, `InvalidHandoverAcceptanceCustodyMode { actual_mode: OutputSlotCustodyMode }`, `StatementProofMismatch`, and `EnvelopeMismatch`.
//!   - Output-validation variants (sidecar, successor, migration, and retirement): `InvalidAddedSidecarMutationPolicy { actual_policy: SidecarMutationPolicy }`, `InvalidPlaintextRootRole { actual_role: MerkleObjectRole }`, `InvalidCiphertextRootRole { actual_role: MerkleObjectRole }`, `CoveredParameterSetCountOutOfBounds { min_count: usize, max_count: usize, actual_count: usize }`, `DuplicateCoveredParameterSetDigest`, `InvalidReplacementDeliveryPurpose { actual_purpose: DeliveryPurpose }`, `InvalidReplacementIntervalForm { actual_form: IntervalIndexFormDescriptor }`, `InvalidRetirementLifecycleAction { actual_action: ParameterSetLifecycleAction }`, and `NonZeroRemainingLiveEntitlements { remaining_live_entitlement_count: u64 }`.
//! - Validated non-single-use port value objects (private fields, zero production `Default`, explicit `try_new` admission):
//!   - `ClaimVerifierKeyRecord` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`), constructed via `ClaimVerifierKeyRecord::try_new(params: ClaimVerifierKeyRecordConstructorParams) -> ClaimVerifierKeyRecordReturn` (`Result<ClaimVerifierKeyRecord, ClaimStagePortValidationError>`):
//!     - Carries `verifier_key_id: [u8; BYTES64_IDENTIFIER_BYTES]` (refusing `[0_u8; 64]`), `commitment: HandshakeKeyCommitment` ([`protocol_products::key_commitment`]), `verifier_scheme: SignatureSchemeId` (enforcing `commitment.form_descriptor().admits_scheme(verifier_scheme)`), `status_policy: VerifierKeyStatusPolicy` (`ActiveWithinWindow` from [`crate::declaration`]), `valid_from_unix_seconds: u64` (`>= 1`), and `valid_until_unix_seconds: u64` (`> valid_from_unix_seconds`, `PC-07`).
//!     - Exposes `const fn verifier_key_id(&self) -> &[u8; BYTES64_IDENTIFIER_BYTES]`, `const fn commitment(&self) -> &HandshakeKeyCommitment`, `const fn verifier_scheme(&self) -> SignatureSchemeId`, `const fn status_policy(&self) -> VerifierKeyStatusPolicy`, `const fn valid_from_unix_seconds(&self) -> u64`, `const fn valid_until_unix_seconds(&self) -> u64`, `const fn contains_timestamp(&self, unix_seconds: u64) -> bool` (`unix_seconds >= valid_from_unix_seconds && unix_seconds <= valid_until_unix_seconds`), and `const fn input_form_descriptor(&self) -> ClaimStageInputFormDescriptor`.
//!   - `ClaimVoucherSpendKey` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), constructed via `ClaimVoucherSpendKey::try_new(params: ClaimVoucherSpendKeyConstructorParams) -> ClaimVoucherSpendKeyReturn` (`Result<ClaimVoucherSpendKey, ClaimStagePortValidationError>`):
//!     - Pairs non-zero `verifier_key_id: [u8; BYTES64_IDENTIFIER_BYTES]` with explicit `voucher_nonce: VoucherNonce` (from [`protocol_products::intent_and_voucher_forms`], `>= MIN_VOUCHER_NONCE_VALUE` from [`crate::declaration`]) for signature-byte-independent voucher anti-replay tracking (`PC-03`, `PC-07`, `X33`).
//!     - Exposes `const fn verifier_key_id(&self) -> &[u8; BYTES64_IDENTIFIER_BYTES]` and `const fn voucher_nonce(&self) -> VoucherNonce`.
//!   - `ClaimStageDeduplicationIdentity` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), constructed via `ClaimStageDeduplicationIdentity::try_new(params: ClaimStageDeduplicationIdentityConstructorParams) -> ClaimStageDeduplicationIdentityReturn` (`Result<ClaimStageDeduplicationIdentity, ClaimStagePortValidationError>`):
//!     - Pairs `operation: ClaimStageOperation`, `caip2_chain_id: Caip2ChainId`, `acting_identity: PrincipalId` (enforcing `Eip155 <-> EvmBytes20` and `ChainPq <-> ProtocolBytes64`), `intent_nonce: IntentNonce`, and `voucher_spend: Option<ClaimVoucherSpendKey>` (required `Some` solely when `operation.requires_claim_voucher()` is `true`, and `None` on all other operations), carrying zero signature bytes (`X33`).
//!     - Exposes `const fn operation(&self) -> ClaimStageOperation`, `const fn caip2_chain_id(&self) -> &Caip2ChainId`, `const fn acting_identity(&self) -> &PrincipalId`, `const fn intent_nonce(&self) -> IntentNonce`, and `const fn voucher_spend(&self) -> Option<ClaimVoucherSpendKey>`.
//!   - `ClaimStageEscrowHashCardSlot` (`Clone`, `Debug`, `PartialEq`, `Eq`), constructed via `ClaimStageEscrowHashCardSlot::try_new(params: ClaimStageEscrowHashCardSlotConstructorParams) -> ClaimStageEscrowHashCardSlotReturn` (`Result<ClaimStageEscrowHashCardSlot, ClaimStagePortValidationError>`):
//!     - Pairs `hash_card: DeploymentHashCardProduct` ([`protocol_products::compatibility_suite`]) with closed slot form descriptors (`statement_form: CompatibilityStatementFormDescriptor`, `chain_forms: SuiteChainFormsIdentifier`, `geometry_form: PieceGeometryForm`, `plaintext_disclosure: PlaintextRootDisclosureMode`), enforcing `hash_card.form_descriptor().admits_disclosure_mode(plaintext_disclosure)` so `ClaimStageInputFormDescriptor::EscrowHashCard` is computable without decoding runtime hash-card bytes (`PC-05`, `CD-06`, `LC-09`).
//!     - Exposes `const fn hash_card(&self) -> &DeploymentHashCardProduct`, `const fn statement_form(&self) -> CompatibilityStatementFormDescriptor`, `const fn chain_forms(&self) -> SuiteChainFormsIdentifier`, `const fn geometry_form(&self) -> PieceGeometryForm`, `const fn plaintext_disclosure(&self) -> PlaintextRootDisclosureMode`, and `const fn input_form_descriptor(&self) -> ClaimStageInputFormDescriptor`.
//!   - `ClaimStageSidecarBundle` (`Clone`, `Debug`, `PartialEq`, `Eq`), constructed via `ClaimStageSidecarBundle::try_new(params: ClaimStageSidecarBundleConstructorParams) -> ClaimStageSidecarBundleReturn` (`Result<ClaimStageSidecarBundle, ClaimStagePortValidationError>`):
//!     - Pairs `parameter_set_digest: ParameterSetDigest`, `sidecar_root: MerkleRootProduct` (requiring `sidecar_root.form().role() == MerkleObjectRole::Sidecar`), `sidecar_locators: Vec<SwarmLocatorProduct>` (`1..=MAX_LOCATORS_PER_SWARM_OBJECT`, all `SwarmLocatorScope::DeploymentSidecar`, uniform `SwarmLocatorForm`, duplicate-free), `sidecar_entries: Vec<SidecarEntryProduct>` (`1..=MAX_SIDECAR_ENTRIES_PER_BUNDLE`, uniform `SidecarEntryFormDescriptor`), and `mutation_policy: SidecarMutationPolicy` (`LC-09`, `PC-05`, `CD-06`).
//!     - Exposes `const fn parameter_set_digest(&self) -> &ParameterSetDigest`, `const fn sidecar_root(&self) -> &MerkleRootProduct`, `fn sidecar_locators(&self) -> &[SwarmLocatorProduct]`, `fn sidecar_entries(&self) -> &[SidecarEntryProduct]`, `const fn mutation_policy(&self) -> SidecarMutationPolicy`, and `fn input_form_descriptor(&self) -> ClaimStageInputFormDescriptor`.
//!
//! Architectural surface — move-only single-use stage inputs, invocation envelope, port params/payload, move-only stage outputs, settlement observation, `IClaimStagePort`, and `test-support` builders:
//! - Move-only single-use stage inputs (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, form-descriptor-only `Debug` and `Display` rendering zero secret or single-use payload bytes, `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`):
//!   - Every move-only stage input's `try_new` returns `Result<Self, ClaimStageError>` (never dropping moved single-use wrappers on refusal: every validation failure constructs `ClaimStageError::pre_effect_refusal` over [`crate::error`] naming the offending `ClaimStageSlot` and returning all single-use inputs intact inside `ClaimStageUnconsumedInputs`).
//!   - `ClaimEscrowHandoverInput` (public fields `{ pub issuance_secret: IssuanceSecretProduct, pub recipient_envelope_key: EnvelopePublicKeyProduct, pub compatibility_statement: DeliveryStatementProduct, pub compatibility_proof: DeliveryProofProduct }`): pairs `CD-06` optional encrypted escrow issuance-secret handover with its compatibility proof so an unpaired secret or proof is unrepresentable (`HandoverSecret` + `HandoverProof`).
//!   - `ClaimEscrowInput`, constructed via `ClaimEscrowInput::try_new(params: ClaimEscrowInputConstructorParams) -> ClaimEscrowInputReturn` (`Result<ClaimEscrowInput, ClaimStageError>`):
//!     - Holds `voucher: ClaimVoucherProduct`, `proof_class: ClaimProofClassIdentifier`, `claim_set_root_codec: MerkleCodecKind`, `intent: SignedIntentProduct`, `claimant_parameter_set: ParameterSetProduct`, `claimant_pq_anchor: PqKeyCommitment`, `verifier_key: ClaimVerifierKeyRecord`, `classical_verifier_key: Option<ClaimVerifierKeyRecord>`, `escrow_hash_cards: Vec<ClaimStageEscrowHashCardSlot>` (`1..=MAX_CLAIM_SET_RECORD_COUNT`), and `handover: Option<ClaimEscrowHandoverInput>` (`PC-03` to `PC-07`, `CD-06`, `X33`).
//!     - Validates `voucher.form_descriptor()` and `intent.form_descriptor()` chain alignment (`BaseDualSigned <-> EvmEip712` requiring `classical_verifier_key.is_some()` with distinct `verifier_key_id`; `PqPureMlDsa87 <-> PqNativeMlDsa87` requiring `classical_verifier_key.is_none()`), `verifier_key.verifier_scheme() == SignatureSchemeId::MlDsa87`, `escrow_hash_cards` count in `1..=MAX_CLAIM_SET_RECORD_COUNT` with uniform `ClaimStageInputFormDescriptor::EscrowHashCard` and chain alignment (`Eip155 <-> Evm`, `ChainPq <-> ChainPq`), and when `handover` is `Some`, `compatibility_statement.form_descriptor().expected_proof_form() == compatibility_proof.form_descriptor()` and `issuance_secret.form_descriptor().identity_scope() == IdentityScope::Asset` (`CD-06`, `PC-03` to `PC-07`).
//!     - Exposes borrow readers, `fn input_slot_forms(&self) -> BTreeMap<ClaimStageInputSlot, ClaimStageInputFormDescriptor>`, and consuming `fn into_unconsumed_inputs(self) -> ClaimStageUnconsumedInputs` returning `ClaimStageUnconsumedInputs::ClaimEscrow(Box::new(ClaimEscrowUnconsumedInputs { voucher, intent, handover_secret }))`.
//!   - `AddSidecarInput`, constructed via `AddSidecarInput::try_new(params: AddSidecarInputConstructorParams) -> AddSidecarInputReturn` (`Result<AddSidecarInput, ClaimStageError>`):
//!     - Holds `intent: SignedIntentProduct`, `escrow_hash_card: ClaimStageEscrowHashCardSlot`, and `sidecar_bundle: ClaimStageSidecarBundle`, enforcing `sidecar_bundle.mutation_policy() == SidecarMutationPolicy::AppendForNewlyLiveSet` and chain alignment between `intent.form_descriptor().caip2_namespace()` and `escrow_hash_card.chain_forms()` (`LC-09`, `PC-05`, `CD-06`, `X33`).
//!     - Exposes borrow readers, `fn input_slot_forms(&self) -> BTreeMap<ClaimStageInputSlot, ClaimStageInputFormDescriptor>`, and consuming `fn into_unconsumed_inputs(self) -> ClaimStageUnconsumedInputs` returning `ClaimStageUnconsumedInputs::SignedIntentOnly(Box::new(intent))`.
//!   - `PublishSuccessorInput`, constructed via `PublishSuccessorInput::try_new(params: PublishSuccessorInputConstructorParams) -> PublishSuccessorInputReturn` (`Result<PublishSuccessorInput, ClaimStageError>`):
//!     - Holds `intent: SignedIntentProduct`, `escrow_hash_card: ClaimStageEscrowHashCardSlot`, `deployment_id: SingleUseDeploymentId`, `piece_geometry: PieceGeometryProduct`, `piece_group_keys: BoundedRecoveredPieceGroupKeys`, `content_terms: ContentTermsProduct`, `ciphertext_root: MerkleRootProduct`, `ciphertext_locators: Vec<SwarmLocatorProduct>`, `settlement_tier: SettlementTierIdentifier`, and `sidecar_bundles: Vec<ClaimStageSidecarBundle>` (`PC-05`, `CD-06`, `LC-09`, `X33`).
//!     - Validates chain alignment between `intent` and `escrow_hash_card`, every key in `piece_group_keys` matching `PieceGroupKeyFormDescriptor::from_counter_layout(piece_geometry.form().counter_layout())`, `ciphertext_root.form().role() == MerkleObjectRole::Ciphertext`, `ciphertext_locators` count in `1..=MAX_LOCATORS_PER_SWARM_OBJECT` with uniform `SwarmLocatorForm`, `DeploymentCiphertext` scope, and zero duplicates, and `sidecar_bundles` count in `MIN_LIVE_PARAMETER_SETS_AT_CLAIM..=MAX_LIVE_PARAMETER_SETS_PER_ASSET` (`2..=32`) with `SidecarMutationPolicy::FullLiveSetCoverage`, uniform `ClaimStageInputFormDescriptor::SidecarBundle`, and duplicate-free `parameter_set_digest` entries.
//!     - Exposes borrow readers, `fn input_slot_forms(&self) -> BTreeMap<ClaimStageInputSlot, ClaimStageInputFormDescriptor>`, and consuming `fn into_unconsumed_inputs(self) -> ClaimStageUnconsumedInputs` returning `ClaimStageUnconsumedInputs::PublishSuccessor(Box::new(PublishSuccessorUnconsumedInputs { intent, deployment_id, piece_group_keys }))`.
//!   - `ReplaceCredentialInput`, constructed via `ReplaceCredentialInput::try_new(params: ReplaceCredentialInputConstructorParams) -> ReplaceCredentialInputReturn` (`Result<ReplaceCredentialInput, ClaimStageError>`):
//!     - Holds `intent: SignedIntentProduct`, `escrow_hash_card: ClaimStageEscrowHashCardSlot`, `claimant_parameter_set: ParameterSetProduct`, `delivery_statement: DeliveryStatementProduct`, `delivery_proof: DeliveryProofProduct`, `target_envelope: EnvelopeProduct`, `entitlement_id: EntitlementId`, `target_interval: IntervalIndex`, `credential: SingleUseCredentialProduct`, `witness: ReissueWitnessProduct`, and `wrap_coins: WrapCoinsProduct` (`CD-06`, `X33`).
//!     - Validates chain alignment across `intent`, `escrow_hash_card`, and `entitlement_id` (`Eip155 <-> Evm <-> EvmUint256`; `ChainPq <-> ChainPq <-> ProtocolBytes64`), `target_interval.form_descriptor() == IntervalIndexFormDescriptor::PostGenesisPositive`, `delivery_statement.form_descriptor().expected_proof_form() == delivery_proof.form_descriptor()`, `delivery_statement.form_descriptor().admits_purpose(DeliveryPurpose::Replacement)`, `delivery_proof.form_descriptor().admits_purpose(DeliveryPurpose::Replacement)`, `delivery_statement.form_descriptor().envelope_form() == target_envelope.form_descriptor()`, `wrap_coins.form_descriptor().envelope_form() == target_envelope.form_descriptor()`, `witness.form_descriptor().witness_origin() == DeliveryPurpose::Replacement.witness_origin()`, and matching `credential_form` across `claimant_parameter_set`, `credential`, `witness`, and `delivery_statement`.
//!     - Exposes borrow readers, `fn input_slot_forms(&self) -> BTreeMap<ClaimStageInputSlot, ClaimStageInputFormDescriptor>`, and consuming `fn into_unconsumed_inputs(self) -> ClaimStageUnconsumedInputs` returning `ClaimStageUnconsumedInputs::ReplaceCredential(Box::new(ReplaceCredentialUnconsumedInputs { intent, credential, witness, wrap_coins }))`.
//!   - `RetireParameterSetInput`, constructed via `RetireParameterSetInput::try_new(params: RetireParameterSetInputConstructorParams) -> RetireParameterSetInputReturn` (`Result<RetireParameterSetInput, ClaimStageError>`):
//!     - Holds `intent: SignedIntentProduct`, `escrow_hash_card: ClaimStageEscrowHashCardSlot`, and `retiring_parameter_set_digest: ParameterSetDigest`, enforcing chain alignment between `intent` and `escrow_hash_card` (`LC-09`, `CD-06`, `X33`).
//!     - Exposes borrow readers, `fn input_slot_forms(&self) -> BTreeMap<ClaimStageInputSlot, ClaimStageInputFormDescriptor>`, and consuming `fn into_unconsumed_inputs(self) -> ClaimStageUnconsumedInputs` returning `ClaimStageUnconsumedInputs::SignedIntentOnly(Box::new(intent))`.
//!   - Closed stage input sum `ClaimStageInput` (`ClaimEscrow(Box<ClaimEscrowInput>)`, `AddSidecar(Box<AddSidecarInput>)`, `PublishSuccessor(Box<PublishSuccessorInput>)`, `ReplaceCredential(Box<ReplaceCredentialInput>)`, `RetireParameterSet(Box<RetireParameterSetInput>)`), exposing `const fn operation(&self) -> ClaimStageOperation`, `fn input_slot_forms(&self) -> BTreeMap<ClaimStageInputSlot, ClaimStageInputFormDescriptor>`, and consuming `fn into_unconsumed_inputs(self) -> ClaimStageUnconsumedInputs`.
//!   - Closed invocation envelope `ClaimStageInvocationEnvelope` (`Fresh(Box<ClaimStageInput>)`, `ResumeByKey`), exposing `const fn is_fresh(&self) -> bool`, `fn operation(&self) -> Option<ClaimStageOperation>`, `fn input_slot_forms(&self) -> Option<BTreeMap<ClaimStageInputSlot, ClaimStageInputFormDescriptor>>`, and consuming `fn into_unconsumed_inputs(self) -> ClaimStageUnconsumedInputs`.
//!   - Validated execution payload `ClaimStagePayload` (`!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug` and `Display`, `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`), constructed via `ClaimStagePayload::try_new(params: ClaimStagePayloadConstructorParams) -> ClaimStagePayloadReturn` (`Result<ClaimStagePayload, ClaimStageError>` over `ClaimStagePayloadConstructorParams { pub idempotency_key: ExecutionStageIdempotencyKey, pub envelope: ClaimStageInvocationEnvelope }`):
//!     - Enforces that `ExecutionIdempotencyScopeKind::SagaFinalizer` and `ExecutionIdempotencyScopeKind::SagaCompensation` keys carry `ClaimStageInvocationEnvelope::ResumeByKey` (refusing `Fresh` with `ClaimStageError::pre_effect_refusal` carrying `ClaimStagePreEffectRefusalDetail::KeyPayloadMismatch` and moved `envelope.into_unconsumed_inputs()` so provisional saga finalizers and compensations never re-consume fresh single-use inputs).
//!     - Exposes `const fn idempotency_key(&self) -> &ExecutionStageIdempotencyKey`, `const fn envelope(&self) -> &ClaimStageInvocationEnvelope`, `fn input_slot_forms(&self) -> Option<BTreeMap<ClaimStageInputSlot, ClaimStageInputFormDescriptor>>`, consuming `fn into_parts(self) -> ClaimStagePayloadParts` (`ClaimStagePayloadParts { pub idempotency_key: ExecutionStageIdempotencyKey, pub envelope: ClaimStageInvocationEnvelope }`), and consuming `fn into_unconsumed_inputs(self) -> ClaimStageUnconsumedInputs`.
//! - Port parameters and observation payload (`Clone`, `Debug`, `PartialEq`, `Eq`, zero production `Default`):
//!   - `ClaimStagePortParams { pub plan_params: ClaimStagePlanParameters }` (`PartialOrd`, `Ord`, `Hash`).
//!   - `ClaimStageObservationParams { pub plan_params: ClaimStagePlanParameters }` (`PartialOrd`, `Ord`, `Hash`).
//!   - `ClaimStageObservationPayload { pub idempotency_key: ExecutionStageIdempotencyKey, pub deduplication_identity: ClaimStageDeduplicationIdentity }` (`PartialOrd`, `Ord`, `Hash`).
//! - Validated stage outputs (`Send + Sync + 'static`, zero `Arc`/`Rc`, zero raw secret bytes, `Debug`, `PartialEq`, `Eq`):
//!   - `ClaimAuthorityReceiptOutput` (`Clone`, constructed via `ClaimAuthorityReceiptOutput::try_new(params: ClaimAuthorityReceiptOutputConstructorParams) -> ClaimAuthorityReceiptOutputReturn` over `Result<Self, ClaimStagePortValidationError>`):
//!     - Holds `voucher_form: ClaimVoucherFormDescriptor`, `spent_voucher_nonce: VoucherNonce`, `verifier_key_id: [u8; BYTES64_IDENTIFIER_BYTES]` (non-zero), `claimant_principal: PrincipalId` (matching `voucher_form.principal_form()`), `claimant_parameter_set_form: ParameterSetFormDescriptor`, `claimant_parameter_set_digest: ParameterSetDigest`, `compatibility_suite_id: CompatibilitySuiteId`, `claimed_deployment_ids: Vec<DeploymentId>` (`1..=MAX_CLAIM_SET_RECORD_COUNT`, duplicate-free), `claim_set_root: MerkleRootProduct` (`MerkleObjectRole::ClaimSet`), and `live_parameter_set_count: u16` (`MIN_LIVE_PARAMETER_SETS_AT_CLAIM..=MAX_LIVE_PARAMETER_SETS_PER_ASSET`).
//!     - Also holds settlement metadata `execution_scope: ExecutionIdempotencyScopeKind`, `custody_mode: OutputSlotCustodyMode`, `outcome_record_version: SettlementOutcomeRecordVersion`, `fencing_token: FencingToken`, and `settled_at_unix_millis: u64` (`>= MIN_ISSUED_AT_UNIX_MILLIS`), exposing borrow/`const fn` readers and `const fn output_form_descriptor(&self) -> ClaimStageOutputFormDescriptor`.
//!   - `ClaimHandoverAcceptanceOutput` (move-only `!Clone`, `!Copy` enforcing `OutputSlotCustodyMode::EncryptedSingleUseClaimOnce` single delivery by move, constructed via `ClaimHandoverAcceptanceOutput::try_new(params: ClaimHandoverAcceptanceOutputConstructorParams) -> ClaimHandoverAcceptanceOutputReturn` over `Result<Self, ClaimStagePortValidationError>`):
//!     - Holds `issuance_secret_form: IssuanceSecretFormDescriptor`, `handover_policy: IssuanceHandoverPolicy` (`EncryptedWithCompatibilityProof`), `envelope_algebra: EnvelopeAlgebraIdentifier`, `custody_mode: OutputSlotCustodyMode` (`EncryptedSingleUseClaimOnce`), `parameter_set_digest: ParameterSetDigest`, `encrypted_handover_envelope: EnvelopeProduct` (matching `envelope_algebra`), `verified_compatibility_statement: DeliveryStatementProduct`, and `verified_compatibility_proof: DeliveryProofProduct` (matching `verified_compatibility_statement.form_descriptor().expected_proof_form()`), exposing borrow/`const fn` readers and `const fn output_form_descriptor(&self) -> ClaimStageOutputFormDescriptor`.
//!   - `ClaimEscrowOutput` (move-only `!Clone`, `!Copy`; `{ pub authority_receipt: ClaimAuthorityReceiptOutput, pub handover_acceptance: Option<ClaimHandoverAcceptanceOutput> }`), exposing `fn output_slot_forms(&self) -> BTreeMap<ClaimStageOutputSlot, ClaimStageOutputFormDescriptor>`.
//!   - `AddedSidecarOutput` (`Clone`, constructed via `AddedSidecarOutput::try_new(params: AddedSidecarOutputConstructorParams) -> AddedSidecarOutputReturn` over `Result<Self, ClaimStagePortValidationError>`):
//!     - Holds `deployment_id: DeploymentId`, `parameter_set_digest: ParameterSetDigest`, `sidecar_entry_form: SidecarEntryFormDescriptor`, `sidecar_root: MerkleRootProduct` (`MerkleObjectRole::Sidecar`), `sidecar_locators: Vec<SwarmLocatorProduct>` (`1..=MAX_LOCATORS_PER_SWARM_OBJECT`, uniform `SwarmLocatorForm`, `DeploymentSidecar`, duplicate-free), `unchanged_ciphertext_root: MerkleRootProduct` (`MerkleObjectRole::Ciphertext`), `mutation_policy: SidecarMutationPolicy` (`AppendForNewlyLiveSet`), `fencing_token: FencingToken`, and `settled_at_unix_millis: u64` (`>= MIN_ISSUED_AT_UNIX_MILLIS`), exposing readers and `fn output_form_descriptor(&self) -> ClaimStageOutputFormDescriptor`.
//!   - `SuccessorHashCardOutput` (`Clone`, constructed via `SuccessorHashCardOutput::try_new(params: SuccessorHashCardOutputConstructorParams) -> SuccessorHashCardOutputReturn` over `Result<Self, ClaimStagePortValidationError>`):
//!     - Holds `hash_card: DeploymentHashCardProduct`, `deployment_id: DeploymentId`, `piece_geometry: PieceGeometryProduct`, `plaintext_root: MerkleRootProduct` (`MerkleObjectRole::Plaintext` with disclosure mode admitted by `hash_card.form_descriptor()`), `ciphertext_root: MerkleRootProduct` (`MerkleObjectRole::Ciphertext`), and `sidecar_entry_form: SidecarEntryFormDescriptor`.
//!     - Also holds `ciphertext_locators: Vec<SwarmLocatorProduct>` (`1..=MAX_LOCATORS_PER_SWARM_OBJECT`, uniform `SwarmLocatorForm`, `DeploymentCiphertext`, duplicate-free), `sidecar_locators: Vec<SwarmLocatorProduct>` (`1..=MAX_SUCCESSOR_SIDECAR_LOCATORS`, uniform `SwarmLocatorForm`, `DeploymentSidecar`, duplicate-free), `covered_parameter_set_digests: Vec<ParameterSetDigest>` (`MIN_LIVE_PARAMETER_SETS_AT_CLAIM..=MAX_LIVE_PARAMETER_SETS_PER_ASSET`, duplicate-free), `fencing_token: FencingToken`, and `settled_at_unix_millis: u64` (`>= MIN_ISSUED_AT_UNIX_MILLIS`), exposing readers and `fn output_form_descriptor(&self) -> ClaimStageOutputFormDescriptor`.
//!   - `MigratedCredentialOutput` (`Clone`, constructed via `MigratedCredentialOutput::try_new(params: MigratedCredentialOutputConstructorParams) -> MigratedCredentialOutputReturn` over `Result<Self, ClaimStagePortValidationError>`):
//!     - Holds `delivery_statement: DeliveryStatementProduct` (admitting `DeliveryPurpose::Replacement`), `delivery_proof: DeliveryProofProduct` (matching `delivery_statement.form_descriptor().expected_proof_form()` and admitting `DeliveryPurpose::Replacement`), `wrapped_credential_envelope: EnvelopeProduct` (matching `delivery_statement.form_descriptor().envelope_form()`), `entitlement_id: EntitlementId`, `new_interval: IntervalIndex` (`IntervalIndexFormDescriptor::PostGenesisPositive`), `purpose: DeliveryPurpose` (`DeliveryPurpose::Replacement`), `claimant_parameter_set_digest: ParameterSetDigest`, `fencing_token: FencingToken`, and `settled_at_unix_millis: u64` (`>= MIN_ISSUED_AT_UNIX_MILLIS`), exposing readers and `const fn output_form_descriptor(&self) -> ClaimStageOutputFormDescriptor`.
//!   - `RetiredParameterSetOutput` (`Clone`, constructed via `RetiredParameterSetOutput::try_new(params: RetiredParameterSetOutputConstructorParams) -> RetiredParameterSetOutputReturn` over `Result<Self, ClaimStagePortValidationError>`):
//!     - Holds `retired_parameter_set_digest: ParameterSetDigest`, `lifecycle_action: ParameterSetLifecycleAction` (`RetireWhenZeroLiveEntitlements`), `remaining_live_entitlement_count: u64` (enforced `== 0`), `execution_scope: ExecutionIdempotencyScopeKind`, `custody_mode: OutputSlotCustodyMode`, `outcome_record_version: SettlementOutcomeRecordVersion`, `fencing_token: FencingToken`, and `settled_at_unix_millis: u64` (`>= MIN_ISSUED_AT_UNIX_MILLIS`), exposing readers and `const fn output_form_descriptor(&self) -> ClaimStageOutputFormDescriptor`.
//!   - Closed move-only stage output sum `ClaimStageOutput` (`!Clone`, `!Copy`, `Send + Sync + 'static`, `Debug`, `PartialEq`, `Eq`; `ClaimEscrow(Box<ClaimEscrowOutput>)`, `AddSidecar(Box<AddedSidecarOutput>)`, `PublishSuccessor(Box<SuccessorHashCardOutput>)`, `ReplaceCredential(Box<MigratedCredentialOutput>)`, `RetireParameterSet(Box<RetiredParameterSetOutput>)`), exposing `const fn operation(&self) -> ClaimStageOperation` and `fn output_slot_forms(&self) -> BTreeMap<ClaimStageOutputSlot, ClaimStageOutputFormDescriptor>`.
//! - Closed move-only settlement-observation sum `ClaimStageSettlementObservation` (`!Clone`, `!Copy`, `Send + Sync + 'static`, `Debug`, `PartialEq`, `Eq`; `Unrecorded`, `SettledOutput(Box<ClaimStageOutput>)`, `RefusedOutcome(ObservedSettlementOutcome)`), exposing `const fn kind(&self) -> ClaimStageObservationKind`.
//! - Cohesive dynamically dispatchable `Send`-future port trait and return aliases:
//!   - `pub type ClaimStagePortReturn = Result<ClaimStageOutput, ClaimStageError>;`
//!   - `pub type ClaimStageCallFuture<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = ClaimStagePortReturn> + Send + 'a>>;`
//!   - `pub type ClaimStageObservationReturn = Result<ClaimStageSettlementObservation, ClaimStageError>;`
//!   - `pub type ClaimStageObservationFuture<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = ClaimStageObservationReturn> + Send + 'a>>;`
//!   - `pub trait IClaimStagePort: Send + Sync`:
//!     - `fn invoke<'a>(&'a self, params: ClaimStagePortParams, payload: ClaimStagePayload) -> ClaimStageCallFuture<'a>;`
//!     - `fn observe_settlement<'a>(&'a self, params: ClaimStageObservationParams, payload: ClaimStageObservationPayload) -> ClaimStageObservationFuture<'a>;`
//!     - Rationale: `IClaimStagePort` pairs `invoke` with `observe_settlement` because every implementer of `claim-stage-port` is an irreversible write-path claim stage requiring lapsed-lease settlement reconciliation over `idempotency-store-port` and `IClaimStagePort`, while compensable saga finalizers and compensations route through `invoke` under `ClaimStagePlanParameters` (`ExecutionIdempotencyScopeKind::{SagaFinalizer, SagaCompensation}`) and `ClaimStageInvocationEnvelope::ResumeByKey` so `Terminal` and `Resumable` members never leave an unimplemented or self-refusing trait method.
//! - Behind `#[cfg(any(test, feature = "test-support"))]` (with zero `port_substitute` on `claim-stage-port` and zero enum builders on closed sums):
//!   - Value, params, and payload `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders: `ClaimVerifierKeyRecordConstructorParams` + `build_claim_verifier_key_record`, `ClaimVoucherSpendKeyConstructorParams` + `build_claim_voucher_spend_key`, `ClaimStageDeduplicationIdentityConstructorParams` + `build_claim_stage_deduplication_identity`, `ClaimStageEscrowHashCardSlotConstructorParams` + `build_claim_stage_escrow_hash_card_slot`, `ClaimStageSidecarBundleConstructorParams` + `build_claim_stage_sidecar_bundle`, `ClaimStagePortParams`, `ClaimStageObservationParams`, `ClaimStageObservationPayload`, `ClaimStagePayloadConstructorParams` + `build_claim_stage_payload`, and `ClaimStagePayloadParts`.
//!   - Input `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders: `ClaimEscrowHandoverInput`, `ClaimEscrowInputConstructorParams` + `build_claim_escrow_input`, `AddSidecarInputConstructorParams` + `build_add_sidecar_input`, `PublishSuccessorInputConstructorParams` + `build_publish_successor_input`, `ReplaceCredentialInputConstructorParams` + `build_replace_credential_input`, and `RetireParameterSetInputConstructorParams` + `build_retire_parameter_set_input`.
//!   - Output `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders: `ClaimAuthorityReceiptOutputConstructorParams` + `build_claim_authority_receipt_output`, `ClaimHandoverAcceptanceOutputConstructorParams` + `build_claim_handover_acceptance_output`, `ClaimEscrowOutput`, `AddedSidecarOutputConstructorParams` + `build_added_sidecar_output`, `SuccessorHashCardOutputConstructorParams` + `build_successor_hash_card_output`, `MigratedCredentialOutputConstructorParams` + `build_migrated_credential_output`, and `RetiredParameterSetOutputConstructorParams` + `build_retired_parameter_set_output`.
//!   - All builders compose upstream builders from [`crate::declaration`], [`crate::error`], [`boundary_wrappers::idempotency_primitives`], and [`protocol_products::deployment_identity`] through [`protocol_products::compatibility_suite`].
//!
//! Branches (`ClaimStageObservationKind` canonical `Ord`, `ALL`, `name`, `wire_code`, `try_from_name`, `try_from_wire_code`, and `ClaimStageSettlementObservation::kind`):
//! - `BRANCH-OBSERVATION-KIND-ORDER-AND-PROJECTIONS`: Condition: `ClaimStageObservationKind::ALL` is inspected across adjacent pairs and `BTreeSet` insertion, and each variant (`Unrecorded`, `SettledOutput`, `RefusedOutcome`) is queried via `name(self)`, `wire_code(self)`, or projected via `ClaimStageSettlementObservation::kind(&self)`.
//!   Decision: derived `Ord` ranks `ALL` in strictly ascending nonzero `wire_code` order (`1_u8..=3_u8`, `0_u8` reserved outside `ALL`), exhaustive `match` maps each variant to its canonical lowercase snake-case `&'static str` spelling and nonzero `u8` wire code, and `ClaimStageSettlementObservation::kind` maps each arm to its matching `ClaimStageObservationKind`.
//!   Dependency: `Ord::cmp` and `ClaimStageObservationKind::wire_code`.
//!   Outcome: `ALL` and `BTreeSet` iteration match identically and every variant returns its canonical spelling, wire code, or `ClaimStageObservationKind`.
//! - `BRANCH-OBSERVATION-KIND-ADMIT-NAME`: Condition: boundary text `name` equals a variant spelling in `ClaimStageObservationKind::ALL`.
//!   Decision: total spelling comparison across `ALL` locates the unique variant.
//!   Dependency: `ClaimStageObservationKind::name`.
//!   Outcome: returns `Ok(ClaimStageObservationKind)`.
//! - `BRANCH-OBSERVATION-KIND-REFUSE-UNKNOWN-NAME`: Condition: boundary text `name` matches no spelling in `ClaimStageObservationKind::ALL`.
//!   Decision: spelling scan exhausts `ALL` without match and refuses unrecognized text fail-closed.
//!   Dependency: `ClaimStageObservationKind::name`.
//!   Outcome: returns `Err(ClaimStagePortValidationError::UnrecognizedObservationKindName { unrecognized_name })`.
//! - `BRANCH-OBSERVATION-KIND-ADMIT-WIRE-CODE`: Condition: boundary `wire_code` equals a nonzero wire code in `ClaimStageObservationKind::ALL` (`1_u8..=3_u8`).
//!   Decision: total wire-code comparison across `ALL` locates the unique variant.
//!   Dependency: `ClaimStageObservationKind::wire_code`.
//!   Outcome: returns `Ok(ClaimStageObservationKind)`.
//! - `BRANCH-OBSERVATION-KIND-REFUSE-INVALID-WIRE-CODE`: Condition: boundary `wire_code` is `0_u8` or exceeds `3_u8`.
//!   Decision: wire-code scan exhausts `ALL` without match and refuses zero-initialized or unrecognized codes fail-closed.
//!   Dependency: `ClaimStageObservationKind::wire_code`.
//!   Outcome: returns `Err(ClaimStagePortValidationError::InvalidObservationKindWireCode { wire_code })`.
//!
//! Branches (`ClaimVerifierKeyRecord::try_new`, `contains_timestamp`, and `input_form_descriptor`):
//! - `BRANCH-VERIFIER-KEY-ZERO-ID-REFUSED`: Condition: `params.verifier_key_id == [0_u8; BYTES64_IDENTIFIER_BYTES]`.
//!   Decision: refuses all-zero uninitialized verifier-key identifiers fail-closed (`PC-07`).
//!   Dependency: none.
//!   Outcome: returns `Err(ClaimStagePortValidationError::ZeroVerifierKeyId)`.
//! - `BRANCH-VERIFIER-KEY-SCHEME-DISALLOWED`: Condition: `!params.commitment.form_descriptor().admits_scheme(params.verifier_scheme)`.
//!   Decision: enforces consistency between the on-chain verifier `HandshakeKeyCommitment` form descriptor and declared `SignatureSchemeId` (`PC-07`).
//!   Dependency: `HandshakeKeyCommitment::form_descriptor` and `HandshakeKeyCommitmentFormDescriptor::admits_scheme`.
//!   Outcome: returns `Err(ClaimStagePortValidationError::DisallowedVerifierKeyScheme { form_descriptor, scheme_id })`.
//! - `BRANCH-VERIFIER-KEY-WINDOW-INVALID`: Condition: `params.valid_from_unix_seconds == 0` or `params.valid_until_unix_seconds <= params.valid_from_unix_seconds`.
//!   Decision: refuses zero-start, zero-duration, or inverted verifier-key validity windows (`PC-07`).
//!   Dependency: none.
//!   Outcome: returns `Err(ClaimStagePortValidationError::InvalidVerifierKeyValidityWindow { valid_from_unix_seconds, valid_until_unix_seconds })`.
//! - `BRANCH-VERIFIER-KEY-VALID-AND-WINDOW-CHECK`: Condition: non-zero `verifier_key_id`, admitted `verifier_scheme`, and strictly positive `[valid_from_unix_seconds, valid_until_unix_seconds]` window.
//!   Decision: admits `ClaimVerifierKeyRecord` under `VerifierKeyStatusPolicy::ActiveWithinWindow`, checks inclusive timestamp containment via `contains_timestamp`, and projects `ClaimStageInputFormDescriptor::VerifierKey` without decoding payload bytes.
//!   Dependency: `HandshakeKeyCommitment::form_descriptor`.
//!   Outcome: returns `Ok(ClaimVerifierKeyRecord)`, `contains_timestamp` boolean (`true` inside `[valid_from, valid_until]`, `false` outside), and `ClaimStageInputFormDescriptor::VerifierKey`.
//!
//! Branches (`ClaimVoucherSpendKey::try_new` and `ClaimStageDeduplicationIdentity::try_new`):
//! - `BRANCH-VOUCHER-SPEND-KEY-ZERO-ID-REFUSED`: Condition: `params.verifier_key_id == [0_u8; BYTES64_IDENTIFIER_BYTES]`.
//!   Decision: refuses all-zero verifier-key identifiers in explicit `VoucherNonce` spend keys (`PC-03`, `PC-07`, `X33`).
//!   Dependency: none.
//!   Outcome: returns `Err(ClaimStagePortValidationError::ZeroVerifierKeyId)`.
//! - `BRANCH-VOUCHER-SPEND-KEY-VALID`: Condition: `params.verifier_key_id != [0_u8; BYTES64_IDENTIFIER_BYTES]` with validated `VoucherNonce`.
//!   Decision: constructs signature-byte-free `(verifier_key_id, voucher_nonce)` spend key (`PC-03`, `PC-07`, `X33`).
//!   Dependency: none.
//!   Outcome: returns `Ok(ClaimVoucherSpendKey)`.
//! - `BRANCH-DEDUP-IDENTITY-PRINCIPAL-NAMESPACE-MISMATCH`: Condition: `(params.caip2_chain_id.namespace(), params.acting_identity.form_descriptor())` is neither `(Caip2ChainNamespace::Eip155, PrincipalIdFormDescriptor::EvmBytes20)` nor `(Caip2ChainNamespace::ChainPq, PrincipalIdFormDescriptor::ProtocolBytes64)`.
//!   Decision: refuses cross-chain principal width mismatches before execution or reconciliation (`X33`).
//!   Dependency: `Caip2ChainId::namespace` and `PrincipalId::form_descriptor`.
//!   Outcome: returns `Err(ClaimStagePortValidationError::PrincipalNamespaceMismatch { caip2_namespace, principal_form })`.
//! - `BRANCH-DEDUP-IDENTITY-VOUCHER-SPEND-MISMATCH`: Condition: `params.operation.requires_claim_voucher()` is `true` while `params.voucher_spend.is_none()`, or `params.operation.requires_claim_voucher()` is `false` while `params.voucher_spend.is_some()`.
//!   Decision: requires explicit `(verifier_key_id, voucher_nonce)` spend keying solely on `ClaimStageOperation::ClaimEscrow` (`PC-03`, `PC-07`, `X33`).
//!   Dependency: `ClaimStageOperation::requires_claim_voucher`.
//!   Outcome: returns `Err(ClaimStagePortValidationError::MissingVoucherSpendKey)` or `Err(ClaimStagePortValidationError::UnexpectedVoucherSpendKey { operation })`.
//! - `BRANCH-DEDUP-IDENTITY-VALID`: Condition: `acting_identity` aligns with `caip2_chain_id.namespace()` and `voucher_spend` presence matches `operation.requires_claim_voucher()`.
//!   Decision: constructs explicit-nonce, signature-byte-free `ClaimStageDeduplicationIdentity` (`X33`).
//!   Dependency: none.
//!   Outcome: returns `Ok(ClaimStageDeduplicationIdentity)`.
//!
//! Branches (`ClaimStageEscrowHashCardSlot::try_new` and `ClaimStageSidecarBundle::try_new`):
//! - `BRANCH-HASH-CARD-SLOT-DISCLOSURE-DISALLOWED`: Condition: `!params.hash_card.form_descriptor().admits_disclosure_mode(params.plaintext_disclosure)`.
//!   Decision: refuses disclosure modes disallowed by the hash card's closed form descriptor ahead of payload decoding (`PC-05`, `LC-09`).
//!   Dependency: `DeploymentHashCardProduct::form_descriptor` and `DeploymentHashCardFormDescriptor::admits_disclosure_mode`.
//!   Outcome: returns `Err(ClaimStagePortValidationError::HashCardDisclosureDisallowed { hash_card_form, disclosure_mode })`.
//! - `BRANCH-HASH-CARD-SLOT-VALID`: Condition: `params.hash_card.form_descriptor().admits_disclosure_mode(params.plaintext_disclosure)`.
//!   Decision: constructs `ClaimStageEscrowHashCardSlot` projecting `ClaimStageInputFormDescriptor::EscrowHashCard` purely from closed descriptors.
//!   Dependency: `DeploymentHashCardProduct::form_descriptor` and `DeploymentHashCardFormDescriptor::authority_posture`.
//!   Outcome: returns `Ok(ClaimStageEscrowHashCardSlot)`.
//! - `BRANCH-SIDECAR-BUNDLE-ROOT-ROLE-INVALID`: Condition: `params.sidecar_root.form().role() != MerkleObjectRole::Sidecar`.
//!   Decision: refuses non-sidecar Merkle roots on sidecar-bundle inputs (`LC-09`).
//!   Dependency: `MerkleRootProduct::form` and `MerkleRootForm::role`.
//!   Outcome: returns `Err(ClaimStagePortValidationError::InvalidSidecarRootRole { actual_role })`.
//! - `BRANCH-SIDECAR-BUNDLE-LOCATORS-INVALID`: Condition: `params.sidecar_locators.is_empty()`, `params.sidecar_locators.len() > MAX_LOCATORS_PER_SWARM_OBJECT`, any locator's `form().scope() != SwarmLocatorScope::DeploymentSidecar`, locators mix distinct `SwarmLocatorForm` values, or duplicate `SwarmLocatorProduct` entries appear.
//!   Decision: enforces bounded, uniform-form, duplicate-free `DeploymentSidecar` locators (`LC-09`).
//!   Dependency: `SwarmLocatorProduct::form` and `SwarmLocatorForm::scope`.
//!   Outcome: returns `Err(LocatorCountOutOfBounds { .. })`, `Err(InvalidLocatorScope { .. })`, `Err(MixedSwarmLocatorForms)`, or `Err(DuplicateSwarmLocator)`.
//! - `BRANCH-SIDECAR-BUNDLE-ENTRIES-INVALID`: Condition: `params.sidecar_entries.is_empty()`, `params.sidecar_entries.len() > MAX_SIDECAR_ENTRIES_PER_BUNDLE`, or entries mix distinct `SidecarEntryFormDescriptor` values.
//!   Decision: enforces non-empty, bounded, uniform-form `SidecarEntryProduct` bundles (`LC-09`).
//!   Dependency: `SidecarEntryProduct::form_descriptor`.
//!   Outcome: returns `Err(SidecarEntryCountOutOfBounds { .. })` or `Err(MixedSidecarEntryForms)`.
//! - `BRANCH-SIDECAR-BUNDLE-VALID`: Condition: sidecar root role, locators, and entries all satisfy bounds, scope, uniformity, and deduplication invariants.
//!   Decision: constructs `ClaimStageSidecarBundle` projecting `ClaimStageInputFormDescriptor::SidecarBundle` purely from closed form descriptors.
//!   Dependency: `SidecarEntryProduct::form_descriptor`, `SidecarEntryFormDescriptor::capsule_form`, `SidecarEntryFormDescriptor::wrap_suite`, `MerkleRootProduct::form`, and `SwarmLocatorProduct::form`.
//!   Outcome: returns `Ok(ClaimStageSidecarBundle)`.
//!
//! Branches (`ClaimEscrowInput::try_new`, `AddSidecarInput::try_new`, `PublishSuccessorInput::try_new`, `ReplaceCredentialInput::try_new`, `RetireParameterSetInput::try_new`, `ClaimStageInput`, `ClaimStageInvocationEnvelope`, and `ClaimStagePayload::try_new`):
//! - `BRANCH-CLAIM-ESCROW-INPUT-REFUSED-RECOVERING-SINGLE-USE`: Condition: `voucher` and `intent` chain namespaces disagree, `BaseDualSigned` lacks a distinct `classical_verifier_key` or `PqPureMlDsa87` supplies one, `verifier_key.verifier_scheme() != SignatureSchemeId::MlDsa87`, `escrow_hash_cards` is empty or exceeds `MAX_CLAIM_SET_RECORD_COUNT` or mixes hash-card forms or disagrees with the chain namespace, or `handover` carries `compatibility_statement.form_descriptor().expected_proof_form() != compatibility_proof.form_descriptor()` or non-`Asset` `IssuanceSecretProduct` scope.
//!   Decision: refuses malformed `ClaimEscrowInput` before effect custody and moves `voucher`, `intent`, and optional `handover.issuance_secret` unchanged into `ClaimStageUnconsumedInputs::ClaimEscrow` (`PC-03` to `PC-07`, `CD-06`, `X33`).
//!   Dependency: `ClaimStageError::pre_effect_refusal`, `ClaimVoucherProduct::form_descriptor`, `SignedIntentProduct::form_descriptor`, `ClaimVerifierKeyRecord::verifier_scheme`, `ClaimStageEscrowHashCardSlot::input_form_descriptor`, `IssuanceSecretProduct::form_descriptor`, `DeliveryStatementProduct::form_descriptor`, and `DeliveryProofProduct::form_descriptor`.
//!   Outcome: returns `Err(ClaimStageError)` with `ClaimStageDisposition::ValueRefusal`, `ClaimStageRefusalDetail::ReceiptFormRefusal { operation: ClaimEscrow, expected_slot }`, and intact moved `ClaimStageUnconsumedInputs::ClaimEscrow`.
//! - `BRANCH-CLAIM-ESCROW-INPUT-VALID`: Condition: voucher, intent, claimant parameter set, `ML-DSA-87` PQ anchor, verifier key(s), `1..=MAX_CLAIM_SET_RECORD_COUNT` escrow hash-card slots, and optional paired handover all satisfy chain, form, and scope alignment.
//!   Decision: constructs move-only `ClaimEscrowInput` exposing non-decoding `input_slot_forms()` and consuming `into_unconsumed_inputs()` (`PC-03` to `PC-07`, `CD-06`, `X33`).
//!   Dependency: `ClaimStageEscrowHashCardSlot::input_form_descriptor` and `ClaimVerifierKeyRecord::input_form_descriptor`.
//!   Outcome: returns `Ok(ClaimEscrowInput)`.
//! - `BRANCH-ADD-SIDECAR-INPUT-REFUSED-RECOVERING-SINGLE-USE`: Condition: `intent` and `escrow_hash_card` chain namespaces disagree or `sidecar_bundle.mutation_policy() != SidecarMutationPolicy::AppendForNewlyLiveSet`.
//!   Decision: refuses malformed `AddSidecarInput` before effect custody and moves `intent` unchanged into `ClaimStageUnconsumedInputs::SignedIntentOnly` (`LC-09`, `X33`).
//!   Dependency: `ClaimStageError::pre_effect_refusal`, `SignedIntentProduct::form_descriptor`, and `ClaimStageSidecarBundle::mutation_policy`.
//!   Outcome: returns `Err(ClaimStageError)` with `ValueRefusal`, `ReceiptFormRefusal { operation: AddSidecar, expected_slot }`, and intact moved `SignedIntentOnly`.
//! - `BRANCH-ADD-SIDECAR-INPUT-VALID`: Condition: `intent` aligns with `escrow_hash_card` and `sidecar_bundle` carries `SidecarMutationPolicy::AppendForNewlyLiveSet`.
//!   Decision: constructs move-only `AddSidecarInput` exposing non-decoding `input_slot_forms()` and consuming `into_unconsumed_inputs()` (`LC-09`, `PC-05`, `CD-06`).
//!   Dependency: `ClaimStageEscrowHashCardSlot::input_form_descriptor` and `ClaimStageSidecarBundle::input_form_descriptor`.
//!   Outcome: returns `Ok(AddSidecarInput)`.
//! - `BRANCH-PUBLISH-SUCCESSOR-INPUT-REFUSED-RECOVERING-SINGLE-USE`: Condition: `intent` and `escrow_hash_card` chain namespaces disagree, any `SingleUsePieceGroupKeyProduct` in `piece_group_keys` disagrees with `PieceGroupKeyFormDescriptor::from_counter_layout(piece_geometry.form().counter_layout())`, `ciphertext_root.form().role() != MerkleObjectRole::Ciphertext`, `ciphertext_locators` violates `1..=MAX_LOCATORS_PER_SWARM_OBJECT` / `DeploymentCiphertext` / uniform-form / duplicate-free invariants, or `sidecar_bundles` violates `MIN_LIVE_PARAMETER_SETS_AT_CLAIM..=MAX_LIVE_PARAMETER_SETS_PER_ASSET` / `FullLiveSetCoverage` / uniform-slot-form / duplicate-free `parameter_set_digest` invariants.
//!   Decision: refuses malformed `PublishSuccessorInput` before effect custody and moves `intent`, `deployment_id`, and `piece_group_keys` unchanged into `ClaimStageUnconsumedInputs::PublishSuccessor` (`PC-05`, `CD-06`, `LC-09`, `X33`).
//!   Dependency: `ClaimStageError::pre_effect_refusal`, `PieceGeometryProduct::form`, `BoundedRecoveredPieceGroupKeys::form_descriptors`, `MerkleRootProduct::form`, `SwarmLocatorProduct::form`, and `ClaimStageSidecarBundle::input_form_descriptor`.
//!   Outcome: returns `Err(ClaimStageError)` with `ValueRefusal`, `ReceiptFormRefusal { operation: PublishSuccessor, expected_slot }`, and intact moved `PublishSuccessor` unconsumed inputs.
//! - `BRANCH-PUBLISH-SUCCESSOR-INPUT-VALID`: Condition: all successor chain, piece-group-key layout, ciphertext root/locator, and multi-set `FullLiveSetCoverage` sidecar-bundle checks pass.
//!   Decision: constructs move-only `PublishSuccessorInput` exposing non-decoding `input_slot_forms()` and consuming `into_unconsumed_inputs()` (`PC-05`, `CD-06`, `LC-09`).
//!   Dependency: `SingleUseDeploymentId::form_descriptor`, `SingleUseDeploymentId::single_use_form_descriptor`, `PieceGeometryProduct::form`, and `ClaimStageSidecarBundle::input_form_descriptor`.
//!   Outcome: returns `Ok(PublishSuccessorInput)`.
//! - `BRANCH-REPLACE-CREDENTIAL-INPUT-REFUSED-RECOVERING-SINGLE-USE`: Condition: `intent`, `escrow_hash_card`, and `entitlement_id` chain widths disagree, `target_interval.form_descriptor() != IntervalIndexFormDescriptor::PostGenesisPositive`, `delivery_statement` and `delivery_proof` disagree or disallow `DeliveryPurpose::Replacement`, `target_envelope` or `wrap_coins` disagree with `delivery_statement.form_descriptor().envelope_form()`, `witness.form_descriptor().witness_origin() != DeliveryPurpose::Replacement.witness_origin()`, or `claimant_parameter_set`, `credential`, `witness`, and `delivery_statement` disagree on `CredentialForm`.
//!   Decision: refuses malformed `ReplaceCredentialInput` before effect custody and moves `intent`, `credential`, `witness`, and `wrap_coins` unchanged into `ClaimStageUnconsumedInputs::ReplaceCredential` (`CD-06`, `X33`).
//!   Dependency: `ClaimStageError::pre_effect_refusal`, `DeliveryStatementProduct::form_descriptor`, `DeliveryProofProduct::form_descriptor`, `EnvelopeProduct::form_descriptor`, `WrapCoinsProduct::form_descriptor`, `SingleUseCredentialProduct::form_descriptor`, `ReissueWitnessProduct::form_descriptor`, `EntitlementId::form_descriptor`, and `IntervalIndex::form_descriptor`.
//!   Outcome: returns `Err(ClaimStageError)` with `ValueRefusal`, `ReceiptFormRefusal { operation: ReplaceCredential, expected_slot }`, and intact moved `ReplaceCredential` unconsumed inputs.
//! - `BRANCH-REPLACE-CREDENTIAL-INPUT-VALID`: Condition: all replacement chain-width, post-genesis interval, statement/proof/envelope/wrap-coins alignment, and `CredentialForm` checks pass.
//!   Decision: constructs move-only `ReplaceCredentialInput` exposing non-decoding `input_slot_forms()` and consuming `into_unconsumed_inputs()` (`CD-06`).
//!   Dependency: `ClaimStageEscrowHashCardSlot::input_form_descriptor` and product `form_descriptor` readers.
//!   Outcome: returns `Ok(ReplaceCredentialInput)`.
//! - `BRANCH-RETIRE-PARAMETER-SET-INPUT-REFUSED-RECOVERING-SINGLE-USE`: Condition: `intent` and `escrow_hash_card` chain namespaces disagree.
//!   Decision: refuses malformed `RetireParameterSetInput` before effect custody and moves `intent` unchanged into `ClaimStageUnconsumedInputs::SignedIntentOnly` (`LC-09`, `CD-06`, `X33`).
//!   Dependency: `ClaimStageError::pre_effect_refusal` and `SignedIntentProduct::form_descriptor`.
//!   Outcome: returns `Err(ClaimStageError)` with `ValueRefusal`, `ReceiptFormRefusal { operation: RetireParameterSet, expected_slot: ClaimStageSlot::Input(ClaimStageInputSlot::Intent) }`, and intact moved `SignedIntentOnly`.
//! - `BRANCH-RETIRE-PARAMETER-SET-INPUT-VALID`: Condition: `intent` aligns with `escrow_hash_card` chain namespace.
//!   Decision: constructs move-only `RetireParameterSetInput` exposing non-decoding `input_slot_forms()` and consuming `into_unconsumed_inputs()` (`LC-09`, `CD-06`).
//!   Dependency: `ClaimStageEscrowHashCardSlot::input_form_descriptor` and `SignedIntentProduct::form_descriptor`.
//!   Outcome: returns `Ok(RetireParameterSetInput)`.
//! - `BRANCH-PAYLOAD-FINALIZER-OR-COMPENSATION-FRESH-REFUSED`: Condition: `params.idempotency_key.execution_scope_kind()` is `SagaFinalizer` or `SagaCompensation` while `params.envelope` is `ClaimStageInvocationEnvelope::Fresh(input)`.
//!   Decision: refuses fresh single-use inputs on compensable finalizer/compensation child keys and recovers all moved single-use wrappers via `input.into_unconsumed_inputs()`.
//!   Dependency: `ExecutionStageIdempotencyKey::execution_scope_kind`, `ClaimStageInput::into_unconsumed_inputs`, and `ClaimStageError::pre_effect_refusal`.
//!   Outcome: returns `Err(ClaimStageError)` with `ValueRefusal`, `ClaimStageRefusalDetail::KeyPayloadMismatch`, and intact moved `ClaimStageUnconsumedInputs`.
//! - `BRANCH-PAYLOAD-VALID-AND-PROJECTIONS`: Condition: `params.envelope` is `ResumeByKey`, or `params.idempotency_key.execution_scope_kind()` is `StageExecution` or `InnerFamilyCall` with `Fresh(input)`.
//!   Decision: admits `ClaimStagePayload`, exposes `operation()`, non-decoding `input_slot_forms()`, `into_parts()`, consuming `into_unconsumed_inputs()`, and form-descriptor-only `Debug` and `Display` rendering zero secret or single-use payload bytes.
//!   Dependency: `ClaimStageInput::operation`, `ClaimStageInput::input_slot_forms`, and `ClaimStageInput::into_unconsumed_inputs`.
//!   Outcome: returns `Ok(ClaimStagePayload)` and exact projections, recovery values, and secret-free diagnostics.
//!
//! Branches (validated stage outputs `ClaimAuthorityReceiptOutput::try_new`, `ClaimHandoverAcceptanceOutput::try_new`, `AddedSidecarOutput::try_new`, `SuccessorHashCardOutput::try_new`, `MigratedCredentialOutput::try_new`, `RetiredParameterSetOutput::try_new`, and `ClaimStageOutput` projections):
//! - `BRANCH-AUTHORITY-RECEIPT-OUTPUT-INVALID`: Condition: `verifier_key_id == [0_u8; 64]`, `claimant_principal.form_descriptor() != voucher_form.principal_form()`, `claimed_deployment_ids` is empty, exceeds `MAX_CLAIM_SET_RECORD_COUNT`, or contains duplicates, `claim_set_root.form().role() != MerkleObjectRole::ClaimSet`, `live_parameter_set_count` falls outside `MIN_LIVE_PARAMETER_SETS_AT_CLAIM..=MAX_LIVE_PARAMETER_SETS_PER_ASSET`, or `settled_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS`.
//!   Decision: refuses invalid escrow-claim authority receipts fail-closed (`PC-03`, `PC-05`, `PC-06`, `PC-07`, `X33`).
//!   Dependency: `ClaimVoucherFormDescriptor::principal_form`, `PrincipalId::form_descriptor`, and `MerkleRootProduct::form`.
//!   Outcome: returns `Err(ZeroVerifierKeyId)`, `Err(PrincipalNamespaceMismatch { .. })`, `Err(ClaimedDeploymentCountOutOfBounds { .. })`, `Err(DuplicateClaimedDeploymentId)`, `Err(InvalidClaimSetRootRole { .. })`, `Err(LiveParameterSetCountOutOfBounds { .. })`, or `Err(ZeroSettlementTimestamp)`.
//! - `BRANCH-HANDOVER-ACCEPTANCE-OUTPUT-INVALID`: Condition: `handover_policy != IssuanceHandoverPolicy::EncryptedWithCompatibilityProof`, `custody_mode != OutputSlotCustodyMode::EncryptedSingleUseClaimOnce`, `encrypted_handover_envelope.form_descriptor().envelope_algebra() != envelope_algebra`, or `verified_compatibility_statement.form_descriptor().expected_proof_form() != verified_compatibility_proof.form_descriptor()`.
//!   Decision: enforces `CD-06` compatibility-proved encrypted single-use handover acceptance output invariants.
//!   Dependency: `EnvelopeProduct::form_descriptor`, `DeliveryStatementProduct::form_descriptor`, and `DeliveryProofProduct::form_descriptor`.
//!   Outcome: returns `Err(InvalidHandoverAcceptancePolicy { .. })`, `Err(InvalidHandoverAcceptanceCustodyMode { .. })`, `Err(EnvelopeMismatch)`, or `Err(StatementProofMismatch)`.
//! - `BRANCH-ADDED-SIDECAR-OUTPUT-INVALID`: Condition: `mutation_policy != SidecarMutationPolicy::AppendForNewlyLiveSet`, `sidecar_root.form().role() != MerkleObjectRole::Sidecar`, `unchanged_ciphertext_root.form().role() != MerkleObjectRole::Ciphertext`, `sidecar_locators` violates `1..=MAX_LOCATORS_PER_SWARM_OBJECT` / `DeploymentSidecar` / uniform-form / duplicate-free invariants, or `settled_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS`.
//!   Decision: enforces `LC-09` zero-re-encryption sidecar-addition output invariants.
//!   Dependency: `MerkleRootProduct::form` and `SwarmLocatorProduct::form`.
//!   Outcome: returns `Err(InvalidAddedSidecarMutationPolicy { .. })`, `Err(InvalidSidecarRootRole { .. })`, `Err(InvalidCiphertextRootRole { .. })`, `Err(LocatorCountOutOfBounds { .. })`, `Err(InvalidLocatorScope { .. })`, `Err(MixedSwarmLocatorForms)`, `Err(DuplicateSwarmLocator)`, or `Err(ZeroSettlementTimestamp)`.
//! - `BRANCH-SUCCESSOR-HASH-CARD-OUTPUT-INVALID`: Condition: `plaintext_root.form().role() != MerkleObjectRole::Plaintext`, `plaintext_root.form().disclosure_mode()` is disallowed by `hash_card.form_descriptor().admits_disclosure_mode`, `ciphertext_root.form().role() != MerkleObjectRole::Ciphertext`, `ciphertext_locators` violates `1..=MAX_LOCATORS_PER_SWARM_OBJECT` / `DeploymentCiphertext` / uniform-form / duplicate-free invariants, `sidecar_locators` violates `1..=MAX_SUCCESSOR_SIDECAR_LOCATORS` / `DeploymentSidecar` / uniform-form / duplicate-free invariants, `covered_parameter_set_digests` violates `MIN_LIVE_PARAMETER_SETS_AT_CLAIM..=MAX_LIVE_PARAMETER_SETS_PER_ASSET` / duplicate-free invariants, or `settled_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS`.
//!   Decision: enforces `PC-05`, `CD-06`, and `LC-09` complete live-set successor hash-card output invariants.
//!   Dependency: `DeploymentHashCardProduct::form_descriptor`, `DeploymentHashCardFormDescriptor::admits_disclosure_mode`, `MerkleRootProduct::form`, and `SwarmLocatorProduct::form`.
//!   Outcome: returns `Err(InvalidPlaintextRootRole { .. })`, `Err(HashCardDisclosureDisallowed { .. })`, `Err(InvalidCiphertextRootRole { .. })`, `Err(LocatorCountOutOfBounds { .. })`, `Err(InvalidLocatorScope { .. })`, `Err(MixedSwarmLocatorForms)`, `Err(DuplicateSwarmLocator)`, `Err(CoveredParameterSetCountOutOfBounds { .. })`, `Err(DuplicateCoveredParameterSetDigest)`, or `Err(ZeroSettlementTimestamp)`.
//! - `BRANCH-MIGRATED-CREDENTIAL-OUTPUT-INVALID`: Condition: `purpose != DeliveryPurpose::Replacement`, `!delivery_statement.form_descriptor().admits_purpose(DeliveryPurpose::Replacement)`, `!delivery_proof.form_descriptor().admits_purpose(DeliveryPurpose::Replacement)`, `new_interval.form_descriptor() != IntervalIndexFormDescriptor::PostGenesisPositive`, `delivery_statement.form_descriptor().expected_proof_form() != delivery_proof.form_descriptor()`, `wrapped_credential_envelope.form_descriptor() != delivery_statement.form_descriptor().envelope_form()`, or `settled_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS`.
//!   Decision: enforces `CD-06` voluntary post-genesis credential replacement output invariants.
//!   Dependency: `DeliveryStatementProduct::form_descriptor`, `DeliveryProofProduct::form_descriptor`, `EnvelopeProduct::form_descriptor`, and `IntervalIndex::form_descriptor`.
//!   Outcome: returns `Err(InvalidReplacementDeliveryPurpose { .. })`, `Err(InvalidReplacementIntervalForm { .. })`, `Err(StatementProofMismatch)`, `Err(EnvelopeMismatch)`, or `Err(ZeroSettlementTimestamp)`.
//! - `BRANCH-RETIRED-PARAMETER-SET-OUTPUT-INVALID`: Condition: `lifecycle_action != ParameterSetLifecycleAction::RetireWhenZeroLiveEntitlements`, `remaining_live_entitlement_count != 0`, or `settled_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS`.
//!   Decision: enforces `LC-09` and `CD-06` zero-live-entitlement parameter-set retirement output invariants.
//!   Dependency: none.
//!   Outcome: returns `Err(InvalidRetirementLifecycleAction { .. })`, `Err(NonZeroRemainingLiveEntitlements { .. })`, or `Err(ZeroSettlementTimestamp)`.
//! - `BRANCH-STAGE-OUTPUT-VALID-AND-PROJECTIONS`: Condition: all output invariants pass on any of the six output constructors and `ClaimStageOutput::operation` or `ClaimStageOutput::output_slot_forms` is queried.
//!   Decision: constructs the validated output object and projects its exact `ClaimStageOperation` and `BTreeMap<ClaimStageOutputSlot, ClaimStageOutputFormDescriptor>` (including optional `HandoverAcceptance` on `ClaimEscrowOutput`) without decoding payload bytes.
//!   Dependency: each output type's `output_form_descriptor`.
//!   Outcome: returns `Ok(<Output>)`, the exact `ClaimStageOperation`, and the complete `BTreeMap<ClaimStageOutputSlot, ClaimStageOutputFormDescriptor>`.
//!
//! Branches (`ClaimStagePortValidationError::fmt` for `std::fmt::Display`, `std::error::Error::source`, and `IClaimStagePort` `dyn`-compatibility and `Send`-future dispatch):
//! - `BRANCH-PORT-VALIDATION-ERROR-DISPLAY-AND-SOURCE`: Condition: any `ClaimStagePortValidationError` variant is formatted via `std::fmt::Display` or inspected via `std::error::Error::source`.
//!   Decision: exhaustive `match` renders closed identifier spellings, bounds, and counts without raw secret bytes or concrete names and returns `None` from `source(&self)`.
//!   Dependency: closed identifier `name()` methods and `std::fmt::Formatter::write_fmt`.
//!   Outcome: returns `std::fmt::Result` on `fmt` and `None` on `source`.
//! - `BRANCH-PORT-TRAIT-DYN-SEND-DISPATCH`: Condition: an implementer of `IClaimStagePort` is coerced to `&dyn IClaimStagePort` (or `Box<dyn IClaimStagePort>`) and called through `invoke(params, payload)` and `observe_settlement(params, payload)` across a `Send`-future boundary.
//!   Decision: dispatches dynamically without leaking concrete or adapter types, returning `ClaimStagePortReturn` (`Result<ClaimStageOutput, ClaimStageError>`) or `ClaimStageObservationReturn` (`Result<ClaimStageSettlementObservation, ClaimStageError>`) directly from the named `Pin<Box<dyn Future<...> + Send + 'a>>` future.
//!   Dependency: `IClaimStagePort::invoke` and `IClaimStagePort::observe_settlement`.
//!   Outcome: resolves to `Ok(ClaimStageOutput)` / `Ok(ClaimStageSettlementObservation)` or `Err(ClaimStageError)` across `Send` boundaries without concrete-type leakage.

mod error_and_kind;
mod inputs_diagnostics;
mod inputs_envelope_payload;
mod inputs_escrow_sidecar;
mod inputs_successor_replace_payload;
mod interface;
mod interface_error;
mod interface_inputs;
mod interface_outputs;
mod interface_values;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_inputs;
#[cfg(any(test, feature = "test-support"))]
mod mock_outputs;
#[cfg(any(test, feature = "test-support"))]
mod mock_outputs_successor_migration_retirement;
#[cfg(any(test, feature = "test-support"))]
mod mock_values;
mod outputs;
mod outputs_successor_migration_retirement;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_inputs_escrow_and_sidecar;
#[cfg(test)]
mod test_inputs_payload;
#[cfg(test)]
mod test_inputs_replace_credential;
#[cfg(test)]
mod test_inputs_sidecar_and_retire;
#[cfg(test)]
mod test_inputs_successor_replace_payload;
#[cfg(test)]
mod test_outputs;
#[cfg(test)]
mod test_outputs_successor_migration_retirement;
#[cfg(test)]
mod test_values;
mod values;

pub use self::interface::{
    AddSidecarInput, AddSidecarInputConstructorParams, AddSidecarInputReturn, AddedSidecarOutput,
    AddedSidecarOutputConstructorParams, AddedSidecarOutputReturn, ClaimAuthorityReceiptOutput,
    ClaimAuthorityReceiptOutputConstructorParams, ClaimAuthorityReceiptOutputReturn,
    ClaimEscrowHandoverInput, ClaimEscrowInput, ClaimEscrowInputConstructorParams,
    ClaimEscrowInputReturn, ClaimEscrowOutput, ClaimHandoverAcceptanceOutput,
    ClaimHandoverAcceptanceOutputConstructorParams, ClaimHandoverAcceptanceOutputReturn,
    ClaimStageCallFuture, ClaimStageDeduplicationIdentity,
    ClaimStageDeduplicationIdentityConstructorParams, ClaimStageDeduplicationIdentityReturn,
    ClaimStageEscrowHashCardSlot, ClaimStageEscrowHashCardSlotConstructorParams,
    ClaimStageEscrowHashCardSlotReturn, ClaimStageInput, ClaimStageInvocationEnvelope,
    ClaimStageObservationFuture, ClaimStageObservationKind,
    ClaimStageObservationKindAdmissionReturn, ClaimStageObservationParams,
    ClaimStageObservationPayload, ClaimStageObservationReturn, ClaimStageOutput, ClaimStagePayload,
    ClaimStagePayloadConstructorParams, ClaimStagePayloadParts, ClaimStagePayloadReturn,
    ClaimStagePortParams, ClaimStagePortReturn, ClaimStagePortValidationError,
    ClaimStageSettlementObservation, ClaimStageSidecarBundle,
    ClaimStageSidecarBundleConstructorParams, ClaimStageSidecarBundleReturn,
    ClaimVerifierKeyRecord, ClaimVerifierKeyRecordConstructorParams, ClaimVerifierKeyRecordReturn,
    ClaimVoucherSpendKey, ClaimVoucherSpendKeyConstructorParams, ClaimVoucherSpendKeyReturn,
    IClaimStagePort, MAX_SIDECAR_ENTRIES_PER_BUNDLE, MAX_SUCCESSOR_SIDECAR_LOCATORS,
    MigratedCredentialOutput, MigratedCredentialOutputConstructorParams,
    MigratedCredentialOutputReturn, PublishSuccessorInput, PublishSuccessorInputConstructorParams,
    PublishSuccessorInputReturn, ReplaceCredentialInput, ReplaceCredentialInputConstructorParams,
    ReplaceCredentialInputReturn, RetireParameterSetInput,
    RetireParameterSetInputConstructorParams, RetireParameterSetInputReturn,
    RetiredParameterSetOutput, RetiredParameterSetOutputConstructorParams,
    RetiredParameterSetOutputReturn, SuccessorHashCardOutput,
    SuccessorHashCardOutputConstructorParams, SuccessorHashCardOutputReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    AddSidecarInputConstructorParamsOverrides, AddedSidecarOutputConstructorParamsOverrides,
    ClaimAuthorityReceiptOutputConstructorParamsOverrides, ClaimEscrowHandoverInputOverrides,
    ClaimEscrowInputConstructorParamsOverrides, ClaimEscrowOutputOverrides,
    ClaimHandoverAcceptanceOutputConstructorParamsOverrides,
    ClaimStageDeduplicationIdentityConstructorParamsOverrides,
    ClaimStageEscrowHashCardSlotConstructorParamsOverrides, ClaimStageObservationParamsOverrides,
    ClaimStageObservationPayloadOverrides, ClaimStagePayloadConstructorParamsOverrides,
    ClaimStagePayloadPartsOverrides, ClaimStagePortParamsOverrides,
    ClaimStageSidecarBundleConstructorParamsOverrides,
    ClaimVerifierKeyRecordConstructorParamsOverrides,
    ClaimVoucherSpendKeyConstructorParamsOverrides,
    MigratedCredentialOutputConstructorParamsOverrides,
    PublishSuccessorInputConstructorParamsOverrides,
    ReplaceCredentialInputConstructorParamsOverrides,
    RetireParameterSetInputConstructorParamsOverrides,
    RetiredParameterSetOutputConstructorParamsOverrides,
    SuccessorHashCardOutputConstructorParamsOverrides, build_add_sidecar_input,
    build_add_sidecar_input_constructor_params, build_added_sidecar_output,
    build_added_sidecar_output_constructor_params, build_claim_authority_receipt_output,
    build_claim_authority_receipt_output_constructor_params, build_claim_escrow_handover_input,
    build_claim_escrow_input, build_claim_escrow_input_constructor_params,
    build_claim_escrow_output, build_claim_handover_acceptance_output,
    build_claim_handover_acceptance_output_constructor_params,
    build_claim_stage_deduplication_identity,
    build_claim_stage_deduplication_identity_constructor_params,
    build_claim_stage_escrow_hash_card_slot,
    build_claim_stage_escrow_hash_card_slot_constructor_params,
    build_claim_stage_observation_params, build_claim_stage_observation_payload,
    build_claim_stage_payload, build_claim_stage_payload_constructor_params,
    build_claim_stage_payload_parts, build_claim_stage_port_params,
    build_claim_stage_sidecar_bundle, build_claim_stage_sidecar_bundle_constructor_params,
    build_claim_verifier_key_record, build_claim_verifier_key_record_constructor_params,
    build_claim_voucher_spend_key, build_claim_voucher_spend_key_constructor_params,
    build_migrated_credential_output, build_migrated_credential_output_constructor_params,
    build_publish_successor_input, build_publish_successor_input_constructor_params,
    build_replace_credential_input, build_replace_credential_input_constructor_params,
    build_retire_parameter_set_input, build_retire_parameter_set_input_constructor_params,
    build_retired_parameter_set_output, build_retired_parameter_set_output_constructor_params,
    build_successor_hash_card_output, build_successor_hash_card_output_constructor_params,
};
