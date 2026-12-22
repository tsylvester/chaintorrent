//! Closed `ClaimStageIdentifier` member identifier (`escrow_claim`), First-Finder-independent `CT-CLAIM-VOUCHER-V1` escrow claim, explicit `VoucherNonce` (`X33`), claimant parameter-set registration, zero-re-encryption sidecar-addition, successor-deployment, voluntary credential replacement, and parameter-set retirement form descriptors, plan parameters, and `compensable`, `terminal`, and `resumable` static member finality declarations (zero `port_substitute`).
//!
//! Cross-references [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::swarm_locators`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`].
//!
//! This folder sits at the root of `claim-stage-port` with zero process-boundary, concrete, or adapter dependencies and owns the static declaration surface, closed-set identifiers, bounded input/output form descriptors computable strictly from declarations and plan parameters with zero runtime payload reads, output-form inheritance declarations, validated plan parameters, and static member declarations consumed by `claim-stage-port/error`, `claim-stage-port/port`, `claim-stage-port/acceptance`, `claim-stage-port/call`, `claim-stage-port/reconcile`, stage concretes, and `plan-orchestrator`.
//! Every closed-set identifier and descriptor derives `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, and `Hash`, publishes its complete `ALL` array in strictly ascending `Ord` and nonzero `wire_code` order (`0_u8` reserved and refused so zero-initialized memory and padding bytes never alias a valid member), exposes total lowercase snake-case `name(self) -> &'static str`, and admits boundary text and wire codes exclusively through `try_from_name` (`TryFrom<&str>`) and `try_from_wire_code` (`TryFrom<u8>`).
//! No production type implements `Default`; all bounds and operational invariants are admitted explicitly at construction.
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
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants):
//! - Bounds and policy constants:
//!   - `MIN_CLAIM_SET_RECORD_COUNT` (`1_u32`, refusing empty zero-record claim batches) and `MAX_CLAIM_SET_RECORD_COUNT` (`1_024_u32`, bounding one verified maintainer's multi-record `CT-CLAIM-VOUCHER-V1` claim set under one `claim_set_root` so verification and settlement stay bounded in memory and execution cost, `PC-06`).
//!   - `MIN_LIVE_PARAMETER_SETS_AT_CLAIM` (`2_u16`, ensuring both the existing escrow parameter set and the claimant's newly registered parameter set remain simultaneously live at claim so escrow-era credentials keep working while claimant credentials are issued, `PC-05`, `CD-06`, `LC-09`) and `MAX_LIVE_PARAMETER_SETS_PER_ASSET` (`32_u16`, aligning with `MAX_HASH_CARD_LIVE_PARAMETER_SETS` in [`protocol_products::compatibility_suite`] so every live deployment hash card carries a sidecar root for every live parameter set within bounded sidecar-bundle size, `LC-09`).
//!   - `MIN_VOUCHER_VALIDITY_WINDOW_SECONDS` (`1_u64`, refusing zero-duration or inverted voucher windows) and `MAX_VOUCHER_VALIDITY_WINDOW_SECONDS` (`86_400_u64`, capping `CT-CLAIM-VOUCHER-V1` voucher validity to one day to limit unspent attestation exposure, `PC-03`, `PC-07`).
//!   - `MIN_VOUCHER_NONCE_VALUE` (`1_u64`, aligning with `VoucherNonce` in [`protocol_products::intent_and_voucher_forms`] so zero-initialized nonce slots fail closed ahead of spending, `PC-03`, `X33`).
//! - Closed-set identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in strictly ascending `Ord` and nonzero `wire_code` order, `const fn name(self) -> &'static str`, `try_from_name(name: &str)` (`TryFrom<&str>`), `const fn wire_code(self) -> u8` (`0_u8` reserved and refused), and `try_from_wire_code(wire_code: u8)` (`TryFrom<u8>`) returning its named two-arm `<Identifier>AdmissionReturn = Result<<Identifier>, ClaimStageDeclarationError>`:
//!   - `ClaimStageDeclarationDomain` (`DeclarationNamespace`, `Member`, `Operation`, `Finality`, `CrashRepetition`, `FirstFinderDependency`, `IssuanceHandover`, `VerifierKeyStatus`, `SidecarMutation`, `ParameterSetLifecycle`, `InputSlot`, `OutputSlot`, `CrossSlotRelation`, `InnerCapability`, `InheritedProperty`; spellings `"declaration_namespace"`, `"member"`, `"operation"`, `"finality"`, `"crash_repetition"`, `"first_finder_dependency"`, `"issuance_handover"`, `"verifier_key_status"`, `"sidecar_mutation"`, `"parameter_set_lifecycle"`, `"input_slot"`, `"output_slot"`, `"cross_slot_relation"`, `"inner_capability"`, `"inherited_property"`; wire codes `1_u8..=15_u8`; `ClaimStageDeclarationDomainAdmissionReturn`) typing unknown-spelling and unknown-wire-code refusals without holding closed-set names as text.
//!   - `ClaimStageIdentifier` (`EscrowClaim`; spelling `"escrow_claim"`; wire code `1_u8`; `ClaimStageIdentifierAdmissionReturn`) naming the sole production claim-stage family member with zero mock variants (`port_substitute` absent on `*-stage-port`).
//!   - `ClaimStageOperation` (`ClaimEscrow`, `AddSidecar`, `PublishSuccessor`, `ReplaceCredential`, `RetireParameterSet`; spellings `"claim_escrow"`, `"add_sidecar"`, `"publish_successor"`, `"replace_credential"`, `"retire_parameter_set"`; wire codes `1_u8..=5_u8`; `ClaimStageOperationAdmissionReturn`):
//!     - Exposes `const fn primary_intent_action(self) -> IntentActionKind` (mapping onto `IntentActionKind::{ClaimEscrow, AddSidecar, RegisterDeployment, Replace, RetireParameterSet}` from [`protocol_products::intent_and_voucher_forms`]), `const fn requires_claim_voucher(self) -> bool` (`true` solely on `ClaimEscrow`), `const fn requires_all_live_sidecar_coverage(self) -> bool` (`true` on `PublishSuccessor`), `const fn preserves_ciphertext_without_reencryption(self) -> bool` (`true` on `AddSidecar`), and `const fn admits_optional_issuance_handover(self) -> bool` (`true` solely on `ClaimEscrow`).
//!   - `ClaimStageFinalityMode` (`Compensable`, `Resumable`, `Terminal`; spellings `"compensable"`, `"resumable"`, `"terminal"`; wire codes `1_u8..=3_u8`; `ClaimStageFinalityModeAdmissionReturn`):
//!     - Exposes `const fn requires_finalizer_and_compensation(self) -> bool` (`true` solely on `Compensable`), `const fn permits_post_effect_refusal(self) -> bool` (`true` solely on `Compensable`, enforcing saga finality so any stage whose refusal can follow its own effect is compensable), and `const fn requires_strictly_downstream_of_refusal_stages(self) -> bool` (`true` on `Resumable` and `Terminal`).
//!   - `ClaimStageCrashRepetitionPolicy` (`KeyFencedCustodyReplay`, `IdempotentFinalizerRetry`; spellings `"key_fenced_custody_replay"`, `"idempotent_finalizer_retry"`; wire codes `1_u8`, `2_u8`; `ClaimStageCrashRepetitionPolicyAdmissionReturn`) distinguishing lease-fenced single-use custody replay over `idempotency-store-port` (`KeyFencedCustodyReplay`) from compensable finalizer/compensation child-key retry (`IdempotentFinalizerRetry`).
//!   - `FirstFinderDependencyPolicy` (`Independent`; spelling `"independent"`; wire code `1_u8`; `FirstFinderDependencyPolicyAdmissionReturn`) statically enforcing `PC-04` First-Finder independence with zero dependency on First-Finder availability, portal components, or stored maintainer commitments or salts.
//!   - `IssuanceHandoverPolicy` (`None`, `EncryptedWithCompatibilityProof`; spellings `"none"`, `"encrypted_with_compatibility_proof"`; wire codes `1_u8`, `2_u8`; `IssuanceHandoverPolicyAdmissionReturn`) governing optional encrypted handover of the escrow `IssuanceSecretProduct` with a compatibility proof (`CD-06`).
//!   - `VerifierKeyStatusPolicy` (`ActiveWithinWindow`; spelling `"active_within_window"`; wire code `1_u8`; `VerifierKeyStatusPolicyAdmissionReturn`) requiring on-chain verifier attestation key `(verifier_key_id, scheme_id, key_commitment: bytes64, status, validity_window)` active status and validity-window containment while refusing revoked or mismatched keys (`PC-07`).
//!   - `SidecarMutationPolicy` (`AppendForNewlyLiveSet`, `FullLiveSetCoverage`, `Unchanged`; spellings `"append_for_newly_live_set"`, `"full_live_set_coverage"`, `"unchanged"`; wire codes `1_u8..=3_u8`; `SidecarMutationPolicyAdmissionReturn`) enforcing `LC-09` zero-re-encryption sidecar append onto live deployments (`AppendForNewlyLiveSet`), complete live-set sidecar coverage on successor deployments (`FullLiveSetCoverage`), and immutability of previously registered sidecars (`Unchanged`).
//!   - `ParameterSetLifecycleAction` (`RegisterAndMarkLive`, `PreserveLive`, `RetireWhenZeroLiveEntitlements`; spellings `"register_and_mark_live"`, `"preserve_live"`, `"retire_when_zero_live_entitlements"`; wire codes `1_u8..=3_u8`; `ParameterSetLifecycleActionAdmissionReturn`) tracking claimant parameter-set registration (`PC-05`, `CD-06`), escrow-era credential preservation (`PC-05`, `CD-06`), and zero-live-entitlement retirement (`LC-09`).
//!   - `ClaimStageInputSlot` (`Voucher`, `Intent`, `ClaimantParameterSet`, `ClaimantPqAnchor`, `VerifierKey`, `EscrowHashCard`, `HandoverSecret`, `HandoverProof`, `SidecarBundle`, `SuccessorDeployment`, `ReplacementDelivery`; spellings `"voucher"`, `"intent"`, `"claimant_parameter_set"`, `"claimant_pq_anchor"`, `"verifier_key"`, `"escrow_hash_card"`, `"handover_secret"`, `"handover_proof"`, `"sidecar_bundle"`, `"successor_deployment"`, `"replacement_delivery"`; wire codes `1_u8..=11_u8`; `ClaimStageInputSlotAdmissionReturn`), exposing `const fn is_single_use_slot(self) -> bool` (`true` for `Voucher`, `Intent`, `HandoverSecret`, `SuccessorDeployment`, and `ReplacementDelivery`; `false` for multi-use public metadata slots).
//!   - `ClaimStageOutputSlot` (`AuthorityReceipt`, `HandoverAcceptance`, `AddedSidecar`, `SuccessorHashCard`, `MigratedCredential`, `RetiredParameterSet`; spellings `"authority_receipt"`, `"handover_acceptance"`, `"added_sidecar"`, `"successor_hash_card"`, `"migrated_credential"`, `"retired_parameter_set"`; wire codes `1_u8..=6_u8`; `ClaimStageOutputSlotAdmissionReturn`).
//!   - `ClaimStageCrossSlotRelation` (`VoucherMatchesClaimantParameterSet`, `VoucherChainMatchesIntent`, `ExplicitNonceAntiReplay`, `VerifierKeyActiveAndBound`, `ClaimSetRootIsCtMerkle512`, `FirstFinderIndependentExecution`, `HandoverPairedWithProof`, `SidecarAdditionZeroReencryption`, `SuccessorCoversAllLiveSets`, `ReplacementTargetsClaimantSet`, `RetirementRequiresZeroEntitlements`; lowercase snake-case spellings matching variant names; wire codes `1_u8..=11_u8`; `ClaimStageCrossSlotRelationAdmissionReturn`).
//!   - `ClaimStageInnerCapability` (`ChainLedger`, `ClaimVerifier`, `IntentSubmission`, `SidecarGate`, `IdempotencyStore`, `DeliveryProver`; spellings `"chain_ledger"`, `"claim_verifier"`, `"intent_submission"`, `"sidecar_gate"`, `"idempotency_store"`, `"delivery_prover"`; wire codes `1_u8..=6_u8`; `ClaimStageInnerCapabilityAdmissionReturn`) declaring expected inner family collaborator roles without importing sibling family-port crates.
//!   - `ClaimStageInheritedProperty` (`ChainAndPrincipalForm`, `ClaimantParameterSetDigest`, `PlaintextRootAndGeometry`, `UnchangedCiphertextRoot`, `LiveParameterSetCoverage`, `EntitlementAndPostGenesisInterval`, `EscrowCredentialContinuity`; lowercase snake-case spellings matching variant names; wire codes `1_u8..=7_u8`; `ClaimStageInheritedPropertyAdmissionReturn`).
//! - Closed bounded form descriptors (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), computable strictly from declarations and plan parameters with zero runtime payload reads:
//!   - `ClaimStageInputFormDescriptor`:
//!     - `Voucher { voucher_form: ClaimVoucherFormDescriptor, proof_class: ClaimProofClassIdentifier, replay_mode: ReplayKeyingModeIdentifier, claim_set_root_form: MerkleRootForm, single_use_material_kind: PublicSingleUseMaterialKind }` (binding `CT-CLAIM-VOUCHER-V1` dual-signed `Base` or pure `ML-DSA-87` `Chain_PQ` vouchers from [`protocol_products::intent_and_voucher_forms`], explicit `ReplayKeyingModeIdentifier::VoucherIdentifier` from [`protocol_products::key_commitment`], `MerkleRootForm::ClaimSet` from [`protocol_products::merkle_commitment`], and payload-length-independent `PublicSingleUseMaterialKind::ClaimVoucher` from [`boundary_wrappers::single_use_wrapper`] without reading runtime signature byte lengths, `PC-03`, `PC-06`, `PC-07`, `X33`).
//!     - `Intent { intent_form: SignedIntentFormDescriptor, caip2_namespace: Caip2ChainNamespace, action_kind: IntentActionKind, replay_mode: ReplayKeyingModeIdentifier, single_use_material_kind: PublicSingleUseMaterialKind }` (binding `EvmEip712` / `Caip2ChainNamespace::Eip155` or `PqNativeMlDsa87` / `Caip2ChainNamespace::ChainPq` signed intents, `ReplayKeyingModeIdentifier::IntentCounter`, and payload-length-independent `PublicSingleUseMaterialKind::SignedIntent` without reading runtime call-payload byte lengths, `X33`).
//!     - `ClaimantParameterSet { parameter_set_form: ParameterSetFormDescriptor, digest_form: ParameterSetDigestFormDescriptor, lifecycle_action: ParameterSetLifecycleAction }` over [`protocol_products::credential_forms`] and [`protocol_products::deployment_identity`] (`PC-05`, `CD-06`, `LC-09`).
//!     - `ClaimantPqAnchor { pq_commitment_form: PqKeyCommitmentFormDescriptor, signer_scheme: SignatureSchemeId }` over [`protocol_products::key_commitment`] requiring `SignatureSchemeId::MlDsa87` (`PC-03`, `X33`).
//!     - `VerifierKey { handshake_form: HandshakeKeyCommitmentFormDescriptor, verifier_scheme: SignatureSchemeId, key_status_policy: VerifierKeyStatusPolicy }` over [`protocol_products::key_commitment`] (`PC-07`).
//!     - `EscrowHashCard { hash_card_form: DeploymentHashCardFormDescriptor, statement_form: CompatibilityStatementFormDescriptor, chain_forms: SuiteChainFormsIdentifier, authority_posture: DeploymentAuthorityPosture, geometry_form: PieceGeometryForm, plaintext_disclosure: PlaintextRootDisclosureMode }` over [`protocol_products::compatibility_suite`], [`protocol_products::piece_geometry`], and [`protocol_products::merkle_commitment`] (`PC-05`, `CD-06`, `LC-09`).
//!     - `HandoverSecret { issuance_secret_form: IssuanceSecretFormDescriptor, secret_material_kind: SecretMaterialKind, secret_custody_class: SecretCustodyClass, single_use_scope: SingleUseScope, handover_envelope_form: EnvelopePublicKeyFormDescriptor }` over [`protocol_products::credential_forms`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], and [`protocol_products::envelope_and_pop_forms`] without reading runtime trapdoor byte lengths (`CD-06`).
//!     - `HandoverProof { statement_form: DeliveryStatementFormDescriptor, proof_form: DeliveryProofFormDescriptor, verifier_form: VerifierForm }` over [`protocol_products::delivery_statements`] (`CD-06`).
//!     - `SidecarBundle { sidecar_entry_form: SidecarEntryFormDescriptor, capsule_form: CapsuleFormDescriptor, wrap_suite: SidecarWrapSuiteIdentifier, sidecar_root_form: MerkleRootForm, sidecar_locator_form: SwarmLocatorForm, mutation_policy: SidecarMutationPolicy }` over [`protocol_products::capsule_and_key_forms`], [`protocol_products::merkle_commitment`], and [`protocol_products::swarm_locators`] (`LC-09`, `PC-05`, `CD-06`).
//!     - `SuccessorDeployment { deployment_id_form: DeploymentIdFormDescriptor, deployment_id_single_use: SingleUseFormDescriptor, piece_geometry_form: PieceGeometryForm, piece_group_key_form: PieceGroupKeyFormDescriptor, content_terms_form: ContentTermsFormDescriptor, ciphertext_locator_form: SwarmLocatorForm, settlement_tier: SettlementTierIdentifier }` over [`protocol_products::deployment_identity`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::piece_geometry`], [`protocol_products::capsule_and_key_forms`], and [`protocol_products::swarm_locators`] (where `deployment_id_single_use` equals the fixed-width `deployment_id_form.single_use_form_descriptor()`, `PC-05`, `CD-06`, `LC-09`).
//!     - `ReplacementDelivery { statement_form: DeliveryStatementFormDescriptor, proof_form: DeliveryProofFormDescriptor, envelope_form: EnvelopeProductFormDescriptor, wrap_coins_form: WrapCoinsFormDescriptor, witness_form: ReissueWitnessFormDescriptor, credential_form: CredentialProductFormDescriptor, entitlement_form: EntitlementIdFormDescriptor, interval_form: IntervalIndexFormDescriptor, purpose: DeliveryPurpose }` over [`protocol_products::delivery_statements`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::credential_forms`], and [`protocol_products::deployment_identity`] (`CD-06`).
//!     - Exposes `const fn input_slot(&self) -> ClaimStageInputSlot` and `const fn is_single_use(&self) -> bool`.
//!   - `ClaimStageOutputFormDescriptor`:
//!     - `AuthorityReceipt { voucher_form: ClaimVoucherFormDescriptor, principal_form: PrincipalIdFormDescriptor, claimant_parameter_set_form: ParameterSetFormDescriptor, parameter_set_digest_form: ParameterSetDigestFormDescriptor, suite_id_form: CompatibilitySuiteIdFormDescriptor, execution_scope: ExecutionIdempotencyScopeKind, custody_mode: OutputSlotCustodyMode, outcome_record_version: SettlementOutcomeRecordVersion }` over [`protocol_products::intent_and_voucher_forms`], [`protocol_products::deployment_identity`], [`protocol_products::credential_forms`], and [`boundary_wrappers::idempotency_primitives`].
//!     - `HandoverAcceptance { issuance_secret_form: IssuanceSecretFormDescriptor, handover_policy: IssuanceHandoverPolicy, envelope_algebra: EnvelopeAlgebraIdentifier, custody_mode: OutputSlotCustodyMode }`.
//!     - `AddedSidecar { deployment_id_form: DeploymentIdFormDescriptor, parameter_set_digest_form: ParameterSetDigestFormDescriptor, sidecar_entry_form: SidecarEntryFormDescriptor, sidecar_root_form: MerkleRootForm, sidecar_locator_form: SwarmLocatorForm, mutation_policy: SidecarMutationPolicy }`.
//!     - `SuccessorHashCard { hash_card_form: DeploymentHashCardFormDescriptor, deployment_id_form: DeploymentIdFormDescriptor, piece_geometry_form: PieceGeometryForm, plaintext_root_form: MerkleRootForm, ciphertext_root_form: MerkleRootForm, sidecar_entry_form: SidecarEntryFormDescriptor, ciphertext_locator_form: SwarmLocatorForm, sidecar_locator_form: SwarmLocatorForm }`.
//!     - `MigratedCredential { statement_form: DeliveryStatementFormDescriptor, proof_form: DeliveryProofFormDescriptor, envelope_form: EnvelopeProductFormDescriptor, entitlement_form: EntitlementIdFormDescriptor, interval_form: IntervalIndexFormDescriptor, purpose: DeliveryPurpose }`.
//!     - `RetiredParameterSet { parameter_set_digest_form: ParameterSetDigestFormDescriptor, lifecycle_action: ParameterSetLifecycleAction, execution_scope: ExecutionIdempotencyScopeKind, custody_mode: OutputSlotCustodyMode, outcome_record_version: SettlementOutcomeRecordVersion }`.
//!     - Exposes `const fn output_slot(&self) -> ClaimStageOutputSlot` and `const fn inherits_from_input_slots(&self) -> &'static [ClaimStageInputSlot]`.
//!   - `ClaimStageOutputInheritance` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub output_slot: ClaimStageOutputSlot, pub source_input_slot: ClaimStageInputSlot, pub preserved_property: ClaimStageInheritedProperty }`) recording each output product's inherited input-slot properties for DAG fold verification.
//! - Validated plan parameters and static member declaration (private fields, zero production `Default`, explicit boundary admission via `try_new`, returning named two-arm `Result` aliases):
//!   - `ClaimStagePlanParameters` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), constructed exclusively via `ClaimStagePlanParameters::try_new(params: ClaimStagePlanParametersConstructorParams) -> ClaimStagePlanParametersReturn` (`Result<ClaimStagePlanParameters, ClaimStageDeclarationError>`):
//!     - Fields (exposed via `const fn` readers): `operation: ClaimStageOperation`, `finality_mode: ClaimStageFinalityMode`, `crash_repetition_policy: ClaimStageCrashRepetitionPolicy`, `first_finder_dependency: FirstFinderDependencyPolicy`, `issuance_handover_policy: IssuanceHandoverPolicy`, `verifier_key_status_policy: VerifierKeyStatusPolicy`, `sidecar_mutation_policy: SidecarMutationPolicy`, `parameter_set_lifecycle_action: ParameterSetLifecycleAction`, `caip2_namespace: Caip2ChainNamespace`, `max_claim_set_records: u32`, `live_parameter_set_count: u16`, `max_voucher_validity_window_seconds: u64`, `execution_scope: ExecutionIdempotencyScopeKind`, and `outcome_record_version: SettlementOutcomeRecordVersion`.
//!     - Admits `max_claim_set_records` in `MIN_CLAIM_SET_RECORD_COUNT..=MAX_CLAIM_SET_RECORD_COUNT`, `live_parameter_set_count` in `MIN_LIVE_PARAMETER_SETS_AT_CLAIM..=MAX_LIVE_PARAMETER_SETS_PER_ASSET` on `ClaimEscrow` and `PublishSuccessor` (or `1..=MAX_LIVE_PARAMETER_SETS_PER_ASSET` on `AddSidecar`, `ReplaceCredential`, and `RetireParameterSet`), `max_voucher_validity_window_seconds` in `MIN_VOUCHER_VALIDITY_WINDOW_SECONDS..=MAX_VOUCHER_VALIDITY_WINDOW_SECONDS`, `IssuanceHandoverPolicy::EncryptedWithCompatibilityProof` solely on `ClaimEscrow`, operation-matching `SidecarMutationPolicy` and `ParameterSetLifecycleAction`, `ClaimStageCrashRepetitionPolicy::IdempotentFinalizerRetry` solely with `ClaimStageFinalityMode::Compensable`, and `ExecutionIdempotencyScopeKind` matching `ClaimStageCrashRepetitionPolicy` (`StageExecution` or `InnerFamilyCall` on `KeyFencedCustodyReplay`; `SagaFinalizer` or `SagaCompensation` on `IdempotentFinalizerRetry`).
//!   - `ClaimStageMemberDeclaration` (`Clone`, `Debug`, `PartialEq`, `Eq`), constructed via `ClaimStageMemberDeclaration::try_new(params: ClaimStageMemberDeclarationConstructorParams) -> ClaimStageMemberDeclarationReturn` (`Result<ClaimStageMemberDeclaration, ClaimStageDeclarationError>`) and canonical static declaration constructor `ClaimStageMemberDeclaration::escrow_claim_for_operation(params: EscrowClaimOperationDeclarationParams) -> ClaimStageMemberDeclarationReturn` over `EscrowClaimOperationDeclarationParams { pub operation: ClaimStageOperation, pub caip2_namespace: Caip2ChainNamespace, pub finality_mode: ClaimStageFinalityMode }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!     - Fields (exposed via borrow/`const fn` readers): `member_id: ClaimStageIdentifier`, `operation: ClaimStageOperation`, `accepted_input_forms: BTreeMap<ClaimStageInputSlot, BTreeSet<ClaimStageInputFormDescriptor>>`, `emitted_output_forms: BTreeMap<ClaimStageOutputSlot, BTreeSet<ClaimStageOutputFormDescriptor>>`, `output_inheritances: BTreeSet<ClaimStageOutputInheritance>`, `required_relations: BTreeSet<ClaimStageCrossSlotRelation>`, `inner_capabilities: BTreeSet<ClaimStageInnerCapability>`, `admitted_finality_modes: BTreeSet<ClaimStageFinalityMode>`, `admitted_crash_repetition_policies: BTreeSet<ClaimStageCrashRepetitionPolicy>`, `performs_irreversible_effect: bool`, `can_raise_post_admission_refusal: bool`, and `refusal_can_follow_own_effect: bool`.
//!     - Enforces irreversible write-stage posture (`performs_irreversible_effect == true`), saga finality consistency (`refusal_can_follow_own_effect` requires `can_raise_post_admission_refusal == true` and restricts `admitted_finality_modes` strictly to `ClaimStageFinalityMode::Compensable`; admitting `ClaimStageCrashRepetitionPolicy::IdempotentFinalizerRetry` requires `ClaimStageFinalityMode::Compensable` in `admitted_finality_modes`), non-empty `admitted_finality_modes` and `admitted_crash_repetition_policies` (including `KeyFencedCustodyReplay`), and presence of `ClaimStageInnerCapability::IdempotencyStore`.
//!     - Enforces non-empty slot maps with exact slot-to-form-descriptor alignment, operation-mandatory input slots, output slots, and cross-slot relations, optional `CD-06` handover slot pairing (restricting `HandoverSecret`, `HandoverProof`, and `HandoverAcceptance` solely to `ClaimEscrow`, requiring all three together whenever any is declared, and requiring `ClaimStageCrossSlotRelation::HandoverPairedWithProof`), and complete input/output slot membership for every `ClaimStageOutputInheritance`.
//!     - Enforces strict `X33`/`PC-03`/`PC-06`/`CD-06` descriptor invariants (`SignatureSchemeId::MlDsa87` on `ClaimantPqAnchor`, explicit `ReplayKeyingModeIdentifier::{VoucherIdentifier, IntentCounter}` and `PublicSingleUseMaterialKind::{ClaimVoucher, SignedIntent}` on `Voucher` and `Intent`, `MerkleRootForm::ClaimSet` on `Voucher`, `intent_form.caip2_namespace() == caip2_namespace` and `action_kind == params.operation.primary_intent_action()` on `Intent`, `SecretMaterialKind::IssuanceSecret`, `SecretCustodyClass::CustodyProtected`, and `SingleUseScope::AssetScope` on `HandoverSecret`, `deployment_id_single_use == deployment_id_form.single_use_form_descriptor()` on `SuccessorDeployment`, `DeliveryPurpose::Replacement` and `IntervalIndexFormDescriptor::PostGenesisPositive` on `ReplacementDelivery`, and `IssuanceHandoverPolicy::EncryptedWithCompatibilityProof` plus `OutputSlotCustodyMode::EncryptedSingleUseClaimOnce` on `HandoverAcceptance`).
//! - Uniquely owned thread-safe error `ClaimStageDeclarationError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc` handles and zero raw secret bytes):
//!   - Boundary admission variants: `UnknownIdentifierName { domain: ClaimStageDeclarationDomain, unrecognized_name: String }` and `UnknownWireCode { domain: ClaimStageDeclarationDomain, wire_code: u8 }`.
//!   - Plan-parameter refusal variants: `ClaimSetRecordCountOutOfBounds { actual_count: u32, min_count: u32, max_count: u32 }`, `LiveParameterSetCountOutOfBounds { operation: ClaimStageOperation, actual_count: u16, min_count: u16, max_count: u16 }`, `VoucherValidityWindowOutOfBounds { actual_seconds: u64, min_seconds: u64, max_seconds: u64 }`, `HandoverNotAdmittedForOperation { operation: ClaimStageOperation, handover_policy: IssuanceHandoverPolicy }`, `SidecarMutationPolicyMismatch { operation: ClaimStageOperation, actual_policy: SidecarMutationPolicy }`, `ParameterSetLifecycleActionMismatch { operation: ClaimStageOperation, actual_action: ParameterSetLifecycleAction }`, `FinalizerRetryRequiresCompensableFinality { finality_mode: ClaimStageFinalityMode }`, and `ExecutionScopeMismatchForCrashPolicy { crash_policy: ClaimStageCrashRepetitionPolicy, execution_scope: ExecutionIdempotencyScopeKind }`.
//!   - Member-declaration posture refusal variants: `NonIrreversibleWriteStageRefused`, `PostEffectRefusalWithoutRefusalCapability`, `PostEffectRefusalRequiresCompensableFinality { non_compensable_mode: ClaimStageFinalityMode }`, `FinalizerRetryWithoutCompensableFinality`, `EmptyAdmittedFinalityModes`, `EmptyAdmittedCrashRepetitionPolicies`, `MissingKeyFencedCustodyReplayPolicy`, and `MissingIdempotencyStoreInnerCapability`.
//!   - Member-declaration slot and handover-pairing refusal variants: `EmptyAcceptedInputForms`, `EmptyInputSlotFormSet { slot: ClaimStageInputSlot }`, `InputFormSlotMismatch { expected_slot: ClaimStageInputSlot, actual_slot: ClaimStageInputSlot }`, `MissingRequiredInputSlot { operation: ClaimStageOperation, slot: ClaimStageInputSlot }`, `EmptyEmittedOutputForms`, `EmptyOutputSlotFormSet { slot: ClaimStageOutputSlot }`, `OutputFormSlotMismatch { expected_slot: ClaimStageOutputSlot, actual_slot: ClaimStageOutputSlot }`, `MissingRequiredOutputSlot { operation: ClaimStageOperation, slot: ClaimStageOutputSlot }`, `HandoverSlotsNotAdmittedForOperation { operation: ClaimStageOperation }`, and `IncompleteHandoverSlotPairing`.
//!   - Member-declaration inheritance and relation refusal variants: `EmptyOutputInheritances`, `UndeclaredInheritanceSlot { output_slot: ClaimStageOutputSlot, source_input_slot: ClaimStageInputSlot }`, and `MissingMandatoryCrossSlotRelation { operation: ClaimStageOperation, relation: ClaimStageCrossSlotRelation }`.
//!   - Member-declaration voucher, intent, and anchor form-invariant refusal variants: `NonMlDsa87ClaimantAnchor { actual_scheme: SignatureSchemeId }`, `InvalidReplayKeyingMode { slot: ClaimStageInputSlot, actual_mode: ReplayKeyingModeIdentifier }`, `InvalidSingleUseMaterialKind { slot: ClaimStageInputSlot, actual_kind: PublicSingleUseMaterialKind }`, `InvalidClaimSetRootForm { actual_form: MerkleRootForm }`, `IntentNamespaceMismatch { intent_form: SignedIntentFormDescriptor, caip2_namespace: Caip2ChainNamespace }`, and `IntentActionMismatch { operation: ClaimStageOperation, actual_action: IntentActionKind }`.
//!   - Member-declaration handover, successor, and replacement form-invariant refusal variants: `InvalidHandoverSecretMaterialKind { actual_kind: SecretMaterialKind }`, `InvalidHandoverSecretCustodyClass { actual_class: SecretCustodyClass }`, `InvalidHandoverSingleUseScope { actual_scope: SingleUseScope }`, `DeploymentIdSingleUseFormMismatch { deployment_id_form: DeploymentIdFormDescriptor, actual_form: SingleUseFormDescriptor }`, `InvalidReplacementDeliveryPurpose { actual_purpose: DeliveryPurpose }`, `InvalidReplacementIntervalForm { actual_form: IntervalIndexFormDescriptor }`, `InvalidHandoverAcceptancePolicy { actual_policy: IssuanceHandoverPolicy }`, and `InvalidHandoverAcceptanceCustodyMode { actual_mode: OutputSlotCustodyMode }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]` (with zero `port_substitute` on `claim-stage-port` and zero builders on parameterless closed-set enums):
//!   - Owned-object `<Type>Overrides` and `build_<type>` builders for `ClaimStageOutputInheritance`, `ClaimStagePlanParametersConstructorParams`, `ClaimStagePlanParameters`, `ClaimStageMemberDeclarationConstructorParams`, `ClaimStageMemberDeclaration`, and `EscrowClaimOperationDeclarationParams`.
//!
//! Branches (closed-set identifiers, form descriptors, and `ClaimStageOutputInheritance` canonical `Ord` and `ALL` ordering):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `ALL` on every parameterless closed-set identifier (`ClaimStageDeclarationDomain`, `ClaimStageIdentifier`, `ClaimStageOperation`, `ClaimStageFinalityMode`, `ClaimStageCrashRepetitionPolicy`, `FirstFinderDependencyPolicy`, `IssuanceHandoverPolicy`, `VerifierKeyStatusPolicy`, `SidecarMutationPolicy`, `ParameterSetLifecycleAction`, `ClaimStageInputSlot`, `ClaimStageOutputSlot`, `ClaimStageCrossSlotRelation`, `ClaimStageInnerCapability`, and `ClaimStageInheritedProperty`) is inspected across adjacent pairs and `BTreeSet` insertion, and parameterized `ClaimStageInputFormDescriptor`, `ClaimStageOutputFormDescriptor`, and `ClaimStageOutputInheritance` values are compared across distinct variants and fields.
//!   Decision: derived `Ord` ranks every parameterless closed set in strictly ascending `ALL` and `wire_code` order (`1_u8..=N_u8`) and orders parameterized descriptors and inheritance structs deterministically by variant then field in declared order.
//!   Dependency: `Ord::cmp` and each identifier's `wire_code`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically with strictly ascending nonzero wire codes and deterministic descriptor ordering.
//!
//! Branches (closed-set `name` and `wire_code` projections):
//! - `BRANCH-IDENTIFIER-NAME-AND-WIRE-CODE`: Condition: any variant of the fifteen parameterless closed-set identifiers is queried via `name(self)` or `wire_code(self)`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct static lowercase snake-case `&'static str` spelling and distinct nonzero `u8` wire code (`0_u8` reserved outside `ALL`).
//!   Dependency: none.
//!   Outcome: returns the variant's canonical `&'static str` spelling or nonzero `u8` wire code.
//!
//! Branches (closed-set `try_from_name` and `TryFrom<&str>` boundary admission):
//! - `BRANCH-TRY-FROM-NAME-ADMITTED`: Condition: boundary text `name` matches the declared `name()` spelling of a variant in the target closed identifier's `ALL`.
//!   Decision: total spelling comparison across `ALL` matches the unique variant.
//!   Dependency: each closed identifier's `name`.
//!   Outcome: returns `Ok(<Identifier>)` for the matched variant.
//! - `BRANCH-TRY-FROM-NAME-UNKNOWN`: Condition: boundary text `name` matches no variant spelling in `ALL`.
//!   Decision: spelling scan exhausts `ALL` without match and refuses unrecognized text fail-closed.
//!   Dependency: each closed identifier's `name`.
//!   Outcome: returns `Err(ClaimStageDeclarationError::UnknownIdentifierName { domain, unrecognized_name })`.
//!
//! Branches (closed-set `try_from_wire_code` and `TryFrom<u8>` boundary admission):
//! - `BRANCH-TRY-FROM-WIRE-CODE-ADMITTED`: Condition: boundary `wire_code` equals the nonzero `wire_code()` of a variant in the target closed identifier's `ALL`.
//!   Decision: total wire-code comparison across `ALL` matches the unique variant.
//!   Dependency: each closed identifier's `wire_code`.
//!   Outcome: returns `Ok(<Identifier>)` for the matched variant.
//! - `BRANCH-TRY-FROM-WIRE-CODE-UNKNOWN`: Condition: boundary `wire_code` is `0_u8` or matches no variant in `ALL`.
//!   Decision: wire-code scan exhausts `ALL` without match and refuses zero-initialized or unrecognized codes fail-closed.
//!   Dependency: each closed identifier's `wire_code`.
//!   Outcome: returns `Err(ClaimStageDeclarationError::UnknownWireCode { domain, wire_code })`.
//!
//! Branches (`ClaimStageOperation::primary_intent_action`, `requires_claim_voucher`, `requires_all_live_sidecar_coverage`, `preserves_ciphertext_without_reencryption`, and `admits_optional_issuance_handover`):
//! - `BRANCH-OPERATION-PROJECTIONS`: Condition: any closed `ClaimStageOperation` variant (`ClaimEscrow`, `AddSidecar`, `PublishSuccessor`, `ReplaceCredential`, or `RetireParameterSet`) is queried for its intent action or operation-policy flags.
//!   Decision: exhaustive `match` maps each operation onto its exact `IntentActionKind` from [`protocol_products::intent_and_voucher_forms`] and sets `requires_claim_voucher` and `admits_optional_issuance_handover` solely on `ClaimEscrow`, `requires_all_live_sidecar_coverage` on `PublishSuccessor`, and `preserves_ciphertext_without_reencryption` on `AddSidecar`.
//!   Dependency: none.
//!   Outcome: returns the exact `IntentActionKind` or boolean capability flag.
//!
//! Branches (`ClaimStageFinalityMode::requires_finalizer_and_compensation`, `permits_post_effect_refusal`, and `requires_strictly_downstream_of_refusal_stages`):
//! - `BRANCH-FINALITY-MODE-PROJECTIONS`: Condition: `self` is `Compensable`, `Resumable`, or `Terminal`.
//!   Decision: exhaustive `match` assigns `requires_finalizer_and_compensation = true` and `permits_post_effect_refusal = true` solely to `Compensable`, and `requires_strictly_downstream_of_refusal_stages = true` to `Resumable` and `Terminal`.
//!   Dependency: none.
//!   Outcome: returns the exact finality-ordering boolean.
//!
//! Branches (`ClaimStageInputSlot::is_single_use_slot`):
//! - `BRANCH-INPUT-SLOT-SINGLE-USE`: Condition: `self` is `Voucher`, `Intent`, `HandoverSecret`, `SuccessorDeployment`, or `ReplacementDelivery`.
//!   Decision: exhaustive `match` classifies slots carrying move-only single-use vouchers, intents, issuance secrets, deployment-ID allocations, or replacement witnesses/wrap coins as single-use custody inputs.
//!   Dependency: none.
//!   Outcome: returns `true`.
//! - `BRANCH-INPUT-SLOT-MULTI-USE`: Condition: `self` is `ClaimantParameterSet`, `ClaimantPqAnchor`, `VerifierKey`, `EscrowHashCard`, `HandoverProof`, or `SidecarBundle`.
//!   Decision: exhaustive `match` classifies public multi-use metadata and sidecar slots as non-single-use.
//!   Dependency: none.
//!   Outcome: returns `false`.
//!
//! Branches (`ClaimStageInputFormDescriptor::input_slot` and `is_single_use`):
//! - `BRANCH-INPUT-FORM-SLOT-AND-CUSTODY`: Condition: any closed `ClaimStageInputFormDescriptor` variant is queried for its named input slot or single-use classification.
//!   Decision: exhaustive `match` projects each variant onto its corresponding `ClaimStageInputSlot` and delegates `is_single_use` to `ClaimStageInputSlot::is_single_use_slot`.
//!   Dependency: `ClaimStageInputSlot::is_single_use_slot`.
//!   Outcome: returns the matching `ClaimStageInputSlot` or single-use boolean.
//!
//! Branches (`ClaimStageOutputFormDescriptor::output_slot` and `inherits_from_input_slots`):
//! - `BRANCH-OUTPUT-FORM-SLOT-AND-INHERITANCE`: Condition: any closed `ClaimStageOutputFormDescriptor` variant is queried for its named output slot or inherited input-slot list.
//!   Decision: exhaustive `match` projects each variant onto its corresponding `ClaimStageOutputSlot` and static `&'static [ClaimStageInputSlot]` slice listing every input slot whose properties that output depends on (`AuthorityReceipt` from `[Voucher, Intent, ClaimantParameterSet, ClaimantPqAnchor, VerifierKey, EscrowHashCard]`; `HandoverAcceptance` from `[HandoverSecret, HandoverProof]`; `AddedSidecar` from `[Intent, EscrowHashCard, SidecarBundle]`; `SuccessorHashCard` from `[Intent, EscrowHashCard, SidecarBundle, SuccessorDeployment]`; `MigratedCredential` from `[Intent, EscrowHashCard, ClaimantParameterSet, ReplacementDelivery]`; `RetiredParameterSet` from `[Intent, EscrowHashCard]`).
//!   Dependency: none.
//!   Outcome: returns the matching `ClaimStageOutputSlot` or static input-slot slice.
//!
//! Branches (`ClaimStagePlanParameters::try_new`):
//! - `BRANCH-PLAN-PARAMS-CLAIM-SET-BOUNDS-REFUSED`: Condition: `params.max_claim_set_records < MIN_CLAIM_SET_RECORD_COUNT` or `params.max_claim_set_records > MAX_CLAIM_SET_RECORD_COUNT`.
//!   Decision: refuses zero-record or oversized claim-set batch ceilings before plan admission (`PC-06`).
//!   Dependency: none.
//!   Outcome: returns `Err(ClaimStageDeclarationError::ClaimSetRecordCountOutOfBounds { actual_count, min_count: MIN_CLAIM_SET_RECORD_COUNT, max_count: MAX_CLAIM_SET_RECORD_COUNT })`.
//! - `BRANCH-PLAN-PARAMS-LIVE-SET-BOUNDS-REFUSED`: Condition: `params.live_parameter_set_count` falls below `MIN_LIVE_PARAMETER_SETS_AT_CLAIM` (`2`) when `params.operation` is `ClaimEscrow` or `PublishSuccessor`, falls below `1` on `AddSidecar`, `ReplaceCredential`, or `RetireParameterSet`, or exceeds `MAX_LIVE_PARAMETER_SETS_PER_ASSET` (`32`).
//!   Decision: enforces simultaneous live escrow and claimant parameter-set coverage on claim and successor deployments and bounded sidecar counts (`PC-05`, `CD-06`, `LC-09`).
//!   Dependency: none.
//!   Outcome: returns `Err(ClaimStageDeclarationError::LiveParameterSetCountOutOfBounds { operation, actual_count, min_count, max_count: MAX_LIVE_PARAMETER_SETS_PER_ASSET })`.
//! - `BRANCH-PLAN-PARAMS-VOUCHER-WINDOW-REFUSED`: Condition: `params.max_voucher_validity_window_seconds < MIN_VOUCHER_VALIDITY_WINDOW_SECONDS` or `params.max_voucher_validity_window_seconds > MAX_VOUCHER_VALIDITY_WINDOW_SECONDS`.
//!   Decision: refuses zero-duration or excessive `CT-CLAIM-VOUCHER-V1` validity windows (`PC-03`, `PC-07`).
//!   Dependency: none.
//!   Outcome: returns `Err(ClaimStageDeclarationError::VoucherValidityWindowOutOfBounds { actual_seconds, min_seconds: MIN_VOUCHER_VALIDITY_WINDOW_SECONDS, max_seconds: MAX_VOUCHER_VALIDITY_WINDOW_SECONDS })`.
//! - `BRANCH-PLAN-PARAMS-HANDOVER-DISALLOWED`: Condition: `params.issuance_handover_policy == IssuanceHandoverPolicy::EncryptedWithCompatibilityProof` and `!params.operation.admits_optional_issuance_handover()`.
//!   Decision: restricts optional encrypted escrow issuance-secret handover strictly to `ClaimStageOperation::ClaimEscrow` (`CD-06`).
//!   Dependency: `ClaimStageOperation::admits_optional_issuance_handover`.
//!   Outcome: returns `Err(ClaimStageDeclarationError::HandoverNotAdmittedForOperation { operation, handover_policy })`.
//! - `BRANCH-PLAN-PARAMS-SIDECAR-POLICY-MISMATCH`: Condition: `params.sidecar_mutation_policy` disagrees with `params.operation` (requiring `AppendForNewlyLiveSet` on `AddSidecar`, `FullLiveSetCoverage` on `PublishSuccessor`, and `Unchanged` on `ClaimEscrow`, `ReplaceCredential`, and `RetireParameterSet`).
//!   Decision: enforces `LC-09` zero-re-encryption sidecar append, successor complete live-set coverage, and immutability of registered sidecars.
//!   Dependency: none.
//!   Outcome: returns `Err(ClaimStageDeclarationError::SidecarMutationPolicyMismatch { operation, actual_policy })`.
//! - `BRANCH-PLAN-PARAMS-LIFECYCLE-ACTION-MISMATCH`: Condition: `params.parameter_set_lifecycle_action` disagrees with `params.operation` (requiring `RegisterAndMarkLive` on `ClaimEscrow`, `PreserveLive` on `AddSidecar`, `PublishSuccessor`, and `ReplaceCredential`, and `RetireWhenZeroLiveEntitlements` on `RetireParameterSet`).
//!   Decision: enforces `PC-05`, `CD-06`, and `LC-09` parameter-set registration, continuity, and retirement rules.
//!   Dependency: none.
//!   Outcome: returns `Err(ClaimStageDeclarationError::ParameterSetLifecycleActionMismatch { operation, actual_action })`.
//! - `BRANCH-PLAN-PARAMS-FINALIZER-RETRY-NON-COMPENSABLE`: Condition: `params.crash_repetition_policy == ClaimStageCrashRepetitionPolicy::IdempotentFinalizerRetry` and `!params.finality_mode.requires_finalizer_and_compensation()`.
//!   Decision: restricts finalizer and compensation child-key retry strictly to `ClaimStageFinalityMode::Compensable` stages because `Resumable` and `Terminal` stages declare no finalizer or compensation.
//!   Dependency: `ClaimStageFinalityMode::requires_finalizer_and_compensation`.
//!   Outcome: returns `Err(ClaimStageDeclarationError::FinalizerRetryRequiresCompensableFinality { finality_mode: params.finality_mode })`.
//! - `BRANCH-PLAN-PARAMS-EXECUTION-SCOPE-MISMATCH`: Condition: `params.crash_repetition_policy == KeyFencedCustodyReplay` paired with `SagaFinalizer` or `SagaCompensation`, or `params.crash_repetition_policy == IdempotentFinalizerRetry` paired with `StageExecution` or `InnerFamilyCall`.
//!   Decision: aligns non-`SagaRun` `ExecutionIdempotencyScopeKind` from [`boundary_wrappers::idempotency_primitives`] with the declared crash-repetition policy.
//!   Dependency: none.
//!   Outcome: returns `Err(ClaimStageDeclarationError::ExecutionScopeMismatchForCrashPolicy { crash_policy, execution_scope })`.
//! - `BRANCH-PLAN-PARAMS-VALID`: Condition: all bounds, handover, sidecar-mutation, parameter-set lifecycle, finality-to-crash-policy, and execution-scope invariants hold.
//!   Decision: constructs validated `ClaimStagePlanParameters` with `FirstFinderDependencyPolicy::Independent` (`PC-04`) and `VerifierKeyStatusPolicy::ActiveWithinWindow` (`PC-07`).
//!   Dependency: none.
//!   Outcome: returns `Ok(ClaimStagePlanParameters)`.
//!
//! Branches (`ClaimStageMemberDeclaration::try_new`):
//! - `BRANCH-DECLARATION-NON-IRREVERSIBLE-REFUSED`: Condition: `!params.performs_irreversible_effect`.
//!   Decision: refuses declarations claiming zero irreversible side effect on the write-path `claim-stage-port` family.
//!   Dependency: none.
//!   Outcome: returns `Err(ClaimStageDeclarationError::NonIrreversibleWriteStageRefused)`.
//! - `BRANCH-DECLARATION-POST-EFFECT-REFUSAL-INCONSISTENT`: Condition: `params.refusal_can_follow_own_effect && !params.can_raise_post_admission_refusal`.
//!   Decision: refuses contradictory refusal flags declaring post-effect refusal without post-admission refusal capability.
//!   Dependency: none.
//!   Outcome: returns `Err(ClaimStageDeclarationError::PostEffectRefusalWithoutRefusalCapability)`.
//! - `BRANCH-DECLARATION-FINALITY-OR-CRASH-POLICY-EMPTY`: Condition: `params.admitted_finality_modes.is_empty()`, `params.admitted_crash_repetition_policies.is_empty()`, or `!params.admitted_crash_repetition_policies.contains(&ClaimStageCrashRepetitionPolicy::KeyFencedCustodyReplay)`.
//!   Decision: requires non-empty finality modes and lease-fenced single-use custody replay admission on every write-path claim member.
//!   Dependency: none.
//!   Outcome: returns `Err(EmptyAdmittedFinalityModes)`, `Err(EmptyAdmittedCrashRepetitionPolicies)`, or `Err(MissingKeyFencedCustodyReplayPolicy)`.
//! - `BRANCH-DECLARATION-POST-EFFECT-REFUSAL-REQUIRES-COMPENSABLE`: Condition: `params.refusal_can_follow_own_effect` and `params.admitted_finality_modes` contains `Resumable` or `Terminal`.
//!   Decision: enforces saga finality by refusing non-`Compensable` finality modes whenever a stage's refusal can follow its own irreversible effect.
//!   Dependency: `ClaimStageFinalityMode::permits_post_effect_refusal`.
//!   Outcome: returns `Err(ClaimStageDeclarationError::PostEffectRefusalRequiresCompensableFinality { non_compensable_mode })`.
//! - `BRANCH-DECLARATION-FINALIZER-RETRY-WITHOUT-COMPENSABLE`: Condition: `params.admitted_crash_repetition_policies.contains(&ClaimStageCrashRepetitionPolicy::IdempotentFinalizerRetry)` and `!params.admitted_finality_modes.contains(&ClaimStageFinalityMode::Compensable)`.
//!   Decision: refuses compensable finalizer/compensation child-key retry admission on declarations admitting no `Compensable` finality mode.
//!   Dependency: none.
//!   Outcome: returns `Err(ClaimStageDeclarationError::FinalizerRetryWithoutCompensableFinality)`.
//! - `BRANCH-DECLARATION-MISSING-IDEMPOTENCY-CAPABILITY`: Condition: `!params.inner_capabilities.contains(&ClaimStageInnerCapability::IdempotencyStore)`.
//!   Decision: requires durable idempotency-store custody capability on every irreversible claim-stage declaration.
//!   Dependency: none.
//!   Outcome: returns `Err(ClaimStageDeclarationError::MissingIdempotencyStoreInnerCapability)`.
//! - `BRANCH-DECLARATION-INPUT-SLOTS-INVALID`: Condition: `params.accepted_input_forms` is empty, contains an empty `BTreeSet` for any slot, holds a `ClaimStageInputFormDescriptor` whose `input_slot()` disagrees with its map key, or omits any mandatory input slot required by `params.operation` (`ClaimEscrow`: `Voucher`, `Intent`, `ClaimantParameterSet`, `ClaimantPqAnchor`, `VerifierKey`, `EscrowHashCard`; `AddSidecar`: `Intent`, `EscrowHashCard`, `SidecarBundle`; `PublishSuccessor`: `Intent`, `EscrowHashCard`, `SidecarBundle`, `SuccessorDeployment`; `ReplaceCredential`: `Intent`, `EscrowHashCard`, `ClaimantParameterSet`, `ReplacementDelivery`; `RetireParameterSet`: `Intent`, `EscrowHashCard`).
//!   Decision: validates complete, aligned, operation-sufficient input slot declarations before plan admission.
//!   Dependency: `ClaimStageInputFormDescriptor::input_slot`.
//!   Outcome: returns `Err(EmptyAcceptedInputForms)`, `Err(EmptyInputSlotFormSet { slot })`, `Err(InputFormSlotMismatch { expected_slot, actual_slot })`, or `Err(MissingRequiredInputSlot { operation, slot })`.
//! - `BRANCH-DECLARATION-INPUT-FORM-INVARIANT-REFUSED`: Condition: any accepted `ClaimStageInputFormDescriptor` violates `X33`, `PC-03`, `PC-06`, or `CD-06` invariants:
//!   `ClaimantPqAnchor` with `signer_scheme != SignatureSchemeId::MlDsa87`; `Voucher` with `replay_mode != ReplayKeyingModeIdentifier::VoucherIdentifier`, `single_use_material_kind != PublicSingleUseMaterialKind::ClaimVoucher`, or non-`MerkleRootForm::ClaimSet`; `Intent` with `replay_mode != ReplayKeyingModeIdentifier::IntentCounter`, `single_use_material_kind != PublicSingleUseMaterialKind::SignedIntent`, `intent_form.caip2_namespace() != caip2_namespace`, or `action_kind != params.operation.primary_intent_action()`;
//!   `HandoverSecret` with `secret_material_kind != SecretMaterialKind::IssuanceSecret`, `secret_custody_class != SecretCustodyClass::CustodyProtected`, or `single_use_scope != SingleUseScope::AssetScope`; `SuccessorDeployment` with `deployment_id_single_use != deployment_id_form.single_use_form_descriptor()`; or `ReplacementDelivery` with `purpose != DeliveryPurpose::Replacement` or `interval_form != IntervalIndexFormDescriptor::PostGenesisPositive`.
//!   Decision: enforces explicit-nonce anti-replay, `ML-DSA-87` post-quantum anchor authority, `CT-MERKLE-512-4K-V1` claim-set roots, aligned `CAIP-2` intent namespaces and actions, payload-length-independent custody-protected asset-scope issuance-secret handover, fixed deployment-ID single-use framing, and post-genesis voluntary replacement at declaration admission.
//!   Dependency: `SignedIntentFormDescriptor::caip2_namespace`, `ClaimStageOperation::primary_intent_action`, and `DeploymentIdFormDescriptor::single_use_form_descriptor`.
//!   Outcome: returns `Err(NonMlDsa87ClaimantAnchor { actual_scheme })`, `Err(InvalidReplayKeyingMode { slot, actual_mode })`, `Err(InvalidSingleUseMaterialKind { slot, actual_kind })`, `Err(InvalidClaimSetRootForm { actual_form })`, `Err(IntentNamespaceMismatch { intent_form, caip2_namespace })`, `Err(IntentActionMismatch { operation, actual_action })`, `Err(InvalidHandoverSecretMaterialKind { actual_kind })`, `Err(InvalidHandoverSecretCustodyClass { actual_class })`, `Err(InvalidHandoverSingleUseScope { actual_scope })`, `Err(DeploymentIdSingleUseFormMismatch { deployment_id_form, actual_form })`, `Err(InvalidReplacementDeliveryPurpose { actual_purpose })`, or `Err(InvalidReplacementIntervalForm { actual_form })`.
//! - `BRANCH-DECLARATION-OUTPUT-SLOTS-INVALID`: Condition: `params.emitted_output_forms` is empty, contains an empty `BTreeSet` for any slot, holds a `ClaimStageOutputFormDescriptor` whose `output_slot()` disagrees with its map key, or omits the mandatory output slot required by `params.operation` (`ClaimEscrow`: `AuthorityReceipt`; `AddSidecar`: `AddedSidecar`; `PublishSuccessor`: `SuccessorHashCard`; `ReplaceCredential`: `MigratedCredential`; `RetireParameterSet`: `RetiredParameterSet`).
//!   Decision: validates complete, aligned, operation-sufficient output slot declarations.
//!   Dependency: `ClaimStageOutputFormDescriptor::output_slot`.
//!   Outcome: returns `Err(EmptyEmittedOutputForms)`, `Err(EmptyOutputSlotFormSet { slot })`, `Err(OutputFormSlotMismatch { expected_slot, actual_slot })`, or `Err(MissingRequiredOutputSlot { operation, slot })`.
//! - `BRANCH-DECLARATION-OUTPUT-FORM-INVARIANT-REFUSED`: Condition: any emitted `ClaimStageOutputFormDescriptor::HandoverAcceptance` carries `handover_policy != IssuanceHandoverPolicy::EncryptedWithCompatibilityProof` or `custody_mode != OutputSlotCustodyMode::EncryptedSingleUseClaimOnce`.
//!   Decision: enforces `CD-06` compatibility-proved single-use encrypted custody on emitted escrow issuance-secret handover outputs.
//!   Dependency: none.
//!   Outcome: returns `Err(InvalidHandoverAcceptancePolicy { actual_policy })` or `Err(InvalidHandoverAcceptanceCustodyMode { actual_mode })`.
//! - `BRANCH-DECLARATION-HANDOVER-PAIRING-INVALID`: Condition: any of `ClaimStageInputSlot::HandoverSecret`, `ClaimStageInputSlot::HandoverProof`, or `ClaimStageOutputSlot::HandoverAcceptance` is declared when `!params.operation.admits_optional_issuance_handover()`, or when fewer than all three handover slots are declared together.
//!   Decision: enforces `CD-06` optional encrypted handover exclusively on `ClaimEscrow` and strictly paired with both a compatibility proof input and handover acceptance output.
//!   Dependency: `ClaimStageOperation::admits_optional_issuance_handover`.
//!   Outcome: returns `Err(HandoverSlotsNotAdmittedForOperation { operation })` or `Err(IncompleteHandoverSlotPairing)`.
//! - `BRANCH-DECLARATION-INHERITANCE-INVALID`: Condition: `params.output_inheritances` is empty or names an `output_slot` absent from `params.emitted_output_forms` or a `source_input_slot` absent from `params.accepted_input_forms`.
//!   Decision: guarantees every emitted output form's declared property inheritance maps exclusively between declared input and output slots.
//!   Dependency: none.
//!   Outcome: returns `Err(EmptyOutputInheritances)` or `Err(UndeclaredInheritanceSlot { output_slot, source_input_slot })`.
//! - `BRANCH-DECLARATION-MANDATORY-RELATIONS-MISSING`: Condition: `params.required_relations` omits `ExplicitNonceAntiReplay` (`X33`) on any operation, omits `FirstFinderIndependentExecution` (`PC-04`), `VoucherMatchesClaimantParameterSet` (`PC-03`), `VoucherChainMatchesIntent` (`PC-03`), `VerifierKeyActiveAndBound` (`PC-07`), or `ClaimSetRootIsCtMerkle512` (`PC-06`) on `ClaimEscrow`, omits `HandoverPairedWithProof` (`CD-06`) whenever handover slots are declared on `ClaimEscrow`, omits `SidecarAdditionZeroReencryption` (`LC-09`) on `AddSidecar`, omits `SuccessorCoversAllLiveSets` (`PC-05`, `CD-06`, `LC-09`) on `PublishSuccessor`, omits `ReplacementTargetsClaimantSet` (`CD-06`) on `ReplaceCredential`, or omits `RetirementRequiresZeroEntitlements` (`LC-09`, `CD-06`) on `RetireParameterSet`.
//!   Decision: refuses incomplete cross-slot relation sets so the DAG fold and `acceptance` enforce every protocol invariant.
//!   Dependency: none.
//!   Outcome: returns `Err(ClaimStageDeclarationError::MissingMandatoryCrossSlotRelation { operation, relation })`.
//! - `BRANCH-DECLARATION-VALID`: Condition: all irreversibility, finality, inner-capability, input-slot, input-form-invariant, output-slot, output-form-invariant, handover-pairing, output-inheritance, and cross-slot relation checks pass.
//!   Decision: constructs validated `ClaimStageMemberDeclaration`.
//!   Dependency: none.
//!   Outcome: returns `Ok(ClaimStageMemberDeclaration)`.
//!
//! Branches (`ClaimStageMemberDeclaration::escrow_claim_for_operation`):
//! - `BRANCH-ESCROW-CLAIM-DECLARATION-FOR-OPERATION`: Condition: caller requests the canonical static `ClaimStageIdentifier::EscrowClaim` declaration for a closed `(operation, caip2_namespace, finality_mode)` triple (`EscrowClaimOperationDeclarationParams`).
//!   Decision: assembles the exact `Base` (`Caip2ChainNamespace::Eip155`, `ClaimVoucherFormDescriptor::BaseDualSigned`, `SignedIntentFormDescriptor::EvmEip712`, `PrincipalIdFormDescriptor::EvmBytes20`) or `Chain_PQ` (`Caip2ChainNamespace::ChainPq`, `ClaimVoucherFormDescriptor::PqPureMlDsa87`, `SignedIntentFormDescriptor::PqNativeMlDsa87`, `PrincipalIdFormDescriptor::ProtocolBytes64`) accepted input forms, emitted output forms, output inheritances, mandatory cross-slot relations, inner capabilities, and finality posture (`refusal_can_follow_own_effect = finality_mode.permits_post_effect_refusal()`), and delegates validation through `ClaimStageMemberDeclaration::try_new`.
//!   Dependency: `ClaimStageFinalityMode::permits_post_effect_refusal` and `ClaimStageMemberDeclaration::try_new`.
//!   Outcome: returns `Ok(ClaimStageMemberDeclaration)` for the requested `EscrowClaim` operation and chain namespace.

mod error_fmt;
mod escrow_claim_declaration;
mod forms;
mod identifiers;
mod interface;
mod interface_error;
mod interface_forms;
mod interface_identifiers;
mod member_declaration;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod plan_parameters;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_escrow_claim_for_operation;
#[cfg(test)]
mod test_forms_and_error;
#[cfg(test)]
mod test_member_form_invariants;
#[cfg(test)]
mod test_member_posture_and_slots;
#[cfg(test)]
mod test_plan_parameters;

pub use self::interface::{
    ClaimStageCrashRepetitionPolicy, ClaimStageCrashRepetitionPolicyAdmissionReturn,
    ClaimStageCrossSlotRelation, ClaimStageCrossSlotRelationAdmissionReturn,
    ClaimStageDeclarationDomain, ClaimStageDeclarationDomainAdmissionReturn,
    ClaimStageDeclarationError, ClaimStageFinalityMode, ClaimStageFinalityModeAdmissionReturn,
    ClaimStageIdentifier, ClaimStageIdentifierAdmissionReturn, ClaimStageInheritedProperty,
    ClaimStageInheritedPropertyAdmissionReturn, ClaimStageInnerCapability,
    ClaimStageInnerCapabilityAdmissionReturn, ClaimStageInputFormDescriptor, ClaimStageInputSlot,
    ClaimStageInputSlotAdmissionReturn, ClaimStageMemberDeclaration,
    ClaimStageMemberDeclarationConstructorParams, ClaimStageMemberDeclarationReturn,
    ClaimStageOperation, ClaimStageOperationAdmissionReturn, ClaimStageOutputFormDescriptor,
    ClaimStageOutputInheritance, ClaimStageOutputSlot, ClaimStageOutputSlotAdmissionReturn,
    ClaimStagePlanParameters, ClaimStagePlanParametersConstructorParams,
    ClaimStagePlanParametersReturn, EscrowClaimOperationDeclarationParams,
    FirstFinderDependencyPolicy, FirstFinderDependencyPolicyAdmissionReturn,
    IssuanceHandoverPolicy, IssuanceHandoverPolicyAdmissionReturn, MAX_CLAIM_SET_RECORD_COUNT,
    MAX_LIVE_PARAMETER_SETS_PER_ASSET, MAX_VOUCHER_VALIDITY_WINDOW_SECONDS,
    MIN_CLAIM_SET_RECORD_COUNT, MIN_LIVE_PARAMETER_SETS_AT_CLAIM, MIN_VOUCHER_NONCE_VALUE,
    MIN_VOUCHER_VALIDITY_WINDOW_SECONDS, ParameterSetLifecycleAction,
    ParameterSetLifecycleActionAdmissionReturn, SidecarMutationPolicy,
    SidecarMutationPolicyAdmissionReturn, VerifierKeyStatusPolicy,
    VerifierKeyStatusPolicyAdmissionReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    ClaimStageMemberDeclarationConstructorParamsOverrides, ClaimStageMemberDeclarationOverrides,
    ClaimStageOutputInheritanceOverrides, ClaimStagePlanParametersConstructorParamsOverrides,
    ClaimStagePlanParametersOverrides, EscrowClaimOperationDeclarationParamsOverrides,
    build_claim_stage_member_declaration, build_claim_stage_member_declaration_constructor_params,
    build_claim_stage_output_inheritance, build_claim_stage_plan_parameters,
    build_claim_stage_plan_parameters_constructor_params,
    build_escrow_claim_operation_declaration_params,
};
