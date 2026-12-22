//! Claim-stage voucher-form, `VoucherNonce` (`X33`), sidecar-compatibility, and finality acceptance function (`IC-05`, `PC-03` to `PC-07`, `CD-06`, `LC-09`, `X33`).
//!
//! Cross-references [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::swarm_locators`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`].
//!
//! This family-acceptance folder owns the single pure, deterministic pre-run fold and pre-decode receipt compatibility function (`admit_claim_stage_composition`) for the write-path irreversible `claim-stage-port` family, invoked both by `plan-orchestrator/fold` ahead of execution over static declarations, stage plan parameters, and declared slot forms and by `claim-stage-port/call`, `claim-stage-port/reconcile`, and claim-stage concretes on receipt ahead of product decoding.
//! Because pre-run composition refusals are distinct from runtime family errors and runtime value refusals, `ClaimStageCompositionRefusal` is its own uniquely owned, secret-free error type with zero dependency on `claim-stage-port/error`, `claim-stage-port/port`, `idempotency-store-port`, or any concrete, adapter, or process-boundary package, and `admit_claim_stage_composition` returns `Result<ClaimStageOutputForms, ClaimStageCompositionRefusal>` directly through the named `ClaimStageAcceptanceReturn` alias with zero per-function return wrapper.
//! Every acceptance check inspects validated member declarations, stage plan parameters, collaborator sets, DAG finality-ordering context, and closed input form descriptors alone, with zero runtime payload reads, zero side effects, zero secret exposure, zero `port_substitute`, and zero production `Default` implementations.
//!
//! Requirements:
//! - `IC-05`
//! - `PC-03`
//! - `PC-04`
//! - `PC-05`
//! - `PC-06`
//! - `PC-07`
//! - `CD-06`
//! - `LC-09`
//! - `X33`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across `ClaimStageCompositionRefusal` variants, zero production `Default` implementations, and derived total `Ord` across all owned parameter and slot-bundle structs):
//! - Stage finality-ordering context and acceptance plan parameters:
//!   - `ClaimStageFinalityOrderingContext` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!     `{ pub has_downstream_or_concurrent_refusal_capable_stage: bool, pub has_non_compensable_upstream_or_concurrent_irreversible_stage: bool, pub finalizer_wired_in_plan: bool, pub compensation_wired_in_plan: bool }` carrying the DAG finality-ordering predicates and plan saga wiring flags without runtime payload values (`IC-05`, `PC-05`, `CD-06`).
//!   - `ClaimStageAcceptancePlanParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!     `{ pub plan_parameters: ClaimStagePlanParameters, pub release_form: ReleaseCompatibilitySetFormDescriptor, pub wired_inner_capabilities: BTreeSet<ClaimStageInnerCapability>, pub finality_ordering: ClaimStageFinalityOrderingContext, pub declared_sidecar_count: Option<u16> }` pairing the validated stage `ClaimStagePlanParameters` from [`crate::declaration`] with the release compatibility set from [`protocol_products::compatibility_suite`], the exact collaborator set wired in the plan (`declaration.collaborators == B::SET`, `IC-05`), the DAG finality-ordering context, and the `PublishSuccessor` declared per-live-set sidecar root count (`PC-05`, `CD-06`, `LC-09`).
//! - Input and output form bundles:
//!   - `ClaimStageInputForms` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!     `{ pub slots: BTreeMap<ClaimStageInputSlot, ClaimStageInputFormDescriptor> }` mapping each declared or received input slot in canonical ascending `ClaimStageInputSlot` order to its closed `ClaimStageInputFormDescriptor` from [`crate::declaration`].
//!   - `ClaimStageOutputForms` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!     `{ pub member_id: ClaimStageIdentifier, pub operation: ClaimStageOperation, pub caip2_namespace: Caip2ChainNamespace, pub release_form: ReleaseCompatibilitySetFormDescriptor, pub finality_mode: ClaimStageFinalityMode, pub crash_repetition_policy: ClaimStageCrashRepetitionPolicy, pub execution_scope: ExecutionIdempotencyScopeKind, pub outcome_record_version: SettlementOutcomeRecordVersion, pub consumed_single_use_input_slots: BTreeSet<ClaimStageInputSlot>, pub output_slots: BTreeMap<ClaimStageOutputSlot, ClaimStageOutputFormDescriptor>, pub output_custody_modes: BTreeMap<ClaimStageOutputSlot, OutputSlotCustodyMode>, pub output_inheritances: BTreeSet<ClaimStageOutputInheritance> }`.
//!     `consumed_single_use_input_slots` records every slot in `input_forms.slots` where `ClaimStageInputSlot::is_single_use_slot` holds so the DAG fold enforces single-use single-consumer discipline; `output_custody_modes` maps `HandoverAcceptance` to `OutputSlotCustodyMode::EncryptedSingleUseClaimOnce` and all other emitted output slots to `OutputSlotCustodyMode::PublicMultiUse`; and `output_inheritances` retains every entry of `declaration.output_inheritances()` whose `source_input_slot` is present in `input_forms.slots` and whose `output_slot` is present in `output_slots`.
//! - Sole acceptance entrypoint and named signature aliases (borrowing `declaration`, `plan_params`, and `input_forms` to avoid cloning `BTreeSet` and `BTreeMap` member tables on every pre-fold and receipt check, returning `Result<ClaimStageOutputForms, ClaimStageCompositionRefusal>` directly with zero per-function return wrapper and zero collaborator `deps` struct because acceptance is a pure check over declarations, plan parameters, and closed form descriptors):
//!   - `pub type ClaimStageAcceptanceReturn = Result<ClaimStageOutputForms, ClaimStageCompositionRefusal>;`
//!   - `pub type AdmitClaimStageCompositionFn = fn(&ClaimStageMemberDeclaration, &ClaimStageAcceptancePlanParams, &ClaimStageInputForms) -> ClaimStageAcceptanceReturn;`
//!   - `pub fn admit_claim_stage_composition(declaration: &ClaimStageMemberDeclaration, plan_params: &ClaimStageAcceptancePlanParams, input_forms: &ClaimStageInputForms) -> ClaimStageAcceptanceReturn`
//! - Distinct uniquely owned, secret-free, thread-safe pre-run composition refusal error `ClaimStageCompositionRefusal` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles, zero free-form strings, zero raw secret bytes, and returning `None` from `std::error::Error::source` across every variant):
//!   - Operation, finality, and crash-repetition refusal variants:
//!     `OperationMismatch { declaration_operation: ClaimStageOperation, plan_operation: ClaimStageOperation }`, `FinalityModeNotAdmitted { operation: ClaimStageOperation, finality_mode: ClaimStageFinalityMode }`, `CrashRepetitionPolicyNotAdmitted { operation: ClaimStageOperation, crash_repetition_policy: ClaimStageCrashRepetitionPolicy }`, `NonCompensableStageBeforeRefusalCapableStage { operation: ClaimStageOperation, finality_mode: ClaimStageFinalityMode }`, `RefusalCapableStageAfterNonCompensableStage { operation: ClaimStageOperation }`, `CompensableWiringMissingInPlan { operation: ClaimStageOperation, finalizer_wired: bool, compensation_wired: bool }`, and `UnexpectedSagaWiringForNonCompensableStage { operation: ClaimStageOperation, finality_mode: ClaimStageFinalityMode }`.
//!   - Collaborator, handover-readiness, release-namespace, and successor sidecar-count refusal variants:
//!     `CollaboratorSetMismatch { missing_capabilities: BTreeSet<ClaimStageInnerCapability>, unexpected_capabilities: BTreeSet<ClaimStageInnerCapability> }`, `RequiredInnerCapabilityMissing { operation: ClaimStageOperation, capability: ClaimStageInnerCapability }`, `HandoverNotDeclaredOnMember { member_id: ClaimStageIdentifier }`, `ReleaseFormDisallowsChainNamespace { release_form: ReleaseCompatibilitySetFormDescriptor, caip2_namespace: Caip2ChainNamespace }`, `MissingSuccessorSidecarCount { expected_live_set_count: u16 }`, `SuccessorSidecarCountMismatch { expected_live_set_count: u16, actual_sidecar_count: u16 }`, and `UnexpectedSuccessorSidecarCount { operation: ClaimStageOperation, actual_sidecar_count: u16 }`.
//!   - Input-slot integrity, explicit-nonce (`X33`), and signed-intent refusal variants:
//!     `InputSlotKeyMismatch { map_slot: ClaimStageInputSlot, descriptor_slot: ClaimStageInputSlot }`, `MissingRequiredInputSlot { operation: ClaimStageOperation, slot: ClaimStageInputSlot }`, `UnexpectedInputSlot { operation: ClaimStageOperation, slot: ClaimStageInputSlot }`, `InvalidReplayKeyingMode { slot: ClaimStageInputSlot, expected_mode: ReplayKeyingModeIdentifier, actual_mode: ReplayKeyingModeIdentifier }`, `InvalidSingleUseMaterialKind { slot: ClaimStageInputSlot, expected_kind: PublicSingleUseMaterialKind, actual_kind: PublicSingleUseMaterialKind }`, `IntentChainNamespaceMismatch { expected_namespace: Caip2ChainNamespace, intent_form: SignedIntentFormDescriptor, actual_namespace: Caip2ChainNamespace }`, and `IntentActionMismatch { operation: ClaimStageOperation, expected_action: IntentActionKind, actual_action: IntentActionKind }`.
//!   - Escrow hash-card and suite-compatibility refusal variants:
//!     `EscrowHashCardPostureMismatch { hash_card_form: DeploymentHashCardFormDescriptor, actual_posture: DeploymentAuthorityPosture }`, `EscrowHashCardDisclosureDisallowed { hash_card_form: DeploymentHashCardFormDescriptor, disclosure_mode: PlaintextRootDisclosureMode }`, `ClaimEscrowRequiresFirstFinderEscrowCard { actual_posture: DeploymentAuthorityPosture }`, `EscrowHashCardChainMismatch { plan_namespace: Caip2ChainNamespace, expected_chain_forms: SuiteChainFormsIdentifier, actual_chain_forms: SuiteChainFormsIdentifier }`, `ReleaseFormDisallowsCompatibilityStatement { release_form: ReleaseCompatibilitySetFormDescriptor, statement_form: CompatibilityStatementFormDescriptor }`, and `ChainFormsDisallowsStatementForm { chain_forms: SuiteChainFormsIdentifier, statement_form: CompatibilityStatementFormDescriptor }`.
//!   - Voucher, claimant parameter-set, `ML-DSA-87` anchor, and verifier-key (`PC-07`) refusal variants:
//!     `VoucherChainFormMismatch { plan_namespace: Caip2ChainNamespace, expected_voucher_form: ClaimVoucherFormDescriptor, actual_voucher_form: ClaimVoucherFormDescriptor }`, `InvalidClaimSetRootForm { actual_form: MerkleRootForm }`, `ParameterSetLifecycleMismatch { slot: ClaimStageInputSlot, expected_action: ParameterSetLifecycleAction, actual_action: ParameterSetLifecycleAction }`, `ChainFormsDisallowsCapabilityChoice { slot: ClaimStageInputSlot, chain_forms: SuiteChainFormsIdentifier, capability_choice: AlgebraicCapabilityChoice }`, `NonMlDsa87ClaimantAnchor { actual_scheme: SignatureSchemeId }`, `VerifierKeyFormDisallowsScheme { handshake_form: HandshakeKeyCommitmentFormDescriptor, verifier_scheme: SignatureSchemeId }`, and `VerifierKeySchemeIncompatibleWithVoucher { voucher_form: ClaimVoucherFormDescriptor, verifier_scheme: SignatureSchemeId }`.
//!   - Optional `CD-06` encrypted handover-secret refusal variants:
//!     `InvalidHandoverSecretCustody { actual_material_kind: SecretMaterialKind, actual_custody_class: SecretCustodyClass }`, `InvalidHandoverSingleUseScope { actual_scope: SingleUseScope }`, `HandoverIssuanceSecretRequiresAssetScope { issuance_secret_form: IssuanceSecretFormDescriptor }`, and `HandoverEnvelopeAlgebraMustBeRecipientDelivery { envelope_algebra: EnvelopeAlgebraIdentifier }`.
//!   - Optional `CD-06` encrypted handover-proof and pairing refusal variants:
//!     `HandoverProofFormMismatch { statement_form: DeliveryStatementFormDescriptor, expected_proof_form: DeliveryProofFormDescriptor, actual_proof_form: DeliveryProofFormDescriptor }`, `HandoverVerifierFormMismatch { statement_form: DeliveryStatementFormDescriptor, expected_verifier_form: VerifierForm, actual_verifier_form: VerifierForm }`, `HandoverSecretProofCredentialMismatch { issuance_secret_credential_form: CredentialForm, proof_credential_form: CredentialForm }`, and `HandoverEnvelopeAlgebraMismatch { handover_envelope_algebra: EnvelopeAlgebraIdentifier, proof_envelope_algebra: EnvelopeAlgebraIdentifier }`.
//!   - Sidecar (`LC-09`) refusal variants:
//!     `SidecarMutationPolicyMismatch { expected_policy: SidecarMutationPolicy, actual_policy: SidecarMutationPolicy }`, `SidecarCapsuleFormMismatch { sidecar_entry_form: SidecarEntryFormDescriptor, expected_capsule_form: CapsuleFormDescriptor, actual_capsule_form: CapsuleFormDescriptor }`, `SidecarWrapSuiteMismatch { sidecar_entry_form: SidecarEntryFormDescriptor, expected_wrap_suite: SidecarWrapSuiteIdentifier, actual_wrap_suite: SidecarWrapSuiteIdentifier }`, `InvalidSidecarRootForm { actual_form: MerkleRootForm }`, `CtMerkle512RequiredForSidecar { chain_forms: SuiteChainFormsIdentifier, capability_choice: AlgebraicCapabilityChoice, actual_scheme: CommitmentSchemeId }`, `InvalidSidecarLocatorScope { actual_form: SwarmLocatorForm }`, and `SidecarLocatorSchemeMismatch { sidecar_root_scheme: CommitmentSchemeId, locator_scheme: CommitmentSchemeId }`.
//!   - Successor-deployment (`PC-05`) and member-table admission refusal variants:
//!     `SuccessorDeploymentIdSingleUseMismatch { deployment_id_form: DeploymentIdFormDescriptor, actual_form: SingleUseFormDescriptor }`, `SuccessorCounterLayoutMismatch { geometry_layout: CounterLayout, piece_group_key_layout: CounterLayout }`, `InvalidSuccessorCiphertextLocatorScope { actual_form: SwarmLocatorForm }`, `SuccessorCiphertextSidecarSchemeMismatch { ciphertext_scheme: CommitmentSchemeId, sidecar_scheme: CommitmentSchemeId }`, `InputFormNotAcceptedByDeclaration { slot: ClaimStageInputSlot, actual_form: ClaimStageInputFormDescriptor }`, and `OutputFormNotEmittedByDeclaration { slot: ClaimStageOutputSlot, computed_form: ClaimStageOutputFormDescriptor }`.
//!   - Voluntary-replacement (`CD-06`) purpose, interval, entitlement, and target-credential refusal variants:
//!     `InvalidReplacementDeliveryPurpose { actual_purpose: DeliveryPurpose }`, `InvalidReplacementIntervalForm { actual_form: IntervalIndexFormDescriptor }`, `ReplacementEntitlementFormMismatch { chain_forms: SuiteChainFormsIdentifier, expected_entitlement_form: EntitlementIdFormDescriptor, actual_entitlement_form: EntitlementIdFormDescriptor }`, and `ReplacementCredentialFormMismatch { expected_credential_form: CredentialForm, actual_credential_form: CredentialForm }`.
//!   - Voluntary-replacement (`CD-06`) statement, proof, envelope, wrap-coins, and witness refusal variants:
//!     `ReplacementStatementFormMismatch { expected_credential_form: CredentialForm, actual_statement_form: DeliveryStatementFormDescriptor }`, `ReplacementProofFormMismatch { statement_form: DeliveryStatementFormDescriptor, expected_proof_form: DeliveryProofFormDescriptor, actual_proof_form: DeliveryProofFormDescriptor }`, `ReplacementEnvelopeFormMismatch { statement_form: DeliveryStatementFormDescriptor, expected_envelope_form: EnvelopeProductFormDescriptor, actual_envelope_form: EnvelopeProductFormDescriptor }`, `ReplacementWrapCoinsFormMismatch { envelope_form: EnvelopeProductFormDescriptor, expected_wrap_coins_form: WrapCoinsFormDescriptor, actual_wrap_coins_form: WrapCoinsFormDescriptor }`, and `ReplacementWitnessFormMismatch { expected_witness_form: ReissueWitnessFormDescriptor, actual_witness_form: ReissueWitnessFormDescriptor }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders for `ClaimStageFinalityOrderingContext`, `ClaimStageAcceptancePlanParams`, `ClaimStageInputForms`, and `ClaimStageOutputForms` (`ClaimStageFinalityOrderingContextOverrides` + `build_claim_stage_finality_ordering_context`, `ClaimStageAcceptancePlanParamsOverrides` + `build_claim_stage_acceptance_plan_params`, `ClaimStageInputFormsOverrides` + `build_claim_stage_input_forms`, and `ClaimStageOutputFormsOverrides` + `build_claim_stage_output_forms`), composing upstream builders from [`crate::declaration`] with zero builders on `ClaimStageCompositionRefusal` and zero `port_substitute`.
//!   - Production-typed function mock `mock_admit_claim_stage_composition` matching `AdmitClaimStageCompositionFn` (`fn(&ClaimStageMemberDeclaration, &ClaimStageAcceptancePlanParams, &ClaimStageInputForms) -> ClaimStageAcceptanceReturn`) returning `Ok(build_claim_stage_output_forms(Default::default()))` with zero extra arguments, option bags, or call-recording state.
//!
//! Branches (canonical derived `Ord` ordering across owned parameter and slot-bundle structs):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `ClaimStageFinalityOrderingContext`, `ClaimStageAcceptancePlanParams`, `ClaimStageInputForms`, and `ClaimStageOutputForms` instances are compared across single-field differences and inserted into `BTreeSet`.
//!   Decision: derived `Ord` orders every struct deterministically by declared field order, agreeing with canonical ascending `ClaimStageInputSlot`, `ClaimStageOutputSlot`, `ClaimStageInnerCapability`, and `ClaimStageOutputInheritance` ordering.
//!   Dependency: `Ord::cmp`.
//!   Outcome: deterministic total ordering across all four owned structs with reproducible `BTreeSet` iteration order.
//!
//! Branches (`admit_claim_stage_composition` — operation, finality, crash-repetition, collaborator parity, handover readiness, release namespace, and successor sidecar count):
//! - `BRANCH-ADMIT-OPERATION-MISMATCH`: Condition: `declaration.operation() != plan_params.plan_parameters.operation()`.
//!   Decision: refuses stage plan parameters selecting a `ClaimStageOperation` disagreeing with the member declaration (`IC-05`).
//!   Dependency: `ClaimStageMemberDeclaration::operation` and `ClaimStagePlanParameters::operation`.
//!   Outcome: returns `Err(ClaimStageCompositionRefusal::OperationMismatch { declaration_operation, plan_operation })`.
//! - `BRANCH-ADMIT-FINALITY-MODE-NOT-ADMITTED`: Condition: operations match and `!declaration.admitted_finality_modes().contains(&plan_params.plan_parameters.finality_mode())`.
//!   Decision: refuses a stage finality mode (`Compensable`, `Resumable`, or `Terminal`) outside the member declaration's admitted finality set (`IC-05`).
//!   Dependency: `ClaimStageMemberDeclaration::admitted_finality_modes`, `ClaimStagePlanParameters::finality_mode`, and `BTreeSet::contains`.
//!   Outcome: returns `Err(ClaimStageCompositionRefusal::FinalityModeNotAdmitted { operation, finality_mode })`.
//! - `BRANCH-ADMIT-CRASH-POLICY-NOT-ADMITTED`: Condition: finality mode is admitted and `!declaration.admitted_crash_repetition_policies().contains(&plan_params.plan_parameters.crash_repetition_policy())`.
//!   Decision: refuses a crash-repetition policy (`KeyFencedCustodyReplay` or `IdempotentFinalizerRetry`) absent from the member declaration (`IC-05`).
//!   Dependency: `ClaimStageMemberDeclaration::admitted_crash_repetition_policies`, `ClaimStagePlanParameters::crash_repetition_policy`, and `BTreeSet::contains`.
//!   Outcome: returns `Err(ClaimStageCompositionRefusal::CrashRepetitionPolicyNotAdmitted { operation, crash_repetition_policy })`.
//! - `BRANCH-ADMIT-NON-COMPENSABLE-BEFORE-REFUSAL`: Condition: `finality_mode.requires_strictly_downstream_of_refusal_stages()` is `true` (`Resumable` or `Terminal`) and `plan_params.finality_ordering.has_downstream_or_concurrent_refusal_capable_stage` is `true`.
//!   Decision: refuses plans placing a `Resumable` or `Terminal` claim stage upstream of or concurrent with any refusal-capable DAG stage (`IC-05`, `PC-05`, `CD-06`).
//!   Dependency: `ClaimStageFinalityMode::requires_strictly_downstream_of_refusal_stages`.
//!   Outcome: returns `Err(ClaimStageCompositionRefusal::NonCompensableStageBeforeRefusalCapableStage { operation, finality_mode })`.
//! - `BRANCH-ADMIT-REFUSAL-AFTER-NON-COMPENSABLE`: Condition: `declaration.can_raise_post_admission_refusal()` is `true` and `plan_params.finality_ordering.has_non_compensable_upstream_or_concurrent_irreversible_stage` is `true`.
//!   Decision: refuses plans placing a post-admission refusal-capable claim stage downstream of or concurrent with any non-compensable irreversible DAG stage (`IC-05`, `PC-05`, `CD-06`).
//!   Dependency: `ClaimStageMemberDeclaration::can_raise_post_admission_refusal`.
//!   Outcome: returns `Err(ClaimStageCompositionRefusal::RefusalCapableStageAfterNonCompensableStage { operation })`.
//! - `BRANCH-ADMIT-COMPENSABLE-WIRING-MISSING`: Condition: `finality_mode.requires_finalizer_and_compensation()` is `true` (`Compensable`) and `!plan_params.finality_ordering.finalizer_wired_in_plan || !plan_params.finality_ordering.compensation_wired_in_plan`.
//!   Decision: requires every `Compensable` claim stage to wire both its idempotent finalizer and its idempotent compensation in the admitted plan (`IC-05`, `PC-05`, `CD-06`).
//!   Dependency: `ClaimStageFinalityMode::requires_finalizer_and_compensation`.
//!   Outcome: returns `Err(ClaimStageCompositionRefusal::CompensableWiringMissingInPlan { operation, finalizer_wired, compensation_wired })`.
//! - `BRANCH-ADMIT-UNEXPECTED-SAGA-WIRING`: Condition: `!finality_mode.requires_finalizer_and_compensation()` (`Resumable` or `Terminal`) and `plan_params.finality_ordering.finalizer_wired_in_plan || plan_params.finality_ordering.compensation_wired_in_plan`.
//!   Decision: refuses finalizer or compensation wiring attached to a non-compensable `Resumable` or `Terminal` claim stage (`IC-05`).
//!   Dependency: `ClaimStageFinalityMode::requires_finalizer_and_compensation`.
//!   Outcome: returns `Err(ClaimStageCompositionRefusal::UnexpectedSagaWiringForNonCompensableStage { operation, finality_mode })`.
//! - `BRANCH-ADMIT-COLLABORATOR-SET-MISMATCH`: Condition: finality ordering and saga wiring hold and `plan_params.wired_inner_capabilities != *declaration.inner_capabilities()`.
//!   Decision: computes deterministic ordered `missing_capabilities` (`declaration.inner_capabilities().difference(&plan_params.wired_inner_capabilities)`) and `unexpected_capabilities` (`plan_params.wired_inner_capabilities.difference(declaration.inner_capabilities())`) to enforce exact `declaration.collaborators == B::SET` parity (`IC-05`).
//!   Dependency: `ClaimStageMemberDeclaration::inner_capabilities` and `BTreeSet::difference`.
//!   Outcome: returns `Err(ClaimStageCompositionRefusal::CollaboratorSetMismatch { missing_capabilities, unexpected_capabilities })`.
//! - `BRANCH-ADMIT-REQUIRED-CAPABILITY-MISSING`: Condition: collaborator sets match and `declaration.inner_capabilities()` omits a mandatory `ClaimStageInnerCapability` for `(operation, plan_params.plan_parameters.issuance_handover_policy())`, scanned in canonical ascending `ClaimStageInnerCapability::ALL` order:
//!   `ChainLedger` and `IntentSubmission` on every operation (`IdempotencyStore` already guaranteed on every `ClaimStageMemberDeclaration`), `ClaimVerifier` on `ClaimEscrow`, `DeliveryProver` on `ClaimEscrow` with `IssuanceHandoverPolicy::EncryptedWithCompatibilityProof` and on `ReplaceCredential`, and `SidecarGate` on `AddSidecar` and `PublishSuccessor`.
//!   Decision: refuses under-wired member declarations lacking an inner capability required by the selected claim operation (`IC-05`, `PC-03`, `PC-05`, `CD-06`, `LC-09`).
//!   Dependency: `ClaimStageMemberDeclaration::inner_capabilities`, `ClaimStagePlanParameters::issuance_handover_policy`, and `BTreeSet::contains`.
//!   Outcome: returns `Err(ClaimStageCompositionRefusal::RequiredInnerCapabilityMissing { operation, capability })` naming the earliest missing capability in ascending `Ord` order.
//! - `BRANCH-ADMIT-HANDOVER-NOT-DECLARED`: Condition: `plan_params.plan_parameters.issuance_handover_policy() == IssuanceHandoverPolicy::EncryptedWithCompatibilityProof` and `!declaration.accepted_input_forms().contains_key(&ClaimStageInputSlot::HandoverSecret)` (which by `ClaimStageMemberDeclaration::try_new` reflects absence of the complete handover triple).
//!   Decision: refuses optional encrypted escrow handover when the selected member declaration omits the handover input/output slots (`CD-06`).
//!   Dependency: `ClaimStagePlanParameters::issuance_handover_policy` and `ClaimStageMemberDeclaration::accepted_input_forms`.
//!   Outcome: returns `Err(ClaimStageCompositionRefusal::HandoverNotDeclaredOnMember { member_id: declaration.member_id() })`.
//! - `BRANCH-ADMIT-RELEASE-DISALLOWS-NAMESPACE`: Condition: `plan_params.plan_parameters.caip2_namespace() == Caip2ChainNamespace::Eip155` and `plan_params.release_form != ReleaseCompatibilitySetFormDescriptor::DualStage`.
//!   Decision: refuses classical `Base` `eip155` claim execution under a `PostQuantumOnly` release compatibility set (`IC-05`, `PC-03`).
//!   Dependency: `ClaimStagePlanParameters::caip2_namespace`.
//!   Outcome: returns `Err(ClaimStageCompositionRefusal::ReleaseFormDisallowsChainNamespace { release_form: plan_params.release_form, caip2_namespace: Caip2ChainNamespace::Eip155 })`.
//! - `BRANCH-ADMIT-SUCCESSOR-SIDECAR-COUNT-INVALID`: Condition: on `PublishSuccessor`, `plan_params.declared_sidecar_count` is `None` or `Some(actual_sidecar_count)` where `actual_sidecar_count != plan_params.plan_parameters.live_parameter_set_count()`; or on any other operation (`ClaimEscrow`, `AddSidecar`, `ReplaceCredential`, `RetireParameterSet`), `plan_params.declared_sidecar_count` is `Some(actual_sidecar_count)`.
//!   Decision: enforces `LC-09`, `PC-05`, and `CD-06` requiring every successor deployment to carry one sidecar root for every live parameter set while refusing extraneous sidecar counts on non-successor operations.
//!   Dependency: `ClaimStagePlanParameters::live_parameter_set_count`.
//!   Outcome: returns `Err(MissingSuccessorSidecarCount { expected_live_set_count })`, `Err(SuccessorSidecarCountMismatch { expected_live_set_count, actual_sidecar_count })`, or `Err(UnexpectedSuccessorSidecarCount { operation, actual_sidecar_count })`.
//!
//! Branches (`admit_claim_stage_composition` — input-slot integrity and shared `Intent` and `EscrowHashCard` checks):
//! - `BRANCH-ADMIT-INPUT-SLOT-KEY-MISMATCH`: Condition: iterating `input_forms.slots` in canonical ascending `ClaimStageInputSlot` order encounters `(map_slot, descriptor)` with `descriptor.input_slot() != *map_slot`.
//!   Decision: refuses mismatched map-slot / descriptor-variant entries ahead of required-slot and cross-slot checks (`IC-05`).
//!   Dependency: `ClaimStageInputFormDescriptor::input_slot`.
//!   Outcome: returns `Err(ClaimStageCompositionRefusal::InputSlotKeyMismatch { map_slot: *map_slot, descriptor_slot: descriptor.input_slot() })`.
//! - `BRANCH-ADMIT-MISSING-INPUT-SLOT`: Condition: slot keys align and iterating the exact required `BTreeSet<ClaimStageInputSlot>` for `(operation, issuance_handover_policy)` in canonical ascending order encounters a slot absent from `input_forms.slots`:
//!   `ClaimEscrow` (`None`): `{Voucher, Intent, ClaimantParameterSet, ClaimantPqAnchor, VerifierKey, EscrowHashCard}`; `ClaimEscrow` (`EncryptedWithCompatibilityProof`): adds `{HandoverSecret, HandoverProof}`; `AddSidecar`: `{Intent, EscrowHashCard, SidecarBundle}`; `PublishSuccessor`: `{Intent, EscrowHashCard, SidecarBundle, SuccessorDeployment}`; `ReplaceCredential`: `{Intent, EscrowHashCard, ClaimantParameterSet, ReplacementDelivery}`; `RetireParameterSet`: `{Intent, EscrowHashCard}`.
//!   Decision: rejects any incomplete claim-stage input-form bundle before cross-slot checks or decoding (`IC-05`, `PC-03` to `PC-07`, `CD-06`, `LC-09`).
//!   Dependency: `ClaimStagePlanParameters::issuance_handover_policy`.
//!   Outcome: returns `Err(ClaimStageCompositionRefusal::MissingRequiredInputSlot { operation, slot })`.
//! - `BRANCH-ADMIT-UNEXPECTED-INPUT-SLOT`: Condition: all required slots are present and iterating `input_forms.slots.keys()` in canonical ascending order encounters a slot absent from the exact required set (including `HandoverSecret` or `HandoverProof` when `issuance_handover_policy == IssuanceHandoverPolicy::None`, or slots belonging to another operation).
//!   Decision: fails closed on extraneous or cross-operation input slots (`IC-05`, `CD-06`).
//!   Dependency: `ClaimStagePlanParameters::issuance_handover_policy`.
//!   Outcome: returns `Err(ClaimStageCompositionRefusal::UnexpectedInputSlot { operation, slot })`.
//! - `BRANCH-ADMIT-INTENT-REFUSED`: Condition: `ClaimStageInputSlot::Intent` carries `replay_mode != ReplayKeyingModeIdentifier::IntentCounter` (checked first), `single_use_material_kind != PublicSingleUseMaterialKind::SignedIntent`, `caip2_namespace != plan_namespace || intent_form.caip2_namespace() != plan_namespace`, or `action_kind != operation.primary_intent_action()`.
//!   Decision: enforces explicit `IntentNonce` (`X33`) anti-replay, single-use signed-intent custody, `CAIP-2` chain-namespace parity, and exact operation-to-intent-action alignment ahead of decoding (`IC-05`, `PC-03`, `X33`).
//!   Dependency: `SignedIntentFormDescriptor::caip2_namespace` and `ClaimStageOperation::primary_intent_action`.
//!   Outcome: returns `Err(InvalidReplayKeyingMode { slot: ClaimStageInputSlot::Intent, expected_mode: ReplayKeyingModeIdentifier::IntentCounter, actual_mode })`, `Err(InvalidSingleUseMaterialKind { slot: ClaimStageInputSlot::Intent, expected_kind: PublicSingleUseMaterialKind::SignedIntent, actual_kind })`, `Err(IntentChainNamespaceMismatch { expected_namespace: plan_namespace, intent_form, actual_namespace })`, or `Err(IntentActionMismatch { operation, expected_action, actual_action })`.
//! - `BRANCH-ADMIT-ESCROW-HASH-CARD-REFUSED`: Condition: `ClaimStageInputSlot::EscrowHashCard` violates any hash-card invariant evaluated in order:
//!   `hash_card_form.authority_posture() != authority_posture`; `!hash_card_form.admits_disclosure_mode(plaintext_disclosure)`; `operation == ClaimStageOperation::ClaimEscrow && authority_posture != DeploymentAuthorityPosture::FirstFinderEscrow`; `chain_forms != expected_chain_forms` (`Eip155 => Evm`, `ChainPq => ChainPq`); `!plan_params.release_form.admits_statement_form(statement_form)`; `chain_forms == SuiteChainFormsIdentifier::ChainPq && statement_form == CompatibilityStatementFormDescriptor::ClassicalPairingLaunch`; or `plaintext_disclosure != PlaintextRootDisclosureMode::Public && (chain_forms != SuiteChainFormsIdentifier::ChainPq || !statement_form.uses_lattice_algebra())`.
//!   Decision: enforces posture-to-disclosure consistency, First Finder escrow origin on `ClaimEscrow` (`PC-03`, `PC-04`, `PC-05`), chain-namespace parity, release compatibility-set admission (`IC-05`), exclusion of purely classical launch statements from `ChainPq`, and `ChainPq` lattice-statement restriction on confidential `Keyed`/`Absent` disclosure (`IC-05`, `PC-05`, `CD-06`, `LC-09`).
//!   Dependency: `DeploymentHashCardFormDescriptor::authority_posture`, `DeploymentHashCardFormDescriptor::admits_disclosure_mode`, `ReleaseCompatibilitySetFormDescriptor::admits_statement_form`, and `CompatibilityStatementFormDescriptor::uses_lattice_algebra`.
//!   Outcome: returns `Err(EscrowHashCardPostureMismatch { .. })`, `Err(EscrowHashCardDisclosureDisallowed { .. })`, `Err(ClaimEscrowRequiresFirstFinderEscrowCard { .. })`, `Err(EscrowHashCardChainMismatch { .. })`, `Err(ReleaseFormDisallowsCompatibilityStatement { .. })`, or `Err(ChainFormsDisallowsStatementForm { .. })` (returning `Err(EscrowHashCardDisclosureDisallowed { hash_card_form, disclosure_mode: plaintext_disclosure })` for confidential `Keyed`/`Absent` disclosure outside `ChainPq` lattice statements).
//!
//! Branches (`admit_claim_stage_composition` — `ClaimEscrow` voucher, anchor, verifier-key, and optional `CD-06` handover checks):
//! - `BRANCH-ADMIT-VOUCHER-REFUSED`: Condition: `operation == ClaimStageOperation::ClaimEscrow` and `ClaimStageInputSlot::Voucher` violates any voucher invariant evaluated in order:
//!   `replay_mode != ReplayKeyingModeIdentifier::VoucherIdentifier`; `single_use_material_kind != PublicSingleUseMaterialKind::ClaimVoucher`; `voucher_form != expected_voucher_form` (`Eip155 => ClaimVoucherFormDescriptor::BaseDualSigned`, `ChainPq => ClaimVoucherFormDescriptor::PqPureMlDsa87`); or `claim_set_root_form` is not `MerkleRootForm::ClaimSet { .. }`.
//!   Decision: enforces explicit `VoucherNonce` (`X33`) anti-replay, non-reusable single-use voucher custody (`PC-06`), `Base` dual-signed versus `Chain_PQ` pure-`ML-DSA-87` voucher-to-intent alignment (`PC-03`), and `CT-MERKLE-512-4K-V1` `ClaimSet` root commitments (`PC-06`).
//!   Dependency: none.
//!   Outcome: returns `Err(InvalidReplayKeyingMode { slot: ClaimStageInputSlot::Voucher, expected_mode: ReplayKeyingModeIdentifier::VoucherIdentifier, actual_mode })`, `Err(InvalidSingleUseMaterialKind { slot: ClaimStageInputSlot::Voucher, expected_kind: PublicSingleUseMaterialKind::ClaimVoucher, actual_kind })`, `Err(VoucherChainFormMismatch { plan_namespace, expected_voucher_form, actual_voucher_form })`, or `Err(InvalidClaimSetRootForm { actual_form })`.
//! - `BRANCH-ADMIT-CLAIMANT-PARAMETER-SET-REFUSED`: Condition: `operation` is `ClaimEscrow` or `ReplaceCredential` and `ClaimStageInputSlot::ClaimantParameterSet` violates any parameter-set invariant evaluated in order:
//!   `lifecycle_action != plan_params.plan_parameters.parameter_set_lifecycle_action()` (`RegisterAndMarkLive` on `ClaimEscrow`, `PreserveLive` on `ReplaceCredential`); `!plan_params.release_form.admits_statement_form(claimant_statement_form)` where `claimant_statement_form = CompatibilityStatementFormDescriptor::from_capability_choice(parameter_set_form.capability_choice())`; or `!chain_forms.admits_capability_choice(parameter_set_form.capability_choice())`.
//!   Decision: enforces claimant parameter-set lifecycle action parity, release compatibility-set admission, and exclusion of classical pairing parameter sets on `ChainPq` (`IC-05`, `PC-05`, `CD-06`, `LC-09`).
//!   Dependency: `ClaimStagePlanParameters::parameter_set_lifecycle_action`, `ParameterSetFormDescriptor::capability_choice`, `CompatibilityStatementFormDescriptor::from_capability_choice`, `ReleaseCompatibilitySetFormDescriptor::admits_statement_form`, and `SuiteChainFormsIdentifier::admits_capability_choice`.
//!   Outcome: returns `Err(ParameterSetLifecycleMismatch { slot: ClaimStageInputSlot::ClaimantParameterSet, expected_action, actual_action })`, `Err(ReleaseFormDisallowsCompatibilityStatement { release_form, statement_form: claimant_statement_form })`, or `Err(ChainFormsDisallowsCapabilityChoice { slot: ClaimStageInputSlot::ClaimantParameterSet, chain_forms, capability_choice })`.
//! - `BRANCH-ADMIT-CLAIMANT-PQ-ANCHOR-REFUSED`: Condition: `operation == ClaimStageOperation::ClaimEscrow` and `ClaimStageInputSlot::ClaimantPqAnchor` carries `signer_scheme != SignatureSchemeId::MlDsa87`.
//!   Decision: mandates `ML-DSA-87` post-quantum authority on `claimant_pq_commitment` across both `Base` and `Chain_PQ` claims (`PC-03`, `X33`).
//!   Dependency: none.
//!   Outcome: returns `Err(ClaimStageCompositionRefusal::NonMlDsa87ClaimantAnchor { actual_scheme: signer_scheme })`.
//! - `BRANCH-ADMIT-VERIFIER-KEY-REFUSED`: Condition: `operation == ClaimStageOperation::ClaimEscrow` and `ClaimStageInputSlot::VerifierKey` fails `!handshake_form.admits_scheme(verifier_scheme)` (checked first), or `verifier_scheme` is incompatible with `Voucher.voucher_form` (`ClaimVoucherFormDescriptor::PqPureMlDsa87` requires `SignatureSchemeId::MlDsa87`; `ClaimVoucherFormDescriptor::BaseDualSigned` admits `MlDsa87`, `Ed25519`, `Secp256k1`, `EcdsaP256`, and `EcdsaP384` while refusing `MlDsa65` and `RFC 10073` composites).
//!   Decision: enforces bound verifier-key scheme alignment with `HandshakeKeyCommitmentFormDescriptor` and the `CT-CLAIM-VOUCHER-V1` chain voucher form while confirming `VerifierKeyStatusPolicy::ActiveWithinWindow` (`PC-03`, `PC-07`, `X33`).
//!   Dependency: `HandshakeKeyCommitmentFormDescriptor::admits_scheme`.
//!   Outcome: returns `Err(VerifierKeyFormDisallowsScheme { handshake_form, verifier_scheme })` or `Err(VerifierKeySchemeIncompatibleWithVoucher { voucher_form, verifier_scheme })`.
//! - `BRANCH-ADMIT-HANDOVER-SECRET-REFUSED`: Condition: `operation == ClaimStageOperation::ClaimEscrow` with `IssuanceHandoverPolicy::EncryptedWithCompatibilityProof` and `ClaimStageInputSlot::HandoverSecret` violates any custody, scope, or release/chain compatibility invariant evaluated in order:
//!   `secret_material_kind != SecretMaterialKind::IssuanceSecret || secret_custody_class != SecretCustodyClass::CustodyProtected`; `single_use_scope != SingleUseScope::AssetScope`; `issuance_secret_form.identity_scope() != IdentityScope::Asset`; `!handover_envelope_form.envelope_algebra().is_recipient_delivery_algebra()`; `!plan_params.release_form.admits_statement_form(handover_statement_form)` where `handover_statement_form = CompatibilityStatementFormDescriptor::from_capability_choice(issuance_secret_form.capability_choice())`; or `!chain_forms.admits_capability_choice(issuance_secret_form.capability_choice())`.
//!   Decision: enforces custody-protected asset-scoped single-use escrow issuance-secret handover wrapped under a recipient delivery envelope algebra, release compatibility-set admission, and exclusion of classical pairing handover secrets on `ChainPq`, refusing memory-only mislabeling, entitlement-scope escrow secrets, and `Q17g` pairwise device-pairing algebras (`IC-05`, `CD-06`).
//!   Dependency: `IssuanceSecretFormDescriptor::identity_scope`, `IssuanceSecretFormDescriptor::capability_choice`, `EnvelopePublicKeyFormDescriptor::envelope_algebra`, `EnvelopeAlgebraIdentifier::is_recipient_delivery_algebra`, `CompatibilityStatementFormDescriptor::from_capability_choice`, `ReleaseCompatibilitySetFormDescriptor::admits_statement_form`, and `SuiteChainFormsIdentifier::admits_capability_choice`.
//!   Outcome: returns `Err(InvalidHandoverSecretCustody { actual_material_kind, actual_custody_class })`, `Err(InvalidHandoverSingleUseScope { actual_scope })`, `Err(HandoverIssuanceSecretRequiresAssetScope { issuance_secret_form })`, `Err(HandoverEnvelopeAlgebraMustBeRecipientDelivery { envelope_algebra })`, `Err(ReleaseFormDisallowsCompatibilityStatement { release_form: plan_params.release_form, statement_form: handover_statement_form })`, or `Err(ChainFormsDisallowsCapabilityChoice { slot: ClaimStageInputSlot::HandoverSecret, chain_forms, capability_choice: issuance_secret_form.capability_choice() })`.
//! - `BRANCH-ADMIT-HANDOVER-PROOF-REFUSED`: Condition: `operation == ClaimStageOperation::ClaimEscrow` with `IssuanceHandoverPolicy::EncryptedWithCompatibilityProof`, `HandoverSecret` is valid, and `ClaimStageInputSlot::HandoverProof` violates any proof or cross-slot pairing invariant evaluated in order:
//!   `proof_form != statement_form.expected_proof_form()`; `verifier_form != statement_form.verifier_form()`; `statement_form.credential_form() != issuance_secret_form.credential_form()`; or `statement_form.envelope_algebra() != handover_envelope_form.envelope_algebra()`.
//!   Decision: enforces internal compatibility-proof consistency and exact cross-slot pairing between the handed-over escrow `IssuanceSecretFormDescriptor`, handover `EnvelopePublicKeyFormDescriptor`, and compatibility proof (`CD-06`).
//!   Dependency: `DeliveryStatementFormDescriptor::expected_proof_form`, `DeliveryStatementFormDescriptor::verifier_form`, `DeliveryStatementFormDescriptor::credential_form`, `DeliveryStatementFormDescriptor::envelope_algebra`, `IssuanceSecretFormDescriptor::credential_form`, and `EnvelopePublicKeyFormDescriptor::envelope_algebra`.
//!   Outcome: returns `Err(HandoverProofFormMismatch { .. })`, `Err(HandoverVerifierFormMismatch { .. })`, `Err(HandoverSecretProofCredentialMismatch { .. })`, or `Err(HandoverEnvelopeAlgebraMismatch { .. })`.
//!
//! Branches (`admit_claim_stage_composition` — `AddSidecar`, `PublishSuccessor`, and `ReplaceCredential` checks):
//! - `BRANCH-ADMIT-SIDECAR-BUNDLE-REFUSED`: Condition: `operation` is `AddSidecar` or `PublishSuccessor` and `ClaimStageInputSlot::SidecarBundle` violates any sidecar invariant evaluated in order:
//!   `mutation_policy != plan_params.plan_parameters.sidecar_mutation_policy()` (`AppendForNewlyLiveSet` on `AddSidecar`, `FullLiveSetCoverage` on `PublishSuccessor`); `capsule_form != sidecar_entry_form.capsule_form()`; `wrap_suite != sidecar_entry_form.wrap_suite()`; `sidecar_root_form` is not `MerkleRootForm::Sidecar { scheme_id, codec_kind }`; `(chain_forms == SuiteChainFormsIdentifier::ChainPq || sidecar_entry_form.capability_choice().uses_lattice_algebra()) && scheme_id != CommitmentSchemeId::CtMerkle512_4kV1`; `sidecar_locator_form.scope() != SwarmLocatorScope::DeploymentSidecar`; `sidecar_locator_form.scheme_id() != scheme_id`; `!plan_params.release_form.admits_statement_form(sidecar_statement_form)`; or `!chain_forms.admits_capability_choice(sidecar_entry_form.capability_choice())`.
//!   Decision: enforces zero-re-encryption sidecar append on `AddSidecar`, complete live-set coverage policy on `PublishSuccessor`, `O(1)` capsule/wrap-suite parity, `CT-MERKLE-512-4K-V1` on `ChainPq` and lattice suites, `DeploymentSidecar` locator scoping, and release/chain suite compatibility (`IC-05`, `PC-05`, `CD-06`, `LC-09`).
//!   Dependency: `ClaimStagePlanParameters::sidecar_mutation_policy`, `SidecarEntryFormDescriptor::capsule_form`, `SidecarEntryFormDescriptor::wrap_suite`, `SidecarEntryFormDescriptor::capability_choice`, `AlgebraicCapabilityChoice::uses_lattice_algebra`, `SwarmLocatorForm::scope`, `SwarmLocatorForm::scheme_id`, `CompatibilityStatementFormDescriptor::from_capability_choice`, `ReleaseCompatibilitySetFormDescriptor::admits_statement_form`, and `SuiteChainFormsIdentifier::admits_capability_choice`.
//!   Outcome: returns `Err(SidecarMutationPolicyMismatch { .. })`, `Err(SidecarCapsuleFormMismatch { .. })`, `Err(SidecarWrapSuiteMismatch { .. })`, `Err(InvalidSidecarRootForm { .. })`, `Err(CtMerkle512RequiredForSidecar { .. })`, `Err(InvalidSidecarLocatorScope { .. })`, `Err(SidecarLocatorSchemeMismatch { .. })`, `Err(ReleaseFormDisallowsCompatibilityStatement { .. })`, or `Err(ChainFormsDisallowsCapabilityChoice { .. })`.
//! - `BRANCH-ADMIT-SUCCESSOR-DEPLOYMENT-REFUSED`: Condition: `operation == ClaimStageOperation::PublishSuccessor`, `SidecarBundle` is valid (yielding `sidecar_root_scheme`), and `ClaimStageInputSlot::SuccessorDeployment` violates any successor invariant evaluated in order:
//!   `deployment_id_single_use != deployment_id_form.single_use_form_descriptor()`; `piece_geometry_form.counter_layout() != piece_group_key_form.counter_layout()`; `ciphertext_locator_form.scope() != SwarmLocatorScope::DeploymentCiphertext`; or `ciphertext_locator_form.scheme_id() != sidecar_root_scheme`.
//!   Decision: enforces non-reusable single-use `DeploymentId` framing, piece-geometry to piece-group-key `CounterLayout` parity, `DeploymentCiphertext` locator scoping, and commitment-scheme agreement between the successor ciphertext and per-live-set sidecars (`PC-05`, `CD-06`, `LC-09`).
//!   Dependency: `DeploymentIdFormDescriptor::single_use_form_descriptor`, `PieceGeometryForm::counter_layout`, `PieceGroupKeyFormDescriptor::counter_layout`, `SwarmLocatorForm::scope`, and `SwarmLocatorForm::scheme_id`.
//!   Outcome: returns `Err(SuccessorDeploymentIdSingleUseMismatch { .. })`, `Err(SuccessorCounterLayoutMismatch { .. })`, `Err(InvalidSuccessorCiphertextLocatorScope { .. })`, or `Err(SuccessorCiphertextSidecarSchemeMismatch { .. })`.
//! - `BRANCH-ADMIT-REPLACEMENT-DELIVERY-REFUSED`: Condition: `operation == ClaimStageOperation::ReplaceCredential`, `ClaimantParameterSet` is valid (yielding `expected_credential_form = parameter_set_form.credential_form()`), and `ClaimStageInputSlot::ReplacementDelivery` violates any voluntary-replacement invariant evaluated in order:
//!   `purpose != DeliveryPurpose::Replacement`; `interval_form != IntervalIndexFormDescriptor::PostGenesisPositive`; `entitlement_form != chain_forms.entitlement_form()`; `credential_form.credential_form() != expected_credential_form`; `statement_form.credential_form() != expected_credential_form || !statement_form.admits_purpose(DeliveryPurpose::Replacement)`; `proof_form != statement_form.expected_proof_form()`; `envelope_form != statement_form.envelope_form()`; `wrap_coins_form != WrapCoinsFormDescriptor::from_envelope_form(envelope_form)`; or `witness_form != ReissueWitnessFormDescriptor::resolve(expected_credential_form, DeliveryPurpose::Replacement.witness_origin())`.
//!   Decision: enforces post-genesis voluntary credential replacement targeting the claimant's registered parameter set with aligned chain entitlement width, delivery statement, proof, envelope, wrap coins, and `MintIssuance` replacement witness (`CD-06`).
//!   Dependency: `SuiteChainFormsIdentifier::entitlement_form`, `ParameterSetFormDescriptor::credential_form`, `CredentialProductFormDescriptor::credential_form`, `DeliveryStatementFormDescriptor::credential_form`, `DeliveryStatementFormDescriptor::admits_purpose`, `DeliveryStatementFormDescriptor::expected_proof_form`, `DeliveryStatementFormDescriptor::envelope_form`, `WrapCoinsFormDescriptor::from_envelope_form`, `DeliveryPurpose::witness_origin`, and `ReissueWitnessFormDescriptor::resolve`.
//!   Outcome: returns `Err(InvalidReplacementDeliveryPurpose { .. })`, `Err(InvalidReplacementIntervalForm { .. })`, `Err(ReplacementEntitlementFormMismatch { .. })`, `Err(ReplacementCredentialFormMismatch { .. })`, `Err(ReplacementStatementFormMismatch { .. })`, `Err(ReplacementProofFormMismatch { .. })`, `Err(ReplacementEnvelopeFormMismatch { .. })`, `Err(ReplacementWrapCoinsFormMismatch { .. })`, or `Err(ReplacementWitnessFormMismatch { .. })`.
//!
//! Branches (`admit_claim_stage_composition` — member-table verification and deterministic output-form computation):
//! - `BRANCH-ADMIT-INPUT-FORM-NOT-ACCEPTED`: Condition: all prior plan, slot-set, and cross-slot checks succeed, and iterating `input_forms.slots` in canonical ascending `ClaimStageInputSlot` order encounters `(slot, descriptor)` absent from `declaration.accepted_input_forms().get(slot)`.
//!   Decision: enforces that every supplied input form descriptor is explicitly accepted by the selected member declaration (`IC-05`).
//!   Dependency: `ClaimStageMemberDeclaration::accepted_input_forms` and `BTreeSet::contains`.
//!   Outcome: returns `Err(ClaimStageCompositionRefusal::InputFormNotAcceptedByDeclaration { slot: *slot, actual_form: *descriptor })`.
//! - `BRANCH-ADMIT-OUTPUT-FORM-NOT-EMITTED`: Condition: all input forms are accepted by `declaration`, output forms are computed for `operation`, and iterating computed `output_slots` in canonical ascending `ClaimStageOutputSlot` order encounters `(slot, computed_form)` absent from `declaration.emitted_output_forms().get(slot)`.
//!   Decision: enforces that every computed output form descriptor is explicitly declared on the selected member (`IC-05`).
//!   Dependency: `ClaimStageMemberDeclaration::emitted_output_forms` and `BTreeSet::contains`.
//!   Outcome: returns `Err(ClaimStageCompositionRefusal::OutputFormNotEmittedByDeclaration { slot, computed_form })`.
//! - `BRANCH-ADMIT-CLAIM-ESCROW`: Condition: all plan, finality, collaborator, First-Finder-independent (`FirstFinderDependencyPolicy::Independent`), `Voucher`, `Intent`, `ClaimantParameterSet`, `ClaimantPqAnchor`, `VerifierKey` (`VerifierKeyStatusPolicy::ActiveWithinWindow`), `EscrowHashCard`, optional `{HandoverSecret, HandoverProof}`, and member-table checks succeed for `ClaimStageOperation::ClaimEscrow`.
//!   Decision: computes `AuthorityReceipt` (`principal_form = voucher_form.principal_form()`, `suite_id_form = CompatibilitySuiteIdFormDescriptor::CanonicalBytes64`, `custody_mode = OutputSlotCustodyMode::PublicMultiUse`, `execution_scope`, `outcome_record_version`), adds `HandoverAcceptance` (`EncryptedWithCompatibilityProof`, `envelope_algebra = handover_envelope_form.envelope_algebra()`, `custody_mode = OutputSlotCustodyMode::EncryptedSingleUseClaimOnce`) strictly when `issuance_handover_policy == IssuanceHandoverPolicy::EncryptedWithCompatibilityProof`, records `consumed_single_use_input_slots` (`{Voucher, Intent}` plus `HandoverSecret` when handover is active), and filters `declaration.output_inheritances()` to active input/output slots (`IC-05`, `PC-03` to `PC-07`, `CD-06`, `LC-09`, `X33`).
//!   Dependency: `ClaimVoucherFormDescriptor::principal_form`, `EnvelopePublicKeyFormDescriptor::envelope_algebra`, `ClaimStageInputSlot::is_single_use_slot`, `ClaimStageMemberDeclaration::emitted_output_forms`, and `ClaimStageMemberDeclaration::output_inheritances`.
//!   Outcome: returns `Ok(ClaimStageOutputForms)` carrying `AuthorityReceipt` (and `HandoverAcceptance` when handover is enabled).
//! - `BRANCH-ADMIT-ADD-SIDECAR`: Condition: all plan, finality, collaborator, `Intent`, `EscrowHashCard`, `SidecarBundle` (`AppendForNewlyLiveSet`), and member-table checks succeed for `ClaimStageOperation::AddSidecar`.
//!   Decision: computes `AddedSidecar` (`deployment_id_form = CanonicalBytes64`, `parameter_set_digest_form = CanonicalBytes64`, `sidecar_entry_form`, `sidecar_root_form`, `sidecar_locator_form`, `mutation_policy = AppendForNewlyLiveSet`, `OutputSlotCustodyMode::PublicMultiUse`), records `consumed_single_use_input_slots = {Intent}`, and filters `declaration.output_inheritances()` to active slots (`IC-05`, `PC-05`, `CD-06`, `LC-09`, `X33`).
//!   Dependency: `ClaimStageInputSlot::is_single_use_slot`, `ClaimStageMemberDeclaration::emitted_output_forms`, and `ClaimStageMemberDeclaration::output_inheritances`.
//!   Outcome: returns `Ok(ClaimStageOutputForms)` carrying `AddedSidecar`.
//! - `BRANCH-ADMIT-PUBLISH-SUCCESSOR`: Condition: all plan, finality, collaborator, `declared_sidecar_count == Some(live_parameter_set_count)`, `Intent`, `EscrowHashCard`, `SidecarBundle` (`FullLiveSetCoverage`), `SuccessorDeployment`, and member-table checks succeed for `ClaimStageOperation::PublishSuccessor`.
//!   Decision: computes `SuccessorHashCard` resolving `hash_card_form` from `(DeploymentAuthorityPosture::ExplicitPublisher, escrow_hash_card.plaintext_disclosure, successor_deployment.content_terms_form)`, `plaintext_root_form` from `(escrow_hash_card.plaintext_disclosure, sidecar_root_scheme, sidecar_codec_kind)`, and `ciphertext_root_form = MerkleRootForm::Ciphertext { scheme_id: ciphertext_locator_form.scheme_id(), codec_kind: sidecar_codec_kind }` with `OutputSlotCustodyMode::PublicMultiUse`, records `consumed_single_use_input_slots = {Intent, SuccessorDeployment}`, and filters `declaration.output_inheritances()` to active slots (`IC-05`, `PC-05`, `CD-06`, `LC-09`, `X33`).
//!   Dependency: `SwarmLocatorForm::scheme_id`, `ClaimStageInputSlot::is_single_use_slot`, `ClaimStageMemberDeclaration::emitted_output_forms`, and `ClaimStageMemberDeclaration::output_inheritances`.
//!   Outcome: returns `Ok(ClaimStageOutputForms)` carrying `SuccessorHashCard`.
//! - `BRANCH-ADMIT-REPLACE-CREDENTIAL`: Condition: all plan, finality, collaborator, `Intent`, `EscrowHashCard`, `ClaimantParameterSet` (`PreserveLive`), `ReplacementDelivery` (`DeliveryPurpose::Replacement`, `PostGenesisPositive`), and member-table checks succeed for `ClaimStageOperation::ReplaceCredential`.
//!   Decision: computes `MigratedCredential` (`statement_form`, `proof_form`, `envelope_form`, `entitlement_form`, `interval_form`, `purpose = DeliveryPurpose::Replacement`, `OutputSlotCustodyMode::PublicMultiUse`), records `consumed_single_use_input_slots = {Intent, ReplacementDelivery}`, and filters `declaration.output_inheritances()` to active slots (`IC-05`, `CD-06`, `X33`).
//!   Dependency: `ClaimStageInputSlot::is_single_use_slot`, `ClaimStageMemberDeclaration::emitted_output_forms`, and `ClaimStageMemberDeclaration::output_inheritances`.
//!   Outcome: returns `Ok(ClaimStageOutputForms)` carrying `MigratedCredential`.
//! - `BRANCH-ADMIT-RETIRE-PARAMETER-SET`: Condition: all plan, finality, collaborator, `Intent`, `EscrowHashCard`, and member-table checks succeed for `ClaimStageOperation::RetireParameterSet`.
//!   Decision: confirms `ParameterSetLifecycleAction::RetireWhenZeroLiveEntitlements` and `FirstFinderDependencyPolicy::Independent`, computes `RetiredParameterSet` (`parameter_set_digest_form = CanonicalBytes64`, `lifecycle_action = RetireWhenZeroLiveEntitlements`, `execution_scope`, `custody_mode = OutputSlotCustodyMode::PublicMultiUse`, `outcome_record_version`), records `consumed_single_use_input_slots = {Intent}`, and filters `declaration.output_inheritances()` to active slots (`IC-05`, `CD-06`, `LC-09`, `X33`).
//!   Dependency: `ClaimStageInputSlot::is_single_use_slot`, `ClaimStageMemberDeclaration::emitted_output_forms`, and `ClaimStageMemberDeclaration::output_inheritances`.
//!   Outcome: returns `Ok(ClaimStageOutputForms)` carrying `RetiredParameterSet`.
//!
//! Branches (`ClaimStageCompositionRefusal::fmt` for `std::fmt::Display` and `std::error::Error::source`):
//! - `BRANCH-REFUSAL-DISPLAY-AND-SOURCE`: Condition: any `ClaimStageCompositionRefusal` variant is formatted via `std::fmt::Display` or inspected via `std::error::Error::source`.
//!   Decision: exhaustive `match` formats secret-free, concrete-independent composition-refusal diagnostics exclusively from closed identifier `name()` spellings, `SingleUseFormDescriptor::fmt`, numeric bounds, and booleans, and `source(&self)` returns `None` for every variant (`IC-05`, `PC-03` to `PC-07`, `CD-06`, `LC-09`, `X33`).
//!   Dependency: closed identifier `name()` methods, `SingleUseFormDescriptor::fmt`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes secret-free composition-refusal diagnostics and returns `std::fmt::Result` on `fmt` and `None` on `source`.

mod claim_escrow_checks;
mod error_fmt;
mod error_fmt_summary;
mod interface;
mod interface_error;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod operation_checks;
mod plan_checks;
mod replacement_checks;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_admitted_add_sidecar_and_retire;
#[cfg(test)]
mod test_admitted_successor_and_replace;
#[cfg(test)]
mod test_claim_escrow_and_handover;
#[cfg(test)]
mod test_handover;
#[cfg(test)]
mod test_plan_and_finality;
#[cfg(test)]
mod test_refusal_diagnostics;
#[cfg(test)]
mod test_replacement_and_tables;
#[cfg(test)]
mod test_sidecar_successor_replacement_and_tables;
#[cfg(test)]
mod test_slots_intent_and_escrow;

use crate::declaration::ClaimStageMemberDeclaration;

pub use interface::{
    AdmitClaimStageCompositionFn, ClaimStageAcceptancePlanParams, ClaimStageAcceptanceReturn,
    ClaimStageCompositionRefusal, ClaimStageFinalityOrderingContext, ClaimStageInputForms,
    ClaimStageOutputForms,
};
#[cfg(any(test, feature = "test-support"))]
pub use mock::{
    ClaimStageAcceptancePlanParamsOverrides, ClaimStageFinalityOrderingContextOverrides,
    ClaimStageInputFormsOverrides, ClaimStageOutputFormsOverrides,
    build_claim_stage_acceptance_plan_params, build_claim_stage_finality_ordering_context,
    build_claim_stage_input_forms, build_claim_stage_output_forms,
    mock_admit_claim_stage_composition,
};

use self::operation_checks::validate_operation_and_build_output_forms;
use self::plan_checks::{
    validate_plan_and_collaborators, validate_slot_integrity_and_shared_slots,
};

/// Pure pre-run DAG fold and pre-decode receipt compatibility function for `claim-stage-port` evaluating member declarations, stage plan parameters, collaborator parity, finality ordering, and closed input form descriptors with zero runtime payload reads (`IC-05`, `PC-03` to `PC-07`, `CD-06`, `LC-09`, `X33`).
///
/// # Examples
///
/// ```
/// // Covers: IC-05, PC-03, PC-04, PC-05, PC-06, PC-07, CD-06, LC-09, X33, BRANCH-ADMIT-CLAIM-ESCROW, BRANCH-ADMIT-CLAIMANT-PQ-ANCHOR-REFUSED, BRANCH-REFUSAL-DISPLAY-AND-SOURCE
/// // Contract: admit_claim_stage_composition admits aligned ChainPq ClaimEscrow input forms into AuthorityReceipt with single-use consumption {Voucher, Intent}, and refuses a non-ML-DSA-87 claimant PQ anchor with a secret-free NonMlDsa87ClaimantAnchor refusal whose Error::source() is None.
/// // Arrange: canonical ChainPq ClaimEscrow declaration, Compensable acceptance plan params, a valid 6-slot input bundle, and a variant overriding ClaimantPqAnchor to MlDsa65.
/// // Act: invoke admit_claim_stage_composition on both bundles.
/// // Assert: valid bundle returns Ok(ClaimStageOutputForms) emitting AuthorityReceipt; non-ML-DSA-87 bundle returns Err(NonMlDsa87ClaimantAnchor { actual_scheme: MlDsa65 }) with non-empty Display and source() == None.
/// use std::collections::{BTreeMap, BTreeSet};
/// use std::error::Error;
///
/// use boundary_wrappers::idempotency_primitives::{
///     ExecutionIdempotencyScopeKind, OutputSlotCustodyMode, SettlementOutcomeRecordVersion,
/// };
/// use boundary_wrappers::single_use_wrapper::PublicSingleUseMaterialKind;
/// use claim_stage_port::acceptance::{
///     ClaimStageAcceptancePlanParams, ClaimStageCompositionRefusal,
///     ClaimStageFinalityOrderingContext, ClaimStageInputForms, admit_claim_stage_composition,
/// };
/// use claim_stage_port::declaration::{
///     ClaimStageCrashRepetitionPolicy, ClaimStageFinalityMode, ClaimStageInputFormDescriptor,
///     ClaimStageInputSlot, ClaimStageMemberDeclaration, ClaimStageOperation, ClaimStageOutputSlot,
///     ClaimStagePlanParameters, ClaimStagePlanParametersConstructorParams,
///     EscrowClaimOperationDeclarationParams, FirstFinderDependencyPolicy, IssuanceHandoverPolicy,
///     MAX_CLAIM_SET_RECORD_COUNT, MAX_VOUCHER_VALIDITY_WINDOW_SECONDS,
///     MIN_LIVE_PARAMETER_SETS_AT_CLAIM, ParameterSetLifecycleAction, SidecarMutationPolicy,
///     VerifierKeyStatusPolicy,
/// };
/// use protocol_products::compatibility_suite::{
///     CompatibilityStatementFormDescriptor, DeploymentAuthorityPosture,
///     DeploymentHashCardFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
///     SuiteChainFormsIdentifier,
/// };
/// use protocol_products::credential_forms::ParameterSetFormDescriptor;
/// use protocol_products::deployment_identity::ParameterSetDigestFormDescriptor;
/// use protocol_products::intent_and_voucher_forms::{
///     Caip2ChainNamespace, ClaimProofClassIdentifier, ClaimVoucherFormDescriptor, IntentActionKind,
///     SignedIntentFormDescriptor,
/// };
/// use protocol_products::key_commitment::{
///     HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor,
///     ReplayKeyingModeIdentifier, SignatureSchemeId,
/// };
/// use protocol_products::merkle_commitment::{
///     MerkleCodecKind, MerkleRootForm, PlaintextRootDisclosureMode,
/// };
/// use protocol_products::piece_geometry::{CounterLayout, ExtentWireWidth, PieceGeometryForm};
///
/// // Arrange
/// let declaration = ClaimStageMemberDeclaration::escrow_claim_for_operation(
///     EscrowClaimOperationDeclarationParams {
///         operation: ClaimStageOperation::ClaimEscrow,
///         caip2_namespace: Caip2ChainNamespace::ChainPq,
///         finality_mode: ClaimStageFinalityMode::Compensable,
///     },
/// )?;
/// let plan_params = ClaimStageAcceptancePlanParams {
///     plan_parameters: ClaimStagePlanParameters::try_new(
///         ClaimStagePlanParametersConstructorParams {
///             operation: ClaimStageOperation::ClaimEscrow,
///             finality_mode: ClaimStageFinalityMode::Compensable,
///             crash_repetition_policy: ClaimStageCrashRepetitionPolicy::KeyFencedCustodyReplay,
///             first_finder_dependency: FirstFinderDependencyPolicy::Independent,
///             issuance_handover_policy: IssuanceHandoverPolicy::None,
///             verifier_key_status_policy: VerifierKeyStatusPolicy::ActiveWithinWindow,
///             sidecar_mutation_policy: SidecarMutationPolicy::Unchanged,
///             parameter_set_lifecycle_action: ParameterSetLifecycleAction::RegisterAndMarkLive,
///             caip2_namespace: Caip2ChainNamespace::ChainPq,
///             max_claim_set_records: MAX_CLAIM_SET_RECORD_COUNT,
///             live_parameter_set_count: MIN_LIVE_PARAMETER_SETS_AT_CLAIM,
///             max_voucher_validity_window_seconds: MAX_VOUCHER_VALIDITY_WINDOW_SECONDS,
///             execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
///             outcome_record_version: SettlementOutcomeRecordVersion::V1,
///         },
///     )?,
///     release_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
///     wired_inner_capabilities: declaration.inner_capabilities().clone(),
///     finality_ordering: ClaimStageFinalityOrderingContext {
///         has_downstream_or_concurrent_refusal_capable_stage: false,
///         has_non_compensable_upstream_or_concurrent_irreversible_stage: false,
///         finalizer_wired_in_plan: true,
///         compensation_wired_in_plan: true,
///     },
///     declared_sidecar_count: None,
/// };
/// let valid_slots = BTreeMap::from([
///     (
///         ClaimStageInputSlot::Voucher,
///         ClaimStageInputFormDescriptor::Voucher {
///             voucher_form: ClaimVoucherFormDescriptor::PqPureMlDsa87,
///             proof_class: ClaimProofClassIdentifier::Provenance,
///             replay_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
///             claim_set_root_form: MerkleRootForm::ClaimSet {
///                 codec_kind: MerkleCodecKind::EvmAbi,
///             },
///             single_use_material_kind: PublicSingleUseMaterialKind::ClaimVoucher,
///         },
///     ),
///     (
///         ClaimStageInputSlot::Intent,
///         ClaimStageInputFormDescriptor::Intent {
///             intent_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
///             caip2_namespace: Caip2ChainNamespace::ChainPq,
///             action_kind: IntentActionKind::ClaimEscrow,
///             replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
///             single_use_material_kind: PublicSingleUseMaterialKind::SignedIntent,
///         },
///     ),
///     (
///         ClaimStageInputSlot::ClaimantParameterSet,
///         ClaimStageInputFormDescriptor::ClaimantParameterSet {
///             parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
///             digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
///             lifecycle_action: ParameterSetLifecycleAction::RegisterAndMarkLive,
///         },
///     ),
///     (
///         ClaimStageInputSlot::ClaimantPqAnchor,
///         ClaimStageInputFormDescriptor::ClaimantPqAnchor {
///             pq_commitment_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
///             signer_scheme: SignatureSchemeId::MlDsa87,
///         },
///     ),
///     (
///         ClaimStageInputSlot::VerifierKey,
///         ClaimStageInputFormDescriptor::VerifierKey {
///             handshake_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
///             verifier_scheme: SignatureSchemeId::MlDsa87,
///             key_status_policy: VerifierKeyStatusPolicy::ActiveWithinWindow,
///         },
///     ),
///     (
///         ClaimStageInputSlot::EscrowHashCard,
///         ClaimStageInputFormDescriptor::EscrowHashCard {
///             hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
///             statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
///             chain_forms: SuiteChainFormsIdentifier::ChainPq,
///             authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
///             geometry_form: PieceGeometryForm::EvmAbi {
///                 counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///                 extent_width: ExtentWireWidth::TwoFiftySix,
///             },
///             plaintext_disclosure: PlaintextRootDisclosureMode::Public,
///         },
///     ),
/// ]);
/// let mut bad_anchor_slots = valid_slots.clone();
/// bad_anchor_slots.insert(
///     ClaimStageInputSlot::ClaimantPqAnchor,
///     ClaimStageInputFormDescriptor::ClaimantPqAnchor {
///         pq_commitment_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
///         signer_scheme: SignatureSchemeId::MlDsa65,
///     },
/// );
///
/// // Act
/// let admitted = admit_claim_stage_composition(
///     &declaration,
///     &plan_params,
///     &ClaimStageInputForms { slots: valid_slots },
/// )?;
/// let refused = admit_claim_stage_composition(
///     &declaration,
///     &plan_params,
///     &ClaimStageInputForms {
///         slots: bad_anchor_slots,
///     },
/// );
///
/// // Assert
/// assert_eq!(
///     admitted.consumed_single_use_input_slots,
///     BTreeSet::from([ClaimStageInputSlot::Voucher, ClaimStageInputSlot::Intent])
/// );
/// assert_eq!(
///     admitted.output_custody_modes.get(&ClaimStageOutputSlot::AuthorityReceipt),
///     Some(&OutputSlotCustodyMode::PublicMultiUse)
/// );
/// let err = refused.expect_err("non-ML-DSA-87 claimant anchor must be refused");
/// assert_eq!(
///     err,
///     ClaimStageCompositionRefusal::NonMlDsa87ClaimantAnchor {
///         actual_scheme: SignatureSchemeId::MlDsa65,
///     }
/// );
/// assert!(err.source().is_none());
/// assert!(err.to_string().contains("ml_dsa_65"));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn admit_claim_stage_composition(
    declaration: &ClaimStageMemberDeclaration,
    plan_params: &ClaimStageAcceptancePlanParams,
    input_forms: &ClaimStageInputForms,
) -> ClaimStageAcceptanceReturn {
    validate_plan_and_collaborators(declaration, plan_params)?;
    let shared = validate_slot_integrity_and_shared_slots(plan_params, input_forms)?;
    validate_operation_and_build_output_forms(declaration, plan_params, shared, input_forms)
}
