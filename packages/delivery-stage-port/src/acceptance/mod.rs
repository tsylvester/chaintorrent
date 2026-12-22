//! Delivery-stage `IdentityScope` (`CD-08` entitlement refusal), verifier-form, and finality ordering acceptance function (`IC-05`, `CD-01` to `CD-06`, `CD-08`, `LC-11`).
//!
//! Cross-references [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`].
//!
//! This family-port folder owns the sole acceptance function (`admit_delivery_stage_composition`) for `delivery-stage-port`, consumed both by `plan-orchestrator/fold` ahead of execution using declared forms and plan parameters and by `delivery-stage-port/call` and write-path delivery concretes on receipt ahead of product decoding.
//! Because pre-run composition refusals are distinct from runtime family errors and runtime value refusals, `DeliveryStageCompositionRefusal` is its own uniquely owned, secret-free error type with zero dependency on `delivery-stage-port/error`, and `admit_delivery_stage_composition` returns `Result<DeliveryStageOutputForms, DeliveryStageCompositionRefusal>` directly through the named `DeliveryStageAcceptanceReturn` alias with zero per-function return wrapper.
//! Every acceptance check inspects member declarations, plan parameters, collaborator sets, verifier bindings, finality-ordering context, and closed slot form descriptors alone, with zero runtime payload values and zero leaked concrete or adapter types.
//!
//! Requirements:
//! - `IC-05`
//! - `CD-01`
//! - `CD-02`
//! - `CD-03`
//! - `CD-04`
//! - `CD-05`
//! - `CD-06`
//! - `CD-08`
//! - `LC-11`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across any closed enum's variants, zero production `Default` implementations, and derived total `Ord` across all closed form descriptors and ordered parameter/slot bundles):
//! - Per-slot closed form descriptor sums (each deriving `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, with variants declared in exact ascending `DeliveryStageInputSlot` / `DeliveryStageOutputSlot` order so derived `Ord` agrees with slot identity):
//!   - `DeliveryStageInputSlotForm`:
//!     - Hash-card, parameter-set, credential, and witness variants: `DeploymentHashCard(DeploymentHashCardFormDescriptor)` over [`protocol_products::compatibility_suite`], `ParameterSet(ParameterSetFormDescriptor)` over [`protocol_products::credential_forms`], `IssuanceSecret { form: IssuanceSecretFormDescriptor, single_use_scope: SingleUseScope, custody_class: SecretCustodyClass, material_kind: SecretMaterialKind }` over [`protocol_products::credential_forms`], [`boundary_wrappers::single_use_wrapper`], and [`boundary_wrappers::secret_wrapper`], `HolderCredential { form: CredentialProductFormDescriptor, custody_class: SecretCustodyClass, material_kind: SecretMaterialKind }`, and `ReissueWitness { form: ReissueWitnessFormDescriptor, single_use_scope: SingleUseScope, custody_class: SecretCustodyClass, material_kind: SecretMaterialKind }`.
//!     - Envelope and delivery-statement variants: `RecipientEnvelopeKey(EnvelopePublicKeyFormDescriptor)` over [`protocol_products::envelope_and_pop_forms`], `AuthorEnvelopeKey(EnvelopePublicKeyFormDescriptor)`, `PreviousEnvelope(EnvelopeProductFormDescriptor)`, `WrapCoins { form: WrapCoinsFormDescriptor, single_use_scope: SingleUseScope, custody_class: SecretCustodyClass, material_kind: SecretMaterialKind }`, and `DeliveryStatement(DeliveryStatementFormDescriptor)` over [`protocol_products::delivery_statements`].
//!     - Intent, payment, voucher, interval, and sidecar variants: `SignedIntent { form: SignedIntentFormDescriptor, single_use_scope: SingleUseScope, payload_kind: SingleUsePayloadKind, replay_keying_mode: ReplayKeyingModeIdentifier }` over [`protocol_products::intent_and_voucher_forms`] and [`protocol_products::key_commitment`], `PaymentAsset(PaymentAssetIdFormDescriptor)` over [`protocol_products::deployment_identity`], `ClaimVoucher { form: ClaimVoucherFormDescriptor, single_use_scope: SingleUseScope, payload_kind: SingleUsePayloadKind, replay_keying_mode: ReplayKeyingModeIdentifier }`, `TargetInterval(IntervalIndexFormDescriptor)`, and `SidecarMerkleRoot(MerkleRootForm)` over [`protocol_products::merkle_commitment`].
//!     - Exposes total slot projection `pub const fn input_slot(self) -> DeliveryStageInputSlot` over [`crate::declaration`].
//!   - `DeliveryStageOutputSlotForm`:
//!     - Variants: `DeliveredEnvelope(EnvelopeProductFormDescriptor)`, `DeliveryStatement(DeliveryStatementFormDescriptor)`, `DeliveryProof(DeliveryProofFormDescriptor)`, `SettledInterval(IntervalIndexFormDescriptor)`, `SettledPaymentAsset(PaymentAssetIdFormDescriptor)`, `ClaimSidecarRoot(MerkleRootForm)`, `HandedOverIssuanceSecret { form: IssuanceSecretFormDescriptor, single_use_scope: SingleUseScope }`, and `RetiredParameterSet(ParameterSetFormDescriptor)`.
//!     - Exposes total projections `pub const fn output_slot(self) -> DeliveryStageOutputSlot` and `pub const fn custody_mode(self) -> OutputSlotCustodyMode` over [`boundary_wrappers::idempotency_primitives`] (returning `OutputSlotCustodyMode::EncryptedSingleUseClaimOnce` on `HandedOverIssuanceSecret` and `OutputSlotCustodyMode::PublicMultiUse` on all other variants, matching `DeliveryStageOutputSlot::outcome_custody_mode`).
//! - Stage finality-ordering context and plan parameters:
//!   - `DeliveryStageFinalityOrderingContext` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!     `{ pub has_downstream_or_concurrent_refusal_capable_stage: bool, pub has_non_compensable_upstream_or_concurrent_irreversible_stage: bool, pub finalizer_wired_in_plan: bool, pub compensation_wired_in_plan: bool, pub execution_scope_kind: ExecutionIdempotencyScopeKind, pub enforces_delivery_only_ownership_guard: bool }` carrying the DAG finality-ordering predicates, plan saga wiring flags, execution idempotency scope (`StageExecution` or `InnerFamilyCall`), and `LC-11` delivery-only ownership guard posture without any runtime payload value.
//!     Because `DeliveryStageIdentifier` (`SettlementDelivery`) and `SettlementOutcomeRecordVersion` (`V1`) each carry a single declared variant already fixed on `DeliveryStageMemberDeclaration` and `DeliveryStageFinalityDeclaration`, both are projected from `declaration` into `DeliveryStageOutputForms` rather than introducing unreachable mismatch branches on plan parameters, while `delivery-stage-port/call` carries the selected `DeliveryStageIdentifier` on its call parameters.
//!   - `DeliveryStagePlanParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!     `{ pub selected_form: DeliveryStageFormDescriptor, pub release_form: ReleaseCompatibilitySetFormDescriptor, pub compatibility_statement_form: CompatibilityStatementFormDescriptor, pub wired_inner_family_roles: BTreeSet<DeliveryStageInnerFamilyRole>, pub expected_verifier_form: Option<VerifierForm>, pub finality_ordering: DeliveryStageFinalityOrderingContext }`.
//! - Input and output form bundles:
//!   - `DeliveryStageInputForms` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!     `{ pub slots: BTreeMap<DeliveryStageInputSlot, DeliveryStageInputSlotForm> }` mapping each supplied input slot in canonical ascending `DeliveryStageInputSlot` order to its closed form descriptor.
//!   - `DeliveryStageOutputForms` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!     `{ pub member_id: DeliveryStageIdentifier, pub admitted_form: DeliveryStageFormDescriptor, pub compatibility_statement_form: CompatibilityStatementFormDescriptor, pub release_form: ReleaseCompatibilitySetFormDescriptor, pub operation_kind: DeliveryStageOperationKind, pub finality: DeliveryStageFinalityDeclaration, pub verified_verifier_form: Option<VerifierForm>, pub principal_form: PrincipalIdFormDescriptor, pub entitlement_form: EntitlementIdFormDescriptor, pub pq_anchor_form: Option<PqKeyCommitmentFormDescriptor>, pub single_use_commit_mode: Option<SingleUseCommitMode>, pub consumed_single_use_input_slots: BTreeSet<DeliveryStageInputSlot>, pub output_slots: BTreeMap<DeliveryStageOutputSlot, DeliveryStageOutputSlotForm>, pub output_custody_modes: BTreeMap<DeliveryStageOutputSlot, OutputSlotCustodyMode>, pub output_inheritances: BTreeSet<DeliveryStageOutputInheritance> }`.
//!     `output_inheritances` retains every entry of `declaration.output_inheritances()` whose `source_input_slot` is present in `input_forms.slots` and whose `output_slot` is present in `output_slots`.
//! - Sole acceptance entrypoint and named signature aliases (returning `Result<DeliveryStageOutputForms, DeliveryStageCompositionRefusal>` directly with zero per-function return wrapper):
//!   - `pub type DeliveryStageAcceptanceReturn = Result<DeliveryStageOutputForms, DeliveryStageCompositionRefusal>;`
//!   - `pub type DeliveryStageAcceptanceFn = fn(&DeliveryStageMemberDeclaration, DeliveryStagePlanParams, DeliveryStageInputForms) -> DeliveryStageAcceptanceReturn;`
//!   - `pub fn admit_delivery_stage_composition(declaration: &DeliveryStageMemberDeclaration, params: DeliveryStagePlanParams, input_forms: DeliveryStageInputForms) -> DeliveryStageAcceptanceReturn`
//! - Uniquely owned, secret-free, thread-safe composition refusal error `DeliveryStageCompositionRefusal` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles, zero raw secret bytes, and returning `None` from `std::error::Error::source` across all direct variants):
//!   - Member, collaborator, and release refusal variants: `UnacceptedDeliveryForm { member_id: DeliveryStageIdentifier, form: DeliveryStageFormDescriptor }`, `CollaboratorSetMismatch { declared_roles: BTreeSet<DeliveryStageInnerFamilyRole>, wired_roles: BTreeSet<DeliveryStageInnerFamilyRole> }`, `ReleaseFormNotAdmitted { release_form: ReleaseCompatibilitySetFormDescriptor }`, `CompatibilityStatementFormMismatch { expected_form: CompatibilityStatementFormDescriptor, actual_form: CompatibilityStatementFormDescriptor }`, and `ReleaseFormDisallowsCompatibilityStatement { release_form: ReleaseCompatibilitySetFormDescriptor, statement_form: CompatibilityStatementFormDescriptor, chain_forms: SuiteChainFormsIdentifier }`.
//!   - Verifier-form refusal variants: `MissingVerifierForm { operation_kind: DeliveryStageOperationKind, expected_verifier_form: VerifierForm }`, `UnexpectedVerifierForm { operation_kind: DeliveryStageOperationKind, unexpected_verifier_form: VerifierForm }`, and `VerifierFormMismatch { operation_kind: DeliveryStageOperationKind, expected_verifier_form: VerifierForm, actual_verifier_form: VerifierForm }`.
//!   - Finality-ordering and `LC-11` ownership-guard refusal variants: `DeliveryOnlyOwnershipGuardRequired { operation_kind: DeliveryStageOperationKind }`, `NonCompensableStageBeforeRefusalCapableStage { operation_kind: DeliveryStageOperationKind, finality_mode: DeliveryStageFinalityMode }`, `RefusalCapableStageAfterNonCompensableStage { operation_kind: DeliveryStageOperationKind, refusal_capability: DeliveryStageRefusalCapability }`, `CompensableWiringMissingInPlan { operation_kind: DeliveryStageOperationKind, finalizer_wired: bool, compensation_wired: bool }`, `UnexpectedSagaWiringForNonCompensableStage { operation_kind: DeliveryStageOperationKind, finality_mode: DeliveryStageFinalityMode }`, and `ExecutionScopeMismatch { operation_kind: DeliveryStageOperationKind, declared_scope: ExecutionIdempotencyScopeKind, requested_scope: ExecutionIdempotencyScopeKind }`.
//!   - Input-slot integrity and `CD-08` identity-scope refusal variants: `InputSlotKeyMismatch { map_slot: DeliveryStageInputSlot, descriptor_slot: DeliveryStageInputSlot }`, `ForbiddenIssuanceSecretForReissueOperation { operation_kind: DeliveryStageOperationKind }`, `MissingRequiredInputSlot { operation_kind: DeliveryStageOperationKind, slot: DeliveryStageInputSlot }`, `UnexpectedInputSlot { operation_kind: DeliveryStageOperationKind, slot: DeliveryStageInputSlot }`, `HolderAssistedGrantRefusedForEntitlementScope { slot: DeliveryStageInputSlot, actual_scope: IdentityScope }`, and `EscrowHandoverRequiresAssetScope { slot: DeliveryStageInputSlot, actual_scope: IdentityScope }`.
//!   - Secret custody, single-use, and replay-keying refusal variants: `SecretCustodyMismatch { slot: DeliveryStageInputSlot, expected_custody_class: SecretCustodyClass, actual_custody_class: SecretCustodyClass, expected_material_kind: SecretMaterialKind, actual_material_kind: SecretMaterialKind }`, `SingleUseDescriptorMismatch { slot: DeliveryStageInputSlot, expected_scope: SingleUseScope, actual_scope: SingleUseScope, expected_payload_kind: SingleUsePayloadKind, actual_payload_kind: SingleUsePayloadKind }`, and `ReplayKeyingModeMismatch { slot: DeliveryStageInputSlot, expected_mode: ReplayKeyingModeIdentifier, actual_mode: ReplayKeyingModeIdentifier }`.
//!   - Per-operation form refusal variants: `PricedMintRequiresCaip19PaymentAsset { actual_form: PaymentAssetIdFormDescriptor }`, `IncompatibleSidecarAdditionHashCard { hash_card_form: DeploymentHashCardFormDescriptor, chain_forms: SuiteChainFormsIdentifier, source_identity_scope: IdentityScope, claimant_capability: AlgebraicCapabilityChoice }`, `SidecarMerkleRootFormRefused { expected_scheme_id: CommitmentSchemeId, actual_form: MerkleRootForm }`, and `InputSlotFormMismatch { operation_kind: DeliveryStageOperationKind, slot: DeliveryStageInputSlot, expected_form: DeliveryStageInputSlotForm, actual_form: DeliveryStageInputSlotForm }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders for `DeliveryStageFinalityOrderingContext`, `DeliveryStagePlanParams`, `DeliveryStageInputForms`, and `DeliveryStageOutputForms` (`DeliveryStageFinalityOrderingContextOverrides`, `build_delivery_stage_finality_ordering_context`, `DeliveryStagePlanParamsOverrides`, `build_delivery_stage_plan_params`, `DeliveryStageInputFormsOverrides`, `build_delivery_stage_input_forms`, `DeliveryStageOutputFormsOverrides`, and `build_delivery_stage_output_forms`), with zero builders on closed enums or errors.
//!   - Production-typed function mock `mock_admit_delivery_stage_composition` matching `DeliveryStageAcceptanceFn` (`fn(&DeliveryStageMemberDeclaration, DeliveryStagePlanParams, DeliveryStageInputForms) -> DeliveryStageAcceptanceReturn`) returning `Ok(build_delivery_stage_output_forms(Default::default()))` with zero extra arguments, option bags, or call-recording state.
//!
//! Branches (closed-set canonical `Ord` ordering across owned slot-form descriptors and ordered parameter/slot bundles):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `DeliveryStageInputSlotForm` and `DeliveryStageOutputSlotForm` values are compared across all declared variants and single-field differences, and `DeliveryStageFinalityOrderingContext`, `DeliveryStagePlanParams`, `DeliveryStageInputForms`, and `DeliveryStageOutputForms` instances are compared across single-field differences.
//!   Decision: derived `Ord` orders `DeliveryStageInputSlotForm` and `DeliveryStageOutputSlotForm` strictly in declared `DeliveryStageInputSlot` / `DeliveryStageOutputSlot` variant order and then by fields in declared order, and orders all four structs deterministically by fields in declared order.
//!   Dependency: `Ord::cmp`, `DeliveryStageInputSlotForm::input_slot`, and `DeliveryStageOutputSlotForm::output_slot`.
//!   Outcome: variant order matches ascending `DeliveryStageInputSlot` / `DeliveryStageOutputSlot` `Ord` order, and same-variant and struct comparisons order deterministically.
//!
//! Branches (`DeliveryStageInputSlotForm::input_slot`, `DeliveryStageOutputSlotForm::output_slot`, and `DeliveryStageOutputSlotForm::custody_mode`):
//! - `BRANCH-INPUT-SLOT-FORM-PROJECTION`: Condition: any closed `DeliveryStageInputSlotForm` variant is queried via `input_slot(self)`.
//!   Decision: exhaustive `match` maps each of the `15` variants to its matching `DeliveryStageInputSlot` variant over [`crate::declaration`].
//!   Dependency: none.
//!   Outcome: returns the exact `DeliveryStageInputSlot`.
//! - `BRANCH-OUTPUT-SLOT-FORM-PROJECTIONS`: Condition: any closed `DeliveryStageOutputSlotForm` variant is queried via `output_slot(self)` or `custody_mode(self)`.
//!   Decision: exhaustive `match` maps each of the `8` variants to its matching `DeliveryStageOutputSlot` and returns `OutputSlotCustodyMode::EncryptedSingleUseClaimOnce` on `HandedOverIssuanceSecret` versus `OutputSlotCustodyMode::PublicMultiUse` on all other variants, matching `DeliveryStageOutputSlot::outcome_custody_mode`.
//!   Dependency: `DeliveryStageOutputSlot::outcome_custody_mode`.
//!   Outcome: returns the exact `DeliveryStageOutputSlot` or `OutputSlotCustodyMode`.
//!
//! Branches (`admit_delivery_stage_composition` — member, collaborator, release, and verifier admission):
//! - `BRANCH-ADMIT-UNACCEPTED-FORM`: Condition: `!declaration.accepts_form(params.selected_form)`.
//!   Decision: refuses any delivery-stage operation form absent from the member's declared `accepted_forms` set ahead of collaborator, finality, and slot checks (`IC-05`).
//!   Dependency: `DeliveryStageMemberDeclaration::accepts_form` and `DeliveryStageMemberDeclaration::member_id`.
//!   Outcome: returns `Err(DeliveryStageCompositionRefusal::UnacceptedDeliveryForm { member_id: declaration.member_id(), form: params.selected_form })`.
//! - `BRANCH-ADMIT-COLLABORATOR-SET-MISMATCH`: Condition: `declaration.accepts_form(params.selected_form)` holds and `params.wired_inner_family_roles != *declaration.inner_family_roles()`.
//!   Decision: enforces exact `declaration.collaborators == B::SET` collaborator-set agreement between the plan's wired inner family roles and the member's static declaration (`IC-05`).
//!   Dependency: `DeliveryStageMemberDeclaration::inner_family_roles`.
//!   Outcome: returns `Err(DeliveryStageCompositionRefusal::CollaboratorSetMismatch { declared_roles: declaration.inner_family_roles().clone(), wired_roles: params.wired_inner_family_roles })`.
//! - `BRANCH-ADMIT-RELEASE-FORM-NOT-ADMITTED`: Condition: collaborator set matches and `!declaration.admitted_release_forms().contains(&params.release_form)`.
//!   Decision: refuses a release compatibility-set form not declared on the member (`IC-05`).
//!   Dependency: `DeliveryStageMemberDeclaration::admitted_release_forms`.
//!   Outcome: returns `Err(DeliveryStageCompositionRefusal::ReleaseFormNotAdmitted { release_form: params.release_form })`.
//! - `BRANCH-ADMIT-COMPATIBILITY-STATEMENT-MISMATCH`: Condition: release form is admitted and `params.compatibility_statement_form` disagrees with `CompatibilityStatementFormDescriptor::from_capability_choice` for `params.selected_form` (`statement_form.capability_choice()` on `Mint`, `ResaleTransfer`, and `AssetScopeGrant`; `credential_form.capability_choice()` on `ArchiveEnvelopePickup`; `claimant_parameter_set_form.capability_choice()` on `ClaimLineage`).
//!   Decision: enforces exact alignment between the plan's declared `CompatibilityStatementFormDescriptor` and the algebraic capability choice of `params.selected_form` (`IC-05`).
//!   Dependency: `CompatibilityStatementFormDescriptor::from_capability_choice`.
//!   Outcome: returns `Err(DeliveryStageCompositionRefusal::CompatibilityStatementFormMismatch { expected_form, actual_form: params.compatibility_statement_form })`.
//! - `BRANCH-ADMIT-RELEASE-DISALLOWS-SUITE`: Condition: compatibility statement form matches `params.selected_form`, and either `!params.release_form.admits_statement_form(params.compatibility_statement_form)`, or `params.selected_form` is `ClaimLineage(claim_form)` and `!params.release_form.admits_statement_form(source_statement_form)` where `source_statement_form = CompatibilityStatementFormDescriptor::from_capability_choice(claim_form.source_parameter_set_form().capability_choice())` (evaluated ahead of the `Evm` check so classical source suites paired with post-quantum claimant suites surface `source_statement_form`), or `params.selected_form.chain_forms() == SuiteChainFormsIdentifier::Evm && params.release_form != ReleaseCompatibilitySetFormDescriptor::DualStage`.
//!   Decision: refuses classical `Base` forms or disallowed source/claimant capability suites under `PostQuantumOnly` release compatibility sets (`IC-05`).
//!   Dependency: `ReleaseCompatibilitySetFormDescriptor::admits_statement_form`, `DeliveryStageFormDescriptor::chain_forms`, and `CompatibilityStatementFormDescriptor::from_capability_choice`.
//!   Outcome: returns `Err(DeliveryStageCompositionRefusal::ReleaseFormDisallowsCompatibilityStatement { release_form: params.release_form, statement_form, chain_forms: params.selected_form.chain_forms() })` with `statement_form = source_statement_form` on the `ClaimLineage` source check and `params.compatibility_statement_form` otherwise.
//! - `BRANCH-ADMIT-VERIFIER-FORM-MISSING`: Condition: release compatibility holds, `params.selected_form.verifier_form()` is `Some(expected_verifier_form)` (`Mint`, `ResaleTransfer`, `AssetScopeGrant`, or `ClaimLineage(VoluntaryReplacement)`), and `params.expected_verifier_form.is_none()`.
//!   Decision: refuses proof-bearing delivery stages lacking a bound on-chain `AdapterRegistry` `VerifierForm` (`CD-03`).
//!   Dependency: `DeliveryStageFormDescriptor::verifier_form` and `DeliveryStageFormDescriptor::operation_kind`.
//!   Outcome: returns `Err(DeliveryStageCompositionRefusal::MissingVerifierForm { operation_kind: params.selected_form.operation_kind(), expected_verifier_form })`.
//! - `BRANCH-ADMIT-VERIFIER-FORM-UNEXPECTED`: Condition: release compatibility holds, `params.selected_form.verifier_form().is_none()` (`ArchiveEnvelopePickup`, `ClaimLineage(SidecarAddition | IssuanceSecretHandover | ParameterSetRetirement)`), and `params.expected_verifier_form` is `Some(unexpected_verifier_form)`.
//!   Decision: refuses a verifier-form binding on delivery operations carrying zero delivery proof (`CD-03`, `CD-04`, `CD-06`).
//!   Dependency: `DeliveryStageFormDescriptor::verifier_form` and `DeliveryStageFormDescriptor::operation_kind`.
//!   Outcome: returns `Err(DeliveryStageCompositionRefusal::UnexpectedVerifierForm { operation_kind: params.selected_form.operation_kind(), unexpected_verifier_form })`.
//! - `BRANCH-ADMIT-VERIFIER-FORM-MISMATCH`: Condition: release compatibility holds, `params.selected_form.verifier_form()` is `Some(expected_verifier_form)`, and `params.expected_verifier_form` is `Some(actual_verifier_form)` with `actual_verifier_form != expected_verifier_form`.
//!   Decision: refuses mismatched on-chain verifier bindings (`SchnorrG2Direct`, `SchnorrBn254G2FirstMessage`, `Lnp22VeCat5RegimeB`, `Lnp22VeCat5RegimeA`, `Lnp22VeCat3RegimeB`, `Lnp22VeCat3RegimeA`, `AlternativeDConjunctiveRegimeB`, `AlternativeDConjunctiveRegimeA`) ahead of proof generation or execution (`CD-03`).
//!   Dependency: `DeliveryStageFormDescriptor::verifier_form` and `DeliveryStageFormDescriptor::operation_kind`.
//!   Outcome: returns `Err(DeliveryStageCompositionRefusal::VerifierFormMismatch { operation_kind: params.selected_form.operation_kind(), expected_verifier_form, actual_verifier_form })`.
//!
//! Branches (`admit_delivery_stage_composition` — finality ordering, saga wiring, execution scope, and `LC-11` delivery-only ownership guard):
//! - `BRANCH-ADMIT-DELIVERY-ONLY-OWNERSHIP-REQUIRED`: Condition: verifier-form binding holds, `params.selected_form.requires_delivery_only_ownership_transition()` is `true` (`Mint`, `ResaleTransfer`, `AssetScopeGrant`, or `ClaimLineage(VoluntaryReplacement)`), and `!params.finality_ordering.enforces_delivery_only_ownership_guard`.
//!   Decision: enforces `LC-11` requiring ownership transitions to occur strictly through delivery-verified entry points with disabled standard transfers/approvals and reentrancy-guarded post-finality callbacks.
//!   Dependency: `DeliveryStageFormDescriptor::requires_delivery_only_ownership_transition` and `DeliveryStageFormDescriptor::operation_kind`.
//!   Outcome: returns `Err(DeliveryStageCompositionRefusal::DeliveryOnlyOwnershipGuardRequired { operation_kind: params.selected_form.operation_kind() })`.
//! - `BRANCH-ADMIT-NON-COMPENSABLE-BEFORE-REFUSAL`: Condition: delivery-only ownership guard holds, `declared_finality.finality_mode().must_stand_downstream_of_other_refusal_stages()` is `true` (`Terminal` or `Resumable`), and `params.finality_ordering.has_downstream_or_concurrent_refusal_capable_stage` is `true`.
//!   Decision: refuses plans placing a `Terminal` or `Resumable` delivery stage upstream of or concurrent with any other refusal-capable DAG stage (`LC-11`, `IC-05`).
//!   Dependency: `DeliveryStageMemberDeclaration::finality_for_operation`, `DeliveryStageFinalityDeclaration::finality_mode`, and `DeliveryStageFinalityMode::must_stand_downstream_of_other_refusal_stages`.
//!   Outcome: returns `Err(DeliveryStageCompositionRefusal::NonCompensableStageBeforeRefusalCapableStage { operation_kind: params.selected_form.operation_kind(), finality_mode: declared_finality.finality_mode() })`.
//! - `BRANCH-ADMIT-REFUSAL-AFTER-NON-COMPENSABLE`: Condition: `declared_finality.refusal_capability().can_raise_post_admission_refusal()` is `true` (`PreEffectOnly` or `MayFollowOwnEffect`) and `params.finality_ordering.has_non_compensable_upstream_or_concurrent_irreversible_stage` is `true`.
//!   Decision: refuses plans placing a post-admission refusal-capable delivery stage downstream of or concurrent with any non-compensable or unwired irreversible DAG stage (`LC-11`, `IC-05`).
//!   Dependency: `DeliveryStageFinalityDeclaration::refusal_capability` and `DeliveryStageRefusalCapability::can_raise_post_admission_refusal`.
//!   Outcome: returns `Err(DeliveryStageCompositionRefusal::RefusalCapableStageAfterNonCompensableStage { operation_kind: params.selected_form.operation_kind(), refusal_capability: declared_finality.refusal_capability() })`.
//! - `BRANCH-ADMIT-COMPENSABLE-WIRING-MISSING`: Condition: `declared_finality.finality_mode().requires_finalizer_and_compensation()` is `true` (`Compensable`) and `!params.finality_ordering.finalizer_wired_in_plan || !params.finality_ordering.compensation_wired_in_plan`.
//!   Decision: requires every `Compensable` delivery stage to wire both its idempotent finalizer and its idempotent compensation in the admitted plan (`LC-11`, `IC-05`).
//!   Dependency: `DeliveryStageFinalityMode::requires_finalizer_and_compensation`.
//!   Outcome: returns `Err(DeliveryStageCompositionRefusal::CompensableWiringMissingInPlan { operation_kind: params.selected_form.operation_kind(), finalizer_wired: params.finality_ordering.finalizer_wired_in_plan, compensation_wired: params.finality_ordering.compensation_wired_in_plan })`.
//! - `BRANCH-ADMIT-UNEXPECTED-SAGA-WIRING`: Condition: `!declared_finality.finality_mode().requires_finalizer_and_compensation()` (`Terminal` or `Resumable`) and `params.finality_ordering.finalizer_wired_in_plan || params.finality_ordering.compensation_wired_in_plan`.
//!   Decision: refuses finalizer or compensation wiring attached to a non-compensable `Terminal` or `Resumable` delivery stage (`LC-11`, `IC-05`).
//!   Dependency: `DeliveryStageFinalityMode::requires_finalizer_and_compensation`.
//!   Outcome: returns `Err(DeliveryStageCompositionRefusal::UnexpectedSagaWiringForNonCompensableStage { operation_kind: params.selected_form.operation_kind(), finality_mode: declared_finality.finality_mode() })`.
//! - `BRANCH-ADMIT-EXECUTION-SCOPE-MISMATCH`: Condition: saga ordering and wiring hold and `params.finality_ordering.execution_scope_kind != declared_finality.execution_scope_kind()`.
//!   Decision: enforces exact agreement between the plan's `ExecutionIdempotencyScopeKind` and the member's declared primary execution scope (`StageExecution` vs `InnerFamilyCall`, refusing `SagaCompensation` or `SagaFinalizer`) (`IC-05`).
//!   Dependency: `DeliveryStageFinalityDeclaration::execution_scope_kind`.
//!   Outcome: returns `Err(DeliveryStageCompositionRefusal::ExecutionScopeMismatch { operation_kind: params.selected_form.operation_kind(), declared_scope: declared_finality.execution_scope_kind(), requested_scope: params.finality_ordering.execution_scope_kind })`.
//!
//! Branches (`admit_delivery_stage_composition` — input-slot integrity, `CD-08` entitlement refusal, custody/single-use/replay discipline, and per-operation form refusals):
//! - `BRANCH-ADMIT-INPUT-SLOT-KEY-MISMATCH`: Condition: iterating `input_forms.slots` in canonical ascending `DeliveryStageInputSlot` order encounters an entry `(map_slot, slot_form)` with `slot_form.input_slot() != *map_slot`.
//!   Decision: refuses mismatched slot-key / descriptor-variant pairings ahead of operation-specific inspection (`IC-05`).
//!   Dependency: `DeliveryStageInputSlotForm::input_slot`.
//!   Outcome: returns `Err(DeliveryStageCompositionRefusal::InputSlotKeyMismatch { map_slot: *map_slot, descriptor_slot: slot_form.input_slot() })`.
//! - `BRANCH-ADMIT-FORBIDDEN-ISSUANCE-SECRET`: Condition: slot keys agree, `params.selected_form.operation_kind()` is `ResaleTransfer` (`CD-02`) or `AssetScopeGrant` (`CD-05`), and `input_forms.slots.contains_key(&DeliveryStageInputSlot::IssuanceSecret)`.
//!   Decision: refuses `IssuanceSecret` on holder `reissue` operations ahead of missing/unexpected slot scans so resale and holder-assisted grants never require the issuance secret.
//!   Dependency: `DeliveryStageFormDescriptor::operation_kind`.
//!   Outcome: returns `Err(DeliveryStageCompositionRefusal::ForbiddenIssuanceSecretForReissueOperation { operation_kind: params.selected_form.operation_kind() })`.
//! - `BRANCH-ADMIT-MISSING-INPUT-SLOT`: Condition: iterating the exact required `BTreeSet<DeliveryStageInputSlot>` for `params.selected_form` in ascending order encounters a slot absent from `input_forms.slots`:
//!   `Mint` requires `{DeploymentHashCard, ParameterSet, IssuanceSecret, ReissueWitness, RecipientEnvelopeKey, WrapCoins, DeliveryStatement, SignedIntent}` plus `PaymentAsset` when `is_priced() == true`;
//!   `ResaleTransfer` requires `{ParameterSet, HolderCredential, ReissueWitness, RecipientEnvelopeKey, WrapCoins, DeliveryStatement, SignedIntent, TargetInterval}` plus `AuthorEnvelopeKey` and `PreviousEnvelope` when `chains_previous_envelope() == true` and `PaymentAsset` when `is_priced() == true`;
//!   `AssetScopeGrant` requires `{DeploymentHashCard, ParameterSet, HolderCredential, ReissueWitness, RecipientEnvelopeKey, WrapCoins, DeliveryStatement, SignedIntent}` plus `AuthorEnvelopeKey` and `PreviousEnvelope` when `chains_previous_envelope() == true`;
//!   `ArchiveEnvelopePickup` requires `{ParameterSet, TargetInterval}`;
//!   `ClaimLineage` requires `{ParameterSet, ClaimVoucher, SignedIntent}` plus `{DeploymentHashCard, SidecarMerkleRoot}` on `SidecarAddition`, `{IssuanceSecret, RecipientEnvelopeKey, WrapCoins}` on `IssuanceSecretHandover`, `{IssuanceSecret, ReissueWitness, RecipientEnvelopeKey, WrapCoins, DeliveryStatement, TargetInterval}` on `VoluntaryReplacement`, and zero additional slots on `ParameterSetRetirement`.
//!   Decision: rejects any incomplete delivery-stage input-form bundle before decode or execution (`IC-05`, `CD-01`, `CD-02`, `CD-04`, `CD-05`, `CD-06`).
//!   Dependency: `DeliveryStageFormDescriptor::requires_previous_envelope_chain`.
//!   Outcome: returns `Err(DeliveryStageCompositionRefusal::MissingRequiredInputSlot { operation_kind: params.selected_form.operation_kind(), slot })`.
//! - `BRANCH-ADMIT-UNEXPECTED-INPUT-SLOT`: Condition: all required input slots are present and iterating `input_forms.slots.keys()` in ascending order encounters a slot absent from the exact required set for `params.selected_form` (for example `AuthorEnvelopeKey` or `PreviousEnvelope` on unchained `Lnp22Ve`, `PaymentAsset` on a free deployment, `RecipientEnvelopeKey` on `ArchiveEnvelopePickup`, or an inapplicable `ClaimLineageMode` slot).
//!   Decision: fails closed on extraneous or cross-mode input slots (`IC-05`, `CD-02`, `CD-04`, `CD-06`).
//!   Dependency: `DeliveryStageFormDescriptor::requires_previous_envelope_chain`.
//!   Outcome: returns `Err(DeliveryStageCompositionRefusal::UnexpectedInputSlot { operation_kind: params.selected_form.operation_kind(), slot })`.
//! - `BRANCH-ADMIT-GRANT-ENTITLEMENT-SCOPE-REFUSED`: Condition: `params.selected_form` is `AssetScopeGrant(_)` and iterating `input_forms.slots` in canonical ascending order encounters `ParameterSet`, `HolderCredential`, `ReissueWitness`, `PreviousEnvelope`, `WrapCoins`, or `DeliveryStatement` carrying `IdentityScope::Entitlement` or `SingleUseScope::EntitlementScope`.
//!   Decision: refuses holder-assisted grant authorship under `IdentityScope::Entitlement` ahead of generic custody, single-use, and slot-form checks so entitlement-scope violations surface with exact `CD-08` classification (`CD-08`, `CD-05`).
//!   Dependency: `ParameterSetFormDescriptor::identity_scope`, `CredentialProductFormDescriptor::identity_scope`, `ReissueWitnessFormDescriptor::identity_scope`, `EnvelopeProductFormDescriptor::identity_scope`, `WrapCoinsFormDescriptor::identity_scope`, and `DeliveryStatementFormDescriptor::identity_scope`.
//!   Outcome: returns `Err(DeliveryStageCompositionRefusal::HolderAssistedGrantRefusedForEntitlementScope { slot, actual_scope: IdentityScope::Entitlement })`.
//! - `BRANCH-ADMIT-HANDOVER-ENTITLEMENT-SCOPE-REFUSED`: Condition: `params.selected_form` is `ClaimLineage(claim_form)` with `claim_form.lineage_mode() == ClaimLineageMode::IssuanceSecretHandover`, and iterating `input_forms.slots` in canonical ascending order encounters `ParameterSet`, `IssuanceSecret`, or `WrapCoins` carrying `IdentityScope::Entitlement` or `SingleUseScope::EntitlementScope`.
//!   Decision: refuses escrow issuance-secret handover inputs carrying `IdentityScope::Entitlement` ahead of generic custody and slot-form checks (`CD-06`, `CD-08`).
//!   Dependency: `ParameterSetFormDescriptor::identity_scope`, `IssuanceSecretFormDescriptor::identity_scope`, and `WrapCoinsFormDescriptor::identity_scope`.
//!   Outcome: returns `Err(DeliveryStageCompositionRefusal::EscrowHandoverRequiresAssetScope { slot, actual_scope: IdentityScope::Entitlement })`.
//! - `BRANCH-ADMIT-SECRET-CUSTODY-MISMATCH`: Condition: iterating `input_forms.slots` in canonical ascending order encounters a secret-bearing slot (`IssuanceSecret`, `HolderCredential`, `ReissueWitness`, or `WrapCoins`) whose `custody_class` or `material_kind` disagrees with `slot.expected_secret_custody_class()` or `slot.expected_secret_material_kind()` (`CustodyProtected` + `IssuanceSecret` for `IssuanceSecret`; `MemoryOnly` + `DecryptedCredential` for `HolderCredential`; `MemoryOnly` + `ProtocolWitness` for `ReissueWitness` and `WrapCoins`).
//!   Decision: enforces secret custody-class and material-kind isolation ahead of decoding, refusing `MemoryOnly` credential persistence mislabeling or `Q17g` `EphemeralPairingSecret` wrap-coin substitution (`IC-05`).
//!   Dependency: `DeliveryStageInputSlot::expected_secret_custody_class` and `DeliveryStageInputSlot::expected_secret_material_kind`.
//!   Outcome: returns `Err(DeliveryStageCompositionRefusal::SecretCustodyMismatch { slot, expected_custody_class, actual_custody_class, expected_material_kind, actual_material_kind })`.
//! - `BRANCH-ADMIT-SINGLE-USE-MISMATCH`: Condition: secret custody checks pass and iterating `input_forms.slots` in canonical ascending order encounters a single-use slot whose `single_use_scope` or `payload_kind` violates its slot discipline: `IssuanceSecret` or `ReissueWitness` with `single_use_scope != form.identity_scope().to_single_use_scope()`; `WrapCoins` with `single_use_scope != expected_scope` (where `expected_scope` is `form.identity_scope().map(IdentityScope::to_single_use_scope)` when `Some`, or the selected delivery operation's required `SingleUseScope` — `AssetScope` or `EntitlementScope` — when `form` is a `Q17g` pairwise wrap-coin variant with `identity_scope() == None`); or `SignedIntent` or `ClaimVoucher` with `single_use_scope != SingleUseScope::Unscoped || payload_kind != SingleUsePayloadKind::Public`.
//!   Decision: enforces single-use scope and payload-confidentiality discipline across secret and public single-use slots (`IC-05`, `CD-08`).
//!   Dependency: `IdentityScope::to_single_use_scope` and `WrapCoinsFormDescriptor::identity_scope`.
//!   Outcome: returns `Err(DeliveryStageCompositionRefusal::SingleUseDescriptorMismatch { slot, expected_scope, actual_scope, expected_payload_kind, actual_payload_kind })`.
//! - `BRANCH-ADMIT-REPLAY-KEYING-MISMATCH`: Condition: single-use discipline holds and `SignedIntent` carries `replay_keying_mode != ReplayKeyingModeIdentifier::IntentCounter`, or `ClaimVoucher` carries `replay_keying_mode != ReplayKeyingModeIdentifier::VoucherIdentifier`.
//!   Decision: enforces explicit monotonic `IntentCounter` and `VoucherIdentifier` replay keying on every signed intent and claim voucher (`IC-05`, `CD-01`, `CD-02`, `CD-05`, `CD-06`).
//!   Dependency: none.
//!   Outcome: returns `Err(DeliveryStageCompositionRefusal::ReplayKeyingModeMismatch { slot, expected_mode, actual_mode })`.
//! - `BRANCH-ADMIT-PRICED-MINT-PAYMENT-ASSET-REFUSED`: Condition: `params.selected_form` is `Mint(mint_form)` with `mint_form.is_priced() == true`, and `DeliveryStageInputSlot::PaymentAsset` carries `PaymentAssetIdFormDescriptor::Digest` (`payment_asset_form.asset_kind().is_none()`).
//!   Decision: enforces `CAIP-19` `Caip19Native` or `Caip19ContractAsset` payment-asset binding on priced mint settlements (`CD-01`, `LC-11`).
//!   Dependency: `PaymentAssetIdFormDescriptor::asset_kind`.
//!   Outcome: returns `Err(DeliveryStageCompositionRefusal::PricedMintRequiresCaip19PaymentAsset { actual_form: payment_asset_form })`.
//! - `BRANCH-ADMIT-SIDECAR-HASH-CARD-REFUSED`: Condition: `params.selected_form` is `ClaimLineage(claim_form)` with `claim_form.lineage_mode() == ClaimLineageMode::SidecarAddition`, and `DeliveryStageInputSlot::DeploymentHashCard` carries `FirstFinderEscrowPublic` while `claim_form.source_parameter_set_form().identity_scope() != IdentityScope::Asset`, or `ExplicitPublisherConfidential` while `claim_form.chain_forms() != SuiteChainFormsIdentifier::ChainPq || !claim_form.claimant_parameter_set_form().capability_choice().uses_lattice_algebra()`.
//!   Decision: enforces posture and post-quantum lattice hash-card compatibility on claim sidecar additions (`CD-06`, `CD-08`).
//!   Dependency: `ParameterSetFormDescriptor::identity_scope` and `AlgebraicCapabilityChoice::uses_lattice_algebra`.
//!   Outcome: returns `Err(DeliveryStageCompositionRefusal::IncompatibleSidecarAdditionHashCard { hash_card_form, chain_forms: claim_form.chain_forms(), source_identity_scope: claim_form.source_parameter_set_form().identity_scope(), claimant_capability: claim_form.claimant_parameter_set_form().capability_choice() })`.
//! - `BRANCH-ADMIT-SIDECAR-MERKLE-ROOT-REFUSED`: Condition: `params.selected_form` is `ClaimLineage(claim_form)` with `claim_form.lineage_mode() == ClaimLineageMode::SidecarAddition`, and `DeliveryStageInputSlot::SidecarMerkleRoot` is not `MerkleRootForm::Sidecar { scheme_id, .. }` with `scheme_id == claim_form.sidecar_commitment_scheme()`.
//!   Decision: enforces sidecar-role Merkle root commitment and exact commitment-scheme agreement (`CT-MERKLE-512-4K-V1` on `ChainPq`) during claim sidecar addition (`CD-06`).
//!   Dependency: `MerkleRootForm::role` and `MerkleRootForm::scheme_id`.
//!   Outcome: returns `Err(DeliveryStageCompositionRefusal::SidecarMerkleRootFormRefused { expected_scheme_id: claim_form.sidecar_commitment_scheme(), actual_form: merkle_root_form })`.
//! - `BRANCH-ADMIT-INPUT-SLOT-FORM-MISMATCH`: Condition: predicate-checked slots (`PaymentAsset` on priced `Mint`, `DeploymentHashCard` and `SidecarMerkleRoot` on `SidecarAddition`) pass, and iterating `input_forms.slots` in canonical ascending order finds any exact-form input slot disagreeing with the expected `DeliveryStageInputSlotForm` derived from `params.selected_form` (`DeploymentHashCard`, `ParameterSet`, `IssuanceSecret`, `HolderCredential`, `ReissueWitness` including `MintIssuance` vs `TransferReissue`, `RecipientEnvelopeKey`, `AuthorEnvelopeKey`, `PreviousEnvelope`, `WrapCoins`, `DeliveryStatement`, `SignedIntent`, `PaymentAsset` on priced `ResaleTransfer`, `ClaimVoucher`, or `TargetInterval`).
//!   Decision: fails closed on any cross-suite, cross-chain, cross-purpose, wrong-witness-origin, wrong-envelope-algebra, or wrong-interval slot form descriptor before decode or execution (`IC-05`, `CD-01`, `CD-02`, `CD-03`, `CD-04`, `CD-05`, `CD-06`, `LC-11`).
//!   Dependency: `ParameterSetFormDescriptor::from_credential_form`, `IssuanceSecretFormDescriptor::from_credential_form`, `ReissueWitnessFormDescriptor::resolve`, `EnvelopeAlgebraIdentifier::for_credential_form`, `EnvelopePublicKeyFormDescriptor::from_algebra`, `EnvelopeProductFormDescriptor::from_credential_form`, and `WrapCoinsFormDescriptor::from_envelope_form`.
//!   Outcome: returns `Err(DeliveryStageCompositionRefusal::InputSlotFormMismatch { operation_kind: params.selected_form.operation_kind(), slot, expected_form, actual_form })`.
//!
//! Branches (`admit_delivery_stage_composition` — admitted delivery-stage output form emission per operation kind):
//! - `BRANCH-ADMIT-MINT-SUCCESS`: Condition: `params.selected_form` is `DeliveryStageFormDescriptor::Mint(mint_form)` and all member, collaborator, release, verifier, delivery-only ownership, finality-ordering, slot-integrity, custody, single-use, replay-keying, and exact slot-form checks pass (`DeploymentHashCard = mint_form.hash_card_form()`, `ParameterSet = mint_form.parameter_set_form()`, `IssuanceSecret = mint_form.issuance_secret_form()`, `ReissueWitness = mint_form.reissue_witness_form()`, `RecipientEnvelopeKey = mint_form.statement_form().recipient_public_key_form()`, `WrapCoins = mint_form.wrap_coins_form()`, `DeliveryStatement = mint_form.statement_form()`, `SignedIntent = mint_form.signed_intent_form()`, plus `CAIP-19` `PaymentAsset` when `mint_form.is_priced()`).
//!   Decision: computes mint output forms with `SingleUseCommitMode::DurableStoreCustody`, `Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor)`, exact consumed single-use input slots, `PublicMultiUse` output custody modes, and provenance-filtered `output_inheritances` (`IC-05`, `CD-01`, `CD-03`, `LC-11`).
//!   Dependency: `DeliveryStageInputSlot::is_single_use`, `DeliveryStageOutputSlot::outcome_custody_mode`, `SuiteChainFormsIdentifier::principal_form`, and `SuiteChainFormsIdentifier::entitlement_form`.
//!   Outcome: returns `Ok(DeliveryStageOutputForms)` emitting `DeliveredEnvelope`, `DeliveryStatement`, `DeliveryProof`, `SettledInterval(GenesisZero)`, plus `SettledPaymentAsset` when `mint_form.is_priced()`.
//! - `BRANCH-ADMIT-RESALE-SUCCESS`: Condition: `params.selected_form` is `DeliveryStageFormDescriptor::ResaleTransfer(resale_form)` and all admission checks pass without `IssuanceSecret` (`ParameterSet = resale_form.parameter_set_form()`, `HolderCredential = resale_form.credential_product_form()`, `ReissueWitness = resale_form.reissue_witness_form()`, `RecipientEnvelopeKey = resale_form.statement_form().recipient_public_key_form()`, `WrapCoins = resale_form.wrap_coins_form()`, `DeliveryStatement = resale_form.statement_form()`, `SignedIntent = resale_form.signed_intent_form()`, `TargetInterval = IntervalIndexFormDescriptor::PostGenesisPositive`, plus `AuthorEnvelopeKey` and `PreviousEnvelope` solely when `resale_form.chains_previous_envelope()` and `PaymentAsset = resale_form.payment_asset_form()` when `resale_form.is_priced()`).
//!   Decision: computes resale output forms across both unchained `Lnp22Ve` and chained `ChainedSchnorr`/`AlternativeDConjunctive` transfers with `SingleUseCommitMode::DurableStoreCustody`, `Some(InitialMlDsa87Anchor)`, exact consumed single-use input slots, `PublicMultiUse` output custody modes, and provenance-filtered `output_inheritances` (`IC-05`, `CD-02`, `CD-03`, `LC-11`).
//!   Dependency: `DeliveryStageInputSlot::is_single_use`, `DeliveryStageOutputSlot::outcome_custody_mode`, `SuiteChainFormsIdentifier::principal_form`, and `SuiteChainFormsIdentifier::entitlement_form`.
//!   Outcome: returns `Ok(DeliveryStageOutputForms)` emitting `DeliveredEnvelope`, `DeliveryStatement`, `DeliveryProof`, `SettledInterval(PostGenesisPositive)`, plus `SettledPaymentAsset` when `resale_form.is_priced()`.
//! - `BRANCH-ADMIT-GRANT-SUCCESS`: Condition: `params.selected_form` is `DeliveryStageFormDescriptor::AssetScopeGrant(grant_form)` (carrying `IdentityScope::Asset` and `SingleUseScope::AssetScope`, with zero `IssuanceSecret` input) and all admission checks pass (`DeploymentHashCard = grant_form.hash_card_form()`, `ParameterSet = grant_form.parameter_set_form()`, `HolderCredential = grant_form.credential_product_form()`, `ReissueWitness = grant_form.reissue_witness_form()`, `RecipientEnvelopeKey = grant_form.statement_form().recipient_public_key_form()`, `WrapCoins = grant_form.wrap_coins_form()`, `DeliveryStatement = grant_form.statement_form()`, `SignedIntent = grant_form.signed_intent_form()`, plus `AuthorEnvelopeKey` and `PreviousEnvelope` solely when `grant_form.chains_previous_envelope()`).
//!   Decision: computes holder-assisted grant output forms independent of First Finder presence with `SingleUseCommitMode::HolderAssistedGrantEmission`, `Some(InitialMlDsa87Anchor)`, exact consumed single-use input slots, `PublicMultiUse` output custody modes, and provenance-filtered `output_inheritances` (`IC-05`, `CD-03`, `CD-05`, `CD-08`, `LC-11`).
//!   Dependency: `DeliveryStageInputSlot::is_single_use`, `DeliveryStageOutputSlot::outcome_custody_mode`, `SuiteChainFormsIdentifier::principal_form`, and `SuiteChainFormsIdentifier::entitlement_form`.
//!   Outcome: returns `Ok(DeliveryStageOutputForms)` emitting `DeliveredEnvelope`, `DeliveryStatement`, `DeliveryProof`, and `SettledInterval(GenesisZero)`.
//! - `BRANCH-ADMIT-ARCHIVE-PICKUP-SUCCESS`: Condition: `params.selected_form` is `DeliveryStageFormDescriptor::ArchiveEnvelopePickup(archive_form)` (under `Resumable` finality, zero verifier form, and zero recipient envelope secret or envelope key input) and all admission checks pass (`ParameterSet = ParameterSetFormDescriptor::from_credential_form(archive_form.credential_form())`, `TargetInterval = archive_form.interval_form()`).
//!   Decision: computes archive `E_n` recovery output forms with `verified_verifier_form = None`, `pq_anchor_form = None`, `single_use_commit_mode = None`, empty `consumed_single_use_input_slots`, `PublicMultiUse` output custody modes, and provenance-filtered `output_inheritances` (`IC-05`, `CD-04`).
//!   Dependency: `DeliveryStageOutputSlot::outcome_custody_mode`, `SuiteChainFormsIdentifier::principal_form`, and `SuiteChainFormsIdentifier::entitlement_form`.
//!   Outcome: returns `Ok(DeliveryStageOutputForms)` emitting `DeliveredEnvelope(archive_form.envelope_form())` and `SettledInterval(archive_form.interval_form())`.
//! - `BRANCH-ADMIT-CLAIM-LINEAGE-SUCCESS`: Condition: `params.selected_form` is `DeliveryStageFormDescriptor::ClaimLineage(claim_form)` and all admission checks pass for its `ClaimLineageMode`:
//!   `SidecarAddition` (`ParameterSet = claimant_parameter_set_form`, compatible `DeploymentHashCard`, `SidecarMerkleRoot` matching `sidecar_commitment_scheme`, `ClaimVoucher`, `SignedIntent`),
//!   `IssuanceSecretHandover` (`ParameterSet = source_parameter_set_form` with `IdentityScope::Asset`, matching `IssuanceSecret`, `RecipientEnvelopeKey`, `WrapCoins`, `ClaimVoucher`, `SignedIntent`),
//!   `VoluntaryReplacement` (`ParameterSet = claimant_parameter_set_form`, matching `IssuanceSecret`, `MintIssuance` `ReissueWitness`, `RecipientEnvelopeKey`, `WrapCoins`, `DeliveryStatement = replacement_statement_form`, `TargetInterval = PostGenesisPositive`, `ClaimVoucher`, `SignedIntent`), or
//!   `ParameterSetRetirement` (`ParameterSet = source_parameter_set_form`, `ClaimVoucher`, `SignedIntent`).
//!   Decision: computes claim-lineage output forms preserving ciphertext without re-encryption, with `SingleUseCommitMode::DurableStoreCustody`, `pq_anchor_form = Some(InitialMlDsa87Anchor)` solely on `VoluntaryReplacement`, exact `consumed_single_use_input_slots`, `EncryptedSingleUseClaimOnce` custody on `HandedOverIssuanceSecret` versus `PublicMultiUse` on all other output slots, and provenance-filtered `output_inheritances` (`IC-05`, `CD-03`, `CD-06`, `CD-08`, `LC-11`).
//!   Dependency: `DeliveryStageInputSlot::is_single_use`, `DeliveryStageOutputSlot::outcome_custody_mode`, `SuiteChainFormsIdentifier::principal_form`, and `SuiteChainFormsIdentifier::entitlement_form`.
//!   Outcome: returns `Ok(DeliveryStageOutputForms)` emitting `ClaimSidecarRoot` on `SidecarAddition`, `HandedOverIssuanceSecret` (`SingleUseScope::AssetScope`, with `OutputSlotCustodyMode::EncryptedSingleUseClaimOnce` in `output_custody_modes`) on `IssuanceSecretHandover`, `DeliveredEnvelope` + `DeliveryStatement` + `DeliveryProof` + `SettledInterval(PostGenesisPositive)` on `VoluntaryReplacement`, or `RetiredParameterSet(source_parameter_set_form)` on `ParameterSetRetirement`.
//!
//! Branches (`DeliveryStageCompositionRefusal::fmt` for `Display` and `DeliveryStageCompositionRefusal::source` for `std::error::Error`):
//! - `BRANCH-REFUSAL-DISPLAY-AND-SOURCE`: Condition: any `DeliveryStageCompositionRefusal` variant is formatted via `Display` or queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` formats secret-free diagnostic text using closed identifier `.name()` spellings and form metadata alone, and returns `None` from `source()` across all direct refusal variants.
//!   Dependency: closed identifier `name()` methods across [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], and `protocol_products`.
//!   Outcome: writes secret-free `Display` output and returns `None` from `source()`.

mod error_fmt;
mod interface;
mod interface_error;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod output_forms;
mod plan_checks;
mod slot_checks;
mod slot_forms;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_admitted_and_display;
#[cfg(test)]
mod test_admitted_archive_and_lineage;
#[cfg(test)]
mod test_admitted_claim_replacement_and_retirement;
#[cfg(test)]
mod test_admitted_claim_sidecar_and_handover;
#[cfg(test)]
mod test_admitted_grant;
#[cfg(test)]
mod test_admitted_resale;
#[cfg(test)]
mod test_entitlement_scope;
#[cfg(test)]
mod test_finality_and_slots;
#[cfg(test)]
mod test_handover_scope;
#[cfg(test)]
mod test_member_release_verifier;
#[cfg(test)]
mod test_refusal_display;
#[cfg(test)]
mod test_replay_and_forms;
#[cfg(test)]
mod test_scope_custody_and_forms;
#[cfg(test)]
mod test_sidecar_refusals;

use crate::declaration::DeliveryStageMemberDeclaration;

pub use self::interface::{
    DeliveryStageAcceptanceFn, DeliveryStageAcceptanceReturn, DeliveryStageFinalityOrderingContext,
    DeliveryStageInputForms, DeliveryStageInputSlotForm, DeliveryStageOutputForms,
    DeliveryStageOutputSlotForm, DeliveryStagePlanParams,
};
pub use self::interface_error::DeliveryStageCompositionRefusal;
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    DeliveryStageFinalityOrderingContextOverrides, DeliveryStageInputFormsOverrides,
    DeliveryStageOutputFormsOverrides, DeliveryStagePlanParamsOverrides,
    build_delivery_stage_finality_ordering_context, build_delivery_stage_input_forms,
    build_delivery_stage_output_forms, build_delivery_stage_plan_params,
    mock_admit_delivery_stage_composition,
};
use self::output_forms::build_output_forms;
use self::plan_checks::validate_member_release_verifier_and_finality;
use self::slot_checks::{
    validate_cd08_identity_scopes, validate_custody_single_use_and_replay,
    validate_slot_keys_and_set,
};
use self::slot_forms::validate_operation_slot_forms;

/// Admits a delivery-stage composition against the member's static declaration, plan parameters, finality-ordering context, and closed input-slot form descriptors, returning [`DeliveryStageOutputForms`] or [`DeliveryStageCompositionRefusal`] directly (`IC-05`, `CD-01` to `CD-06`, `CD-08`, `LC-11`).
///
/// # Examples
///
/// ```
/// // Covers: IC-05, CD-04, BRANCH-ADMIT-ARCHIVE-PICKUP-SUCCESS
/// // Contract: admit_delivery_stage_composition admits a coherent Resumable ChainPq ArchiveEnvelopePickup composition and emits DeliveredEnvelope and SettledInterval with zero verifier form or consumed single-use inputs.
/// // Arrange: static member declaration for ArchiveEnvelopePickup, coherent plan params, and ParameterSet + TargetInterval input forms.
/// // Act: invoke admit_delivery_stage_composition.
/// // Assert: returns Ok with operation_kind == ArchiveEnvelopePickup, verified_verifier_form == None, and empty consumed_single_use_input_slots.
/// use std::collections::{BTreeMap, BTreeSet};
/// use boundary_wrappers::idempotency_primitives::{
///     ExecutionIdempotencyScopeKind, SettlementOutcomeRecordVersion,
/// };
/// use delivery_stage_port::acceptance::{
///     DeliveryStageFinalityOrderingContext, DeliveryStageInputForms, DeliveryStageInputSlotForm,
///     DeliveryStagePlanParams, admit_delivery_stage_composition,
/// };
/// use delivery_stage_port::declaration::{
///     ArchiveEnvelopePickupForm, ArchiveEnvelopePickupFormConstructorParams, ArchiveRecoveryChannel,
///     DeliveryStageCrashRepetitionBehavior, DeliveryStageFinalityDeclaration,
///     DeliveryStageFinalityDeclarationConstructorParams, DeliveryStageFinalityMode,
///     DeliveryStageFormDescriptor, DeliveryStageIdentifier, DeliveryStageInnerFamilyRole,
///     DeliveryStageInputSlot, DeliveryStageMemberDeclaration,
///     DeliveryStageMemberDeclarationConstructorParams, DeliveryStageOperationKind,
///     DeliveryStageOutputInheritance, DeliveryStageOutputSlot, DeliveryStageRefusalCapability,
///     DeliveryStageSlotRelation,
/// };
/// use protocol_products::compatibility_suite::{
///     CompatibilityStatementFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
/// };
/// use protocol_products::credential_forms::ParameterSetFormDescriptor;
/// use protocol_products::deployment_identity::{
///     IntervalIndexFormDescriptor, SettlementTierIdentifier,
/// };
/// use protocol_products::envelope_and_pop_forms::EnvelopeProductFormDescriptor;
///
/// // Arrange
/// let archive = ArchiveEnvelopePickupForm::try_new(ArchiveEnvelopePickupFormConstructorParams {
///     recovery_channel: ArchiveRecoveryChannel::ChainPqEnvelopeRoot,
///     envelope_form: EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
///     interval_form: IntervalIndexFormDescriptor::GenesisZero,
///     minimum_settlement_tier: SettlementTierIdentifier::Soft,
/// })
/// .expect("valid ChainPq archive pickup form");
/// let finality = DeliveryStageFinalityDeclaration::try_new(
///     DeliveryStageFinalityDeclarationConstructorParams {
///         finality_mode: DeliveryStageFinalityMode::Resumable,
///         crash_repetition: DeliveryStageCrashRepetitionBehavior::ReconcileLapsedLease,
///         refusal_capability: DeliveryStageRefusalCapability::PreEffectOnly,
///         declares_idempotent_finalizer: false,
///         declares_idempotent_compensation: false,
///         execution_scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
///         outcome_record_version: SettlementOutcomeRecordVersion::V1,
///     },
/// )
/// .expect("valid Resumable finality declaration");
/// let declaration = DeliveryStageMemberDeclaration::try_new(
///     DeliveryStageMemberDeclarationConstructorParams {
///         member_id: DeliveryStageIdentifier::SettlementDelivery,
///         accepted_forms: BTreeSet::from([DeliveryStageFormDescriptor::ArchiveEnvelopePickup(
///             archive,
///         )]),
///         accepted_input_slots: BTreeMap::from([(
///             DeliveryStageOperationKind::ArchiveEnvelopePickup,
///             BTreeSet::from([
///                 DeliveryStageInputSlot::ParameterSet,
///                 DeliveryStageInputSlot::TargetInterval,
///             ]),
///         )]),
///         emitted_output_slots: BTreeMap::from([(
///             DeliveryStageOperationKind::ArchiveEnvelopePickup,
///             BTreeSet::from([
///                 DeliveryStageOutputSlot::DeliveredEnvelope,
///                 DeliveryStageOutputSlot::SettledInterval,
///             ]),
///         )]),
///         slot_relations: BTreeSet::from([
///             DeliveryStageSlotRelation::ArchiveChannelMatchesChainForms,
///         ]),
///         output_inheritances: BTreeSet::from([DeliveryStageOutputInheritance {
///             output_slot: DeliveryStageOutputSlot::DeliveredEnvelope,
///             source_input_slot: DeliveryStageInputSlot::ParameterSet,
///             relation: DeliveryStageSlotRelation::ArchiveChannelMatchesChainForms,
///         }]),
///         finality_by_operation: BTreeMap::from([(
///             DeliveryStageOperationKind::ArchiveEnvelopePickup,
///             finality,
///         )]),
///         inner_family_roles: BTreeSet::from([
///             DeliveryStageInnerFamilyRole::LedgerChain,
///             DeliveryStageInnerFamilyRole::EnvelopeCustody,
///             DeliveryStageInnerFamilyRole::IdempotencyCustody,
///         ]),
///         admitted_release_forms: BTreeSet::from([
///             ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
///         ]),
///     },
/// )
/// .expect("valid ArchiveEnvelopePickup member declaration");
/// let params = DeliveryStagePlanParams {
///     selected_form: DeliveryStageFormDescriptor::ArchiveEnvelopePickup(archive),
///     release_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
///     compatibility_statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
///     wired_inner_family_roles: BTreeSet::from([
///         DeliveryStageInnerFamilyRole::LedgerChain,
///         DeliveryStageInnerFamilyRole::EnvelopeCustody,
///         DeliveryStageInnerFamilyRole::IdempotencyCustody,
///     ]),
///     expected_verifier_form: None,
///     finality_ordering: DeliveryStageFinalityOrderingContext {
///         has_downstream_or_concurrent_refusal_capable_stage: false,
///         has_non_compensable_upstream_or_concurrent_irreversible_stage: false,
///         finalizer_wired_in_plan: false,
///         compensation_wired_in_plan: false,
///         execution_scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
///         enforces_delivery_only_ownership_guard: false,
///     },
/// };
/// let input_forms = DeliveryStageInputForms {
///     slots: BTreeMap::from([
///         (
///             DeliveryStageInputSlot::ParameterSet,
///             DeliveryStageInputSlotForm::ParameterSet(ParameterSetFormDescriptor::C12MpCat5Asset),
///         ),
///         (
///             DeliveryStageInputSlot::TargetInterval,
///             DeliveryStageInputSlotForm::TargetInterval(IntervalIndexFormDescriptor::GenesisZero),
///         ),
///     ]),
/// };
///
/// // Act
/// let output = admit_delivery_stage_composition(&declaration, params, input_forms)
///     .expect("coherent ArchiveEnvelopePickup composition must be admitted");
///
/// // Assert
/// assert_eq!(output.operation_kind, DeliveryStageOperationKind::ArchiveEnvelopePickup);
/// assert_eq!(output.verified_verifier_form, None);
/// assert!(output.consumed_single_use_input_slots.is_empty());
/// ```
pub fn admit_delivery_stage_composition(
    declaration: &DeliveryStageMemberDeclaration,
    params: DeliveryStagePlanParams,
    input_forms: DeliveryStageInputForms,
) -> DeliveryStageAcceptanceReturn {
    let declared_finality = validate_member_release_verifier_and_finality(declaration, &params)?;

    validate_slot_keys_and_set(params.selected_form, &input_forms)?;
    validate_cd08_identity_scopes(params.selected_form, &input_forms)?;
    validate_custody_single_use_and_replay(params.selected_form, &input_forms)?;
    validate_operation_slot_forms(params.selected_form, &input_forms)?;

    Ok(build_output_forms(
        declaration,
        &params,
        &input_forms,
        declared_finality,
    ))
}
