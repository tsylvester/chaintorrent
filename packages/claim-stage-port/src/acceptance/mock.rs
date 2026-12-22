//! Reusable `test-support` owned-object `<Type>Overrides`, `build_<type>` builders, and production-typed function mock for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, OutputSlotCustodyMode, SettlementOutcomeRecordVersion,
};
use boundary_wrappers::single_use_wrapper::PublicSingleUseMaterialKind;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentAuthorityPosture,
    DeploymentHashCardFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
    SuiteChainFormsIdentifier,
};
use protocol_products::credential_forms::ParameterSetFormDescriptor;
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdFormDescriptor, ParameterSetDigestFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, ClaimProofClassIdentifier, ClaimVoucherFormDescriptor, IntentActionKind,
    SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor,
    ReplayKeyingModeIdentifier, SignatureSchemeId,
};
use protocol_products::merkle_commitment::{
    MerkleCodecKind, MerkleRootForm, PlaintextRootDisclosureMode,
};
use protocol_products::piece_geometry::{CounterLayout, ExtentWireWidth, PieceGeometryForm};

use crate::declaration::{
    ClaimStageCrashRepetitionPolicy, ClaimStageFinalityMode, ClaimStageIdentifier,
    ClaimStageInheritedProperty, ClaimStageInnerCapability, ClaimStageInputFormDescriptor,
    ClaimStageInputSlot, ClaimStageMemberDeclaration, ClaimStageOperation,
    ClaimStageOutputFormDescriptor, ClaimStageOutputInheritance,
    ClaimStageOutputInheritanceOverrides, ClaimStageOutputSlot, ClaimStagePlanParameters,
    ClaimStagePlanParametersOverrides, ParameterSetLifecycleAction, VerifierKeyStatusPolicy,
    build_claim_stage_output_inheritance, build_claim_stage_plan_parameters,
};

use super::interface::{
    ClaimStageAcceptancePlanParams, ClaimStageAcceptanceReturn, ClaimStageFinalityOrderingContext,
    ClaimStageInputForms, ClaimStageOutputForms,
};

/// Optional field overrides for [`build_claim_stage_finality_ordering_context`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ClaimStageFinalityOrderingContextOverrides {
    /// Optional replacement downstream/concurrent refusal-capable stage predicate.
    pub has_downstream_or_concurrent_refusal_capable_stage: Option<bool>,
    /// Optional replacement upstream/concurrent non-compensable irreversible stage predicate.
    pub has_non_compensable_upstream_or_concurrent_irreversible_stage: Option<bool>,
    /// Optional replacement plan finalizer-wiring flag.
    pub finalizer_wired_in_plan: Option<bool>,
    /// Optional replacement plan compensation-wiring flag.
    pub compensation_wired_in_plan: Option<bool>,
}

/// Builds a valid [`ClaimStageFinalityOrderingContext`] for a `Compensable` claim stage (`false`, `false`, `true`, `true` by default).
#[must_use]
pub fn build_claim_stage_finality_ordering_context(
    overrides: ClaimStageFinalityOrderingContextOverrides,
) -> ClaimStageFinalityOrderingContext {
    ClaimStageFinalityOrderingContext {
        has_downstream_or_concurrent_refusal_capable_stage: overrides
            .has_downstream_or_concurrent_refusal_capable_stage
            .unwrap_or(false),
        has_non_compensable_upstream_or_concurrent_irreversible_stage: overrides
            .has_non_compensable_upstream_or_concurrent_irreversible_stage
            .unwrap_or(false),
        finalizer_wired_in_plan: overrides.finalizer_wired_in_plan.unwrap_or(true),
        compensation_wired_in_plan: overrides.compensation_wired_in_plan.unwrap_or(true),
    }
}

/// Optional field overrides for [`build_claim_stage_acceptance_plan_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClaimStageAcceptancePlanParamsOverrides {
    /// Optional replacement validated [`ClaimStagePlanParameters`].
    pub plan_parameters: Option<ClaimStagePlanParameters>,
    /// Optional replacement [`ReleaseCompatibilitySetFormDescriptor`].
    pub release_form: Option<ReleaseCompatibilitySetFormDescriptor>,
    /// Optional replacement wired inner collaborator capability set.
    pub wired_inner_capabilities: Option<BTreeSet<ClaimStageInnerCapability>>,
    /// Optional replacement [`ClaimStageFinalityOrderingContext`].
    pub finality_ordering: Option<ClaimStageFinalityOrderingContext>,
    /// Optional replacement `Option<u16>` successor sidecar count (`Some(None)` clears it; `Some(Some(n))` sets `n`).
    pub declared_sidecar_count: Option<Option<u16>>,
}

/// Builds valid [`ClaimStageAcceptancePlanParams`] matching default `ClaimEscrow` on `ChainPq` under `Compensable` finality and `PostQuantumOnly`.
#[must_use]
pub fn build_claim_stage_acceptance_plan_params(
    overrides: ClaimStageAcceptancePlanParamsOverrides,
) -> ClaimStageAcceptancePlanParams {
    ClaimStageAcceptancePlanParams {
        plan_parameters: overrides.plan_parameters.unwrap_or_else(|| {
            build_claim_stage_plan_parameters(ClaimStagePlanParametersOverrides::default())
        }),
        release_form: overrides
            .release_form
            .unwrap_or(ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly),
        wired_inner_capabilities: overrides.wired_inner_capabilities.unwrap_or_else(|| {
            BTreeSet::from([
                ClaimStageInnerCapability::ChainLedger,
                ClaimStageInnerCapability::ClaimVerifier,
                ClaimStageInnerCapability::IntentSubmission,
                ClaimStageInnerCapability::IdempotencyStore,
                ClaimStageInnerCapability::DeliveryProver,
            ])
        }),
        finality_ordering: overrides.finality_ordering.unwrap_or_else(|| {
            build_claim_stage_finality_ordering_context(
                ClaimStageFinalityOrderingContextOverrides::default(),
            )
        }),
        declared_sidecar_count: overrides.declared_sidecar_count.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_claim_stage_input_forms`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClaimStageInputFormsOverrides {
    /// Optional replacement input-slot descriptor map.
    pub slots: Option<BTreeMap<ClaimStageInputSlot, ClaimStageInputFormDescriptor>>,
}

/// Builds valid [`ClaimStageInputForms`] for `ClaimEscrow` (`IssuanceHandoverPolicy::None`) on `ChainPq`.
#[must_use]
pub fn build_claim_stage_input_forms(
    overrides: ClaimStageInputFormsOverrides,
) -> ClaimStageInputForms {
    let slots = overrides.slots.unwrap_or_else(|| {
        BTreeMap::from([
            (
                ClaimStageInputSlot::Voucher,
                ClaimStageInputFormDescriptor::Voucher {
                    voucher_form: ClaimVoucherFormDescriptor::PqPureMlDsa87,
                    proof_class: ClaimProofClassIdentifier::Provenance,
                    replay_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
                    claim_set_root_form: MerkleRootForm::ClaimSet {
                        codec_kind: MerkleCodecKind::EvmAbi,
                    },
                    single_use_material_kind: PublicSingleUseMaterialKind::ClaimVoucher,
                },
            ),
            (
                ClaimStageInputSlot::Intent,
                ClaimStageInputFormDescriptor::Intent {
                    intent_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
                    caip2_namespace: Caip2ChainNamespace::ChainPq,
                    action_kind: IntentActionKind::ClaimEscrow,
                    replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
                    single_use_material_kind: PublicSingleUseMaterialKind::SignedIntent,
                },
            ),
            (
                ClaimStageInputSlot::ClaimantParameterSet,
                ClaimStageInputFormDescriptor::ClaimantParameterSet {
                    parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
                    digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                    lifecycle_action: ParameterSetLifecycleAction::RegisterAndMarkLive,
                },
            ),
            (
                ClaimStageInputSlot::ClaimantPqAnchor,
                ClaimStageInputFormDescriptor::ClaimantPqAnchor {
                    pq_commitment_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                    signer_scheme: SignatureSchemeId::MlDsa87,
                },
            ),
            (
                ClaimStageInputSlot::VerifierKey,
                ClaimStageInputFormDescriptor::VerifierKey {
                    handshake_form:
                        HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                    verifier_scheme: SignatureSchemeId::MlDsa87,
                    key_status_policy: VerifierKeyStatusPolicy::ActiveWithinWindow,
                },
            ),
            (
                ClaimStageInputSlot::EscrowHashCard,
                ClaimStageInputFormDescriptor::EscrowHashCard {
                    hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
                    statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                    chain_forms: SuiteChainFormsIdentifier::ChainPq,
                    authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
                    geometry_form: PieceGeometryForm::EvmAbi {
                        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                        extent_width: ExtentWireWidth::TwoFiftySix,
                    },
                    plaintext_disclosure: PlaintextRootDisclosureMode::Public,
                },
            ),
        ])
    });
    ClaimStageInputForms { slots }
}

/// Optional field overrides for [`build_claim_stage_output_forms`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClaimStageOutputFormsOverrides {
    /// Optional replacement family member identifier.
    pub member_id: Option<ClaimStageIdentifier>,
    /// Optional replacement claim-stage operation.
    pub operation: Option<ClaimStageOperation>,
    /// Optional replacement settlement `CAIP-2` chain namespace.
    pub caip2_namespace: Option<Caip2ChainNamespace>,
    /// Optional replacement release compatibility-set form descriptor.
    pub release_form: Option<ReleaseCompatibilitySetFormDescriptor>,
    /// Optional replacement irreversible-stage finality mode.
    pub finality_mode: Option<ClaimStageFinalityMode>,
    /// Optional replacement crash-repetition recovery policy.
    pub crash_repetition_policy: Option<ClaimStageCrashRepetitionPolicy>,
    /// Optional replacement durable execution idempotency scope.
    pub execution_scope: Option<ExecutionIdempotencyScopeKind>,
    /// Optional replacement settlement outcome-record schema version.
    pub outcome_record_version: Option<SettlementOutcomeRecordVersion>,
    /// Optional replacement consumed single-use input-slot set.
    pub consumed_single_use_input_slots: Option<BTreeSet<ClaimStageInputSlot>>,
    /// Optional replacement emitted output-slot form map.
    pub output_slots: Option<BTreeMap<ClaimStageOutputSlot, ClaimStageOutputFormDescriptor>>,
    /// Optional replacement emitted output-slot custody-mode map.
    pub output_custody_modes: Option<BTreeMap<ClaimStageOutputSlot, OutputSlotCustodyMode>>,
    /// Optional replacement active output-inheritance set.
    pub output_inheritances: Option<BTreeSet<ClaimStageOutputInheritance>>,
}

/// Builds valid [`ClaimStageOutputForms`] matching the exact admitted result of default `ClaimEscrow` (`ChainPq`, `IssuanceHandoverPolicy::None`) inputs.
#[must_use]
pub fn build_claim_stage_output_forms(
    overrides: ClaimStageOutputFormsOverrides,
) -> ClaimStageOutputForms {
    ClaimStageOutputForms {
        member_id: overrides
            .member_id
            .unwrap_or(ClaimStageIdentifier::EscrowClaim),
        operation: overrides
            .operation
            .unwrap_or(ClaimStageOperation::ClaimEscrow),
        caip2_namespace: overrides
            .caip2_namespace
            .unwrap_or(Caip2ChainNamespace::ChainPq),
        release_form: overrides
            .release_form
            .unwrap_or(ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly),
        finality_mode: overrides
            .finality_mode
            .unwrap_or(ClaimStageFinalityMode::Compensable),
        crash_repetition_policy: overrides
            .crash_repetition_policy
            .unwrap_or(ClaimStageCrashRepetitionPolicy::KeyFencedCustodyReplay),
        execution_scope: overrides
            .execution_scope
            .unwrap_or(ExecutionIdempotencyScopeKind::StageExecution),
        outcome_record_version: overrides
            .outcome_record_version
            .unwrap_or(SettlementOutcomeRecordVersion::V1),
        consumed_single_use_input_slots: overrides.consumed_single_use_input_slots.unwrap_or_else(
            || BTreeSet::from([ClaimStageInputSlot::Voucher, ClaimStageInputSlot::Intent]),
        ),
        output_slots: overrides.output_slots.unwrap_or_else(|| {
            BTreeMap::from([(
                ClaimStageOutputSlot::AuthorityReceipt,
                ClaimStageOutputFormDescriptor::AuthorityReceipt {
                    voucher_form: ClaimVoucherFormDescriptor::PqPureMlDsa87,
                    principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                    claimant_parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
                    parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                    suite_id_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
                    execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
                    custody_mode: OutputSlotCustodyMode::PublicMultiUse,
                    outcome_record_version: SettlementOutcomeRecordVersion::V1,
                },
            )])
        }),
        output_custody_modes: overrides.output_custody_modes.unwrap_or_else(|| {
            BTreeMap::from([(
                ClaimStageOutputSlot::AuthorityReceipt,
                OutputSlotCustodyMode::PublicMultiUse,
            )])
        }),
        output_inheritances: overrides.output_inheritances.unwrap_or_else(|| {
            BTreeSet::from([
                build_claim_stage_output_inheritance(ClaimStageOutputInheritanceOverrides {
                    output_slot: Some(ClaimStageOutputSlot::AuthorityReceipt),
                    source_input_slot: Some(ClaimStageInputSlot::Voucher),
                    preserved_property: Some(ClaimStageInheritedProperty::ChainAndPrincipalForm),
                }),
                build_claim_stage_output_inheritance(ClaimStageOutputInheritanceOverrides {
                    output_slot: Some(ClaimStageOutputSlot::AuthorityReceipt),
                    source_input_slot: Some(ClaimStageInputSlot::ClaimantParameterSet),
                    preserved_property: Some(
                        ClaimStageInheritedProperty::ClaimantParameterSetDigest,
                    ),
                }),
                build_claim_stage_output_inheritance(ClaimStageOutputInheritanceOverrides {
                    output_slot: Some(ClaimStageOutputSlot::AuthorityReceipt),
                    source_input_slot: Some(ClaimStageInputSlot::EscrowHashCard),
                    preserved_property: Some(
                        ClaimStageInheritedProperty::EscrowCredentialContinuity,
                    ),
                }),
            ])
        }),
    }
}

/// Production-typed function mock matching [`super::AdmitClaimStageCompositionFn`] with zero extra arguments, option bags, or call-recording state.
pub fn mock_admit_claim_stage_composition(
    _declaration: &ClaimStageMemberDeclaration,
    _plan_params: &ClaimStageAcceptancePlanParams,
    _input_forms: &ClaimStageInputForms,
) -> ClaimStageAcceptanceReturn {
    Ok(build_claim_stage_output_forms(
        ClaimStageOutputFormsOverrides::default(),
    ))
}
