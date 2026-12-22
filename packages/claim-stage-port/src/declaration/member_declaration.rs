//! Validated constructor, invariant checks, and readers for [`super::ClaimStageMemberDeclaration`].

use std::collections::{BTreeMap, BTreeSet};

use super::forms::{validate_input_form_invariants, validate_output_form_invariants};
use super::interface_error::ClaimStageDeclarationError;
use super::interface_forms::{
    ClaimStageInputFormDescriptor, ClaimStageMemberDeclaration,
    ClaimStageMemberDeclarationConstructorParams, ClaimStageMemberDeclarationReturn,
    ClaimStageOutputFormDescriptor, ClaimStageOutputInheritance,
};
use super::interface_identifiers::{
    ClaimStageCrashRepetitionPolicy, ClaimStageCrossSlotRelation, ClaimStageFinalityMode,
    ClaimStageIdentifier, ClaimStageInnerCapability, ClaimStageInputSlot, ClaimStageOperation,
    ClaimStageOutputSlot,
};

const CLAIM_ESCROW_REQUIRED_INPUTS: [ClaimStageInputSlot; 6] = [
    ClaimStageInputSlot::Voucher,
    ClaimStageInputSlot::Intent,
    ClaimStageInputSlot::ClaimantParameterSet,
    ClaimStageInputSlot::ClaimantPqAnchor,
    ClaimStageInputSlot::VerifierKey,
    ClaimStageInputSlot::EscrowHashCard,
];

const ADD_SIDECAR_REQUIRED_INPUTS: [ClaimStageInputSlot; 3] = [
    ClaimStageInputSlot::Intent,
    ClaimStageInputSlot::EscrowHashCard,
    ClaimStageInputSlot::SidecarBundle,
];

const PUBLISH_SUCCESSOR_REQUIRED_INPUTS: [ClaimStageInputSlot; 4] = [
    ClaimStageInputSlot::Intent,
    ClaimStageInputSlot::EscrowHashCard,
    ClaimStageInputSlot::SidecarBundle,
    ClaimStageInputSlot::SuccessorDeployment,
];

const REPLACE_CREDENTIAL_REQUIRED_INPUTS: [ClaimStageInputSlot; 4] = [
    ClaimStageInputSlot::Intent,
    ClaimStageInputSlot::EscrowHashCard,
    ClaimStageInputSlot::ClaimantParameterSet,
    ClaimStageInputSlot::ReplacementDelivery,
];

const RETIRE_PARAMETER_SET_REQUIRED_INPUTS: [ClaimStageInputSlot; 2] = [
    ClaimStageInputSlot::Intent,
    ClaimStageInputSlot::EscrowHashCard,
];

const CLAIM_ESCROW_MANDATORY_RELATIONS: [ClaimStageCrossSlotRelation; 6] = [
    ClaimStageCrossSlotRelation::ExplicitNonceAntiReplay,
    ClaimStageCrossSlotRelation::FirstFinderIndependentExecution,
    ClaimStageCrossSlotRelation::VoucherMatchesClaimantParameterSet,
    ClaimStageCrossSlotRelation::VoucherChainMatchesIntent,
    ClaimStageCrossSlotRelation::VerifierKeyActiveAndBound,
    ClaimStageCrossSlotRelation::ClaimSetRootIsCtMerkle512,
];

const ADD_SIDECAR_MANDATORY_RELATIONS: [ClaimStageCrossSlotRelation; 2] = [
    ClaimStageCrossSlotRelation::ExplicitNonceAntiReplay,
    ClaimStageCrossSlotRelation::SidecarAdditionZeroReencryption,
];

const PUBLISH_SUCCESSOR_MANDATORY_RELATIONS: [ClaimStageCrossSlotRelation; 2] = [
    ClaimStageCrossSlotRelation::ExplicitNonceAntiReplay,
    ClaimStageCrossSlotRelation::SuccessorCoversAllLiveSets,
];

const REPLACE_CREDENTIAL_MANDATORY_RELATIONS: [ClaimStageCrossSlotRelation; 2] = [
    ClaimStageCrossSlotRelation::ExplicitNonceAntiReplay,
    ClaimStageCrossSlotRelation::ReplacementTargetsClaimantSet,
];

const RETIRE_PARAMETER_SET_MANDATORY_RELATIONS: [ClaimStageCrossSlotRelation; 2] = [
    ClaimStageCrossSlotRelation::ExplicitNonceAntiReplay,
    ClaimStageCrossSlotRelation::RetirementRequiresZeroEntitlements,
];

const fn required_relations_for_operation(
    operation: ClaimStageOperation,
) -> &'static [ClaimStageCrossSlotRelation] {
    match operation {
        ClaimStageOperation::ClaimEscrow => &CLAIM_ESCROW_MANDATORY_RELATIONS,
        ClaimStageOperation::AddSidecar => &ADD_SIDECAR_MANDATORY_RELATIONS,
        ClaimStageOperation::PublishSuccessor => &PUBLISH_SUCCESSOR_MANDATORY_RELATIONS,
        ClaimStageOperation::ReplaceCredential => &REPLACE_CREDENTIAL_MANDATORY_RELATIONS,
        ClaimStageOperation::RetireParameterSet => &RETIRE_PARAMETER_SET_MANDATORY_RELATIONS,
    }
}

const fn required_input_slots(operation: ClaimStageOperation) -> &'static [ClaimStageInputSlot] {
    match operation {
        ClaimStageOperation::ClaimEscrow => &CLAIM_ESCROW_REQUIRED_INPUTS,
        ClaimStageOperation::AddSidecar => &ADD_SIDECAR_REQUIRED_INPUTS,
        ClaimStageOperation::PublishSuccessor => &PUBLISH_SUCCESSOR_REQUIRED_INPUTS,
        ClaimStageOperation::ReplaceCredential => &REPLACE_CREDENTIAL_REQUIRED_INPUTS,
        ClaimStageOperation::RetireParameterSet => &RETIRE_PARAMETER_SET_REQUIRED_INPUTS,
    }
}

const fn required_output_slot(operation: ClaimStageOperation) -> ClaimStageOutputSlot {
    match operation {
        ClaimStageOperation::ClaimEscrow => ClaimStageOutputSlot::AuthorityReceipt,
        ClaimStageOperation::AddSidecar => ClaimStageOutputSlot::AddedSidecar,
        ClaimStageOperation::PublishSuccessor => ClaimStageOutputSlot::SuccessorHashCard,
        ClaimStageOperation::ReplaceCredential => ClaimStageOutputSlot::MigratedCredential,
        ClaimStageOperation::RetireParameterSet => ClaimStageOutputSlot::RetiredParameterSet,
    }
}

fn validate_posture_and_capabilities(
    params: &ClaimStageMemberDeclarationConstructorParams,
) -> Result<(), ClaimStageDeclarationError> {
    if !params.performs_irreversible_effect {
        return Err(ClaimStageDeclarationError::NonIrreversibleWriteStageRefused);
    }

    if params.refusal_can_follow_own_effect && !params.can_raise_post_admission_refusal {
        return Err(ClaimStageDeclarationError::PostEffectRefusalWithoutRefusalCapability);
    }

    if params.admitted_finality_modes.is_empty() {
        return Err(ClaimStageDeclarationError::EmptyAdmittedFinalityModes);
    }

    if params.admitted_crash_repetition_policies.is_empty() {
        return Err(ClaimStageDeclarationError::EmptyAdmittedCrashRepetitionPolicies);
    }

    if !params
        .admitted_crash_repetition_policies
        .contains(&ClaimStageCrashRepetitionPolicy::KeyFencedCustodyReplay)
    {
        return Err(ClaimStageDeclarationError::MissingKeyFencedCustodyReplayPolicy);
    }

    if params.refusal_can_follow_own_effect {
        for &mode in &params.admitted_finality_modes {
            if !mode.permits_post_effect_refusal() {
                return Err(
                    ClaimStageDeclarationError::PostEffectRefusalRequiresCompensableFinality {
                        non_compensable_mode: mode,
                    },
                );
            }
        }
    }

    if params
        .admitted_crash_repetition_policies
        .contains(&ClaimStageCrashRepetitionPolicy::IdempotentFinalizerRetry)
        && !params
            .admitted_finality_modes
            .contains(&ClaimStageFinalityMode::Compensable)
    {
        return Err(ClaimStageDeclarationError::FinalizerRetryWithoutCompensableFinality);
    }

    if !params
        .inner_capabilities
        .contains(&ClaimStageInnerCapability::IdempotencyStore)
    {
        return Err(ClaimStageDeclarationError::MissingIdempotencyStoreInnerCapability);
    }

    Ok(())
}

fn validate_input_and_output_slots(
    params: &ClaimStageMemberDeclarationConstructorParams,
) -> Result<bool, ClaimStageDeclarationError> {
    if params.accepted_input_forms.is_empty() {
        return Err(ClaimStageDeclarationError::EmptyAcceptedInputForms);
    }

    for (&slot, forms) in &params.accepted_input_forms {
        if forms.is_empty() {
            return Err(ClaimStageDeclarationError::EmptyInputSlotFormSet { slot });
        }
        for form in forms {
            let actual_slot = form.input_slot();
            if actual_slot != slot {
                return Err(ClaimStageDeclarationError::InputFormSlotMismatch {
                    expected_slot: slot,
                    actual_slot,
                });
            }
            validate_input_form_invariants(params.operation, form)?;
        }
    }

    for &slot in required_input_slots(params.operation) {
        if !params.accepted_input_forms.contains_key(&slot) {
            return Err(ClaimStageDeclarationError::MissingRequiredInputSlot {
                operation: params.operation,
                slot,
            });
        }
    }

    if params.emitted_output_forms.is_empty() {
        return Err(ClaimStageDeclarationError::EmptyEmittedOutputForms);
    }

    for (&slot, forms) in &params.emitted_output_forms {
        if forms.is_empty() {
            return Err(ClaimStageDeclarationError::EmptyOutputSlotFormSet { slot });
        }
        for form in forms {
            let actual_slot = form.output_slot();
            if actual_slot != slot {
                return Err(ClaimStageDeclarationError::OutputFormSlotMismatch {
                    expected_slot: slot,
                    actual_slot,
                });
            }
            validate_output_form_invariants(form)?;
        }
    }

    let mandatory_output = required_output_slot(params.operation);
    if !params.emitted_output_forms.contains_key(&mandatory_output) {
        return Err(ClaimStageDeclarationError::MissingRequiredOutputSlot {
            operation: params.operation,
            slot: mandatory_output,
        });
    }

    let has_secret = params
        .accepted_input_forms
        .contains_key(&ClaimStageInputSlot::HandoverSecret);
    let has_proof = params
        .accepted_input_forms
        .contains_key(&ClaimStageInputSlot::HandoverProof);
    let has_acceptance = params
        .emitted_output_forms
        .contains_key(&ClaimStageOutputSlot::HandoverAcceptance);
    let any_handover = has_secret || has_proof || has_acceptance;
    let all_handover = has_secret && has_proof && has_acceptance;

    if any_handover && !params.operation.admits_optional_issuance_handover() {
        return Err(
            ClaimStageDeclarationError::HandoverSlotsNotAdmittedForOperation {
                operation: params.operation,
            },
        );
    }

    if any_handover && !all_handover {
        return Err(ClaimStageDeclarationError::IncompleteHandoverSlotPairing);
    }

    Ok(all_handover)
}

fn validate_inheritances_and_relations(
    params: &ClaimStageMemberDeclarationConstructorParams,
    has_handover: bool,
) -> Result<(), ClaimStageDeclarationError> {
    if params.output_inheritances.is_empty() {
        return Err(ClaimStageDeclarationError::EmptyOutputInheritances);
    }

    for &inheritance in &params.output_inheritances {
        if !params
            .emitted_output_forms
            .contains_key(&inheritance.output_slot)
            || !params
                .accepted_input_forms
                .contains_key(&inheritance.source_input_slot)
        {
            return Err(ClaimStageDeclarationError::UndeclaredInheritanceSlot {
                output_slot: inheritance.output_slot,
                source_input_slot: inheritance.source_input_slot,
            });
        }
    }

    for &relation in required_relations_for_operation(params.operation) {
        if !params.required_relations.contains(&relation) {
            return Err(
                ClaimStageDeclarationError::MissingMandatoryCrossSlotRelation {
                    operation: params.operation,
                    relation,
                },
            );
        }
    }

    if has_handover
        && !params
            .required_relations
            .contains(&ClaimStageCrossSlotRelation::HandoverPairedWithProof)
    {
        return Err(
            ClaimStageDeclarationError::MissingMandatoryCrossSlotRelation {
                operation: params.operation,
                relation: ClaimStageCrossSlotRelation::HandoverPairedWithProof,
            },
        );
    }

    Ok(())
}

impl ClaimStageMemberDeclaration {
    /// Validates write-path posture, finality consistency, slot alignment, form invariants, handover pairing, inheritances, and mandatory relations before constructing [`ClaimStageMemberDeclaration`].
    pub fn try_new(
        params: ClaimStageMemberDeclarationConstructorParams,
    ) -> ClaimStageMemberDeclarationReturn {
        validate_posture_and_capabilities(&params)?;
        let has_handover = validate_input_and_output_slots(&params)?;
        validate_inheritances_and_relations(&params, has_handover)?;

        Ok(Self {
            member_id: params.member_id,
            operation: params.operation,
            accepted_input_forms: params.accepted_input_forms,
            emitted_output_forms: params.emitted_output_forms,
            output_inheritances: params.output_inheritances,
            required_relations: params.required_relations,
            inner_capabilities: params.inner_capabilities,
            admitted_finality_modes: params.admitted_finality_modes,
            admitted_crash_repetition_policies: params.admitted_crash_repetition_policies,
            performs_irreversible_effect: params.performs_irreversible_effect,
            can_raise_post_admission_refusal: params.can_raise_post_admission_refusal,
            refusal_can_follow_own_effect: params.refusal_can_follow_own_effect,
        })
    }

    /// Returns the closed claim-stage member identifier.
    #[must_use]
    pub const fn member_id(&self) -> ClaimStageIdentifier {
        self.member_id
    }

    /// Returns the declared claim-stage operation.
    #[must_use]
    pub const fn operation(&self) -> ClaimStageOperation {
        self.operation
    }

    /// Returns the accepted bounded input form descriptors keyed by input slot.
    #[must_use]
    pub const fn accepted_input_forms(
        &self,
    ) -> &BTreeMap<ClaimStageInputSlot, BTreeSet<ClaimStageInputFormDescriptor>> {
        &self.accepted_input_forms
    }

    /// Returns the emitted bounded output form descriptors keyed by output slot.
    #[must_use]
    pub const fn emitted_output_forms(
        &self,
    ) -> &BTreeMap<ClaimStageOutputSlot, BTreeSet<ClaimStageOutputFormDescriptor>> {
        &self.emitted_output_forms
    }

    /// Returns the declared output property inheritances.
    #[must_use]
    pub const fn output_inheritances(&self) -> &BTreeSet<ClaimStageOutputInheritance> {
        &self.output_inheritances
    }

    /// Returns the mandatory cross-slot protocol relations.
    #[must_use]
    pub const fn required_relations(&self) -> &BTreeSet<ClaimStageCrossSlotRelation> {
        &self.required_relations
    }

    /// Returns the declared inner collaborator capability roles.
    #[must_use]
    pub const fn inner_capabilities(&self) -> &BTreeSet<ClaimStageInnerCapability> {
        &self.inner_capabilities
    }

    /// Returns the admitted finality modes.
    #[must_use]
    pub const fn admitted_finality_modes(&self) -> &BTreeSet<ClaimStageFinalityMode> {
        &self.admitted_finality_modes
    }

    /// Returns the admitted crash-repetition recovery policies.
    #[must_use]
    pub const fn admitted_crash_repetition_policies(
        &self,
    ) -> &BTreeSet<ClaimStageCrashRepetitionPolicy> {
        &self.admitted_crash_repetition_policies
    }

    /// Returns whether this member performs an irreversible write-path effect (`true`).
    #[must_use]
    pub const fn performs_irreversible_effect(&self) -> bool {
        self.performs_irreversible_effect
    }

    /// Returns whether this member can raise a post-admission refusal.
    #[must_use]
    pub const fn can_raise_post_admission_refusal(&self) -> bool {
        self.can_raise_post_admission_refusal
    }

    /// Returns whether a post-admission refusal can follow the member's own irreversible effect.
    #[must_use]
    pub const fn refusal_can_follow_own_effect(&self) -> bool {
        self.refusal_can_follow_own_effect
    }
}
