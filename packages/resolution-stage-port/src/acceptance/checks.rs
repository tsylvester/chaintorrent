//! Pure declaration, inner-slot, cross-slot-relation, finality, and consent checks for [`super::admit_resolution_stage_composition`].

use crate::declaration::{
    ResolutionCrashRepetitionPolicy, ResolutionCrossSlotRelation, ResolutionInnerFamilySlot,
    ResolutionOperatingMode, ResolutionStageFinalityMode, ResolutionStageOperationKind,
};

use super::interface::{
    AcceptanceCheckReturn, ResolutionStageAcceptanceParams, ResolutionStageCompositionRefusal,
};

pub(super) fn validate_declaration_and_slot_alignment(
    params: ResolutionStageAcceptanceParams<'_>,
) -> AcceptanceCheckReturn {
    let member_id = params.declaration.member_id();
    let operating_mode = params.plan_parameters.operating_mode();
    let operation_kind = params.plan_parameters.operation_kind();

    if !params
        .declaration
        .supported_operating_modes()
        .contains(&operating_mode)
    {
        return Err(
            ResolutionStageCompositionRefusal::UnsupportedOperatingMode {
                member_id,
                operating_mode,
            },
        );
    }
    if !params
        .declaration
        .supported_operations()
        .contains(&operation_kind)
    {
        return Err(
            ResolutionStageCompositionRefusal::UnsupportedOperationKind {
                member_id,
                operation_kind,
            },
        );
    }
    let actual_operation = params.input_form.operation_kind();
    let input_slot = params.input_form.input_slot();
    if actual_operation != operation_kind {
        return Err(
            ResolutionStageCompositionRefusal::InputFormOperationMismatch {
                expected_operation: operation_kind,
                actual_operation,
                input_slot,
            },
        );
    }
    let required_mode = params.input_form.required_operating_mode();
    if required_mode != operating_mode {
        return Err(
            ResolutionStageCompositionRefusal::InputFormOperatingModeMismatch {
                expected_mode: operating_mode,
                required_mode,
                input_slot,
            },
        );
    }
    if !params
        .declaration
        .accepted_input_forms()
        .contains(&params.input_form)
    {
        return Err(ResolutionStageCompositionRefusal::UnacceptedInputForm {
            member_id,
            input_slot,
            input_form: params.input_form,
        });
    }
    Ok(())
}

const fn is_inner_slot_required(
    operating_mode: ResolutionOperatingMode,
    operation_kind: ResolutionStageOperationKind,
    slot: ResolutionInnerFamilySlot,
) -> bool {
    match operating_mode {
        ResolutionOperatingMode::CacheOnly => match operation_kind {
            ResolutionStageOperationKind::ResolvePackage
            | ResolutionStageOperationKind::EvaluateIndependenceHealth
            | ResolutionStageOperationKind::SynthesizeOutagePackument
            | ResolutionStageOperationKind::EnqueueGrantRequestBatch
            | ResolutionStageOperationKind::PrefetchSetMatch => {
                slot.is_admitted_in_mode(ResolutionOperatingMode::CacheOnly)
            }
        },
        ResolutionOperatingMode::DefaultHedged => match operation_kind {
            ResolutionStageOperationKind::ResolvePackage => {
                slot.is_admitted_in_mode(ResolutionOperatingMode::DefaultHedged)
            }
            ResolutionStageOperationKind::SynthesizeOutagePackument => match slot {
                ResolutionInnerFamilySlot::ConsumptionStage
                | ResolutionInnerFamilySlot::Chain
                | ResolutionInnerFamilySlot::Transport
                | ResolutionInnerFamilySlot::Discovery
                | ResolutionInnerFamilySlot::Storage
                | ResolutionInnerFamilySlot::Clock => true,
                ResolutionInnerFamilySlot::Cas
                | ResolutionInnerFamilySlot::Ingest
                | ResolutionInnerFamilySlot::Submission
                | ResolutionInnerFamilySlot::SeedHost
                | ResolutionInnerFamilySlot::Custody
                | ResolutionInnerFamilySlot::IdempotencyStore => false,
            },
            ResolutionStageOperationKind::EnqueueGrantRequestBatch => match slot {
                ResolutionInnerFamilySlot::Chain
                | ResolutionInnerFamilySlot::Submission
                | ResolutionInnerFamilySlot::Custody
                | ResolutionInnerFamilySlot::Storage
                | ResolutionInnerFamilySlot::Clock
                | ResolutionInnerFamilySlot::IdempotencyStore => true,
                ResolutionInnerFamilySlot::Cas
                | ResolutionInnerFamilySlot::Ingest
                | ResolutionInnerFamilySlot::ConsumptionStage
                | ResolutionInnerFamilySlot::Transport
                | ResolutionInnerFamilySlot::Discovery
                | ResolutionInnerFamilySlot::SeedHost => false,
            },
            ResolutionStageOperationKind::PrefetchSetMatch => match slot {
                ResolutionInnerFamilySlot::Chain
                | ResolutionInnerFamilySlot::Transport
                | ResolutionInnerFamilySlot::Discovery
                | ResolutionInnerFamilySlot::SeedHost
                | ResolutionInnerFamilySlot::Storage
                | ResolutionInnerFamilySlot::Clock
                | ResolutionInnerFamilySlot::IdempotencyStore => true,
                ResolutionInnerFamilySlot::Cas
                | ResolutionInnerFamilySlot::Ingest
                | ResolutionInnerFamilySlot::ConsumptionStage
                | ResolutionInnerFamilySlot::Submission
                | ResolutionInnerFamilySlot::Custody => false,
            },
            ResolutionStageOperationKind::EvaluateIndependenceHealth => match slot {
                ResolutionInnerFamilySlot::Cas
                | ResolutionInnerFamilySlot::Ingest
                | ResolutionInnerFamilySlot::Chain
                | ResolutionInnerFamilySlot::Transport
                | ResolutionInnerFamilySlot::SeedHost
                | ResolutionInnerFamilySlot::Custody
                | ResolutionInnerFamilySlot::Storage
                | ResolutionInnerFamilySlot::Clock
                | ResolutionInnerFamilySlot::IdempotencyStore => true,
                ResolutionInnerFamilySlot::ConsumptionStage
                | ResolutionInnerFamilySlot::Submission
                | ResolutionInnerFamilySlot::Discovery => false,
            },
        },
    }
}

pub(super) fn validate_required_inner_family_slots(
    params: ResolutionStageAcceptanceParams<'_>,
) -> AcceptanceCheckReturn {
    let member_id = params.declaration.member_id();
    let operating_mode = params.plan_parameters.operating_mode();
    let operation_kind = params.plan_parameters.operation_kind();
    let declared = params.declaration.inner_family_slots();
    for slot in ResolutionInnerFamilySlot::ALL {
        if is_inner_slot_required(operating_mode, operation_kind, slot) && !declared.contains(&slot)
        {
            return Err(
                ResolutionStageCompositionRefusal::MissingRequiredInnerFamilySlot {
                    member_id,
                    operating_mode,
                    operation_kind,
                    missing_slot: slot,
                },
            );
        }
    }
    Ok(())
}

const fn is_cross_slot_relation_required(
    operating_mode: ResolutionOperatingMode,
    operation_kind: ResolutionStageOperationKind,
    relation: ResolutionCrossSlotRelation,
) -> bool {
    match relation {
        ResolutionCrossSlotRelation::CacheOnlyZeroRemoteTraffic => match operating_mode {
            ResolutionOperatingMode::CacheOnly => true,
            ResolutionOperatingMode::DefaultHedged => false,
        },
        ResolutionCrossSlotRelation::StrictFiveStageSourceOrder => {
            match (operating_mode, operation_kind) {
                (
                    ResolutionOperatingMode::DefaultHedged,
                    ResolutionStageOperationKind::ResolvePackage,
                ) => true,
                (
                    ResolutionOperatingMode::CacheOnly,
                    ResolutionStageOperationKind::ResolvePackage
                    | ResolutionStageOperationKind::SynthesizeOutagePackument
                    | ResolutionStageOperationKind::EnqueueGrantRequestBatch
                    | ResolutionStageOperationKind::PrefetchSetMatch
                    | ResolutionStageOperationKind::EvaluateIndependenceHealth,
                )
                | (
                    ResolutionOperatingMode::DefaultHedged,
                    ResolutionStageOperationKind::SynthesizeOutagePackument
                    | ResolutionStageOperationKind::EnqueueGrantRequestBatch
                    | ResolutionStageOperationKind::PrefetchSetMatch
                    | ResolutionStageOperationKind::EvaluateIndependenceHealth,
                ) => false,
            }
        }
        ResolutionCrossSlotRelation::UniversalCtMerkle512AssetRoot => true,
        ResolutionCrossSlotRelation::CiphertextRequiresAuthenticatedDecryption
        | ResolutionCrossSlotRelation::CompatibilityStatementSuiteAlignment => {
            match (operating_mode, operation_kind) {
                (
                    ResolutionOperatingMode::DefaultHedged,
                    ResolutionStageOperationKind::ResolvePackage
                    | ResolutionStageOperationKind::SynthesizeOutagePackument,
                )
                | (
                    ResolutionOperatingMode::CacheOnly,
                    ResolutionStageOperationKind::SynthesizeOutagePackument,
                ) => true,
                (
                    ResolutionOperatingMode::CacheOnly,
                    ResolutionStageOperationKind::ResolvePackage
                    | ResolutionStageOperationKind::EnqueueGrantRequestBatch
                    | ResolutionStageOperationKind::PrefetchSetMatch
                    | ResolutionStageOperationKind::EvaluateIndependenceHealth,
                )
                | (
                    ResolutionOperatingMode::DefaultHedged,
                    ResolutionStageOperationKind::EnqueueGrantRequestBatch
                    | ResolutionStageOperationKind::PrefetchSetMatch
                    | ResolutionStageOperationKind::EvaluateIndependenceHealth,
                ) => false,
            }
        }
        ResolutionCrossSlotRelation::OpenGrantRequestConfersZeroAuthorization
        | ResolutionCrossSlotRelation::PrincipalAndSignedIntentFormMatch => match operation_kind {
            ResolutionStageOperationKind::EnqueueGrantRequestBatch => true,
            ResolutionStageOperationKind::ResolvePackage
            | ResolutionStageOperationKind::SynthesizeOutagePackument
            | ResolutionStageOperationKind::PrefetchSetMatch
            | ResolutionStageOperationKind::EvaluateIndependenceHealth => false,
        },
        ResolutionCrossSlotRelation::SetMatchGrantedParameterSetAlignment => match operation_kind {
            ResolutionStageOperationKind::PrefetchSetMatch => true,
            ResolutionStageOperationKind::ResolvePackage
            | ResolutionStageOperationKind::SynthesizeOutagePackument
            | ResolutionStageOperationKind::EnqueueGrantRequestBatch
            | ResolutionStageOperationKind::EvaluateIndependenceHealth => false,
        },
        ResolutionCrossSlotRelation::ActiveEndToEndHealthProbeRequired => match operation_kind {
            ResolutionStageOperationKind::EvaluateIndependenceHealth => true,
            ResolutionStageOperationKind::ResolvePackage
            | ResolutionStageOperationKind::SynthesizeOutagePackument
            | ResolutionStageOperationKind::EnqueueGrantRequestBatch
            | ResolutionStageOperationKind::PrefetchSetMatch => false,
        },
        ResolutionCrossSlotRelation::CompensableFinalityWhenRefusalFollowsEffect => {
            operation_kind.performs_irreversible_effect()
        }
    }
}

pub(super) fn validate_required_cross_slot_relations(
    params: ResolutionStageAcceptanceParams<'_>,
) -> AcceptanceCheckReturn {
    let member_id = params.declaration.member_id();
    let operating_mode = params.plan_parameters.operating_mode();
    let operation_kind = params.plan_parameters.operation_kind();
    let declared = params.declaration.required_cross_slot_relations();
    for relation in ResolutionCrossSlotRelation::ALL {
        if is_cross_slot_relation_required(operating_mode, operation_kind, relation)
            && !declared.contains(&relation)
        {
            return Err(
                ResolutionStageCompositionRefusal::MissingRequiredCrossSlotRelation {
                    member_id,
                    operating_mode,
                    operation_kind,
                    missing_relation: relation,
                },
            );
        }
    }
    Ok(())
}

pub(super) fn validate_finality_and_crash_repetition(
    params: ResolutionStageAcceptanceParams<'_>,
) -> AcceptanceCheckReturn {
    let member_id = params.declaration.member_id();
    let operation_kind = params.plan_parameters.operation_kind();
    let plan_finality_mode = params.plan_parameters.finality_mode();

    if !params
        .declaration
        .supported_finality_modes()
        .contains(&plan_finality_mode)
    {
        return Err(ResolutionStageCompositionRefusal::UnsupportedFinalityMode {
            member_id,
            finality_mode: plan_finality_mode,
        });
    }
    if let Some(slot_finality_mode) = params.input_form.declared_finality_mode()
        && slot_finality_mode != plan_finality_mode
    {
        return Err(
            ResolutionStageCompositionRefusal::InputFormFinalityModeMismatch {
                plan_finality_mode,
                slot_finality_mode,
                input_slot: params.input_form.input_slot(),
            },
        );
    }
    if operation_kind.performs_irreversible_effect()
        && !params.declaration.performs_irreversible_side_effect()
    {
        return Err(
            ResolutionStageCompositionRefusal::IrreversibleEffectDeclarationMismatch {
                member_id,
                operation_kind,
            },
        );
    }
    let actual_policy = params.declaration.crash_repetition_policy();
    if operation_kind.requires_reconciliation_on_lease_lapse() {
        match actual_policy {
            ResolutionCrashRepetitionPolicy::LeaseFencedReconcileOnLapse => {}
            ResolutionCrashRepetitionPolicy::PureRetryableProbe => {
                return Err(
                    ResolutionStageCompositionRefusal::IncompatibleCrashRepetitionPolicy {
                        member_id,
                        operation_kind,
                        actual_policy,
                    },
                );
            }
        }
    }
    if operation_kind.performs_irreversible_effect()
        && params.declaration.can_raise_post_admission_refusal()
        && params.declaration.refusal_can_follow_own_effect()
    {
        match plan_finality_mode {
            ResolutionStageFinalityMode::Compensable => {}
            ResolutionStageFinalityMode::Resumable => {
                return Err(
                    ResolutionStageCompositionRefusal::CompensableFinalityRequiredAfterEffect {
                        member_id,
                        operation_kind,
                        actual_finality_mode: plan_finality_mode,
                    },
                );
            }
        }
    }
    Ok(())
}

pub(super) fn validate_consent_gates(
    params: ResolutionStageAcceptanceParams<'_>,
) -> AcceptanceCheckReturn {
    let operating_mode = params.plan_parameters.operating_mode();
    let operation_kind = params.plan_parameters.operation_kind();
    let consent = params.plan_parameters.consent_state();
    match operation_kind {
        ResolutionStageOperationKind::EnqueueGrantRequestBatch
            if !consent.automatic_grant_requests_consented() =>
        {
            Err(
                ResolutionStageCompositionRefusal::ConsentRequiredForOperation {
                    operating_mode,
                    operation_kind,
                },
            )
        }
        ResolutionStageOperationKind::PrefetchSetMatch
            if !consent.ciphertext_prefetch_consented() =>
        {
            Err(
                ResolutionStageCompositionRefusal::ConsentRequiredForOperation {
                    operating_mode,
                    operation_kind,
                },
            )
        }
        ResolutionStageOperationKind::ResolvePackage
        | ResolutionStageOperationKind::SynthesizeOutagePackument
        | ResolutionStageOperationKind::EnqueueGrantRequestBatch
        | ResolutionStageOperationKind::PrefetchSetMatch
        | ResolutionStageOperationKind::EvaluateIndependenceHealth => Ok(()),
    }
}
