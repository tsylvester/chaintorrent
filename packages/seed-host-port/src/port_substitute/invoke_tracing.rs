//! Direct `tracing` outcome-event emission and composition/scope refusal mapping helpers for [`super`].

use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;

use crate::acceptance::SeedHostCompositionRefusal;
use crate::declaration::{
    SeedHostCrashRepetitionBehavior, SeedHostDeclaration, SeedHostFinalityMode, SeedHostIdentifier,
    SeedHostInputSlot, SeedHostOperationKind, SeedHostOutput, SeedHostOutputPayload,
    SeedHostPlanParams, SeedHostSingleUseTicket,
};
use crate::error::{
    SeedHostAnyDispositionRefusal, SeedHostBoundaryError, SeedHostDispositionCustody,
    SeedHostError, SeedHostErrorParams, SeedHostInfallibleCause, SeedHostPreEffectDisposition,
    SeedHostRecoverableValueRefusal, SeedHostRefusalDetail, SeedHostSlotBoundary,
};

const fn refusal_detail_name(detail: &SeedHostRefusalDetail) -> &'static str {
    match detail {
        SeedHostRefusalDetail::ReceiptFormRefusal { .. } => "receipt_form_refusal",
        SeedHostRefusalDetail::BoundaryValidation { .. } => "boundary_validation",
        SeedHostRefusalDetail::AuthorityScopeDenied { .. } => "authority_scope_denied",
        SeedHostRefusalDetail::UnselectedIdentifier { .. } => "unselected_identifier",
        SeedHostRefusalDetail::ReplayedFailure { .. } => "replayed_failure",
        SeedHostRefusalDetail::LiveLeaseConflict { .. } => "live_lease_conflict",
        SeedHostRefusalDetail::SupersededLeaseToken { .. } => "superseded_lease_token",
        SeedHostRefusalDetail::ResumeCustodyNotFound { .. } => "resume_custody_not_found",
        SeedHostRefusalDetail::KeyPayloadMismatch { .. } => "key_payload_mismatch",
        SeedHostRefusalDetail::AlreadyClaimedSingleUseOutput { .. } => {
            "already_claimed_single_use_output"
        }
        SeedHostRefusalDetail::CapacityQuotaExceeded { .. } => "capacity_quota_exceeded",
        SeedHostRefusalDetail::HoldingStateConflict(_) => "holding_state_conflict",
        SeedHostRefusalDetail::CustodyChallengeFailed(_) => "custody_challenge_failed",
    }
}

pub(super) fn output_committed_ticket_form(
    output: &SeedHostOutput,
) -> Option<SingleUseFormDescriptor> {
    match output.payload() {
        SeedHostOutputPayload::CustodyPinned { commit_receipt, .. }
        | SeedHostOutputPayload::HoldingPolicyUpdated { commit_receipt, .. }
        | SeedHostOutputPayload::VoluntaryEvicted { commit_receipt, .. } => {
            commit_receipt.map(|receipt| receipt.form_descriptor)
        }
        SeedHostOutputPayload::CustodyFinalized { .. }
        | SeedHostOutputPayload::CustodyCompensated { .. }
        | SeedHostOutputPayload::CustodyChallengeVerified { .. }
        | SeedHostOutputPayload::ArchiveSnapshot { .. } => None,
    }
}

pub(super) fn emit_success_event(
    member_id: SeedHostIdentifier,
    operation: SeedHostOperationKind,
    duration_millis: u64,
    ticket_form: Option<SingleUseFormDescriptor>,
) {
    tracing::info!(
        outcome = "ok",
        member_id = member_id.name(),
        operation = operation.name(),
        duration_millis = duration_millis,
        ticket_form = ticket_form.map(|f| f.to_string()),
        "seed-host substitute invocation succeeded"
    );
}

pub(super) fn emit_error_event(
    member_id: SeedHostIdentifier,
    operation: SeedHostOperationKind,
    duration_millis: u64,
    error: &SeedHostError,
) {
    let refusal_detail = error.refusal_detail().map(refusal_detail_name);
    let refusal_slot = match error.refusal_detail() {
        Some(SeedHostRefusalDetail::ReceiptFormRefusal { slot }) => Some(slot.to_string()),
        Some(SeedHostRefusalDetail::BoundaryValidation { slot, .. }) => slot.map(|s| s.to_string()),
        Some(
            SeedHostRefusalDetail::AuthorityScopeDenied { .. }
            | SeedHostRefusalDetail::UnselectedIdentifier { .. }
            | SeedHostRefusalDetail::ReplayedFailure { .. }
            | SeedHostRefusalDetail::LiveLeaseConflict { .. }
            | SeedHostRefusalDetail::SupersededLeaseToken { .. }
            | SeedHostRefusalDetail::ResumeCustodyNotFound { .. }
            | SeedHostRefusalDetail::KeyPayloadMismatch { .. }
            | SeedHostRefusalDetail::AlreadyClaimedSingleUseOutput { .. }
            | SeedHostRefusalDetail::CapacityQuotaExceeded { .. }
            | SeedHostRefusalDetail::HoldingStateConflict(_)
            | SeedHostRefusalDetail::CustodyChallengeFailed(_),
        )
        | None => None,
    };
    let recovered_ticket_form = error
        .unconsumed_single_use_ticket_form()
        .map(|f| f.to_string());
    tracing::warn!(
        outcome = "error",
        member_id = member_id.name(),
        operation = operation.name(),
        duration_millis = duration_millis,
        disposition = error.disposition().name(),
        cause_kind = error.cause_kind().name(),
        refusal_detail = refusal_detail,
        refusal_slot = refusal_slot,
        recovered_ticket_form = recovered_ticket_form,
        "seed-host substitute invocation failed"
    );
}

pub(super) fn map_composition_refusal(
    member_id: SeedHostIdentifier,
    plan_params: SeedHostPlanParams,
    refusal: SeedHostCompositionRefusal,
    ticket: Option<SeedHostSingleUseTicket>,
) -> SeedHostError {
    let operation = plan_params.operation();
    let cause = match refusal {
        SeedHostCompositionRefusal::OperationNotAdmittedByScope { operation: op, .. } => {
            SeedHostInfallibleCause::RecoverableValueRefusal {
                member_id: Some(member_id),
                refusal: SeedHostRecoverableValueRefusal::AuthorityScopeDenied {
                    operation: op,
                    object_role: plan_params.object_role(),
                    holding_kind: plan_params.holding_kind(),
                    scheme_id: plan_params.commitment_scheme_id(),
                },
                unconsumed_single_use_ticket: ticket,
            }
        }
        SeedHostCompositionRefusal::ObjectRoleNotAdmittedByScope { object_role, .. } => {
            SeedHostInfallibleCause::RecoverableValueRefusal {
                member_id: Some(member_id),
                refusal: SeedHostRecoverableValueRefusal::AuthorityScopeDenied {
                    operation,
                    object_role: Some(object_role),
                    holding_kind: plan_params.holding_kind(),
                    scheme_id: plan_params.commitment_scheme_id(),
                },
                unconsumed_single_use_ticket: ticket,
            }
        }
        SeedHostCompositionRefusal::HoldingKindNotAdmittedByScope { holding_kind, .. } => {
            SeedHostInfallibleCause::RecoverableValueRefusal {
                member_id: Some(member_id),
                refusal: SeedHostRecoverableValueRefusal::AuthorityScopeDenied {
                    operation,
                    object_role: plan_params.object_role(),
                    holding_kind: Some(holding_kind),
                    scheme_id: plan_params.commitment_scheme_id(),
                },
                unconsumed_single_use_ticket: ticket,
            }
        }
        SeedHostCompositionRefusal::CommitmentSchemeNotAdmittedByScope {
            commitment_scheme_id,
            ..
        } => SeedHostInfallibleCause::RecoverableValueRefusal {
            member_id: Some(member_id),
            refusal: SeedHostRecoverableValueRefusal::AuthorityScopeDenied {
                operation,
                object_role: plan_params.object_role(),
                holding_kind: plan_params.holding_kind(),
                scheme_id: commitment_scheme_id,
            },
            unconsumed_single_use_ticket: ticket,
        },
        SeedHostCompositionRefusal::CapacityQuotaExceedsAuthorityCeiling { .. } => {
            SeedHostInfallibleCause::RecoverableValueRefusal {
                member_id: Some(member_id),
                refusal: SeedHostRecoverableValueRefusal::AuthorityScopeDenied {
                    operation,
                    object_role: plan_params.object_role(),
                    holding_kind: plan_params.holding_kind(),
                    scheme_id: plan_params.commitment_scheme_id(),
                },
                unconsumed_single_use_ticket: ticket,
            }
        }
        SeedHostCompositionRefusal::UnsupportedMerkleCodec { .. } => {
            SeedHostInfallibleCause::RecoverableValueRefusal {
                member_id: Some(member_id),
                refusal: SeedHostRecoverableValueRefusal::InputReceiptForm {
                    slot: SeedHostInputSlot::TargetRoot,
                },
                unconsumed_single_use_ticket: ticket,
            }
        }
        SeedHostCompositionRefusal::UnsupportedSwarmCodec { .. }
        | SeedHostCompositionRefusal::UnsupportedSwarmLocatorKind { .. } => {
            SeedHostInfallibleCause::RecoverableValueRefusal {
                member_id: Some(member_id),
                refusal: SeedHostRecoverableValueRefusal::InputReceiptForm {
                    slot: SeedHostInputSlot::Locator,
                },
                unconsumed_single_use_ticket: ticket,
            }
        }
        SeedHostCompositionRefusal::UnsupportedPieceGeometryForm { .. } => {
            SeedHostInfallibleCause::RecoverableValueRefusal {
                member_id: Some(member_id),
                refusal: SeedHostRecoverableValueRefusal::InputReceiptForm {
                    slot: SeedHostInputSlot::PieceGeometry,
                },
                unconsumed_single_use_ticket: ticket,
            }
        }
        SeedHostCompositionRefusal::SingleUseTicketFormNotAdmitted { .. } => {
            SeedHostInfallibleCause::RecoverableValueRefusal {
                member_id: Some(member_id),
                refusal: SeedHostRecoverableValueRefusal::InputReceiptForm {
                    slot: SeedHostInputSlot::SingleUseTicket,
                },
                unconsumed_single_use_ticket: ticket,
            }
        }
        SeedHostCompositionRefusal::Declaration(decl_err) => {
            SeedHostInfallibleCause::AnyDispositionRefusal {
                member_id: Some(member_id),
                refusal: SeedHostAnyDispositionRefusal::BoundaryValidation {
                    slot: None,
                    source: Box::new(SeedHostBoundaryError::Declaration(decl_err)),
                },
                custody: SeedHostDispositionCustody::PreEffect {
                    disposition: SeedHostPreEffectDisposition::ValueRefusal,
                    unconsumed_single_use_ticket: ticket,
                },
            }
        }
        SeedHostCompositionRefusal::FinalityModeNotAdmitted { .. }
        | SeedHostCompositionRefusal::PostEffectRefusalRequiresCompensableFinality { .. }
        | SeedHostCompositionRefusal::SagaSettlementRequiresCompensableMember { .. }
        | SeedHostCompositionRefusal::CrashRepetitionNotAdmittedByPlan { .. } => {
            SeedHostInfallibleCause::RecoverableValueRefusal {
                member_id: Some(member_id),
                refusal: SeedHostRecoverableValueRefusal::AuthorityScopeDenied {
                    operation,
                    object_role: plan_params.object_role(),
                    holding_kind: plan_params.holding_kind(),
                    scheme_id: plan_params.commitment_scheme_id(),
                },
                unconsumed_single_use_ticket: ticket,
            }
        }
    };
    SeedHostError::new(SeedHostErrorParams {
        operation: Some(operation),
        cause,
    })
}

pub(super) fn boundary_value_refusal(
    member_id: SeedHostIdentifier,
    operation: SeedHostOperationKind,
    slot: Option<SeedHostInputSlot>,
    source: SeedHostBoundaryError,
    ticket: Option<SeedHostSingleUseTicket>,
) -> SeedHostError {
    SeedHostError::new(SeedHostErrorParams {
        operation: Some(operation),
        cause: SeedHostInfallibleCause::AnyDispositionRefusal {
            member_id: Some(member_id),
            refusal: SeedHostAnyDispositionRefusal::BoundaryValidation {
                slot: slot.map(SeedHostSlotBoundary::Input),
                source: Box::new(source),
            },
            custody: SeedHostDispositionCustody::PreEffect {
                disposition: SeedHostPreEffectDisposition::ValueRefusal,
                unconsumed_single_use_ticket: ticket,
            },
        },
    })
}

pub(super) fn validate_resume_plan_scope(
    declaration: &SeedHostDeclaration,
    plan_params: SeedHostPlanParams,
) -> Result<(), SeedHostError> {
    let member_id = declaration.member_id();
    let scope = declaration.authority_scope();
    let operation = plan_params.operation();
    if !scope.admitted_operations().contains(&operation) {
        return Err(map_composition_refusal(
            member_id,
            plan_params,
            SeedHostCompositionRefusal::OperationNotAdmittedByScope {
                member_id,
                operation,
            },
            None,
        ));
    }
    if let Some(role) = plan_params.object_role()
        && !scope.admitted_object_roles().contains(&role)
    {
        return Err(map_composition_refusal(
            member_id,
            plan_params,
            SeedHostCompositionRefusal::ObjectRoleNotAdmittedByScope {
                member_id,
                object_role: role,
            },
            None,
        ));
    }
    if let Some(hk) = plan_params.holding_kind()
        && !scope.admitted_holding_kinds().contains(&hk)
    {
        return Err(map_composition_refusal(
            member_id,
            plan_params,
            SeedHostCompositionRefusal::HoldingKindNotAdmittedByScope {
                member_id,
                holding_kind: hk,
            },
            None,
        ));
    }
    if !scope
        .admitted_commitment_schemes()
        .contains(&plan_params.commitment_scheme_id())
    {
        return Err(map_composition_refusal(
            member_id,
            plan_params,
            SeedHostCompositionRefusal::CommitmentSchemeNotAdmittedByScope {
                member_id,
                commitment_scheme_id: plan_params.commitment_scheme_id(),
            },
            None,
        ));
    }
    if !plan_params
        .capacity_quota()
        .fits_within(scope.max_capacity_quota())
    {
        return Err(map_composition_refusal(
            member_id,
            plan_params,
            SeedHostCompositionRefusal::CapacityQuotaExceedsAuthorityCeiling {
                member_id,
                requested_quota: plan_params.capacity_quota(),
                max_admitted_quota: scope.max_capacity_quota(),
            },
            None,
        ));
    }
    if !declaration
        .accepted_merkle_codecs()
        .contains(&plan_params.merkle_codec_kind())
    {
        return Err(map_composition_refusal(
            member_id,
            plan_params,
            SeedHostCompositionRefusal::UnsupportedMerkleCodec {
                member_id,
                merkle_codec_kind: plan_params.merkle_codec_kind(),
            },
            None,
        ));
    }
    if !declaration
        .accepted_swarm_codecs()
        .contains(&plan_params.swarm_codec_kind())
    {
        return Err(map_composition_refusal(
            member_id,
            plan_params,
            SeedHostCompositionRefusal::UnsupportedSwarmCodec {
                member_id,
                swarm_codec_kind: plan_params.swarm_codec_kind(),
            },
            None,
        ));
    }
    if !declaration
        .accepted_locator_kinds()
        .contains(&plan_params.emitted_locator_kind())
    {
        return Err(map_composition_refusal(
            member_id,
            plan_params,
            SeedHostCompositionRefusal::UnsupportedSwarmLocatorKind {
                member_id,
                locator_kind: plan_params.emitted_locator_kind(),
            },
            None,
        ));
    }
    let finality = declaration.finality();
    if operation.is_saga_settlement_step()
        && !finality
            .admitted_custody_finality_modes()
            .contains(&SeedHostFinalityMode::Compensable)
    {
        return Err(map_composition_refusal(
            member_id,
            plan_params,
            SeedHostCompositionRefusal::SagaSettlementRequiresCompensableMember {
                member_id,
                operation,
            },
            None,
        ));
    }
    if operation.is_irreversible()
        && !operation.is_saga_settlement_step()
        && let Some(requested_finality) = plan_params.requested_finality()
    {
        if !finality
            .admitted_custody_finality_modes()
            .contains(&requested_finality)
        {
            return Err(map_composition_refusal(
                member_id,
                plan_params,
                SeedHostCompositionRefusal::FinalityModeNotAdmitted {
                    member_id,
                    operation,
                    requested_finality,
                },
                None,
            ));
        }
        if finality.can_refuse_after_own_effect()
            && requested_finality != SeedHostFinalityMode::Compensable
        {
            return Err(map_composition_refusal(
                member_id,
                plan_params,
                SeedHostCompositionRefusal::PostEffectRefusalRequiresCompensableFinality {
                    member_id,
                    operation,
                    requested_finality,
                },
                None,
            ));
        }
    }
    if operation.is_irreversible()
        && finality.crash_repetition() == SeedHostCrashRepetitionBehavior::MayRepeatAfterCrash
        && !plan_params.admits_crash_repetition()
    {
        return Err(map_composition_refusal(
            member_id,
            plan_params,
            SeedHostCompositionRefusal::CrashRepetitionNotAdmittedByPlan {
                member_id,
                operation,
                crash_repetition: finality.crash_repetition(),
            },
            None,
        ));
    }
    Ok(())
}
