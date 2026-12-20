//! Private pre-run DAG fold and pre-decode validation helpers for [`super::accept_ipc_forms`].

use std::collections::BTreeSet;

use crate::declaration::{
    IpcCallerAuthorityTier, IpcFrameBoundFormDescriptor, IpcFrameDirection,
    IpcFrameEnvelopeFormDescriptor, IpcInheritedPropertyKind, IpcOperationIdentifier,
    IpcPresenceConfirmationSurface, IpcPresenceNonceFormDescriptor,
    IpcPresenceReceiptFormDescriptor, IpcSlotIdentifier, IpcSlotInheritanceRule,
};

use super::interface::{IpcAcceptanceParams, IpcAcceptancePayload, IpcCompositionRefusal};

#[derive(Clone, Copy)]
pub(super) struct AcceptedPresenceForms {
    pub(super) nonce_form: IpcPresenceNonceFormDescriptor,
    pub(super) receipt_form: IpcPresenceReceiptFormDescriptor,
    pub(super) surface: IpcPresenceConfirmationSurface,
}

pub(super) fn check_member_and_plan(
    params: &IpcAcceptanceParams,
) -> Result<(), IpcCompositionRefusal> {
    if params.selected_member != params.declaration.member_id() {
        return Err(IpcCompositionRefusal::MemberIdentifierMismatch {
            selected_member: params.selected_member,
            declared_member: params.declaration.member_id(),
        });
    }
    for &operation in params.plan_params.allowed_operations() {
        if !params
            .declaration
            .supported_operations()
            .contains(&operation)
        {
            return Err(IpcCompositionRefusal::UnsupportedPlanOperation {
                member_id: params.selected_member,
                operation,
            });
        }
    }
    let plan_frame_bound = params.plan_params.frame_bound();
    if !params
        .declaration
        .accepted_frame_bounds()
        .contains(&plan_frame_bound)
    {
        return Err(IpcCompositionRefusal::UnacceptedPlanFrameBound {
            frame_bound: plan_frame_bound,
        });
    }
    Ok(())
}

pub(super) fn validate_input_descriptors(
    payload: &IpcAcceptancePayload,
) -> Result<(), IpcCompositionRefusal> {
    let _ = payload
        .inbound_frame_form
        .validate()
        .map_err(IpcCompositionRefusal::Declaration)?;
    let _ = payload
        .caller_principal_form
        .validate()
        .map_err(IpcCompositionRefusal::Declaration)?;
    if let Some(nonce_form) = payload.presence_nonce_form {
        let _ = nonce_form
            .validate()
            .map_err(IpcCompositionRefusal::Declaration)?;
    }
    Ok(())
}

pub(super) fn check_inbound_and_caller(
    params: &IpcAcceptanceParams,
    payload: &IpcAcceptancePayload,
) -> Result<BTreeSet<IpcOperationIdentifier>, IpcCompositionRefusal> {
    let actual_direction = payload.inbound_frame_form.direction();
    if actual_direction != IpcFrameDirection::Inbound {
        return Err(IpcCompositionRefusal::InboundSlotDirectionMismatch { actual_direction });
    }
    let expected_frame_bound = params.plan_params.frame_bound();
    let actual_frame_bound = payload.inbound_frame_form.frame_bound();
    if actual_frame_bound != expected_frame_bound {
        return Err(IpcCompositionRefusal::InboundFrameBoundMismatch {
            expected_frame_bound,
            actual_frame_bound,
        });
    }
    if !params
        .declaration
        .accepted_principal_forms()
        .contains(&payload.caller_principal_form)
    {
        return Err(IpcCompositionRefusal::UnacceptedCallerPrincipalForm {
            principal_form: payload.caller_principal_form,
        });
    }
    let inbound_tier = payload.inbound_frame_form.authority_tier();
    let caller_max_tier = payload.caller_principal_form.max_authority_tier();
    let auth_mechanism = payload.caller_principal_form.auth_mechanism();
    if !caller_max_tier.satisfies_required_tier(inbound_tier)
        || !auth_mechanism.admits_authority_tier(inbound_tier)
    {
        return Err(IpcCompositionRefusal::InboundTierExceedsCallerPrincipal {
            inbound_tier,
            caller_max_tier,
            auth_mechanism,
        });
    }
    let plan_max_tier = params.plan_params.max_caller_authority_tier();
    if !plan_max_tier.satisfies_required_tier(inbound_tier) {
        return Err(IpcCompositionRefusal::InboundTierExceedsPlanCeiling {
            inbound_tier,
            plan_max_tier,
        });
    }
    let requires_idempotency_key = payload.inbound_frame_form.requires_idempotency_key();
    let requires_local_presence =
        inbound_tier == IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence;
    let admitted_operations: BTreeSet<IpcOperationIdentifier> = params
        .plan_params
        .allowed_operations()
        .iter()
        .copied()
        .filter(|op| {
            inbound_tier.satisfies_required_tier(op.required_authority_tier())
                && op.is_mutating() == requires_idempotency_key
                && op.requires_local_presence() == requires_local_presence
        })
        .collect();
    if admitted_operations.is_empty() {
        return Err(IpcCompositionRefusal::NoPlanOperationMatchesInboundForm {
            authority_tier: inbound_tier,
            requires_idempotency_key,
        });
    }
    Ok(admitted_operations)
}

pub(super) fn check_presence_slots(
    params: &IpcAcceptanceParams,
    payload: &IpcAcceptancePayload,
) -> Result<Option<AcceptedPresenceForms>, IpcCompositionRefusal> {
    let inbound_tier = payload.inbound_frame_form.authority_tier();
    match inbound_tier {
        IpcCallerAuthorityTier::AnyLocalCaller | IpcCallerAuthorityTier::ControlPrincipal => {
            if payload.presence_nonce_form.is_some() {
                return Err(IpcCompositionRefusal::UnexpectedPresenceSlotForTier {
                    slot: IpcSlotIdentifier::PresenceNonce,
                    authority_tier: inbound_tier,
                });
            }
            if payload.presence_receipt_form.is_some() {
                return Err(IpcCompositionRefusal::UnexpectedPresenceSlotForTier {
                    slot: IpcSlotIdentifier::PresenceReceipt,
                    authority_tier: inbound_tier,
                });
            }
            Ok(None)
        }
        IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence => {
            let Some(nonce_form) = payload.presence_nonce_form else {
                return Err(IpcCompositionRefusal::MissingPresenceSlotForEscalation {
                    missing_slot: IpcSlotIdentifier::PresenceNonce,
                });
            };
            let Some(receipt_form) = payload.presence_receipt_form else {
                return Err(IpcCompositionRefusal::MissingPresenceSlotForEscalation {
                    missing_slot: IpcSlotIdentifier::PresenceReceipt,
                });
            };
            if !params
                .declaration
                .accepted_presence_nonce_forms()
                .contains(&nonce_form)
            {
                return Err(IpcCompositionRefusal::UnacceptedPresenceNonceForm { nonce_form });
            }
            if !params
                .declaration
                .accepted_presence_receipt_forms()
                .contains(&receipt_form)
            {
                return Err(IpcCompositionRefusal::UnacceptedPresenceReceiptForm { receipt_form });
            }
            let IpcPresenceNonceFormDescriptor::DaemonIssuedPendingNonce {
                max_ttl_millis,
                principal_form: nonce_principal_form,
                allowed_surface,
                ..
            } = nonce_form;
            let receipt_surface = receipt_form.confirmation_surface();
            if allowed_surface != receipt_surface {
                return Err(IpcCompositionRefusal::PresenceSurfaceDisagreement {
                    nonce_surface: allowed_surface,
                    receipt_surface,
                });
            }
            if !params
                .plan_params
                .required_presence_surfaces()
                .contains(&allowed_surface)
            {
                return Err(IpcCompositionRefusal::UnadmittedPresenceSurface {
                    surface: allowed_surface,
                });
            }
            if let Some(plan_ttl_millis) = params.plan_params.presence_ttl_millis()
                && max_ttl_millis > plan_ttl_millis
            {
                return Err(IpcCompositionRefusal::PresenceNonceTtlExceedsPlanLimit {
                    nonce_max_ttl_millis: max_ttl_millis,
                    plan_ttl_millis,
                });
            }
            if let Some(caller_principal_id_form) = payload.caller_principal_form.principal_form() {
                if nonce_principal_form != caller_principal_id_form {
                    return Err(IpcCompositionRefusal::PrincipalFormMismatch {
                        slot: IpcSlotIdentifier::PresenceNonce,
                        expected_principal_form: caller_principal_id_form,
                        actual_principal_form: nonce_principal_form,
                    });
                }
                let receipt_principal_form = receipt_form.principal_form();
                if receipt_principal_form != caller_principal_id_form {
                    return Err(IpcCompositionRefusal::PrincipalFormMismatch {
                        slot: IpcSlotIdentifier::PresenceReceipt,
                        expected_principal_form: caller_principal_id_form,
                        actual_principal_form: receipt_principal_form,
                    });
                }
            }
            Ok(Some(AcceptedPresenceForms {
                nonce_form,
                receipt_form,
                surface: allowed_surface,
            }))
        }
    }
}

const fn is_inheritance_rule_compatible(
    rule: IpcSlotInheritanceRule,
    has_presence_nonce: bool,
    has_presence_receipt: bool,
) -> bool {
    match rule.output_slot {
        IpcSlotIdentifier::InboundFrame
        | IpcSlotIdentifier::CallerPrincipal
        | IpcSlotIdentifier::PresenceNonce => false,
        IpcSlotIdentifier::OutboundFrame => match rule.inherited_property {
            IpcInheritedPropertyKind::FrameSizeBound => match rule.source_slot {
                IpcSlotIdentifier::InboundFrame => true,
                IpcSlotIdentifier::CallerPrincipal
                | IpcSlotIdentifier::PresenceNonce
                | IpcSlotIdentifier::PresenceReceipt
                | IpcSlotIdentifier::OutboundFrame => false,
            },
            IpcInheritedPropertyKind::CallerAuthorityTier => match rule.source_slot {
                IpcSlotIdentifier::InboundFrame | IpcSlotIdentifier::CallerPrincipal => true,
                IpcSlotIdentifier::PresenceNonce
                | IpcSlotIdentifier::PresenceReceipt
                | IpcSlotIdentifier::OutboundFrame => false,
            },
            IpcInheritedPropertyKind::PrincipalIdentityForm
            | IpcInheritedPropertyKind::PresenceConfirmationSurface => false,
            IpcInheritedPropertyKind::CorrelationIdentity => match rule.source_slot {
                IpcSlotIdentifier::InboundFrame => true,
                IpcSlotIdentifier::PresenceNonce => has_presence_nonce,
                IpcSlotIdentifier::PresenceReceipt => has_presence_receipt,
                IpcSlotIdentifier::CallerPrincipal | IpcSlotIdentifier::OutboundFrame => false,
            },
        },
        IpcSlotIdentifier::PresenceReceipt => match rule.inherited_property {
            IpcInheritedPropertyKind::FrameSizeBound
            | IpcInheritedPropertyKind::CallerAuthorityTier => false,
            IpcInheritedPropertyKind::PrincipalIdentityForm => match rule.source_slot {
                IpcSlotIdentifier::CallerPrincipal | IpcSlotIdentifier::PresenceNonce => true,
                IpcSlotIdentifier::InboundFrame
                | IpcSlotIdentifier::PresenceReceipt
                | IpcSlotIdentifier::OutboundFrame => false,
            },
            IpcInheritedPropertyKind::PresenceConfirmationSurface => match rule.source_slot {
                IpcSlotIdentifier::PresenceNonce => true,
                IpcSlotIdentifier::InboundFrame
                | IpcSlotIdentifier::CallerPrincipal
                | IpcSlotIdentifier::PresenceReceipt
                | IpcSlotIdentifier::OutboundFrame => false,
            },
            IpcInheritedPropertyKind::CorrelationIdentity => match rule.source_slot {
                IpcSlotIdentifier::InboundFrame | IpcSlotIdentifier::PresenceNonce => true,
                IpcSlotIdentifier::CallerPrincipal
                | IpcSlotIdentifier::PresenceReceipt
                | IpcSlotIdentifier::OutboundFrame => false,
            },
        },
    }
}

pub(super) fn check_inheritance_rules(
    params: &IpcAcceptanceParams,
    payload: &IpcAcceptancePayload,
) -> Result<(), IpcCompositionRefusal> {
    let has_presence_nonce = payload.presence_nonce_form.is_some();
    let has_presence_receipt = payload.presence_receipt_form.is_some();
    for &rule in params.declaration.output_inheritance_rules() {
        if !is_inheritance_rule_compatible(rule, has_presence_nonce, has_presence_receipt) {
            return Err(IpcCompositionRefusal::IncompatibleSlotInheritanceRule { rule });
        }
    }
    Ok(())
}

const fn frame_bound_within_ceiling(
    candidate: IpcFrameBoundFormDescriptor,
    ceiling: IpcFrameBoundFormDescriptor,
) -> bool {
    let IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
        max_inbound_frame_bytes: cand_in,
        max_outbound_frame_bytes: cand_out,
        max_inbound_queue_depth: cand_q,
    } = candidate;
    let IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
        max_inbound_frame_bytes: ceil_in,
        max_outbound_frame_bytes: ceil_out,
        max_inbound_queue_depth: ceil_q,
    } = ceiling;
    cand_in <= ceil_in && cand_out <= ceil_out && cand_q <= ceil_q
}

pub(super) fn resolve_outbound_frame_form(
    params: &IpcAcceptanceParams,
    payload: &IpcAcceptancePayload,
) -> Result<IpcFrameEnvelopeFormDescriptor, IpcCompositionRefusal> {
    let inbound_tier = payload.inbound_frame_form.authority_tier();
    let requires_idempotency_key = payload.inbound_frame_form.requires_idempotency_key();
    let matching: Vec<IpcFrameEnvelopeFormDescriptor> = params
        .declaration
        .emitted_outbound_frame_forms()
        .iter()
        .copied()
        .filter(|candidate| {
            candidate.direction() == IpcFrameDirection::Outbound
                && candidate.authority_tier() == inbound_tier
                && candidate.requires_idempotency_key() == requires_idempotency_key
        })
        .collect();
    let Some(&first_matching) = matching.first() else {
        return Err(IpcCompositionRefusal::NoMatchingOutboundFrameForm {
            authority_tier: inbound_tier,
            requires_idempotency_key,
        });
    };

    let plan_bound = params.plan_params.frame_bound();
    let mut candidates: Vec<IpcFrameEnvelopeFormDescriptor> = matching
        .into_iter()
        .filter(|candidate| frame_bound_within_ceiling(candidate.frame_bound(), plan_bound))
        .collect();
    if candidates.is_empty() {
        return Err(IpcCompositionRefusal::OutboundFrameExceedsDeclaredCeiling {
            candidate_frame_bound: first_matching.frame_bound(),
            ceiling_frame_bound: plan_bound,
        });
    }

    for &rule in params.declaration.output_inheritance_rules() {
        if rule.output_slot != IpcSlotIdentifier::OutboundFrame {
            continue;
        }
        match (rule.inherited_property, rule.source_slot) {
            (IpcInheritedPropertyKind::FrameSizeBound, IpcSlotIdentifier::InboundFrame) => {
                candidates.retain(|candidate| {
                    candidate.frame_bound() == payload.inbound_frame_form.frame_bound()
                });
            }
            (IpcInheritedPropertyKind::CallerAuthorityTier, IpcSlotIdentifier::InboundFrame) => {
                candidates.retain(|candidate| candidate.authority_tier() == inbound_tier);
            }
            (IpcInheritedPropertyKind::CallerAuthorityTier, IpcSlotIdentifier::CallerPrincipal) => {
                let caller_max = payload.caller_principal_form.max_authority_tier();
                candidates.retain(|candidate| {
                    caller_max.satisfies_required_tier(candidate.authority_tier())
                });
            }
            (
                IpcInheritedPropertyKind::CorrelationIdentity,
                IpcSlotIdentifier::InboundFrame
                | IpcSlotIdentifier::PresenceNonce
                | IpcSlotIdentifier::PresenceReceipt,
            ) => {}
            (
                IpcInheritedPropertyKind::FrameSizeBound,
                IpcSlotIdentifier::CallerPrincipal
                | IpcSlotIdentifier::PresenceNonce
                | IpcSlotIdentifier::PresenceReceipt
                | IpcSlotIdentifier::OutboundFrame,
            )
            | (
                IpcInheritedPropertyKind::CallerAuthorityTier,
                IpcSlotIdentifier::PresenceNonce
                | IpcSlotIdentifier::PresenceReceipt
                | IpcSlotIdentifier::OutboundFrame,
            )
            | (
                IpcInheritedPropertyKind::PrincipalIdentityForm
                | IpcInheritedPropertyKind::PresenceConfirmationSurface,
                IpcSlotIdentifier::InboundFrame
                | IpcSlotIdentifier::CallerPrincipal
                | IpcSlotIdentifier::PresenceNonce
                | IpcSlotIdentifier::PresenceReceipt
                | IpcSlotIdentifier::OutboundFrame,
            )
            | (
                IpcInheritedPropertyKind::CorrelationIdentity,
                IpcSlotIdentifier::CallerPrincipal | IpcSlotIdentifier::OutboundFrame,
            ) => {
                return Err(IpcCompositionRefusal::IncompatibleSlotInheritanceRule { rule });
            }
        }
        if candidates.is_empty() {
            return Err(IpcCompositionRefusal::UnsatisfiedSlotInheritanceRule { rule });
        }
    }

    match candidates.as_slice() {
        [unique] => Ok(*unique),
        [] => Err(IpcCompositionRefusal::NoMatchingOutboundFrameForm {
            authority_tier: inbound_tier,
            requires_idempotency_key,
        }),
        [_, _, ..] => Err(IpcCompositionRefusal::AmbiguousOutboundFrameForm {
            candidate_count: candidates.len(),
        }),
    }
}
