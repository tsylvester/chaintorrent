//! Synchronous read-only execution helpers for `read_service_declaration`, `current_settlement_reference`, and `inspect_reference_tier` on [`super::ChainPortSubstitute`].

use std::num::NonZeroU8;

use protocol_products::compatibility_suite::{
    ReleaseCompatibilitySetFormDescriptor, ReleaseCompatibilitySetReceiptParams,
};
use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::key_commitment::TlsProfileDescriptorReceiptParams;

use crate::declaration::{ChainInputSlot, ChainOperation, MIN_QUORUM_ENDPOINT_COUNT};
use crate::error::{
    BaseAdmittedReleaseForm, ChainError, ChainPreEffectDisposition, ChainQuorumFailureKind,
    ChainQuorumRefusal, ChainValidErrorParams, ChainValidFailureEnvelope, OpaqueChainMemberSource,
    ServiceDeclarationFailureKind, ServiceDeclarationRefusal, ValidChainQuorumRefusal,
    ValidChainQuorumRefusalParams, ValidQuorumReorg, ValidServiceDeclarationFailure,
    ValidServiceDeclarationRefusalParams, ValidUnreachableEndpointsParams,
    VerifiedQuorumReadinessDeficit, VerifiedUnreachableEndpoints,
    ZeroAgreeingQuorumReadinessParams,
};
use crate::ledger_views::{
    ChainIdentifier, ReferenceTierInspectionView, ReferenceTierInspectionViewConstructorParams,
    SettlementReference,
};
use crate::port::{
    CurrentSettlementReferenceOutput, CurrentSettlementReferenceParams,
    CurrentSettlementReferencePayload, InspectReferenceTierOutput, InspectReferenceTierParams,
    InspectReferenceTierPayload, ReadServiceDeclarationOutput, ReadServiceDeclarationParams,
    ReadServiceDeclarationPayload,
};

use super::controls::lock_state;
use super::interface::{ChainSubstituteMemberError, InternalPortResult, InternalPreFoldResult};
use super::interface_state::{
    ChainPortSubstitute, ChainPortSubstituteMutableState, ChainSubstituteActivePosture,
};
use super::port_impl::{
    check_post_admission_gates, emit_substitute_error_event, emit_substitute_event,
    member_error_chain, receipt_form_chain_err,
};
use super::port_impl_extended::check_reference_for_stage;

fn select_head_satisfying_tier(
    guard: &ChainPortSubstituteMutableState,
    target_tier: SettlementTierIdentifier,
) -> Option<SettlementReference> {
    match &guard.active_posture {
        ChainSubstituteActivePosture::LaggingBehindHead { lagging_head, .. } => {
            return lagging_head
                .satisfies_minimum_tier(target_tier)
                .then_some(*lagging_head);
        }
        ChainSubstituteActivePosture::StalledHeadReference { stalled_head, .. } => {
            return stalled_head
                .satisfies_minimum_tier(target_tier)
                .then_some(*stalled_head);
        }
        ChainSubstituteActivePosture::HealthyCanonical
        | ChainSubstituteActivePosture::PreFoldFault { .. }
        | ChainSubstituteActivePosture::TransportUnavailable
        | ChainSubstituteActivePosture::DivergentOverlay(_)
        | ChainSubstituteActivePosture::QuorumFault { .. } => {}
    }
    if let Some(&exact) = guard.tier_timeline.tier_heads.get(&target_tier) {
        return Some(exact);
    }
    let ascending = [
        SettlementTierIdentifier::Included,
        SettlementTierIdentifier::Soft,
        SettlementTierIdentifier::Hard,
        SettlementTierIdentifier::Settled,
    ];
    for tier in ascending {
        if tier.satisfies_minimum(target_tier)
            && let Some(&head) = guard.tier_timeline.tier_heads.get(&tier)
        {
            return Some(head);
        }
    }
    None
}

pub(super) fn exec_read_service_declaration(
    sub: &ChainPortSubstitute,
    params: ReadServiceDeclarationParams,
    payload: ReadServiceDeclarationPayload,
) -> InternalPreFoldResult<ReadServiceDeclarationOutput> {
    let guard = lock_state(sub);
    let chain = guard.member_declaration.identifier();
    match &guard.active_posture {
        ChainSubstituteActivePosture::PreFoldFault {
            failure,
            attach_member_source,
        } => {
            let member_source: Option<OpaqueChainMemberSource> = if *attach_member_source {
                Some(Box::new(
                    ChainSubstituteMemberError::PreFoldTransportTimeout { chain },
                ))
            } else {
                None
            };
            let refusal =
                ServiceDeclarationRefusal::from_valid(ValidServiceDeclarationRefusalParams {
                    failure: failure.clone(),
                    member_source,
                });
            emit_substitute_error_event(
                chain,
                ChainOperation::ReadServiceDeclaration,
                "service_declaration_refusal",
                refusal.failure_kind().name(),
            );
            return Err(Box::new(refusal));
        }
        ChainSubstituteActivePosture::TransportUnavailable => {
            emit_substitute_error_event(
                chain,
                ChainOperation::ReadServiceDeclaration,
                "service_declaration_refusal",
                ServiceDeclarationFailureKind::EndpointUnreachable.name(),
            );
            let counts =
                VerifiedUnreachableEndpoints::from_valid(ValidUnreachableEndpointsParams {
                    configured_endpoint_count: NonZeroU8::MIN.saturating_add(2_u8),
                });
            return Err(Box::new(ServiceDeclarationRefusal::from_valid(
                ValidServiceDeclarationRefusalParams {
                    failure: ValidServiceDeclarationFailure::EndpointUnreachable {
                        chain_identifier: chain,
                        counts,
                    },
                    member_source: Some(Box::new(
                        ChainSubstituteMemberError::PreFoldTransportTimeout { chain },
                    )),
                },
            )));
        }
        ChainSubstituteActivePosture::HealthyCanonical
        | ChainSubstituteActivePosture::LaggingBehindHead { .. }
        | ChainSubstituteActivePosture::StalledHeadReference { .. }
        | ChainSubstituteActivePosture::DivergentOverlay(_)
        | ChainSubstituteActivePosture::QuorumFault { .. } => {}
    }

    let caps = guard.member_declaration.service_capabilities();
    if params.expected_chain != chain || payload.expected_caip2_chain_id != *caps.caip2_chain_id() {
        emit_substitute_error_event(
            chain,
            ChainOperation::ReadServiceDeclaration,
            "service_declaration_refusal",
            ServiceDeclarationFailureKind::ChainIdMismatch.name(),
        );
        return Err(Box::new(ServiceDeclarationRefusal::from_valid(
            ValidServiceDeclarationRefusalParams {
                failure: ValidServiceDeclarationFailure::ChainIdMismatch {
                    expected_chain: params.expected_chain,
                    observed_chain_id: Some(caps.caip2_chain_id().chain_id()),
                },
                member_source: None,
            },
        )));
    }
    if params.expected_tls_profile_form != caps.tls_profile_form()
        || payload.active_tls_profile.as_ref().is_some_and(|tls| {
            tls.decode_receipt(TlsProfileDescriptorReceiptParams {
                accepted_form: caps.tls_profile_form(),
            })
            .is_err()
        })
    {
        emit_substitute_error_event(
            chain,
            ChainOperation::ReadServiceDeclaration,
            "service_declaration_refusal",
            ServiceDeclarationFailureKind::TlsProfileRejected.name(),
        );
        return Err(Box::new(ServiceDeclarationRefusal::from_valid(
            ValidServiceDeclarationRefusalParams {
                failure: ValidServiceDeclarationFailure::TlsProfileRejected {
                    chain_identifier: chain,
                    expected_profile_form: params.expected_tls_profile_form,
                },
                member_source: None,
            },
        )));
    }
    let release_policy_ok = match chain {
        ChainIdentifier::Base => {
            params.release_compatibility_form == ReleaseCompatibilitySetFormDescriptor::DualStage
        }
        ChainIdentifier::ChainPq => true,
    };
    let release_decode_ok = payload
        .release_compatibility_set
        .as_ref()
        .is_none_or(|set| {
            set.decode_receipt(ReleaseCompatibilitySetReceiptParams {
                accepted_form: params.release_compatibility_form,
            })
            .is_ok()
        });
    if !guard
        .member_declaration
        .access_scope()
        .contains_subscope(&params.required_access_scope)
        || !release_policy_ok
        || !release_decode_ok
    {
        emit_substitute_error_event(
            chain,
            ChainOperation::ReadServiceDeclaration,
            "service_declaration_refusal",
            ServiceDeclarationFailureKind::CapabilityPolicyViolation.name(),
        );
        let failure = match chain {
            ChainIdentifier::Base => ValidServiceDeclarationFailure::BaseCapabilityPolicy {
                release_form: Some(BaseAdmittedReleaseForm::DualStage),
                hash_card_form: None,
                declaration_error: None,
            },
            ChainIdentifier::ChainPq => ValidServiceDeclarationFailure::ChainPqCapabilityPolicy {
                release_form: Some(params.release_compatibility_form),
                hash_card_form: None,
                declaration_error: None,
            },
        };
        return Err(Box::new(ServiceDeclarationRefusal::from_valid(
            ValidServiceDeclarationRefusalParams {
                failure,
                member_source: None,
            },
        )));
    }

    let Some(observed_head_reference) =
        select_head_satisfying_tier(&guard, params.target_minimum_tier)
    else {
        emit_substitute_error_event(
            chain,
            ChainOperation::ReadServiceDeclaration,
            "service_declaration_refusal",
            ServiceDeclarationFailureKind::QuorumReadinessInsufficient.name(),
        );
        let deficit =
            VerifiedQuorumReadinessDeficit::from_valid(ZeroAgreeingQuorumReadinessParams {
                configured_endpoint_count: MIN_QUORUM_ENDPOINT_COUNT,
            });
        return Err(Box::new(ServiceDeclarationRefusal::from_valid(
            ValidServiceDeclarationRefusalParams {
                failure: ValidServiceDeclarationFailure::QuorumReadinessInsufficient {
                    chain_identifier: chain,
                    deficit,
                },
                member_source: None,
            },
        )));
    };

    emit_substitute_event(chain, ChainOperation::ReadServiceDeclaration, "ok");
    Ok(ReadServiceDeclarationOutput {
        member_declaration: guard.member_declaration.clone(),
        observed_head_reference,
    })
}

pub(super) fn exec_current_settlement_reference(
    guard: &ChainPortSubstituteMutableState,
    params: CurrentSettlementReferenceParams,
    payload: CurrentSettlementReferencePayload,
) -> InternalPortResult<CurrentSettlementReferenceOutput> {
    let op = ChainOperation::CurrentSettlementReference;
    let chain = guard.member_declaration.identifier();
    let slot = ChainInputSlot::TargetSettlementTier;
    check_post_admission_gates(
        guard,
        op,
        &params.plan_params,
        slot,
        payload.observation_context,
    )?;
    if !params
        .target_tier
        .satisfies_minimum(params.plan_params.minimum_settlement_tier())
        || SettlementTierIdentifier::validate_for_deployment_pricing(
            params.target_tier,
            params.plan_params.is_priced_deployment(),
        )
        .is_err()
    {
        return Err(receipt_form_chain_err(
            chain,
            op,
            slot,
            payload.observation_context,
        ));
    }
    if let Some(reference) = select_head_satisfying_tier(guard, params.target_tier) {
        emit_substitute_event(chain, op, "ok");
        Ok(CurrentSettlementReferenceOutput { reference })
    } else {
        let highest = guard
            .tier_timeline
            .highest_canonical_head()
            .map_or(SettlementTierIdentifier::Included, |r| r.settlement_tier());
        Err(member_error_chain(
            ChainPreEffectDisposition::ValueRefusal,
            chain,
            op,
            ChainSubstituteMemberError::TargetTierNotYetReached {
                chain,
                requested_tier: params.target_tier,
                highest_available_tier: highest,
            },
            payload.observation_context,
        ))
    }
}

pub(super) fn exec_inspect_reference_tier(
    guard: &ChainPortSubstituteMutableState,
    params: InspectReferenceTierParams,
    payload: InspectReferenceTierPayload,
) -> InternalPortResult<InspectReferenceTierOutput> {
    let op = ChainOperation::InspectReferenceTier;
    let chain = guard.member_declaration.identifier();
    let slot = ChainInputSlot::ReferenceCheckpoint;
    check_post_admission_gates(
        guard,
        op,
        &params.plan_params,
        slot,
        payload.observation_context,
    )?;
    if !check_reference_for_stage(guard, &payload.checkpoint, &params.plan_params)
        || payload
            .checkpoint
            .age_seconds_at(payload.observed_now_unix_seconds)
            .is_err()
    {
        return Err(receipt_form_chain_err(
            chain,
            op,
            slot,
            payload.observation_context,
        ));
    }
    if let Some(reorg) = guard
        .tier_timeline
        .superseded_reorgs
        .iter()
        .find(|r| r.superseded_reference() == &payload.checkpoint)
    {
        if let Some(&replacement) = reorg.replacement_reference() {
            let base = reorg.superseded_inspection();
            let updated = ReferenceTierInspectionView::try_new(
                ReferenceTierInspectionViewConstructorParams {
                    is_priced: params.plan_params.is_priced_deployment(),
                    declared_minimum_tier: base.declared_minimum_tier(),
                    stricter_local_tier_floor: base.stricter_local_tier_floor(),
                    read_reference: payload.checkpoint,
                    hard_destruction_reference: base.hard_destruction_reference().copied(),
                    tau_soft_seconds: base.tau_soft_seconds(),
                    observed_at_unix_seconds: payload.observed_now_unix_seconds,
                },
            )
            .map_err(|_| receipt_form_chain_err(chain, op, slot, payload.observation_context))?;
            emit_substitute_event(chain, op, "ok_reorg_replaced");
            return Ok(InspectReferenceTierOutput {
                inspection: updated,
                replacement_reference: Some(replacement),
            });
        }
        let quorum = ChainQuorumRefusal::from_valid(ValidChainQuorumRefusalParams {
            refusal: ValidChainQuorumRefusal::SupersededByReorg {
                operation: op,
                reorg: ValidQuorumReorg::Unreplaced {
                    superseded_reference: payload.checkpoint,
                },
            },
        });
        emit_substitute_error_event(
            chain,
            op,
            ChainPreEffectDisposition::ValueRefusal.name(),
            ChainQuorumFailureKind::ReferenceSupersededByReorg.name(),
        );
        return Err(Box::new(ChainError::from_valid(ChainValidErrorParams {
            envelope: ChainValidFailureEnvelope::QuorumRefusal {
                disposition: ChainPreEffectDisposition::ValueRefusal,
                quorum,
                recovered_input: None,
            },
            observation_context: Some(payload.observation_context),
        })));
    }
    let found_insp = match &guard.active_posture {
        ChainSubstituteActivePosture::LaggingBehindHead {
            lagging_head,
            canonical_inspection,
        } if lagging_head == &payload.checkpoint => Some(canonical_inspection),
        ChainSubstituteActivePosture::StalledHeadReference {
            stalled_head,
            canonical_inspection,
        } if stalled_head == &payload.checkpoint => Some(canonical_inspection),
        ChainSubstituteActivePosture::HealthyCanonical
        | ChainSubstituteActivePosture::PreFoldFault { .. }
        | ChainSubstituteActivePosture::TransportUnavailable
        | ChainSubstituteActivePosture::LaggingBehindHead { .. }
        | ChainSubstituteActivePosture::StalledHeadReference { .. }
        | ChainSubstituteActivePosture::DivergentOverlay(_)
        | ChainSubstituteActivePosture::QuorumFault { .. } => guard
            .tier_timeline
            .canonical_inspections
            .iter()
            .find(|c| c.read_reference() == &payload.checkpoint),
    };
    let Some(base) = found_insp else {
        return Err(member_error_chain(
            ChainPreEffectDisposition::ValueRefusal,
            chain,
            op,
            ChainSubstituteMemberError::UnseededLedgerResource {
                chain,
                operation: op,
            },
            payload.observation_context,
        ));
    };
    let hard_ref = base.hard_destruction_reference().copied().or_else(|| {
        guard.entitlement_lifecycles.iter().find_map(|rec| {
            if rec.observed_at_reference == payload.checkpoint {
                rec.hard_destruction_reference
            } else {
                None
            }
        })
    });
    let inspection =
        ReferenceTierInspectionView::try_new(ReferenceTierInspectionViewConstructorParams {
            is_priced: params.plan_params.is_priced_deployment(),
            declared_minimum_tier: base.declared_minimum_tier(),
            stricter_local_tier_floor: base.stricter_local_tier_floor(),
            read_reference: payload.checkpoint,
            hard_destruction_reference: hard_ref,
            tau_soft_seconds: base.tau_soft_seconds(),
            observed_at_unix_seconds: payload.observed_now_unix_seconds,
        })
        .map_err(|_| receipt_form_chain_err(chain, op, slot, payload.observation_context))?;
    emit_substitute_event(chain, op, "ok");
    Ok(InspectReferenceTierOutput {
        inspection,
        replacement_reference: None,
    })
}
