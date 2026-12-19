//! Exhaustive [`DiscoveryCompositionRefusal`] mapping, immediate-abort attribution, and per-source batch validation for [`super::aggregate_discovery`].

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use protocol_products::swarm_locators::{CandidatePeerForm, CandidatePeerProduct};

use crate::acceptance::{
    AcceptDiscoveryDeps, AcceptDiscoveryParams, AcceptDiscoveryPayload,
    DiscoveryAcceptanceDeclarations, DiscoveryAcceptanceMode, DiscoveryCompositionRefusal,
    DiscoveryMemberBatchReceiptDescriptors, accept_discovery,
};
use crate::admit_peers::{AdmitPeersDeps, AdmitPeersParams, AdmitPeersPayload, admit_peers};
use crate::declaration::{
    DiscoveryDeclarationError, DiscoveryIdentifier, DiscoveryInnerServiceExpectation,
    DiscoveryInputSlot, DiscoveryLocatorQueryForm, DiscoveryMemberCandidateBatch,
    DiscoveryOutputSlot,
};
use crate::error::{
    DiscoveryDisposition, DiscoveryError, DiscoveryErrorCauseKind,
    DiscoveryReceiptSlotFormMismatch, DiscoveryRefusalDetail, DiscoveryRefusalDetailErrorParams,
};

use super::interface::{InternalBatchReceiptReturn, MemberBatchValidationContext};

/// Maps all twenty-six closed [`DiscoveryCompositionRefusal`] variants exhaustively into a [`DiscoveryDisposition::ValueRefusal`] [`DiscoveryError`].
pub(super) fn map_composition_refusal_to_error(
    refusal: DiscoveryCompositionRefusal,
    query_form: DiscoveryLocatorQueryForm,
    idempotency_key: StageIdempotencyKey,
    member_override: Option<DiscoveryIdentifier>,
) -> DiscoveryError {
    let (default_member, detail) = match refusal {
        DiscoveryCompositionRefusal::UnconfiguredMemberDeclaration { member }
        | DiscoveryCompositionRefusal::MissingConfiguredMemberDeclaration { member } => (
            Some(member),
            DiscoveryRefusalDetail::UnselectedIdentifier { identifier: member },
        ),
        DiscoveryCompositionRefusal::DeclarationKeyIdentifierMismatch {
            map_key,
            declared_identifier,
        } => (
            Some(map_key),
            DiscoveryRefusalDetail::UnselectedIdentifier {
                identifier: declared_identifier,
            },
        ),
        DiscoveryCompositionRefusal::UnexpectedSeederMapChainServiceWithoutSeederMapSource => (
            None,
            DiscoveryRefusalDetail::UnselectedIdentifier {
                identifier: DiscoveryIdentifier::SeederMap,
            },
        ),
        DiscoveryCompositionRefusal::RootOnlyLocatorInChainServiceForms { offending_form } => (
            Some(DiscoveryIdentifier::SeederMap),
            DiscoveryRefusalDetail::Declaration(
                DiscoveryDeclarationError::RootOnlyLocatorInChainDeploymentExpectation {
                    offending_form,
                },
            ),
        ),
        DiscoveryCompositionRefusal::MissingSeederMapChainServiceForms
        | DiscoveryCompositionRefusal::EmptyChainServiceSettlementTiers
        | DiscoveryCompositionRefusal::EmptyChainServiceLocatorForms
        | DiscoveryCompositionRefusal::SeederMapSettlementTierBelowMemberMinimum { .. }
        | DiscoveryCompositionRefusal::SeederMapSettlementTierUnsupportedByChainService {
            ..
        }
        | DiscoveryCompositionRefusal::SeederMapChainLocatorFormUnaccepted { .. } => (
            Some(DiscoveryIdentifier::SeederMap),
            DiscoveryRefusalDetail::ReceiptFormRefusal {
                mismatch: DiscoveryReceiptSlotFormMismatch::InputLocatorQuery {
                    slot: DiscoveryInputSlot::LocatorQuery,
                    received_form: query_form,
                },
            },
        ),
        DiscoveryCompositionRefusal::SeederMapRequiresDeploymentScopedQuery {
            query_form: rejected_query_form,
        }
        | DiscoveryCompositionRefusal::SeederMapExpectationIncompatibleWithQuery {
            query_form: rejected_query_form,
        }
        | DiscoveryCompositionRefusal::SeederMapChainServiceLacksMatchingQueryLocatorForm {
            query_form: rejected_query_form,
        } => (
            Some(DiscoveryIdentifier::SeederMap),
            DiscoveryRefusalDetail::ReceiptFormRefusal {
                mismatch: DiscoveryReceiptSlotFormMismatch::InputLocatorQuery {
                    slot: DiscoveryInputSlot::LocatorQuery,
                    received_form: rejected_query_form,
                },
            },
        ),
        DiscoveryCompositionRefusal::UnsupportedMemberOutputCodec { member, .. } => (
            Some(member),
            DiscoveryRefusalDetail::ReceiptFormRefusal {
                mismatch: DiscoveryReceiptSlotFormMismatch::InputLocatorQuery {
                    slot: DiscoveryInputSlot::LocatorQuery,
                    received_form: query_form,
                },
            },
        ),
        DiscoveryCompositionRefusal::UnacceptedLocatorQueryForm {
            member,
            slot,
            rejected_form,
        } => (
            Some(member),
            DiscoveryRefusalDetail::ReceiptFormRefusal {
                mismatch: DiscoveryReceiptSlotFormMismatch::InputLocatorQuery {
                    slot,
                    received_form: rejected_form,
                },
            },
        ),
        DiscoveryCompositionRefusal::InvalidReceiptIdempotencyScope { .. } => (
            None,
            DiscoveryRefusalDetail::ReceiptFormRefusal {
                mismatch: DiscoveryReceiptSlotFormMismatch::InputLocatorQuery {
                    slot: DiscoveryInputSlot::LocatorQuery,
                    received_form: query_form,
                },
            },
        ),
        DiscoveryCompositionRefusal::ReceiptQueryFormMismatch {
            received_query_form,
            ..
        } => (
            None,
            DiscoveryRefusalDetail::ReceiptFormRefusal {
                mismatch: DiscoveryReceiptSlotFormMismatch::InputLocatorQuery {
                    slot: DiscoveryInputSlot::LocatorQuery,
                    received_form: received_query_form,
                },
            },
        ),
        DiscoveryCompositionRefusal::UnsupportedResumeByKeyOnReadOnlyFamily { effect_posture } => (
            None,
            DiscoveryRefusalDetail::UnsupportedResumeEnvelope {
                idempotency_key,
                effect_posture,
            },
        ),
        DiscoveryCompositionRefusal::ReceiptLocatorCountOutOfBounds {
            actual_count,
            max_count,
            ..
        } => {
            let declaration_err = if actual_count == 0 {
                DiscoveryDeclarationError::EmptyQueryLocators
            } else {
                DiscoveryDeclarationError::TooManyQueryLocators {
                    actual_count,
                    max_count,
                }
            };
            (None, DiscoveryRefusalDetail::Declaration(declaration_err))
        }
        DiscoveryCompositionRefusal::ReceiptPrimaryLocatorFormMismatch {
            expected_locator_form,
            actual_locator_form,
        } => (
            None,
            DiscoveryRefusalDetail::Declaration(
                DiscoveryDeclarationError::PrimaryQueryLocatorFormMismatch {
                    expected_form: expected_locator_form,
                    actual_form: actual_locator_form,
                },
            ),
        ),
        DiscoveryCompositionRefusal::ReceiptSecondaryLocatorScopeOrSchemeMismatch {
            expected_scope,
            expected_scheme_id,
            offending_locator_form,
        } => (
            None,
            DiscoveryRefusalDetail::Declaration(
                DiscoveryDeclarationError::SecondaryQueryLocatorScopeOrSchemeMismatch {
                    expected_scope,
                    expected_scheme_id,
                    actual_form: offending_locator_form,
                },
            ),
        ),
        DiscoveryCompositionRefusal::UnexpectedBatchSourceMember { received_member } => (
            Some(received_member),
            DiscoveryRefusalDetail::UnselectedIdentifier {
                identifier: received_member,
            },
        ),
        DiscoveryCompositionRefusal::MemberBatchOutputFormMismatch {
            member,
            expected_output_form,
            received_output_form,
        } => (
            Some(member),
            DiscoveryRefusalDetail::ReceiptFormRefusal {
                mismatch: DiscoveryReceiptSlotFormMismatch::MemberCandidateBatch {
                    slot: DiscoveryOutputSlot::CandidatePeerSet,
                    expected_form: expected_output_form,
                    received_form: received_output_form,
                },
            },
        ),
        DiscoveryCompositionRefusal::MemberBatchExceedsEffectiveLimit {
            member,
            actual_count,
            effective_limit,
        } => (
            Some(member),
            DiscoveryRefusalDetail::Declaration(
                DiscoveryDeclarationError::MemberBatchExceedsSourceLimit {
                    actual_count,
                    max_count: effective_limit,
                },
            ),
        ),
        DiscoveryCompositionRefusal::MemberBatchCandidateFormMismatch {
            member,
            expected_candidate_form,
            offending_candidate_form,
        } => (
            Some(member),
            DiscoveryRefusalDetail::Declaration(
                DiscoveryDeclarationError::MemberCandidateFormMismatch {
                    expected_form: expected_candidate_form,
                    actual_form: offending_candidate_form,
                },
            ),
        ),
    };
    DiscoveryError::from_refusal_detail(DiscoveryRefusalDetailErrorParams {
        disposition: DiscoveryDisposition::ValueRefusal,
        member: member_override.or(default_member),
        detail,
    })
}

/// Preserves `member_err` unchanged on `OpaqueMemberSource`, `ExhaustedNonAuthoritativeSources`, or attributed `FamilyRefusalDetail`, attributing `Some(invoked_member)` only when `member_err` is an unattributed `FamilyRefusalDetail`.
pub(super) fn attribute_abort_error(
    invoked_member: DiscoveryIdentifier,
    member_err: DiscoveryError,
) -> DiscoveryError {
    match member_err.cause_kind() {
        DiscoveryErrorCauseKind::OpaqueMemberSource
        | DiscoveryErrorCauseKind::ExhaustedNonAuthoritativeSources => member_err,
        DiscoveryErrorCauseKind::FamilyRefusalDetail => {
            if member_err.member().is_some() {
                return member_err;
            }
            let disposition = member_err.disposition();
            match member_err.refusal_detail().cloned() {
                Some(detail) => {
                    DiscoveryError::from_refusal_detail(DiscoveryRefusalDetailErrorParams {
                        disposition,
                        member: Some(invoked_member),
                        detail,
                    })
                }
                None => member_err,
            }
        }
    }
}

/// Validates one resolved member batch through pre-decode `MemberBatchReceipt` `accept_discovery` and per-source `admit_peers` prior to cross-source union (`SW-02`).
pub(super) fn validate_resolved_member_batch(
    ctx: &MemberBatchValidationContext<'_>,
    invoked_member: DiscoveryIdentifier,
    batch: &DiscoveryMemberCandidateBatch,
) -> InternalBatchReceiptReturn {
    let Some(member_declaration) = ctx.params.declarations.get(&invoked_member) else {
        return Err(DiscoveryError::from_refusal_detail(
            DiscoveryRefusalDetailErrorParams {
                disposition: DiscoveryDisposition::ValueRefusal,
                member: Some(invoked_member),
                detail: DiscoveryRefusalDetail::UnselectedIdentifier {
                    identifier: invoked_member,
                },
            },
        ));
    };
    let Some(&expected_output_form) = ctx.accepted_forms.member_output_forms.get(&invoked_member)
    else {
        return Err(DiscoveryError::from_refusal_detail(
            DiscoveryRefusalDetailErrorParams {
                disposition: DiscoveryDisposition::ValueRefusal,
                member: Some(invoked_member),
                detail: DiscoveryRefusalDetail::UnselectedIdentifier {
                    identifier: invoked_member,
                },
            },
        ));
    };
    let Some(&effective_limit) = ctx
        .accepted_forms
        .effective_member_candidate_limits
        .get(&invoked_member)
    else {
        return Err(DiscoveryError::from_refusal_detail(
            DiscoveryRefusalDetailErrorParams {
                disposition: DiscoveryDisposition::ValueRefusal,
                member: Some(invoked_member),
                detail: DiscoveryRefusalDetail::UnselectedIdentifier {
                    identifier: invoked_member,
                },
            },
        ));
    };

    let member_seeder_map_chain_service = match member_declaration.inner_service_expectation() {
        DiscoveryInnerServiceExpectation::None => None,
        DiscoveryInnerServiceExpectation::SeederMapChainLocators(_) => {
            ctx.params.seeder_map_chain_service.clone()
        }
    };
    let received_candidate_forms: Vec<CandidatePeerForm> = batch
        .candidates()
        .iter()
        .map(CandidatePeerProduct::form)
        .collect();

    if let Err(batch_refusal) = accept_discovery(
        &AcceptDiscoveryDeps,
        AcceptDiscoveryParams {
            declarations: DiscoveryAcceptanceDeclarations::SingleMember(member_declaration.clone()),
            stage_plan_params: ctx.params.stage_plan.clone(),
            seeder_map_chain_service: member_seeder_map_chain_service,
        },
        AcceptDiscoveryPayload {
            query_form: ctx.query.query_form(),
            mode: DiscoveryAcceptanceMode::MemberBatchReceipt(
                DiscoveryMemberBatchReceiptDescriptors {
                    member: batch.source(),
                    received_output_form: batch.output_form(),
                    received_candidate_forms,
                },
            ),
        },
    ) {
        if let DiscoveryCompositionRefusal::MemberBatchExceedsEffectiveLimit {
            actual_count,
            effective_limit: member_effective_limit,
            ..
        } = batch_refusal
        {
            tracing::warn!(
                setting = "max_candidates_per_source",
                member = invoked_member.name(),
                actual_count,
                effective_limit = member_effective_limit,
                stage_max_candidates_per_source = ctx.params.stage_plan.max_candidates_per_source(),
                "discovery member candidate batch exceeded effective max_candidates_per_source ceiling"
            );
        }
        return Err(map_composition_refusal_to_error(
            batch_refusal,
            ctx.query.query_form(),
            ctx.idempotency_key,
            Some(invoked_member),
        ));
    }

    if batch.source() != invoked_member {
        return Err(DiscoveryError::from_refusal_detail(
            DiscoveryRefusalDetailErrorParams {
                disposition: DiscoveryDisposition::ValueRefusal,
                member: Some(invoked_member),
                detail: DiscoveryRefusalDetail::UnselectedIdentifier {
                    identifier: batch.source(),
                },
            },
        ));
    }
    if batch.output_form() != expected_output_form {
        return Err(DiscoveryError::from_refusal_detail(
            DiscoveryRefusalDetailErrorParams {
                disposition: DiscoveryDisposition::ValueRefusal,
                member: Some(invoked_member),
                detail: DiscoveryRefusalDetail::ReceiptFormRefusal {
                    mismatch: DiscoveryReceiptSlotFormMismatch::MemberCandidateBatch {
                        slot: DiscoveryOutputSlot::CandidatePeerSet,
                        expected_form: expected_output_form,
                        received_form: batch.output_form(),
                    },
                },
            },
        ));
    }
    if batch.candidates().len() > effective_limit {
        tracing::warn!(
            setting = "max_candidates_per_source",
            member = invoked_member.name(),
            actual_count = batch.candidates().len(),
            effective_limit,
            stage_max_candidates_per_source = ctx.params.stage_plan.max_candidates_per_source(),
            "discovery member candidate batch exceeded effective max_candidates_per_source ceiling"
        );
        return Err(DiscoveryError::from_refusal_detail(
            DiscoveryRefusalDetailErrorParams {
                disposition: DiscoveryDisposition::ValueRefusal,
                member: Some(invoked_member),
                detail: DiscoveryRefusalDetail::Declaration(
                    DiscoveryDeclarationError::MemberBatchExceedsSourceLimit {
                        actual_count: batch.candidates().len(),
                        max_count: effective_limit,
                    },
                ),
            },
        ));
    }

    admit_peers(
        &AdmitPeersDeps,
        AdmitPeersParams {
            stage_plan: ctx.params.stage_plan.clone(),
            expected_member_forms: ctx.accepted_forms.member_output_forms.clone(),
        },
        AdmitPeersPayload {
            query: ctx.query.clone(),
            existing_peer_set: None,
            batches: vec![batch.clone()],
        },
    )?;

    Ok(())
}
