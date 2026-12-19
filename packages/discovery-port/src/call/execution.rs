//! Pre-dispatch envelope, selection, and configured-stage `QueryReceipt` acceptance checks alongside lock-free `std::future::poll_fn` execution for [`super::call_discovery`].

use std::collections::BTreeMap;
use std::future::poll_fn;
use std::task::Poll;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use protocol_products::swarm_locators::{SwarmLocatorForm, SwarmLocatorProduct};

use crate::acceptance::{
    AcceptDiscoveryDeps, AcceptDiscoveryParams, AcceptDiscoveryPayload,
    DiscoveryAcceptanceDeclarations, DiscoveryAcceptanceMode, DiscoveryCompositionRefusal,
    DiscoveryQueryReceiptDescriptors, DiscoveryReceivedEnvelopeForms, accept_discovery,
};
use crate::aggregate::{
    AggregateDiscoveryDeps, AggregateDiscoveryParams, AggregateDiscoveryPayload,
    aggregate_discovery,
};
use crate::declaration::{
    DiscoveryDeclarationError, DiscoveryEffectPosture, DiscoveryIdentifier,
    DiscoveryInnerServiceExpectation, DiscoveryInputSlot, DiscoveryInvocationEnvelope,
    DiscoveryInvocationPayload, DiscoveryLocatorQueryForm, DiscoveryOutputSlot,
    DiscoveryStagePlanParams, SingleSourceDiscoveryStagePlanParams,
};
use crate::error::{
    DiscoveryDisposition, DiscoveryError, DiscoveryReceiptSlotFormMismatch, DiscoveryRefusalDetail,
    DiscoveryRefusalDetailErrorParams,
};

use super::interface::{
    DiscoveryCallDeps, DiscoveryCallParams, DiscoveryCallPayload, DiscoveryCallReturn,
    DiscoveryCallSelection, DiscoveryOutput, InternalPreparedCallDispatchReturn,
    PreparedCallDispatch,
};
use super::telemetry::{emit_call_completion_event, emit_call_error_event};

/// Maps all twenty-six closed [`DiscoveryCompositionRefusal`] variants exhaustively into a [`DiscoveryDisposition::ValueRefusal`] [`DiscoveryError`].
pub(super) fn map_call_composition_refusal(
    refusal: DiscoveryCompositionRefusal,
    query_form: DiscoveryLocatorQueryForm,
    idempotency_key: StageIdempotencyKey,
) -> DiscoveryError {
    let (member, detail) = match refusal {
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
        member,
        detail,
    })
}

/// Validates envelope posture, `SingleMember` membership, and pre-decode configured-stage `QueryReceipt` acceptance ahead of narrowing or dispatching into `aggregate_discovery`.
pub(super) fn prepare_call_dispatch(
    params: DiscoveryCallParams,
    payload: &DiscoveryCallPayload,
) -> InternalPreparedCallDispatchReturn {
    let idempotency_key = payload.invocation.idempotency_key;
    let query = match &payload.invocation.envelope {
        DiscoveryInvocationEnvelope::ResumeByKey => {
            let err = DiscoveryError::from_refusal_detail(DiscoveryRefusalDetailErrorParams {
                disposition: DiscoveryDisposition::ValueRefusal,
                member: None,
                detail: DiscoveryRefusalDetail::UnsupportedResumeEnvelope {
                    idempotency_key,
                    effect_posture: DiscoveryEffectPosture::ReadOnlyNonIrreversible,
                },
            });
            emit_call_error_event(&err, "unsupported_resume_envelope", 0_usize);
            return Err(err);
        }
        DiscoveryInvocationEnvelope::Fresh(fresh_query) => fresh_query.clone(),
    };

    match params.selection {
        DiscoveryCallSelection::ConfiguredStageSources => {}
        DiscoveryCallSelection::SingleMember(selected_member) => {
            if !params.stage_plan.includes_source(selected_member) {
                let err = DiscoveryError::from_refusal_detail(DiscoveryRefusalDetailErrorParams {
                    disposition: DiscoveryDisposition::ValueRefusal,
                    member: Some(selected_member),
                    detail: DiscoveryRefusalDetail::UnselectedIdentifier {
                        identifier: selected_member,
                    },
                });
                emit_call_error_event(&err, "unselected_single_member", 0_usize);
                return Err(err);
            }
        }
    }

    let received_locator_forms: Vec<SwarmLocatorForm> = query
        .locators()
        .iter()
        .map(SwarmLocatorProduct::form)
        .collect();
    if let Err(composition_refusal) = accept_discovery(
        &AcceptDiscoveryDeps,
        AcceptDiscoveryParams {
            declarations: DiscoveryAcceptanceDeclarations::ConfiguredStage(
                params.declarations.clone(),
            ),
            stage_plan_params: params.stage_plan.clone(),
            seeder_map_chain_service: params.seeder_map_chain_service.clone(),
        },
        AcceptDiscoveryPayload {
            query_form: query.query_form(),
            mode: DiscoveryAcceptanceMode::QueryReceipt(DiscoveryQueryReceiptDescriptors {
                idempotency_scope: idempotency_key.scope_kind(),
                envelope_forms: DiscoveryReceivedEnvelopeForms::Fresh {
                    declared_query_form: query.query_form(),
                    received_locator_forms,
                },
            }),
        },
    ) {
        let err =
            map_call_composition_refusal(composition_refusal, query.query_form(), idempotency_key);
        emit_call_error_event(&err, "stage_acceptance_or_query_receipt_refusal", 0_usize);
        return Err(err);
    }

    let aggregate_params = match params.selection {
        DiscoveryCallSelection::ConfiguredStageSources => AggregateDiscoveryParams {
            declarations: params.declarations,
            stage_plan: params.stage_plan,
            seeder_map_chain_service: params.seeder_map_chain_service,
        },
        DiscoveryCallSelection::SingleMember(selected_member) => {
            let Some(selected_declaration) = params.declarations.get(&selected_member).cloned()
            else {
                let err = DiscoveryError::from_refusal_detail(DiscoveryRefusalDetailErrorParams {
                    disposition: DiscoveryDisposition::ValueRefusal,
                    member: Some(selected_member),
                    detail: DiscoveryRefusalDetail::UnselectedIdentifier {
                        identifier: selected_member,
                    },
                });
                emit_call_error_event(&err, "missing_selected_member_declaration", 0_usize);
                return Err(err);
            };
            let narrowed_chain_service = match selected_declaration.inner_service_expectation() {
                DiscoveryInnerServiceExpectation::None => None,
                DiscoveryInnerServiceExpectation::SeederMapChainLocators(_) => {
                    params.seeder_map_chain_service
                }
            };
            let narrowed_stage_plan = DiscoveryStagePlanParams::from_single_source_of_plan(
                SingleSourceDiscoveryStagePlanParams {
                    base_plan: params.stage_plan,
                    selected_source: selected_member,
                },
            );
            AggregateDiscoveryParams {
                declarations: BTreeMap::from([(selected_member, selected_declaration)]),
                stage_plan: narrowed_stage_plan,
                seeder_map_chain_service: narrowed_chain_service,
            }
        }
    };

    Ok(PreparedCallDispatch {
        query,
        aggregate_params,
    })
}

/// Executes [`super::call_discovery`] inside `span` by running synchronous pre-dispatch checks and polling `aggregate_discovery` lock-free inside `std::future::poll_fn`.
pub(super) async fn execute_call_discovery(
    deps: &DiscoveryCallDeps,
    params: DiscoveryCallParams,
    payload: DiscoveryCallPayload,
    span: tracing::Span,
) -> DiscoveryCallReturn {
    let selection = params.selection;
    let max_aggregated_candidates = params.stage_plan.max_aggregated_candidates();
    let prepared = span.in_scope(|| prepare_call_dispatch(params, &payload))?;
    let aggregate_deps = AggregateDiscoveryDeps {
        members: deps.members.clone(),
    };
    let aggregate_payload = AggregateDiscoveryPayload {
        invocation: DiscoveryInvocationPayload {
            idempotency_key: payload.invocation.idempotency_key,
            envelope: DiscoveryInvocationEnvelope::Fresh(prepared.query),
        },
        existing_peer_set: payload.existing_peer_set,
    };
    let mut aggregate_future = span.in_scope(|| {
        aggregate_discovery(
            &aggregate_deps,
            prepared.aggregate_params,
            aggregate_payload,
        )
    });
    let mut poll_pass_count = 0_usize;
    let aggregate_result = poll_fn(|cx| {
        span.in_scope(|| {
            poll_pass_count = poll_pass_count.saturating_add(1_usize);
            match aggregate_future.as_mut().poll(cx) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(outcome) => Poll::Ready(outcome),
            }
        })
    })
    .await;

    span.in_scope(|| match aggregate_result {
        Ok(agg_out) => {
            let output = DiscoveryOutput {
                candidate_peer_set: agg_out.candidate_peer_set,
                accepted_forms: agg_out.accepted_forms,
                expected_object_root: agg_out.expected_object_root,
                succeeded_sources: agg_out.succeeded_sources,
                isolated_source_failures: agg_out.isolated_source_failures,
                newly_admitted_count: agg_out.newly_admitted_count,
                duplicate_count: agg_out.duplicate_count,
                capacity_dropped_count: agg_out.capacity_dropped_count,
            };
            emit_call_completion_event(&output, max_aggregated_candidates, poll_pass_count);
            Ok(output)
        }
        Err(agg_err) => {
            let branch = match selection {
                DiscoveryCallSelection::ConfiguredStageSources => {
                    "configured_stage_propagate_error"
                }
                DiscoveryCallSelection::SingleMember(_) => "single_member_propagate_error",
            };
            emit_call_error_event(&agg_err, branch, poll_pass_count);
            Err(agg_err)
        }
    })
}
