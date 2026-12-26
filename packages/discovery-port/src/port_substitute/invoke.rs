//! `<DiscoveryPortSubstitute as IDiscoveryPort>::invoke` and `SeederMap` chain-locator verification for [`super`].

use protocol_products::deployment_identity::DeploymentId;
use protocol_products::merkle_commitment::MerkleRoot;
use protocol_products::swarm_locators::{
    CandidatePeerEndpoint, DecodeSwarmLocatorParams, SwarmLocatorForm, SwarmLocatorProduct,
    SwarmLocatorTargetView,
};

use crate::acceptance::{
    AcceptDiscoveryDeps, AcceptDiscoveryParams, AcceptDiscoveryPayload,
    DiscoveryAcceptanceDeclarations, DiscoveryAcceptanceMode, DiscoveryQueryReceiptDescriptors,
    DiscoveryReceivedEnvelopeForms, accept_discovery,
};
use crate::declaration::{
    DiscoveryEffectPosture, DiscoveryIdentifier, DiscoveryInnerServiceExpectation,
    DiscoveryInvocationEnvelope, DiscoveryInvocationPayload, DiscoveryMemberCandidateBatch,
    DiscoveryMemberOutputForm, EmptyDiscoveryMemberCandidateBatchParams,
    SeederMapInnerChainReadExpectation,
};
use crate::error::{
    DiscoveryDisposition, DiscoveryError, DiscoveryMemberSourceErrorParams, DiscoveryRefusalDetail,
    DiscoveryRefusalDetailErrorParams,
};
use crate::port::{DiscoveryPortCallFuture, DiscoveryPortParams, IDiscoveryPort};

use super::interface::{
    DiscoveryPortSubstitute, DiscoverySubstituteInvocationRecord, DiscoverySubstituteMemberError,
    DiscoverySubstituteObjectEntry, DiscoverySubstituteScriptedStep,
    DiscoverySubstituteServiceState, InternalInvokeOutcomeReturn,
    InternalSeederMapValidationReturn, MAX_SUBSTITUTE_RECORDED_INVOCATIONS,
};
use super::invoke_helpers::{
    EncodeEndpointBatchParams, MaliciousInjectionContext, build_malicious_batch,
    encode_endpoint_batch, map_composition_refusal_for_member,
};

fn target_deployment_id(target: &SwarmLocatorTargetView) -> Option<&DeploymentId> {
    match target {
        SwarmLocatorTargetView::RootOnly { .. } => None,
        SwarmLocatorTargetView::DeploymentCiphertext { deployment_id, .. }
        | SwarmLocatorTargetView::DeploymentSidecar { deployment_id, .. } => Some(deployment_id),
    }
}

struct SeederMapEntryValidationContext<'a> {
    member: DiscoveryIdentifier,
    invocation_sequence: u64,
    expected_root: MerkleRoot,
    expected_deployment_id: Option<&'a DeploymentId>,
    expected_output_form: DiscoveryMemberOutputForm,
    entry: &'a DiscoverySubstituteObjectEntry,
    retained_endpoints: &'a [CandidatePeerEndpoint],
}

fn validate_seeder_map_entry(
    expectation: &SeederMapInnerChainReadExpectation,
    ctx: SeederMapEntryValidationContext<'_>,
) -> InternalSeederMapValidationReturn {
    for locator in ctx.entry.chain_deployment_locators() {
        let form = locator.form();
        if !expectation.expected_chain_locator_forms().contains(&form) {
            return Err(DiscoveryError::from_member_source(
                DiscoveryMemberSourceErrorParams {
                    disposition: DiscoveryDisposition::ValueRefusal,
                    member: ctx.member,
                    source: Box::new(DiscoverySubstituteMemberError::InvalidSeededChainLocator {
                        member: ctx.member,
                        invocation_sequence: ctx.invocation_sequence,
                        offending_form: form,
                    }),
                },
            ));
        }
        let decoded = locator
            .decode_receipt(DecodeSwarmLocatorParams {
                accepted_form: form,
            })
            .map_err(|locator_error| {
                DiscoveryError::from_member_source(DiscoveryMemberSourceErrorParams {
                    disposition: DiscoveryDisposition::ValueRefusal,
                    member: ctx.member,
                    source: Box::new(
                        DiscoverySubstituteMemberError::MalformedSeededChainLocator {
                            member: ctx.member,
                            invocation_sequence: ctx.invocation_sequence,
                            locator_error,
                        },
                    ),
                })
            })?;
        let actual_root = *decoded.view.target.object_root();
        let actual_dep = target_deployment_id(&decoded.view.target);
        if actual_root != ctx.expected_root || actual_dep != ctx.expected_deployment_id {
            return Err(DiscoveryError::from_member_source(
                DiscoveryMemberSourceErrorParams {
                    disposition: DiscoveryDisposition::ValueRefusal,
                    member: ctx.member,
                    source: Box::new(
                        DiscoverySubstituteMemberError::SeededChainLocatorTargetMismatch {
                            member: ctx.member,
                            invocation_sequence: ctx.invocation_sequence,
                            expected_root: ctx.expected_root,
                            actual_root,
                        },
                    ),
                },
            ));
        }
    }
    for endpoint in ctx.retained_endpoints {
        if !expectation
            .supported_endpoint_kinds()
            .contains(&endpoint.kind())
        {
            let ip_reachability = match endpoint {
                CandidatePeerEndpoint::Ipv4(v4) => Some(v4.reachability()),
                CandidatePeerEndpoint::Ipv6(v6) => Some(v6.reachability()),
                CandidatePeerEndpoint::OverlayRelay(_) => None,
            };
            return Err(DiscoveryError::from_refusal_detail(
                DiscoveryRefusalDetailErrorParams {
                    disposition: DiscoveryDisposition::ValueRefusal,
                    member: Some(ctx.member),
                    detail: DiscoveryRefusalDetail::DisallowedCandidatePeerEndpoint {
                        source: ctx.member,
                        required_policy: ctx.expected_output_form.policy(),
                        endpoint_kind: endpoint.kind(),
                        ip_reachability,
                    },
                },
            ));
        }
    }
    Ok(())
}

impl DiscoveryPortSubstitute {
    fn execute_invoke_sync(
        &self,
        params: DiscoveryPortParams,
        payload: DiscoveryInvocationPayload,
    ) -> InternalInvokeOutcomeReturn {
        let member = self.identifier();
        let (received_query_form, received_locator_count) = match &payload.envelope {
            DiscoveryInvocationEnvelope::ResumeByKey => (None, 0_usize),
            DiscoveryInvocationEnvelope::Fresh(q) => (Some(q.query_form()), q.locators().len()),
        };

        let invocation_sequence = {
            let Ok(mut guard) = self.state.lock() else {
                return Err(DiscoveryError::from_member_source(
                    DiscoveryMemberSourceErrorParams {
                        disposition: DiscoveryDisposition::PreEffectFailure,
                        member,
                        source: Box::new(DiscoverySubstituteMemberError::StateLockPoisoned {
                            member,
                        }),
                    },
                ));
            };
            let next_seq = guard.total_invocation_count.saturating_add(1_u64);
            guard.total_invocation_count = next_seq;
            if guard.recorded_invocations.len() >= MAX_SUBSTITUTE_RECORDED_INVOCATIONS {
                guard.recorded_invocations.pop_front();
            }
            guard
                .recorded_invocations
                .push_back(DiscoverySubstituteInvocationRecord {
                    invocation_sequence: next_seq,
                    idempotency_key: payload.idempotency_key,
                    stage_plan_params: params.plan_params.clone(),
                    received_query_form,
                    received_locator_count,
                });
            next_seq
        };

        let query = match payload.envelope {
            DiscoveryInvocationEnvelope::ResumeByKey => {
                return Err(DiscoveryError::from_refusal_detail(
                    DiscoveryRefusalDetailErrorParams {
                        disposition: DiscoveryDisposition::ValueRefusal,
                        member: Some(member),
                        detail: DiscoveryRefusalDetail::UnsupportedResumeEnvelope {
                            idempotency_key: payload.idempotency_key,
                            effect_posture: DiscoveryEffectPosture::ReadOnlyNonIrreversible,
                        },
                    },
                ));
            }
            DiscoveryInvocationEnvelope::Fresh(q) => q,
        };

        if !params.plan_params.includes_source(member) {
            return Err(DiscoveryError::from_refusal_detail(
                DiscoveryRefusalDetailErrorParams {
                    disposition: DiscoveryDisposition::ValueRefusal,
                    member: Some(member),
                    detail: DiscoveryRefusalDetail::UnselectedIdentifier { identifier: member },
                },
            ));
        }

        let received_locator_forms: Vec<SwarmLocatorForm> = query
            .locators()
            .iter()
            .map(SwarmLocatorProduct::form)
            .collect();
        let accepted_forms = accept_discovery(
            &AcceptDiscoveryDeps,
            AcceptDiscoveryParams {
                declarations: DiscoveryAcceptanceDeclarations::SingleMember(
                    self.declaration.clone(),
                ),
                stage_plan_params: params.plan_params.clone(),
                seeder_map_chain_service: None,
            },
            AcceptDiscoveryPayload {
                query_form: query.query_form(),
                mode: DiscoveryAcceptanceMode::QueryReceipt(DiscoveryQueryReceiptDescriptors {
                    idempotency_scope: payload.idempotency_key.scope_kind(),
                    envelope_forms: DiscoveryReceivedEnvelopeForms::Fresh {
                        declared_query_form: query.query_form(),
                        received_locator_forms,
                    },
                }),
            },
        )
        .map_err(|refusal| {
            map_composition_refusal_for_member(
                member,
                refusal,
                query.query_form(),
                payload.idempotency_key,
            )
        })?;

        let primary_locator = &query.locators()[0];
        let primary_decoded = primary_locator
            .decode_receipt(DecodeSwarmLocatorParams {
                accepted_form: query.query_form().swarm_locator_form(),
            })
            .map_err(|locator_err| {
                DiscoveryError::from_refusal_detail(DiscoveryRefusalDetailErrorParams {
                    disposition: DiscoveryDisposition::ValueRefusal,
                    member: Some(member),
                    detail: DiscoveryRefusalDetail::SwarmLocators(locator_err),
                })
            })?;
        let expected_object_root = *primary_decoded.view.target.object_root();
        let expected_deployment_id = target_deployment_id(&primary_decoded.view.target);
        for secondary in &query.locators()[1..] {
            let decoded = secondary
                .decode_receipt(DecodeSwarmLocatorParams {
                    accepted_form: secondary.form(),
                })
                .map_err(|locator_err| {
                    DiscoveryError::from_refusal_detail(DiscoveryRefusalDetailErrorParams {
                        disposition: DiscoveryDisposition::ValueRefusal,
                        member: Some(member),
                        detail: DiscoveryRefusalDetail::SwarmLocators(locator_err),
                    })
                })?;
            let actual_root = *decoded.view.target.object_root();
            if actual_root != expected_object_root {
                return Err(DiscoveryError::from_refusal_detail(
                    DiscoveryRefusalDetailErrorParams {
                        disposition: DiscoveryDisposition::ValueRefusal,
                        member: Some(member),
                        detail: DiscoveryRefusalDetail::QueryObjectRootMismatch {
                            expected_root: expected_object_root,
                            actual_root,
                        },
                    },
                ));
            }
        }

        let Some(&expected_output_form) = accepted_forms.member_output_forms.get(&member) else {
            return Err(DiscoveryError::from_refusal_detail(
                DiscoveryRefusalDetailErrorParams {
                    disposition: DiscoveryDisposition::ValueRefusal,
                    member: Some(member),
                    detail: DiscoveryRefusalDetail::UnselectedIdentifier { identifier: member },
                },
            ));
        };
        let effective_limit = accepted_forms
            .effective_member_candidate_limits
            .get(&member)
            .copied()
            .unwrap_or(0_usize);

        let (effective_state, tracked_entry) = {
            let Ok(mut guard) = self.state.lock() else {
                return Err(DiscoveryError::from_member_source(
                    DiscoveryMemberSourceErrorParams {
                        disposition: DiscoveryDisposition::PreEffectFailure,
                        member,
                        source: Box::new(DiscoverySubstituteMemberError::StateLockPoisoned {
                            member,
                        }),
                    },
                ));
            };
            let state = match guard.scripted_steps.pop_front() {
                Some(DiscoverySubstituteScriptedStep::OneShot { state }) => state,
                Some(DiscoverySubstituteScriptedStep::PersistTransition { next_state }) => {
                    guard.active_state = next_state.clone();
                    next_state
                }
                None => guard.active_state.clone(),
            };
            let entry = guard.tracked_objects.get(&expected_object_root).cloned();
            (state, entry)
        };

        match effective_state {
            DiscoverySubstituteServiceState::OuterEdgeFault(fault) => Err(
                DiscoveryError::from_member_source(DiscoveryMemberSourceErrorParams {
                    disposition: fault.disposition(),
                    member,
                    source: Box::new(DiscoverySubstituteMemberError::OuterEdgeFault {
                        member,
                        fault,
                        invocation_sequence,
                    }),
                }),
            ),
            DiscoverySubstituteServiceState::Malicious(behavior) => build_malicious_batch(
                MaliciousInjectionContext {
                    member,
                    invocation_sequence,
                    expected_object_root,
                    expected_output_form,
                    effective_limit,
                },
                behavior,
            ),
            DiscoverySubstituteServiceState::Available => {
                let Some(entry) = tracked_entry else {
                    return Ok(DiscoveryMemberCandidateBatch::empty(
                        EmptyDiscoveryMemberCandidateBatchParams {
                            output_form: expected_output_form,
                        },
                    ));
                };
                let seeded_count = entry.endpoints().len();
                let retain_len = seeded_count.min(effective_limit);
                let retained = &entry.endpoints()[..retain_len];
                if let DiscoveryInnerServiceExpectation::SeederMapChainLocators(expectation) =
                    self.declaration.inner_service_expectation()
                {
                    validate_seeder_map_entry(
                        expectation,
                        SeederMapEntryValidationContext {
                            member,
                            invocation_sequence,
                            expected_root: expected_object_root,
                            expected_deployment_id,
                            expected_output_form,
                            entry: &entry,
                            retained_endpoints: retained,
                        },
                    )?;
                }
                encode_endpoint_batch(EncodeEndpointBatchParams {
                    member,
                    source_id: member.source_id(),
                    object_root: expected_object_root,
                    output_form: expected_output_form,
                    endpoints: retained,
                })
            }
        }
    }
}

impl IDiscoveryPort for DiscoveryPortSubstitute {
    fn invoke<'a>(
        &'a self,
        params: DiscoveryPortParams,
        payload: DiscoveryInvocationPayload,
    ) -> DiscoveryPortCallFuture<'a> {
        let outcome = self.execute_invoke_sync(params, payload);
        Box::pin(std::future::ready(outcome))
    }
}
