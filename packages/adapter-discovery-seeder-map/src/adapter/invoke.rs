//! `<SeederMapDiscoveryAdapter as IDiscoveryPort>::invoke` implementation over `chain-port/call`,
//! split `clock-port/call` (`read_clock` and `wait_clock_retry`), `validate_chain_deployment_locators`,
//! `ISeederMapOverlayResolver`, and direct `tracing` spans/events with zero measured durations.

use chain_port::call::{
    ChainCallInput, ChainCallOutput, ChainCallParams, ChainCallPayload, ChainInvocationEnvelope,
    call_chain,
};
use chain_port::declaration::{
    ChainInputForms, ChainOperation, CurrentSettlementReferenceInputForms,
};
use chain_port::error::ChainDisposition;
use clock_port::declaration::{ClockOperationKind, MAX_REPRESENTABLE_CLOCK_MILLIS};
use discovery_port::acceptance::{
    AcceptDiscoveryDeps, AcceptDiscoveryParams, AcceptDiscoveryPayload,
    DiscoveryAcceptanceDeclarations, DiscoveryAcceptanceMode, DiscoveryQueryReceiptDescriptors,
    DiscoveryReceivedEnvelopeForms, accept_discovery,
};
use discovery_port::declaration::{
    DiscoveryEffectPosture, DiscoveryInvocationEnvelope, DiscoveryInvocationPayload,
    DiscoveryMemberCandidateBatch, DiscoveryMemberCandidateBatchConstructorParams,
    DiscoveryMemberOutputForm, MAX_CANDIDATES_PER_SOURCE_LIMIT,
};
use discovery_port::error::{
    DiscoveryDisposition, DiscoveryError, DiscoveryRefusalDetail, DiscoveryRefusalDetailErrorParams,
};
use discovery_port::port::{
    DiscoveryPortCallFuture, DiscoveryPortParams, DiscoveryPortReturn, IDiscoveryPort,
};
use protocol_products::swarm_locators::{
    CandidatePeerEndpoint, CandidatePeerEndpointKind, CandidatePeerProduct,
    CandidatePeerProductConstructorParams, CandidatePeerView, DiscoverySourceId, SwarmLocatorForm,
    SwarmLocatorProduct,
};
use tracing::Span;

use crate::declaration::SEEDER_MAP_DISCOVERY_IDENTIFIER;
use crate::error::{
    DeploymentLocatorQueryRefusalParams, InnerChainErrorParams, MalformedLocatorHintParams,
    SeederMapDiscoveryError, SeederMapLocatorHintRejectReason, SettlementTierFloorRefusalParams,
};
use crate::settings::SeederMapDiscoverySettingField;

use super::adapter_impl::map_composition_refusal;
use super::interface::{
    SeederMapDiscoveryAdapter, SeederMapOverlayResolveParams, SeederMapOverlayResolvePayload,
    ValidateChainDeploymentLocatorsDeps, ValidateChainDeploymentLocatorsParams,
    ValidateChainDeploymentLocatorsPayload,
};
use super::invoke_helpers::{
    build_bootstrap_observation_context, build_reference_observation_context, extract_query_target,
};
use super::telemetry::{
    create_invoke_span, emit_bound_reached, emit_outcome_error, emit_outcome_ok,
    emit_settlement_tier_refused,
};
use super::validate::validate_chain_deployment_locators;

impl SeederMapDiscoveryAdapter {
    async fn execute_invoke(
        &self,
        span: &Span,
        params: DiscoveryPortParams,
        payload: DiscoveryInvocationPayload,
    ) -> DiscoveryPortReturn {
        let query = match payload.envelope {
            DiscoveryInvocationEnvelope::ResumeByKey => {
                return Err(DiscoveryError::from_refusal_detail(
                    DiscoveryRefusalDetailErrorParams {
                        disposition: DiscoveryDisposition::ValueRefusal,
                        member: Some(SEEDER_MAP_DISCOVERY_IDENTIFIER),
                        detail: DiscoveryRefusalDetail::UnsupportedResumeEnvelope {
                            idempotency_key: payload.idempotency_key,
                            effect_posture: DiscoveryEffectPosture::ReadOnlyNonIrreversible,
                        },
                    },
                ));
            }
            DiscoveryInvocationEnvelope::Fresh(q) => q,
        };

        if !params
            .plan_params
            .includes_source(SEEDER_MAP_DISCOVERY_IDENTIFIER)
        {
            return Err(DiscoveryError::from_refusal_detail(
                DiscoveryRefusalDetailErrorParams {
                    disposition: DiscoveryDisposition::ValueRefusal,
                    member: Some(SEEDER_MAP_DISCOVERY_IDENTIFIER),
                    detail: DiscoveryRefusalDetail::UnselectedIdentifier {
                        identifier: SEEDER_MAP_DISCOVERY_IDENTIFIER,
                    },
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
            map_composition_refusal(refusal, query.query_form(), payload.idempotency_key)
        })?;

        let target = extract_query_target(&query)?;
        let expected_member_output_form = accepted_forms
            .member_output_forms
            .get(&SEEDER_MAP_DISCOVERY_IDENTIFIER)
            .copied()
            .unwrap_or(DiscoveryMemberOutputForm::ObservedUnfiltered {
                source: SEEDER_MAP_DISCOVERY_IDENTIFIER,
                scheme_id: target.object_root.scheme_id(),
                codec_kind: params.plan_params.output_codec_kind(),
            });
        let effective_limit = self
            .declaration
            .max_candidates_per_query()
            .min(params.plan_params.max_candidates_per_source());
        let effective_minimum_tier = self
            .settings
            .minimum_settlement_tier()
            .max(params.plan_params.minimum_seeder_map_settlement_tier());

        let start_monotonic_millis = self.read_monotonic_millis(payload.idempotency_key)?;
        let deadline_monotonic_millis = start_monotonic_millis
            .checked_add(self.settings.call_deadline_millis())
            .map_or(MAX_REPRESENTABLE_CLOCK_MILLIS, |sum| {
                sum.min(MAX_REPRESENTABLE_CLOCK_MILLIS)
            });

        let chain_id_number = self
            .chain_deps
            .endpoint_declaration(self.chain_identifier, self.chain_endpoint_ordinal)
            .map_or(1_u64, |decl| {
                decl.service_capabilities().caip2_chain_id().chain_id()
            });

        let max_attempts_u32 = u32::from(self.settings.max_retry_attempts());
        let mut attempt_index = 0_u32;

        loop {
            let attempts_completed = attempt_index.saturating_add(1_u32);
            let _ = self.remaining_deadline_or_expire(
                span,
                payload.idempotency_key,
                deadline_monotonic_millis,
                ClockOperationKind::MonotonicSample,
            )?;

            let bootstrap_obs = build_bootstrap_observation_context(
                self.chain_identifier,
                chain_id_number,
                effective_minimum_tier,
                payload.idempotency_key,
            )?;
            let current_ref_call = call_chain(
                &self.chain_deps,
                ChainCallParams {
                    identifier: self.chain_identifier,
                    endpoint_ordinal: self.chain_endpoint_ordinal,
                    plan_params: self.current_reference_plan_params.clone(),
                    input_forms: ChainInputForms::CurrentSettlementReference(
                        CurrentSettlementReferenceInputForms {
                            chain_identifier: self.chain_identifier,
                            word_layout: self.chain_identifier.word_layout(),
                            target_settlement_tier: effective_minimum_tier,
                        },
                    ),
                },
                ChainCallPayload {
                    observation_context: bootstrap_obs,
                    envelope: ChainInvocationEnvelope::Fresh(Box::new(
                        ChainCallInput::CurrentSettlementReference {
                            target_tier: effective_minimum_tier,
                        },
                    )),
                },
            )
            .await;

            let settlement_ref = match current_ref_call {
                Ok(ChainCallOutput::CurrentSettlementReference(output)) => output.reference,
                Ok(_) => {
                    return Err(SeederMapDiscoveryError::deployment_locator_query_refusal(
                        DeploymentLocatorQueryRefusalParams {
                            chain_operation: ChainOperation::CurrentSettlementReference,
                        },
                    )
                    .into_discovery_error());
                }
                Err(chain_err) => {
                    if chain_err.disposition() == ChainDisposition::PreEffectFailure
                        && self
                            .try_retry_wait(
                                span,
                                payload.idempotency_key,
                                attempt_index,
                                deadline_monotonic_millis,
                            )
                            .await?
                    {
                        attempt_index = attempt_index.saturating_add(1_u32);
                        continue;
                    }
                    return Err(
                        SeederMapDiscoveryError::from_chain_error(InnerChainErrorParams {
                            chain_operation: ChainOperation::CurrentSettlementReference,
                            source: Box::new(chain_err),
                        })
                        .into_discovery_error(),
                    );
                }
            };

            if !settlement_ref.satisfies_minimum_tier(effective_minimum_tier) {
                emit_settlement_tier_refused(
                    span,
                    effective_minimum_tier,
                    settlement_ref.settlement_tier(),
                );
                return Err(SeederMapDiscoveryError::settlement_tier_floor_refusal(
                    SettlementTierFloorRefusalParams {
                        chain_operation: ChainOperation::CurrentSettlementReference,
                    },
                )
                .into_discovery_error());
            }

            let _ = self.remaining_deadline_or_expire(
                span,
                payload.idempotency_key,
                deadline_monotonic_millis,
                ClockOperationKind::MonotonicSample,
            )?;

            let ref_obs =
                build_reference_observation_context(settlement_ref, payload.idempotency_key)?;
            let runtime_forms =
                self.runtime_deployment_locators_input_forms(target.object_root.scheme_id());
            let deployment_call = call_chain(
                &self.chain_deps,
                ChainCallParams {
                    identifier: self.chain_identifier,
                    endpoint_ordinal: self.chain_endpoint_ordinal,
                    plan_params: self.deployment_locators_plan_params.clone(),
                    input_forms: ChainInputForms::ReadDeploymentAndLocators(runtime_forms),
                },
                ChainCallPayload {
                    observation_context: ref_obs,
                    envelope: ChainInvocationEnvelope::Fresh(Box::new(
                        ChainCallInput::ReadDeploymentAndLocators {
                            reference: settlement_ref,
                            deployment_id: target.deployment_id.clone(),
                        },
                    )),
                },
            )
            .await;

            let deployment = match deployment_call {
                Ok(ChainCallOutput::ReadDeploymentAndLocators(output)) => output.deployment,
                Ok(_) => {
                    return Err(SeederMapDiscoveryError::deployment_locator_query_refusal(
                        DeploymentLocatorQueryRefusalParams {
                            chain_operation: ChainOperation::ReadDeploymentAndLocators,
                        },
                    )
                    .into_discovery_error());
                }
                Err(chain_err) => {
                    if chain_err.disposition() == ChainDisposition::PreEffectFailure
                        && self
                            .try_retry_wait(
                                span,
                                payload.idempotency_key,
                                attempt_index,
                                deadline_monotonic_millis,
                            )
                            .await?
                    {
                        attempt_index = attempt_index.saturating_add(1_u32);
                        continue;
                    }
                    return Err(
                        SeederMapDiscoveryError::from_chain_error(InnerChainErrorParams {
                            chain_operation: ChainOperation::ReadDeploymentAndLocators,
                            source: Box::new(chain_err),
                        })
                        .into_discovery_error(),
                    );
                }
            };

            if !deployment
                .settlement_reference()
                .satisfies_minimum_tier(effective_minimum_tier)
            {
                emit_settlement_tier_refused(
                    span,
                    effective_minimum_tier,
                    deployment.settlement_reference().settlement_tier(),
                );
                return Err(SeederMapDiscoveryError::settlement_tier_floor_refusal(
                    SettlementTierFloorRefusalParams {
                        chain_operation: ChainOperation::ReadDeploymentAndLocators,
                    },
                )
                .into_discovery_error());
            }

            let validated_locators = validate_chain_deployment_locators(
                &ValidateChainDeploymentLocatorsDeps {},
                ValidateChainDeploymentLocatorsParams {
                    expected_deployment_id: target.deployment_id.clone(),
                    expected_object_root: target.object_root,
                    expected_parameter_set_digest: target.parameter_set_digest.clone(),
                    max_deployment_locators_per_query: self
                        .settings
                        .max_deployment_locators_per_query(),
                },
                ValidateChainDeploymentLocatorsPayload {
                    deployment: &deployment,
                },
            )
            .map_err(SeederMapDiscoveryError::into_discovery_error)?;

            let locators_evaluated = validated_locators.locators.len();
            if validated_locators.truncated {
                emit_bound_reached(
                    span,
                    SeederMapDiscoverySettingField::MaxDeploymentLocatorsPerQuery,
                    usize::from(self.settings.max_deployment_locators_per_query()),
                    locators_evaluated,
                );
            }

            let remaining_deadline_millis = self.remaining_deadline_or_expire(
                span,
                payload.idempotency_key,
                deadline_monotonic_millis,
                ClockOperationKind::MonotonicSample,
            )?;

            let overlay_res = self
                .overlay_resolver
                .resolve_overlay_peers(
                    SeederMapOverlayResolveParams {
                        max_candidates: effective_limit,
                        remaining_deadline_millis,
                    },
                    SeederMapOverlayResolvePayload {
                        deployment_id: target.deployment_id.clone(),
                        parameter_set_digest: target.parameter_set_digest.clone(),
                        object_root: target.object_root,
                        authenticated_locators: validated_locators.locators,
                    },
                )
                .await;

            let resolved_endpoints: Vec<CandidatePeerEndpoint> = match overlay_res {
                Ok(endpoints) => endpoints,
                Err(overlay_err) => {
                    if overlay_err.disposition() == DiscoveryDisposition::PreEffectFailure
                        && attempt_index < max_attempts_u32
                        && self
                            .try_retry_wait(
                                span,
                                payload.idempotency_key,
                                attempt_index,
                                deadline_monotonic_millis,
                            )
                            .await?
                    {
                        attempt_index = attempt_index.saturating_add(1_u32);
                        continue;
                    }
                    return Err(overlay_err.into_discovery_error());
                }
            };

            if resolved_endpoints.len() > MAX_CANDIDATES_PER_SOURCE_LIMIT {
                return Err(SeederMapDiscoveryError::malformed_locator_hint(
                    MalformedLocatorHintParams {
                        reason: SeederMapLocatorHintRejectReason::ExceedsCandidateLimit,
                    },
                )
                .into_discovery_error());
            }

            for endpoint in &resolved_endpoints {
                match endpoint.kind() {
                    CandidatePeerEndpointKind::OverlayRelay => {}
                    CandidatePeerEndpointKind::Ipv4 | CandidatePeerEndpointKind::Ipv6 => {
                        return Err(SeederMapDiscoveryError::malformed_locator_hint(
                            MalformedLocatorHintParams {
                                reason: SeederMapLocatorHintRejectReason::UnsupportedEndpointKind,
                            },
                        )
                        .into_discovery_error());
                    }
                }
            }

            if resolved_endpoints.len() > effective_limit {
                emit_bound_reached(
                    span,
                    SeederMapDiscoverySettingField::MaxCandidatesPerQuery,
                    effective_limit,
                    resolved_endpoints.len(),
                );
            }

            let candidate_form = expected_member_output_form.candidate_peer_form();
            let take_count = resolved_endpoints.len().min(effective_limit);
            let mut candidates = Vec::with_capacity(take_count);
            for endpoint in resolved_endpoints.into_iter().take(effective_limit) {
                let product =
                    CandidatePeerProduct::try_new(CandidatePeerProductConstructorParams {
                        form: candidate_form,
                        view: CandidatePeerView {
                            source_id: DiscoverySourceId::SeederMap,
                            object_root: target.object_root,
                            endpoint,
                        },
                    })
                    .map_err(|locator_err| {
                        DiscoveryError::from_refusal_detail(DiscoveryRefusalDetailErrorParams {
                            disposition: DiscoveryDisposition::ValueRefusal,
                            member: Some(SEEDER_MAP_DISCOVERY_IDENTIFIER),
                            detail: DiscoveryRefusalDetail::SwarmLocators(locator_err),
                        })
                    })?;
                candidates.push(product);
            }

            let batch = DiscoveryMemberCandidateBatch::try_new(
                DiscoveryMemberCandidateBatchConstructorParams {
                    output_form: expected_member_output_form,
                    candidates,
                },
            )
            .map_err(|decl_err| {
                DiscoveryError::from_refusal_detail(DiscoveryRefusalDetailErrorParams {
                    disposition: DiscoveryDisposition::ValueRefusal,
                    member: Some(SEEDER_MAP_DISCOVERY_IDENTIFIER),
                    detail: DiscoveryRefusalDetail::Declaration(decl_err),
                })
            })?;

            emit_outcome_ok(
                span,
                batch.candidates().len(),
                locators_evaluated,
                attempts_completed,
            );
            return Ok(batch);
        }
    }
}

impl IDiscoveryPort for SeederMapDiscoveryAdapter {
    fn invoke<'a>(
        &'a self,
        params: DiscoveryPortParams,
        payload: DiscoveryInvocationPayload,
    ) -> DiscoveryPortCallFuture<'a> {
        Box::pin(async move {
            let span = create_invoke_span(payload.idempotency_key, self.chain_identifier);
            let result = self.execute_invoke(&span, params, payload).await;
            if let Err(ref err) = result {
                emit_outcome_error(&span, err);
            }
            result
        })
    }
}
