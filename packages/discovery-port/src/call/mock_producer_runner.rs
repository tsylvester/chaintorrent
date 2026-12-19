//! Reusable four-slot producer-contract test runner [`run_discovery_producer_contract`], check spellings, error formatting, and async-safe `proptest` replay shrinking for [`super`].

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt::{Display, Formatter};
use std::sync::Arc;

use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::swarm_locators::{
    CandidatePeerForm, CandidatePeerProduct, DecodeCandidatePeerParams, DecodeSwarmLocatorParams,
    SwarmFormSampleParams, SwarmLocatorForm, SwarmLocatorProduct,
    arb_swarm_locator_product_for_form, build_swarm_locator_form_samples,
};

use crate::acceptance::{
    AcceptDiscoveryDeps, AcceptDiscoveryParams, AcceptDiscoveryPayload,
    DiscoveryAcceptanceDeclarations, DiscoveryAcceptanceMode,
    DiscoveryMemberBatchReceiptDescriptors, DiscoveryQueryReceiptDescriptors,
    DiscoveryReceivedEnvelopeForms, accept_discovery,
};
use crate::declaration::{
    DiscoveryAdmittedPeerPolicy, DiscoveryIdentifier, DiscoveryInnerServiceExpectation,
    DiscoveryInvocationEnvelope, DiscoveryInvocationPayload, DiscoveryLocatorQuery,
    DiscoveryLocatorQueryConstructorParams, DiscoveryStagePlanParams,
    DiscoveryStagePlanParamsConstructorParams, MAX_AGGREGATED_CANDIDATE_PEERS,
    MAX_DISCOVERY_LOCATORS_PER_QUERY,
};
use crate::port::DiscoveryPortParams;

use super::call_discovery;
use super::interface::{
    DiscoveryCallDeps, DiscoveryCallParams, DiscoveryCallPayload, DiscoveryCallSelection,
};
use super::interface_contract::{
    DiscoveryContractSeedQuery, DiscoveryProducerContractCheck, DiscoveryProducerContractDeps,
    DiscoveryProducerContractError, DiscoveryProducerContractFuture,
    DiscoveryProducerContractParams, DiscoveryProducerContractPayload,
    DiscoveryProducerContractSuccessReturn, DiscoveryProducerRegressionCase,
    InternalProducerCountReturn, InternalProducerStepReturn, SeedDiscoveryContractQueryParams,
    SeedDiscoveryContractQueryPayload,
};
use super::mock_proptest_shrink::{
    ShrinkReplayStep, build_related_multi_homed_query, derive_case_seed, sample_at_shrink_path,
};

impl DiscoveryProducerContractCheck {
    /// Complete ordered array of all `6` closed [`DiscoveryProducerContractCheck`] variants in ascending declaration order.
    pub const ALL: [Self; 6] = [
        Self::PreRunAcceptance,
        Self::PortInvokeSucceeded,
        Self::BatchReceiptAccepted,
        Self::CandidateReceiptDecoded,
        Self::SourceAndRootAttribution,
        Self::FamilyCallOutputConformance,
    ];

    /// Total canonical lowercase snake-case spelling for this producer-contract check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PreRunAcceptance => "pre_run_acceptance",
            Self::PortInvokeSucceeded => "port_invoke_succeeded",
            Self::BatchReceiptAccepted => "batch_receipt_accepted",
            Self::CandidateReceiptDecoded => "candidate_receipt_decoded",
            Self::SourceAndRootAttribution => "source_and_root_attribution",
            Self::FamilyCallOutputConformance => "family_call_output_conformance",
        }
    }
}

impl Display for DiscoveryProducerContractError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "discovery producer contract check {} failed for member {}: {}",
            self.failed_check.name(),
            self.member.name(),
            self.diagnostic
        )
    }
}

impl Error for DiscoveryProducerContractError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}

fn checked_add_producer_count(
    current: usize,
    increment: usize,
    member: DiscoveryIdentifier,
) -> InternalProducerCountReturn {
    current
        .checked_add(increment)
        .ok_or_else(|| DiscoveryProducerContractError {
            failed_check: DiscoveryProducerContractCheck::FamilyCallOutputConformance,
            member,
            regression_case: None,
            diagnostic: String::from("verified producer contract case counter overflowed usize"),
        })
}

async fn verify_producer_case(
    deps: &DiscoveryProducerContractDeps,
    params: &DiscoveryProducerContractParams,
    idempotency_key: boundary_wrappers::idempotency_primitives::StageIdempotencyKey,
    reg_case: DiscoveryProducerRegressionCase,
) -> InternalProducerStepReturn {
    let member = params.declaration.identifier();
    let min_seeder_tier = match params.declaration.inner_service_expectation() {
        DiscoveryInnerServiceExpectation::None => SettlementTierIdentifier::Soft,
        DiscoveryInnerServiceExpectation::SeederMapChainLocators(expectation) => {
            expectation.minimum_settlement_tier()
        }
    };
    let stage_plan = DiscoveryStagePlanParams::try_new(DiscoveryStagePlanParamsConstructorParams {
        configured_sources: BTreeSet::from([member]),
        admitted_peer_policy: reg_case.admitted_peer_policy,
        output_codec_kind: reg_case.output_codec_kind,
        max_candidates_per_source: params.declaration.max_candidates_per_query(),
        max_aggregated_candidates: MAX_AGGREGATED_CANDIDATE_PEERS,
        minimum_seeder_map_settlement_tier: min_seeder_tier,
    })
    .map_err(|err| DiscoveryProducerContractError {
        failed_check: DiscoveryProducerContractCheck::PreRunAcceptance,
        member,
        regression_case: Some(reg_case.clone()),
        diagnostic: err.to_string(),
    })?;

    accept_discovery(
        &AcceptDiscoveryDeps,
        AcceptDiscoveryParams {
            declarations: DiscoveryAcceptanceDeclarations::SingleMember(params.declaration.clone()),
            stage_plan_params: stage_plan.clone(),
            seeder_map_chain_service: params.seeder_map_chain_service.clone(),
        },
        AcceptDiscoveryPayload {
            query_form: reg_case.query_form,
            mode: DiscoveryAcceptanceMode::PreRunFold,
        },
    )
    .map_err(|refusal| DiscoveryProducerContractError {
        failed_check: DiscoveryProducerContractCheck::PreRunAcceptance,
        member,
        regression_case: Some(reg_case.clone()),
        diagnostic: refusal.to_string(),
    })?;

    let received_locator_forms: Vec<SwarmLocatorForm> = reg_case
        .query
        .locators()
        .iter()
        .map(SwarmLocatorProduct::form)
        .collect();
    let accepted_forms = accept_discovery(
        &AcceptDiscoveryDeps,
        AcceptDiscoveryParams {
            declarations: DiscoveryAcceptanceDeclarations::SingleMember(params.declaration.clone()),
            stage_plan_params: stage_plan.clone(),
            seeder_map_chain_service: params.seeder_map_chain_service.clone(),
        },
        AcceptDiscoveryPayload {
            query_form: reg_case.query_form,
            mode: DiscoveryAcceptanceMode::QueryReceipt(DiscoveryQueryReceiptDescriptors {
                idempotency_scope: idempotency_key.scope_kind(),
                envelope_forms: DiscoveryReceivedEnvelopeForms::Fresh {
                    declared_query_form: reg_case.query.query_form(),
                    received_locator_forms,
                },
            }),
        },
    )
    .map_err(|refusal| DiscoveryProducerContractError {
        failed_check: DiscoveryProducerContractCheck::PreRunAcceptance,
        member,
        regression_case: Some(reg_case.clone()),
        diagnostic: refusal.to_string(),
    })?;

    let Some(&expected_member_output_form) = accepted_forms.member_output_forms.get(&member) else {
        return Err(DiscoveryProducerContractError {
            failed_check: DiscoveryProducerContractCheck::PreRunAcceptance,
            member,
            regression_case: Some(reg_case),
            diagnostic: String::from("accepted_forms omitted evaluated member output form"),
        });
    };

    let primary_decoded = reg_case.query.locators()[0]
        .decode_receipt(DecodeSwarmLocatorParams {
            accepted_form: reg_case.query_form.swarm_locator_form(),
        })
        .map_err(|err| DiscoveryProducerContractError {
            failed_check: DiscoveryProducerContractCheck::PreRunAcceptance,
            member,
            regression_case: Some(reg_case.clone()),
            diagnostic: err.to_string(),
        })?;
    let primary_locator_view = primary_decoded.view;
    let expected_object_root = *primary_locator_view.target.object_root();
    for secondary in &reg_case.query.locators()[1..] {
        let secondary_decoded = secondary
            .decode_receipt(DecodeSwarmLocatorParams {
                accepted_form: secondary.form(),
            })
            .map_err(|err| DiscoveryProducerContractError {
                failed_check: DiscoveryProducerContractCheck::PreRunAcceptance,
                member,
                regression_case: Some(reg_case.clone()),
                diagnostic: err.to_string(),
            })?;
        if *secondary_decoded.view.target.object_root() != expected_object_root {
            return Err(DiscoveryProducerContractError {
                failed_check: DiscoveryProducerContractCheck::PreRunAcceptance,
                member,
                regression_case: Some(reg_case),
                diagnostic: String::from("multi-homed producer query carried divergent MerkleRoot"),
            });
        }
    }

    let seed_payload = SeedDiscoveryContractQueryPayload {
        seed_query: Some(DiscoveryContractSeedQuery {
            query: reg_case.query.clone(),
            primary_locator_view,
            expected_object_root,
            expected_member_output_form,
        }),
    };
    let seed_params = SeedDiscoveryContractQueryParams {
        declaration: params.declaration.clone(),
        stage_plan: stage_plan.clone(),
    };
    deps.fixture
        .seed_query(seed_params.clone(), seed_payload.clone())
        .map_err(|err| DiscoveryProducerContractError {
            failed_check: DiscoveryProducerContractCheck::PortInvokeSucceeded,
            member,
            regression_case: Some(reg_case.clone()),
            diagnostic: err.to_string(),
        })?;

    let batch = deps
        .port
        .invoke(
            DiscoveryPortParams {
                plan_params: stage_plan.clone(),
            },
            DiscoveryInvocationPayload {
                idempotency_key,
                envelope: DiscoveryInvocationEnvelope::Fresh(reg_case.query.clone()),
            },
        )
        .await
        .map_err(|err| DiscoveryProducerContractError {
            failed_check: DiscoveryProducerContractCheck::PortInvokeSucceeded,
            member,
            regression_case: Some(reg_case.clone()),
            diagnostic: err.to_string(),
        })?;

    let received_candidate_forms: Vec<CandidatePeerForm> = batch
        .candidates()
        .iter()
        .map(CandidatePeerProduct::form)
        .collect();
    accept_discovery(
        &AcceptDiscoveryDeps,
        AcceptDiscoveryParams {
            declarations: DiscoveryAcceptanceDeclarations::SingleMember(params.declaration.clone()),
            stage_plan_params: stage_plan.clone(),
            seeder_map_chain_service: params.seeder_map_chain_service.clone(),
        },
        AcceptDiscoveryPayload {
            query_form: reg_case.query_form,
            mode: DiscoveryAcceptanceMode::MemberBatchReceipt(
                DiscoveryMemberBatchReceiptDescriptors {
                    member: batch.source(),
                    received_output_form: batch.output_form(),
                    received_candidate_forms,
                },
            ),
        },
    )
    .map_err(|refusal| DiscoveryProducerContractError {
        failed_check: DiscoveryProducerContractCheck::BatchReceiptAccepted,
        member,
        regression_case: Some(reg_case.clone()),
        diagnostic: refusal.to_string(),
    })?;

    let expected_candidate_form = expected_member_output_form.candidate_peer_form();
    for candidate in batch.candidates() {
        let decoded = candidate
            .decode_receipt(DecodeCandidatePeerParams {
                accepted_form: expected_candidate_form,
            })
            .map_err(|err| DiscoveryProducerContractError {
                failed_check: DiscoveryProducerContractCheck::CandidateReceiptDecoded,
                member,
                regression_case: Some(reg_case.clone()),
                diagnostic: err.to_string(),
            })?;
        if decoded.view.source_id != member.source_id()
            || decoded.view.object_root != expected_object_root
        {
            return Err(DiscoveryProducerContractError {
                failed_check: DiscoveryProducerContractCheck::SourceAndRootAttribution,
                member,
                regression_case: Some(reg_case),
                diagnostic: format!(
                    "decoded candidate source {} or object root disagreed with member {}",
                    decoded.view.source_id.name(),
                    member.name()
                ),
            });
        }
    }

    let call_deps = DiscoveryCallDeps {
        members: BTreeMap::from([(member, Arc::clone(&deps.port))]),
    };
    let declarations = BTreeMap::from([(member, params.declaration.clone())]);
    for selection in [
        DiscoveryCallSelection::SingleMember(member),
        DiscoveryCallSelection::ConfiguredStageSources,
    ] {
        deps.fixture
            .seed_query(seed_params.clone(), seed_payload.clone())
            .map_err(|err| DiscoveryProducerContractError {
                failed_check: DiscoveryProducerContractCheck::FamilyCallOutputConformance,
                member,
                regression_case: Some(reg_case.clone()),
                diagnostic: err.to_string(),
            })?;
        let output = call_discovery(
            &call_deps,
            DiscoveryCallParams {
                selection,
                declarations: declarations.clone(),
                stage_plan: stage_plan.clone(),
                seeder_map_chain_service: params.seeder_map_chain_service.clone(),
            },
            DiscoveryCallPayload {
                invocation: DiscoveryInvocationPayload {
                    idempotency_key,
                    envelope: DiscoveryInvocationEnvelope::Fresh(reg_case.query.clone()),
                },
                existing_peer_set: None,
            },
        )
        .await
        .map_err(|err| DiscoveryProducerContractError {
            failed_check: DiscoveryProducerContractCheck::FamilyCallOutputConformance,
            member,
            regression_case: Some(reg_case.clone()),
            diagnostic: err.to_string(),
        })?;
        if output.expected_object_root != expected_object_root
            || output.succeeded_sources != BTreeSet::from([member])
            || output.isolated_source_failures.is_some()
            || output.candidate_peer_set.output_form() != accepted_forms.stage_output_form
        {
            return Err(DiscoveryProducerContractError {
                failed_check: DiscoveryProducerContractCheck::FamilyCallOutputConformance,
                member,
                regression_case: Some(reg_case),
                diagnostic: String::from(
                    "call_discovery output metadata or stage form disagreed with accepted_forms",
                ),
            });
        }
        let stage_candidate_form = accepted_forms.stage_output_form.candidate_peer_form();
        for stage_candidate in output.candidate_peer_set.candidates() {
            let decoded = stage_candidate
                .decode_receipt(DecodeCandidatePeerParams {
                    accepted_form: stage_candidate_form,
                })
                .map_err(|err| DiscoveryProducerContractError {
                    failed_check: DiscoveryProducerContractCheck::FamilyCallOutputConformance,
                    member,
                    regression_case: Some(reg_case.clone()),
                    diagnostic: err.to_string(),
                })?;
            if decoded.view.source_id != member.source_id()
                || decoded.view.object_root != expected_object_root
            {
                return Err(DiscoveryProducerContractError {
                    failed_check: DiscoveryProducerContractCheck::FamilyCallOutputConformance,
                    member,
                    regression_case: Some(reg_case),
                    diagnostic: String::from(
                        "stage DiscoveryCandidatePeerSet candidate disagreed in source or root attribution",
                    ),
                });
            }
        }
    }

    Ok(())
}

/// Replays persisted [`DiscoveryProducerRegressionCase`] fixtures ahead of boundary, multi-homed, and shrinking seeded `proptest` samples across every accepted query form, output codec, and admitted peer policy (`SW-02`).
pub fn run_discovery_producer_contract<'a>(
    deps: &'a DiscoveryProducerContractDeps,
    params: DiscoveryProducerContractParams,
    payload: DiscoveryProducerContractPayload,
) -> DiscoveryProducerContractFuture<'a> {
    Box::pin(async move {
        let member = params.declaration.identifier();
        let mut cases_verified = 0_usize;

        for reg_case in &payload.regression_cases {
            verify_producer_case(deps, &params, payload.idempotency_key, reg_case.clone()).await?;
            cases_verified = checked_add_producer_count(cases_verified, 1_usize, member)?;
        }

        let mut group_index = 0_u32;
        for &query_form in params.declaration.accepted_query_forms() {
            let locator_form = query_form.swarm_locator_form();
            let boundary_seed = derive_case_seed(0xA1_u8, member, group_index, 0_u32);
            let boundary_locators = build_swarm_locator_form_samples(
                locator_form,
                SwarmFormSampleParams {
                    seeded_cases: 0_u32,
                    seed: boundary_seed,
                },
            );
            for &output_codec_kind in params.declaration.supported_output_codecs() {
                for admitted_peer_policy in DiscoveryAdmittedPeerPolicy::ALL {
                    for sample in &boundary_locators {
                        let single_query = DiscoveryLocatorQuery::try_new(
                            DiscoveryLocatorQueryConstructorParams {
                                query_form,
                                locators: vec![sample.clone()],
                            },
                        )
                        .expect("boundary SwarmLocatorProduct matches query_form");
                        verify_producer_case(
                            deps,
                            &params,
                            payload.idempotency_key,
                            DiscoveryProducerRegressionCase {
                                query_form,
                                output_codec_kind,
                                admitted_peer_policy,
                                query: single_query,
                            },
                        )
                        .await?;
                        cases_verified =
                            checked_add_producer_count(cases_verified, 1_usize, member)?;
                    }

                    if let Some(first_sample) = boundary_locators.first()
                        && let Ok(decoded_first) =
                            first_sample.decode_receipt(DecodeSwarmLocatorParams {
                                accepted_form: locator_form,
                            })
                    {
                        for multi_count in [2_usize, MAX_DISCOVERY_LOCATORS_PER_QUERY] {
                            if let Some(multi_query) = build_related_multi_homed_query(
                                query_form,
                                first_sample,
                                &decoded_first.view,
                                multi_count,
                            ) {
                                verify_producer_case(
                                    deps,
                                    &params,
                                    payload.idempotency_key,
                                    DiscoveryProducerRegressionCase {
                                        query_form,
                                        output_codec_kind,
                                        admitted_peer_policy,
                                        query: multi_query,
                                    },
                                )
                                .await?;
                                cases_verified =
                                    checked_add_producer_count(cases_verified, 1_usize, member)?;
                            }
                        }
                    }

                    let make_strategy = || arb_swarm_locator_product_for_form(locator_form);
                    for case_idx in 0..params.cases_per_accepted_form {
                        let case_seed = derive_case_seed(0xA2_u8, member, group_index, case_idx);
                        let initial_locator =
                            sample_at_shrink_path(case_seed, file!(), &make_strategy, &[])
                                .expect("seeded SwarmLocatorProduct strategy generates sample");
                        let initial_query = DiscoveryLocatorQuery::try_new(
                            DiscoveryLocatorQueryConstructorParams {
                                query_form,
                                locators: vec![initial_locator],
                            },
                        )
                        .expect("seeded SwarmLocatorProduct matches query_form");
                        let initial_reg = DiscoveryProducerRegressionCase {
                            query_form,
                            output_codec_kind,
                            admitted_peer_policy,
                            query: initial_query,
                        };
                        if let Err(mut best_err) = verify_producer_case(
                            deps,
                            &params,
                            payload.idempotency_key,
                            initial_reg,
                        )
                        .await
                        {
                            let mut accepted_steps = Vec::new();
                            let mut try_complicate = false;
                            for _ in 0..32_usize {
                                let mut candidate_steps = accepted_steps.clone();
                                candidate_steps.push(if try_complicate {
                                    ShrinkReplayStep::Complicate
                                } else {
                                    ShrinkReplayStep::Simplify
                                });
                                let Some(candidate_locator) = sample_at_shrink_path(
                                    case_seed,
                                    file!(),
                                    &make_strategy,
                                    &candidate_steps,
                                ) else {
                                    break;
                                };
                                let candidate_query = DiscoveryLocatorQuery::try_new(
                                    DiscoveryLocatorQueryConstructorParams {
                                        query_form,
                                        locators: vec![candidate_locator],
                                    },
                                )
                                .expect("shrunk SwarmLocatorProduct matches query_form");
                                let candidate_reg = DiscoveryProducerRegressionCase {
                                    query_form,
                                    output_codec_kind,
                                    admitted_peer_policy,
                                    query: candidate_query,
                                };
                                match verify_producer_case(
                                    deps,
                                    &params,
                                    payload.idempotency_key,
                                    candidate_reg,
                                )
                                .await
                                {
                                    Err(shrunk_err) => {
                                        accepted_steps = candidate_steps;
                                        best_err = shrunk_err;
                                        try_complicate = false;
                                    }
                                    Ok(()) => {
                                        accepted_steps = candidate_steps;
                                        try_complicate = true;
                                    }
                                }
                            }
                            return Err(best_err);
                        }
                        cases_verified =
                            checked_add_producer_count(cases_verified, 1_usize, member)?;
                    }
                    group_index = group_index.saturating_add(1_u32);
                }
            }
        }

        Ok(DiscoveryProducerContractSuccessReturn { cases_verified })
    })
}
