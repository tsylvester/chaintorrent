//! Reusable four-slot consumer-contract and bounded-descriptor-refusal test runner [`run_discovery_consumer_contract`], check spellings, error formatting, and shrinking refusal verification for [`super`].

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt::{Display, Formatter};
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::swarm_locators::{
    DecodeSwarmLocatorParams, SwarmCodecKind, SwarmLocatorProduct,
    arb_swarm_locator_product_for_form,
};

use crate::acceptance::{
    AcceptDiscoveryDeps, AcceptDiscoveryParams, AcceptDiscoveryPayload,
    DiscoveryAcceptanceDeclarations, DiscoveryAcceptanceMode, DiscoveryQueryReceiptDescriptors,
    DiscoveryReceivedEnvelopeForms, accept_discovery,
};
use crate::declaration::{
    DiscoveryAdmittedPeerPolicy, DiscoveryInnerServiceExpectation, DiscoveryInvocationEnvelope,
    DiscoveryInvocationPayload, DiscoveryLocatorQuery, DiscoveryLocatorQueryConstructorParams,
    DiscoveryLocatorQueryForm, DiscoveryMemberOutputForm, DiscoveryStagePlanParams,
    DiscoveryStagePlanParamsConstructorParams, MAX_AGGREGATED_CANDIDATE_PEERS,
};
use crate::error::DiscoveryDisposition;
use crate::port::DiscoveryPortParams;

use super::call_discovery;
use super::interface::{
    DiscoveryCallDeps, DiscoveryCallParams, DiscoveryCallPayload, DiscoveryCallSelection,
};
use super::interface_contract::{
    DiscoveryConsumerContractCheck, DiscoveryConsumerContractDeps, DiscoveryConsumerContractError,
    DiscoveryConsumerContractFuture, DiscoveryConsumerContractParams,
    DiscoveryConsumerContractPayload, DiscoveryConsumerContractSuccessReturn,
    DiscoveryConsumerRegressionCase, DiscoveryConsumerRegressionSubject,
    DiscoveryContractSeedQuery, InternalConsumerStepReturn, SeedDiscoveryContractQueryParams,
    SeedDiscoveryContractQueryPayload,
};
use super::mock_consumer_boundaries::{
    checked_add_consumer_count, verify_declared_boundary_extremes,
};
use super::mock_consumer_checks::{
    verify_malformed_and_divergent_locators, verify_unaccepted_descriptors,
};
use super::mock_consumer_guards::verify_unselected_and_resume_guards;
use super::mock_proptest_shrink::{
    ShrinkReplayStep, build_related_multi_homed_query, derive_case_seed, sample_at_shrink_path,
};

impl DiscoveryConsumerContractCheck {
    /// Complete ordered array of all `6` closed [`DiscoveryConsumerContractCheck`] variants in ascending declaration order.
    pub const ALL: [Self; 6] = [
        Self::AcceptedFormsSucceed,
        Self::UnacceptedDescriptorRefusal,
        Self::UnselectedMemberAndResumeGuard,
        Self::DeclaredBoundaryExtremes,
        Self::MalformedLocatorValueRefusal,
        Self::DivergentMultiHomedRootRejected,
    ];

    /// Total canonical lowercase snake-case spelling for this consumer-contract check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AcceptedFormsSucceed => "accepted_forms_succeed",
            Self::UnacceptedDescriptorRefusal => "unaccepted_descriptor_refusal",
            Self::UnselectedMemberAndResumeGuard => "unselected_member_and_resume_guard",
            Self::DeclaredBoundaryExtremes => "declared_boundary_extremes",
            Self::MalformedLocatorValueRefusal => "malformed_locator_value_refusal",
            Self::DivergentMultiHomedRootRejected => "divergent_multi_homed_root_rejected",
        }
    }
}

impl Display for DiscoveryConsumerContractError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "discovery consumer contract check {} failed for member {}: {}",
            self.failed_check.name(),
            self.member.name(),
            self.diagnostic
        )
    }
}

impl Error for DiscoveryConsumerContractError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}

pub(super) fn default_single_member_stage_plan(
    params: &DiscoveryConsumerContractParams,
    output_codec_kind: SwarmCodecKind,
) -> DiscoveryStagePlanParams {
    let member = params.declaration.identifier();
    let min_tier = match params.declaration.inner_service_expectation() {
        DiscoveryInnerServiceExpectation::None => SettlementTierIdentifier::Soft,
        DiscoveryInnerServiceExpectation::SeederMapChainLocators(expectation) => {
            expectation.minimum_settlement_tier()
        }
    };
    DiscoveryStagePlanParams::try_new(DiscoveryStagePlanParamsConstructorParams {
        configured_sources: BTreeSet::from([member]),
        admitted_peer_policy: DiscoveryAdmittedPeerPolicy::GlobalUnicast,
        output_codec_kind,
        max_candidates_per_source: params.declaration.max_candidates_per_query(),
        max_aggregated_candidates: MAX_AGGREGATED_CANDIDATE_PEERS,
        minimum_seeder_map_settlement_tier: min_tier,
    })
    .expect("single-member consumer stage plan satisfies bounds")
}

async fn verify_accepted_consumer_query(
    deps: &DiscoveryConsumerContractDeps,
    params: &DiscoveryConsumerContractParams,
    idempotency_key: StageIdempotencyKey,
    query_form: DiscoveryLocatorQueryForm,
    output_codec_kind: SwarmCodecKind,
    query: DiscoveryLocatorQuery,
) -> InternalConsumerStepReturn {
    let member = params.declaration.identifier();
    let reg_case = DiscoveryConsumerRegressionCase {
        subject: DiscoveryConsumerRegressionSubject::AcceptedQuery {
            query_form,
            output_codec_kind,
            query: query.clone(),
        },
    };
    let stage_plan = default_single_member_stage_plan(params, output_codec_kind);
    let locator_forms = query
        .locators()
        .iter()
        .map(SwarmLocatorProduct::form)
        .collect();
    accept_discovery(
        &AcceptDiscoveryDeps,
        AcceptDiscoveryParams {
            declarations: DiscoveryAcceptanceDeclarations::SingleMember(params.declaration.clone()),
            stage_plan_params: stage_plan.clone(),
            seeder_map_chain_service: params.seeder_map_chain_service.clone(),
        },
        AcceptDiscoveryPayload {
            query_form,
            mode: DiscoveryAcceptanceMode::QueryReceipt(DiscoveryQueryReceiptDescriptors {
                idempotency_scope: idempotency_key.scope_kind(),
                envelope_forms: DiscoveryReceivedEnvelopeForms::Fresh {
                    declared_query_form: query.query_form(),
                    received_locator_forms: locator_forms,
                },
            }),
        },
    )
    .map_err(|refusal| DiscoveryConsumerContractError {
        failed_check: DiscoveryConsumerContractCheck::AcceptedFormsSucceed,
        member,
        regression_case: Some(reg_case.clone()),
        diagnostic: refusal.to_string(),
    })?;

    let decoded = query.locators()[0]
        .decode_receipt(DecodeSwarmLocatorParams {
            accepted_form: query_form.swarm_locator_form(),
        })
        .map_err(|err| DiscoveryConsumerContractError {
            failed_check: DiscoveryConsumerContractCheck::AcceptedFormsSucceed,
            member,
            regression_case: Some(reg_case.clone()),
            diagnostic: err.to_string(),
        })?;
    let expected_root = *decoded.view.target.object_root();
    let expected_member_output_form = DiscoveryMemberOutputForm::from_member_policy(
        member,
        params.declaration.emission_policy(),
        query_form.scheme_id(),
        output_codec_kind,
    );
    let seed_params = SeedDiscoveryContractQueryParams {
        declaration: params.declaration.clone(),
        stage_plan: stage_plan.clone(),
    };
    let seed_payload = SeedDiscoveryContractQueryPayload {
        seed_query: Some(DiscoveryContractSeedQuery {
            query: query.clone(),
            primary_locator_view: decoded.view,
            expected_object_root: expected_root,
            expected_member_output_form,
        }),
    };
    deps.fixture
        .seed_query(seed_params.clone(), seed_payload.clone())
        .map_err(|err| DiscoveryConsumerContractError {
            failed_check: DiscoveryConsumerContractCheck::AcceptedFormsSucceed,
            member,
            regression_case: Some(reg_case.clone()),
            diagnostic: err.to_string(),
        })?;
    deps.port
        .invoke(
            DiscoveryPortParams {
                plan_params: stage_plan.clone(),
            },
            DiscoveryInvocationPayload {
                idempotency_key,
                envelope: DiscoveryInvocationEnvelope::Fresh(query.clone()),
            },
        )
        .await
        .map_err(|err| DiscoveryConsumerContractError {
            failed_check: DiscoveryConsumerContractCheck::AcceptedFormsSucceed,
            member,
            regression_case: Some(reg_case.clone()),
            diagnostic: err.to_string(),
        })?;

    deps.fixture
        .seed_query(seed_params, seed_payload)
        .map_err(|err| DiscoveryConsumerContractError {
            failed_check: DiscoveryConsumerContractCheck::AcceptedFormsSucceed,
            member,
            regression_case: Some(reg_case.clone()),
            diagnostic: err.to_string(),
        })?;
    let call_deps = DiscoveryCallDeps {
        members: BTreeMap::from([(member, Arc::clone(&deps.port))]),
    };
    call_discovery(
        &call_deps,
        DiscoveryCallParams {
            selection: DiscoveryCallSelection::SingleMember(member),
            declarations: BTreeMap::from([(member, params.declaration.clone())]),
            stage_plan,
            seeder_map_chain_service: params.seeder_map_chain_service.clone(),
        },
        DiscoveryCallPayload {
            invocation: DiscoveryInvocationPayload {
                idempotency_key,
                envelope: DiscoveryInvocationEnvelope::Fresh(query),
            },
            existing_peer_set: None,
        },
    )
    .await
    .map_err(|err| DiscoveryConsumerContractError {
        failed_check: DiscoveryConsumerContractCheck::AcceptedFormsSucceed,
        member,
        regression_case: Some(reg_case),
        diagnostic: err.to_string(),
    })?;
    Ok(())
}

pub(super) struct QueryValueRefusalProbe<'a> {
    pub(super) idempotency_key: StageIdempotencyKey,
    pub(super) check: DiscoveryConsumerContractCheck,
    pub(super) output_codec_kind: SwarmCodecKind,
    pub(super) query: DiscoveryLocatorQuery,
    pub(super) regression_case: Option<DiscoveryConsumerRegressionCase>,
    pub(super) label: &'a str,
}

pub(super) async fn verify_query_value_refusal(
    deps: &DiscoveryConsumerContractDeps,
    params: &DiscoveryConsumerContractParams,
    probe: QueryValueRefusalProbe<'_>,
) -> InternalConsumerStepReturn {
    let QueryValueRefusalProbe {
        idempotency_key,
        check,
        output_codec_kind,
        query,
        regression_case,
        label,
    } = probe;
    let member = params.declaration.identifier();
    let stage_plan = default_single_member_stage_plan(params, output_codec_kind);
    deps.fixture
        .seed_query(
            SeedDiscoveryContractQueryParams {
                declaration: params.declaration.clone(),
                stage_plan: stage_plan.clone(),
            },
            SeedDiscoveryContractQueryPayload { seed_query: None },
        )
        .map_err(|err| DiscoveryConsumerContractError {
            failed_check: check,
            member,
            regression_case: regression_case.clone(),
            diagnostic: err.to_string(),
        })?;
    let port_out = deps
        .port
        .invoke(
            DiscoveryPortParams {
                plan_params: stage_plan.clone(),
            },
            DiscoveryInvocationPayload {
                idempotency_key,
                envelope: DiscoveryInvocationEnvelope::Fresh(query.clone()),
            },
        )
        .await;
    match port_out {
        Err(err) if err.disposition() == DiscoveryDisposition::ValueRefusal => {}
        Ok(_) | Err(_) => {
            return Err(DiscoveryConsumerContractError {
                failed_check: check,
                member,
                regression_case,
                diagnostic: format!("{label}: IDiscoveryPort::invoke did not return ValueRefusal"),
            });
        }
    }

    let call_deps = DiscoveryCallDeps {
        members: BTreeMap::from([(member, Arc::clone(&deps.port))]),
    };
    let call_out = call_discovery(
        &call_deps,
        DiscoveryCallParams {
            selection: DiscoveryCallSelection::SingleMember(member),
            declarations: BTreeMap::from([(member, params.declaration.clone())]),
            stage_plan,
            seeder_map_chain_service: params.seeder_map_chain_service.clone(),
        },
        DiscoveryCallPayload {
            invocation: DiscoveryInvocationPayload {
                idempotency_key,
                envelope: DiscoveryInvocationEnvelope::Fresh(query),
            },
            existing_peer_set: None,
        },
    )
    .await;
    match call_out {
        Err(err) if err.disposition() == DiscoveryDisposition::ValueRefusal => Ok(()),
        Ok(_) | Err(_) => Err(DiscoveryConsumerContractError {
            failed_check: check,
            member,
            regression_case,
            diagnostic: format!("{label}: call_discovery did not return ValueRefusal"),
        }),
    }
}

/// Replays persisted [`DiscoveryConsumerRegressionCase`] fixtures ahead of accepted-form, unaccepted-descriptor, unselected-member and `ResumeByKey` / scope-guard, declared boundary-extreme, shrinking malformed-locator, and divergent multi-homed `MerkleRoot` checks (`SW-02`).
pub fn run_discovery_consumer_contract<'a>(
    deps: &'a DiscoveryConsumerContractDeps,
    params: DiscoveryConsumerContractParams,
    payload: DiscoveryConsumerContractPayload,
) -> DiscoveryConsumerContractFuture<'a> {
    Box::pin(async move {
        let member = params.declaration.identifier();
        let mut cases_verified = 0_usize;

        for reg_case in &payload.regression_cases {
            match &reg_case.subject {
                DiscoveryConsumerRegressionSubject::AcceptedQuery {
                    query_form,
                    output_codec_kind,
                    query,
                } => {
                    verify_accepted_consumer_query(
                        deps,
                        &params,
                        payload.idempotency_key,
                        *query_form,
                        *output_codec_kind,
                        query.clone(),
                    )
                    .await?;
                }
                DiscoveryConsumerRegressionSubject::MalformedLocator {
                    query_form,
                    output_codec_kind,
                    malformed_locator,
                } => {
                    let q =
                        DiscoveryLocatorQuery::try_new(DiscoveryLocatorQueryConstructorParams {
                            query_form: *query_form,
                            locators: vec![malformed_locator.clone()],
                        })
                        .map_err(|err| {
                            DiscoveryConsumerContractError {
                                failed_check:
                                    DiscoveryConsumerContractCheck::MalformedLocatorValueRefusal,
                                member,
                                regression_case: Some(reg_case.clone()),
                                diagnostic: err.to_string(),
                            }
                        })?;
                    verify_query_value_refusal(
                        deps,
                        &params,
                        QueryValueRefusalProbe {
                            idempotency_key: payload.idempotency_key,
                            check: DiscoveryConsumerContractCheck::MalformedLocatorValueRefusal,
                            output_codec_kind: *output_codec_kind,
                            query: q,
                            regression_case: Some(reg_case.clone()),
                            label: "replayed_malformed_locator",
                        },
                    )
                    .await?;
                }
                DiscoveryConsumerRegressionSubject::DivergentRootTuple {
                    query_form,
                    output_codec_kind,
                    primary_locator,
                    conflicting_locator,
                } => {
                    let q =
                        DiscoveryLocatorQuery::try_new(DiscoveryLocatorQueryConstructorParams {
                            query_form: *query_form,
                            locators: vec![primary_locator.clone(), conflicting_locator.clone()],
                        })
                        .map_err(|err| {
                            DiscoveryConsumerContractError {
                                failed_check:
                                    DiscoveryConsumerContractCheck::DivergentMultiHomedRootRejected,
                                member,
                                regression_case: Some(reg_case.clone()),
                                diagnostic: err.to_string(),
                            }
                        })?;
                    verify_query_value_refusal(
                        deps,
                        &params,
                        QueryValueRefusalProbe {
                            idempotency_key: payload.idempotency_key,
                            check: DiscoveryConsumerContractCheck::DivergentMultiHomedRootRejected,
                            output_codec_kind: *output_codec_kind,
                            query: q,
                            regression_case: Some(reg_case.clone()),
                            label: "replayed_divergent_root_tuple",
                        },
                    )
                    .await?;
                }
            }
            cases_verified = checked_add_consumer_count(cases_verified, 1_usize, member)?;
        }

        let first_query_form = *params
            .declaration
            .accepted_query_forms()
            .iter()
            .next()
            .expect("validated DiscoveryDeclaration has accepted_query_forms");
        let first_codec = *params
            .declaration
            .supported_output_codecs()
            .iter()
            .next()
            .expect("validated DiscoveryDeclaration has supported_output_codecs");

        // 1. AcceptedFormsSucceed (single- and related multi-homed queries with shrinking).
        let mut group_idx = 0_u32;
        for &query_form in params.declaration.accepted_query_forms() {
            let locator_form = query_form.swarm_locator_form();
            let make_valid = || arb_swarm_locator_product_for_form(locator_form);
            for &output_codec_kind in params.declaration.supported_output_codecs() {
                for case_idx in 0..params.cases_per_accepted_form {
                    let seed = derive_case_seed(0xB1_u8, member, group_idx, case_idx);
                    let initial = sample_at_shrink_path(seed, file!(), &make_valid, &[])
                        .expect("valid SwarmLocatorProduct strategy generates sample");
                    let single_q =
                        DiscoveryLocatorQuery::try_new(DiscoveryLocatorQueryConstructorParams {
                            query_form,
                            locators: vec![initial.clone()],
                        })
                        .expect("generated locator matches query_form");
                    if let Err(mut best_err) = verify_accepted_consumer_query(
                        deps,
                        &params,
                        payload.idempotency_key,
                        query_form,
                        output_codec_kind,
                        single_q,
                    )
                    .await
                    {
                        let mut steps = Vec::new();
                        let mut complicate = false;
                        for _ in 0..32_usize {
                            let mut next_steps = steps.clone();
                            next_steps.push(if complicate {
                                ShrinkReplayStep::Complicate
                            } else {
                                ShrinkReplayStep::Simplify
                            });
                            let Some(cand) =
                                sample_at_shrink_path(seed, file!(), &make_valid, &next_steps)
                            else {
                                break;
                            };
                            let cand_q = DiscoveryLocatorQuery::try_new(
                                DiscoveryLocatorQueryConstructorParams {
                                    query_form,
                                    locators: vec![cand],
                                },
                            )
                            .expect("shrunk locator matches query_form");
                            match verify_accepted_consumer_query(
                                deps,
                                &params,
                                payload.idempotency_key,
                                query_form,
                                output_codec_kind,
                                cand_q,
                            )
                            .await
                            {
                                Err(shrunk_err) => {
                                    steps = next_steps;
                                    best_err = shrunk_err;
                                    complicate = false;
                                }
                                Ok(()) => {
                                    steps = next_steps;
                                    complicate = true;
                                }
                            }
                        }
                        return Err(best_err);
                    }
                    cases_verified = checked_add_consumer_count(cases_verified, 1_usize, member)?;

                    if let Ok(decoded_initial) = initial.decode_receipt(DecodeSwarmLocatorParams {
                        accepted_form: locator_form,
                    }) && let Some(multi_q) = build_related_multi_homed_query(
                        query_form,
                        &initial,
                        &decoded_initial.view,
                        2,
                    ) {
                        verify_accepted_consumer_query(
                            deps,
                            &params,
                            payload.idempotency_key,
                            query_form,
                            output_codec_kind,
                            multi_q,
                        )
                        .await?;
                        cases_verified =
                            checked_add_consumer_count(cases_verified, 1_usize, member)?;
                    }
                }
                group_idx = group_idx.saturating_add(1_u32);
            }
        }

        // 2. UnacceptedDescriptorRefusal across DiscoveryLocatorQueryForm::ALL and SwarmCodecKind::ALL.
        let unaccepted_count = verify_unaccepted_descriptors(
            deps,
            &params,
            payload.idempotency_key,
            first_query_form,
            first_codec,
        )
        .await?;
        cases_verified = checked_add_consumer_count(cases_verified, unaccepted_count, member)?;

        // 3. UnselectedMemberAndResumeGuard.
        let guard_count = verify_unselected_and_resume_guards(
            deps,
            &params,
            payload.idempotency_key,
            first_query_form,
            first_codec,
        )
        .await?;
        cases_verified = checked_add_consumer_count(cases_verified, guard_count, member)?;

        // 4. DeclaredBoundaryExtremes.
        let boundary_count =
            verify_declared_boundary_extremes(deps, &params, payload.idempotency_key).await?;
        cases_verified = checked_add_consumer_count(cases_verified, boundary_count, member)?;

        // 5. MalformedLocatorValueRefusal and 6. DivergentMultiHomedRootRejected (with shrinking).
        let malformed_and_divergent_count = verify_malformed_and_divergent_locators(
            deps,
            &params,
            payload.idempotency_key,
            first_codec,
        )
        .await?;
        cases_verified =
            checked_add_consumer_count(cases_verified, malformed_and_divergent_count, member)?;

        Ok(DiscoveryConsumerContractSuccessReturn { cases_verified })
    })
}
