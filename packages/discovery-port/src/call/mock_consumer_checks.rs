//! Malformed-locator, divergent-root, and unaccepted-descriptor verification helpers for [`super::run_discovery_consumer_contract`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use protocol_products::swarm_locators::{
    DecodeSwarmLocatorParams, SwarmCodecKind, SwarmLocatorProductConstructorParamsOverrides,
    arb_malformed_swarm_locator_product_for_form, arb_swarm_locator_product_for_form,
    build_swarm_locator_product,
};

use crate::declaration::{
    DiscoveryLocatorQuery, DiscoveryLocatorQueryConstructorParams, DiscoveryLocatorQueryForm,
};

use super::interface_contract::{
    DiscoveryConsumerContractCheck, DiscoveryConsumerContractDeps, DiscoveryConsumerContractParams,
    DiscoveryConsumerRegressionCase, DiscoveryConsumerRegressionSubject,
    InternalConsumerCountReturn,
};
use super::mock_consumer_boundaries::checked_add_consumer_count;
use super::mock_consumer_runner::{QueryValueRefusalProbe, verify_query_value_refusal};
use super::mock_proptest_shrink::{
    ShrinkReplayStep, build_conflicting_root_locator, derive_case_seed, sample_at_shrink_path,
};

/// Verifies `UnacceptedDescriptorRefusal` across every unaccepted `DiscoveryLocatorQueryForm::ALL` and `SwarmCodecKind::ALL` variant.
pub(super) async fn verify_unaccepted_descriptors(
    deps: &DiscoveryConsumerContractDeps,
    params: &DiscoveryConsumerContractParams,
    idempotency_key: StageIdempotencyKey,
    first_query_form: DiscoveryLocatorQueryForm,
    first_codec: SwarmCodecKind,
) -> InternalConsumerCountReturn {
    let member = params.declaration.identifier();
    let mut verified = 0_usize;
    for candidate_form in DiscoveryLocatorQueryForm::ALL {
        if !params.declaration.accepts_query_form(candidate_form) {
            let sample =
                build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
                    form: Some(candidate_form.swarm_locator_form()),
                    view: None,
                });
            let unaccepted_q =
                DiscoveryLocatorQuery::try_new(DiscoveryLocatorQueryConstructorParams {
                    query_form: candidate_form,
                    locators: vec![sample],
                })
                .expect("unaccepted form sample builds query");
            verify_query_value_refusal(
                deps,
                params,
                QueryValueRefusalProbe {
                    idempotency_key,
                    check: DiscoveryConsumerContractCheck::UnacceptedDescriptorRefusal,
                    output_codec_kind: first_codec,
                    query: unaccepted_q,
                    regression_case: None,
                    label: "unaccepted_query_form",
                },
            )
            .await?;
            verified = checked_add_consumer_count(verified, 1_usize, member)?;
        }
    }
    for candidate_codec in SwarmCodecKind::ALL {
        if !params.declaration.supports_output_codec(candidate_codec) {
            let sample =
                build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
                    form: Some(first_query_form.swarm_locator_form()),
                    view: None,
                });
            let q = DiscoveryLocatorQuery::try_new(DiscoveryLocatorQueryConstructorParams {
                query_form: first_query_form,
                locators: vec![sample],
            })
            .expect("accepted query form builds query");
            verify_query_value_refusal(
                deps,
                params,
                QueryValueRefusalProbe {
                    idempotency_key,
                    check: DiscoveryConsumerContractCheck::UnacceptedDescriptorRefusal,
                    output_codec_kind: candidate_codec,
                    query: q,
                    regression_case: None,
                    label: "unaccepted_output_codec",
                },
            )
            .await?;
            verified = checked_add_consumer_count(verified, 1_usize, member)?;
        }
    }
    Ok(verified)
}

/// Verifies `MalformedLocatorValueRefusal` and `DivergentMultiHomedRootRejected` with async-safe `proptest` shrinking across all accepted query forms.
pub(super) async fn verify_malformed_and_divergent_locators(
    deps: &DiscoveryConsumerContractDeps,
    params: &DiscoveryConsumerContractParams,
    idempotency_key: StageIdempotencyKey,
    first_codec: SwarmCodecKind,
) -> InternalConsumerCountReturn {
    let member = params.declaration.identifier();
    let mut verified = 0_usize;
    let mut form_idx = 0_u32;

    for &query_form in params.declaration.accepted_query_forms() {
        let locator_form = query_form.swarm_locator_form();
        let make_malformed = || arb_malformed_swarm_locator_product_for_form(locator_form);
        let make_primary = || arb_swarm_locator_product_for_form(locator_form);

        for case_idx in 0..params.cases_per_accepted_form {
            let mal_seed = derive_case_seed(0xB5_u8, member, form_idx, case_idx);
            let initial_mal = sample_at_shrink_path(mal_seed, file!(), &make_malformed, &[])
                .expect("malformed locator strategy generates sample");
            let mal_reg = DiscoveryConsumerRegressionCase {
                subject: DiscoveryConsumerRegressionSubject::MalformedLocator {
                    query_form,
                    output_codec_kind: first_codec,
                    malformed_locator: initial_mal.clone(),
                },
            };
            let mal_q = DiscoveryLocatorQuery::try_new(DiscoveryLocatorQueryConstructorParams {
                query_form,
                locators: vec![initial_mal],
            })
            .expect("malformed locator carries valid descriptor");
            if let Err(mut best_err) = verify_query_value_refusal(
                deps,
                params,
                QueryValueRefusalProbe {
                    idempotency_key,
                    check: DiscoveryConsumerContractCheck::MalformedLocatorValueRefusal,
                    output_codec_kind: first_codec,
                    query: mal_q,
                    regression_case: Some(mal_reg),
                    label: "malformed_locator",
                },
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
                    let Some(cand_mal) =
                        sample_at_shrink_path(mal_seed, file!(), &make_malformed, &next_steps)
                    else {
                        break;
                    };
                    let cand_reg = DiscoveryConsumerRegressionCase {
                        subject: DiscoveryConsumerRegressionSubject::MalformedLocator {
                            query_form,
                            output_codec_kind: first_codec,
                            malformed_locator: cand_mal.clone(),
                        },
                    };
                    let cand_q =
                        DiscoveryLocatorQuery::try_new(DiscoveryLocatorQueryConstructorParams {
                            query_form,
                            locators: vec![cand_mal],
                        })
                        .expect("shrunk malformed locator carries valid descriptor");
                    match verify_query_value_refusal(
                        deps,
                        params,
                        QueryValueRefusalProbe {
                            idempotency_key,
                            check: DiscoveryConsumerContractCheck::MalformedLocatorValueRefusal,
                            output_codec_kind: first_codec,
                            query: cand_q,
                            regression_case: Some(cand_reg),
                            label: "malformed_locator",
                        },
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
            verified = checked_add_consumer_count(verified, 1_usize, member)?;

            let div_seed = derive_case_seed(0xB6_u8, member, form_idx, case_idx);
            let primary = sample_at_shrink_path(div_seed, file!(), &make_primary, &[])
                .expect("primary locator strategy generates sample");
            let primary_view = primary
                .decode_receipt(DecodeSwarmLocatorParams {
                    accepted_form: locator_form,
                })
                .expect("generated primary locator decodes")
                .view;
            let conflicting = build_conflicting_root_locator(locator_form, &primary_view);
            let div_reg = DiscoveryConsumerRegressionCase {
                subject: DiscoveryConsumerRegressionSubject::DivergentRootTuple {
                    query_form,
                    output_codec_kind: first_codec,
                    primary_locator: primary.clone(),
                    conflicting_locator: conflicting.clone(),
                },
            };
            let div_q = DiscoveryLocatorQuery::try_new(DiscoveryLocatorQueryConstructorParams {
                query_form,
                locators: vec![primary, conflicting],
            })
            .expect("divergent-root pair shares scope and scheme_id");
            if let Err(mut best_err) = verify_query_value_refusal(
                deps,
                params,
                QueryValueRefusalProbe {
                    idempotency_key,
                    check: DiscoveryConsumerContractCheck::DivergentMultiHomedRootRejected,
                    output_codec_kind: first_codec,
                    query: div_q,
                    regression_case: Some(div_reg),
                    label: "divergent_multi_homed_root",
                },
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
                    let Some(cand_prim) =
                        sample_at_shrink_path(div_seed, file!(), &make_primary, &next_steps)
                    else {
                        break;
                    };
                    let cand_view = cand_prim
                        .decode_receipt(DecodeSwarmLocatorParams {
                            accepted_form: locator_form,
                        })
                        .expect("shrunk primary locator decodes")
                        .view;
                    let cand_conf = build_conflicting_root_locator(locator_form, &cand_view);
                    let cand_reg = DiscoveryConsumerRegressionCase {
                        subject: DiscoveryConsumerRegressionSubject::DivergentRootTuple {
                            query_form,
                            output_codec_kind: first_codec,
                            primary_locator: cand_prim.clone(),
                            conflicting_locator: cand_conf.clone(),
                        },
                    };
                    let cand_q =
                        DiscoveryLocatorQuery::try_new(DiscoveryLocatorQueryConstructorParams {
                            query_form,
                            locators: vec![cand_prim, cand_conf],
                        })
                        .expect("shrunk divergent-root pair shares scope and scheme_id");
                    match verify_query_value_refusal(
                        deps,
                        params,
                        QueryValueRefusalProbe {
                            idempotency_key,
                            check: DiscoveryConsumerContractCheck::DivergentMultiHomedRootRejected,
                            output_codec_kind: first_codec,
                            query: cand_q,
                            regression_case: Some(cand_reg),
                            label: "divergent_multi_homed_root",
                        },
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
            verified = checked_add_consumer_count(verified, 1_usize, member)?;
        }
        form_idx = form_idx.saturating_add(1_u32);
    }

    Ok(verified)
}
