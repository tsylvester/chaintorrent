//! `#[cfg(any(test, feature = "test-support"))]` reusable four-slot consumer-contract test runner [`run_chain_consumer_contract`] over [`super::call_chain`].

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

use crate::declaration::{ChainMemberDeclaration, ChainOperation};
use crate::error::ChainDisposition;

use super::call_chain;
use super::interface::{ChainCallParams, ChainCallPayload};
use super::interface_contract::{
    BoxedContractStepReturn, ChainConsumerContractDeps, ChainConsumerContractFuture,
    ChainConsumerContractParams, ChainConsumerContractPayload, ChainConsumerContractSummary,
    ChainContractFailure, ChainContractVerificationCategory, OwnedChainCallSample,
    SeededConsumerOperationBatch,
};
use super::mock_consumer_bounds::build_boundary_pair_case;
use super::mock_consumer_cases::build_unaccepted_descriptor_case;
use super::mock_samples::arb_valid_chain_call_sample_for_declaration;
use super::mock_samples_malformed::arb_malformed_chain_call_sample_for_declaration;

fn sample_from_strategy(
    strategy: &super::interface_contract::ChainCallSampleStrategy,
    seed: [u8; 32],
) -> Option<OwnedChainCallSample> {
    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &seed);
    let mut runner = TestRunner::new_with_rng(Config::default(), rng);
    strategy
        .new_tree(&mut runner)
        .ok()
        .map(|tree| tree.current())
}

async fn check_accepted_sample(
    deps: &ChainConsumerContractDeps,
    params: &ChainConsumerContractParams,
    sample: OwnedChainCallSample,
    category: ChainContractVerificationCategory,
) -> BoxedContractStepReturn {
    let operation = sample.operation();
    let call_params = ChainCallParams {
        identifier: params.identifier,
        endpoint_ordinal: params.endpoint_ordinal,
        plan_params: sample.plan_params.clone(),
        input_forms: sample.input_forms,
    };
    let call_payload = ChainCallPayload {
        observation_context: sample.observation_context,
        envelope: sample.input.as_fresh_envelope(),
    };
    let outcome = call_chain(&deps.call_deps, call_params, call_payload).await;
    match outcome {
        Ok(_) => {
            if !sample.verify_single_use_intact(true) {
                return Err(Box::new(ChainContractFailure::AcceptedSampleRejected {
                    category,
                    operation,
                    disposition: ChainDisposition::ValueRefusal,
                }));
            }
            Ok(())
        }
        Err(err) => Err(Box::new(ChainContractFailure::AcceptedSampleRejected {
            category,
            operation,
            disposition: err.disposition(),
        })),
    }
}

async fn check_malformed_sample(
    deps: &ChainConsumerContractDeps,
    params: &ChainConsumerContractParams,
    sample: OwnedChainCallSample,
) -> BoxedContractStepReturn {
    let operation = sample.operation();
    let call_params = ChainCallParams {
        identifier: params.identifier,
        endpoint_ordinal: params.endpoint_ordinal,
        plan_params: sample.plan_params.clone(),
        input_forms: sample.input_forms,
    };
    let call_payload = ChainCallPayload {
        observation_context: sample.observation_context,
        envelope: sample.input.as_fresh_envelope(),
    };
    let outcome = call_chain(&deps.call_deps, call_params, call_payload).await;
    match outcome {
        Ok(_) => Err(Box::new(
            ChainContractFailure::MalformedSampleMisclassified {
                operation,
                actual_disposition: None,
            },
        )),
        Err(err) => {
            if err.disposition() != ChainDisposition::ValueRefusal
                || !sample.verify_single_use_intact(false)
            {
                return Err(Box::new(
                    ChainContractFailure::MalformedSampleMisclassified {
                        operation,
                        actual_disposition: Some(err.disposition()),
                    },
                ));
            }
            Ok(())
        }
    }
}

async fn check_unaccepted_descriptor(
    deps: &ChainConsumerContractDeps,
    params: &ChainConsumerContractParams,
    decl: &ChainMemberDeclaration,
    operation: ChainOperation,
) -> BoxedContractStepReturn {
    let case = build_unaccepted_descriptor_case(decl, operation);
    let call_params = ChainCallParams {
        identifier: params.identifier,
        endpoint_ordinal: params.endpoint_ordinal,
        plan_params: case.sample.plan_params.clone(),
        input_forms: case.sample.input_forms,
    };
    let call_payload = ChainCallPayload {
        observation_context: case.sample.observation_context,
        envelope: case.sample.input.as_fresh_envelope(),
    };
    match call_chain(&deps.call_deps, call_params, call_payload).await {
        Ok(_) => Err(Box::new(
            ChainContractFailure::UnacceptedDescriptorPermitted {
                operation,
                slot: case.slot,
            },
        )),
        Err(_) => Ok(()),
    }
}

async fn check_boundary_pair(
    deps: &ChainConsumerContractDeps,
    params: &ChainConsumerContractParams,
    decl: &ChainMemberDeclaration,
    operation: ChainOperation,
) -> BoxedContractStepReturn {
    let pair = build_boundary_pair_case(decl, operation);
    check_accepted_sample(
        deps,
        params,
        pair.inclusive_valid,
        ChainContractVerificationCategory::DeclaredBoundInclusivePass,
    )
    .await?;

    let invalid_params = ChainCallParams {
        identifier: params.identifier,
        endpoint_ordinal: params.endpoint_ordinal,
        plan_params: pair.adjacent_invalid.plan_params.clone(),
        input_forms: pair.adjacent_invalid.input_forms,
    };
    let invalid_payload = ChainCallPayload {
        observation_context: pair.adjacent_invalid.observation_context,
        envelope: pair.adjacent_invalid.input.as_fresh_envelope(),
    };
    match call_chain(&deps.call_deps, invalid_params, invalid_payload).await {
        Ok(_) => Err(Box::new(ChainContractFailure::BoundaryViolationPermitted {
            operation,
            slot: pair.slot,
        })),
        Err(_) => Ok(()),
    }
}

/// Reusable four-slot consumer-contract test runner verifying accepted forms, unaccepted closed descriptor rejection, inclusive/out-of-bounds boundary pairs, and malformed-encoding `ValueRefusal` while preserving single-use borrow custody.
pub fn run_chain_consumer_contract<'a>(
    deps: &'a ChainConsumerContractDeps,
    params: ChainConsumerContractParams,
    payload: ChainConsumerContractPayload,
) -> ChainConsumerContractFuture<'a> {
    Box::pin(async move {
        if params.covered_operations.is_empty() {
            return Err(ChainContractFailure::EmptyOperationCoverage);
        }
        if params
            .covered_operations
            .contains(&ChainOperation::ReadServiceDeclaration)
        {
            return Err(ChainContractFailure::PreFoldOperationDisallowed {
                operation: ChainOperation::ReadServiceDeclaration,
            });
        }
        if params.seeded_cases_per_operation == 0 {
            return Err(ChainContractFailure::ZeroSeededCaseCount);
        }
        let Some(decl) = deps
            .call_deps
            .endpoint_declaration(params.identifier, params.endpoint_ordinal)
            .cloned()
        else {
            return Err(ChainContractFailure::UnconfiguredTargetEndpoint {
                identifier: params.identifier,
                endpoint_ordinal: params.endpoint_ordinal,
            });
        };

        let mut accepted_cases_verified = 0_usize;
        let mut descriptor_refusals_verified = 0_usize;
        let mut boundary_pairs_verified = 0_usize;
        let mut malformed_value_refusals_verified = 0_usize;

        for fixture in &payload.regression_fixtures {
            if fixture.identifier != params.identifier
                || !params.covered_operations.contains(&fixture.operation)
            {
                continue;
            }
            match fixture.category {
                ChainContractVerificationCategory::AcceptedFormExecution => {
                    let sample = {
                        let strat =
                            arb_valid_chain_call_sample_for_declaration(&decl, fixture.operation);
                        sample_from_strategy(&strat, fixture.seed)
                    };
                    if let Some(sample) = sample {
                        check_accepted_sample(deps, &params, sample, fixture.category)
                            .await
                            .map_err(|boxed| *boxed)?;
                        accepted_cases_verified = accepted_cases_verified.saturating_add(1);
                    }
                }
                ChainContractVerificationCategory::UnacceptedDescriptorRejection => {
                    check_unaccepted_descriptor(deps, &params, &decl, fixture.operation)
                        .await
                        .map_err(|boxed| *boxed)?;
                    descriptor_refusals_verified = descriptor_refusals_verified.saturating_add(1);
                }
                ChainContractVerificationCategory::DeclaredBoundInclusivePass
                | ChainContractVerificationCategory::OutOfBoundsAdjacentRejection => {
                    check_boundary_pair(deps, &params, &decl, fixture.operation)
                        .await
                        .map_err(|boxed| *boxed)?;
                    boundary_pairs_verified = boundary_pairs_verified.saturating_add(1);
                }
                ChainContractVerificationCategory::MalformedEncodingValueRefusal => {
                    let sample = {
                        let strat = arb_malformed_chain_call_sample_for_declaration(
                            &decl,
                            fixture.operation,
                        );
                        sample_from_strategy(&strat, fixture.seed)
                    };
                    if let Some(sample) = sample {
                        check_malformed_sample(deps, &params, sample)
                            .await
                            .map_err(|boxed| *boxed)?;
                        malformed_value_refusals_verified =
                            malformed_value_refusals_verified.saturating_add(1);
                    }
                }
            }
        }

        let seeded_batches: Vec<SeededConsumerOperationBatch> = {
            let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &params.deterministic_seed);
            let mut runner = TestRunner::new_with_rng(Config::default(), rng);
            let mut batches = Vec::with_capacity(params.covered_operations.len());
            for &operation in &params.covered_operations {
                let valid_strat = arb_valid_chain_call_sample_for_declaration(&decl, operation);
                let mut valid_samples =
                    Vec::with_capacity(usize::from(params.seeded_cases_per_operation));
                for _ in 0..params.seeded_cases_per_operation {
                    if let Ok(tree) = valid_strat.new_tree(&mut runner) {
                        valid_samples.push(tree.current());
                    }
                }
                let malformed_strat =
                    arb_malformed_chain_call_sample_for_declaration(&decl, operation);
                let mut malformed_samples =
                    Vec::with_capacity(usize::from(params.seeded_cases_per_operation));
                for _ in 0..params.seeded_cases_per_operation {
                    if let Ok(tree) = malformed_strat.new_tree(&mut runner) {
                        malformed_samples.push(tree.current());
                    }
                }
                batches.push(SeededConsumerOperationBatch {
                    operation,
                    valid_samples,
                    malformed_samples,
                });
            }
            batches
        };

        for batch in seeded_batches {
            for sample in batch.valid_samples {
                check_accepted_sample(
                    deps,
                    &params,
                    sample,
                    ChainContractVerificationCategory::AcceptedFormExecution,
                )
                .await
                .map_err(|boxed| *boxed)?;
                accepted_cases_verified = accepted_cases_verified.saturating_add(1);
            }

            check_unaccepted_descriptor(deps, &params, &decl, batch.operation)
                .await
                .map_err(|boxed| *boxed)?;
            descriptor_refusals_verified = descriptor_refusals_verified.saturating_add(1);

            check_boundary_pair(deps, &params, &decl, batch.operation)
                .await
                .map_err(|boxed| *boxed)?;
            boundary_pairs_verified = boundary_pairs_verified.saturating_add(1);

            for sample in batch.malformed_samples {
                check_malformed_sample(deps, &params, sample)
                    .await
                    .map_err(|boxed| *boxed)?;
                malformed_value_refusals_verified =
                    malformed_value_refusals_verified.saturating_add(1);
            }
        }

        Ok(ChainConsumerContractSummary {
            identifier: params.identifier,
            accepted_cases_verified,
            descriptor_refusals_verified,
            boundary_pairs_verified,
            malformed_value_refusals_verified,
        })
    })
}
