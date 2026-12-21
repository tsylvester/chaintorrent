//! Reusable `test-support` four-slot consumer-contract runner [`run_ingest_consumer_contract`] verifying regression replay, accepted forms and declared bounds, unaccepted descriptors, disallowed scopes, out-of-bounds plans, and shrinking malformed-encoding `ValueRefusal` discipline.

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

use crate::declaration::{
    IngestCallBudget, IngestCallBudgetConstructorParams, IngestDeclarationError,
    IngestMemberDeclaration, IngestOperationKind, IngestStagePlanParams,
    MIN_INGEST_RETRY_BACKOFF_MILLIS, UpstreamTarballFormDescriptor,
    arb_malformed_escrow_provenance_product, arb_malformed_release_attestation_product,
    arb_malformed_upstream_tarball_product,
};
use crate::error::IngestDisposition;
use crate::port::{
    IngestInput, IngestInputFormDescriptor, IngestInvocationEnvelope, IngestPortParams,
    IngestPortPayload,
};

use super::contract_consumer_checks::{
    default_base_budget, run_outside_declared_bounds, run_unaccepted_descriptors_and_scopes,
};
use super::contract_producer::{
    boundary_plans_for, build_plan_for_declaration, check_corpus_coverage, encode_corpus_sample,
};
use super::interface::{
    IngestConsumerContractCheck, IngestConsumerContractDeps, IngestConsumerContractError,
    IngestConsumerContractFuture, IngestConsumerContractParams, IngestConsumerContractPayload,
    IngestConsumerContractSuccess, IngestConsumerRegressionCase, IngestContractSeedCorpus,
};
use super::interface_contract::{ContractPlanCase, EncodedCorpusSample, MissingCorpusCoverage};

fn build_regression_plan(
    declaration: &IngestMemberDeclaration,
    case: &IngestConsumerRegressionCase,
) -> IngestStagePlanParams {
    let (ceiling, budget) = match case.malformed_input.form_descriptor() {
        IngestInputFormDescriptor::TarballFetch(UpstreamTarballFormDescriptor::FetchRequest {
            tarball_ceiling,
            call_budget,
            ..
        }) => (tarball_ceiling, call_budget),
        IngestInputFormDescriptor::TarballFetch(
            UpstreamTarballFormDescriptor::VerifiedTarball { .. },
        )
        | IngestInputFormDescriptor::AttestationQuery(_)
        | IngestInputFormDescriptor::EscrowBinding(_) => {
            let fallback_budget = IngestCallBudget::try_new(IngestCallBudgetConstructorParams {
                deadline_millis: declaration.min_deadline_millis(),
                max_attempts: 1,
                base_backoff_millis: MIN_INGEST_RETRY_BACKOFF_MILLIS,
            })
            .unwrap_or_else(|_| {
                crate::declaration::build_ingest_call_budget(
                    crate::declaration::IngestCallBudgetConstructorParamsOverrides::default(),
                )
            });
            (declaration.min_tarball_ceiling(), fallback_budget)
        }
    };
    build_plan_for_declaration(
        declaration,
        case.operation_kind,
        case.scheme_policy,
        ceiling,
        budget,
    )
}

async fn run_regression_replay(
    deps: &IngestConsumerContractDeps,
    declaration: &IngestMemberDeclaration,
    regressions: Vec<IngestConsumerRegressionCase>,
    refusal_cases_verified: &mut usize,
) -> Result<(), IngestConsumerContractError> {
    for case in regressions {
        let plan_params = build_regression_plan(declaration, &case);
        let port_params = IngestPortParams { plan_params };
        let accepted_form = case.malformed_input.form_descriptor();
        let operation_kind = case.operation_kind;
        let outcome = deps
            .member
            .invoke(
                port_params,
                IngestPortPayload {
                    stage_idempotency_key: case.stage_idempotency_key,
                    envelope: IngestInvocationEnvelope::Fresh(case.malformed_input),
                },
            )
            .await;
        match outcome {
            Ok(_) => {
                return Err(IngestConsumerContractError::MalformedInputAdmitted {
                    check: IngestConsumerContractCheck::RegressionFixtureReplay,
                    operation_kind,
                    accepted_form,
                });
            }
            Err(error) if error.disposition() != IngestDisposition::ValueRefusal => {
                return Err(IngestConsumerContractError::WrongMalformedDisposition {
                    check: IngestConsumerContractCheck::RegressionFixtureReplay,
                    operation_kind,
                    actual_disposition: error.disposition(),
                    error: Box::new(error),
                });
            }
            Err(_) => {
                *refusal_cases_verified = refusal_cases_verified.saturating_add(1);
            }
        }
    }
    Ok(())
}

async fn run_accepted_forms_and_bounds(
    deps: &IngestConsumerContractDeps,
    declaration: &IngestMemberDeclaration,
    corpus: &IngestContractSeedCorpus,
    accepted_cases_verified: &mut usize,
) -> Result<(), IngestConsumerContractError> {
    for &policy in declaration.admitted_scheme_policies() {
        for operation_kind in IngestOperationKind::ALL {
            let plan_cases = boundary_plans_for(declaration, operation_kind, policy, corpus)
                .map_err(IngestConsumerContractError::CorpusEncoding)?;
            for (
                idx,
                ContractPlanCase {
                    plan_params,
                    execution_key,
                },
            ) in plan_cases.into_iter().enumerate()
            {
                let port_params = IngestPortParams { plan_params };
                let EncodedCorpusSample { input, .. } =
                    encode_corpus_sample(port_params, corpus, policy, idx)
                        .map_err(IngestConsumerContractError::CorpusEncoding)?;
                let outcome = deps
                    .member
                    .invoke(
                        port_params,
                        IngestPortPayload {
                            stage_idempotency_key: execution_key,
                            envelope: IngestInvocationEnvelope::Fresh(input),
                        },
                    )
                    .await;
                if let Err(error) = outcome {
                    return Err(IngestConsumerContractError::AcceptedCaseRejected {
                        check: IngestConsumerContractCheck::AcceptedFormsAndDeclaredBounds,
                        operation_kind,
                        error: Box::new(error),
                    });
                }
                *accepted_cases_verified = accepted_cases_verified.saturating_add(1);
            }
        }
    }
    Ok(())
}

fn draw_malformed_input(
    accepted_form: IngestInputFormDescriptor,
    runner: &mut TestRunner,
) -> Result<IngestInput, IngestConsumerContractError> {
    match accepted_form {
        IngestInputFormDescriptor::TarballFetch(form) => {
            let strategy = arb_malformed_upstream_tarball_product(form);
            let tree = strategy.new_tree(runner).map_err(|_| {
                IngestConsumerContractError::CorpusEncoding(
                    IngestDeclarationError::MalformedCanonicalFrame,
                )
            })?;
            Ok(IngestInput::TarballFetchRequest(tree.current()))
        }
        IngestInputFormDescriptor::AttestationQuery(form) => {
            let strategy = arb_malformed_release_attestation_product(form);
            let tree = strategy.new_tree(runner).map_err(|_| {
                IngestConsumerContractError::CorpusEncoding(
                    IngestDeclarationError::MalformedCanonicalFrame,
                )
            })?;
            Ok(IngestInput::AttestationVerificationQuery(tree.current()))
        }
        IngestInputFormDescriptor::EscrowBinding(form) => {
            let strategy = arb_malformed_escrow_provenance_product(form);
            let tree = strategy.new_tree(runner).map_err(|_| {
                IngestConsumerContractError::CorpusEncoding(
                    IngestDeclarationError::MalformedCanonicalFrame,
                )
            })?;
            Ok(IngestInput::EscrowProvenanceBindingInput(tree.current()))
        }
    }
}

async fn run_malformed_encoding_samples(
    deps: &IngestConsumerContractDeps,
    params: &IngestConsumerContractParams,
    corpus: &IngestContractSeedCorpus,
    refusal_cases_verified: &mut usize,
) -> Result<(), IngestConsumerContractError> {
    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &params.proptest_seed);
    let mut runner = TestRunner::new_with_rng(Config::default(), rng);
    let budget = default_base_budget(&params.declaration)?;
    let ceiling = params.declaration.min_tarball_ceiling();

    for &policy in params.declaration.admitted_scheme_policies() {
        for operation_kind in IngestOperationKind::ALL {
            let plan_params = build_plan_for_declaration(
                &params.declaration,
                operation_kind,
                policy,
                ceiling,
                budget,
            );
            let port_params = IngestPortParams { plan_params };
            let accepted_form = port_params.expected_input_form();
            for _ in 0..params.malformed_cases_per_form {
                let malformed_input = draw_malformed_input(accepted_form, &mut runner)?;
                let outcome = deps
                    .member
                    .invoke(
                        port_params,
                        IngestPortPayload {
                            stage_idempotency_key: corpus.stage_execution_key,
                            envelope: IngestInvocationEnvelope::Fresh(malformed_input),
                        },
                    )
                    .await;
                match outcome {
                    Ok(_) => {
                        return Err(IngestConsumerContractError::MalformedInputAdmitted {
                            check: IngestConsumerContractCheck::MalformedEncodingValueDisposition,
                            operation_kind,
                            accepted_form,
                        });
                    }
                    Err(error) if error.disposition() != IngestDisposition::ValueRefusal => {
                        return Err(IngestConsumerContractError::WrongMalformedDisposition {
                            check: IngestConsumerContractCheck::MalformedEncodingValueDisposition,
                            operation_kind,
                            actual_disposition: error.disposition(),
                            error: Box::new(error),
                        });
                    }
                    Err(_) => {
                        *refusal_cases_verified = refusal_cases_verified.saturating_add(1);
                    }
                }
            }
        }
    }
    Ok(())
}

/// Reusable `test-support` four-slot consumer-contract runner verifying regression replay, accepted forms and declared bounds, unaccepted closed descriptor variants, disallowed idempotency scopes, just-outside-declared-bound plans, and shrinking malformed-encoding `ValueRefusal` handling (`FF-01`, `PC-02`, `LC08`, `S30`).
pub fn run_ingest_consumer_contract<'a>(
    deps: &'a IngestConsumerContractDeps,
    params: IngestConsumerContractParams,
    payload: IngestConsumerContractPayload,
) -> IngestConsumerContractFuture<'a> {
    Box::pin(async move {
        if let Err(MissingCorpusCoverage {
            missing_operation,
            missing_policy,
        }) = check_corpus_coverage(&params.declaration, &payload.corpus)
        {
            return Err(IngestConsumerContractError::EmptyCorpusCoverage {
                missing_operation,
                missing_policy,
            });
        }

        let mut accepted_cases_verified: usize = 0;
        let mut refusal_cases_verified: usize = 0;

        run_regression_replay(
            deps,
            &params.declaration,
            payload.persisted_regressions,
            &mut refusal_cases_verified,
        )
        .await?;

        run_accepted_forms_and_bounds(
            deps,
            &params.declaration,
            &payload.corpus,
            &mut accepted_cases_verified,
        )
        .await?;

        run_unaccepted_descriptors_and_scopes(
            deps,
            &params.declaration,
            &payload.corpus,
            &mut refusal_cases_verified,
        )
        .await?;

        run_outside_declared_bounds(
            deps,
            &params.declaration,
            &payload.corpus,
            &mut refusal_cases_verified,
        )
        .await?;

        run_malformed_encoding_samples(deps, &params, &payload.corpus, &mut refusal_cases_verified)
            .await?;

        Ok(IngestConsumerContractSuccess {
            accepted_cases_verified,
            refusal_cases_verified,
            verified_checks: IngestConsumerContractCheck::ALL.into_iter().collect(),
        })
    })
}
