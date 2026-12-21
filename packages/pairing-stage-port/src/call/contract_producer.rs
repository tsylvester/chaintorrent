//! Reusable four-slot `Send`-future producer-contract runner (`run_pairing_stage_producer_contract`) verifying fold-time acceptance, output receipt-decoder conformance, single-use `dk_pair` `OutputEmission` custody, and `CustodyProtected` `envelope_secrets` round-trip confinement (`IW-05`, `XA-02`, `X33`).

use crate::declaration::{MIN_PAIRING_SESSION_NONCE, PairingStagePlanParams};

use super::call_dispatch::invoke_pairing_stage;
use super::contract_producer_checks::{
    check_for_session_form, verify_fold_acceptance, verify_output_conformance,
};
use super::contract_session_chain::{
    ChainedPrepFailure, ChainedSessionPrepParams, prepare_chained_session_payload,
};
use super::contract_shared::{
    SessionSeedBundle, advance_session_seed_bundle_shrink, derive_case_seed,
    enumerate_admitted_plan_combinations, materialize_session_seed_bundle,
    validate_contract_config,
};
use super::interface::{PairingStageCallDeps, PairingStageCallParams};
use super::interface_contract::{
    MAX_PAIRING_SHRINK_STEPS, PAIRING_CONTRACT_SEED_BYTES, PairingProducerRegressionCase,
    PairingStageProducerContractError, PairingStageProducerContractFn,
    PairingStageProducerContractFuture, PairingStageProducerContractParams,
    PairingStageProducerContractPayload, PairingStageProducerContractSuccessReturn,
};

async fn evaluate_single_producer_sample(
    deps: &PairingStageCallDeps,
    params: &PairingStageProducerContractParams,
    regression: &PairingProducerRegressionCase,
    bundle: SessionSeedBundle,
) -> Result<(), Box<PairingStageProducerContractError>> {
    verify_fold_acceptance(params, regression)?;
    let prepared = prepare_chained_session_payload(
        deps,
        ChainedSessionPrepParams {
            identifier: params.identifier,
            declaration: &params.declaration,
            plan_params: &regression.plan_params,
            observed_admission_tier: regression.observed_admission_tier,
            explicit_session_nonce: regression.explicit_session_nonce,
            minimum_unspent_session_nonce: MIN_PAIRING_SESSION_NONCE,
        },
        bundle,
    )
    .await
    .map_err(|failure| match failure {
        ChainedPrepFailure::Generator(detail) => {
            PairingStageProducerContractError::GeneratorFailure { detail }
        }
        ChainedPrepFailure::UpstreamCall {
            session_form,
            error,
        } => PairingStageProducerContractError::CallFailedOnAcceptedInput {
            check: check_for_session_form(session_form),
            minimized_regression: Box::new(regression.clone()),
            error: *error,
        },
        ChainedPrepFailure::UpstreamWrongOutputKind {
            session_form,
            expected_kind,
            actual_kind,
        } => PairingStageProducerContractError::UnexpectedOutputSessionKind {
            check: check_for_session_form(session_form),
            minimized_regression: Box::new(regression.clone()),
            expected_kind,
            actual_kind,
        },
    })?;

    let output = invoke_pairing_stage(
        deps,
        PairingStageCallParams {
            identifier: params.identifier,
            plan_params: regression.plan_params.clone(),
        },
        prepared.payload,
    )
    .await
    .map_err(
        |error| PairingStageProducerContractError::CallFailedOnAcceptedInput {
            check: check_for_session_form(regression.plan_params.session_form()),
            minimized_regression: Box::new(regression.clone()),
            error,
        },
    )?;

    verify_output_conformance(
        &regression.plan_params,
        regression,
        prepared.expected_wrapped_bundle,
        output,
    )
}

async fn run_and_shrink_producer_sample(
    deps: &PairingStageCallDeps,
    params: &PairingStageProducerContractParams,
    plan_params: &PairingStagePlanParams,
    case_seed: [u8; PAIRING_CONTRACT_SEED_BYTES],
    initial_shrink_trace: Vec<bool>,
    shrink_on_failure: bool,
) -> Result<(), Box<PairingStageProducerContractError>> {
    let initial_bundle =
        materialize_session_seed_bundle(plan_params, case_seed, &initial_shrink_trace)
            .map_err(|detail| PairingStageProducerContractError::GeneratorFailure { detail })?;
    let mut best_regression = PairingProducerRegressionCase {
        check: check_for_session_form(plan_params.session_form()),
        plan_params: plan_params.clone(),
        observed_admission_tier: plan_params.minimum_admission_tier(),
        explicit_session_nonce: MIN_PAIRING_SESSION_NONCE,
        case_seed,
        shrink_trace: initial_shrink_trace.clone(),
    };
    let Err(mut best_err) =
        evaluate_single_producer_sample(deps, params, &best_regression, initial_bundle).await
    else {
        return Ok(());
    };
    if !shrink_on_failure {
        return Err(best_err);
    }

    let mut trace = initial_shrink_trace;
    let mut last_failed = true;
    while trace.len() < MAX_PAIRING_SHRINK_STEPS {
        let next = advance_session_seed_bundle_shrink(plan_params, case_seed, &trace, last_failed)
            .map_err(|detail| PairingStageProducerContractError::GeneratorFailure { detail })?;
        let Some((step_dir, candidate_bundle)) = next else {
            break;
        };
        trace.push(step_dir);
        let candidate_reg = PairingProducerRegressionCase {
            check: best_regression.check,
            plan_params: plan_params.clone(),
            observed_admission_tier: best_regression.observed_admission_tier,
            explicit_session_nonce: best_regression.explicit_session_nonce,
            case_seed,
            shrink_trace: trace.clone(),
        };
        match evaluate_single_producer_sample(deps, params, &candidate_reg, candidate_bundle).await
        {
            Ok(()) => {
                last_failed = false;
            }
            Err(err) => {
                last_failed = true;
                best_regression = candidate_reg;
                best_err = err;
            }
        }
    }
    Err(best_err)
}

/// Reusable four-slot `Send`-future producer-contract runner verifying fold-time acceptance, output receipt-decoder conformance, single-use `dk_pair` `OutputEmission` custody, and `CustodyProtected` `envelope_secrets` round-trip confinement (`IW-05`, `XA-02`, `X33`).
pub fn run_pairing_stage_producer_contract<'a>(
    deps: &'a PairingStageCallDeps,
    params: PairingStageProducerContractParams,
    payload: PairingStageProducerContractPayload,
) -> PairingStageProducerContractFuture<'a> {
    Box::pin(async move {
        validate_contract_config(
            params.cases_per_combination,
            payload.persisted_regressions.len(),
            payload
                .persisted_regressions
                .iter()
                .map(|r| r.shrink_trace.len()),
        )
        .map_err(PairingStageProducerContractError::InvalidContractConfig)?;

        let admitted_plans = enumerate_admitted_plan_combinations(
            &params.declaration,
            params.release_compatibility_form,
        );
        if admitted_plans.is_empty() {
            return Err(
                PairingStageProducerContractError::NoAdmittedPlanCombinations {
                    release_compatibility_form: params.release_compatibility_form,
                },
            );
        }

        let mut replayed_regressions: u32 = 0;
        let mut verified_output_samples: u32 = 0;

        for regression in &payload.persisted_regressions {
            let bundle = materialize_session_seed_bundle(
                &regression.plan_params,
                regression.case_seed,
                &regression.shrink_trace,
            )
            .map_err(|detail| PairingStageProducerContractError::GeneratorFailure { detail })?;
            evaluate_single_producer_sample(deps, &params, regression, bundle)
                .await
                .map_err(|err| *err)?;
            replayed_regressions = replayed_regressions.saturating_add(1);
            verified_output_samples = verified_output_samples.saturating_add(1);
        }

        let mut verified_combinations: u32 = 0;
        for (combo_idx, plan_params) in admitted_plans.iter().enumerate() {
            for case_idx in 0..params.cases_per_combination {
                let case_seed =
                    derive_case_seed(params.seed_bytes, 0x5052_4F44, combo_idx, case_idx);
                run_and_shrink_producer_sample(
                    deps,
                    &params,
                    plan_params,
                    case_seed,
                    Vec::new(),
                    true,
                )
                .await
                .map_err(|err| *err)?;
                verified_output_samples = verified_output_samples.saturating_add(1);
            }
            verified_combinations = verified_combinations.saturating_add(1);
        }

        Ok(PairingStageProducerContractSuccessReturn {
            replayed_regressions,
            verified_combinations,
            verified_output_samples,
        })
    })
}

const _: PairingStageProducerContractFn = run_pairing_stage_producer_contract;
