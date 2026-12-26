//! Reusable `test-support` consumer-contract runner ([`run_consumption_stage_consumer_contract`]) verifying accepted execution, unaccepted variant refusal, declared bound enforcement, seeded malformed-encoding `ValueRefusal`, `Q17g` pairwise exclusion, secret-free diagnostics, and constant-time single-use move recovery.

use std::collections::BTreeSet;

use crate::acceptance::{
    ConsumptionStageInputForms, UnwrapAndDecryptGroupInputForms,
    admit_consumption_stage_composition,
};
use crate::declaration::{
    AttemptContext, ConsumptionOperationKind, ConsumptionStageExecutionContext,
    ConsumptionStageIdentifier, ConsumptionStageInput, ConsumptionStageMemberDeclaration,
    ConsumptionStagePlanParams,
};

use super::contract_consumer_bounds::verify_declared_bounds;
use super::contract_consumer_malformed::verify_malformed_encodings_refused;
use super::contract_consumer_probes::verify_operation_mismatch_and_pairwise_refused;
use super::contract_consumer_unaccepted::verify_unaccepted_variants_refused;
use super::contract_forms::extract_baseline_unwrap_input_forms;
use super::dispatch::call_consumption_stage;
use super::interface::{ConsumptionStageCallDeps, ConsumptionStageCallParams};
use super::interface_contract::{
    ConsumptionStageConsumerBaselineUnwrap, ConsumptionStageConsumerContractFuture,
    ConsumptionStageConsumerContractParams, ConsumptionStageConsumerContractPayload,
    ConsumptionStageConsumerContractReturn, ConsumptionStageConsumerContractSuccessReturn,
    ConsumptionStageContractDeps, ConsumptionStageContractError, MAX_CONTRACT_SAMPLES_PER_SLOT,
    MIN_CONTRACT_SAMPLES_PER_SLOT,
};

pub(super) struct ConsumerProbeContext<'a> {
    pub(super) call_deps: &'a ConsumptionStageCallDeps,
    pub(super) declaration: &'a ConsumptionStageMemberDeclaration,
    pub(super) identifier: ConsumptionStageIdentifier,
    pub(super) baseline_plan: &'a ConsumptionStagePlanParams,
    pub(super) baseline_execution_context: ConsumptionStageExecutionContext,
    pub(super) baseline_attempt_context: &'a AttemptContext,
    pub(super) baseline_unwrap: Option<&'a ConsumptionStageConsumerBaselineUnwrap>,
    pub(super) seed: u64,
}

fn extract_representative_attempt_context(input: &ConsumptionStageInput) -> Option<AttemptContext> {
    match input {
        ConsumptionStageInput::AuthorizeAttempt(auth_in) => {
            auth_in.attempt_contexts.first().cloned()
        }
        ConsumptionStageInput::UnwrapCredentialAndDecryptGroup(unwrap_in) => {
            Some(unwrap_in.attempt_context.clone())
        }
        ConsumptionStageInput::EvaluateIntervalZeroization(zero_in) => {
            Some(zero_in.attempt_context.clone())
        }
    }
}

/// Reusable `test-support` consumer-contract runner verifying accepted execution, unaccepted closed descriptor refusals, declared bound enforcement, seeded `proptest` malformed-encoding refusals, operation-mismatch and `Q17g` pairwise-envelope refusals, secret-free diagnostics, and constant-time single-use move recovery (`EC-03`..`EC-08`, `CR-01`, `CR-04`, `CR-07`, `CR-08`, `XA-06`, `XA-10`).
///
/// # Examples
///
/// ```
/// // Covers: EC-03@v3, XA-10@v3, BRANCH-CONSUMER-CONTRACT-INVALID-PARAMS-OR-COVERAGE
/// // Contract: run_consumption_stage_consumer_contract refuses sample counts outside 1..=64 with ConsumptionStageContractError::InvalidSampleCount.
/// // Arrange: default empty call deps, default member declaration, consumer params with malformed_samples_per_slot = 0, and default consumer payload.
/// // Act: poll run_consumption_stage_consumer_contract once with Waker::noop().
/// // Assert: resolves immediately to Err(InvalidSampleCount { actual_samples: 0, min_samples: 1, max_samples: 64 }).
/// use std::future::Future;
/// use std::task::{Context, Poll, Waker};
///
/// use consumption_stage_port::call::{
///     ConsumptionStageCallDepsOverrides, ConsumptionStageConsumerContractFn,
///     ConsumptionStageConsumerContractParamsOverrides, ConsumptionStageContractDepsOverrides,
///     ConsumptionStageContractError, MAX_CONTRACT_SAMPLES_PER_SLOT,
///     MIN_CONTRACT_SAMPLES_PER_SLOT, build_consumption_stage_call_deps,
///     build_consumption_stage_consumer_contract_params,
///     build_consumption_stage_consumer_contract_payload, build_consumption_stage_contract_deps,
///     run_consumption_stage_consumer_contract,
/// };
/// use consumption_stage_port::declaration::build_consumption_stage_member_declaration;
///
/// // Arrange
/// let runner_fn: ConsumptionStageConsumerContractFn = run_consumption_stage_consumer_contract;
/// let call_deps = build_consumption_stage_call_deps(ConsumptionStageCallDepsOverrides::default());
/// let declaration = build_consumption_stage_member_declaration(Default::default());
/// let deps = build_consumption_stage_contract_deps(
///     &call_deps,
///     &declaration,
///     ConsumptionStageContractDepsOverrides::default(),
/// );
/// let params = build_consumption_stage_consumer_contract_params(
///     ConsumptionStageConsumerContractParamsOverrides {
///         malformed_samples_per_slot: Some(0),
///         ..Default::default()
///     },
/// );
/// let payload = build_consumption_stage_consumer_contract_payload(Default::default());
/// let mut cx = Context::from_waker(Waker::noop());
///
/// // Act
/// let Poll::Ready(result) = runner_fn(&deps, params, payload).as_mut().poll(&mut cx) else {
///     panic!("invalid sample count refusal resolves immediately");
/// };
///
/// // Assert
/// assert_eq!(
///     result,
///     Err(ConsumptionStageContractError::InvalidSampleCount {
///         actual_samples: 0,
///         min_samples: MIN_CONTRACT_SAMPLES_PER_SLOT,
///         max_samples: MAX_CONTRACT_SAMPLES_PER_SLOT,
///     })
/// );
/// ```
pub fn run_consumption_stage_consumer_contract<'a>(
    deps: &'a ConsumptionStageContractDeps<'a>,
    params: ConsumptionStageConsumerContractParams,
    payload: ConsumptionStageConsumerContractPayload,
) -> ConsumptionStageConsumerContractFuture<'a> {
    Box::pin(async move { execute_consumer_contract(deps, params, payload).await })
}

async fn execute_consumer_contract(
    deps: &ConsumptionStageContractDeps<'_>,
    params: ConsumptionStageConsumerContractParams,
    payload: ConsumptionStageConsumerContractPayload,
) -> ConsumptionStageConsumerContractReturn {
    if params.malformed_samples_per_slot < MIN_CONTRACT_SAMPLES_PER_SLOT
        || params.malformed_samples_per_slot > MAX_CONTRACT_SAMPLES_PER_SLOT
    {
        return Err(ConsumptionStageContractError::InvalidSampleCount {
            actual_samples: params.malformed_samples_per_slot,
            min_samples: MIN_CONTRACT_SAMPLES_PER_SLOT,
            max_samples: MAX_CONTRACT_SAMPLES_PER_SLOT,
        });
    }
    if payload.accepted_cases.is_empty() {
        return Err(ConsumptionStageContractError::EmptyContractCases);
    }
    let covered_operations: BTreeSet<ConsumptionOperationKind> = payload
        .accepted_cases
        .iter()
        .map(|case| case.plan_params.operation())
        .collect();
    if let Some(&missing_operation) = deps
        .declaration
        .accepted_operations()
        .difference(&covered_operations)
        .next()
    {
        return Err(
            ConsumptionStageContractError::MissingAcceptedOperationCoverage { missing_operation },
        );
    }
    if deps
        .declaration
        .accepted_operations()
        .contains(&ConsumptionOperationKind::UnwrapCredentialAndDecryptGroup)
        && payload.baseline_unwrap.is_none()
    {
        return Err(ConsumptionStageContractError::MissingBaselineUnwrapForConsumerContract);
    }

    let baseline_unwrap_forms: Option<UnwrapAndDecryptGroupInputForms> = if let Some(baseline) =
        &payload.baseline_unwrap
    {
        let input_forms = extract_baseline_unwrap_input_forms(baseline, BTreeSet::new());
        admit_consumption_stage_composition(deps.declaration, &baseline.plan_params, &input_forms)
            .map_err(|refusal| {
                ConsumptionStageContractError::ConsumerBaselineRejectedByAcceptance { refusal }
            })?;
        match input_forms {
            ConsumptionStageInputForms::UnwrapCredentialAndDecryptGroup(forms) => Some(forms),
            ConsumptionStageInputForms::AuthorizeAttempt(_)
            | ConsumptionStageInputForms::EvaluateIntervalZeroization(_) => None,
        }
    } else {
        None
    };

    if !deps.call_deps.members.contains_key(&params.identifier)
        || params.identifier != deps.declaration.identifier()
    {
        return Err(
            ConsumptionStageContractError::UnselectedContractIdentifier {
                identifier: params.identifier,
            },
        );
    }

    let first_case = &payload.accepted_cases[0];
    let baseline_plan = payload
        .baseline_unwrap
        .as_ref()
        .map_or_else(|| first_case.plan_params.clone(), |b| b.plan_params.clone());
    let baseline_execution_context = payload
        .baseline_unwrap
        .as_ref()
        .map_or(first_case.payload.execution_context, |b| {
            b.execution_context
        });
    let baseline_attempt_context = payload
        .baseline_unwrap
        .as_ref()
        .map(|b| b.attempt_context.clone())
        .or_else(|| {
            payload
                .accepted_cases
                .iter()
                .find_map(|case| extract_representative_attempt_context(&case.payload.input))
        });

    // 1. Execute all accepted cases
    let mut accepted_cases_verified = 0_usize;
    for (case_index, case) in payload.accepted_cases.into_iter().enumerate() {
        call_consumption_stage(
            deps.call_deps,
            ConsumptionStageCallParams {
                identifier: params.identifier,
                plan_params: case.plan_params,
            },
            case.payload,
        )
        .await
        .map_err(
            |error| ConsumptionStageContractError::ConsumerAcceptedCaseFailed {
                case_index,
                disposition: error.disposition(),
                refusal_detail: error.refusal_detail().cloned(),
                has_member_source: error.has_member_source(),
            },
        )?;
        if let Some(next) = accepted_cases_verified.checked_add(1_usize) {
            accepted_cases_verified = next;
        }
    }

    let Some(representative_context) = baseline_attempt_context else {
        return Err(ConsumptionStageContractError::EmptyContractCases);
    };

    // 2. Unaccepted closed descriptor variant refusal checks
    let unaccepted_variants_refused = verify_unaccepted_variants_refused(
        deps.declaration,
        &baseline_plan,
        representative_context.form_summary(),
        baseline_unwrap_forms.as_ref(),
    )?;

    let probe_ctx = ConsumerProbeContext {
        call_deps: deps.call_deps,
        declaration: deps.declaration,
        identifier: params.identifier,
        baseline_plan: &baseline_plan,
        baseline_execution_context,
        baseline_attempt_context: &representative_context,
        baseline_unwrap: payload.baseline_unwrap.as_ref(),
        seed: params.seed,
    };

    // 3. Declared bound enforcement checks
    let bound_counts = verify_declared_bounds(&probe_ctx).await?;

    // 4. Seeded proptest malformed-encoding refusal + single-use move recovery checks
    let malformed_counts =
        verify_malformed_encodings_refused(&probe_ctx, params.malformed_samples_per_slot).await?;

    // 5. Operation-mismatch and Q17g pairwise-envelope refusal + single-use move recovery checks
    let probe_recoveries = verify_operation_mismatch_and_pairwise_refused(&probe_ctx).await?;

    let single_use_recoveries_verified = bound_counts
        .single_use_recoveries_verified
        .checked_add(malformed_counts.single_use_recoveries_verified)
        .and_then(|n| n.checked_add(probe_recoveries))
        .unwrap_or(usize::MAX);

    Ok(ConsumptionStageConsumerContractSuccessReturn {
        accepted_cases_verified,
        unaccepted_variants_refused,
        bound_checks_verified: bound_counts.bound_checks_verified,
        malformed_samples_refused: malformed_counts.malformed_samples_refused,
        single_use_recoveries_verified,
    })
}
