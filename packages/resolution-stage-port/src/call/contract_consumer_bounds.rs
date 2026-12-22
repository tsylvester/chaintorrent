//! Policy bound checks, out-of-bound payload checks, and shared refusal-verification helpers for [`super::contract_consumer`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::FencingToken;
use protocol_products::intent_and_voucher_forms::{
    SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor, build_signed_intent_product,
};

use crate::declaration::{
    EnqueueGrantRequestBatchInputOverrides, EvaluateIndependenceHealthInputOverrides,
    MAX_GRANT_REQUEST_BATCH_SIZE, MAX_GRANT_WAIT_BUDGET_MILLIS, MAX_HEALTH_PROBE_DEADLINE_MILLIS,
    MAX_HEDGE_DELAY_MILLIS, MAX_OUTAGE_PACKUMENT_VERSIONS, MAX_PREFETCH_CONCURRENCY,
    ResolutionGrantRequestBatchPolicy, ResolutionGrantRequestBatchPolicyConstructorParamsOverrides,
    ResolutionHealthProbePolicy, ResolutionHealthProbePolicyConstructorParamsOverrides,
    ResolutionHedgeDeadlinePolicy, ResolutionHedgeDeadlinePolicyConstructorParamsOverrides,
    ResolutionOperatingMode, ResolutionPrefetchPolicy,
    ResolutionPrefetchPolicyConstructorParamsOverrides, ResolutionStageCallParams,
    ResolutionStageExecutionContextConstructorParamsOverrides, ResolutionStageFreshInput,
    ResolutionStageIdentifier, ResolutionStageInputForm, ResolutionStageInvocationEnvelope,
    ResolutionStageOperationKind, ResolutionStageOutputForm, ResolutionStagePayload,
    ResolutionStagePayloadOverrides, ResolutionStagePlanParameters,
    ResolutionStagePlanParametersConstructorParamsOverrides, ResolutionStagePortParams,
    SynthesizeOutagePackumentInputOverrides, build_enqueue_grant_request_batch_input,
    build_evaluate_independence_health_input, build_grant_request_batch_entry,
    build_resolution_grant_request_batch_policy_constructor_params,
    build_resolution_health_probe_policy_constructor_params,
    build_resolution_hedge_deadline_policy_constructor_params,
    build_resolution_prefetch_policy_constructor_params, build_resolution_stage_execution_context,
    build_resolution_stage_payload, build_resolution_stage_plan_parameters_constructor_params,
    build_synthesize_outage_packument_input,
};
use crate::error::{
    ResolutionStageDisposition, ResolutionStageError, ResolutionStageRefusalDetail,
    ResolutionStageRefusalDetailKind,
};
use crate::port::IResolutionStagePort;

use super::call_resolution_stage;
use super::contract_helpers::{checked_increment, contract_failure};
use super::interface::{
    ResolutionStageCallDeps, ResolutionStageContractCheckKind, ResolutionStageContractFailure,
};

pub(super) struct AdmittedSample {
    pub(super) input_form: ResolutionStageInputForm,
    pub(super) output_form: ResolutionStageOutputForm,
    pub(super) plan_parameters: ResolutionStagePlanParameters,
}

pub(super) struct ContractCounters {
    pub(super) checked_accepted_forms: usize,
    pub(super) checked_refusal_cases: usize,
    pub(super) checked_resume_cases: usize,
    pub(super) checked_single_use_recovery_cases: usize,
}

#[derive(Clone, Copy)]
pub(super) struct RefusalExpectation {
    pub(super) check_kind: ResolutionStageContractCheckKind,
    pub(super) operating_mode: ResolutionOperatingMode,
    pub(super) operation_kind: ResolutionStageOperationKind,
    pub(super) expected_disposition: ResolutionStageDisposition,
    pub(super) expected_detail_kind: Option<ResolutionStageRefusalDetailKind>,
    pub(super) expected_signed_intents: usize,
}

pub(super) struct DirectAndCallRefusalProbe<'a> {
    pub(super) member: &'a dyn IResolutionStagePort,
    pub(super) deps: &'a ResolutionStageCallDeps,
    pub(super) call_params: &'a ResolutionStageCallParams,
    pub(super) direct_payload: ResolutionStagePayload,
    pub(super) call_payload: ResolutionStagePayload,
    pub(super) expectation: RefusalExpectation,
}

pub(super) fn verify_refusal_error(
    error: ResolutionStageError,
    expectation: RefusalExpectation,
) -> Result<(), ResolutionStageContractFailure> {
    if error.disposition() != expectation.expected_disposition {
        return Err(contract_failure(
            expectation.check_kind,
            expectation.operating_mode,
            expectation.operation_kind,
            format!(
                "expected disposition {}, observed {}",
                expectation.expected_disposition.name(),
                error.disposition().name()
            ),
        ));
    }
    if let Some(detail_kind) = expectation.expected_detail_kind {
        let actual_kind = error
            .refusal_detail()
            .map(ResolutionStageRefusalDetail::kind);
        if actual_kind != Some(detail_kind) {
            return Err(contract_failure(
                expectation.check_kind,
                expectation.operating_mode,
                expectation.operation_kind,
                format!("expected refusal detail kind {}", detail_kind.name()),
            ));
        }
    }
    let recovered = error.into_unconsumed_single_use_inputs();
    if recovered.signed_intent_count() != expectation.expected_signed_intents
        || recovered.extra_single_use_count() != 0_usize
    {
        return Err(contract_failure(
            expectation.check_kind,
            expectation.operating_mode,
            expectation.operation_kind,
            format!(
                "expected {} unconsumed signed intents, observed {}",
                expectation.expected_signed_intents,
                recovered.signed_intent_count()
            ),
        ));
    }
    Ok(())
}

pub(super) async fn check_direct_and_call_refusal(
    probe: DirectAndCallRefusalProbe<'_>,
    counters: &mut ContractCounters,
) -> Result<(), ResolutionStageContractFailure> {
    match probe
        .member
        .invoke(probe.call_params.port_params.clone(), probe.direct_payload)
        .await
    {
        Ok(_) => {
            return Err(contract_failure(
                probe.expectation.check_kind,
                probe.expectation.operating_mode,
                probe.expectation.operation_kind,
                String::from("direct member.invoke unexpectedly succeeded on refusal probe"),
            ));
        }
        Err(err) => verify_refusal_error(err, probe.expectation)?,
    }

    match call_resolution_stage(probe.deps, probe.call_params.clone(), probe.call_payload).await {
        Ok(_) => {
            return Err(contract_failure(
                probe.expectation.check_kind,
                probe.expectation.operating_mode,
                probe.expectation.operation_kind,
                String::from("call_resolution_stage unexpectedly succeeded on refusal probe"),
            ));
        }
        Err(err) => verify_refusal_error(err, probe.expectation)?,
    }

    checked_increment(&mut counters.checked_refusal_cases);
    if probe.expectation.expected_signed_intents > 0_usize {
        checked_increment(&mut counters.checked_single_use_recovery_cases);
    }
    Ok(())
}

pub(super) fn check_policy_out_of_bounds(
    counters: &mut ContractCounters,
) -> Result<(), ResolutionStageContractFailure> {
    let over_hedge = MAX_HEDGE_DELAY_MILLIS.saturating_add(1_u64);
    let over_wait = MAX_GRANT_WAIT_BUDGET_MILLIS.saturating_add(1_u64);
    let over_batch = MAX_GRANT_REQUEST_BATCH_SIZE.saturating_add(1_u16);
    let over_conc = MAX_PREFETCH_CONCURRENCY.saturating_add(1_u16);
    let over_probe = MAX_HEALTH_PROBE_DEADLINE_MILLIS.saturating_add(1_u64);
    let over_outage = MAX_OUTAGE_PACKUMENT_VERSIONS.saturating_add(1_u16);

    let policy_refusals = [
        (
            ResolutionStageOperationKind::ResolvePackage,
            ResolutionHedgeDeadlinePolicy::try_new(
                build_resolution_hedge_deadline_policy_constructor_params(
                    ResolutionHedgeDeadlinePolicyConstructorParamsOverrides {
                        hedge_delay_millis: Some(0_u64),
                        ..Default::default()
                    },
                ),
            )
            .is_err(),
            "zero hedge_delay_millis admitted",
        ),
        (
            ResolutionStageOperationKind::ResolvePackage,
            ResolutionHedgeDeadlinePolicy::try_new(
                build_resolution_hedge_deadline_policy_constructor_params(
                    ResolutionHedgeDeadlinePolicyConstructorParamsOverrides {
                        hedge_delay_millis: Some(over_hedge),
                        ..Default::default()
                    },
                ),
            )
            .is_err(),
            "above-max hedge_delay_millis admitted",
        ),
        (
            ResolutionStageOperationKind::ResolvePackage,
            ResolutionHedgeDeadlinePolicy::try_new(
                build_resolution_hedge_deadline_policy_constructor_params(
                    ResolutionHedgeDeadlinePolicyConstructorParamsOverrides {
                        bounded_grant_wait_millis: Some(0_u64),
                        ..Default::default()
                    },
                ),
            )
            .is_err(),
            "zero bounded_grant_wait_millis admitted",
        ),
        (
            ResolutionStageOperationKind::ResolvePackage,
            ResolutionHedgeDeadlinePolicy::try_new(
                build_resolution_hedge_deadline_policy_constructor_params(
                    ResolutionHedgeDeadlinePolicyConstructorParamsOverrides {
                        bounded_grant_wait_millis: Some(over_wait),
                        ..Default::default()
                    },
                ),
            )
            .is_err(),
            "above-max bounded_grant_wait_millis admitted",
        ),
        (
            ResolutionStageOperationKind::EnqueueGrantRequestBatch,
            ResolutionGrantRequestBatchPolicy::try_new(
                build_resolution_grant_request_batch_policy_constructor_params(
                    ResolutionGrantRequestBatchPolicyConstructorParamsOverrides {
                        max_batch_size: Some(0_u16),
                        ..Default::default()
                    },
                ),
            )
            .is_err(),
            "zero max_batch_size admitted",
        ),
        (
            ResolutionStageOperationKind::EnqueueGrantRequestBatch,
            ResolutionGrantRequestBatchPolicy::try_new(
                build_resolution_grant_request_batch_policy_constructor_params(
                    ResolutionGrantRequestBatchPolicyConstructorParamsOverrides {
                        max_batch_size: Some(over_batch),
                        ..Default::default()
                    },
                ),
            )
            .is_err(),
            "above-max max_batch_size admitted",
        ),
        (
            ResolutionStageOperationKind::PrefetchSetMatch,
            ResolutionPrefetchPolicy::try_new(build_resolution_prefetch_policy_constructor_params(
                ResolutionPrefetchPolicyConstructorParamsOverrides {
                    max_concurrency: Some(0_u16),
                    ..Default::default()
                },
            ))
            .is_err(),
            "zero max_concurrency admitted",
        ),
        (
            ResolutionStageOperationKind::PrefetchSetMatch,
            ResolutionPrefetchPolicy::try_new(build_resolution_prefetch_policy_constructor_params(
                ResolutionPrefetchPolicyConstructorParamsOverrides {
                    max_concurrency: Some(over_conc),
                    ..Default::default()
                },
            ))
            .is_err(),
            "above-max max_concurrency admitted",
        ),
        (
            ResolutionStageOperationKind::EvaluateIndependenceHealth,
            ResolutionHealthProbePolicy::try_new(
                build_resolution_health_probe_policy_constructor_params(
                    ResolutionHealthProbePolicyConstructorParamsOverrides {
                        probe_deadline_millis: Some(0_u64),
                        ..Default::default()
                    },
                ),
            )
            .is_err(),
            "zero probe_deadline_millis admitted",
        ),
        (
            ResolutionStageOperationKind::EvaluateIndependenceHealth,
            ResolutionHealthProbePolicy::try_new(
                build_resolution_health_probe_policy_constructor_params(
                    ResolutionHealthProbePolicyConstructorParamsOverrides {
                        probe_deadline_millis: Some(over_probe),
                        ..Default::default()
                    },
                ),
            )
            .is_err(),
            "above-max probe_deadline_millis admitted",
        ),
        (
            ResolutionStageOperationKind::SynthesizeOutagePackument,
            ResolutionStagePlanParameters::try_new(
                build_resolution_stage_plan_parameters_constructor_params(
                    ResolutionStagePlanParametersConstructorParamsOverrides {
                        outage_packument_max_versions: Some(0_u16),
                        ..Default::default()
                    },
                ),
            )
            .is_err(),
            "zero outage_packument_max_versions admitted",
        ),
        (
            ResolutionStageOperationKind::SynthesizeOutagePackument,
            ResolutionStagePlanParameters::try_new(
                build_resolution_stage_plan_parameters_constructor_params(
                    ResolutionStagePlanParametersConstructorParamsOverrides {
                        outage_packument_max_versions: Some(over_outage),
                        ..Default::default()
                    },
                ),
            )
            .is_err(),
            "above-max outage_packument_max_versions admitted",
        ),
    ];

    for (operation_kind, was_refused, message) in policy_refusals {
        if !was_refused {
            return Err(contract_failure(
                ResolutionStageContractCheckKind::OutOfBoundRefusal,
                ResolutionOperatingMode::DefaultHedged,
                operation_kind,
                String::from(message),
            ));
        }
        checked_increment(&mut counters.checked_refusal_cases);
    }
    Ok(())
}

pub(super) async fn check_out_of_bound_payloads(
    member_id: ResolutionStageIdentifier,
    deps: &ResolutionStageCallDeps,
    outage_sample: Option<&AdmittedSample>,
    grant_sample: Option<&AdmittedSample>,
    health_sample: Option<&AdmittedSample>,
    counters: &mut ContractCounters,
) -> Result<(), ResolutionStageContractFailure> {
    if let Some(sample) = outage_sample {
        let call_params = ResolutionStageCallParams {
            member_id,
            port_params: ResolutionStagePortParams {
                plan_parameters: sample.plan_parameters.clone(),
                accepted_input_form: sample.input_form,
                expected_output_form: sample.output_form,
            },
        };
        let payload = build_resolution_stage_payload(ResolutionStagePayloadOverrides {
            execution_context: Some(build_resolution_stage_execution_context(
                ResolutionStageExecutionContextConstructorParamsOverrides {
                    operation_kind: Some(ResolutionStageOperationKind::SynthesizeOutagePackument),
                    ..Default::default()
                },
            )),
            envelope: Some(ResolutionStageInvocationEnvelope::Fresh(Box::new(
                ResolutionStageFreshInput::SynthesizeOutagePackument(
                    build_synthesize_outage_packument_input(
                        SynthesizeOutagePackumentInputOverrides {
                            input_form: Some(sample.input_form),
                            candidate_roots: Some(Vec::new()),
                            ..Default::default()
                        },
                    ),
                ),
            ))),
        });
        match call_resolution_stage(deps, call_params, payload).await {
            Ok(_) => {
                return Err(contract_failure(
                    ResolutionStageContractCheckKind::OutOfBoundRefusal,
                    ResolutionOperatingMode::DefaultHedged,
                    ResolutionStageOperationKind::SynthesizeOutagePackument,
                    String::from("empty SynthesizeOutagePackumentInput.candidate_roots admitted"),
                ));
            }
            Err(err) => {
                verify_refusal_error(
                    err,
                    RefusalExpectation {
                        check_kind: ResolutionStageContractCheckKind::OutOfBoundRefusal,
                        operating_mode: ResolutionOperatingMode::DefaultHedged,
                        operation_kind: ResolutionStageOperationKind::SynthesizeOutagePackument,
                        expected_disposition: ResolutionStageDisposition::ValueRefusal,
                        expected_detail_kind: None,
                        expected_signed_intents: 0_usize,
                    },
                )?;
                checked_increment(&mut counters.checked_refusal_cases);
            }
        }
    }

    if let Some(sample) = grant_sample {
        let call_params = ResolutionStageCallParams {
            member_id,
            port_params: ResolutionStagePortParams {
                plan_parameters: sample.plan_parameters.clone(),
                accepted_input_form: sample.input_form,
                expected_output_form: sample.output_form,
            },
        };
        let intent_form = match sample.input_form {
            ResolutionStageInputForm::EnqueueGrantRequestBatch {
                signed_intent_form, ..
            } => signed_intent_form,
            ResolutionStageInputForm::ResolvePackageCacheOnly { .. }
            | ResolutionStageInputForm::ResolvePackageHedged { .. }
            | ResolutionStageInputForm::SynthesizeOutagePackument { .. }
            | ResolutionStageInputForm::PrefetchSetMatch { .. }
            | ResolutionStageInputForm::EvaluateIndependenceHealth { .. } => {
                SignedIntentFormDescriptor::EvmEip712
            }
        };
        let oversized_entry_count =
            usize::from(MAX_GRANT_REQUEST_BATCH_SIZE).saturating_add(1_usize);
        let entry_sets = [
            Vec::new(),
            (0..oversized_entry_count)
                .map(|_| build_grant_request_batch_entry(Default::default()))
                .collect(),
        ];
        for entries in entry_sets {
            let payload = build_resolution_stage_payload(ResolutionStagePayloadOverrides {
                execution_context: Some(build_resolution_stage_execution_context(
                    ResolutionStageExecutionContextConstructorParamsOverrides {
                        operation_kind: Some(
                            ResolutionStageOperationKind::EnqueueGrantRequestBatch,
                        ),
                        fencing_token: Some(Some(FencingToken::initial())),
                        ..Default::default()
                    },
                )),
                envelope: Some(ResolutionStageInvocationEnvelope::Fresh(Box::new(
                    ResolutionStageFreshInput::EnqueueGrantRequestBatch(
                        build_enqueue_grant_request_batch_input(
                            EnqueueGrantRequestBatchInputOverrides {
                                input_form: Some(sample.input_form),
                                asset_entries: Some(entries),
                                signed_intents: Some(vec![build_signed_intent_product(
                                    SignedIntentConstructorParamsOverrides {
                                        form_descriptor: Some(intent_form),
                                        ..Default::default()
                                    },
                                )]),
                                ..Default::default()
                            },
                        ),
                    ),
                ))),
            });
            match call_resolution_stage(deps, call_params.clone(), payload).await {
                Ok(_) => {
                    return Err(contract_failure(
                        ResolutionStageContractCheckKind::OutOfBoundRefusal,
                        ResolutionOperatingMode::DefaultHedged,
                        ResolutionStageOperationKind::EnqueueGrantRequestBatch,
                        String::from("out-of-bound EnqueueGrantRequestBatchInput admitted"),
                    ));
                }
                Err(err) => {
                    verify_refusal_error(
                        err,
                        RefusalExpectation {
                            check_kind: ResolutionStageContractCheckKind::OutOfBoundRefusal,
                            operating_mode: ResolutionOperatingMode::DefaultHedged,
                            operation_kind: ResolutionStageOperationKind::EnqueueGrantRequestBatch,
                            expected_disposition: ResolutionStageDisposition::ValueRefusal,
                            expected_detail_kind: None,
                            expected_signed_intents: 1_usize,
                        },
                    )?;
                    checked_increment(&mut counters.checked_refusal_cases);
                    checked_increment(&mut counters.checked_single_use_recovery_cases);
                }
            }
        }
    }

    if let Some(sample) = health_sample {
        let mode = sample.plan_parameters.operating_mode();
        let call_params = ResolutionStageCallParams {
            member_id,
            port_params: ResolutionStagePortParams {
                plan_parameters: sample.plan_parameters.clone(),
                accepted_input_form: sample.input_form,
                expected_output_form: sample.output_form,
            },
        };
        let payload = build_resolution_stage_payload(ResolutionStagePayloadOverrides {
            execution_context: Some(build_resolution_stage_execution_context(
                ResolutionStageExecutionContextConstructorParamsOverrides {
                    operation_kind: Some(ResolutionStageOperationKind::EvaluateIndependenceHealth),
                    ..Default::default()
                },
            )),
            envelope: Some(ResolutionStageInvocationEnvelope::Fresh(Box::new(
                ResolutionStageFreshInput::EvaluateIndependenceHealth(
                    build_evaluate_independence_health_input(
                        EvaluateIndependenceHealthInputOverrides {
                            input_form: Some(sample.input_form),
                            probe_components: Some(BTreeSet::new()),
                            ..Default::default()
                        },
                    ),
                ),
            ))),
        });
        match call_resolution_stage(deps, call_params, payload).await {
            Ok(_) => {
                return Err(contract_failure(
                    ResolutionStageContractCheckKind::OutOfBoundRefusal,
                    mode,
                    ResolutionStageOperationKind::EvaluateIndependenceHealth,
                    String::from("empty EvaluateIndependenceHealthInput.probe_components admitted"),
                ));
            }
            Err(err) => {
                verify_refusal_error(
                    err,
                    RefusalExpectation {
                        check_kind: ResolutionStageContractCheckKind::OutOfBoundRefusal,
                        operating_mode: mode,
                        operation_kind: ResolutionStageOperationKind::EvaluateIndependenceHealth,
                        expected_disposition: ResolutionStageDisposition::ValueRefusal,
                        expected_detail_kind: None,
                        expected_signed_intents: 0_usize,
                    },
                )?;
                checked_increment(&mut counters.checked_refusal_cases);
            }
        }
    }
    Ok(())
}
