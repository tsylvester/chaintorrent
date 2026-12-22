//! Unit tests covering all six branches of `run_resolution_stage_consumer_contract` for [`super`].

use std::collections::BTreeMap;

use protocol_products::intent_and_voucher_forms::{
    SignedIntentConstructorParamsOverrides, build_signed_intent_product,
};

use crate::declaration::{
    EnqueueGrantRequestBatchInputOverrides, GrantRequestBatchEntryOverrides,
    ResolutionStageExecutionContextConstructorParamsOverrides, ResolutionStageFreshInput,
    ResolutionStageIdentifier, ResolutionStageInvocationEnvelope, ResolutionStageMemberDeclaration,
    ResolutionStageOperationKind, ResolutionStagePayload, ResolutionStagePayloadOverrides,
    ResolutionStagePortParams, ResolutionStageUnconsumedSingleUseInputs,
    build_enqueue_grant_request_batch_input, build_grant_request_batch_entry,
    build_resolution_stage_execution_context, build_resolution_stage_payload,
};
use crate::error::{
    ResolutionFailedCapability, ResolutionRecoveryAction, ResolutionStageDisposition,
    ResolutionStageRefusalDetail, ResolutionStageRefusalErrorParamsOverrides,
    build_resolution_stage_refusal_error,
};
use crate::port::{IResolutionStagePort, ResolutionStageCallFuture};

use super::interface::{ResolutionStageContractCheckKind, RunResolutionStageConsumerContractFn};
use super::mock::{
    ResolutionStageCallDepsOverrides, ResolutionStageConsumerContractParamsOverrides,
    ResolutionStageConsumerMalformedCaseOverrides, build_resolution_stage_call_deps,
    build_resolution_stage_consumer_contract_params,
    build_resolution_stage_consumer_malformed_case,
};
use super::run_resolution_stage_consumer_contract;
use super::test_contracts::{FaultyContractPort, FaultyPortMode};
use super::test_support_port::{
    CountingConformantPort, grant_batch_call_params, poll_contract_ready,
};

struct MalformedRejectingPort {
    delegate: CountingConformantPort,
}

impl MalformedRejectingPort {
    const fn new() -> Self {
        Self {
            delegate: CountingConformantPort::new(),
        }
    }
}

impl IResolutionStagePort for MalformedRejectingPort {
    fn invoke<'a>(
        &'a self,
        params: ResolutionStagePortParams,
        payload: ResolutionStagePayload,
    ) -> ResolutionStageCallFuture<'a> {
        if let ResolutionStageInvocationEnvelope::Fresh(ref fresh) = payload.envelope
            && let ResolutionStageFreshInput::EnqueueGrantRequestBatch(ref input) = **fresh
            && input.asset_entries.len() == 1
            && input.asset_entries[0].is_priced
        {
            let unconsumed = match payload.envelope {
                ResolutionStageInvocationEnvelope::Fresh(f) => {
                    f.into_unconsumed_single_use_inputs()
                }
                ResolutionStageInvocationEnvelope::ResumeByKey(_) => {
                    ResolutionStageUnconsumedSingleUseInputs::empty()
                }
            };
            let err =
                build_resolution_stage_refusal_error(ResolutionStageRefusalErrorParamsOverrides {
                    disposition: Some(ResolutionStageDisposition::ValueRefusal),
                    operating_mode: Some(params.plan_parameters.operating_mode()),
                    operation_kind: Some(params.plan_parameters.operation_kind()),
                    failed_capability: Some(ResolutionFailedCapability::GrantRequestBatching),
                    recovery_action: Some(
                        ResolutionRecoveryAction::ConfirmPricedEntitlementExplicitly,
                    ),
                    detail: Some(ResolutionStageRefusalDetail::ReceiptFormRefusal {
                        expected_slot: params.accepted_input_form.input_slot(),
                    }),
                    unconsumed_single_use_inputs: Some(unconsumed),
                });
            return Box::pin(async move { Err(err) });
        }
        self.delegate.invoke(params, payload)
    }
}

/// Covers: PR-03, PR-09, PR-10, PR-11, PR-12, LC-12, SI-13, SI-20, BRANCH-CONSUMER-CONTRACT-DECLARED-BOUND-FAILED, BRANCH-CONSUMER-CONTRACT-OUT-OF-BOUND-ADMITTED, BRANCH-CONSUMER-CONTRACT-UNACCEPTED-FORM-NOT-REFUSED
/// Contract: `run_resolution_stage_consumer_contract` detects missing member / declared-bound failure (`DeclaredBoundAdmission`), admitted out-of-bound payloads (`OutOfBoundRefusal`), and admitted unaccepted forms (`UnacceptedFormRefusal`).
/// Arrange: canonical `for_member` declaration with empty deps, upper-bound-failing port, out-of-bound-admitting port, and unaccepted-form-admitting port.
/// Act: invoke `run_resolution_stage_consumer_contract` on each faulty configuration.
/// Assert: each returns `Err(ResolutionStageContractFailure)` carrying its exact expected `ResolutionStageContractCheckKind`.
#[test]
fn consumer_contract_detects_bound_out_of_bound_and_unaccepted_form_violations() {
    // Arrange
    let declaration =
        ResolutionStageMemberDeclaration::for_member(ResolutionStageIdentifier::HedgedResolution);
    let empty_deps =
        build_resolution_stage_call_deps(BTreeMap::new(), ResolutionStageCallDepsOverrides {});
    let make_deps = |fault: FaultyPortMode| {
        let mut members: BTreeMap<ResolutionStageIdentifier, Box<dyn IResolutionStagePort>> =
            BTreeMap::new();
        let _ = members.insert(
            ResolutionStageIdentifier::HedgedResolution,
            Box::new(FaultyContractPort::new(fault)),
        );
        build_resolution_stage_call_deps(members, ResolutionStageCallDepsOverrides {})
    };
    let upper_fail_deps = make_deps(FaultyPortMode::FailUpperBound);
    let oob_admit_deps = make_deps(FaultyPortMode::AdmitOutOfBoundPayload);
    let unaccepted_admit_deps = make_deps(FaultyPortMode::AdmitUnacceptedForm);

    // Act
    let missing_res = poll_contract_ready(run_resolution_stage_consumer_contract(
        build_resolution_stage_consumer_contract_params(
            &declaration,
            &empty_deps,
            ResolutionStageConsumerContractParamsOverrides::default(),
        ),
    ));
    let upper_res = poll_contract_ready(run_resolution_stage_consumer_contract(
        build_resolution_stage_consumer_contract_params(
            &declaration,
            &upper_fail_deps,
            ResolutionStageConsumerContractParamsOverrides::default(),
        ),
    ));
    let oob_res = poll_contract_ready(run_resolution_stage_consumer_contract(
        build_resolution_stage_consumer_contract_params(
            &declaration,
            &oob_admit_deps,
            ResolutionStageConsumerContractParamsOverrides::default(),
        ),
    ));
    let unaccepted_res = poll_contract_ready(run_resolution_stage_consumer_contract(
        build_resolution_stage_consumer_contract_params(
            &declaration,
            &unaccepted_admit_deps,
            ResolutionStageConsumerContractParamsOverrides::default(),
        ),
    ));

    // Assert
    assert_eq!(
        missing_res
            .as_ref()
            .and_then(|res| res.as_ref().err())
            .map(|err| err.check_kind),
        Some(ResolutionStageContractCheckKind::DeclaredBoundAdmission)
    );
    assert_eq!(
        upper_res
            .as_ref()
            .and_then(|res| res.as_ref().err())
            .map(|err| err.check_kind),
        Some(ResolutionStageContractCheckKind::DeclaredBoundAdmission)
    );
    assert_eq!(
        oob_res
            .as_ref()
            .and_then(|res| res.as_ref().err())
            .map(|err| err.check_kind),
        Some(ResolutionStageContractCheckKind::OutOfBoundRefusal)
    );
    assert_eq!(
        unaccepted_res
            .as_ref()
            .and_then(|res| res.as_ref().err())
            .map(|err| err.check_kind),
        Some(ResolutionStageContractCheckKind::UnacceptedFormRefusal)
    );
} // consumer_contract_detects_bound_out_of_bound_and_unaccepted_form_violations

/// Covers: PR-03, PR-06, PR-07, PR-08, PR-09, PR-10, PR-11, PR-12, LC-12, SI-13, SI-20, BRANCH-CONSUMER-CONTRACT-ENVELOPE-OR-RESUME-FAILED, BRANCH-CONSUMER-CONTRACT-MALFORMED-VALUE-FAILED, BRANCH-CONSUMER-CONTRACT-PASSED
/// Contract: `run_resolution_stage_consumer_contract` detects envelope-alignment, lease-conflict, replayed-failure, and malformed-value violations with their exact check kinds, and passes a conformant port with an accepted-form malformed case returning single-use inputs.
/// Arrange: canonical `for_member` declaration with faulty ports for envelope mismatch, lease conflict, replayed failure, and malformed-case acceptance, plus `MalformedRejectingPort` with a priced grant-batch malformed case carrying one `SignedIntentProduct`.
/// Act: format the malformed case via `Debug` and invoke `run_resolution_stage_consumer_contract` via `RunResolutionStageConsumerContractFn` across all five configurations.
/// Assert: `Debug` renders secret-free malformed-case metadata, each faulty port fails with its exact `ResolutionStageContractCheckKind` (`EnvelopeAlignmentRefusal`, `LeaseConflictRefusal`, `ReplayedFailureSurface`, `MalformedPayloadValueRefusal`), and the conformant port returns `Ok(report)` with non-zero counts across all four report counters.
#[test]
fn consumer_contract_detects_envelope_resume_malformed_failures_and_passes_conformant_member() {
    // Arrange
    let runner: RunResolutionStageConsumerContractFn = run_resolution_stage_consumer_contract;
    let declaration =
        ResolutionStageMemberDeclaration::for_member(ResolutionStageIdentifier::HedgedResolution);
    let make_fault_deps = |fault: FaultyPortMode| {
        let mut members: BTreeMap<ResolutionStageIdentifier, Box<dyn IResolutionStagePort>> =
            BTreeMap::new();
        let _ = members.insert(
            ResolutionStageIdentifier::HedgedResolution,
            Box::new(FaultyContractPort::new(fault)),
        );
        build_resolution_stage_call_deps(members, ResolutionStageCallDepsOverrides {})
    };
    let env_deps = make_fault_deps(FaultyPortMode::AdmitEnvelopeMismatch);
    let lease_deps = make_fault_deps(FaultyPortMode::AdmitLeaseConflict);
    let replay_deps = make_fault_deps(FaultyPortMode::AdmitReplayedFailure);
    let bad_malformed_deps = make_fault_deps(FaultyPortMode::AdmitMalformedCase);
    let mut ok_members: BTreeMap<ResolutionStageIdentifier, Box<dyn IResolutionStagePort>> =
        BTreeMap::new();
    let _ = ok_members.insert(
        ResolutionStageIdentifier::HedgedResolution,
        Box::new(MalformedRejectingPort::new()),
    );
    let ok_deps = build_resolution_stage_call_deps(ok_members, ResolutionStageCallDepsOverrides {});
    let priced_entry = build_grant_request_batch_entry(GrantRequestBatchEntryOverrides {
        is_priced: Some(true),
        ..Default::default()
    });
    let bad_malformed_case = build_resolution_stage_consumer_malformed_case(
        ResolutionStageConsumerMalformedCaseOverrides {
            params: Some(grant_batch_call_params()),
            payload: Some(build_resolution_stage_payload(
                ResolutionStagePayloadOverrides {
                    execution_context: Some(build_resolution_stage_execution_context(
                        ResolutionStageExecutionContextConstructorParamsOverrides {
                            operation_kind: Some(
                                ResolutionStageOperationKind::EnqueueGrantRequestBatch,
                            ),
                            ..Default::default()
                        },
                    )),
                    envelope: Some(ResolutionStageInvocationEnvelope::Fresh(Box::new(
                        ResolutionStageFreshInput::EnqueueGrantRequestBatch(
                            build_enqueue_grant_request_batch_input(
                                EnqueueGrantRequestBatchInputOverrides {
                                    asset_entries: Some(vec![priced_entry.clone()]),
                                    signed_intents: Some(vec![build_signed_intent_product(
                                        SignedIntentConstructorParamsOverrides::default(),
                                    )]),
                                    ..Default::default()
                                },
                            ),
                        ),
                    ))),
                },
            )),
        },
    );
    let ok_malformed_case = build_resolution_stage_consumer_malformed_case(
        ResolutionStageConsumerMalformedCaseOverrides {
            params: Some(grant_batch_call_params()),
            payload: Some(build_resolution_stage_payload(
                ResolutionStagePayloadOverrides {
                    execution_context: Some(build_resolution_stage_execution_context(
                        ResolutionStageExecutionContextConstructorParamsOverrides {
                            operation_kind: Some(
                                ResolutionStageOperationKind::EnqueueGrantRequestBatch,
                            ),
                            ..Default::default()
                        },
                    )),
                    envelope: Some(ResolutionStageInvocationEnvelope::Fresh(Box::new(
                        ResolutionStageFreshInput::EnqueueGrantRequestBatch(
                            build_enqueue_grant_request_batch_input(
                                EnqueueGrantRequestBatchInputOverrides {
                                    asset_entries: Some(vec![priced_entry]),
                                    signed_intents: Some(vec![build_signed_intent_product(
                                        SignedIntentConstructorParamsOverrides::default(),
                                    )]),
                                    ..Default::default()
                                },
                            ),
                        ),
                    ))),
                },
            )),
        },
    );

    // Act
    let malformed_debug = format!("{ok_malformed_case:?}");
    let env_res = poll_contract_ready(runner(build_resolution_stage_consumer_contract_params(
        &declaration,
        &env_deps,
        ResolutionStageConsumerContractParamsOverrides::default(),
    )));
    let lease_res = poll_contract_ready(runner(build_resolution_stage_consumer_contract_params(
        &declaration,
        &lease_deps,
        ResolutionStageConsumerContractParamsOverrides::default(),
    )));
    let replay_res = poll_contract_ready(runner(build_resolution_stage_consumer_contract_params(
        &declaration,
        &replay_deps,
        ResolutionStageConsumerContractParamsOverrides::default(),
    )));
    let bad_malformed_res =
        poll_contract_ready(runner(build_resolution_stage_consumer_contract_params(
            &declaration,
            &bad_malformed_deps,
            ResolutionStageConsumerContractParamsOverrides {
                malformed_payload_case: Some(Some(bad_malformed_case)),
                ..Default::default()
            },
        )));
    let ok_res = poll_contract_ready(runner(build_resolution_stage_consumer_contract_params(
        &declaration,
        &ok_deps,
        ResolutionStageConsumerContractParamsOverrides {
            malformed_payload_case: Some(Some(ok_malformed_case)),
            ..Default::default()
        },
    )));

    // Assert
    assert!(malformed_debug.contains("ResolutionStageConsumerMalformedCase"));
    assert!(malformed_debug.contains("hedged_resolution"));
    assert_eq!(
        env_res
            .as_ref()
            .and_then(|res| res.as_ref().err())
            .map(|err| err.check_kind),
        Some(ResolutionStageContractCheckKind::EnvelopeAlignmentRefusal)
    );
    assert_eq!(
        lease_res
            .as_ref()
            .and_then(|res| res.as_ref().err())
            .map(|err| err.check_kind),
        Some(ResolutionStageContractCheckKind::LeaseConflictRefusal)
    );
    assert_eq!(
        replay_res
            .as_ref()
            .and_then(|res| res.as_ref().err())
            .map(|err| err.check_kind),
        Some(ResolutionStageContractCheckKind::ReplayedFailureSurface)
    );
    assert_eq!(
        bad_malformed_res
            .as_ref()
            .and_then(|res| res.as_ref().err())
            .map(|err| err.check_kind),
        Some(ResolutionStageContractCheckKind::MalformedPayloadValueRefusal)
    );
    let Some(Ok(report)) = ok_res else {
        assert!(ok_res.as_ref().is_some_and(Result::is_ok));
        return;
    };
    assert_eq!(
        report.member_id,
        ResolutionStageIdentifier::HedgedResolution
    );
    assert!(report.checked_accepted_forms > 0);
    assert!(report.checked_refusal_cases > 0);
    assert!(report.checked_resume_cases > 0);
    assert!(report.checked_single_use_recovery_cases > 0);
} // consumer_contract_detects_envelope_resume_malformed_failures_and_passes_conformant_member
