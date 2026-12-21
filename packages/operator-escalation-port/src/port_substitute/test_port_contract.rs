//! Unit tests for every branch of [`super::run_operator_escalation_port_contract`].

use std::collections::BTreeSet;
use std::error::Error;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, FencingTokenConstructorParamsOverrides, IdempotencyScopeKind,
    STAGE_IDENTITY_DIGEST_BYTE_LENGTH, StageIdempotencyKeyConstructorParamsOverrides,
    build_fencing_token, build_stage_idempotency_key,
};

use crate::call::OperatorEscalationContractError;
use crate::declaration::{OperatorEscalationAlertFormDescriptor, OperatorEscalationIdentifier};
use crate::error::{
    OperatorEscalationDisposition, OperatorEscalationError, OperatorEscalationErrorCause,
    OperatorEscalationErrorConstructorParamsOverrides, build_operator_escalation_error,
};
use crate::port::{
    EscalateIncidentFuture, EscalateIncidentParams, EscalateIncidentPayload,
    IOperatorEscalationPort, ReconcileIncidentFuture, ReconcileIncidentOutputOverrides,
    ReconcileIncidentParams, ReconcileIncidentPayload, build_reconcile_incident_output,
};
use crate::reconcile::{
    OperatorEscalationReconcileErrorReturn, OperatorEscalationReconcileProtocolError,
};

use super::interface::{
    AdvanceEscalationSubstituteClockParams, AdvanceEscalationSubstituteClockPayload,
    AdvanceSubjectClockReturn, IOperatorEscalationPortContractController,
    IOperatorEscalationPortContractSubjectFactory, MAX_PORT_CONTRACT_SAMPLES_PER_FORM,
    MIN_PORT_CONTRACT_SAMPLES_PER_FORM, OperatorEscalationPortContractCheck,
    OperatorEscalationPortContractFaultCoverage, OperatorEscalationPortContractViolation,
    OperatorEscalationSubstituteMemberError, PrepareEscalationPortContractSubjectFuture,
    PrepareEscalationPortContractSubjectParams, PrepareEscalationPortContractSubjectPayload,
    TransitionEscalationSubstituteStateParams, TransitionEscalationSubstituteStatePayload,
    TransitionSubjectStateReturn,
};
use super::mock::{
    OperatorEscalationPortContractRunnerDepsOverrides,
    OperatorEscalationPortContractRunnerParamsOverrides,
    OperatorEscalationPortContractRunnerPayloadOverrides,
    OperatorEscalationPortSubstituteConstructorParamsOverrides,
    PreparedEscalationPortContractSubjectOverrides,
    build_operator_escalation_port_contract_runner_deps,
    build_operator_escalation_port_contract_runner_params,
    build_operator_escalation_port_contract_runner_payload,
    build_operator_escalation_port_substitute,
    build_operator_escalation_substitute_subject_factory,
    build_prepared_escalation_port_contract_subject,
};
use super::run_operator_escalation_port_contract;
use super::test_harness::poll_ready_future;

fn assert_violation_has_ipc_unavailable_member(
    violation: &OperatorEscalationPortContractViolation,
) {
    assert_eq!(
        violation
            .source()
            .and_then(|s| s.downcast_ref::<OperatorEscalationError>())
            .and_then(
                OperatorEscalationError::downcast_member_source_ref::<
                    OperatorEscalationSubstituteMemberError,
                >
            ),
        Some(&OperatorEscalationSubstituteMemberError::IpcChannelUnavailable)
    );
}

struct FailingSubjectFactory;

impl IOperatorEscalationPortContractSubjectFactory for FailingSubjectFactory {
    fn prepare_port_contract_subject<'a>(
        &'a self,
        _params: PrepareEscalationPortContractSubjectParams,
        _payload: PrepareEscalationPortContractSubjectPayload,
    ) -> PrepareEscalationPortContractSubjectFuture<'a> {
        Box::pin(async {
            Err(build_operator_escalation_error(
                OperatorEscalationErrorConstructorParamsOverrides {
                    disposition: Some(OperatorEscalationDisposition::PreEffectFailure),
                    cause: Some(OperatorEscalationErrorCause::MemberSource(Box::new(
                        OperatorEscalationSubstituteMemberError::IpcChannelUnavailable,
                    ))),
                    idempotency_key: Some(None),
                    escalated_capability: Some(None),
                    ..Default::default()
                },
            ))
        })
    }
}

#[derive(Clone, Copy)]
enum SubjectMutation {
    StripController,
    BrokenBaseline,
    ReconcileAlwaysNone,
    FailingController,
}

struct BrokenBaselinePort;

impl IOperatorEscalationPort for BrokenBaselinePort {
    fn escalate_incident<'a>(
        &'a self,
        _params: EscalateIncidentParams,
        _payload: EscalateIncidentPayload,
    ) -> EscalateIncidentFuture<'a> {
        Box::pin(async {
            Err(build_operator_escalation_error(
                OperatorEscalationErrorConstructorParamsOverrides {
                    disposition: Some(OperatorEscalationDisposition::PreEffectFailure),
                    cause: Some(OperatorEscalationErrorCause::MemberSource(Box::new(
                        OperatorEscalationSubstituteMemberError::IpcChannelUnavailable,
                    ))),
                    idempotency_key: Some(None),
                    escalated_capability: Some(None),
                    ..Default::default()
                },
            ))
        })
    }

    fn reconcile_incident<'a>(
        &'a self,
        _params: ReconcileIncidentParams,
        _payload: ReconcileIncidentPayload,
    ) -> ReconcileIncidentFuture<'a> {
        Box::pin(async {
            Ok(build_reconcile_incident_output(
                ReconcileIncidentOutputOverrides {
                    recorded_receipt: Some(None),
                },
            ))
        })
    }
}

struct ReconcileAlwaysNonePort {
    inner: super::interface::OperatorEscalationPortSubstitute,
}

impl IOperatorEscalationPort for ReconcileAlwaysNonePort {
    fn escalate_incident<'a>(
        &'a self,
        params: EscalateIncidentParams,
        payload: EscalateIncidentPayload,
    ) -> EscalateIncidentFuture<'a> {
        self.inner.escalate_incident(params, payload)
    }

    fn reconcile_incident<'a>(
        &'a self,
        _params: ReconcileIncidentParams,
        _payload: ReconcileIncidentPayload,
    ) -> ReconcileIncidentFuture<'a> {
        Box::pin(async {
            Ok(build_reconcile_incident_output(
                ReconcileIncidentOutputOverrides {
                    recorded_receipt: Some(None),
                },
            ))
        })
    }
}

struct FailingController;

impl IOperatorEscalationPortContractController for FailingController {
    fn transition_subject_state(
        &self,
        _params: TransitionEscalationSubstituteStateParams,
        _payload: TransitionEscalationSubstituteStatePayload,
    ) -> TransitionSubjectStateReturn {
        Err(Box::new(build_operator_escalation_error(
            OperatorEscalationErrorConstructorParamsOverrides {
                disposition: Some(OperatorEscalationDisposition::PreEffectFailure),
                cause: Some(OperatorEscalationErrorCause::MemberSource(Box::new(
                    OperatorEscalationSubstituteMemberError::IpcChannelUnavailable,
                ))),
                idempotency_key: Some(None),
                escalated_capability: Some(None),
                ..Default::default()
            },
        )))
    }

    fn advance_subject_clock(
        &self,
        _params: AdvanceEscalationSubstituteClockParams,
        _payload: AdvanceEscalationSubstituteClockPayload,
    ) -> AdvanceSubjectClockReturn {
        Err(Box::new(build_operator_escalation_error(
            OperatorEscalationErrorConstructorParamsOverrides {
                disposition: Some(OperatorEscalationDisposition::PreEffectFailure),
                cause: Some(OperatorEscalationErrorCause::MemberSource(Box::new(
                    OperatorEscalationSubstituteMemberError::IpcChannelUnavailable,
                ))),
                idempotency_key: Some(None),
                escalated_capability: Some(None),
                ..Default::default()
            },
        )))
    }
}

struct MutatedSubjectFactory {
    inner: super::interface::OperatorEscalationSubstituteSubjectFactory,
    mutation: SubjectMutation,
}

impl IOperatorEscalationPortContractSubjectFactory for MutatedSubjectFactory {
    fn prepare_port_contract_subject<'a>(
        &'a self,
        params: PrepareEscalationPortContractSubjectParams,
        payload: PrepareEscalationPortContractSubjectPayload,
    ) -> PrepareEscalationPortContractSubjectFuture<'a> {
        let mutation = self.mutation;
        let fut = self.inner.prepare_port_contract_subject(params, payload);
        Box::pin(async move {
            let mut prepared = fut.await?;
            match mutation {
                SubjectMutation::StripController => {
                    prepared.fault_controller = None;
                    Ok(prepared)
                }
                SubjectMutation::BrokenBaseline => {
                    prepared.port = Arc::new(BrokenBaselinePort);
                    Ok(prepared)
                }
                SubjectMutation::FailingController => {
                    prepared.fault_controller = Some(Arc::new(FailingController));
                    Ok(prepared)
                }
                SubjectMutation::ReconcileAlwaysNone => {
                    let sub = build_operator_escalation_port_substitute(
                        OperatorEscalationPortSubstituteConstructorParamsOverrides {
                            declaration: Some(prepared.declaration.clone()),
                            initial_unix_millis: Some(prepared.current_unix_millis),
                            ..Default::default()
                        },
                    );
                    Ok(build_prepared_escalation_port_contract_subject(
                        Arc::new(ReconcileAlwaysNonePort { inner: sub }),
                        PreparedEscalationPortContractSubjectOverrides {
                            declaration: Some(prepared.declaration),
                            digest_witness: Some(prepared.digest_witness),
                            timing_policy: Some(prepared.timing_policy),
                            current_unix_millis: Some(prepared.current_unix_millis),
                            fault_controller: Some(prepared.fault_controller),
                        },
                    ))
                }
            }
        })
    }
}

/// Covers: XA-04@v2, BRANCH-PORT-CONTRACT-SAMPLE-COUNT-OUT-OF-BOUNDS, BRANCH-PORT-CONTRACT-ZERO-INITIAL-TIMESTAMP
/// Contract: run_operator_escalation_port_contract rejects sample_count_per_form outside 1..=256 and initial_unix_millis == 0 ahead of subject preparation.
/// Arrange: FailingSubjectFactory proving preconditions fail before subject_factory is invoked.
/// Act: run with sample counts 0 and 257, and with initial_unix_millis 0.
/// Assert: returns whole SampleCountOutOfBounds and ZeroInitialTimestampConfigured errors respectively.
#[test]
fn port_contract_rejects_out_of_bounds_samples_and_zero_timestamp() {
    // Arrange
    let deps = build_operator_escalation_port_contract_runner_deps(
        Arc::new(FailingSubjectFactory),
        OperatorEscalationPortContractRunnerDepsOverrides,
    );
    let payload = build_operator_escalation_port_contract_runner_payload(
        OperatorEscalationPortContractRunnerPayloadOverrides,
    );
    let cases = [
        (
            "zero_samples (BRANCH-PORT-CONTRACT-SAMPLE-COUNT-OUT-OF-BOUNDS)",
            build_operator_escalation_port_contract_runner_params(
                OperatorEscalationPortContractRunnerParamsOverrides {
                    sample_count_per_form: Some(0),
                    ..Default::default()
                },
            ),
            OperatorEscalationPortContractViolation::SampleCountOutOfBounds {
                actual_samples: 0,
                min_samples: MIN_PORT_CONTRACT_SAMPLES_PER_FORM,
                max_samples: MAX_PORT_CONTRACT_SAMPLES_PER_FORM,
            },
        ),
        (
            "oversized_samples (BRANCH-PORT-CONTRACT-SAMPLE-COUNT-OUT-OF-BOUNDS)",
            build_operator_escalation_port_contract_runner_params(
                OperatorEscalationPortContractRunnerParamsOverrides {
                    sample_count_per_form: Some(MAX_PORT_CONTRACT_SAMPLES_PER_FORM + 1),
                    ..Default::default()
                },
            ),
            OperatorEscalationPortContractViolation::SampleCountOutOfBounds {
                actual_samples: MAX_PORT_CONTRACT_SAMPLES_PER_FORM + 1,
                min_samples: MIN_PORT_CONTRACT_SAMPLES_PER_FORM,
                max_samples: MAX_PORT_CONTRACT_SAMPLES_PER_FORM,
            },
        ),
        (
            "zero_initial_timestamp (BRANCH-PORT-CONTRACT-ZERO-INITIAL-TIMESTAMP)",
            build_operator_escalation_port_contract_runner_params(
                OperatorEscalationPortContractRunnerParamsOverrides {
                    sample_count_per_form: Some(1),
                    initial_unix_millis: Some(0),
                    ..Default::default()
                },
            ),
            OperatorEscalationPortContractViolation::ZeroInitialTimestampConfigured,
        ),
    ];

    for (case_name, params, expected_err) in cases {
        // Act
        let outcome = poll_ready_future(run_operator_escalation_port_contract(
            &deps, params, payload,
        ));

        // Assert
        assert_eq!(outcome, Err(expected_err), "{case_name}");
    }
} // port_contract_rejects_out_of_bounds_samples_and_zero_timestamp

/// Covers: XA-04@v2, BRANCH-PORT-CONTRACT-SUBJECT-PREPARATION-OR-MISSING-CONTROLLER
/// Contract: run_operator_escalation_port_contract surfaces subject preparation failures in SubjectPreparation and refuses FullFaultAndLeaseInjection without a fault controller via MissingFaultControllerForFullCoverage.
/// Arrange: FailingSubjectFactory and MutatedSubjectFactory(StripController).
/// Act: invoke run_operator_escalation_port_contract with FullFaultAndLeaseInjection on both factories.
/// Assert: FailingSubjectFactory returns whole SubjectPreparation with downcastable OperatorEscalationError and IpcChannelUnavailable; MutatedSubjectFactory(StripController) returns MissingFaultControllerForFullCoverage.
#[test]
fn port_contract_surfaces_subject_preparation_error_and_missing_controller() {
    // Arrange
    let failing_deps = build_operator_escalation_port_contract_runner_deps(
        Arc::new(FailingSubjectFactory),
        OperatorEscalationPortContractRunnerDepsOverrides,
    );
    let no_ctrl_deps = build_operator_escalation_port_contract_runner_deps(
        Arc::new(MutatedSubjectFactory {
            inner: build_operator_escalation_substitute_subject_factory(Default::default()),
            mutation: SubjectMutation::StripController,
        }),
        OperatorEscalationPortContractRunnerDepsOverrides,
    );
    let params = build_operator_escalation_port_contract_runner_params(
        OperatorEscalationPortContractRunnerParamsOverrides {
            sample_count_per_form: Some(1),
            deterministic_seed: Some(0x1001),
            ..Default::default()
        },
    );
    let payload = build_operator_escalation_port_contract_runner_payload(
        OperatorEscalationPortContractRunnerPayloadOverrides,
    );

    // Act
    let [prep_err, no_ctrl_err] = [&failing_deps, &no_ctrl_deps].map(|deps| {
        poll_ready_future(run_operator_escalation_port_contract(deps, params, payload))
            .expect_err("subject preparation or missing controller refused")
    });

    // Assert
    let expected_prep = OperatorEscalationPortContractViolation::SubjectPreparation {
        check: OperatorEscalationPortContractCheck::ProducerAndConsumerBaselineConformance,
        source: Box::new(build_operator_escalation_error(
            OperatorEscalationErrorConstructorParamsOverrides {
                disposition: Some(OperatorEscalationDisposition::PreEffectFailure),
                cause: Some(OperatorEscalationErrorCause::MemberSource(Box::new(
                    OperatorEscalationSubstituteMemberError::IpcChannelUnavailable,
                ))),
                idempotency_key: Some(None),
                escalated_capability: Some(None),
                ..Default::default()
            },
        )),
    };
    assert_eq!(&prep_err, &expected_prep);
    assert_violation_has_ipc_unavailable_member(&prep_err);
    assert_eq!(
        no_ctrl_err,
        OperatorEscalationPortContractViolation::MissingFaultControllerForFullCoverage
    );
} // port_contract_surfaces_subject_preparation_error_and_missing_controller

/// Covers: XA-04@v2, BRANCH-PORT-CONTRACT-BASELINE-CALL-RUNNERS-VIOLATION, BRANCH-PORT-CONTRACT-DEDUPLICATION-MISMATCH-OR-RECONCILE-VIOLATION, BRANCH-PORT-CONTRACT-FAULT-AND-LEASE-INJECTION-VIOLATION
/// Contract: baseline call runner failures propagate in BaselineCallContract, broken reconcile_incident triggers UnexpectedReconcileError, and failing fault_controller triggers FaultOrClockControl.
/// Arrange: MutatedSubjectFactory configured with BrokenBaseline, ReconcileAlwaysNone, and FailingController.
/// Act: invoke run_operator_escalation_port_contract across all three factories.
/// Assert: each factory fails with its expected whole OperatorEscalationPortContractViolation and reference-downcastable upstream and member error sources.
#[test]
fn port_contract_detects_baseline_reconcile_and_fault_controller_violations() {
    // Arrange
    let base_factory = build_operator_escalation_substitute_subject_factory(Default::default());
    let params = build_operator_escalation_port_contract_runner_params(
        OperatorEscalationPortContractRunnerParamsOverrides {
            sample_count_per_form: Some(1),
            deterministic_seed: Some(0x2002),
            ..Default::default()
        },
    );
    let payload = build_operator_escalation_port_contract_runner_payload(
        OperatorEscalationPortContractRunnerPayloadOverrides,
    );
    let [
        broken_baseline_deps,
        broken_reconcile_deps,
        failing_ctrl_deps,
    ] = [
        SubjectMutation::BrokenBaseline,
        SubjectMutation::ReconcileAlwaysNone,
        SubjectMutation::FailingController,
    ]
    .map(|mutation| {
        build_operator_escalation_port_contract_runner_deps(
            Arc::new(MutatedSubjectFactory {
                inner: base_factory.clone(),
                mutation,
            }),
            OperatorEscalationPortContractRunnerDepsOverrides,
        )
    });

    // Act
    let [baseline_err, reconcile_err, ctrl_err] = [
        &broken_baseline_deps,
        &broken_reconcile_deps,
        &failing_ctrl_deps,
    ]
    .map(|deps| {
        poll_ready_future(run_operator_escalation_port_contract(deps, params, payload))
            .expect_err("mutated subject fails port contract")
    });

    // Assert
    let expected_baseline = OperatorEscalationPortContractViolation::BaselineCallContract(
        Box::new(OperatorEscalationContractError::UnexpectedCallFailure {
            alert_form: OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
            error: build_operator_escalation_error(
                OperatorEscalationErrorConstructorParamsOverrides {
                    disposition: Some(OperatorEscalationDisposition::PreEffectFailure),
                    cause: Some(OperatorEscalationErrorCause::MemberSource(Box::new(
                        OperatorEscalationSubstituteMemberError::IpcChannelUnavailable,
                    ))),
                    idempotency_key: Some(None),
                    escalated_capability: Some(None),
                    ..Default::default()
                },
            ),
        }),
    );
    assert_eq!(&baseline_err, &expected_baseline);
    assert_eq!(
        baseline_err
            .source()
            .and_then(|s| s.downcast_ref::<OperatorEscalationContractError>())
            .and_then(|c| c.source())
            .and_then(|s| s.downcast_ref::<OperatorEscalationError>())
            .and_then(
                OperatorEscalationError::downcast_member_source_ref::<
                    OperatorEscalationSubstituteMemberError,
                >
            ),
        Some(&OperatorEscalationSubstituteMemberError::IpcChannelUnavailable)
    );

    let seed_lanes = [0xE3_u8, 0xA3, 0x17, 0x4E, 0x5C, 0x23, 0xA6, 0x2B];
    let expected_corr: [u8; CORRELATION_ID_BYTE_LENGTH] = std::array::from_fn(|idx| {
        let shift = u8::try_from(idx.rem_euclid(251)).unwrap_or(1_u8);
        seed_lanes[idx.rem_euclid(8)].wrapping_add(shift).max(1_u8)
    });
    let expected_digest: [u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH] = std::array::from_fn(|idx| {
        let shift = u8::try_from(idx.rem_euclid(241)).unwrap_or(1_u8);
        (seed_lanes[idx.rem_euclid(8)] ^ shift).max(1_u8)
    });
    let expected_retry_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(IdempotencyScopeKind::StageExecution),
            correlation_id: Some(expected_corr),
            stage_identity_digest: Some(expected_digest),
            issued_at_unix_millis: Some(1_700_000_000_000),
        });
    let expected_proto = OperatorEscalationReconcileProtocolError::MissingReceiptAfterRetry {
        identifier: OperatorEscalationIdentifier::Ipc,
        stage_key: expected_retry_key,
        fencing_token: build_fencing_token(FencingTokenConstructorParamsOverrides {
            sequence: Some(3),
        }),
    };
    let expected_reconcile_inner =
        OperatorEscalationReconcileErrorReturn::Protocol(expected_proto.clone());
    let expected_reconcile = OperatorEscalationPortContractViolation::UnexpectedReconcileError {
        check: OperatorEscalationPortContractCheck::ReconcileAbsentProbeAndFencedRetryDelivery,
        source: Box::new(OperatorEscalationReconcileErrorReturn::Protocol(
            expected_proto,
        )),
    };
    assert_eq!(&reconcile_err, &expected_reconcile);
    assert_eq!(
        reconcile_err
            .source()
            .and_then(|s| s.downcast_ref::<OperatorEscalationReconcileErrorReturn>()),
        Some(&expected_reconcile_inner)
    );

    let expected_ctrl = OperatorEscalationPortContractViolation::FaultOrClockControl {
        check: OperatorEscalationPortContractCheck::LiveLeaseConflictAndLapsedRecovery,
        source: Box::new(build_operator_escalation_error(
            OperatorEscalationErrorConstructorParamsOverrides {
                disposition: Some(OperatorEscalationDisposition::PreEffectFailure),
                cause: Some(OperatorEscalationErrorCause::MemberSource(Box::new(
                    OperatorEscalationSubstituteMemberError::IpcChannelUnavailable,
                ))),
                idempotency_key: Some(None),
                escalated_capability: Some(None),
                ..Default::default()
            },
        )),
    };
    assert_eq!(&ctrl_err, &expected_ctrl);
    assert_violation_has_ipc_unavailable_member(&ctrl_err);
} // port_contract_detects_baseline_reconcile_and_fault_controller_violations

/// Covers: XA-04@v2, BRANCH-PORT-CONTRACT-ALL-CHECKS-VERIFIED
/// Contract: run_operator_escalation_port_contract verifies all six checks under FullFaultAndLeaseInjection and the four externally reachable checks under LiveServiceReachableOnly against OperatorEscalationSubstituteSubjectFactory.
/// Arrange: validated OperatorEscalationSubstituteSubjectFactory and MutatedSubjectFactory(StripController) for live-reachable-only mode.
/// Act: invoke run_operator_escalation_port_contract under both fault coverage modes.
/// Assert: FullFaultAndLeaseInjection verifies all 6 checks for member_identifier Ipc with a higher verified_case_count than LiveServiceReachableOnly, which verifies the 4 non-fault-injected checks without requiring a fault_controller.
#[test]
fn port_contract_verifies_full_and_live_reachable_coverage_on_substitute() {
    // Arrange
    let factory = build_operator_escalation_substitute_subject_factory(Default::default());
    let full_deps = build_operator_escalation_port_contract_runner_deps(
        Arc::new(factory.clone()),
        OperatorEscalationPortContractRunnerDepsOverrides,
    );
    let live_deps = build_operator_escalation_port_contract_runner_deps(
        Arc::new(MutatedSubjectFactory {
            inner: factory,
            mutation: SubjectMutation::StripController,
        }),
        OperatorEscalationPortContractRunnerDepsOverrides,
    );
    let payload = build_operator_escalation_port_contract_runner_payload(
        OperatorEscalationPortContractRunnerPayloadOverrides,
    );

    // Act
    let [full_report, live_report] = [
        (
            &full_deps,
            OperatorEscalationPortContractFaultCoverage::FullFaultAndLeaseInjection,
        ),
        (
            &live_deps,
            OperatorEscalationPortContractFaultCoverage::LiveServiceReachableOnly,
        ),
    ]
    .map(|(deps, fault_coverage)| {
        poll_ready_future(run_operator_escalation_port_contract(
            deps,
            build_operator_escalation_port_contract_runner_params(
                OperatorEscalationPortContractRunnerParamsOverrides {
                    sample_count_per_form: Some(2),
                    deterministic_seed: Some(0x3003),
                    fault_coverage: Some(fault_coverage),
                    ..Default::default()
                },
            ),
            payload,
        ))
        .expect("port contract passes")
    });

    // Assert
    assert_eq!(
        full_report.member_identifier,
        OperatorEscalationIdentifier::Ipc
    );
    assert_eq!(
        full_report.verified_checks,
        BTreeSet::from(OperatorEscalationPortContractCheck::ALL)
    );
    assert!(full_report.verified_case_count > live_report.verified_case_count);
    assert_eq!(
        live_report.verified_checks,
        BTreeSet::from([
            OperatorEscalationPortContractCheck::ProducerAndConsumerBaselineConformance,
            OperatorEscalationPortContractCheck::FreshDeduplicationAndResumeByKeyReplay,
            OperatorEscalationPortContractCheck::KeyPayloadMismatchAndPlanFormRefusal,
            OperatorEscalationPortContractCheck::ReconcileAbsentProbeAndFencedRetryDelivery,
        ])
    );
} // port_contract_verifies_full_and_live_reachable_coverage_on_substitute
