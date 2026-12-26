//! Subject-factory, fault-controller, producer-contract, consumer-contract, full port-contract, and out-of-band live port verification tests for [`super::IpcOperatorEscalationAdapter`] (`XA-03`, `XA-04`, `RO-05`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use clock_port::declaration::MAX_REPRESENTABLE_CLOCK_MILLIS;
use operator_escalation_port::call::{
    OperatorEscalationCallDeps, OperatorEscalationConsumerContractPayload,
    OperatorEscalationContractRunnerParams, OperatorEscalationProducerContractPayload,
    ProducerContractEnvelopeCoverage, run_operator_escalation_consumer_contract,
    run_operator_escalation_producer_contract,
};
use operator_escalation_port::declaration::{
    DegradedDependencyKind, OperatorEscalationDeclarationError, OperatorEscalationIdentifier,
    OperatorEscalationInnerDependencyKind, OperatorEscalationMemberDeclaration,
    OperatorEscalationTypedDeclarationParamsOverrides, OperatorRecoveryAction,
    build_operator_escalation_typed_declaration_params,
};
use operator_escalation_port::error::{
    OperatorEscalationDisposition, OperatorEscalationError, OperatorEscalationErrorParams,
    OperatorEscalationTypedFailure,
};
use operator_escalation_port::port_substitute::{
    AdvanceEscalationSubstituteClockParams, AdvanceEscalationSubstituteClockPayload,
    IOperatorEscalationPortContractSubjectFactory, OperatorEscalationPortContractCheck,
    OperatorEscalationPortContractFaultCoverage, OperatorEscalationPortContractRunnerDeps,
    OperatorEscalationPortContractRunnerParams, OperatorEscalationPortContractRunnerPayload,
    OperatorEscalationSubstituteState, PrepareEscalationPortContractSubjectParams,
    PrepareEscalationPortContractSubjectPayload, TransitionEscalationSubstituteStateParams,
    TransitionEscalationSubstituteStatePayload, run_operator_escalation_port_contract,
};

use super::interface::IpcOperatorEscalationAdapterSetupError;
use super::mock::IpcOperatorEscalationAdapterSubjectFactory;
use super::mock_contract::SubjectPreparationLocalError;
use super::test_harness::{TEST_INITIAL_UNIX_MILLIS, run_async};

/// Covers: XA-03@v2, XA-04@v4, RO-05@v2, BRANCH-SUBJECT-FACTORY-PREPARE-INVALID-TIMESTAMP-OR-OVERRIDE
/// Contract: IpcOperatorEscalationAdapterSubjectFactory::prepare_port_contract_subject refuses zero initial_unix_millis, timestamps above MAX_REPRESENTABLE_CLOCK_MILLIS, and invalid declaration overrides with ValueRefusal ahead of spawning a local IPC sink.
/// Arrange: IpcOperatorEscalationAdapterSubjectFactory, timestamp 0, timestamp MAX_REPRESENTABLE_CLOCK_MILLIS + 1, and a declaration override omitting ProcessClock.
/// Act: invoke prepare_port_contract_subject on all three invalid inputs.
/// Assert: all three match their whole expected outer OperatorEscalationError (ValueRefusal), the two invalid-timestamp cases downcast their MemberSource to SubjectPreparationLocalError, and the invalid override downcasts its MemberSource to IpcOperatorEscalationAdapterSetupError::OverrideInnerDependenciesMismatch.
#[test]
fn subject_factory_refuses_invalid_timestamp_and_invalid_override() {
    // Arrange
    let factory = IpcOperatorEscalationAdapterSubjectFactory;
    let bad_override = OperatorEscalationMemberDeclaration::new(
        build_operator_escalation_typed_declaration_params(
            OperatorEscalationTypedDeclarationParamsOverrides {
                declared_inner_dependencies: Some(BTreeSet::from([
                    OperatorEscalationInnerDependencyKind::IdempotencyStore,
                ])),
                ..Default::default()
            },
        ),
    );
    let too_large_ts = MAX_REPRESENTABLE_CLOCK_MILLIS + 1_u64;
    let cases = [
        (
            PrepareEscalationPortContractSubjectParams {
                declaration_override: None,
                initial_unix_millis: 0_u64,
            },
            DegradedDependencyKind::OsServiceManager,
            Some(SubjectPreparationLocalError {
                detail: "invalid_initial_unix_millis=0".to_owned(),
            }),
            None,
        ),
        (
            PrepareEscalationPortContractSubjectParams {
                declaration_override: None,
                initial_unix_millis: too_large_ts,
            },
            DegradedDependencyKind::OsServiceManager,
            Some(SubjectPreparationLocalError {
                detail: format!("invalid_initial_unix_millis={too_large_ts}"),
            }),
            None,
        ),
        (
            PrepareEscalationPortContractSubjectParams {
                declaration_override: Some(bad_override),
                initial_unix_millis: TEST_INITIAL_UNIX_MILLIS,
            },
            DegradedDependencyKind::LocalIpcChannel,
            None,
            Some(IpcOperatorEscalationAdapterSetupError::OverrideInnerDependenciesMismatch),
        ),
    ];

    // Act & Assert
    for (params, expected_dep, expected_local_err, expected_setup_err) in cases {
        let err = match run_async(
            factory
                .prepare_port_contract_subject(params, PrepareEscalationPortContractSubjectPayload),
        ) {
            Ok(_) => panic!("invalid subject preparation must refuse"),
            Err(err) => err,
        };
        let expected_outer = OperatorEscalationError::new(OperatorEscalationErrorParams {
            failure: OperatorEscalationTypedFailure::MemberSource {
                disposition: OperatorEscalationDisposition::ValueRefusal,
                member_identifier: Some(OperatorEscalationIdentifier::Ipc),
                source: Box::new(OperatorEscalationDeclarationError::EmptyProductEncoding),
            },
            degraded_dependency: expected_dep,
            recovery_action: OperatorRecoveryAction::RunGuidedRepair,
            idempotency_key: None,
            escalated_capability: None,
        });
        assert_eq!(err, expected_outer);
        if let Some(expected_local) = expected_local_err {
            assert_eq!(
                err.downcast_member_source_ref::<SubjectPreparationLocalError>(),
                Some(&expected_local),
            );
        }
        if let Some(expected_setup) = expected_setup_err {
            assert_eq!(
                err.downcast_member_source_ref::<IpcOperatorEscalationAdapterSetupError>(),
                Some(&expected_setup),
            );
        }
    }
} // subject_factory_refuses_invalid_timestamp_and_invalid_override

/// Covers: XA-03@v2, XA-04@v4, RO-05@v2, BRANCH-SUBJECT-FACTORY-PREPARE-VALID, BRANCH-FAULT-CONTROLLER-TRANSITION-STATE, BRANCH-FAULT-CONTROLLER-ADVANCE-CLOCK
/// Contract: prepare_port_contract_subject binds a real local IPC adapter and fault controller that transitions across all seven OperatorEscalationSubstituteState variants, advances all three virtual clocks in lockstep, and refuses overflowing clock steps with PreEffectFailure without partial mutation.
/// Arrange: IpcOperatorEscalationAdapterSubjectFactory prepared at TEST_INITIAL_UNIX_MILLIS.
/// Act: cycle controller through all seven states, advance clock by 5_000 ms, and attempt an overflowing u64::MAX advance.
/// Assert: every state transition reports exact previous_state -> active_state, valid advance returns TEST_INITIAL_UNIX_MILLIS + 5_000, and overflowing advance matches whole expected outer PreEffectFailure and downcast SubjectPreparationLocalError while preserving current clock at TEST_INITIAL_UNIX_MILLIS + 5_000.
#[test]
fn subject_factory_and_fault_controller_transition_all_states_and_advance_clock() {
    // Arrange
    let factory = IpcOperatorEscalationAdapterSubjectFactory;
    let prepared = run_async(factory.prepare_port_contract_subject(
        PrepareEscalationPortContractSubjectParams {
            declaration_override: None,
            initial_unix_millis: TEST_INITIAL_UNIX_MILLIS,
        },
        PrepareEscalationPortContractSubjectPayload,
    ))
    .expect("subject preparation succeeds");
    let controller = prepared
        .fault_controller
        .as_deref()
        .expect("deterministic subject must provide fault controller");

    // Act & Assert (all 7 states)
    let mut expected_prev = OperatorEscalationSubstituteState::Healthy;
    for target_state in OperatorEscalationSubstituteState::ALL {
        let transitioned = controller
            .transition_subject_state(
                TransitionEscalationSubstituteStateParams { target_state },
                TransitionEscalationSubstituteStatePayload,
            )
            .expect("state transition succeeds");
        assert_eq!(transitioned.previous_state, expected_prev);
        assert_eq!(transitioned.active_state, target_state);
        expected_prev = target_state;
    }
    let _ = controller
        .transition_subject_state(
            TransitionEscalationSubstituteStateParams {
                target_state: OperatorEscalationSubstituteState::Healthy,
            },
            TransitionEscalationSubstituteStatePayload,
        )
        .expect("return to Healthy succeeds");

    // Act (valid advance + overflow refusal + confirm zero partial advance)
    let advanced = controller
        .advance_subject_clock(
            AdvanceEscalationSubstituteClockParams {
                delta_millis: 5_000_u64,
            },
            AdvanceEscalationSubstituteClockPayload,
        )
        .expect("valid clock advance succeeds");
    let overflow_err = controller
        .advance_subject_clock(
            AdvanceEscalationSubstituteClockParams {
                delta_millis: u64::MAX,
            },
            AdvanceEscalationSubstituteClockPayload,
        )
        .expect_err("overflowing clock advance must refuse");
    let post_overflow = controller
        .advance_subject_clock(
            AdvanceEscalationSubstituteClockParams {
                delta_millis: 0_u64,
            },
            AdvanceEscalationSubstituteClockPayload,
        )
        .expect("zero advance inspects unchanged clock");

    // Assert
    assert_eq!(advanced, TEST_INITIAL_UNIX_MILLIS + 5_000_u64);
    let expected_overflow_outer = OperatorEscalationError::new(OperatorEscalationErrorParams {
        failure: OperatorEscalationTypedFailure::MemberSource {
            disposition: OperatorEscalationDisposition::PreEffectFailure,
            member_identifier: Some(OperatorEscalationIdentifier::Ipc),
            source: Box::new(OperatorEscalationDeclarationError::EmptyProductEncoding),
        },
        degraded_dependency: DegradedDependencyKind::OsServiceManager,
        recovery_action: OperatorRecoveryAction::RunGuidedRepair,
        idempotency_key: None,
        escalated_capability: None,
    });
    assert_eq!(*overflow_err, expected_overflow_outer);
    assert_eq!(
        overflow_err.downcast_member_source_ref::<SubjectPreparationLocalError>(),
        Some(&SubjectPreparationLocalError {
            detail: format!(
                "virtual_clock_advance_out_of_bounds delta_millis={}",
                u64::MAX
            ),
        }),
    );
    assert_eq!(post_overflow, TEST_INITIAL_UNIX_MILLIS + 5_000_u64);
} // subject_factory_and_fault_controller_transition_all_states_and_advance_clock

/// Covers: XA-03@v2, XA-04@v4, RO-05@v2, XA-10@v3, BRANCH-ESCALATE-COMMIT-SUCCESS-OR-POST-SETTLEMENT-NOTIFICATION-FAILED@v2, BRANCH-ESCALATE-SETTLED-REPLAY-SUCCESS@v2, BRANCH-ESCALATE-SLOT-FORM-REFUSED@v2, BRANCH-ESCALATE-FRESH-DECODE-OR-DIGEST-REFUSED
/// Contract: IpcOperatorEscalationAdapter satisfies operator-escalation-port's reusable producer (WithResumeReplay) and consumer contracts across all six alert forms.
/// Arrange: fresh subjects prepared via IpcOperatorEscalationAdapterSubjectFactory wired into OperatorEscalationCallDeps.
/// Act: invoke run_operator_escalation_producer_contract and run_operator_escalation_consumer_contract with sample_count_per_form = 2.
/// Assert: both contract runners succeed covering all six OperatorEscalationAlertFormDescriptor variants with positive verified counts.
#[test]
fn adapter_passes_operator_escalation_producer_and_consumer_contracts() {
    // Arrange
    let factory = IpcOperatorEscalationAdapterSubjectFactory;
    let prod_subject = run_async(factory.prepare_port_contract_subject(
        PrepareEscalationPortContractSubjectParams {
            declaration_override: None,
            initial_unix_millis: TEST_INITIAL_UNIX_MILLIS,
        },
        PrepareEscalationPortContractSubjectPayload,
    ))
    .expect("producer subject prepares");
    let prod_deps = OperatorEscalationCallDeps {
        members: BTreeMap::from([(
            prod_subject.declaration.identifier(),
            Arc::clone(&prod_subject.port),
        )]),
    };
    let cons_subject = run_async(factory.prepare_port_contract_subject(
        PrepareEscalationPortContractSubjectParams {
            declaration_override: None,
            initial_unix_millis: TEST_INITIAL_UNIX_MILLIS,
        },
        PrepareEscalationPortContractSubjectPayload,
    ))
    .expect("consumer subject prepares");
    let cons_deps = OperatorEscalationCallDeps {
        members: BTreeMap::from([(
            cons_subject.declaration.identifier(),
            Arc::clone(&cons_subject.port),
        )]),
    };

    // Act
    let prod_report = run_async(run_operator_escalation_producer_contract(
        &prod_deps,
        OperatorEscalationContractRunnerParams {
            declaration: prod_subject.declaration.clone(),
            sample_count_per_form: 2_u32,
            deterministic_seed: 0x0010_2030_u64,
        },
        OperatorEscalationProducerContractPayload {
            envelope_coverage: ProducerContractEnvelopeCoverage::WithResumeReplay,
        },
    ))
    .expect("producer contract must pass");
    let cons_report = run_async(run_operator_escalation_consumer_contract(
        &cons_deps,
        OperatorEscalationContractRunnerParams {
            declaration: cons_subject.declaration.clone(),
            sample_count_per_form: 2_u32,
            deterministic_seed: 0x0040_5060_u64,
        },
        OperatorEscalationConsumerContractPayload,
    ))
    .expect("consumer contract must pass");

    // Assert
    assert_eq!(prod_report.identifier, OperatorEscalationIdentifier::Ipc);
    assert_eq!(prod_report.verified_alert_forms.len(), 6_usize);
    assert_eq!(prod_report.fresh_invocations_verified, 12_u32);
    assert_eq!(prod_report.resume_invocations_verified, 12_u32);
    assert_eq!(cons_report.identifier, OperatorEscalationIdentifier::Ipc);
    assert_eq!(cons_report.verified_accepted_forms.len(), 6_usize);
    assert!(cons_report.boundary_cases_verified > 0_u32);
    assert!(cons_report.malformed_cases_verified > 0_u32);
} // adapter_passes_operator_escalation_producer_and_consumer_contracts

/// Covers: XA-03@v2, XA-04@v4, RO-05@v2, BRANCH-SUBJECT-FACTORY-PREPARE-VALID, BRANCH-FAULT-CONTROLLER-TRANSITION-STATE, BRANCH-FAULT-CONTROLLER-ADVANCE-CLOCK
/// Contract: IpcOperatorEscalationAdapter satisfies all six checks of operator-escalation-port's reusable run_operator_escalation_port_contract under FullFaultAndLeaseInjection.
/// Arrange: IpcOperatorEscalationAdapterSubjectFactory wired into OperatorEscalationPortContractRunnerDeps with FullFaultAndLeaseInjection.
/// Act: invoke run_operator_escalation_port_contract.
/// Assert: returns Ok(report) covering OperatorEscalationPortContractCheck::ALL for OperatorEscalationIdentifier::Ipc with positive verified_case_count.
#[test]
fn adapter_passes_full_operator_escalation_port_contract() {
    // Arrange
    let deps = OperatorEscalationPortContractRunnerDeps {
        subject_factory: Arc::new(IpcOperatorEscalationAdapterSubjectFactory),
    };

    // Act
    let report = run_async(run_operator_escalation_port_contract(
        &deps,
        OperatorEscalationPortContractRunnerParams {
            sample_count_per_form: 1_u32,
            deterministic_seed: 0x00A1_B2C3_u64,
            initial_unix_millis: TEST_INITIAL_UNIX_MILLIS,
            fault_coverage: OperatorEscalationPortContractFaultCoverage::FullFaultAndLeaseInjection,
        },
        OperatorEscalationPortContractRunnerPayload,
    ))
    .expect("full port contract must pass against real IpcOperatorEscalationAdapter");

    // Assert
    assert_eq!(report.member_identifier, OperatorEscalationIdentifier::Ipc);
    assert_eq!(
        report.verified_checks,
        BTreeSet::from(OperatorEscalationPortContractCheck::ALL),
    );
    assert!(report.verified_case_count > 0_u32);
} // adapter_passes_full_operator_escalation_port_contract

/// Covers: XA-03@v2, XA-04@v4, RO-05@v2
/// Contract: out-of-band live port verification runs the four externally reachable checks under LiveServiceReachableOnly.
/// Arrange: IpcOperatorEscalationAdapterSubjectFactory wired into OperatorEscalationPortContractRunnerDeps with LiveServiceReachableOnly.
/// Act: invoke run_operator_escalation_port_contract under LiveServiceReachableOnly.
/// Assert: returns Ok(report) covering the four reachable checks for OperatorEscalationIdentifier::Ipc.
#[test]
#[ignore = "out-of-band live service port verification"]
fn live_ipc_operator_escalation_port_verification() {
    // Arrange
    let deps = OperatorEscalationPortContractRunnerDeps {
        subject_factory: Arc::new(IpcOperatorEscalationAdapterSubjectFactory),
    };

    // Act
    let report = run_async(run_operator_escalation_port_contract(
        &deps,
        OperatorEscalationPortContractRunnerParams {
            sample_count_per_form: 1_u32,
            deterministic_seed: 0x00DE_AD01_u64,
            initial_unix_millis: TEST_INITIAL_UNIX_MILLIS,
            fault_coverage: OperatorEscalationPortContractFaultCoverage::LiveServiceReachableOnly,
        },
        OperatorEscalationPortContractRunnerPayload,
    ))
    .expect("live reachable port contract must pass");

    // Assert
    assert_eq!(report.member_identifier, OperatorEscalationIdentifier::Ipc);
    assert_eq!(report.verified_checks.len(), 4_usize);
} // live_ipc_operator_escalation_port_verification
