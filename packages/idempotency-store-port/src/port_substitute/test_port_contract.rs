//! Unit tests for `run_idempotency_store_port_contract` across configuration refusals, baseline call-contract violation propagation, subject/clock failure wrapping, protocol-check violations, full 10-check conformance on [`super::IdempotencyStorePortSubstitute`], and [`super::mock_run_idempotency_store_port_contract`].

use std::error::Error;
use std::sync::Arc;

use crate::call::{
    IdempotencyStoreContractKind, IdempotencyStoreContractViolation,
    IdempotencyStoreRegisteredMember,
};
use crate::declaration::{
    IdempotencyStoreIdentifier, IdempotencyStoreOperationKind, build_idempotency_store_declaration,
};
use crate::error::{
    IdempotencyStoreError, IdempotencyStoreErrorOverrides, IdempotencyStorePreCustodyDisposition,
    IdempotencyStorePreCustodyRefusal, IdempotencyStoreRefusalKind, PreCustodyRefusalErrorParams,
    build_idempotency_store_error,
};
use crate::port::{
    IIdempotencyStorePort, IdempotencyStoreCallFuture, IdempotencyStorePayload,
    IdempotencyStorePortParams,
};

use super::{
    AdvancePortContractClockParams, AdvancePortContractClockPayload,
    AdvancePortContractClockReturn, IIdempotencyStorePortContractClock,
    IIdempotencyStorePortContractSubjectFactory, IdempotencyStorePortContractCheck,
    IdempotencyStorePortContractReportOverrides, IdempotencyStorePortContractRunnerDeps,
    IdempotencyStorePortContractRunnerDepsOverrides,
    IdempotencyStorePortContractRunnerParamsOverrides,
    IdempotencyStorePortContractRunnerPayloadOverrides, IdempotencyStorePortContractViolation,
    PreparePortContractSubjectParams, PreparePortContractSubjectPayload,
    PreparePortContractSubjectReturn, PreparedPortContractSubject,
    RunIdempotencyStorePortContractFn, build_idempotency_store_port_contract_report,
    build_idempotency_store_port_contract_runner_deps,
    build_idempotency_store_port_contract_runner_params,
    build_idempotency_store_port_contract_runner_payload,
    build_idempotency_store_substitute_subject_factory, mock_run_idempotency_store_port_contract,
    run_idempotency_store_port_contract,
};

struct AlwaysRefusingPort;

impl IIdempotencyStorePort for AlwaysRefusingPort {
    fn invoke<'a>(
        &'a self,
        _params: IdempotencyStorePortParams,
        payload: IdempotencyStorePayload,
    ) -> IdempotencyStoreCallFuture<'a> {
        let operation_kind = payload.input_form.operation_kind();
        Box::pin(std::future::ready(Err(
            IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
                disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
                operation_kind,
                member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                refusal: IdempotencyStorePreCustodyRefusal::UnselectedIdentifier {
                    identifier: IdempotencyStoreIdentifier::Redb,
                },
                unconsumed_single_use_slots: Vec::new(),
            }),
        )))
    }
}

struct FailingClock;

impl IIdempotencyStorePortContractClock for FailingClock {
    fn advance_subject_clock(
        &self,
        _params: AdvancePortContractClockParams,
        _payload: AdvancePortContractClockPayload,
    ) -> AdvancePortContractClockReturn {
        Err(build_idempotency_store_error(
            IdempotencyStoreErrorOverrides {
                unconsumed_single_use_slots: Some(Vec::new()),
                ..Default::default()
            },
        ))
    }
}

struct RefusingBaselineFactory;

impl IIdempotencyStorePortContractSubjectFactory for RefusingBaselineFactory {
    fn prepare_port_contract_subject(
        &self,
        params: PreparePortContractSubjectParams,
        _payload: PreparePortContractSubjectPayload,
    ) -> PreparePortContractSubjectReturn {
        let declaration = build_idempotency_store_declaration(Default::default());
        Ok(PreparedPortContractSubject {
            registered_member: IdempotencyStoreRegisteredMember {
                declaration,
                port: Arc::new(AlwaysRefusingPort),
            },
            current_unix_millis: params.initial_unix_millis,
            clock_driver: Arc::new(FailingClock),
        })
    }
}

struct BrokenConfinementFactory {
    inner: super::IdempotencyStoreSubstituteSubjectFactory,
}

impl IIdempotencyStorePortContractSubjectFactory for BrokenConfinementFactory {
    fn prepare_port_contract_subject(
        &self,
        mut params: PreparePortContractSubjectParams,
        payload: PreparePortContractSubjectPayload,
    ) -> PreparePortContractSubjectReturn {
        params.confined_namespace = None;
        self.inner.prepare_port_contract_subject(params, payload)
    }
}

/// Covers: XA-03@v2, BRANCH-PORT-CONTRACT-ZERO-CASES-OR-TIMESTAMP
/// Contract: run_idempotency_store_port_contract rejects generated_cases_per_operation == 0 and initial_unix_millis == 0 before preparing subjects.
/// Arrange: valid substitute subject factory deps paired with zero-cases and zero-timestamp runner params.
/// Act: invoke run_idempotency_store_port_contract on both invalid parameter sets.
/// Assert: returns Err(ZeroGeneratedCasesConfigured) and Err(ZeroInitialTimestampConfigured) respectively.
#[test]
fn port_contract_rejects_zero_cases_and_zero_initial_timestamp()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let factory = Arc::new(build_idempotency_store_substitute_subject_factory(
        Default::default(),
    ));
    let deps = build_idempotency_store_port_contract_runner_deps(
        factory,
        IdempotencyStorePortContractRunnerDepsOverrides,
    );
    let zero_cases = build_idempotency_store_port_contract_runner_params(
        IdempotencyStorePortContractRunnerParamsOverrides {
            generated_cases_per_operation: Some(0),
            ..Default::default()
        },
    );
    let zero_ts = build_idempotency_store_port_contract_runner_params(
        IdempotencyStorePortContractRunnerParamsOverrides {
            generated_cases_per_operation: Some(1),
            initial_unix_millis: Some(0),
            ..Default::default()
        },
    );
    let payload = build_idempotency_store_port_contract_runner_payload(
        IdempotencyStorePortContractRunnerPayloadOverrides,
    );

    // Act
    let Err(cases_err) = run_idempotency_store_port_contract(&deps, zero_cases, payload) else {
        return Err("expected ZeroGeneratedCasesConfigured".into());
    };
    let Err(ts_err) = run_idempotency_store_port_contract(&deps, zero_ts, payload) else {
        return Err("expected ZeroInitialTimestampConfigured".into());
    };

    // Assert
    assert_eq!(
        cases_err,
        IdempotencyStorePortContractViolation::ZeroGeneratedCasesConfigured
    );
    assert_eq!(
        ts_err,
        IdempotencyStorePortContractViolation::ZeroInitialTimestampConfigured
    );
    Ok(())
} // port_contract_rejects_zero_cases_and_zero_initial_timestamp

/// Covers: XA-03@v2, BRANCH-PORT-CONTRACT-BASELINE-CALL-VIOLATION
/// Contract: when the delegated crate::call producer/consumer baseline contract fails, run_idempotency_store_port_contract surfaces BaselineCallContract preserving the violation intact.
/// Arrange: a subject factory returning a broken port that always refuses invoke calls, plus the whole expected BaselineCallContract violation.
/// Act: invoke run_idempotency_store_port_contract with generated_cases_per_operation = 1 and downcast Error::source().
/// Assert: returns the whole expected BaselineCallContract violation and Error::source() downcasts to the exact inner IdempotencyStoreContractViolation.
#[test]
fn port_contract_propagates_baseline_call_contract_violation()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let deps = IdempotencyStorePortContractRunnerDeps {
        subject_factory: Arc::new(RefusingBaselineFactory),
    };
    let params = build_idempotency_store_port_contract_runner_params(
        IdempotencyStorePortContractRunnerParamsOverrides {
            generated_cases_per_operation: Some(1),
            ..Default::default()
        },
    );
    let payload = build_idempotency_store_port_contract_runner_payload(
        IdempotencyStorePortContractRunnerPayloadOverrides,
    );
    let expected_inner = IdempotencyStoreContractViolation::IdempotencyStoreCall {
        contract_kind: IdempotencyStoreContractKind::Producer,
        source: Box::new(IdempotencyStoreError::from_pre_custody_refusal(
            PreCustodyRefusalErrorParams {
                disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
                operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
                member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                refusal: IdempotencyStorePreCustodyRefusal::UnselectedIdentifier {
                    identifier: IdempotencyStoreIdentifier::Redb,
                },
                unconsumed_single_use_slots: Vec::new(),
            },
        )),
    };
    let expected_violation = IdempotencyStorePortContractViolation::BaselineCallContract(Box::new(
        IdempotencyStoreContractViolation::IdempotencyStoreCall {
            contract_kind: IdempotencyStoreContractKind::Producer,
            source: Box::new(IdempotencyStoreError::from_pre_custody_refusal(
                PreCustodyRefusalErrorParams {
                    disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
                    operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
                    member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                    refusal: IdempotencyStorePreCustodyRefusal::UnselectedIdentifier {
                        identifier: IdempotencyStoreIdentifier::Redb,
                    },
                    unconsumed_single_use_slots: Vec::new(),
                },
            )),
        },
    ));

    // Act
    let Err(violation) = run_idempotency_store_port_contract(&deps, params, payload) else {
        return Err("expected BaselineCallContract violation".into());
    };
    let recovered_inner = violation
        .source()
        .and_then(|err| err.downcast_ref::<IdempotencyStoreContractViolation>());

    // Assert
    assert_eq!(recovered_inner, Some(&expected_inner));
    assert_eq!(violation, expected_violation);
    Ok(())
} // port_contract_propagates_baseline_call_contract_violation

/// Covers: XA-03@v2, BRANCH-PORT-CONTRACT-SUBJECT-OR-CLOCK-FAILURE
/// Contract: subject preparation errors and virtual clock errors during stateful protocol checks wrap the underlying IdempotencyStoreError inside SubjectPreparation and ClockAdvancement naming the active check.
/// Arrange: a factory failing on subject preparation for HolderNamespaceIsolationAndConfinement and another factory whose clock driver fails when advancing time in MonotonicFencingAndLiveLeaseConflict.
/// Act: invoke run_idempotency_store_port_contract on both factories and downcast Error::source().
/// Assert: first equals the whole expected SubjectPreparation error on HolderNamespaceIsolationAndConfinement; second equals the whole expected ClockAdvancement error on MonotonicFencingAndLiveLeaseConflict, with both inner IdempotencyStoreError sources preserved intact.
#[test]
fn port_contract_wraps_subject_preparation_and_clock_advancement_failures()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let inner = build_idempotency_store_substitute_subject_factory(Default::default());
    let params = build_idempotency_store_port_contract_runner_params(
        IdempotencyStorePortContractRunnerParamsOverrides {
            generated_cases_per_operation: Some(1),
            ..Default::default()
        },
    );
    let payload = build_idempotency_store_port_contract_runner_payload(
        IdempotencyStorePortContractRunnerPayloadOverrides,
    );

    // Fail subject preparation specifically when HolderNamespaceIsolationAndConfinement requests a confined namespace.
    struct FailOnConfinedFactory {
        inner: super::IdempotencyStoreSubstituteSubjectFactory,
    }
    impl IIdempotencyStorePortContractSubjectFactory for FailOnConfinedFactory {
        fn prepare_port_contract_subject(
            &self,
            params: PreparePortContractSubjectParams,
            payload: PreparePortContractSubjectPayload,
        ) -> PreparePortContractSubjectReturn {
            if params.confined_namespace.is_some() {
                return Err(build_idempotency_store_error(
                    IdempotencyStoreErrorOverrides {
                        unconsumed_single_use_slots: Some(Vec::new()),
                        ..Default::default()
                    },
                ));
            }
            self.inner.prepare_port_contract_subject(params, payload)
        }
    }
    struct AlwaysFailClockFactory {
        inner: super::IdempotencyStoreSubstituteSubjectFactory,
    }
    impl IIdempotencyStorePortContractSubjectFactory for AlwaysFailClockFactory {
        fn prepare_port_contract_subject(
            &self,
            params: PreparePortContractSubjectParams,
            payload: PreparePortContractSubjectPayload,
        ) -> PreparePortContractSubjectReturn {
            let mut subj = self.inner.prepare_port_contract_subject(params, payload)?;
            subj.clock_driver = Arc::new(FailingClock);
            Ok(subj)
        }
    }

    let prep_deps = IdempotencyStorePortContractRunnerDeps {
        subject_factory: Arc::new(FailOnConfinedFactory {
            inner: inner.clone(),
        }),
    };
    let clock_deps = IdempotencyStorePortContractRunnerDeps {
        subject_factory: Arc::new(AlwaysFailClockFactory { inner }),
    };
    let expected_inner_source = build_idempotency_store_error(IdempotencyStoreErrorOverrides {
        unconsumed_single_use_slots: Some(Vec::new()),
        ..Default::default()
    });
    let expected_prep_err = IdempotencyStorePortContractViolation::SubjectPreparation {
        check: IdempotencyStorePortContractCheck::HolderNamespaceIsolationAndConfinement,
        source: Box::new(build_idempotency_store_error(
            IdempotencyStoreErrorOverrides {
                unconsumed_single_use_slots: Some(Vec::new()),
                ..Default::default()
            },
        )),
    };
    let expected_clock_err = IdempotencyStorePortContractViolation::ClockAdvancement {
        check: IdempotencyStorePortContractCheck::MonotonicFencingAndLiveLeaseConflict,
        source: Box::new(build_idempotency_store_error(
            IdempotencyStoreErrorOverrides {
                unconsumed_single_use_slots: Some(Vec::new()),
                ..Default::default()
            },
        )),
    };

    // Act
    let Err(prep_err) = run_idempotency_store_port_contract(&prep_deps, params, payload) else {
        return Err("expected SubjectPreparation error".into());
    };
    let Err(clock_err) = run_idempotency_store_port_contract(&clock_deps, params, payload) else {
        return Err("expected ClockAdvancement error".into());
    };
    let prep_source = prep_err
        .source()
        .and_then(|err| err.downcast_ref::<IdempotencyStoreError>());
    let clock_source = clock_err
        .source()
        .and_then(|err| err.downcast_ref::<IdempotencyStoreError>());

    // Assert
    assert_eq!(prep_source, Some(&expected_inner_source));
    assert_eq!(clock_source, Some(&expected_inner_source));
    assert_eq!(prep_err, expected_prep_err);
    assert_eq!(clock_err, expected_clock_err);
    Ok(())
} // port_contract_wraps_subject_preparation_and_clock_advancement_failures

/// Covers: XA-03@v2, BRANCH-PORT-CONTRACT-PROTOCOL-CHECK-VIOLATION
/// Contract: when a subject ignores holder namespace confinement, HolderNamespaceIsolationAndConfinement halts with ExpectedRefusalMissing naming HolderNamespaceIsolationAndConfinement, AcquireStageLease, and ReceiptFormRefusal.
/// Arrange: BrokenConfinementFactory that strips confined_namespace when preparing subjects.
/// Act: invoke run_idempotency_store_port_contract with generated_cases_per_operation = 1.
/// Assert: returns the whole expected ExpectedRefusalMissing violation.
#[test]
fn port_contract_detects_protocol_check_violation_on_broken_confinement()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let deps = IdempotencyStorePortContractRunnerDeps {
        subject_factory: Arc::new(BrokenConfinementFactory {
            inner: build_idempotency_store_substitute_subject_factory(Default::default()),
        }),
    };
    let params = build_idempotency_store_port_contract_runner_params(
        IdempotencyStorePortContractRunnerParamsOverrides {
            generated_cases_per_operation: Some(1),
            ..Default::default()
        },
    );
    let payload = build_idempotency_store_port_contract_runner_payload(
        IdempotencyStorePortContractRunnerPayloadOverrides,
    );

    // Act
    let Err(violation) = run_idempotency_store_port_contract(&deps, params, payload) else {
        return Err("expected protocol check violation".into());
    };

    // Assert
    assert_eq!(
        violation,
        IdempotencyStorePortContractViolation::ExpectedRefusalMissing {
            check: IdempotencyStorePortContractCheck::HolderNamespaceIsolationAndConfinement,
            operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
            expected_refusal: IdempotencyStoreRefusalKind::ReceiptFormRefusal,
        }
    );
    Ok(())
} // port_contract_detects_protocol_check_violation_on_broken_confinement

/// Covers: XA-03@v2, BRANCH-PORT-CONTRACT-ALL-CHECKS-PASS@v2
/// Contract: run_idempotency_store_port_contract passes all 10 IdempotencyStorePortContractCheck checks against IdempotencyStoreSubstituteSubjectFactory and mock_run_idempotency_store_port_contract conforms to RunIdempotencyStorePortContractFn.
/// Arrange: validated IdempotencyStoreSubstituteSubjectFactory and deterministic runner params.
/// Act: invoke both run_idempotency_store_port_contract and mock_run_idempotency_store_port_contract via RunIdempotencyStorePortContractFn.
/// Assert: real runner returns verified_check_count == 10, member_identifier == Redb, and verified_case_count >= 10; mock returns the built default report.
#[test]
fn port_contract_passes_all_ten_checks_on_substitute_and_matches_function_mock()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let factory = Arc::new(build_idempotency_store_substitute_subject_factory(
        Default::default(),
    ));
    let deps = build_idempotency_store_port_contract_runner_deps(
        factory,
        IdempotencyStorePortContractRunnerDepsOverrides,
    );
    let params = build_idempotency_store_port_contract_runner_params(
        IdempotencyStorePortContractRunnerParamsOverrides {
            generated_cases_per_operation: Some(1),
            ..Default::default()
        },
    );
    let payload = build_idempotency_store_port_contract_runner_payload(
        IdempotencyStorePortContractRunnerPayloadOverrides,
    );
    let real_fn: RunIdempotencyStorePortContractFn = run_idempotency_store_port_contract;
    let mock_fn: RunIdempotencyStorePortContractFn = mock_run_idempotency_store_port_contract;

    // Act
    let report = real_fn(&deps, params, payload)?;
    let mock_report = mock_fn(&deps, params, payload)?;

    // Assert
    assert_eq!(report.member_identifier, IdempotencyStoreIdentifier::Redb);
    assert_eq!(report.verified_check_count, 10);
    assert!(report.verified_case_count >= 10);
    assert_eq!(
        mock_report,
        build_idempotency_store_port_contract_report(
            IdempotencyStorePortContractReportOverrides::default(),
        )
    );
    Ok(())
} // port_contract_passes_all_ten_checks_on_substitute_and_matches_function_mock
