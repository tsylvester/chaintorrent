//! Unit tests covering `run_lifecycle_port_contract` precondition refusals, baseline failures, protocol/reconcile violation detection, and full end-to-end verification over `LifecycleSubstituteSubjectFactory` for [`super`].

use std::error::Error;
use std::sync::Arc;

use crate::call::{
    LifecycleContractCheck, LifecycleContractError, LifecycleContractRegressionCaseOverrides,
    MAX_LIFECYCLE_CONTRACT_CASES_PER_FORM, build_lifecycle_contract_regression_case,
};
use crate::declaration::LifecycleIdentifier;
use crate::error::{
    LifecycleDisposition, LifecycleError, LifecycleErrorSpec, LifecycleErrorVerifiedParams,
    LifecyclePreCustodyDisposition, LifecycleReceiptSlot, LifecycleRefusalKind,
    LifecycleVerifiedPreCustodyRefusalDetail,
};
use crate::port::{ILifecyclePort, LifecycleCallFuture, LifecyclePayload, LifecyclePortParams};

use super::test::poll_ready;
use crate::port_substitute::{
    AdvanceLifecycleContractClockParams, AdvanceLifecycleContractClockPayload,
    AdvanceLifecycleContractClockReturn, ILifecyclePortContractClock,
    ILifecyclePortContractSubjectFactory, LifecyclePortContractCheck, LifecyclePortContractDeps,
    LifecyclePortContractError, LifecyclePortContractFn, LifecyclePortContractParamsOverrides,
    LifecyclePortContractPayloadOverrides, LifecycleSubstituteSubjectFactory,
    PrepareLifecycleContractSubjectParams, PrepareLifecycleContractSubjectPayload,
    PrepareLifecycleContractSubjectReturn, build_lifecycle_port_contract_deps,
    build_lifecycle_port_contract_params, build_lifecycle_port_contract_payload,
    build_lifecycle_substitute_subject_factory, run_lifecycle_port_contract,
};

fn expected_pre_effect_receipt_err() -> LifecycleError {
    LifecycleError::new(LifecycleErrorVerifiedParams {
        spec: LifecycleErrorSpec::PreCustodyRefusal {
            disposition: LifecyclePreCustodyDisposition::PreEffectFailure,
            detail: LifecycleVerifiedPreCustodyRefusalDetail::ReceiptFormRefusal {
                expected_slot: LifecycleReceiptSlot::Command,
            },
            unconsumed_authorization: None,
        },
    })
}

struct FailingSubjectFactory;

impl ILifecyclePortContractSubjectFactory for FailingSubjectFactory {
    fn prepare_lifecycle_contract_subject(
        &self,
        _params: PrepareLifecycleContractSubjectParams,
        _payload: PrepareLifecycleContractSubjectPayload,
    ) -> PrepareLifecycleContractSubjectReturn {
        Err(Box::new(expected_pre_effect_receipt_err()))
    }
}

struct NoFaultInjectorFactory {
    inner: LifecycleSubstituteSubjectFactory,
}

impl ILifecyclePortContractSubjectFactory for NoFaultInjectorFactory {
    fn prepare_lifecycle_contract_subject(
        &self,
        params: PrepareLifecycleContractSubjectParams,
        payload: PrepareLifecycleContractSubjectPayload,
    ) -> PrepareLifecycleContractSubjectReturn {
        let mut subject = self
            .inner
            .prepare_lifecycle_contract_subject(params, payload)?;
        subject.fault_injector = None;
        Ok(subject)
    }
}

struct AlwaysFailPort;

impl ILifecyclePort for AlwaysFailPort {
    fn invoke<'a>(
        &'a self,
        _params: LifecyclePortParams,
        _payload: LifecyclePayload,
    ) -> LifecycleCallFuture<'a> {
        Box::pin(std::future::ready(Err(expected_pre_effect_receipt_err())))
    }
}

struct BrokenBaselineFactory {
    inner: LifecycleSubstituteSubjectFactory,
}

impl ILifecyclePortContractSubjectFactory for BrokenBaselineFactory {
    fn prepare_lifecycle_contract_subject(
        &self,
        params: PrepareLifecycleContractSubjectParams,
        payload: PrepareLifecycleContractSubjectPayload,
    ) -> PrepareLifecycleContractSubjectReturn {
        let mut subject = self
            .inner
            .prepare_lifecycle_contract_subject(params, payload)?;
        subject.call_port = Box::new(AlwaysFailPort);
        Ok(subject)
    }
}

struct FailingClock;

impl ILifecyclePortContractClock for FailingClock {
    fn advance_subject_clock(
        &self,
        _params: AdvanceLifecycleContractClockParams,
        _payload: AdvanceLifecycleContractClockPayload,
    ) -> AdvanceLifecycleContractClockReturn {
        Err(Box::new(expected_pre_effect_receipt_err()))
    }
}

struct BrokenClockFactory {
    inner: LifecycleSubstituteSubjectFactory,
}

impl ILifecyclePortContractSubjectFactory for BrokenClockFactory {
    fn prepare_lifecycle_contract_subject(
        &self,
        params: PrepareLifecycleContractSubjectParams,
        payload: PrepareLifecycleContractSubjectPayload,
    ) -> PrepareLifecycleContractSubjectReturn {
        let mut subject = self
            .inner
            .prepare_lifecycle_contract_subject(params, payload)?;
        subject.clock_driver = Arc::new(FailingClock);
        Ok(subject)
    }
}

/// Covers: SI-06@v2, IC-03@v2, XA-03@v2, BRANCH-PORT-CONTRACT-PRECONDITION-OR-SUBJECT-REFUSAL
/// Contract: run_lifecycle_port_contract refuses out-of-bounds cases_per_form, zero initial_unix_millis, subject preparation failures, and missing fault_injector when require_fault_injection is true.
/// Arrange: valid substitute factory, FailingSubjectFactory, and NoFaultInjectorFactory.
/// Act: invoke run_lifecycle_port_contract across each precondition failure.
/// Assert: exact CasesPerFormOutOfBounds, ZeroInitialTimestampConfigured, SubjectPreparation, and FaultInjectorRequired errors are returned.
#[test]
fn port_contract_refuses_invalid_preconditions_and_missing_fault_injector()
-> Result<(), Box<dyn Error>> {
    // Arrange
    let factory = build_lifecycle_substitute_subject_factory(Default::default());
    let valid_deps =
        build_lifecycle_port_contract_deps(Arc::new(factory.clone()), Default::default());
    let failing_deps = LifecyclePortContractDeps {
        subject_factory: Arc::new(FailingSubjectFactory),
    };
    let no_fault_deps = LifecyclePortContractDeps {
        subject_factory: Arc::new(NoFaultInjectorFactory { inner: factory }),
    };
    let over_cases = MAX_LIFECYCLE_CONTRACT_CASES_PER_FORM.saturating_add(1);

    // Act
    let err_zero_cases = poll_ready(run_lifecycle_port_contract(
        &valid_deps,
        build_lifecycle_port_contract_params(LifecyclePortContractParamsOverrides {
            cases_per_form: Some(0),
            ..Default::default()
        }),
        build_lifecycle_port_contract_payload(Default::default()),
    ))?;
    let err_over_cases = poll_ready(run_lifecycle_port_contract(
        &valid_deps,
        build_lifecycle_port_contract_params(LifecyclePortContractParamsOverrides {
            cases_per_form: Some(over_cases),
            ..Default::default()
        }),
        build_lifecycle_port_contract_payload(Default::default()),
    ))?;
    let err_zero_ts = poll_ready(run_lifecycle_port_contract(
        &valid_deps,
        build_lifecycle_port_contract_params(LifecyclePortContractParamsOverrides {
            cases_per_form: Some(1),
            initial_unix_millis: Some(0),
            ..Default::default()
        }),
        build_lifecycle_port_contract_payload(Default::default()),
    ))?;
    let err_prep = poll_ready(run_lifecycle_port_contract(
        &failing_deps,
        build_lifecycle_port_contract_params(LifecyclePortContractParamsOverrides {
            cases_per_form: Some(1),
            ..Default::default()
        }),
        build_lifecycle_port_contract_payload(Default::default()),
    ))?;
    let err_no_fault = poll_ready(run_lifecycle_port_contract(
        &no_fault_deps,
        build_lifecycle_port_contract_params(LifecyclePortContractParamsOverrides {
            cases_per_form: Some(1),
            require_fault_injection: Some(true),
            ..Default::default()
        }),
        build_lifecycle_port_contract_payload(Default::default()),
    ))?;

    // Assert
    assert_eq!(
        err_zero_cases,
        Err(LifecyclePortContractError::CasesPerFormOutOfBounds {
            cases_per_form: 0,
            max_cases_per_form: MAX_LIFECYCLE_CONTRACT_CASES_PER_FORM,
        })
    );
    assert_eq!(
        err_over_cases,
        Err(LifecyclePortContractError::CasesPerFormOutOfBounds {
            cases_per_form: over_cases,
            max_cases_per_form: MAX_LIFECYCLE_CONTRACT_CASES_PER_FORM,
        })
    );
    assert_eq!(
        err_zero_ts,
        Err(LifecyclePortContractError::ZeroInitialTimestampConfigured)
    );
    assert_eq!(
        err_prep,
        Err(LifecyclePortContractError::SubjectPreparation {
            check: LifecyclePortContractCheck::RegisteredSubjectAndParameterBounds,
            source: Box::new(expected_pre_effect_receipt_err()),
        })
    );
    assert_eq!(
        err_no_fault,
        Err(LifecyclePortContractError::FaultInjectorRequired)
    );
    Ok(())
} // port_contract_refuses_invalid_preconditions_and_missing_fault_injector

/// Covers: SI-06@v2, IC-03@v2, XA-03@v2, BRANCH-PORT-CONTRACT-BASELINE-PRODUCER-OR-CONSUMER-FAILURE
/// Contract: when baseline producer or consumer conformance fails, run_lifecycle_port_contract surfaces LifecycleContractError intact under BaselineProducerAndConsumerConformance.
/// Arrange: BrokenBaselineFactory returning AlwaysFailPort for call_port and a deterministic regression fixture replayed first.
/// Act: invoke run_lifecycle_port_contract with cases_per_form = 1 and the deterministic regression fixture.
/// Assert: resolves to exact Err(BaselineCallContract { check: BaselineProducerAndConsumerConformance, source: UnexpectedCallDisposition { .. } }).
#[test]
fn port_contract_surfaces_baseline_producer_or_consumer_failure() -> Result<(), Box<dyn Error>> {
    // Arrange
    let factory = build_lifecycle_substitute_subject_factory(Default::default());
    let deps = LifecyclePortContractDeps {
        subject_factory: Arc::new(BrokenBaselineFactory { inner: factory }),
    };
    let params = build_lifecycle_port_contract_params(LifecyclePortContractParamsOverrides {
        cases_per_form: Some(1),
        ..Default::default()
    });
    let regression = build_lifecycle_contract_regression_case(
        LifecycleContractRegressionCaseOverrides::default(),
    );
    let payload = build_lifecycle_port_contract_payload(LifecyclePortContractPayloadOverrides {
        regression_cases: Some(vec![regression.clone()]),
        ..Default::default()
    });

    // Act
    let outcome = poll_ready(run_lifecycle_port_contract(&deps, params, payload))?;

    // Assert
    assert_eq!(
        outcome,
        Err(LifecyclePortContractError::BaselineCallContract {
            check: LifecyclePortContractCheck::BaselineProducerAndConsumerConformance,
            source: Box::new(LifecycleContractError::UnexpectedCallDisposition {
                member: LifecycleIdentifier::Systemd,
                check: LifecycleContractCheck::ProducerAcceptedCallSucceeds,
                actual_disposition: Some(LifecycleDisposition::PreEffectFailure),
                actual_refusal_kind: Some(LifecycleRefusalKind::ReceiptFormRefusal),
                minimal_case: Some(regression),
            }),
        })
    );
    Ok(())
} // port_contract_surfaces_baseline_producer_or_consumer_failure

/// Covers: SI-06@v2, IC-03@v2, XA-03@v2, BRANCH-PORT-CONTRACT-PROTOCOL-STATE-OR-RECONCILE-VIOLATION
/// Contract: a protocol/clock violation during lock-contention checks fails closed naming SingleInstanceLockContentionAndTtlExpiry.
/// Arrange: BrokenClockFactory whose clock_driver fails on advance_subject_clock.
/// Act: invoke run_lifecycle_port_contract with cases_per_form = 1.
/// Assert: resolves to exact Err(SubjectControl { check: SingleInstanceLockContentionAndTtlExpiry, source }).
#[test]
fn port_contract_detects_protocol_and_clock_violations() -> Result<(), Box<dyn Error>> {
    // Arrange
    let factory = build_lifecycle_substitute_subject_factory(Default::default());
    let deps = LifecyclePortContractDeps {
        subject_factory: Arc::new(BrokenClockFactory { inner: factory }),
    };
    let params = build_lifecycle_port_contract_params(LifecyclePortContractParamsOverrides {
        cases_per_form: Some(1),
        ..Default::default()
    });

    // Act
    let outcome = poll_ready(run_lifecycle_port_contract(
        &deps,
        params,
        build_lifecycle_port_contract_payload(Default::default()),
    ))?;

    // Assert
    assert_eq!(
        outcome,
        Err(LifecyclePortContractError::SubjectControl {
            check: LifecyclePortContractCheck::SingleInstanceLockContentionAndTtlExpiry,
            source: Box::new(expected_pre_effect_receipt_err()),
        })
    );
    Ok(())
} // port_contract_detects_protocol_and_clock_violations

/// Covers: SI-06@v2, IC-03@v2, XA-03@v2, BRANCH-PORT-CONTRACT-SUCCESS
/// Contract: run_lifecycle_port_contract verifies all ten checks over LifecycleSubstituteSubjectFactory (with fault injection) and also succeeds in live-like mode (require_fault_injection: false, fault_injector: None).
/// Arrange: default LifecycleSubstituteSubjectFactory and NoFaultInjectorFactory with cases_per_form = 1.
/// Act: invoke run_lifecycle_port_contract through LifecyclePortContractFn on both factories.
/// Assert: full substitute verifies all 10 checks with verified_case_count > 0; live-like mode succeeds with fewer fault-dependent checks verified.
#[test]
fn port_contract_passes_all_ten_checks_on_lifecycle_substitute() -> Result<(), Box<dyn Error>> {
    // Arrange
    let factory = build_lifecycle_substitute_subject_factory(Default::default());
    let full_deps =
        build_lifecycle_port_contract_deps(Arc::new(factory.clone()), Default::default());
    let live_deps = LifecyclePortContractDeps {
        subject_factory: Arc::new(NoFaultInjectorFactory { inner: factory }),
    };
    let runner: LifecyclePortContractFn = run_lifecycle_port_contract;

    // Act
    let full_report = poll_ready(runner(
        &full_deps,
        build_lifecycle_port_contract_params(LifecyclePortContractParamsOverrides {
            cases_per_form: Some(1),
            require_fault_injection: Some(true),
            ..Default::default()
        }),
        build_lifecycle_port_contract_payload(Default::default()),
    ))??;
    let live_report = poll_ready(runner(
        &live_deps,
        build_lifecycle_port_contract_params(LifecyclePortContractParamsOverrides {
            cases_per_form: Some(1),
            require_fault_injection: Some(false),
            ..Default::default()
        }),
        build_lifecycle_port_contract_payload(Default::default()),
    ))??;

    // Assert
    assert_eq!(full_report.member, LifecycleIdentifier::Systemd);
    assert_eq!(full_report.verified_check_count, 10);
    assert!(full_report.verified_case_count > 0);
    assert_eq!(live_report.member, LifecycleIdentifier::Systemd);
    assert!(live_report.verified_check_count >= 7);
    assert!(live_report.verified_case_count > 0);
    Ok(())
} // port_contract_passes_all_ten_checks_on_lifecycle_substitute
