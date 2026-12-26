//! Unit tests for `run_redirect_port_contract` across valid substitutes, regression replay, invalid configs, and defect-catching negative probes, plus `mock_run_redirect_port_contract`.

use std::sync::Arc;

use crate::declaration::{RedirectIdentifier, RedirectOperationKind};
use crate::error::{
    RedirectError, RedirectLiveRefusalDetail, RedirectPreEffectDisposition,
    RedirectPreEffectRefusalDetailParams,
};

use super::test::poll_ready;
use super::*;

struct FailingSubjectFactory;

impl IRedirectPortContractSubjectFactory for FailingSubjectFactory {
    fn prepare_port_contract_subject(
        &self,
        _params: PrepareRedirectPortContractSubjectParams,
        _payload: PrepareRedirectPortContractSubjectPayload,
    ) -> PrepareRedirectPortContractSubjectReturn {
        Err(Box::new(RedirectError::from_pre_effect_refusal_detail(
            RedirectPreEffectRefusalDetailParams {
                disposition: RedirectPreEffectDisposition::PreEffectFailure,
                detail: RedirectLiveRefusalDetail::LiveLeaseConflict,
                unconsumed_single_use: None,
            },
        )))
    }
}

struct FailingDriftDriver {
    inner: SharedRedirectPortContractDriver,
}

impl IRedirectPortContractDriver for FailingDriftDriver {
    fn advance_subject_clock(
        &self,
        params: AdvanceRedirectContractClockParams,
        payload: AdvanceRedirectContractClockPayload,
    ) -> AdvanceRedirectContractClockReturn {
        self.inner.advance_subject_clock(params, payload)
    }

    fn inject_host_config_drift(
        &self,
        _params: InjectRedirectHostDriftParams,
        _payload: InjectRedirectHostDriftPayload,
    ) -> InjectRedirectHostDriftReturn {
        Err(Box::new(RedirectError::from_pre_effect_refusal_detail(
            RedirectPreEffectRefusalDetailParams {
                disposition: RedirectPreEffectDisposition::PreEffectFailure,
                detail: RedirectLiveRefusalDetail::LiveLeaseConflict,
                unconsumed_single_use: None,
            },
        )))
    }
}

struct FailingDriftSubjectFactory {
    inner: RedirectPortSubstituteSubjectFactory,
}

impl IRedirectPortContractSubjectFactory for FailingDriftSubjectFactory {
    fn prepare_port_contract_subject(
        &self,
        params: PrepareRedirectPortContractSubjectParams,
        payload: PrepareRedirectPortContractSubjectPayload,
    ) -> PrepareRedirectPortContractSubjectReturn {
        let mut prepared = self.inner.prepare_port_contract_subject(params, payload)?;
        prepared.driver = Arc::new(FailingDriftDriver {
            inner: prepared.driver,
        });
        Ok(prepared)
    }
}

/// Covers: SI-07@v3, IC-06@v4, XA-03@v4, BRANCH-PORT-CONTRACT-INVALID-CONFIG
/// Contract: run_redirect_port_contract refuses sample_count == 0 and initial_unix_millis == 0 immediately ahead of preparing any subject, and conforms to RunRedirectPortContractFn.
/// Arrange: RedirectPortContractRunnerDeps over FailingSubjectFactory and invalid params with sample_count == 0 and initial_unix_millis == 0.
/// Act: invoke run_redirect_port_contract via RunRedirectPortContractFn on both invalid configs and invoke mock_run_redirect_port_contract.
/// Assert: returns ZeroSamplesConfigured and ZeroInitialTimestampConfigured without calling FailingSubjectFactory, and mock_run_redirect_port_contract returns Ok with verified_check_count == 10.
#[test]
fn port_contract_runner_refuses_invalid_config_and_matches_function_pointer_signature() {
    // Arrange
    let fn_ptr: RunRedirectPortContractFn = run_redirect_port_contract;
    let mock_ptr: RunRedirectPortContractFn = mock_run_redirect_port_contract;
    let deps = build_redirect_port_contract_runner_deps(
        Arc::new(FailingSubjectFactory),
        RedirectPortContractRunnerDepsOverrides,
    );

    // Act
    let zero_samples = poll_ready(fn_ptr(
        &deps,
        build_redirect_port_contract_runner_params(RedirectPortContractRunnerParamsOverrides {
            sample_count: Some(0),
            ..Default::default()
        }),
        build_redirect_port_contract_runner_payload(Default::default()),
    ));
    let zero_ts = poll_ready(fn_ptr(
        &deps,
        build_redirect_port_contract_runner_params(RedirectPortContractRunnerParamsOverrides {
            sample_count: Some(1),
            initial_unix_millis: Some(0),
            ..Default::default()
        }),
        build_redirect_port_contract_runner_payload(Default::default()),
    ));
    let mock_report = poll_ready(mock_ptr(
        &deps,
        build_redirect_port_contract_runner_params(Default::default()),
        build_redirect_port_contract_runner_payload(Default::default()),
    ))
    .expect("mock runner must return Ok");

    // Assert
    assert_eq!(
        zero_samples,
        Err(RedirectPortContractViolation::ZeroSamplesConfigured)
    );
    assert_eq!(
        zero_ts,
        Err(RedirectPortContractViolation::ZeroInitialTimestampConfigured)
    );
    assert_eq!(mock_report.verified_check_count, 10);
} // port_contract_runner_refuses_invalid_config_and_matches_function_pointer_signature

/// Covers: SI-07@v3, IC-06@v4, XA-03@v4, BRANCH-PORT-CONTRACT-BASELINE-CALL-CONTRACTS, BRANCH-PORT-CONTRACT-LIFECYCLE-AND-PASSTHROUGH, BRANCH-PORT-CONTRACT-DRIFT-FAIL-CLOSED-AND-FORCE-RESTORE, BRANCH-PORT-CONTRACT-REPLAY-MISMATCH-RECONCILE-AND-ISOLATION
/// Contract: run_redirect_port_contract executes all ten RedirectPortContractCheck checks and replayed regression cases against RedirectPortSubstituteSubjectFactory and returns verified_check_count == 10.
/// Arrange: RedirectPortSubstituteSubjectFactory, sample_count == 1, and regression cases targeting BaselineProducerAndConsumer, PriorPresentPassthroughPreservation, FailClosedDriftRefusal, and LapsedLeaseReconciliation.
/// Act: invoke run_redirect_port_contract and poll to completion.
/// Assert: returns Ok(RedirectPortContractReport { member_identifier: Npm, verified_check_count: 10, verified_case_count }) with verified_case_count >= 10.
#[test]
fn port_contract_runner_verifies_all_ten_checks_and_regression_cases_on_substitute() {
    // Arrange
    let factory = Arc::new(build_redirect_port_substitute_subject_factory(
        Default::default(),
    ));
    let deps =
        build_redirect_port_contract_runner_deps(factory, RedirectPortContractRunnerDepsOverrides);
    let params =
        build_redirect_port_contract_runner_params(RedirectPortContractRunnerParamsOverrides {
            seed: Some([0x7A_u8; 32]),
            sample_count: Some(1),
            initial_unix_millis: Some(1_700_000_000_000),
        });
    let payload =
        build_redirect_port_contract_runner_payload(RedirectPortContractRunnerPayloadOverrides {
            regression_cases: Some(vec![
                build_redirect_port_contract_regression_case(
                    RedirectPortContractRegressionCaseOverrides {
                        check: Some(RedirectPortContractCheck::BaselineProducerAndConsumer),
                        case_label: Some("baseline_regression".to_owned()),
                        seed: Some([0x11_u8; 32]),
                    },
                ),
                build_redirect_port_contract_regression_case(
                    RedirectPortContractRegressionCaseOverrides {
                        check: Some(RedirectPortContractCheck::PriorPresentPassthroughPreservation),
                        case_label: Some("passthrough_regression".to_owned()),
                        seed: Some([0x22_u8; 32]),
                    },
                ),
                build_redirect_port_contract_regression_case(
                    RedirectPortContractRegressionCaseOverrides {
                        check: Some(RedirectPortContractCheck::FailClosedDriftRefusal),
                        case_label: Some("drift_regression".to_owned()),
                        seed: Some([0x33_u8; 32]),
                    },
                ),
                build_redirect_port_contract_regression_case(
                    RedirectPortContractRegressionCaseOverrides {
                        check: Some(RedirectPortContractCheck::LapsedLeaseReconciliation),
                        case_label: Some("reconcile_regression".to_owned()),
                        seed: Some([0x44_u8; 32]),
                    },
                ),
            ]),
        });

    // Act
    let report = poll_ready(run_redirect_port_contract(&deps, params, payload))
        .expect("all ten port-contract checks must pass on RedirectPortSubstituteSubjectFactory");

    // Assert
    assert_eq!(report.member_identifier, RedirectIdentifier::Npm);
    assert_eq!(report.verified_check_count, 10_u16);
    assert!(report.verified_case_count >= 10_u32);
} // port_contract_runner_verifies_all_ten_checks_and_regression_cases_on_substitute

/// Covers: SI-07@v3, IC-06@v4, XA-03@v4, BRANCH-PORT-CONTRACT-BASELINE-CALL-CONTRACTS, BRANCH-PORT-CONTRACT-DRIFT-FAIL-CLOSED-AND-FORCE-RESTORE
/// Contract: run_redirect_port_contract surfaces SubjectPreparation and DriverControl violations intact when a factory or driver fails.
/// Arrange: FailingSubjectFactory and FailingDriftSubjectFactory wrapped in RedirectPortContractRunnerDeps.
/// Act: invoke run_redirect_port_contract on both broken factories.
/// Assert: FailingSubjectFactory yields exact SubjectPreparation on BaselineProducerAndConsumer, and FailingDriftSubjectFactory yields exact DriverControl on FailClosedDriftRefusal.
#[test]
fn port_contract_runner_surfaces_subject_preparation_and_driver_control_violations() {
    // Arrange
    let params =
        build_redirect_port_contract_runner_params(RedirectPortContractRunnerParamsOverrides {
            sample_count: Some(1),
            ..Default::default()
        });
    let prep_deps = build_redirect_port_contract_runner_deps(
        Arc::new(FailingSubjectFactory),
        RedirectPortContractRunnerDepsOverrides,
    );
    let drift_deps = build_redirect_port_contract_runner_deps(
        Arc::new(FailingDriftSubjectFactory {
            inner: build_redirect_port_substitute_subject_factory(Default::default()),
        }),
        RedirectPortContractRunnerDepsOverrides,
    );

    // Act
    let prep_err = poll_ready(run_redirect_port_contract(
        &prep_deps,
        params,
        build_redirect_port_contract_runner_payload(Default::default()),
    ))
    .expect_err("failing factory must yield SubjectPreparation");
    let drift_err = poll_ready(run_redirect_port_contract(
        &drift_deps,
        params,
        build_redirect_port_contract_runner_payload(Default::default()),
    ))
    .expect_err("failing drift driver must yield DriverControl");

    // Assert
    let expected_source = || {
        Box::new(RedirectError::from_pre_effect_refusal_detail(
            RedirectPreEffectRefusalDetailParams {
                disposition: RedirectPreEffectDisposition::PreEffectFailure,
                detail: RedirectLiveRefusalDetail::LiveLeaseConflict,
                unconsumed_single_use: None,
            },
        ))
    };
    assert_eq!(
        prep_err,
        RedirectPortContractViolation::SubjectPreparation {
            check: RedirectPortContractCheck::BaselineProducerAndConsumer,
            source: expected_source(),
        }
    );
    assert_eq!(
        drift_err,
        RedirectPortContractViolation::DriverControl {
            check: RedirectPortContractCheck::FailClosedDriftRefusal,
            source: expected_source(),
        }
    );
    let _ = RedirectOperationKind::BackupAndApply;
} // port_contract_runner_surfaces_subject_preparation_and_driver_control_violations
