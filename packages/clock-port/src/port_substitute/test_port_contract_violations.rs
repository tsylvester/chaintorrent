//! Unit tests proving `run_clock_port_contract` detects positive invocation failures, receipt-decode failures, receipt-refusal bypasses, malformed-input misclassifications, state-transition regressions, and outer-edge fault misclassifications.

use std::collections::BTreeMap;
use std::error::Error;
use std::num::NonZeroUsize;

use crate::call::{
    CallClockDepsOverrides, WiredClockMemberOverrides, build_call_clock_deps,
    build_wired_clock_member,
};
use crate::declaration::{
    ClockAuthorityScope, ClockDeclarationError, ClockDeclarationOverrides, ClockFreshnessVerdict,
    ClockIdentifier, ClockOperationKind, ClockRequestForm, FreshnessWindowBoundsOverrides,
    RetryBackoffBoundsOverrides, build_clock_declaration, build_freshness_window_bounds,
    build_retry_backoff_bounds,
};
use crate::error::{
    ClockDisposition, ClockError, ClockErrorCause, ClockErrorConstructorParamsOverrides,
    build_clock_error,
};

use super::interface::{
    ClockPortContractViolation, ClockSubstituteError, ClockSubstituteFault,
    ClockSubstituteServiceState,
};
use super::mock::{
    ClockPortContractDepsOverrides, ClockPortContractParamsOverrides,
    ClockPortContractPayloadOverrides, ClockPortSubstituteConstructorParamsOverrides,
    build_clock_port_contract_deps, build_clock_port_contract_params,
    build_clock_port_contract_payload, build_clock_port_substitute,
};
use super::run_clock_port_contract;
use super::test::poll_ready;
use super::test_port_contract::{DefectiveContractProbePort, DefectivePortMode};

/// Covers: XA-06@v3, BRANCH-PORT-CONTRACT-POSITIVE-INVOCATION-FAILED@v2, BRANCH-PORT-CONTRACT-RECEIPT-DECODE-FAILED
/// Contract: run_clock_port_contract surfaces Err(PositiveInvocationFailed) when a valid sample errors and Err(ClockDeclaration) when an emitted timestamp product fails decode_receipt.
/// Arrange: (1) target ClockPortSubstitute latched in SourceUnavailable under WallClockSample and (2) DefectiveContractProbePort emitting a 2-byte truncated timestamp frame under WallClockSample.
/// Act: invoke run_clock_port_contract on both setups.
/// Assert: setup 1 returns Err(PositiveInvocationFailed { form: WallClockSample, error: PreEffectFailure }) whose carried ClockError downcasts its opaque member source to InjectedFaultTriggered(SourceUnavailable, WallClockSample), and setup 2 returns Err(ClockDeclaration { source: TruncatedProductHeader { actual_byte_length: 2 } }).
#[test]
fn run_clock_port_contract_detects_positive_invocation_error_and_corrupt_emitted_receipt() {
    // Arrange
    let wall_decl = build_clock_declaration(ClockDeclarationOverrides {
        granted_authority_scope: Some(ClockAuthorityScope::WallClockReadOnly),
        accepted_request_forms: Some(std::collections::BTreeSet::from([
            ClockRequestForm::WallClockSample,
        ])),
        ..ClockDeclarationOverrides::default()
    });
    let faulted_sub = build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
        declaration: Some(wall_decl.clone()),
        initial_service_state: Some(ClockSubstituteServiceState::FaultLatch(
            ClockSubstituteFault::SourceUnavailable,
        )),
        ..ClockPortSubstituteConstructorParamsOverrides::default()
    });
    let failing_deps = build_clock_port_contract_deps(ClockPortContractDepsOverrides {
        call_deps: Some(build_call_clock_deps(
            BTreeMap::from([(
                ClockIdentifier::OsClock,
                build_wired_clock_member(
                    Box::new(faulted_sub),
                    WiredClockMemberOverrides {
                        declaration: Some(wall_decl.clone()),
                    },
                ),
            )]),
            CallClockDepsOverrides::default(),
        )),
        pre_effect_fault_port: None,
    });
    let healthy_sub = build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
        declaration: Some(wall_decl.clone()),
        ..ClockPortSubstituteConstructorParamsOverrides::default()
    });
    let corrupt_receipt_deps = build_clock_port_contract_deps(ClockPortContractDepsOverrides {
        call_deps: Some(build_call_clock_deps(
            BTreeMap::from([(
                ClockIdentifier::OsClock,
                build_wired_clock_member(
                    Box::new(DefectiveContractProbePort::new(
                        healthy_sub,
                        DefectivePortMode::EmitTruncatedReceipt,
                    )),
                    WiredClockMemberOverrides {
                        declaration: Some(wall_decl),
                    },
                ),
            )]),
            CallClockDepsOverrides::default(),
        )),
        pre_effect_fault_port: None,
    });
    let params = build_clock_port_contract_params(ClockPortContractParamsOverrides {
        sample_count_per_form: Some(NonZeroUsize::MIN),
        ..ClockPortContractParamsOverrides::default()
    });
    let payload = build_clock_port_contract_payload(ClockPortContractPayloadOverrides::default());

    // Act
    let positive_err = poll_ready(run_clock_port_contract(&failing_deps, params, payload));
    let decode_err = poll_ready(run_clock_port_contract(
        &corrupt_receipt_deps,
        params,
        payload,
    ));

    // Assert
    let positive_violation =
        positive_err.expect_err("faulted target must fail positive invocation");
    let recovered_member = positive_violation
        .source()
        .and_then(|src| src.downcast_ref::<ClockError>())
        .and_then(ClockError::downcast_member_source::<ClockSubstituteError>);
    assert_eq!(
        positive_violation,
        ClockPortContractViolation::PositiveInvocationFailed {
            form: ClockRequestForm::WallClockSample,
            error: build_clock_error(ClockErrorConstructorParamsOverrides {
                disposition: Some(ClockDisposition::PreEffectFailure),
                cause: Some(ClockErrorCause::from_member_error(
                    ClockSubstituteError::ZeroInitialWallClock,
                )),
            }),
        }
    );
    assert_eq!(
        recovered_member,
        Some(&ClockSubstituteError::InjectedFaultTriggered {
            fault: ClockSubstituteFault::SourceUnavailable,
            operation: ClockOperationKind::WallClockSample,
        })
    );
    assert_eq!(
        decode_err,
        Err(ClockPortContractViolation::ClockDeclaration {
            source: ClockDeclarationError::TruncatedProductHeader {
                actual_byte_length: 2_usize,
            },
        })
    );
} // run_clock_port_contract_detects_positive_invocation_error_and_corrupt_emitted_receipt

/// Covers: XA-06@v3, BRANCH-PORT-CONTRACT-RECEIPT-REFUSAL-VIOLATED@v2, BRANCH-PORT-CONTRACT-MALFORMED-INPUT-MISCLASSIFIED@v2
/// Contract: run_clock_port_contract rejects ports bypassing receipt-before-decode refusals with ReceiptRefusalViolated and ports accepting or misclassifying corrupt frames with MalformedInputMisclassified.
/// Arrange: WallClockReadOnly WallClockSample setups using DefectivePortMode::BypassReceiptRefusal, AcceptMalformedRequest, and MisclassifyMalformedAsPreEffect.
/// Act: invoke run_clock_port_contract on all three defective setups.
/// Assert: returns Err(ReceiptRefusalViolated { attempted_form: WallClockSample }), Err(MalformedInputMisclassified { accepted_form: WallClockSample, observed_disposition: None }), and Err(MalformedInputMisclassified { accepted_form: WallClockSample, observed_disposition: Some(PreEffectFailure) }).
#[test]
fn run_clock_port_contract_detects_receipt_refusal_and_malformed_input_violations() {
    // Arrange
    let wall_decl = build_clock_declaration(ClockDeclarationOverrides {
        granted_authority_scope: Some(ClockAuthorityScope::WallClockReadOnly),
        accepted_request_forms: Some(std::collections::BTreeSet::from([
            ClockRequestForm::WallClockSample,
        ])),
        ..ClockDeclarationOverrides::default()
    });
    let base_sub = build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
        declaration: Some(wall_decl.clone()),
        ..ClockPortSubstituteConstructorParamsOverrides::default()
    });
    let bypass_deps = build_clock_port_contract_deps(ClockPortContractDepsOverrides {
        call_deps: Some(build_call_clock_deps(
            BTreeMap::from([(
                ClockIdentifier::OsClock,
                build_wired_clock_member(
                    Box::new(DefectiveContractProbePort::new(
                        base_sub.clone(),
                        DefectivePortMode::BypassReceiptRefusal,
                    )),
                    WiredClockMemberOverrides {
                        declaration: Some(wall_decl.clone()),
                    },
                ),
            )]),
            CallClockDepsOverrides::default(),
        )),
        pre_effect_fault_port: None,
    });
    let accept_malformed_deps = build_clock_port_contract_deps(ClockPortContractDepsOverrides {
        call_deps: Some(build_call_clock_deps(
            BTreeMap::from([(
                ClockIdentifier::OsClock,
                build_wired_clock_member(
                    Box::new(DefectiveContractProbePort::new(
                        base_sub.clone(),
                        DefectivePortMode::AcceptMalformedRequest,
                    )),
                    WiredClockMemberOverrides {
                        declaration: Some(wall_decl.clone()),
                    },
                ),
            )]),
            CallClockDepsOverrides::default(),
        )),
        pre_effect_fault_port: None,
    });
    let misclassify_malformed_deps =
        build_clock_port_contract_deps(ClockPortContractDepsOverrides {
            call_deps: Some(build_call_clock_deps(
                BTreeMap::from([(
                    ClockIdentifier::OsClock,
                    build_wired_clock_member(
                        Box::new(DefectiveContractProbePort::new(
                            base_sub,
                            DefectivePortMode::MisclassifyMalformedAsPreEffect,
                        )),
                        WiredClockMemberOverrides {
                            declaration: Some(wall_decl),
                        },
                    ),
                )]),
                CallClockDepsOverrides::default(),
            )),
            pre_effect_fault_port: None,
        });
    let params = build_clock_port_contract_params(ClockPortContractParamsOverrides {
        sample_count_per_form: Some(NonZeroUsize::MIN),
        ..ClockPortContractParamsOverrides::default()
    });
    let payload = build_clock_port_contract_payload(ClockPortContractPayloadOverrides::default());

    // Act
    let bypass_outcome = poll_ready(run_clock_port_contract(&bypass_deps, params, payload));
    let accept_malformed_outcome = poll_ready(run_clock_port_contract(
        &accept_malformed_deps,
        params,
        payload,
    ));
    let misclassify_outcome = poll_ready(run_clock_port_contract(
        &misclassify_malformed_deps,
        params,
        payload,
    ));

    // Assert
    assert_eq!(
        bypass_outcome,
        Err(ClockPortContractViolation::ReceiptRefusalViolated {
            attempted_form: ClockRequestForm::WallClockSample,
        })
    );
    assert_eq!(
        accept_malformed_outcome,
        Err(ClockPortContractViolation::MalformedInputMisclassified {
            accepted_form: ClockRequestForm::WallClockSample,
            observed_disposition: None,
        })
    );
    assert_eq!(
        misclassify_outcome,
        Err(ClockPortContractViolation::MalformedInputMisclassified {
            accepted_form: ClockRequestForm::WallClockSample,
            observed_disposition: Some(ClockDisposition::PreEffectFailure),
        })
    );
} // run_clock_port_contract_detects_receipt_refusal_and_malformed_input_violations

/// Covers: XA-06@v3, XA-10@v3, BRANCH-PORT-CONTRACT-MONOTONIC-REGRESSION@v2, BRANCH-PORT-CONTRACT-FRESHNESS-TRANSITION-VIOLATED@v2, BRANCH-PORT-CONTRACT-RETRY-WAIT-VIOLATED@v2, BRANCH-PORT-CONTRACT-OUTER-EDGE-FAULT-MISCLASSIFIED@v3
/// Contract: run_clock_port_contract rejects monotonic tick regressions, forged freshness anchors/verdicts, under-waited XA-10 retry durations, and misclassified or operational pre_effect_fault_port handles.
/// Arrange: four defective setups exercising RegressMonotonicOnSecondRead, IgnoreFreshnessAnchor, UnderWaitOnNonFloorRetry, and an operational plus ValueRefusal pre_effect_fault_port.
/// Act: invoke run_clock_port_contract across all five setups.
/// Assert: returns exact whole-error MonotonicRegressionObserved, FreshnessTransitionViolated, RetryWaitAccountingViolated, and OuterEdgeFaultMisclassified (both None and Some(ValueRefusal)) outcomes.
#[test]
fn run_clock_port_contract_detects_monotonic_freshness_retry_and_outer_fault_violations() {
    // Arrange
    let freshness_bounds = build_freshness_window_bounds(FreshnessWindowBoundsOverrides::default());
    let retry_bounds = build_retry_backoff_bounds(RetryBackoffBoundsOverrides::default());
    let mono_retry_decl = build_clock_declaration(ClockDeclarationOverrides {
        granted_authority_scope: Some(ClockAuthorityScope::MonotonicReadAndWait),
        ..ClockDeclarationOverrides::default()
    });
    let mono_regress_deps = build_clock_port_contract_deps(ClockPortContractDepsOverrides {
        call_deps: Some(build_call_clock_deps(
            BTreeMap::from([(
                ClockIdentifier::OsClock,
                build_wired_clock_member(
                    Box::new(DefectiveContractProbePort::new(
                        build_clock_port_substitute(
                            ClockPortSubstituteConstructorParamsOverrides {
                                declaration: Some(mono_retry_decl.clone()),
                                ..ClockPortSubstituteConstructorParamsOverrides::default()
                            },
                        ),
                        DefectivePortMode::RegressMonotonicOnSecondRead,
                    )),
                    WiredClockMemberOverrides {
                        declaration: Some(mono_retry_decl.clone()),
                    },
                ),
            )]),
            CallClockDepsOverrides::default(),
        )),
        pre_effect_fault_port: None,
    });
    let freshness_decl = build_clock_declaration(ClockDeclarationOverrides {
        granted_authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadOnly),
        accepted_request_forms: Some(std::collections::BTreeSet::from([
            ClockRequestForm::FreshnessWindowCheck(freshness_bounds),
        ])),
        ..ClockDeclarationOverrides::default()
    });
    let freshness_violation_deps = build_clock_port_contract_deps(ClockPortContractDepsOverrides {
        call_deps: Some(build_call_clock_deps(
            BTreeMap::from([(
                ClockIdentifier::OsClock,
                build_wired_clock_member(
                    Box::new(DefectiveContractProbePort::new(
                        build_clock_port_substitute(
                            ClockPortSubstituteConstructorParamsOverrides {
                                declaration: Some(freshness_decl.clone()),
                                ..ClockPortSubstituteConstructorParamsOverrides::default()
                            },
                        ),
                        DefectivePortMode::IgnoreFreshnessAnchor,
                    )),
                    WiredClockMemberOverrides {
                        declaration: Some(freshness_decl),
                    },
                ),
            )]),
            CallClockDepsOverrides::default(),
        )),
        pre_effect_fault_port: None,
    });
    let retry_violation_deps = build_clock_port_contract_deps(ClockPortContractDepsOverrides {
        call_deps: Some(build_call_clock_deps(
            BTreeMap::from([(
                ClockIdentifier::OsClock,
                build_wired_clock_member(
                    Box::new(DefectiveContractProbePort::new(
                        build_clock_port_substitute(
                            ClockPortSubstituteConstructorParamsOverrides {
                                declaration: Some(mono_retry_decl.clone()),
                                ..ClockPortSubstituteConstructorParamsOverrides::default()
                            },
                        ),
                        DefectivePortMode::UnderWaitOnNonFloorRetry,
                    )),
                    WiredClockMemberOverrides {
                        declaration: Some(mono_retry_decl),
                    },
                ),
            )]),
            CallClockDepsOverrides::default(),
        )),
        pre_effect_fault_port: None,
    });
    let ok_fault_port_deps = build_clock_port_contract_deps(ClockPortContractDepsOverrides {
        call_deps: None,
        pre_effect_fault_port: Some(Some(Box::new(build_clock_port_substitute(
            ClockPortSubstituteConstructorParamsOverrides::default(),
        )))),
    });
    let value_refusal_fault_port_deps =
        build_clock_port_contract_deps(ClockPortContractDepsOverrides {
            call_deps: None,
            pre_effect_fault_port: Some(Some(Box::new(build_clock_port_substitute(
                ClockPortSubstituteConstructorParamsOverrides {
                    initial_service_state: Some(ClockSubstituteServiceState::FaultLatch(
                        ClockSubstituteFault::ReadingCorrupted,
                    )),
                    ..ClockPortSubstituteConstructorParamsOverrides::default()
                },
            )))),
        });
    let params = build_clock_port_contract_params(ClockPortContractParamsOverrides {
        sample_count_per_form: Some(NonZeroUsize::MIN),
        ..ClockPortContractParamsOverrides::default()
    });
    let payload = build_clock_port_contract_payload(ClockPortContractPayloadOverrides::default());

    // Act
    let mono_err = poll_ready(run_clock_port_contract(&mono_regress_deps, params, payload));
    let freshness_err = poll_ready(run_clock_port_contract(
        &freshness_violation_deps,
        params,
        payload,
    ));
    let retry_err = poll_ready(run_clock_port_contract(
        &retry_violation_deps,
        params,
        payload,
    ));
    let ok_fault_err = poll_ready(run_clock_port_contract(
        &ok_fault_port_deps,
        params,
        payload,
    ));
    let refusal_fault_err = poll_ready(run_clock_port_contract(
        &value_refusal_fault_port_deps,
        params,
        payload,
    ));

    // Assert
    assert_eq!(
        mono_err,
        Err(ClockPortContractViolation::MonotonicRegressionObserved {
            previous_millis: 10_000_u64,
            observed_millis: 9_999_u64,
        })
    );
    assert_eq!(
        freshness_err,
        Err(ClockPortContractViolation::FreshnessTransitionViolated {
            bounds: freshness_bounds,
            expected_verdict: ClockFreshnessVerdict::StalePastWindow,
            observed_verdict: ClockFreshnessVerdict::FreshWithinWindow,
        })
    );
    assert_eq!(
        retry_err,
        Err(ClockPortContractViolation::RetryWaitAccountingViolated {
            bounds: retry_bounds,
            expected_wait_millis: 501_u64,
            observed_wait_millis: 250_u64,
        })
    );
    assert_eq!(
        ok_fault_err,
        Err(ClockPortContractViolation::OuterEdgeFaultMisclassified {
            form: ClockRequestForm::WallClockSample,
            observed_disposition: None,
        })
    );
    assert_eq!(
        refusal_fault_err,
        Err(ClockPortContractViolation::OuterEdgeFaultMisclassified {
            form: ClockRequestForm::WallClockSample,
            observed_disposition: Some(ClockDisposition::ValueRefusal),
        })
    );
} // run_clock_port_contract_detects_monotonic_freshness_retry_and_outer_fault_violations
