//! Unit tests proving `read_clock` and `wait_clock_retry` input-form receipt refusals, cross-method refusals, port-error propagation with opaque member downcasting, and output-form receipt refusals.

use std::collections::BTreeMap;
use std::sync::mpsc::{TryRecvError, sync_channel};

use crate::declaration::{
    ClockAuthorityScope, ClockDeclarationError, ClockDeclarationOverrides, ClockIdentifier,
    ClockOperationKind, ClockRequestForm, ClockStagePlanParamsOverrides, ClockTimestampForm,
    ClockTimestampProductOverrides, ClockTimestampView, FreshnessWindowBoundsOverrides,
    RetryBackoffBoundsOverrides, build_clock_declaration, build_clock_stage_plan_params,
    build_clock_timestamp_product, build_freshness_window_bounds, build_retry_backoff_bounds,
    wrap_raw_clock_request_encoding_for_test,
};
use crate::error::{
    ClockDisposition, ClockErrorCause, ClockErrorConstructorParamsOverrides, ClockProductSlot,
    ClockRefusalDetail, SyntheticClockMemberError, SyntheticClockMemberErrorOverrides,
    build_clock_error, build_synthetic_clock_member_error,
};
use crate::port::ClockInvocationEnvelope;

use super::mock::{
    CallClockDepsOverrides, CallClockParamsOverrides, CallClockPayloadOverrides,
    WiredClockMemberOverrides, build_call_clock_deps, build_call_clock_params,
    build_call_clock_payload, build_wired_clock_member,
};
use super::test::{ScriptedOutcomeClockPort, TestCohesiveClockPort, poll_future_ready};
use super::{read_clock, wait_clock_retry};

/// Covers: XA-06@v3, XA-10@v3, BRANCH-READ-CLOCK-UNSELECTED-IDENTIFIER, BRANCH-WAIT-CLOCK-RETRY-UNSELECTED-IDENTIFIER
/// Contract: read_clock and wait_clock_retry refuse an unwired ClockIdentifier fail-closed before inspecting payload.envelope or invoking any port handle.
/// Arrange: CallClockDeps built with an empty ClockPortMemberTable, default OsClock CallClockParams, and a ResumeByKey CallClockPayload.
/// Act: invoke read_clock(&deps, params, payload) and poll wait_clock_retry(&deps, params, payload) to completion.
/// Assert: both outcomes equal Err(ClockError) with ValueRefusal and UnselectedIdentifier { identifier: ClockIdentifier::OsClock }, refusal_detail() equals Some(&UnselectedIdentifier { identifier: ClockIdentifier::OsClock }), and member_source() is None.
#[test]
fn read_and_wait_clock_refuse_unwired_identifier_before_envelope_or_acceptance_checks() {
    // Arrange
    let deps = build_call_clock_deps(BTreeMap::new(), CallClockDepsOverrides::default());
    let params = build_call_clock_params(CallClockParamsOverrides::default());
    let payload = build_call_clock_payload(CallClockPayloadOverrides {
        idempotency_key: None,
        envelope: Some(ClockInvocationEnvelope::ResumeByKey),
    });
    let expected_detail = ClockRefusalDetail::UnselectedIdentifier {
        identifier: ClockIdentifier::OsClock,
    };
    let expected_error = build_clock_error(ClockErrorConstructorParamsOverrides {
        disposition: Some(ClockDisposition::ValueRefusal),
        cause: Some(ClockErrorCause::RefusalDetail(expected_detail.clone())),
    });

    // Act
    let read_outcome = read_clock(&deps, params, payload.clone());
    let wait_outcome = poll_future_ready(wait_clock_retry(&deps, params, payload));

    // Assert
    for actual_outcome in [read_outcome, wait_outcome] {
        let actual_error = actual_outcome.expect_err("unwired OsClock must refuse fail-closed");
        assert_eq!(actual_error, expected_error);
        assert_eq!(actual_error.refusal_detail(), Some(&expected_detail));
        assert!(actual_error.member_source().is_none());
    }
} // read_and_wait_clock_refuse_unwired_identifier_before_envelope_or_acceptance_checks

/// Covers: XA-06@v3, XA-10@v3, BRANCH-READ-CLOCK-RESUME-BY-KEY-REFUSED, BRANCH-WAIT-CLOCK-RETRY-RESUME-BY-KEY-REFUSED
/// Contract: read_clock and wait_clock_retry refuse ClockInvocationEnvelope::ResumeByKey fail-closed on receipt before accept_clock_forms or port invocation.
/// Arrange: wired WallClockReadOnly OsClock member accepting only WallClockSample with an mpsc invocation observer, MonotonicSample stage-plan CallClockParams, and a ResumeByKey CallClockPayload.
/// Act: invoke read_clock and wait_clock_retry with ResumeByKey.
/// Assert: both outcomes equal Err(ClockError) with ValueRefusal and ReceiptFormRefusal { expected_slot: ClockProductSlot::RequestInput }, member_source() is None, and the port invocation observer channel is empty.
#[test]
fn read_and_wait_clock_refuse_resume_by_key_before_form_acceptance_or_port_invocation() {
    // Arrange
    let (sender, receiver) = sync_channel(4);
    let declaration = build_clock_declaration(ClockDeclarationOverrides {
        identifier: Some(ClockIdentifier::OsClock),
        granted_authority_scope: Some(ClockAuthorityScope::WallClockReadOnly),
        accepted_request_forms: Some(std::collections::BTreeSet::from([
            ClockRequestForm::WallClockSample,
        ])),
        can_raise_post_admission_refusal_or_failure: Some(true),
    });
    let port = TestCohesiveClockPort::new(
        declaration.clone(),
        1_700_000_020_000_u64,
        50_000_u64,
        5_000_u64,
        Some(sender),
    );
    let deps = build_call_clock_deps(
        BTreeMap::from([(
            ClockIdentifier::OsClock,
            build_wired_clock_member(
                Box::new(port),
                WiredClockMemberOverrides {
                    declaration: Some(declaration),
                },
            ),
        )]),
        CallClockDepsOverrides::default(),
    );
    let params = build_call_clock_params(CallClockParamsOverrides {
        identifier: None,
        plan_params: Some(build_clock_stage_plan_params(
            ClockStagePlanParamsOverrides {
                required_authority_scope: Some(ClockAuthorityScope::MonotonicReadOnly),
                requested_form: Some(ClockRequestForm::MonotonicSample),
            },
        )),
    });
    let payload = build_call_clock_payload(CallClockPayloadOverrides {
        idempotency_key: None,
        envelope: Some(ClockInvocationEnvelope::ResumeByKey),
    });
    let expected_detail = ClockRefusalDetail::ReceiptFormRefusal {
        expected_slot: ClockProductSlot::RequestInput,
    };
    let expected_error = build_clock_error(ClockErrorConstructorParamsOverrides {
        disposition: Some(ClockDisposition::ValueRefusal),
        cause: Some(ClockErrorCause::RefusalDetail(expected_detail.clone())),
    });

    // Act
    let read_outcome = read_clock(&deps, params, payload.clone());
    let wait_outcome = poll_future_ready(wait_clock_retry(&deps, params, payload));

    // Assert
    for actual_outcome in [read_outcome, wait_outcome] {
        let actual_error =
            actual_outcome.expect_err("ResumeByKey must refuse fail-closed on receipt");
        assert_eq!(actual_error, expected_error);
        assert_eq!(actual_error.refusal_detail(), Some(&expected_detail));
        assert!(actual_error.member_source().is_none());
    }
    assert_eq!(receiver.try_recv(), Err(TryRecvError::Empty));
} // read_and_wait_clock_refuse_resume_by_key_before_form_acceptance_or_port_invocation

/// Covers: XA-06@v3, XA-10@v3, BRANCH-READ-CLOCK-WAIT-FORM-REFUSED, BRANCH-WAIT-CLOCK-RETRY-READ-FORM-REFUSED, BRANCH-READ-CLOCK-INPUT-FORM-REFUSED, BRANCH-WAIT-CLOCK-RETRY-INPUT-FORM-REFUSED
/// Contract: read_clock refuses RetryBackoffWait and all five ClockCompositionRefusal causes before port invocation, and wait_clock_retry refuses read forms and composition refusals before port invocation.
/// Arrange: wired WallAndMonotonicReadOnly OsClock member accepting WallClockSample and MonotonicSample with an mpsc invocation observer, paired with cross-method and composition refusal tables using truncated 3-byte Fresh payloads.
/// Act: invoke read_clock for read-refusal and cross-method wait cases, and wait_clock_retry for wait-refusal and cross-method read cases.
/// Assert: every row equals Err(ClockError) with ValueRefusal and ReceiptFormRefusal { expected_slot: ClockProductSlot::RequestInput }, member_source() is None, and the port invocation observer channel remains empty.
#[test]
fn read_and_wait_clock_refuse_cross_method_and_input_form_acceptance_violations_without_invoking_port()
 {
    // Arrange
    let (sender, receiver) = sync_channel(8);
    let undeclared_fresh = ClockRequestForm::FreshnessWindowCheck(build_freshness_window_bounds(
        FreshnessWindowBoundsOverrides {
            declared_window_millis: Some(45_000_u64),
            stricter_local_cap_millis: Some(Some(10_000_u64)),
        },
    ));
    let unaccepted_retry = ClockRequestForm::RetryBackoffWait(build_retry_backoff_bounds(
        RetryBackoffBoundsOverrides::default(),
    ));
    let declaration = build_clock_declaration(ClockDeclarationOverrides {
        identifier: Some(ClockIdentifier::OsClock),
        granted_authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadOnly),
        accepted_request_forms: Some(std::collections::BTreeSet::from([
            ClockRequestForm::WallClockSample,
            ClockRequestForm::MonotonicSample,
        ])),
        can_raise_post_admission_refusal_or_failure: Some(true),
    });
    let port = TestCohesiveClockPort::new(
        declaration.clone(),
        1_700_000_020_000_u64,
        50_000_u64,
        5_000_u64,
        Some(sender),
    );
    let deps = build_call_clock_deps(
        BTreeMap::from([(
            ClockIdentifier::OsClock,
            build_wired_clock_member(
                Box::new(port),
                WiredClockMemberOverrides {
                    declaration: Some(declaration),
                },
            ),
        )]),
        CallClockDepsOverrides::default(),
    );
    let read_cases = [
        (
            "BRANCH-READ-CLOCK-WAIT-FORM-REFUSED: RetryBackoffWait rejected by read_clock",
            build_call_clock_params(CallClockParamsOverrides {
                identifier: None,
                plan_params: Some(build_clock_stage_plan_params(
                    ClockStagePlanParamsOverrides {
                        required_authority_scope: Some(ClockAuthorityScope::MonotonicReadAndWait),
                        requested_form: Some(unaccepted_retry),
                    },
                )),
            }),
            build_call_clock_payload(CallClockPayloadOverrides {
                idempotency_key: None,
                envelope: Some(ClockInvocationEnvelope::Fresh(
                    wrap_raw_clock_request_encoding_for_test(unaccepted_retry, b"BAD".to_vec()),
                )),
            }),
        ),
        (
            "StageScopeDeniesOperation: WallClockReadOnly stage scope denies MonotonicSample",
            build_call_clock_params(CallClockParamsOverrides {
                identifier: None,
                plan_params: Some(build_clock_stage_plan_params(
                    ClockStagePlanParamsOverrides {
                        required_authority_scope: Some(ClockAuthorityScope::WallClockReadOnly),
                        requested_form: Some(ClockRequestForm::MonotonicSample),
                    },
                )),
            }),
            build_call_clock_payload(CallClockPayloadOverrides {
                idempotency_key: None,
                envelope: Some(ClockInvocationEnvelope::Fresh(
                    wrap_raw_clock_request_encoding_for_test(
                        ClockRequestForm::MonotonicSample,
                        b"BAD".to_vec(),
                    ),
                )),
            }),
        ),
        (
            "InsufficientGrantedAuthority: WallAndMonotonicReadAndWait exceeds WallAndMonotonicReadOnly",
            build_call_clock_params(CallClockParamsOverrides {
                identifier: None,
                plan_params: Some(build_clock_stage_plan_params(
                    ClockStagePlanParamsOverrides {
                        required_authority_scope: Some(
                            ClockAuthorityScope::WallAndMonotonicReadAndWait,
                        ),
                        requested_form: Some(ClockRequestForm::WallClockSample),
                    },
                )),
            }),
            build_call_clock_payload(CallClockPayloadOverrides {
                idempotency_key: None,
                envelope: Some(ClockInvocationEnvelope::Fresh(
                    wrap_raw_clock_request_encoding_for_test(
                        ClockRequestForm::WallClockSample,
                        b"BAD".to_vec(),
                    ),
                )),
            }),
        ),
        (
            "RequestedFormNotDeclared: undeclared XA-06 FreshnessWindowCheck profile",
            build_call_clock_params(CallClockParamsOverrides {
                identifier: None,
                plan_params: Some(build_clock_stage_plan_params(
                    ClockStagePlanParamsOverrides {
                        required_authority_scope: Some(
                            ClockAuthorityScope::WallAndMonotonicReadOnly,
                        ),
                        requested_form: Some(undeclared_fresh),
                    },
                )),
            }),
            build_call_clock_payload(CallClockPayloadOverrides {
                idempotency_key: None,
                envelope: Some(ClockInvocationEnvelope::Fresh(
                    wrap_raw_clock_request_encoding_for_test(undeclared_fresh, b"BAD".to_vec()),
                )),
            }),
        ),
        (
            "UnacceptedSlotDescriptor: unaccepted XA-10 RetryBackoffWait product on input slot",
            build_call_clock_params(CallClockParamsOverrides::default()),
            build_call_clock_payload(CallClockPayloadOverrides {
                idempotency_key: None,
                envelope: Some(ClockInvocationEnvelope::Fresh(
                    wrap_raw_clock_request_encoding_for_test(unaccepted_retry, b"BAD".to_vec()),
                )),
            }),
        ),
        (
            "InputDivergesFromStagePlan: accepted MonotonicSample product diverges from WallClockSample plan",
            build_call_clock_params(CallClockParamsOverrides::default()),
            build_call_clock_payload(CallClockPayloadOverrides {
                idempotency_key: None,
                envelope: Some(ClockInvocationEnvelope::Fresh(
                    wrap_raw_clock_request_encoding_for_test(
                        ClockRequestForm::MonotonicSample,
                        b"BAD".to_vec(),
                    ),
                )),
            }),
        ),
    ];
    let wait_cases = [
        (
            "BRANCH-WAIT-CLOCK-RETRY-READ-FORM-REFUSED: WallClockSample rejected by wait_clock_retry",
            build_call_clock_params(CallClockParamsOverrides::default()),
            build_call_clock_payload(CallClockPayloadOverrides::default()),
        ),
        (
            "BRANCH-WAIT-CLOCK-RETRY-INPUT-FORM-REFUSED: RetryBackoffWait refused by WallAndMonotonicReadOnly declaration",
            build_call_clock_params(CallClockParamsOverrides {
                identifier: None,
                plan_params: Some(build_clock_stage_plan_params(
                    ClockStagePlanParamsOverrides {
                        required_authority_scope: Some(ClockAuthorityScope::MonotonicReadAndWait),
                        requested_form: Some(unaccepted_retry),
                    },
                )),
            }),
            build_call_clock_payload(CallClockPayloadOverrides {
                idempotency_key: None,
                envelope: Some(ClockInvocationEnvelope::Fresh(
                    wrap_raw_clock_request_encoding_for_test(unaccepted_retry, b"BAD".to_vec()),
                )),
            }),
        ),
    ];
    let expected_detail = ClockRefusalDetail::ReceiptFormRefusal {
        expected_slot: ClockProductSlot::RequestInput,
    };

    for (case_name, params, payload) in read_cases {
        // Act
        let actual_outcome = read_clock(&deps, params, payload);

        // Assert
        let expected_error = build_clock_error(ClockErrorConstructorParamsOverrides {
            disposition: Some(ClockDisposition::ValueRefusal),
            cause: Some(ClockErrorCause::RefusalDetail(expected_detail.clone())),
        });
        let actual_error =
            actual_outcome.expect_err("input-form composition refusal must fail closed");
        assert_eq!(actual_error, expected_error, "{case_name}");
        assert_eq!(
            actual_error.refusal_detail(),
            Some(&expected_detail),
            "{case_name}"
        );
        assert!(actual_error.member_source().is_none(), "{case_name}");
    }
    for (case_name, params, payload) in wait_cases {
        // Act
        let actual_outcome = poll_future_ready(wait_clock_retry(&deps, params, payload));

        // Assert
        let expected_error = build_clock_error(ClockErrorConstructorParamsOverrides {
            disposition: Some(ClockDisposition::ValueRefusal),
            cause: Some(ClockErrorCause::RefusalDetail(expected_detail.clone())),
        });
        let actual_error =
            actual_outcome.expect_err("wait_clock_retry input refusal must fail closed");
        assert_eq!(actual_error, expected_error, "{case_name}");
        assert_eq!(
            actual_error.refusal_detail(),
            Some(&expected_detail),
            "{case_name}"
        );
        assert!(actual_error.member_source().is_none(), "{case_name}");
    }
    assert_eq!(receiver.try_recv(), Err(TryRecvError::Empty));
} // read_and_wait_clock_refuse_cross_method_and_input_form_acceptance_violations_without_invoking_port

/// Covers: XA-06@v3, XA-10@v3, BRANCH-READ-CLOCK-PORT-ERROR-PROPAGATED, BRANCH-WAIT-CLOCK-RETRY-PORT-ERROR-PROPAGATED
/// Contract: read_clock and wait_clock_retry surface Err(port_error) unchanged with intact ClockDisposition, ClockRefusalDetail, and opaque MemberSource downcast fidelity.
/// Arrange: (1) cohesive OsClock member receiving a malformed WallClockSample request [0, 0, 1, 1] on read_clock, (2) scripted OsClock member yielding once then returning PreEffectFailure wrapping SyntheticClockMemberError(RetryBackoffWait, 504) on wait_clock_retry, and (3) scripted OsClock member returning AmbiguousInFlightFailure with RefusalDetail(LiveLeaseConflict) on read_clock.
/// Act: invoke read_clock and wait_clock_retry across all three cases.
/// Assert: each case preserves its exact outer ClockError, refusal_detail(), member_source(), and concrete downcast fidelity.
#[test]
fn read_and_wait_clock_propagate_port_errors_unchanged_with_opaque_member_downcast_fidelity() {
    // Arrange
    let cohesive_declaration = build_clock_declaration(ClockDeclarationOverrides::default());
    let cohesive_deps = build_call_clock_deps(
        BTreeMap::from([(
            ClockIdentifier::OsClock,
            build_wired_clock_member(
                Box::new(TestCohesiveClockPort::new(
                    cohesive_declaration.clone(),
                    1_700_000_020_000_u64,
                    50_000_u64,
                    5_000_u64,
                    None,
                )),
                WiredClockMemberOverrides {
                    declaration: Some(cohesive_declaration),
                },
            ),
        )]),
        CallClockDepsOverrides::default(),
    );
    let malformed_payload = build_call_clock_payload(CallClockPayloadOverrides {
        idempotency_key: None,
        envelope: Some(ClockInvocationEnvelope::Fresh(
            wrap_raw_clock_request_encoding_for_test(
                ClockRequestForm::WallClockSample,
                vec![0_u8, 0_u8, 1_u8, 1_u8],
            ),
        )),
    });

    let retry_form = ClockRequestForm::RetryBackoffWait(build_retry_backoff_bounds(
        RetryBackoffBoundsOverrides::default(),
    ));
    let expected_synthetic_member =
        build_synthetic_clock_member_error(SyntheticClockMemberErrorOverrides {
            operation: Some(ClockOperationKind::RetryBackoffWait),
            diagnostic_code: Some(504_u32),
        });
    let pre_effect_deps = build_call_clock_deps(
        BTreeMap::from([(
            ClockIdentifier::OsClock,
            build_wired_clock_member(
                Box::new(ScriptedOutcomeClockPort::once(
                    Err(build_clock_error(ClockErrorConstructorParamsOverrides {
                        disposition: Some(ClockDisposition::PreEffectFailure),
                        cause: Some(ClockErrorCause::from_member_error(
                            expected_synthetic_member,
                        )),
                    })),
                    true,
                )),
                WiredClockMemberOverrides::default(),
            ),
        )]),
        CallClockDepsOverrides::default(),
    );

    let refusal_deps = build_call_clock_deps(
        BTreeMap::from([(
            ClockIdentifier::OsClock,
            build_wired_clock_member(
                Box::new(ScriptedOutcomeClockPort::once(
                    Err(build_clock_error(ClockErrorConstructorParamsOverrides {
                        disposition: Some(ClockDisposition::AmbiguousInFlightFailure),
                        cause: Some(ClockErrorCause::RefusalDetail(
                            ClockRefusalDetail::LiveLeaseConflict,
                        )),
                    })),
                    false,
                )),
                WiredClockMemberOverrides::default(),
            ),
        )]),
        CallClockDepsOverrides::default(),
    );

    // Act
    let decode_error_outcome = read_clock(
        &cohesive_deps,
        build_call_clock_params(CallClockParamsOverrides::default()),
        malformed_payload,
    );
    let pre_effect_outcome = poll_future_ready(wait_clock_retry(
        &pre_effect_deps,
        build_call_clock_params(CallClockParamsOverrides {
            identifier: None,
            plan_params: Some(build_clock_stage_plan_params(
                ClockStagePlanParamsOverrides {
                    required_authority_scope: Some(ClockAuthorityScope::MonotonicReadAndWait),
                    requested_form: Some(retry_form),
                },
            )),
        }),
        build_call_clock_payload(CallClockPayloadOverrides {
            idempotency_key: None,
            envelope: Some(ClockInvocationEnvelope::Fresh(
                crate::declaration::build_clock_request_product(
                    crate::declaration::ClockRequestProductOverrides {
                        form: Some(retry_form),
                        view: None,
                    },
                ),
            )),
        }),
    ));
    let refusal_outcome = read_clock(
        &refusal_deps,
        build_call_clock_params(CallClockParamsOverrides::default()),
        build_call_clock_payload(CallClockPayloadOverrides::default()),
    );

    // Assert
    let actual_decode_error = decode_error_outcome.expect_err("malformed frame must propagate Err");
    let expected_value_refusal_outer = build_clock_error(ClockErrorConstructorParamsOverrides {
        disposition: Some(ClockDisposition::ValueRefusal),
        cause: Some(ClockErrorCause::from_member_error(
            build_synthetic_clock_member_error(SyntheticClockMemberErrorOverrides::default()),
        )),
    });
    assert_eq!(actual_decode_error, expected_value_refusal_outer);
    assert!(actual_decode_error.member_source().is_some());
    assert!(actual_decode_error.refusal_detail().is_none());
    assert_eq!(
        actual_decode_error.downcast_member_source::<ClockDeclarationError>(),
        Some(&ClockDeclarationError::InvalidDomainMagic {
            actual_magic: [0_u8, 0_u8],
        })
    );

    let actual_pre_effect = pre_effect_outcome.expect_err("deadline fault must propagate Err");
    let expected_pre_effect_outer = build_clock_error(ClockErrorConstructorParamsOverrides {
        disposition: Some(ClockDisposition::PreEffectFailure),
        cause: Some(ClockErrorCause::from_member_error(
            build_synthetic_clock_member_error(SyntheticClockMemberErrorOverrides::default()),
        )),
    });
    assert_eq!(actual_pre_effect, expected_pre_effect_outer);
    assert!(actual_pre_effect.member_source().is_some());
    assert!(actual_pre_effect.refusal_detail().is_none());
    assert_eq!(
        actual_pre_effect.downcast_member_source::<SyntheticClockMemberError>(),
        Some(&expected_synthetic_member)
    );

    let actual_refusal = refusal_outcome.expect_err("refusal detail error must propagate Err");
    let expected_refusal_outer = build_clock_error(ClockErrorConstructorParamsOverrides {
        disposition: Some(ClockDisposition::AmbiguousInFlightFailure),
        cause: Some(ClockErrorCause::RefusalDetail(
            ClockRefusalDetail::LiveLeaseConflict,
        )),
    });
    assert_eq!(actual_refusal, expected_refusal_outer);
    assert_eq!(
        actual_refusal.refusal_detail(),
        Some(&ClockRefusalDetail::LiveLeaseConflict)
    );
    assert!(actual_refusal.member_source().is_none());
} // read_and_wait_clock_propagate_port_errors_unchanged_with_opaque_member_downcast_fidelity

/// Covers: XA-06@v3, XA-10@v3, BRANCH-READ-CLOCK-OUTPUT-FORM-REFUSED, BRANCH-WAIT-CLOCK-RETRY-OUTPUT-FORM-REFUSED
/// Contract: read_clock and wait_clock_retry refuse Ok(timestamp_product) whose form() diverges from accepted_forms.emitted_timestamp_form fail-closed on ClockProductSlot::TimestampOutput.
/// Arrange: (1) scripted OsClock member returning Monotonic output for an admitted WallClockSample read_clock invocation, (2) scripted OsClock member returning FreshnessEvaluated(90_000, None) output for an admitted FreshnessWindowCheck(60_000, Some(15_000)) read_clock invocation, and (3) scripted OsClock member returning Monotonic output for an admitted RetryBackoffWait wait_clock_retry invocation.
/// Act: invoke read_clock and wait_clock_retry across all three output-divergence cases.
/// Assert: all three cases equal Err(ClockError) with ValueRefusal and ReceiptFormRefusal { expected_slot: ClockProductSlot::TimestampOutput }, refusal_detail() equals Some(&ReceiptFormRefusal { expected_slot: ClockProductSlot::TimestampOutput }), and member_source() is None.
#[test]
fn read_and_wait_clock_refuse_divergent_emitted_output_form_on_timestamp_output_slot() {
    // Arrange
    let wrong_operation_deps = build_call_clock_deps(
        BTreeMap::from([(
            ClockIdentifier::OsClock,
            build_wired_clock_member(
                Box::new(ScriptedOutcomeClockPort::once(
                    Ok(build_clock_timestamp_product(
                        ClockTimestampProductOverrides {
                            form: Some(ClockTimestampForm::Monotonic),
                            view: Some(ClockTimestampView::Monotonic {
                                monotonic_millis: 77_000_u64,
                            }),
                        },
                    )),
                    false,
                )),
                WiredClockMemberOverrides::default(),
            ),
        )]),
        CallClockDepsOverrides::default(),
    );

    let planned_bounds = build_freshness_window_bounds(FreshnessWindowBoundsOverrides {
        declared_window_millis: Some(60_000_u64),
        stricter_local_cap_millis: Some(Some(15_000_u64)),
    });
    let planned_fresh_form = ClockRequestForm::FreshnessWindowCheck(planned_bounds);
    let divergent_output_bounds = build_freshness_window_bounds(FreshnessWindowBoundsOverrides {
        declared_window_millis: Some(90_000_u64),
        stricter_local_cap_millis: Some(None),
    });
    let fresh_declaration = build_clock_declaration(ClockDeclarationOverrides {
        identifier: Some(ClockIdentifier::OsClock),
        granted_authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadOnly),
        accepted_request_forms: Some(std::collections::BTreeSet::from([planned_fresh_form])),
        can_raise_post_admission_refusal_or_failure: Some(true),
    });
    let wrong_bounds_deps = build_call_clock_deps(
        BTreeMap::from([(
            ClockIdentifier::OsClock,
            build_wired_clock_member(
                Box::new(ScriptedOutcomeClockPort::once(
                    Ok(build_clock_timestamp_product(
                        ClockTimestampProductOverrides {
                            form: Some(ClockTimestampForm::FreshnessEvaluated(
                                divergent_output_bounds,
                            )),
                            view: None,
                        },
                    )),
                    false,
                )),
                WiredClockMemberOverrides {
                    declaration: Some(fresh_declaration),
                },
            ),
        )]),
        CallClockDepsOverrides::default(),
    );
    let retry_form = ClockRequestForm::RetryBackoffWait(build_retry_backoff_bounds(
        RetryBackoffBoundsOverrides::default(),
    ));
    let wrong_wait_output_deps = build_call_clock_deps(
        BTreeMap::from([(
            ClockIdentifier::OsClock,
            build_wired_clock_member(
                Box::new(ScriptedOutcomeClockPort::once(
                    Ok(build_clock_timestamp_product(
                        ClockTimestampProductOverrides {
                            form: Some(ClockTimestampForm::Monotonic),
                            view: Some(ClockTimestampView::Monotonic {
                                monotonic_millis: 77_000_u64,
                            }),
                        },
                    )),
                    false,
                )),
                WiredClockMemberOverrides::default(),
            ),
        )]),
        CallClockDepsOverrides::default(),
    );
    let expected_detail = ClockRefusalDetail::ReceiptFormRefusal {
        expected_slot: ClockProductSlot::TimestampOutput,
    };

    // Act
    let wrong_op_outcome = read_clock(
        &wrong_operation_deps,
        build_call_clock_params(CallClockParamsOverrides::default()),
        build_call_clock_payload(CallClockPayloadOverrides::default()),
    );
    let wrong_bounds_outcome = read_clock(
        &wrong_bounds_deps,
        build_call_clock_params(CallClockParamsOverrides {
            identifier: None,
            plan_params: Some(build_clock_stage_plan_params(
                ClockStagePlanParamsOverrides {
                    required_authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadOnly),
                    requested_form: Some(planned_fresh_form),
                },
            )),
        }),
        build_call_clock_payload(CallClockPayloadOverrides {
            idempotency_key: None,
            envelope: Some(ClockInvocationEnvelope::Fresh(
                crate::declaration::build_clock_request_product(
                    crate::declaration::ClockRequestProductOverrides {
                        form: Some(planned_fresh_form),
                        view: None,
                    },
                ),
            )),
        }),
    );
    let wrong_wait_outcome = poll_future_ready(wait_clock_retry(
        &wrong_wait_output_deps,
        build_call_clock_params(CallClockParamsOverrides {
            identifier: None,
            plan_params: Some(build_clock_stage_plan_params(
                ClockStagePlanParamsOverrides {
                    required_authority_scope: Some(ClockAuthorityScope::MonotonicReadAndWait),
                    requested_form: Some(retry_form),
                },
            )),
        }),
        build_call_clock_payload(CallClockPayloadOverrides {
            idempotency_key: None,
            envelope: Some(ClockInvocationEnvelope::Fresh(
                crate::declaration::build_clock_request_product(
                    crate::declaration::ClockRequestProductOverrides {
                        form: Some(retry_form),
                        view: None,
                    },
                ),
            )),
        }),
    ));

    // Assert
    for outcome in [wrong_op_outcome, wrong_bounds_outcome, wrong_wait_outcome] {
        let expected_error = build_clock_error(ClockErrorConstructorParamsOverrides {
            disposition: Some(ClockDisposition::ValueRefusal),
            cause: Some(ClockErrorCause::RefusalDetail(expected_detail.clone())),
        });
        let actual_err = outcome.expect_err("divergent emitted output form must refuse");
        assert_eq!(actual_err, expected_error);
        assert_eq!(actual_err.refusal_detail(), Some(&expected_detail));
        assert!(actual_err.member_source().is_none());
    }
} // read_and_wait_clock_refuse_divergent_emitted_output_form_on_timestamp_output_slot
