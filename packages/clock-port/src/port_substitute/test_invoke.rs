//! Unit tests proving `<ClockPortSubstitute as IClockPort>::invoke` receipt refusals, fault resolution, and step-overflow protection.

use std::collections::BTreeMap;

use crate::call::{
    CallClockDepsOverrides, CallClockParamsOverrides, CallClockPayloadOverrides,
    WiredClockMemberOverrides, build_call_clock_deps, build_call_clock_params,
    build_call_clock_payload, build_wired_clock_member, call_clock,
};
use crate::declaration::{
    ClockAuthorityScope, ClockDeclarationError, ClockDeclarationOverrides, ClockIdentifier,
    ClockOperationKind, ClockRequestForm, ClockRequestProductOverrides,
    ClockStagePlanParamsOverrides, FreshnessWindowBoundsOverrides, MAX_REPRESENTABLE_CLOCK_MILLIS,
    RetryBackoffBoundsOverrides, build_clock_declaration, build_clock_request_product,
    build_clock_stage_plan_params, build_freshness_window_bounds, build_retry_backoff_bounds,
    wrap_raw_clock_request_encoding_for_test,
};
use crate::error::{
    ClockDisposition, ClockErrorCause, ClockErrorConstructorParamsOverrides, ClockProductSlot,
    ClockRefusalDetail, build_clock_error,
};
use crate::port::{
    ClockInvocationEnvelope, ClockPortParamsOverrides, ClockPortPayloadOverrides, IClockPort,
    build_clock_port_params, build_clock_port_payload,
};

use super::interface::{
    ClockSubstituteError, ClockSubstituteFault, ClockSubstituteServiceState,
    DEFAULT_SUBSTITUTE_INITIAL_MONOTONIC_MILLIS,
};
use super::mock::{
    ClockPortSubstituteConstructorParamsOverrides, ClockSubstituteSnapshotOverrides,
    SetSubstituteServiceStateParamsOverrides, build_clock_port_substitute,
    build_clock_substitute_snapshot, build_set_substitute_service_state_params,
};
use super::test::poll_ready;

/// Covers: XA-06, BRANCH-SUBSTITUTE-INVOKE-RESUME-BY-KEY-REFUSED
/// Contract: IClockPort::invoke refuses ClockInvocationEnvelope::ResumeByKey fail-closed on receipt before form acceptance, fault consumption, or clock advancement while incrementing invocation_count.
/// Arrange: ClockPortSubstitute with auto_step_millis 50 and a queued SourceUnavailable fault, invoked with an otherwise unaccepted RetryBackoffWait plan and ResumeByKey payload.
/// Act: invoke IClockPort::invoke directly with ResumeByKey and inspect snapshot().
/// Assert: returns Err(ClockError) equal to ValueRefusal ReceiptFormRefusal(RequestInput) with matching refusal_detail() and None member_source(), queued_fault_count remains 1, clocks remain unchanged, and invocation_count equals 1.
#[test]
fn invoke_refuses_resume_by_key_before_acceptance_faults_or_advancement() {
    // Arrange
    let wall_only_declaration = build_clock_declaration(ClockDeclarationOverrides {
        granted_authority_scope: Some(ClockAuthorityScope::WallClockReadOnly),
        accepted_request_forms: Some(std::collections::BTreeSet::from([
            ClockRequestForm::WallClockSample,
        ])),
        ..ClockDeclarationOverrides::default()
    });
    let substitute = build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
        declaration: Some(wall_only_declaration),
        auto_step_millis: Some(50_u64),
        queued_faults: Some(vec![ClockSubstituteFault::SourceUnavailable]),
        ..ClockPortSubstituteConstructorParamsOverrides::default()
    });
    let retry_form = ClockRequestForm::RetryBackoffWait(build_retry_backoff_bounds(
        RetryBackoffBoundsOverrides::default(),
    ));
    let params = build_clock_port_params(ClockPortParamsOverrides {
        plan_params: Some(build_clock_stage_plan_params(
            ClockStagePlanParamsOverrides {
                required_authority_scope: Some(ClockAuthorityScope::WallClockReadOnly),
                requested_form: Some(retry_form),
            },
        )),
    });
    let payload = build_clock_port_payload(ClockPortPayloadOverrides {
        idempotency_key: None,
        envelope: Some(ClockInvocationEnvelope::ResumeByKey),
    });
    let expected_error = build_clock_error(ClockErrorConstructorParamsOverrides {
        disposition: Some(ClockDisposition::ValueRefusal),
        cause: Some(ClockErrorCause::RefusalDetail(
            ClockRefusalDetail::ReceiptFormRefusal {
                expected_slot: ClockProductSlot::RequestInput,
            },
        )),
    });

    // Act
    let error =
        poll_ready(substitute.invoke(params, payload)).expect_err("ResumeByKey must refuse");
    let snapshot = substitute.snapshot();

    // Assert
    assert_eq!(error, expected_error);
    assert_eq!(
        error.refusal_detail(),
        Some(&ClockRefusalDetail::ReceiptFormRefusal {
            expected_slot: ClockProductSlot::RequestInput,
        })
    );
    assert!(error.member_source().is_none());
    assert_eq!(
        snapshot,
        build_clock_substitute_snapshot(ClockSubstituteSnapshotOverrides {
            auto_step_millis: Some(50_u64),
            queued_fault_count: Some(1_usize),
            invocation_count: Some(1_u64),
            ..ClockSubstituteSnapshotOverrides::default()
        })
    );
} // invoke_refuses_resume_by_key_before_acceptance_faults_or_advancement

/// Covers: XA-06, BRANCH-SUBSTITUTE-INVOKE-RECEIPT-FORM-REFUSED
/// Contract: IClockPort::invoke refuses authority widening, undeclared forms, and plan-versus-input divergence on receipt via accept_clock_forms before decoding request bytes, consuming queued_faults, or advancing clocks.
/// Arrange: default four-form ClockPortSubstitute with auto_step_millis 25 and one queued DeadlineElapsed fault, invoked with a WallClockSample plan paired with a truncated MonotonicSample Fresh request product.
/// Act: invoke IClockPort::invoke directly and inspect snapshot().
/// Assert: returns Err(ClockError) equal to ValueRefusal ReceiptFormRefusal(RequestInput) with refusal_detail() matching RequestInput and member_source() None (proving decode_receipt did not run), queued_fault_count remains 1, clocks stay stationary, and invocation_count equals 1.
#[test]
fn invoke_refuses_unaccepted_or_diverging_receipt_form_before_decode_or_faults() {
    // Arrange
    let substitute = build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
        auto_step_millis: Some(25_u64),
        queued_faults: Some(vec![ClockSubstituteFault::DeadlineElapsed]),
        ..ClockPortSubstituteConstructorParamsOverrides::default()
    });
    let params = build_clock_port_params(ClockPortParamsOverrides::default());
    let diverging_corrupt_product =
        wrap_raw_clock_request_encoding_for_test(ClockRequestForm::MonotonicSample, vec![0xFF_u8]);
    let payload = build_clock_port_payload(ClockPortPayloadOverrides {
        idempotency_key: None,
        envelope: Some(ClockInvocationEnvelope::Fresh(diverging_corrupt_product)),
    });
    let expected_error = build_clock_error(ClockErrorConstructorParamsOverrides {
        disposition: Some(ClockDisposition::ValueRefusal),
        cause: Some(ClockErrorCause::RefusalDetail(
            ClockRefusalDetail::ReceiptFormRefusal {
                expected_slot: ClockProductSlot::RequestInput,
            },
        )),
    });

    // Act
    let error =
        poll_ready(substitute.invoke(params, payload)).expect_err("diverging form must refuse");
    let snapshot = substitute.snapshot();

    // Assert
    assert_eq!(error, expected_error);
    assert_eq!(
        error.refusal_detail(),
        Some(&ClockRefusalDetail::ReceiptFormRefusal {
            expected_slot: ClockProductSlot::RequestInput,
        })
    );
    assert!(error.member_source().is_none());
    assert_eq!(
        snapshot,
        build_clock_substitute_snapshot(ClockSubstituteSnapshotOverrides {
            auto_step_millis: Some(25_u64),
            queued_fault_count: Some(1_usize),
            invocation_count: Some(1_u64),
            ..ClockSubstituteSnapshotOverrides::default()
        })
    );
} // invoke_refuses_unaccepted_or_diverging_receipt_form_before_decode_or_faults

/// Covers: XA-06, BRANCH-SUBSTITUTE-INVOKE-DECODE-VALUE-REFUSAL
/// Contract: IClockPort::invoke surfaces corrupt canonical request bytes under an accepted ClockRequestForm as ValueRefusal carrying MalformedRequestReceipt without consuming queued_faults or advancing clocks.
/// Arrange: ClockPortSubstitute with auto_step_millis 25 and one queued SourceUnavailable fault, invoked under admitted WallClockSample with a 2-byte truncated request frame.
/// Act: invoke IClockPort::invoke directly and inspect error downcasting and snapshot().
/// Assert: outer ClockError equals ValueRefusal MemberSource, refusal_detail() is None, member_source() is Some, downcast_member_source::<ClockSubstituteError>() equals Some(&MalformedRequestReceipt { source: TruncatedProductHeader { actual_byte_length: 2 } }), queued_fault_count remains 1, clocks stay stationary, and invocation_count equals 1.
#[test]
fn invoke_refuses_malformed_request_frame_as_value_refusal_with_member_source() {
    // Arrange
    let substitute = build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
        auto_step_millis: Some(25_u64),
        queued_faults: Some(vec![ClockSubstituteFault::SourceUnavailable]),
        ..ClockPortSubstituteConstructorParamsOverrides::default()
    });
    let params = build_clock_port_params(ClockPortParamsOverrides::default());
    let corrupt_product = wrap_raw_clock_request_encoding_for_test(
        ClockRequestForm::WallClockSample,
        vec![0x43_u8, 0x52_u8],
    );
    let payload = build_clock_port_payload(ClockPortPayloadOverrides {
        idempotency_key: None,
        envelope: Some(ClockInvocationEnvelope::Fresh(corrupt_product)),
    });
    let expected_member = ClockSubstituteError::MalformedRequestReceipt {
        source: ClockDeclarationError::TruncatedProductHeader {
            actual_byte_length: 2_usize,
        },
    };
    let expected_outer = build_clock_error(ClockErrorConstructorParamsOverrides {
        disposition: Some(ClockDisposition::ValueRefusal),
        cause: Some(ClockErrorCause::from_member_error(expected_member)),
    });

    // Act
    let error =
        poll_ready(substitute.invoke(params, payload)).expect_err("malformed frame must refuse");
    let snapshot = substitute.snapshot();

    // Assert
    assert_eq!(error, expected_outer);
    assert!(error.refusal_detail().is_none());
    assert!(error.member_source().is_some());
    assert_eq!(
        error.downcast_member_source::<ClockSubstituteError>(),
        Some(&expected_member)
    );
    assert_eq!(
        snapshot,
        build_clock_substitute_snapshot(ClockSubstituteSnapshotOverrides {
            auto_step_millis: Some(25_u64),
            queued_fault_count: Some(1_usize),
            invocation_count: Some(1_u64),
            ..ClockSubstituteSnapshotOverrides::default()
        })
    );
} // invoke_refuses_malformed_request_frame_as_value_refusal_with_member_source

/// Covers: XA-06, XA-10, BRANCH-SUBSTITUTE-INVOKE-PRE-EFFECT-FAULT
/// Contract: latched FaultLatch pre-effect faults trigger without popping queued_faults, and switching to Operational pops queued SourceUnavailable, DeadlineElapsed, and WaitCancelled faults in FIFO order as PreEffectFailure without advancing clocks.
/// Arrange: ClockPortSubstitute cloned into CallClockDeps with FaultLatch(SourceUnavailable), auto_step_millis 10, and FIFO queue [DeadlineElapsed, WaitCancelled], plus valid WallClockSample call inputs.
/// Act: invoke call_clock while latched, switch service_state to Operational, and invoke call_clock twice more before reading snapshot().
/// Assert: latched call fails with InjectedFaultTriggered(SourceUnavailable, WallClockSample) while leaving queued_fault_count 2, subsequent calls dequeue DeadlineElapsed then WaitCancelled as PreEffectFailure with whole-error equality and member-source recovery, and clocks stay at initial values with queued_fault_count 0 and invocation_count 3.
#[test]
fn invoke_resolves_latched_and_fifo_pre_effect_faults_across_shared_clones() {
    // Arrange
    let substitute = build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
        initial_service_state: Some(ClockSubstituteServiceState::FaultLatch(
            ClockSubstituteFault::SourceUnavailable,
        )),
        auto_step_millis: Some(10_u64),
        queued_faults: Some(vec![
            ClockSubstituteFault::DeadlineElapsed,
            ClockSubstituteFault::WaitCancelled,
        ]),
        ..ClockPortSubstituteConstructorParamsOverrides::default()
    });
    let declaration = substitute.declaration().clone();
    let deps = build_call_clock_deps(
        BTreeMap::from([(
            ClockIdentifier::OsClock,
            build_wired_clock_member(
                Box::new(substitute.clone()),
                WiredClockMemberOverrides {
                    declaration: Some(declaration),
                },
            ),
        )]),
        CallClockDepsOverrides::default(),
    );
    let call_params = build_call_clock_params(CallClockParamsOverrides::default());
    let call_payload = build_call_clock_payload(CallClockPayloadOverrides::default());
    let expected_outer = build_clock_error(ClockErrorConstructorParamsOverrides {
        disposition: Some(ClockDisposition::PreEffectFailure),
        cause: Some(ClockErrorCause::from_member_error(
            ClockSubstituteError::ZeroInitialWallClock,
        )),
    });

    // Act
    let latched_err = poll_ready(call_clock(&deps, call_params, call_payload.clone()))
        .expect_err("latched fault must fail");
    let after_latched = substitute.snapshot();
    substitute.set_service_state(build_set_substitute_service_state_params(
        SetSubstituteServiceStateParamsOverrides {
            service_state: Some(ClockSubstituteServiceState::Operational),
        },
    ));
    let fifo_first_err = poll_ready(call_clock(&deps, call_params, call_payload.clone()))
        .expect_err("first queued fault must fail");
    let fifo_second_err = poll_ready(call_clock(&deps, call_params, call_payload))
        .expect_err("second queued fault must fail");
    let final_snapshot = substitute.snapshot();

    // Assert
    assert_eq!(after_latched.queued_fault_count, 2_usize);
    for (error, expected_fault) in [
        (latched_err, ClockSubstituteFault::SourceUnavailable),
        (fifo_first_err, ClockSubstituteFault::DeadlineElapsed),
        (fifo_second_err, ClockSubstituteFault::WaitCancelled),
    ] {
        assert_eq!(error, expected_outer);
        assert!(error.refusal_detail().is_none());
        assert!(error.member_source().is_some());
        assert_eq!(
            error.downcast_member_source::<ClockSubstituteError>(),
            Some(&ClockSubstituteError::InjectedFaultTriggered {
                fault: expected_fault,
                operation: ClockOperationKind::WallClockSample,
            })
        );
    }
    assert_eq!(
        final_snapshot,
        build_clock_substitute_snapshot(ClockSubstituteSnapshotOverrides {
            service_state: Some(ClockSubstituteServiceState::Operational),
            auto_step_millis: Some(10_u64),
            queued_fault_count: Some(0_usize),
            invocation_count: Some(3_u64),
            ..ClockSubstituteSnapshotOverrides::default()
        })
    );
} // invoke_resolves_latched_and_fifo_pre_effect_faults_across_shared_clones

/// Covers: XA-06, XA-10, BRANCH-SUBSTITUTE-INVOKE-CORRUPTED-READING-REFUSED
/// Contract: ClockSubstituteFault::ReadingCorrupted exercises post-sample ClockTimestampProduct::encode rejection across all four clock operations as ValueRefusal carrying TimestampEncodingRejected without mutating clocks.
/// Arrange: latched FaultLatch(ReadingCorrupted) ClockPortSubstitute with auto_step_millis 15 and valid Fresh requests for WallClockSample, MonotonicSample, FreshnessWindowCheck, and RetryBackoffWait.
/// Act: invoke IClockPort::invoke across all four operation forms and inspect snapshot().
/// Assert: each call fails with ValueRefusal, None refusal_detail(), and Some(&TimestampEncodingRejected { source }) carrying ZeroWallClockTimestamp, TimestampExceedsMaximum, ZeroWallClockTimestamp, and MonotonicCompletionRegression respectively, while clocks stay unchanged and invocation_count equals 4.
#[test]
fn invoke_corrupted_reading_fault_exercises_post_sample_timestamp_encoding_rejection() {
    // Arrange
    let substitute = build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
        initial_service_state: Some(ClockSubstituteServiceState::FaultLatch(
            ClockSubstituteFault::ReadingCorrupted,
        )),
        auto_step_millis: Some(15_u64),
        ..ClockPortSubstituteConstructorParamsOverrides::default()
    });
    let freshness_form = ClockRequestForm::FreshnessWindowCheck(build_freshness_window_bounds(
        FreshnessWindowBoundsOverrides::default(),
    ));
    let retry_form = ClockRequestForm::RetryBackoffWait(build_retry_backoff_bounds(
        RetryBackoffBoundsOverrides::default(),
    ));
    let expected_outer = build_clock_error(ClockErrorConstructorParamsOverrides {
        disposition: Some(ClockDisposition::ValueRefusal),
        cause: Some(ClockErrorCause::from_member_error(
            ClockSubstituteError::ZeroInitialWallClock,
        )),
    });
    let cases = [
        (
            ClockRequestForm::WallClockSample,
            ClockDeclarationError::ZeroWallClockTimestamp,
        ),
        (
            ClockRequestForm::MonotonicSample,
            ClockDeclarationError::TimestampExceedsMaximum {
                actual_millis: u64::MAX,
                max_millis: MAX_REPRESENTABLE_CLOCK_MILLIS,
            },
        ),
        (
            freshness_form,
            ClockDeclarationError::ZeroWallClockTimestamp,
        ),
        (
            retry_form,
            ClockDeclarationError::MonotonicCompletionRegression {
                min_expected_millis: DEFAULT_SUBSTITUTE_INITIAL_MONOTONIC_MILLIS + 250_u64,
                actual_completed_millis: DEFAULT_SUBSTITUTE_INITIAL_MONOTONIC_MILLIS,
            },
        ),
    ];

    // Act
    let observed_errors: Vec<_> = cases
        .iter()
        .map(|(form, _)| {
            let params = build_clock_port_params(ClockPortParamsOverrides {
                plan_params: Some(build_clock_stage_plan_params(
                    ClockStagePlanParamsOverrides {
                        required_authority_scope: None,
                        requested_form: Some(*form),
                    },
                )),
            });
            let payload = build_clock_port_payload(ClockPortPayloadOverrides {
                idempotency_key: None,
                envelope: Some(ClockInvocationEnvelope::Fresh(build_clock_request_product(
                    ClockRequestProductOverrides {
                        form: Some(*form),
                        view: None,
                    },
                ))),
            });
            poll_ready(substitute.invoke(params, payload)).expect_err("corrupted reading must fail")
        })
        .collect();
    let final_snapshot = substitute.snapshot();

    // Assert
    for (error, (_, expected_declaration_error)) in observed_errors.iter().zip(cases.iter()) {
        assert_eq!(error, &expected_outer);
        assert!(error.refusal_detail().is_none());
        assert!(error.member_source().is_some());
        assert_eq!(
            error.downcast_member_source::<ClockSubstituteError>(),
            Some(&ClockSubstituteError::TimestampEncodingRejected {
                source: *expected_declaration_error,
            })
        );
    }
    assert_eq!(
        final_snapshot,
        build_clock_substitute_snapshot(ClockSubstituteSnapshotOverrides {
            service_state: Some(ClockSubstituteServiceState::FaultLatch(
                ClockSubstituteFault::ReadingCorrupted,
            )),
            auto_step_millis: Some(15_u64),
            invocation_count: Some(4_u64),
            ..ClockSubstituteSnapshotOverrides::default()
        })
    );
} // invoke_corrupted_reading_fault_exercises_post_sample_timestamp_encoding_rejection

/// Covers: XA-06, XA-10, BRANCH-SUBSTITUTE-INVOKE-STEP-OVERFLOW-REFUSED
/// Contract: IClockPort::invoke refuses post-sample auto_step_millis or RetryBackoffWait clock overflow as ValueRefusal carrying ClockStepOverflow before mutating clocks or accumulated_retry_wait_millis.
/// Arrange: ClockPortSubstitute initialized at wall MAX_REPRESENTABLE_CLOCK_MILLIS - 100 and monotonic MAX_REPRESENTABLE_CLOCK_MILLIS - 100 with auto_step_millis 150, plus a second substitute at wall MAX_REPRESENTABLE_CLOCK_MILLIS - 100 and auto_step_millis 0 for a 250 ms coupled RetryBackoffWait.
/// Act: invoke WallClockSample on the first substitute and RetryBackoffWait on the second substitute, then read both snapshots.
/// Assert: both return ValueRefusal with ClockStepOverflow on downcast_member_source, and neither mutates current_wall_unix_millis, current_monotonic_millis, or accumulated_retry_wait_millis while incrementing invocation_count to 1.
#[test]
fn invoke_refuses_auto_step_and_retry_wait_clock_overflow_without_mutating_clocks() {
    // Arrange
    let near_max = MAX_REPRESENTABLE_CLOCK_MILLIS - 100_u64;
    let step_substitute =
        build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
            initial_wall_unix_millis: Some(near_max),
            initial_monotonic_millis: Some(near_max),
            auto_step_millis: Some(150_u64),
            ..ClockPortSubstituteConstructorParamsOverrides::default()
        });
    let retry_substitute =
        build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
            initial_wall_unix_millis: Some(near_max),
            initial_monotonic_millis: Some(1_000_u64),
            auto_step_millis: Some(0_u64),
            couple_retry_wait_to_wall_clock: Some(true),
            ..ClockPortSubstituteConstructorParamsOverrides::default()
        });
    let retry_form = ClockRequestForm::RetryBackoffWait(build_retry_backoff_bounds(
        RetryBackoffBoundsOverrides::default(),
    ));
    let retry_params = build_clock_port_params(ClockPortParamsOverrides {
        plan_params: Some(build_clock_stage_plan_params(
            ClockStagePlanParamsOverrides {
                required_authority_scope: None,
                requested_form: Some(retry_form),
            },
        )),
    });
    let retry_payload = build_clock_port_payload(ClockPortPayloadOverrides {
        idempotency_key: None,
        envelope: Some(ClockInvocationEnvelope::Fresh(build_clock_request_product(
            ClockRequestProductOverrides {
                form: Some(retry_form),
                view: None,
            },
        ))),
    });
    let expected_outer = build_clock_error(ClockErrorConstructorParamsOverrides {
        disposition: Some(ClockDisposition::ValueRefusal),
        cause: Some(ClockErrorCause::from_member_error(
            ClockSubstituteError::ZeroInitialWallClock,
        )),
    });

    // Act
    let step_err = poll_ready(step_substitute.invoke(
        build_clock_port_params(ClockPortParamsOverrides::default()),
        build_clock_port_payload(ClockPortPayloadOverrides::default()),
    ))
    .expect_err("auto_step_millis overflow must fail");
    let retry_err = poll_ready(retry_substitute.invoke(retry_params, retry_payload))
        .expect_err("coupled retry wall-clock overflow must fail");

    // Assert
    assert_eq!(step_err, expected_outer);
    assert!(step_err.refusal_detail().is_none());
    assert_eq!(
        step_err.downcast_member_source::<ClockSubstituteError>(),
        Some(&ClockSubstituteError::ClockStepOverflow {
            base_millis: near_max,
            delta_millis: 150_u64,
            max_millis: MAX_REPRESENTABLE_CLOCK_MILLIS,
        })
    );
    assert_eq!(
        step_substitute.snapshot(),
        build_clock_substitute_snapshot(ClockSubstituteSnapshotOverrides {
            current_wall_unix_millis: Some(near_max),
            current_monotonic_millis: Some(near_max),
            auto_step_millis: Some(150_u64),
            invocation_count: Some(1_u64),
            ..ClockSubstituteSnapshotOverrides::default()
        })
    );
    assert_eq!(retry_err, expected_outer);
    assert!(retry_err.refusal_detail().is_none());
    assert_eq!(
        retry_err.downcast_member_source::<ClockSubstituteError>(),
        Some(&ClockSubstituteError::ClockStepOverflow {
            base_millis: near_max,
            delta_millis: 250_u64,
            max_millis: MAX_REPRESENTABLE_CLOCK_MILLIS,
        })
    );
    assert_eq!(
        retry_substitute.snapshot(),
        build_clock_substitute_snapshot(ClockSubstituteSnapshotOverrides {
            current_wall_unix_millis: Some(near_max),
            current_monotonic_millis: Some(1_000_u64),
            invocation_count: Some(1_u64),
            accumulated_retry_wait_millis: Some(0_u64),
            ..ClockSubstituteSnapshotOverrides::default()
        })
    );
} // invoke_refuses_auto_step_and_retry_wait_clock_overflow_without_mutating_clocks
