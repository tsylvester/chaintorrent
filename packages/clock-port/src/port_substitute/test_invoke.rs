//! Unit tests proving `<ClockPortSubstitute as IClockPort>::read` and `<ClockPortSubstitute as IClockPort>::wait_retry` receipt refusals, drop-before-poll zero-mutation, fault resolution, and step-overflow protection.

use std::collections::BTreeMap;

use crate::call::{
    CallClockDepsOverrides, CallClockParamsOverrides, CallClockPayloadOverrides,
    WiredClockMemberOverrides, build_call_clock_deps, build_call_clock_params,
    build_call_clock_payload, build_wired_clock_member, read_clock, wait_clock_retry,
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

/// Covers: XA-10@v3, BRANCH-SUBSTITUTE-WAIT-DROP-UNPOLLED-NO-MUTATION
/// Contract: dropping an unpolled ClockCallFuture constructed by IClockPort::wait_retry leaves snapshot() completely unchanged (zero invocation_count increment, zero fault consumption, zero clock advancement, zero accumulated_retry_wait_millis).
/// Arrange: ClockPortSubstitute with auto_step_millis 50 and a queued DeadlineElapsed fault alongside a valid RetryBackoffWait invocation.
/// Act: capture pre_snapshot, construct wait_retry(params, payload), drop the future without polling, and capture post_snapshot.
/// Assert: post_snapshot == pre_snapshot with invocation_count 0, queued_fault_count 1, and initial wall/monotonic readings unchanged.
#[test]
fn wait_retry_drop_before_poll_causes_zero_state_mutation_or_fault_consumption() {
    // Arrange
    let substitute = build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
        auto_step_millis: Some(50_u64),
        queued_faults: Some(vec![ClockSubstituteFault::DeadlineElapsed]),
        ..ClockPortSubstituteConstructorParamsOverrides::default()
    });
    let retry_form = ClockRequestForm::RetryBackoffWait(build_retry_backoff_bounds(
        RetryBackoffBoundsOverrides::default(),
    ));
    let params = build_clock_port_params(ClockPortParamsOverrides {
        plan_params: Some(build_clock_stage_plan_params(
            ClockStagePlanParamsOverrides {
                required_authority_scope: None,
                requested_form: Some(retry_form),
            },
        )),
    });
    let payload = build_clock_port_payload(ClockPortPayloadOverrides {
        idempotency_key: None,
        envelope: Some(ClockInvocationEnvelope::Fresh(build_clock_request_product(
            ClockRequestProductOverrides {
                form: Some(retry_form),
                view: None,
            },
        ))),
    });
    let pre_snapshot = substitute.snapshot();

    // Act
    let unpolled_future = substitute.wait_retry(params, payload);
    drop(unpolled_future);
    let post_snapshot = substitute.snapshot();

    // Assert
    assert_eq!(post_snapshot, pre_snapshot);
    assert_eq!(post_snapshot.invocation_count, 0_u64);
    assert_eq!(post_snapshot.queued_fault_count, 1_usize);
    assert_eq!(post_snapshot.accumulated_retry_wait_millis, 0_u64);
} // wait_retry_drop_before_poll_causes_zero_state_mutation_or_fault_consumption

/// Covers: XA-06@v3, XA-10@v3, BRANCH-SUBSTITUTE-READ-RESUME-BY-KEY-REFUSED, BRANCH-SUBSTITUTE-WAIT-RESUME-BY-KEY-REFUSED
/// Contract: IClockPort::read and IClockPort::wait_retry refuse ClockInvocationEnvelope::ResumeByKey fail-closed on receipt before form acceptance, fault consumption, or clock advancement while incrementing invocation_count.
/// Arrange: ClockPortSubstitute with auto_step_millis 50 and a queued SourceUnavailable fault, invoked via both read and wait_retry with ResumeByKey payloads.
/// Act: invoke read and wait_retry directly with ResumeByKey and inspect snapshot().
/// Assert: both return Err(ClockError) equal to ValueRefusal ReceiptFormRefusal(RequestInput) with matching refusal_detail() and None member_source(), queued_fault_count remains 1, clocks remain unchanged, and invocation_count equals 2.
#[test]
fn read_and_wait_retry_refuse_resume_by_key_before_acceptance_faults_or_advancement() {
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
    let read_error = substitute
        .read(params, payload.clone())
        .expect_err("read ResumeByKey must refuse");
    let wait_error = poll_ready(substitute.wait_retry(params, payload))
        .expect_err("wait_retry ResumeByKey must refuse");
    let snapshot = substitute.snapshot();

    // Assert
    for error in [read_error, wait_error] {
        assert_eq!(error, expected_error);
        assert_eq!(
            error.refusal_detail(),
            Some(&ClockRefusalDetail::ReceiptFormRefusal {
                expected_slot: ClockProductSlot::RequestInput,
            })
        );
        assert!(error.member_source().is_none());
    }
    assert_eq!(
        snapshot,
        build_clock_substitute_snapshot(ClockSubstituteSnapshotOverrides {
            auto_step_millis: Some(50_u64),
            queued_fault_count: Some(1_usize),
            invocation_count: Some(2_u64),
            ..ClockSubstituteSnapshotOverrides::default()
        })
    );
} // read_and_wait_retry_refuse_resume_by_key_before_acceptance_faults_or_advancement

/// Covers: XA-06@v3, XA-10@v3, BRANCH-SUBSTITUTE-READ-WAIT-FORM-REFUSED, BRANCH-SUBSTITUTE-WAIT-READ-FORM-REFUSED, BRANCH-SUBSTITUTE-READ-RECEIPT-FORM-REFUSED, BRANCH-SUBSTITUTE-WAIT-RECEIPT-FORM-REFUSED
/// Contract: IClockPort::read refuses RetryBackoffWait and diverging read forms, and IClockPort::wait_retry refuses read forms and diverging wait forms fail-closed on receipt before decoding request bytes, consuming queued_faults, or advancing clocks.
/// Arrange: default four-form ClockPortSubstitute with auto_step_millis 25 and one queued DeadlineElapsed fault, invoked with cross-method and diverging truncated Fresh payloads on both read and wait_retry.
/// Act: invoke read and wait_retry across all four refusal cases and inspect snapshot().
/// Assert: all four return ValueRefusal ReceiptFormRefusal(RequestInput) with None member_source(), queued_fault_count remains 1, clocks stay stationary, and invocation_count equals 4.
#[test]
fn read_and_wait_retry_refuse_cross_method_and_diverging_receipt_forms_before_decode_or_faults() {
    // Arrange
    let substitute = build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
        auto_step_millis: Some(25_u64),
        queued_faults: Some(vec![ClockSubstituteFault::DeadlineElapsed]),
        ..ClockPortSubstituteConstructorParamsOverrides::default()
    });
    let retry_form = ClockRequestForm::RetryBackoffWait(build_retry_backoff_bounds(
        RetryBackoffBoundsOverrides::default(),
    ));
    let wall_params = build_clock_port_params(ClockPortParamsOverrides::default());
    let retry_params = build_clock_port_params(ClockPortParamsOverrides {
        plan_params: Some(build_clock_stage_plan_params(
            ClockStagePlanParamsOverrides {
                required_authority_scope: None,
                requested_form: Some(retry_form),
            },
        )),
    });
    let diverging_mono_payload = build_clock_port_payload(ClockPortPayloadOverrides {
        idempotency_key: None,
        envelope: Some(ClockInvocationEnvelope::Fresh(
            wrap_raw_clock_request_encoding_for_test(
                ClockRequestForm::MonotonicSample,
                vec![0xFF_u8],
            ),
        )),
    });
    let retry_corrupt_payload = build_clock_port_payload(ClockPortPayloadOverrides {
        idempotency_key: None,
        envelope: Some(ClockInvocationEnvelope::Fresh(
            wrap_raw_clock_request_encoding_for_test(retry_form, vec![0xFF_u8]),
        )),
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
    let read_wait_err = substitute
        .read(retry_params, retry_corrupt_payload)
        .expect_err("read must refuse RetryBackoffWait");
    let read_diverge_err = substitute
        .read(wall_params, diverging_mono_payload.clone())
        .expect_err("read must refuse diverging form");
    let wait_read_err = poll_ready(substitute.wait_retry(
        wall_params,
        build_clock_port_payload(ClockPortPayloadOverrides::default()),
    ))
    .expect_err("wait_retry must refuse WallClockSample");
    let wait_diverge_err = poll_ready(substitute.wait_retry(retry_params, diverging_mono_payload))
        .expect_err("wait_retry must refuse diverging form");
    let snapshot = substitute.snapshot();

    // Assert
    for error in [
        read_wait_err,
        read_diverge_err,
        wait_read_err,
        wait_diverge_err,
    ] {
        assert_eq!(error, expected_error);
        assert_eq!(
            error.refusal_detail(),
            Some(&ClockRefusalDetail::ReceiptFormRefusal {
                expected_slot: ClockProductSlot::RequestInput,
            })
        );
        assert!(error.member_source().is_none());
    }
    assert_eq!(
        snapshot,
        build_clock_substitute_snapshot(ClockSubstituteSnapshotOverrides {
            auto_step_millis: Some(25_u64),
            queued_fault_count: Some(1_usize),
            invocation_count: Some(4_u64),
            ..ClockSubstituteSnapshotOverrides::default()
        })
    );
} // read_and_wait_retry_refuse_cross_method_and_diverging_receipt_forms_before_decode_or_faults

/// Covers: XA-06@v3, XA-10@v3, BRANCH-SUBSTITUTE-READ-DECODE-VALUE-REFUSAL, BRANCH-SUBSTITUTE-WAIT-DECODE-VALUE-REFUSAL
/// Contract: IClockPort::read and IClockPort::wait_retry surface corrupt canonical request bytes under an accepted ClockRequestForm as ValueRefusal carrying MalformedRequestReceipt without consuming queued_faults or advancing clocks.
/// Arrange: ClockPortSubstitute with auto_step_millis 25 and one queued SourceUnavailable fault, invoked under admitted WallClockSample via read and admitted RetryBackoffWait via wait_retry with 2-byte truncated request frames.
/// Act: invoke read and wait_retry directly and inspect error downcasting and snapshot().
/// Assert: both return outer ValueRefusal MemberSource recovering MalformedRequestReceipt { source: TruncatedProductHeader { actual_byte_length: 2 } }, queued_fault_count remains 1, clocks stay stationary, and invocation_count equals 2.
#[test]
fn read_and_wait_retry_refuse_malformed_request_frame_as_value_refusal_with_member_source() {
    // Arrange
    let substitute = build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
        auto_step_millis: Some(25_u64),
        queued_faults: Some(vec![ClockSubstituteFault::SourceUnavailable]),
        ..ClockPortSubstituteConstructorParamsOverrides::default()
    });
    let wall_params = build_clock_port_params(ClockPortParamsOverrides::default());
    let corrupt_wall_payload = build_clock_port_payload(ClockPortPayloadOverrides {
        idempotency_key: None,
        envelope: Some(ClockInvocationEnvelope::Fresh(
            wrap_raw_clock_request_encoding_for_test(
                ClockRequestForm::WallClockSample,
                vec![0x43_u8, 0x52_u8],
            ),
        )),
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
    let corrupt_retry_payload = build_clock_port_payload(ClockPortPayloadOverrides {
        idempotency_key: None,
        envelope: Some(ClockInvocationEnvelope::Fresh(
            wrap_raw_clock_request_encoding_for_test(retry_form, vec![0x43_u8, 0x52_u8]),
        )),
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
    let read_err = substitute
        .read(wall_params, corrupt_wall_payload)
        .expect_err("malformed read frame must refuse");
    let wait_err = poll_ready(substitute.wait_retry(retry_params, corrupt_retry_payload))
        .expect_err("malformed wait frame must refuse");
    let snapshot = substitute.snapshot();

    // Assert
    for error in [read_err, wait_err] {
        assert_eq!(error, expected_outer);
        assert!(error.refusal_detail().is_none());
        assert!(error.member_source().is_some());
        assert_eq!(
            error.downcast_member_source::<ClockSubstituteError>(),
            Some(&expected_member)
        );
    }
    assert_eq!(
        snapshot,
        build_clock_substitute_snapshot(ClockSubstituteSnapshotOverrides {
            auto_step_millis: Some(25_u64),
            queued_fault_count: Some(1_usize),
            invocation_count: Some(2_u64),
            ..ClockSubstituteSnapshotOverrides::default()
        })
    );
} // read_and_wait_retry_refuse_malformed_request_frame_as_value_refusal_with_member_source

/// Covers: XA-06@v3, XA-10@v3, BRANCH-SUBSTITUTE-READ-PRE-EFFECT-FAULT, BRANCH-SUBSTITUTE-WAIT-PRE-EFFECT-FAULT
/// Contract: latched FaultLatch pre-effect faults trigger without popping queued_faults, and switching to Operational pops queued SourceUnavailable and DeadlineElapsed faults in FIFO order as PreEffectFailure across read_clock and wait_clock_retry without advancing clocks.
/// Arrange: ClockPortSubstitute cloned into CallClockDeps with FaultLatch(SourceUnavailable), auto_step_millis 10, and FIFO queue [SourceUnavailable, DeadlineElapsed], plus valid WallClockSample and RetryBackoffWait call inputs.
/// Act: invoke read_clock while latched, switch service_state to Operational, and invoke read_clock then wait_clock_retry before reading snapshot().
/// Assert: latched call fails with InjectedFaultTriggered(SourceUnavailable, WallClockSample) while leaving queued_fault_count 2, subsequent calls dequeue SourceUnavailable (on read_clock) then DeadlineElapsed (on wait_clock_retry) as PreEffectFailure, and clocks stay at initial values with queued_fault_count 0 and invocation_count 3.
#[test]
fn read_and_wait_retry_resolve_latched_and_fifo_pre_effect_faults_across_shared_clones() {
    // Arrange
    let substitute = build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
        initial_service_state: Some(ClockSubstituteServiceState::FaultLatch(
            ClockSubstituteFault::SourceUnavailable,
        )),
        auto_step_millis: Some(10_u64),
        queued_faults: Some(vec![
            ClockSubstituteFault::SourceUnavailable,
            ClockSubstituteFault::DeadlineElapsed,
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
    let wall_params = build_call_clock_params(CallClockParamsOverrides::default());
    let wall_payload = build_call_clock_payload(CallClockPayloadOverrides::default());
    let retry_form = ClockRequestForm::RetryBackoffWait(build_retry_backoff_bounds(
        RetryBackoffBoundsOverrides::default(),
    ));
    let retry_params = build_call_clock_params(CallClockParamsOverrides {
        identifier: None,
        plan_params: Some(build_clock_stage_plan_params(
            ClockStagePlanParamsOverrides {
                required_authority_scope: None,
                requested_form: Some(retry_form),
            },
        )),
    });
    let retry_payload = build_call_clock_payload(CallClockPayloadOverrides {
        idempotency_key: None,
        envelope: Some(ClockInvocationEnvelope::Fresh(build_clock_request_product(
            ClockRequestProductOverrides {
                form: Some(retry_form),
                view: None,
            },
        ))),
    });
    let expected_outer = build_clock_error(ClockErrorConstructorParamsOverrides {
        disposition: Some(ClockDisposition::PreEffectFailure),
        cause: Some(ClockErrorCause::from_member_error(
            ClockSubstituteError::ZeroInitialWallClock,
        )),
    });

    // Act
    let latched_err =
        read_clock(&deps, wall_params, wall_payload.clone()).expect_err("latched fault must fail");
    let after_latched = substitute.snapshot();
    substitute.set_service_state(build_set_substitute_service_state_params(
        SetSubstituteServiceStateParamsOverrides {
            service_state: Some(ClockSubstituteServiceState::Operational),
        },
    ));
    let fifo_read_err =
        read_clock(&deps, wall_params, wall_payload).expect_err("first queued fault must fail");
    let fifo_wait_err = poll_ready(wait_clock_retry(&deps, retry_params, retry_payload))
        .expect_err("second queued fault must fail");
    let final_snapshot = substitute.snapshot();

    // Assert
    assert_eq!(after_latched.queued_fault_count, 2_usize);
    for (error, expected_fault, expected_op) in [
        (
            latched_err,
            ClockSubstituteFault::SourceUnavailable,
            ClockOperationKind::WallClockSample,
        ),
        (
            fifo_read_err,
            ClockSubstituteFault::SourceUnavailable,
            ClockOperationKind::WallClockSample,
        ),
        (
            fifo_wait_err,
            ClockSubstituteFault::DeadlineElapsed,
            ClockOperationKind::RetryBackoffWait,
        ),
    ] {
        assert_eq!(error, expected_outer);
        assert!(error.refusal_detail().is_none());
        assert!(error.member_source().is_some());
        assert_eq!(
            error.downcast_member_source::<ClockSubstituteError>(),
            Some(&ClockSubstituteError::InjectedFaultTriggered {
                fault: expected_fault,
                operation: expected_op,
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
} // read_and_wait_retry_resolve_latched_and_fifo_pre_effect_faults_across_shared_clones

/// Covers: XA-06@v3, XA-10@v3, BRANCH-SUBSTITUTE-READ-CORRUPTED-READING-REFUSED, BRANCH-SUBSTITUTE-WAIT-CORRUPTED-READING-REFUSED
/// Contract: ClockSubstituteFault::ReadingCorrupted exercises post-sample ClockTimestampProduct::encode rejection across all three read operations (via read) and RetryBackoffWait (via wait_retry) as ValueRefusal carrying TimestampEncodingRejected without mutating clocks.
/// Arrange: latched FaultLatch(ReadingCorrupted) ClockPortSubstitute with auto_step_millis 15 and valid Fresh requests for WallClockSample, MonotonicSample, FreshnessWindowCheck, and RetryBackoffWait.
/// Act: invoke IClockPort::read for read forms and IClockPort::wait_retry for RetryBackoffWait, then inspect snapshot().
/// Assert: each call fails with ValueRefusal, None refusal_detail(), and Some(&TimestampEncodingRejected { source }) carrying ZeroWallClockTimestamp, TimestampExceedsMaximum, ZeroWallClockTimestamp, and MonotonicCompletionRegression respectively, while clocks stay unchanged and invocation_count equals 4.
#[test]
fn read_and_wait_retry_corrupted_reading_fault_exercises_post_sample_timestamp_encoding_rejection()
{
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
            if form.is_read() {
                substitute
                    .read(params, payload)
                    .expect_err("corrupted read must fail")
            } else {
                poll_ready(substitute.wait_retry(params, payload))
                    .expect_err("corrupted wait_retry must fail")
            }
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
} // read_and_wait_retry_corrupted_reading_fault_exercises_post_sample_timestamp_encoding_rejection

/// Covers: XA-06@v3, XA-10@v3, BRANCH-SUBSTITUTE-READ-STEP-OVERFLOW-REFUSED, BRANCH-SUBSTITUTE-WAIT-STEP-OVERFLOW-REFUSED
/// Contract: IClockPort::read and IClockPort::wait_retry refuse post-sample auto_step_millis or RetryBackoffWait clock overflow as ValueRefusal carrying ClockStepOverflow before mutating clocks or accumulated_retry_wait_millis.
/// Arrange: ClockPortSubstitute initialized at wall MAX_REPRESENTABLE_CLOCK_MILLIS - 100 and monotonic MAX_REPRESENTABLE_CLOCK_MILLIS - 100 with auto_step_millis 150, plus a second substitute at wall MAX_REPRESENTABLE_CLOCK_MILLIS - 100 and auto_step_millis 0 for a 250 ms coupled RetryBackoffWait.
/// Act: invoke WallClockSample via read on the first substitute and RetryBackoffWait via wait_retry on the second substitute, then read both snapshots.
/// Assert: both return ValueRefusal with ClockStepOverflow on downcast_member_source, and neither mutates current_wall_unix_millis, current_monotonic_millis, or accumulated_retry_wait_millis while incrementing invocation_count to 1.
#[test]
fn read_and_wait_retry_refuse_auto_step_and_retry_wait_clock_overflow_without_mutating_clocks() {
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
    let step_err = step_substitute
        .read(
            build_clock_port_params(ClockPortParamsOverrides::default()),
            build_clock_port_payload(ClockPortPayloadOverrides::default()),
        )
        .expect_err("auto_step_millis overflow must fail");
    let retry_err = poll_ready(retry_substitute.wait_retry(retry_params, retry_payload))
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
