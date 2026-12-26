//! Unit tests proving receipt-before-decode refusals, post-acceptance decode `ValueRefusal`, and operational-deadline `PreEffectFailure` dispositions on `dyn IClockPort`.

use std::task::{Context, Poll, Waker};

use crate::declaration::{
    ClockAuthorityScope, ClockDeclarationError, ClockDeclarationOverrides, ClockOperationKind,
    ClockRequestForm, ClockRequestProductOverrides, ClockRequestView,
    ClockStagePlanParamsOverrides, RetryBackoffBoundsOverrides, build_clock_declaration,
    build_clock_request_product, build_clock_stage_plan_params, build_retry_backoff_bounds,
    wrap_raw_clock_request_encoding_for_test,
};
use crate::error::{
    ClockDisposition, ClockErrorCause, ClockErrorConstructorParamsOverrides, ClockProductSlot,
    ClockRefusalDetail, SyntheticClockMemberError, SyntheticClockMemberErrorOverrides,
    build_clock_error, build_synthetic_clock_member_error,
};

use super::interface::{ClockInvocationEnvelope, IClockPort};
use super::mock::{
    ClockPortParamsOverrides, ClockPortPayloadOverrides, build_clock_port_params,
    build_clock_port_payload,
};
use super::test_dispatch::TestCohesiveClockPort;

/// Covers: XA-06@v3, XA-10@v3
/// Contract: &dyn IClockPort::read refuses ResumeByKey, authority-operation mismatches, narrow holder grants, unadvertised forms, wrapper-form mismatches, and cross-method RetryBackoffWait fail-closed on receipt before decode, and wait_retry refuses WallClockSample fail-closed on receipt before decode.
/// Arrange: WallClockReadOnly TestCohesiveClockPort behind &dyn IClockPort accepting only WallClockSample, paired with a six-row refusal table for read and a cross-method WallClockSample probe for wait_retry.
/// Act: invoke read_only_port.read across every read-refusal row and read_only_port.wait_retry for the cross-method read probe.
/// Assert: every row returns Err(ClockError) matching outer ValueRefusal ReceiptFormRefusal(RequestInput) with None member_source.
#[test]
fn dyn_clock_port_refuses_receipt_violations_fail_closed_before_decode() {
    // Arrange
    let read_only_clock = TestCohesiveClockPort {
        declaration: build_clock_declaration(ClockDeclarationOverrides {
            identifier: None,
            granted_authority_scope: Some(ClockAuthorityScope::WallClockReadOnly),
            accepted_request_forms: Some(std::collections::BTreeSet::from([
                ClockRequestForm::WallClockSample,
            ])),
            can_raise_post_admission_refusal_or_failure: Some(true),
        }),
        sampled_unix_millis: 1_700_000_020_000_u64,
        sampled_monotonic_millis: 50_000_u64,
        operational_deadline_millis: 1_500_u64,
    };
    let read_only_port: &dyn IClockPort = &read_only_clock;
    let retry_form = ClockRequestForm::RetryBackoffWait(build_retry_backoff_bounds(
        RetryBackoffBoundsOverrides::default(),
    ));
    let cases = [
        (
            "ResumeByKey envelope refused fail-closed on receipt before decode",
            build_clock_port_params(ClockPortParamsOverrides::default()),
            build_clock_port_payload(ClockPortPayloadOverrides {
                idempotency_key: None,
                envelope: Some(ClockInvocationEnvelope::ResumeByKey),
            }),
        ),
        (
            "required_authority_scope disallowing requested_form operation refused before decode",
            build_clock_port_params(ClockPortParamsOverrides {
                plan_params: Some(build_clock_stage_plan_params(
                    ClockStagePlanParamsOverrides {
                        required_authority_scope: Some(ClockAuthorityScope::WallClockReadOnly),
                        requested_form: Some(ClockRequestForm::MonotonicSample),
                    },
                )),
            }),
            build_clock_port_payload(ClockPortPayloadOverrides {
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
            "granted_authority_scope narrower than required_authority_scope refused before decode",
            build_clock_port_params(ClockPortParamsOverrides {
                plan_params: Some(build_clock_stage_plan_params(
                    ClockStagePlanParamsOverrides {
                        required_authority_scope: Some(
                            ClockAuthorityScope::WallAndMonotonicReadOnly,
                        ),
                        requested_form: Some(ClockRequestForm::WallClockSample),
                    },
                )),
            }),
            build_clock_port_payload(ClockPortPayloadOverrides {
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
            "unadvertised requested_form refused before decode",
            build_clock_port_params(ClockPortParamsOverrides {
                plan_params: Some(build_clock_stage_plan_params(
                    ClockStagePlanParamsOverrides {
                        required_authority_scope: Some(ClockAuthorityScope::MonotonicReadOnly),
                        requested_form: Some(ClockRequestForm::MonotonicSample),
                    },
                )),
            }),
            build_clock_port_payload(ClockPortPayloadOverrides {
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
            "wrapper request.form() differing from requested_form refused before decode",
            build_clock_port_params(ClockPortParamsOverrides::default()),
            build_clock_port_payload(ClockPortPayloadOverrides {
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
            "cross-method RetryBackoffWait refused by read before decode",
            build_clock_port_params(ClockPortParamsOverrides {
                plan_params: Some(build_clock_stage_plan_params(
                    ClockStagePlanParamsOverrides {
                        required_authority_scope: Some(ClockAuthorityScope::MonotonicReadAndWait),
                        requested_form: Some(retry_form),
                    },
                )),
            }),
            build_clock_port_payload(ClockPortPayloadOverrides {
                idempotency_key: None,
                envelope: Some(ClockInvocationEnvelope::Fresh(
                    wrap_raw_clock_request_encoding_for_test(retry_form, b"BAD".to_vec()),
                )),
            }),
        ),
    ];

    let expected_refusal = build_clock_error(ClockErrorConstructorParamsOverrides {
        disposition: Some(ClockDisposition::ValueRefusal),
        cause: Some(ClockErrorCause::RefusalDetail(
            ClockRefusalDetail::ReceiptFormRefusal {
                expected_slot: ClockProductSlot::RequestInput,
            },
        )),
    });

    for (case_name, params, payload) in cases {
        // Act
        let outcome = read_only_port.read(params, payload);

        // Assert
        match outcome {
            Err(actual_error) => {
                assert!(actual_error.member_source().is_none(), "{case_name}");
                assert_eq!(actual_error, expected_refusal, "{case_name}");
            }
            Ok(_) => {
                assert_eq!(outcome, Err(expected_refusal), "{case_name}");
                return;
            }
        }
    }

    // Cross-method: WallClockSample passed to wait_retry refused before decode
    let mut context = Context::from_waker(Waker::noop());
    let mut wait_future = read_only_port.wait_retry(
        build_clock_port_params(ClockPortParamsOverrides::default()),
        build_clock_port_payload(ClockPortPayloadOverrides::default()),
    );
    let wait_polled = wait_future.as_mut().poll(&mut context);
    assert_eq!(wait_polled, Poll::Ready(Err(expected_refusal)));
} // dyn_clock_port_refuses_receipt_violations_fail_closed_before_decode

/// Covers: XA-06@v3
/// Contract: &dyn IClockPort::read decodes an accepted Fresh request via ClockRequestProduct::decode_receipt and surfaces a malformed V1 frame as ValueRefusal preserving the typed ClockDeclarationError behind opaque member_source.
/// Arrange: WallClockReadOnly TestCohesiveClockPort behind &dyn IClockPort and a Fresh WallClockSample request wrapping corrupted domain magic [0, 0, 1, 1].
/// Act: invoke port.read synchronously.
/// Assert: outcome equals outer ValueRefusal member-sourced ClockError and downcast_member_source recovers InvalidDomainMagic { actual_magic: [0, 0] }.
#[test]
fn dyn_clock_port_surfaces_malformed_request_frame_as_value_refusal_member_source() {
    // Arrange
    let clock = TestCohesiveClockPort {
        declaration: build_clock_declaration(ClockDeclarationOverrides {
            identifier: None,
            granted_authority_scope: Some(ClockAuthorityScope::WallClockReadOnly),
            accepted_request_forms: Some(std::collections::BTreeSet::from([
                ClockRequestForm::WallClockSample,
            ])),
            can_raise_post_admission_refusal_or_failure: Some(true),
        }),
        sampled_unix_millis: 1_700_000_020_000_u64,
        sampled_monotonic_millis: 50_000_u64,
        operational_deadline_millis: 1_500_u64,
    };
    let port: &dyn IClockPort = &clock;
    let malformed_payload = build_clock_port_payload(ClockPortPayloadOverrides {
        idempotency_key: None,
        envelope: Some(ClockInvocationEnvelope::Fresh(
            wrap_raw_clock_request_encoding_for_test(
                ClockRequestForm::WallClockSample,
                vec![0_u8, 0_u8, 1_u8, 1_u8],
            ),
        )),
    });
    let expected_outer = build_clock_error(ClockErrorConstructorParamsOverrides {
        disposition: Some(ClockDisposition::ValueRefusal),
        cause: Some(ClockErrorCause::from_member_error(
            build_synthetic_clock_member_error(SyntheticClockMemberErrorOverrides::default()),
        )),
    });

    // Act
    let outcome = port.read(
        build_clock_port_params(ClockPortParamsOverrides::default()),
        malformed_payload,
    );

    // Assert
    match outcome {
        Err(actual_error) => {
            assert_eq!(actual_error, expected_outer);
            assert_eq!(
                actual_error.downcast_member_source::<ClockDeclarationError>(),
                Some(&ClockDeclarationError::InvalidDomainMagic {
                    actual_magic: [0_u8, 0_u8],
                })
            );
        }
        Ok(_) => {
            assert_eq!(outcome, Err(expected_outer));
        }
    }
} // dyn_clock_port_surfaces_malformed_request_frame_as_value_refusal_member_source

/// Covers: XA-10@v3
/// Contract: Box<dyn IClockPort>::wait_retry classifies an elapsed operational deadline on an XA-10 RetryBackoffWait as PreEffectFailure (never SettledPostEffectFailure or AmbiguousInFlightFailure) carrying the member's uniquely owned opaque error source.
/// Arrange: MonotonicReadAndWait TestCohesiveClockPort inside Box<dyn IClockPort> with a 1_500 ms operational deadline and an admitted RetryBackoffWait (base 500 ms, ceiling 5_000 ms, attempt 2, computed_wait_millis 2_000).
/// Act: invoke wait_port.wait_retry and poll ClockCallFuture via Waker::noop().
/// Assert: outcome equals outer PreEffectFailure member-sourced ClockError and downcast_member_source recovers SyntheticClockMemberError { operation: RetryBackoffWait, diagnostic_code: 504 }.
#[test]
fn boxed_dyn_clock_port_surfaces_elapsed_operational_deadline_as_pre_effect_member_source() {
    // Arrange
    let retry_bounds = build_retry_backoff_bounds(RetryBackoffBoundsOverrides {
        base_delay_millis: Some(500_u64),
        max_ceiling_millis: Some(5_000_u64),
        max_attempts: Some(5_u32),
    });
    let retry_form = ClockRequestForm::RetryBackoffWait(retry_bounds);
    let wait_port: Box<dyn IClockPort> = Box::new(TestCohesiveClockPort {
        declaration: build_clock_declaration(ClockDeclarationOverrides {
            identifier: None,
            granted_authority_scope: Some(ClockAuthorityScope::MonotonicReadAndWait),
            accepted_request_forms: Some(std::collections::BTreeSet::from([retry_form])),
            can_raise_post_admission_refusal_or_failure: Some(true),
        }),
        sampled_unix_millis: 1_700_000_020_000_u64,
        sampled_monotonic_millis: 50_000_u64,
        operational_deadline_millis: 1_500_u64,
    });
    let expected_outer = build_clock_error(ClockErrorConstructorParamsOverrides {
        disposition: Some(ClockDisposition::PreEffectFailure),
        cause: Some(ClockErrorCause::from_member_error(
            build_synthetic_clock_member_error(SyntheticClockMemberErrorOverrides::default()),
        )),
    });
    let expected_member = build_synthetic_clock_member_error(SyntheticClockMemberErrorOverrides {
        operation: Some(ClockOperationKind::RetryBackoffWait),
        diagnostic_code: Some(504_u32),
    });
    let mut context = Context::from_waker(Waker::noop());

    // Act
    let mut future = wait_port.wait_retry(
        build_clock_port_params(ClockPortParamsOverrides {
            plan_params: Some(build_clock_stage_plan_params(
                ClockStagePlanParamsOverrides {
                    required_authority_scope: None,
                    requested_form: Some(retry_form),
                },
            )),
        }),
        build_clock_port_payload(ClockPortPayloadOverrides {
            idempotency_key: None,
            envelope: Some(ClockInvocationEnvelope::Fresh(build_clock_request_product(
                ClockRequestProductOverrides {
                    form: Some(retry_form),
                    view: Some(ClockRequestView::RetryBackoffWait {
                        attempt_index: 2_u32,
                        jitter_millis: 0_u64,
                        computed_wait_millis: 2_000_u64,
                    }),
                },
            ))),
        }),
    );
    let polled = future.as_mut().poll(&mut context);

    // Assert
    match polled {
        Poll::Ready(Err(actual_error)) => {
            assert_eq!(actual_error, expected_outer);
            assert_eq!(
                actual_error.downcast_member_source::<SyntheticClockMemberError>(),
                Some(&expected_member)
            );
        }
        Poll::Ready(Ok(_)) | Poll::Pending => {
            assert_eq!(polled, Poll::Ready(Err(expected_outer)));
        }
    }
} // boxed_dyn_clock_port_surfaces_elapsed_operational_deadline_as_pre_effect_member_source
