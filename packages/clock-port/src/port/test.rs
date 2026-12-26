//! Unit tests proving `Send + Sync` object safety, `Copy` and structural equality semantics, and `test-support` builders for [`super`].

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};

use crate::declaration::{
    ClockAuthorityScope, ClockRequestForm, ClockRequestProductOverrides, ClockRequestView,
    ClockStagePlanParamsOverrides, FreshnessWindowBoundsOverrides, RetryBackoffBoundsOverrides,
    build_clock_request_product, build_clock_stage_plan_params, build_freshness_window_bounds,
    build_retry_backoff_bounds,
};

use super::interface::{
    ClockCallFuture, ClockInvocationEnvelope, ClockPortParams, ClockPortPayload, ClockPortReturn,
    IClockPort,
};
use super::mock::{
    ClockPortParamsOverrides, ClockPortPayloadOverrides, build_clock_port_params,
    build_clock_port_payload,
};

const fn assert_send_sync_static<T: Send + Sync + 'static>() {}
const fn assert_send<T: Send>() {}

/// Covers: XA-06@v3, XA-10@v3
/// Contract: ClockPortParams, ClockInvocationEnvelope, ClockPortPayload, ClockPortReturn, ClockCallFuture, and dyn IClockPort satisfy Send/Sync thread-safety, Copy semantics on ClockPortParams, and structural PartialEq discrimination across both fields of ClockPortPayload and both variants of ClockInvocationEnvelope.
/// Arrange: table of ClockPortParams pairs, ClockInvocationEnvelope pairs, and ClockPortPayload pairs constructed via test-support builders covering matching values and single-field/variant differences.
/// Act: verify compile-time Send + Sync + 'static / Send bounds, reuse a copied ClockPortParams by value across two comparisons, and evaluate PartialEq across all parameter, envelope, and payload rows.
/// Assert: copied ClockPortParams values compare equal, matching rows return true, and single-field or variant differences return false.
#[test]
fn clock_port_types_and_trait_objects_satisfy_send_sync_and_copy_contracts() {
    // Arrange
    assert_send_sync_static::<ClockPortParams>();
    assert_send_sync_static::<ClockInvocationEnvelope>();
    assert_send_sync_static::<ClockPortPayload>();
    assert_send_sync_static::<ClockPortReturn>();
    assert_send_sync_static::<Box<dyn IClockPort>>();
    assert_send::<&dyn IClockPort>();
    assert_send::<ClockCallFuture<'_>>();

    let copied_params = build_clock_port_params(ClockPortParamsOverrides::default());
    let first_copy_use = copied_params;
    let second_copy_use = copied_params;

    let params_cases = [
        (
            "matching default WallClockSample ClockPortParams",
            first_copy_use,
            second_copy_use,
            true,
        ),
        (
            "differing requested_form on ClockPortParams",
            build_clock_port_params(ClockPortParamsOverrides::default()),
            build_clock_port_params(ClockPortParamsOverrides {
                plan_params: Some(build_clock_stage_plan_params(
                    ClockStagePlanParamsOverrides {
                        required_authority_scope: None,
                        requested_form: Some(ClockRequestForm::MonotonicSample),
                    },
                )),
            }),
            false,
        ),
    ];

    let envelope_cases = [
        (
            "matching Fresh WallClockSample envelopes",
            ClockInvocationEnvelope::Fresh(build_clock_request_product(
                ClockRequestProductOverrides::default(),
            )),
            ClockInvocationEnvelope::Fresh(build_clock_request_product(
                ClockRequestProductOverrides::default(),
            )),
            true,
        ),
        (
            "matching ResumeByKey envelopes",
            ClockInvocationEnvelope::ResumeByKey,
            ClockInvocationEnvelope::ResumeByKey,
            true,
        ),
        (
            "Fresh envelope versus ResumeByKey envelope",
            ClockInvocationEnvelope::Fresh(build_clock_request_product(
                ClockRequestProductOverrides::default(),
            )),
            ClockInvocationEnvelope::ResumeByKey,
            false,
        ),
        (
            "Fresh WallClockSample versus Fresh MonotonicSample",
            ClockInvocationEnvelope::Fresh(build_clock_request_product(
                ClockRequestProductOverrides::default(),
            )),
            ClockInvocationEnvelope::Fresh(build_clock_request_product(
                ClockRequestProductOverrides {
                    form: Some(ClockRequestForm::MonotonicSample),
                    view: None,
                },
            )),
            false,
        ),
    ];

    let payload_cases = [
        (
            "matching default ClockPortPayload instances",
            build_clock_port_payload(ClockPortPayloadOverrides::default()),
            build_clock_port_payload(ClockPortPayloadOverrides::default()),
            true,
        ),
        (
            "differing StageIdempotencyKey with identical Fresh envelope",
            build_clock_port_payload(ClockPortPayloadOverrides::default()),
            build_clock_port_payload(ClockPortPayloadOverrides {
                idempotency_key: Some(build_stage_idempotency_key(
                    StageIdempotencyKeyConstructorParamsOverrides {
                        scope_kind: Some(IdempotencyScopeKind::InnerFamilyCall),
                        ..StageIdempotencyKeyConstructorParamsOverrides::default()
                    },
                )),
                envelope: None,
            }),
            false,
        ),
        (
            "identical StageIdempotencyKey with differing ClockInvocationEnvelope",
            build_clock_port_payload(ClockPortPayloadOverrides::default()),
            build_clock_port_payload(ClockPortPayloadOverrides {
                idempotency_key: None,
                envelope: Some(ClockInvocationEnvelope::ResumeByKey),
            }),
            false,
        ),
    ];

    for (case_name, left, right, expected_equal) in params_cases {
        // Act
        let actual_equal = left == right;

        // Assert
        assert_eq!(actual_equal, expected_equal, "{case_name}");
    }

    for (case_name, left, right, expected_equal) in envelope_cases {
        // Act
        let actual_equal = left == right;

        // Assert
        assert_eq!(actual_equal, expected_equal, "{case_name}");
    }

    for (case_name, left, right, expected_equal) in payload_cases {
        // Act
        let actual_equal = left == right;

        // Assert
        assert_eq!(actual_equal, expected_equal, "{case_name}");
    }
} // clock_port_types_and_trait_objects_satisfy_send_sync_and_copy_contracts

/// Covers: XA-06@v3, XA-10@v3
/// Contract: build_clock_port_params and build_clock_port_payload supply a matching default WallClockSample Fresh invocation pair and independently apply or preserve plan_params, idempotency_key, and envelope overrides.
/// Arrange: table of (ClockPortParamsOverrides, ClockPortPayloadOverrides) rows covering default construction, idempotency_key-only override, FreshnessWindowCheck plan_params + envelope override, and RetryBackoffWait plan_params + ResumeByKey envelope override.
/// Act: invoke build_clock_port_params and build_clock_port_payload for each row and inspect required_authority_scope, requested_form, StageIdempotencyKey accessors, and decoded Fresh request views.
/// Assert: every field of the built ClockPortParams and ClockPortPayload matches its independent expected literal values without clobbering unoverridden fields.
#[test]
fn clock_port_builders_produce_matching_defaults_and_apply_field_overrides() {
    // Arrange
    let custom_freshness_bounds = build_freshness_window_bounds(FreshnessWindowBoundsOverrides {
        declared_window_millis: Some(45_000_u64),
        stricter_local_cap_millis: Some(Some(12_000_u64)),
    });
    let custom_freshness_form = ClockRequestForm::FreshnessWindowCheck(custom_freshness_bounds);
    let custom_retry_bounds = build_retry_backoff_bounds(RetryBackoffBoundsOverrides {
        base_delay_millis: Some(400_u64),
        max_ceiling_millis: Some(8_000_u64),
        max_attempts: Some(5_u32),
    });
    let custom_retry_form = ClockRequestForm::RetryBackoffWait(custom_retry_bounds);

    let cases = [
        (
            "default builders emit matching WallClockSample Fresh request and StageExecution key",
            ClockPortParamsOverrides::default(),
            ClockPortPayloadOverrides::default(),
            ClockAuthorityScope::WallClockReadOnly,
            ClockRequestForm::WallClockSample,
            IdempotencyScopeKind::StageExecution,
            [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
            [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
            1_700_000_000_000_u64,
            Some((4_usize, Ok(ClockRequestView::WallClockSample))),
        ),
        (
            "overriding idempotency_key alone preserves default Fresh WallClockSample envelope",
            ClockPortParamsOverrides::default(),
            ClockPortPayloadOverrides {
                idempotency_key: Some(build_stage_idempotency_key(
                    StageIdempotencyKeyConstructorParamsOverrides {
                        scope_kind: Some(IdempotencyScopeKind::SagaCompensation),
                        correlation_id: Some([0x7A_u8; CORRELATION_ID_BYTE_LENGTH]),
                        stage_identity_digest: Some([0x8B_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
                        issued_at_unix_millis: Some(1_700_000_123_456_u64),
                    },
                )),
                envelope: None,
            },
            ClockAuthorityScope::WallClockReadOnly,
            ClockRequestForm::WallClockSample,
            IdempotencyScopeKind::SagaCompensation,
            [0x7A_u8; CORRELATION_ID_BYTE_LENGTH],
            [0x8B_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
            1_700_000_123_456_u64,
            Some((4_usize, Ok(ClockRequestView::WallClockSample))),
        ),
        (
            "overriding plan_params and FreshnessWindowCheck envelope preserves default idempotency_key",
            ClockPortParamsOverrides {
                plan_params: Some(build_clock_stage_plan_params(
                    ClockStagePlanParamsOverrides {
                        required_authority_scope: None,
                        requested_form: Some(custom_freshness_form),
                    },
                )),
            },
            ClockPortPayloadOverrides {
                idempotency_key: None,
                envelope: Some(ClockInvocationEnvelope::Fresh(build_clock_request_product(
                    ClockRequestProductOverrides {
                        form: Some(custom_freshness_form),
                        view: Some(ClockRequestView::FreshnessWindowCheck {
                            anchor_millis: 1_700_000_010_000_u64,
                            require_nonzero_unix_anchor: true,
                        }),
                    },
                ))),
            },
            ClockAuthorityScope::WallAndMonotonicReadOnly,
            custom_freshness_form,
            IdempotencyScopeKind::StageExecution,
            [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
            [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
            1_700_000_000_000_u64,
            Some((
                30_usize,
                Ok(ClockRequestView::FreshnessWindowCheck {
                    anchor_millis: 1_700_000_010_000_u64,
                    require_nonzero_unix_anchor: true,
                }),
            )),
        ),
        (
            "overriding plan_params to RetryBackoffWait and envelope to ResumeByKey",
            ClockPortParamsOverrides {
                plan_params: Some(build_clock_stage_plan_params(
                    ClockStagePlanParamsOverrides {
                        required_authority_scope: None,
                        requested_form: Some(custom_retry_form),
                    },
                )),
            },
            ClockPortPayloadOverrides {
                idempotency_key: None,
                envelope: Some(ClockInvocationEnvelope::ResumeByKey),
            },
            ClockAuthorityScope::MonotonicReadAndWait,
            custom_retry_form,
            IdempotencyScopeKind::StageExecution,
            [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
            [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
            1_700_000_000_000_u64,
            None,
        ),
    ];

    for (
        case_name,
        params_overrides,
        payload_overrides,
        expected_scope,
        expected_form,
        expected_key_scope,
        expected_correlation_id,
        expected_stage_digest,
        expected_issued_at,
        expected_fresh_decoded,
    ) in cases
    {
        // Act
        let built_params = build_clock_port_params(params_overrides);
        let built_payload = build_clock_port_payload(payload_overrides);
        let actual_fresh_decoded = match &built_payload.envelope {
            ClockInvocationEnvelope::Fresh(request) => {
                assert_eq!(request.form(), expected_form, "{case_name}");
                Some((
                    request.encoded_byte_length(),
                    request.decode_receipt(built_params.plan_params.requested_form),
                ))
            }
            ClockInvocationEnvelope::ResumeByKey => None,
        };

        // Assert
        assert_eq!(
            built_params.plan_params.required_authority_scope, expected_scope,
            "{case_name}"
        );
        assert_eq!(
            built_params.plan_params.requested_form, expected_form,
            "{case_name}"
        );
        assert_eq!(
            built_payload.idempotency_key.scope_kind(),
            expected_key_scope,
            "{case_name}"
        );
        assert_eq!(
            built_payload.idempotency_key.correlation_id(),
            &expected_correlation_id,
            "{case_name}"
        );
        assert_eq!(
            built_payload.idempotency_key.stage_identity_digest(),
            &expected_stage_digest,
            "{case_name}"
        );
        assert_eq!(
            built_payload.idempotency_key.issued_at_unix_millis(),
            expected_issued_at,
            "{case_name}"
        );
        assert_eq!(actual_fresh_decoded, expected_fresh_decoded, "{case_name}");
    }
} // clock_port_builders_produce_matching_defaults_and_apply_field_overrides
