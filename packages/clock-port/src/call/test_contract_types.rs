//! Unit tests proving `ClockContractViolation` `Display` canonical formatting, `std::error::Error::source` chaining across all 11 closed variants, and contract-runner builders.

use std::error::Error;
use std::num::NonZeroUsize;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyPrimitiveError, IdempotencyScopeKind,
    STAGE_IDENTITY_DIGEST_BYTE_LENGTH, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};

use crate::acceptance::ClockCompositionRefusal;
use crate::declaration::{
    ClockAuthorityScope, ClockDeclarationError, ClockIdentifier, ClockOperationKind,
    ClockRequestForm, ClockTimestampForm, FreshnessWindowBoundsOverrides,
    RetryBackoffBoundsOverrides, build_freshness_window_bounds, build_retry_backoff_bounds,
};
use crate::error::{
    ClockDisposition, ClockError, ClockErrorCause, ClockErrorConstructorParamsOverrides,
    SyntheticClockMemberError, SyntheticClockMemberErrorOverrides, build_clock_error,
    build_synthetic_clock_member_error,
};

use super::interface::{
    ClockContractViolation, DEFAULT_CLOCK_CONTRACT_SAMPLES_PER_FORM, DEFAULT_CLOCK_CONTRACT_SEED,
};
use super::mock::{
    ClockConsumerContractParamsOverrides, ClockConsumerContractPayloadOverrides,
    ClockConsumerContractReportOverrides, ClockProducerContractParamsOverrides,
    ClockProducerContractPayloadOverrides, ClockProducerContractReportOverrides,
    build_clock_consumer_contract_params, build_clock_consumer_contract_payload,
    build_clock_consumer_contract_report, build_clock_producer_contract_params,
    build_clock_producer_contract_payload, build_clock_producer_contract_report,
};

const fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: XA-06@v3, XA-10@v3
/// Contract: ClockContractViolation is Send + Sync + 'static, renders secret-free canonical .name() spellings in Display without PascalCase Debug tokens across all 11 closed variants, and exposes underlying refusal, error, decode_error, or key_error through Error::source where present.
/// Arrange: all 11 closed ClockContractViolation variants covering OsClock, ClockCompositionRefusal, ClockError, ClockDeclarationError, FreshnessWindowBounds, RetryBackoffBounds, ClockAuthorityScope, ClockDisposition, and IdempotencyPrimitiveError.
/// Act: format each variant via Display (to_string()) and inspect Error::source(&violation).
/// Assert: every Display string contains its expected canonical snake-case identifier substring without "OsClock" or "Some(", the four cause-bearing variants expose Some(source) downcasting to their exact expected underlying error values (including nested SyntheticClockMemberError downcasting on ClockError), and the seven local variants return None from Error::source.
#[test]
fn clock_contract_violation_renders_canonical_display_and_exposes_typed_error_sources() {
    // Arrange
    assert_send_sync_static::<ClockContractViolation>();
    let fresh_bounds = build_freshness_window_bounds(FreshnessWindowBoundsOverrides {
        declared_window_millis: Some(45_000_u64),
        stricter_local_cap_millis: Some(Some(12_000_u64)),
    });
    let retry_bounds = build_retry_backoff_bounds(RetryBackoffBoundsOverrides {
        base_delay_millis: Some(250_u64),
        max_ceiling_millis: Some(5_000_u64),
        max_attempts: Some(4_u32),
    });

    let unwired = ClockContractViolation::UnwiredTargetIdentifier {
        identifier: ClockIdentifier::OsClock,
    };
    let acceptance_rejected = ClockContractViolation::AcceptanceRejectedDeclaredForm {
        refusal: ClockCompositionRefusal::RequestedFormNotDeclared {
            member: ClockIdentifier::OsClock,
            requested_form: ClockRequestForm::WallClockSample,
        },
    };
    let producer_errored = ClockContractViolation::ProducerInvocationErrored {
        form: ClockRequestForm::FreshnessWindowCheck(fresh_bounds),
        error: build_clock_error(ClockErrorConstructorParamsOverrides {
            disposition: Some(ClockDisposition::PreEffectFailure),
            cause: Some(ClockErrorCause::from_member_error(
                build_synthetic_clock_member_error(SyntheticClockMemberErrorOverrides {
                    operation: Some(ClockOperationKind::FreshnessWindowCheck),
                    diagnostic_code: Some(42_u32),
                }),
            )),
        }),
    };
    let decode_failed = ClockContractViolation::EmittedReceiptDecodeFailed {
        expected_form: ClockTimestampForm::RetryWindowCompleted(retry_bounds),
        decode_error: ClockDeclarationError::ZeroRetryDelay,
    };
    let unaccepted_permitted = ClockContractViolation::UnacceptedDescriptorPermitted {
        attempted_form: ClockRequestForm::MonotonicSample,
    };
    let widening_allowed = ClockContractViolation::AuthorityWideningAllowed {
        requested_scope: ClockAuthorityScope::WallAndMonotonicReadAndWait,
    };
    let resume_not_rejected = ClockContractViolation::ResumeEnvelopeNotRejected;
    let boundary_violated = ClockContractViolation::BoundaryExtremeViolated {
        checked_form: ClockRequestForm::RetryBackoffWait(retry_bounds),
    };
    let malformed_some = ClockContractViolation::MalformedPayloadMisclassified {
        accepted_form: ClockRequestForm::WallClockSample,
        actual_outcome_disposition: Some(ClockDisposition::PreEffectFailure),
    };
    let malformed_none = ClockContractViolation::MalformedPayloadMisclassified {
        accepted_form: ClockRequestForm::WallClockSample,
        actual_outcome_disposition: None,
    };
    let key_failed = ClockContractViolation::IdempotencyPrimitives {
        key_error: IdempotencyPrimitiveError::EmptyChildIdentityLabel,
    };
    let counter_overflow = ClockContractViolation::SampleCounterOverflow;

    // Act
    let rendered_pairs = [
        (unwired.to_string(), "os_clock", unwired.source().is_some()),
        (
            acceptance_rejected.to_string(),
            "clock_request",
            acceptance_rejected.source().is_some(),
        ),
        (
            producer_errored.to_string(),
            "freshness_window_check",
            producer_errored.source().is_some(),
        ),
        (
            decode_failed.to_string(),
            "retry_window_completed",
            decode_failed.source().is_some(),
        ),
        (
            unaccepted_permitted.to_string(),
            "monotonic_sample",
            unaccepted_permitted.source().is_some(),
        ),
        (
            widening_allowed.to_string(),
            "wall_and_monotonic_read_and_wait",
            widening_allowed.source().is_some(),
        ),
        (
            resume_not_rejected.to_string(),
            "resume_by_key",
            resume_not_rejected.source().is_some(),
        ),
        (
            boundary_violated.to_string(),
            "retry_backoff_wait",
            boundary_violated.source().is_some(),
        ),
        (
            malformed_some.to_string(),
            "pre_effect_failure",
            malformed_some.source().is_some(),
        ),
        (
            malformed_none.to_string(),
            "wall_clock_sample",
            malformed_none.source().is_some(),
        ),
        (
            key_failed.to_string(),
            "empty",
            key_failed.source().is_some(),
        ),
        (
            counter_overflow.to_string(),
            "overflow",
            counter_overflow.source().is_some(),
        ),
    ];

    // Assert
    let expected_has_source = [
        false, true, true, true, false, false, false, false, false, false, true, false,
    ];
    for ((rendered, expected_token, has_source), expected_source_flag) in
        rendered_pairs.iter().zip(expected_has_source)
    {
        assert!(
            rendered.contains(expected_token),
            "missing {expected_token} in {rendered}"
        );
        assert!(
            !rendered.contains("OsClock"),
            "Debug token leaked in {rendered}"
        );
        assert!(
            !rendered.contains("Some("),
            "Debug Option leaked in {rendered}"
        );
        assert_eq!(*has_source, expected_source_flag);
    }
    assert_eq!(
        acceptance_rejected
            .source()
            .and_then(|s| s.downcast_ref::<ClockCompositionRefusal>()),
        Some(&ClockCompositionRefusal::RequestedFormNotDeclared {
            member: ClockIdentifier::OsClock,
            requested_form: ClockRequestForm::WallClockSample,
        })
    );
    let expected_producer_member =
        build_synthetic_clock_member_error(SyntheticClockMemberErrorOverrides {
            operation: Some(ClockOperationKind::FreshnessWindowCheck),
            diagnostic_code: Some(42_u32),
        });
    let expected_producer_clock_error = build_clock_error(ClockErrorConstructorParamsOverrides {
        disposition: Some(ClockDisposition::PreEffectFailure),
        cause: Some(ClockErrorCause::from_member_error(expected_producer_member)),
    });
    let recovered_producer_clock_error = producer_errored
        .source()
        .and_then(|s| s.downcast_ref::<ClockError>())
        .expect("ProducerInvocationErrored::source must downcast to ClockError");
    assert_eq!(
        recovered_producer_clock_error,
        &expected_producer_clock_error
    );
    assert_eq!(
        recovered_producer_clock_error.downcast_member_source::<SyntheticClockMemberError>(),
        Some(&expected_producer_member)
    );
    assert_eq!(
        decode_failed
            .source()
            .and_then(|s| s.downcast_ref::<ClockDeclarationError>()),
        Some(&ClockDeclarationError::ZeroRetryDelay)
    );
    assert_eq!(
        key_failed
            .source()
            .and_then(|s| s.downcast_ref::<IdempotencyPrimitiveError>()),
        Some(&IdempotencyPrimitiveError::EmptyChildIdentityLabel)
    );
} // clock_contract_violation_renders_canonical_display_and_exposes_typed_error_sources

/// Covers: XA-06@v3, XA-10@v3
/// Contract: producer and consumer contract builders supply documented defaults anchored to DEFAULT_CLOCK_CONTRACT_SAMPLES_PER_FORM (16) and DEFAULT_CLOCK_CONTRACT_SEED and independently honor field overrides.
/// Arrange: default and overridden ClockProducerContract*Overrides and ClockConsumerContract*Overrides fixtures.
/// Act: invoke build_clock_producer_contract_params, build_clock_producer_contract_payload, build_clock_producer_contract_report, build_clock_consumer_contract_params, build_clock_consumer_contract_payload, and build_clock_consumer_contract_report.
/// Assert: default sample counts equal 16, default seeds equal 0x434C_4F43_4B5F_5631, and overridden params, payloads, and reports match their exact independent literal fields.
#[test]
fn producer_and_consumer_contract_builders_apply_defaults_and_independent_overrides() {
    // Arrange
    let custom_samples = NonZeroUsize::MIN.saturating_add(7);
    let custom_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaFinalizer),
        correlation_id: Some([0x99_u8; CORRELATION_ID_BYTE_LENGTH]),
        stage_identity_digest: Some([0xAA_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
        issued_at_unix_millis: Some(1_700_000_777_000_u64),
    });

    // Act
    let default_prod_params =
        build_clock_producer_contract_params(ClockProducerContractParamsOverrides::default());
    let custom_prod_params =
        build_clock_producer_contract_params(ClockProducerContractParamsOverrides {
            identifier: Some(ClockIdentifier::OsClock),
            sample_count_per_form: Some(custom_samples),
            deterministic_seed: Some(0x1234_u64),
        });
    let custom_prod_payload =
        build_clock_producer_contract_payload(ClockProducerContractPayloadOverrides {
            base_idempotency_key: Some(custom_key),
        });
    let custom_prod_report =
        build_clock_producer_contract_report(ClockProducerContractReportOverrides {
            verified_member: Some(ClockIdentifier::OsClock),
            verified_form_count: Some(4_usize),
            verified_sample_count: Some(88_usize),
        });

    let default_cons_params =
        build_clock_consumer_contract_params(ClockConsumerContractParamsOverrides::default());
    let custom_cons_params =
        build_clock_consumer_contract_params(ClockConsumerContractParamsOverrides {
            identifier: Some(ClockIdentifier::OsClock),
            sample_count_per_form: Some(custom_samples),
            deterministic_seed: Some(0x5678_u64),
        });
    let custom_cons_payload =
        build_clock_consumer_contract_payload(ClockConsumerContractPayloadOverrides {
            base_idempotency_key: Some(custom_key),
        });
    let custom_cons_report =
        build_clock_consumer_contract_report(ClockConsumerContractReportOverrides {
            verified_member: Some(ClockIdentifier::OsClock),
            accepted_sample_count: Some(40_usize),
            refused_descriptor_count: Some(12_usize),
            boundary_case_count: Some(24_usize),
            malformed_refusal_count: Some(64_usize),
        });

    // Assert
    assert_eq!(DEFAULT_CLOCK_CONTRACT_SAMPLES_PER_FORM.get(), 16_usize);
    assert_eq!(DEFAULT_CLOCK_CONTRACT_SEED, 0x434C_4F43_4B5F_5631_u64);
    assert_eq!(default_prod_params.sample_count_per_form.get(), 16_usize);
    assert_eq!(
        default_prod_params.deterministic_seed,
        DEFAULT_CLOCK_CONTRACT_SEED
    );
    assert_eq!(custom_prod_params.sample_count_per_form.get(), 8_usize);
    assert_eq!(custom_prod_params.deterministic_seed, 0x1234_u64);
    assert_eq!(custom_prod_payload.base_idempotency_key, custom_key);
    assert_eq!(custom_prod_report.verified_form_count, 4_usize);
    assert_eq!(custom_prod_report.verified_sample_count, 88_usize);

    assert_eq!(default_cons_params.sample_count_per_form.get(), 16_usize);
    assert_eq!(
        default_cons_params.deterministic_seed,
        DEFAULT_CLOCK_CONTRACT_SEED
    );
    assert_eq!(custom_cons_params.sample_count_per_form.get(), 8_usize);
    assert_eq!(custom_cons_params.deterministic_seed, 0x5678_u64);
    assert_eq!(custom_cons_payload.base_idempotency_key, custom_key);
    assert_eq!(custom_cons_report.accepted_sample_count, 40_usize);
    assert_eq!(custom_cons_report.refused_descriptor_count, 12_usize);
    assert_eq!(custom_cons_report.boundary_case_count, 24_usize);
    assert_eq!(custom_cons_report.malformed_refusal_count, 64_usize);
} // producer_and_consumer_contract_builders_apply_defaults_and_independent_overrides
