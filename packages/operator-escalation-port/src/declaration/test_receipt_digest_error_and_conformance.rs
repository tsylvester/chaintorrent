//! Unit tests for [`super::OperatorEscalationReceiptProduct`] (`try_new`, `form_descriptor`, and `decode_receipt`) and `<Product>::keyed_digest`.

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use boundary_wrappers::idempotency_primitives::{
    IdempotencyPrimitiveError, IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, MAX_DIGEST_KEY_BYTE_LENGTH, SecretWrapperConstructorParamsOverrides,
    SecretWrapperError, build_secret_wrapper,
};
use protocol_products::deployment_identity::{
    ProductKeyedDigestParamsOverrides, build_product_keyed_digest_params,
};

use super::{
    EscalatedDurableJobState, MAX_OPERATOR_ESCALATION_RECEIPT_ENCODED_BYTES,
    MAX_PRODUCT_DIGEST_CONTEXT_BYTES, OPERATOR_ESCALATION_RECEIPT_V1_ENCODED_BYTES,
    OperatorEscalationAlertFormDescriptor,
    OperatorEscalationAlertProductConstructorParamsOverrides, OperatorEscalationDeclarationError,
    OperatorEscalationDomain, OperatorEscalationIncidentKind,
    OperatorEscalationReceiptFormDescriptor, OperatorEscalationReceiptProduct,
    OperatorEscalationReceiptProductConstructorParamsOverrides,
    OperatorEscalationReceiptProductReceiptParamsOverrides, OperatorEscalationReceiptViewOverrides,
    build_operator_escalation_alert_product, build_operator_escalation_receipt_product,
    build_operator_escalation_receipt_product_constructor_params,
    build_operator_escalation_receipt_product_receipt_params,
    build_operator_escalation_receipt_view, build_raw_operator_escalation_receipt_product,
    checked_transcript_dimensions,
};

/// Covers: XA-04@v3, RO-05@v2, BRANCH-RECEIPT-TRY-NEW-INCOMPATIBLE-SCOPE, BRANCH-RECEIPT-TRY-NEW-TIMESTAMP-PRECEDES-ISSUE, BRANCH-RECEIPT-TRY-NEW-INCOMPATIBLE-JOB-STATE
/// Contract: OperatorEscalationReceiptProduct::try_new refuses incompatible idempotency key scopes, recorded_at_unix_millis preceding issued_at_unix_millis, and cross-incident durable job states.
/// Arrange: receipt constructor parameters violating scope admission, causal timestamp ordering, and durable-job-state incident compatibility.
/// Act: invoke OperatorEscalationReceiptProduct::try_new on each invalid parameter bundle.
/// Assert: returns exact whole errors IncompatibleIdempotencyScopeForIncident, EscalationTimestampPrecedesIssueTime, and IncompatibleDurableJobStateForIncident.
#[test]
fn receipt_try_new_refuses_incompatible_scope_preceding_timestamp_and_incompatible_job_state() {
    // Arrange
    let comp_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaCompensation),
        issued_at_unix_millis: Some(2_000),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    let bad_scope_params = build_operator_escalation_receipt_product_constructor_params(
        OperatorEscalationReceiptProductConstructorParamsOverrides {
            form_descriptor: Some(
                OperatorEscalationReceiptFormDescriptor::HostUnresolvableLeaseRecorded,
            ),
            view: Some(build_operator_escalation_receipt_view(
                OperatorEscalationReceiptViewOverrides {
                    idempotency_key: Some(comp_key),
                    ..OperatorEscalationReceiptViewOverrides::default()
                },
            )),
        },
    );
    let stage_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::StageExecution),
        issued_at_unix_millis: Some(5_000),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    let bad_ts_params = build_operator_escalation_receipt_product_constructor_params(
        OperatorEscalationReceiptProductConstructorParamsOverrides {
            form_descriptor: Some(
                OperatorEscalationReceiptFormDescriptor::EvmUnresolvableLeaseRecorded,
            ),
            view: Some(build_operator_escalation_receipt_view(
                OperatorEscalationReceiptViewOverrides {
                    idempotency_key: Some(stage_key),
                    recorded_at_unix_millis: Some(4_999),
                    ..OperatorEscalationReceiptViewOverrides::default()
                },
            )),
        },
    );
    let bad_job_params = build_operator_escalation_receipt_product_constructor_params(
        OperatorEscalationReceiptProductConstructorParamsOverrides {
            form_descriptor: Some(
                OperatorEscalationReceiptFormDescriptor::ChainPqUnresolvableLeaseRecorded,
            ),
            view: Some(build_operator_escalation_receipt_view(
                OperatorEscalationReceiptViewOverrides {
                    idempotency_key: Some(stage_key),
                    durable_job_state: Some(EscalatedDurableJobState::CompensationHalted),
                    recorded_at_unix_millis: Some(5_000),
                    ..OperatorEscalationReceiptViewOverrides::default()
                },
            )),
        },
    );

    // Act
    let bad_scope_res = OperatorEscalationReceiptProduct::try_new(bad_scope_params);
    let bad_ts_res = OperatorEscalationReceiptProduct::try_new(bad_ts_params);
    let bad_job_res = OperatorEscalationReceiptProduct::try_new(bad_job_params);

    // Assert
    assert_eq!(
        bad_scope_res,
        Err(
            OperatorEscalationDeclarationError::IncompatibleIdempotencyScopeForIncident {
                incident_kind: OperatorEscalationIncidentKind::UnresolvableLease,
                scope_kind: IdempotencyScopeKind::SagaCompensation,
            }
        )
    );
    assert_eq!(
        bad_ts_res,
        Err(
            OperatorEscalationDeclarationError::EscalationTimestampPrecedesIssueTime {
                issued_at_unix_millis: 5_000,
                actual_unix_millis: 4_999,
            }
        )
    );
    assert_eq!(
        bad_job_res,
        Err(
            OperatorEscalationDeclarationError::IncompatibleDurableJobStateForIncident {
                incident_kind: OperatorEscalationIncidentKind::UnresolvableLease,
                durable_job_state: EscalatedDurableJobState::CompensationHalted,
            }
        )
    );
} // receipt_try_new_refuses_incompatible_scope_preceding_timestamp_and_incompatible_job_state

/// Covers: XA-04@v3, RO-05@v2, BRANCH-RECEIPT-TRY-NEW-VALID, BRANCH-RECEIPT-INSPECT-FORM-DESCRIPTOR, BRANCH-RECEIPT-DECODE-RECEIPT-VALID
/// Contract: OperatorEscalationReceiptProduct::try_new frames an exact 193-byte V1 encoding for all 6 receipt forms, exposes form_descriptor without decoding, and round-trips OperatorEscalationReceiptView through decode_receipt.
/// Arrange: valid constructor parameter bundles across all 6 OperatorEscalationReceiptFormDescriptor::ALL variants.
/// Act: construct each receipt product via try_new, inspect form_descriptor(), and decode via decode_receipt.
/// Assert: encoded byte length equals OPERATOR_ESCALATION_RECEIPT_V1_ENCODED_BYTES (193), form_descriptor matches, and decoded view equals the input view.
#[test]
fn receipt_try_new_and_decode_receipt_round_trip_all_six_forms_at_193_bytes() {
    // Arrange
    for form in OperatorEscalationReceiptFormDescriptor::ALL {
        let params = build_operator_escalation_receipt_product_constructor_params(
            OperatorEscalationReceiptProductConstructorParamsOverrides {
                form_descriptor: Some(form),
                view: None,
            },
        );
        let expected_view = params.view;

        // Act
        let product = OperatorEscalationReceiptProduct::try_new(params)
            .expect("valid receipt params construct receipt product");
        let inspected_form = product.form_descriptor();
        let decoded =
            product.decode_receipt(build_operator_escalation_receipt_product_receipt_params(
                OperatorEscalationReceiptProductReceiptParamsOverrides {
                    accepted_form: Some(form),
                },
            ));

        // Assert
        assert_eq!(
            product.encoding.len(),
            OPERATOR_ESCALATION_RECEIPT_V1_ENCODED_BYTES
        );
        assert_eq!(inspected_form, form);
        assert_eq!(decoded, Ok(expected_view));
    }
} // receipt_try_new_and_decode_receipt_round_trip_all_six_forms_at_193_bytes

/// Covers: XA-04@v3, RO-05@v2, BRANCH-RECEIPT-DECODE-RECEIPT-FORM-MISMATCH, BRANCH-RECEIPT-DECODE-RECEIPT-FRAMING-OR-CONFORMANCE-REFUSED
/// Contract: OperatorEscalationReceiptProduct::decode_receipt refuses accepted_form mismatches before reading bytes and refuses empty, oversized, unsupported-version, truncated, trailing-byte, embedded-form-mismatch, invalid-primitive, and domain-violating 193-byte frames.
/// Arrange: valid HostUnresolvableLeaseRecorded receipt encoding plus corrupted byte variants for every receipt decode refusal arm.
/// Act: invoke decode_receipt on the form-mismatch wrapper and every corrupted receipt wrapper.
/// Assert: each case fails with its exact whole OperatorEscalationDeclarationError variant.
#[test]
fn receipt_decode_receipt_refuses_form_mismatch_and_malformed_or_non_conformant_frames() {
    // Arrange
    let form = OperatorEscalationReceiptFormDescriptor::HostUnresolvableLeaseRecorded;
    let valid = build_operator_escalation_receipt_product(
        OperatorEscalationReceiptProductConstructorParamsOverrides {
            form_descriptor: Some(form),
            view: None,
        },
    );
    let seed = valid.encoding.clone();

    let mut bad_ver = seed.clone();
    bad_ver[0] = 2_u8;
    let mut bad_embedded_form = seed.clone();
    bad_embedded_form[1] =
        OperatorEscalationReceiptFormDescriptor::EvmUnresolvableLeaseRecorded.wire_code();
    let mut bad_scope_tag = seed.clone();
    bad_scope_tag[2] = 0_u8;
    let mut incompatible_scope = seed.clone();
    incompatible_scope[2] = IdempotencyScopeKind::SagaCompensation.tag();
    let mut zero_token = seed.clone();
    zero_token[107..115].fill(0_u8);
    let mut bad_capability = seed.clone();
    bad_capability[179] = 0_u8;
    let mut bad_job_state = seed.clone();
    bad_job_state[182] = EscalatedDurableJobState::CompensationHalted.wire_code();
    let mut bad_recorded_ts = seed.clone();
    let issued_ts = u64::from_le_bytes(seed[99..107].try_into().expect("8-byte timestamp"));
    bad_recorded_ts[185..193].copy_from_slice(&(issued_ts - 1).to_le_bytes());
    let mut trailing = seed.clone();
    trailing.push(0xAA);

    // Act
    let form_mismatch =
        valid.decode_receipt(build_operator_escalation_receipt_product_receipt_params(
            OperatorEscalationReceiptProductReceiptParamsOverrides {
                accepted_form: Some(
                    OperatorEscalationReceiptFormDescriptor::EvmUnresolvableLeaseRecorded,
                ),
            },
        ));
    let accept_params = build_operator_escalation_receipt_product_receipt_params(
        OperatorEscalationReceiptProductReceiptParamsOverrides {
            accepted_form: Some(form),
        },
    );

    // Assert
    assert_eq!(
        form_mismatch,
        Err(
            OperatorEscalationDeclarationError::AcknowledgementReceiptFormMismatch {
                accepted_form:
                    OperatorEscalationReceiptFormDescriptor::EvmUnresolvableLeaseRecorded,
                actual_form: form,
            }
        )
    );
    assert_eq!(
        build_raw_operator_escalation_receipt_product(form, Vec::new())
            .decode_receipt(accept_params),
        Err(OperatorEscalationDeclarationError::EmptyProductEncoding)
    );
    assert_eq!(
        build_raw_operator_escalation_receipt_product(
            form,
            vec![1_u8; MAX_OPERATOR_ESCALATION_RECEIPT_ENCODED_BYTES + 1],
        )
        .decode_receipt(accept_params),
        Err(
            OperatorEscalationDeclarationError::ProductEncodingExceedsMaximum {
                actual_bytes: MAX_OPERATOR_ESCALATION_RECEIPT_ENCODED_BYTES + 1,
                max_bytes: MAX_OPERATOR_ESCALATION_RECEIPT_ENCODED_BYTES,
            }
        )
    );
    assert_eq!(
        build_raw_operator_escalation_receipt_product(form, bad_ver).decode_receipt(accept_params),
        Err(OperatorEscalationDeclarationError::UnsupportedEncodingVersion { wire_code: 2_u8 })
    );
    assert_eq!(
        build_raw_operator_escalation_receipt_product(form, seed[..10].to_vec())
            .decode_receipt(accept_params),
        Err(
            OperatorEscalationDeclarationError::TruncatedCanonicalFrame {
                expected_min_bytes: 32,
                remaining_bytes: 7,
            }
        )
    );
    assert_eq!(
        build_raw_operator_escalation_receipt_product(form, trailing).decode_receipt(accept_params),
        Err(OperatorEscalationDeclarationError::TrailingCanonicalBytes { trailing_bytes: 1 })
    );
    assert_eq!(
        build_raw_operator_escalation_receipt_product(form, bad_embedded_form)
            .decode_receipt(accept_params),
        Err(
            OperatorEscalationDeclarationError::AcknowledgementReceiptFormMismatch {
                accepted_form: form,
                actual_form: OperatorEscalationReceiptFormDescriptor::EvmUnresolvableLeaseRecorded,
            }
        )
    );
    assert_eq!(
        build_raw_operator_escalation_receipt_product(form, bad_scope_tag)
            .decode_receipt(accept_params),
        Err(OperatorEscalationDeclarationError::IdempotencyPrimitive(
            IdempotencyPrimitiveError::UnknownScopeKindTag { tag: 0_u8 },
        ))
    );
    assert_eq!(
        build_raw_operator_escalation_receipt_product(form, incompatible_scope)
            .decode_receipt(accept_params),
        Err(
            OperatorEscalationDeclarationError::IncompatibleIdempotencyScopeForIncident {
                incident_kind: OperatorEscalationIncidentKind::UnresolvableLease,
                scope_kind: IdempotencyScopeKind::SagaCompensation,
            }
        )
    );
    assert_eq!(
        build_raw_operator_escalation_receipt_product(form, zero_token)
            .decode_receipt(accept_params),
        Err(OperatorEscalationDeclarationError::IdempotencyPrimitive(
            IdempotencyPrimitiveError::ZeroFencingToken,
        ))
    );
    assert_eq!(
        build_raw_operator_escalation_receipt_product(form, bad_capability)
            .decode_receipt(accept_params),
        Err(OperatorEscalationDeclarationError::UnknownWireCode {
            domain: OperatorEscalationDomain::EscalatedCapability,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        build_raw_operator_escalation_receipt_product(form, bad_job_state)
            .decode_receipt(accept_params),
        Err(
            OperatorEscalationDeclarationError::IncompatibleDurableJobStateForIncident {
                incident_kind: OperatorEscalationIncidentKind::UnresolvableLease,
                durable_job_state: EscalatedDurableJobState::CompensationHalted,
            }
        )
    );
    assert_eq!(
        build_raw_operator_escalation_receipt_product(form, bad_recorded_ts)
            .decode_receipt(accept_params),
        Err(
            OperatorEscalationDeclarationError::EscalationTimestampPrecedesIssueTime {
                issued_at_unix_millis: issued_ts,
                actual_unix_millis: issued_ts - 1,
            }
        )
    );
} // receipt_decode_receipt_refuses_form_mismatch_and_malformed_or_non_conformant_frames

/// Covers: XA-04@v3, RO-05@v2, BRANCH-PRODUCT-KEYED-DIGEST-CONTEXT-EXCEEDS-MAXIMUM, BRANCH-PRODUCT-KEYED-DIGEST-TRANSCRIPT-OVERFLOW, BRANCH-PRODUCT-KEYED-DIGEST-SECRET-WRAPPER-ERROR, BRANCH-PRODUCT-KEYED-DIGEST-VALID
/// Contract: keyed_digest on OperatorEscalationAlertProduct and OperatorEscalationReceiptProduct rejects oversized context (> 32768B), refuses overflowing transcript dimensions, propagates SecretWrapperError key refusals unchanged, and emits distinct 64-byte KMAC256 digests across product tags and form descriptors.
/// Arrange: built SecretWrapper, valid alert and receipt products across distinct forms, 32768B and 32769B contexts, overflowing transcript dimensions, and empty/oversized digest keys.
/// Act: evaluate checked_transcript_dimensions and keyed_digest across valid, oversized-context, and invalid-key parameters.
/// Assert: 32769B context returns DigestContextExceedsMaximum, overflowing dimensions return DigestTranscriptLengthOverflow, empty/1025B keys return SecretWrapper(EmptyDigestKey / DigestKeyExceedsMaximum), and valid calls return deterministic domain-separated 64-byte digests.
#[test]
fn product_keyed_digest_enforces_context_transcript_and_key_bounds_and_separates_domains() {
    // Arrange
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides::default());
    let host_alert = build_operator_escalation_alert_product(
        OperatorEscalationAlertProductConstructorParamsOverrides {
            form_descriptor: Some(
                OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
            ),
            view: None,
        },
    );
    let evm_alert = build_operator_escalation_alert_product(
        OperatorEscalationAlertProductConstructorParamsOverrides {
            form_descriptor: Some(
                OperatorEscalationAlertFormDescriptor::EvmProtocolUnresolvableLease,
            ),
            view: None,
        },
    );
    let host_receipt = build_operator_escalation_receipt_product(
        OperatorEscalationReceiptProductConstructorParamsOverrides {
            form_descriptor: Some(
                OperatorEscalationReceiptFormDescriptor::HostUnresolvableLeaseRecorded,
            ),
            view: None,
        },
    );
    let max_ctx = vec![0x42_u8; MAX_PRODUCT_DIGEST_CONTEXT_BYTES];
    let over_ctx = vec![0x42_u8; MAX_PRODUCT_DIGEST_CONTEXT_BYTES + 1];
    let over_key = vec![0x99_u8; MAX_DIGEST_KEY_BYTE_LENGTH + 1];

    // Act
    let overflow_res = checked_transcript_dimensions(MAX_PRODUCT_DIGEST_CONTEXT_BYTES, usize::MAX);
    let alert_over_ctx = host_alert.keyed_digest(build_product_keyed_digest_params(
        &secret,
        b"valid-key",
        &over_ctx,
        ProductKeyedDigestParamsOverrides,
    ));
    let receipt_over_ctx = host_receipt.keyed_digest(build_product_keyed_digest_params(
        &secret,
        b"valid-key",
        &over_ctx,
        ProductKeyedDigestParamsOverrides,
    ));
    let alert_empty_key = host_alert.keyed_digest(build_product_keyed_digest_params(
        &secret,
        b"",
        b"ctx",
        ProductKeyedDigestParamsOverrides,
    ));
    let receipt_over_key = host_receipt.keyed_digest(build_product_keyed_digest_params(
        &secret,
        &over_key,
        b"ctx",
        ProductKeyedDigestParamsOverrides,
    ));
    let d_alert_1 = host_alert
        .keyed_digest(build_product_keyed_digest_params(
            &secret,
            b"valid-key",
            &max_ctx,
            ProductKeyedDigestParamsOverrides,
        ))
        .expect("32768B context succeeds");
    let d_alert_2 = host_alert
        .keyed_digest(build_product_keyed_digest_params(
            &secret,
            b"valid-key",
            &max_ctx,
            ProductKeyedDigestParamsOverrides,
        ))
        .expect("repeated keyed_digest succeeds");
    let d_evm_alert = evm_alert
        .keyed_digest(build_product_keyed_digest_params(
            &secret,
            b"valid-key",
            &max_ctx,
            ProductKeyedDigestParamsOverrides,
        ))
        .expect("evm alert keyed_digest succeeds");
    let d_receipt = host_receipt
        .keyed_digest(build_product_keyed_digest_params(
            &secret,
            b"valid-key",
            &max_ctx,
            ProductKeyedDigestParamsOverrides,
        ))
        .expect("receipt keyed_digest succeeds");

    // Assert
    assert_eq!(
        overflow_res,
        Err(
            OperatorEscalationDeclarationError::DigestTranscriptLengthOverflow {
                context_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES,
                encoding_bytes: usize::MAX,
            }
        )
    );
    assert_eq!(
        alert_over_ctx,
        Err(
            OperatorEscalationDeclarationError::DigestContextExceedsMaximum {
                actual_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES + 1,
                max_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES,
            }
        )
    );
    assert_eq!(
        receipt_over_ctx,
        Err(
            OperatorEscalationDeclarationError::DigestContextExceedsMaximum {
                actual_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES + 1,
                max_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES,
            }
        )
    );
    assert_eq!(
        alert_empty_key,
        Err(OperatorEscalationDeclarationError::SecretWrapper(
            SecretWrapperError::EmptyDigestKey,
        ))
    );
    assert_eq!(
        receipt_over_key,
        Err(OperatorEscalationDeclarationError::SecretWrapper(
            SecretWrapperError::DigestKeyExceedsMaximum {
                actual_byte_length: MAX_DIGEST_KEY_BYTE_LENGTH + 1,
                max_byte_length: MAX_DIGEST_KEY_BYTE_LENGTH,
            },
        ))
    );
    assert_eq!(d_alert_1.bytes.len(), KEYED_DIGEST_BYTE_LENGTH);
    assert_eq!(d_alert_1, d_alert_2);
    assert_ne!(d_alert_1, d_evm_alert);
    assert_ne!(d_alert_1, d_receipt);
} // product_keyed_digest_enforces_context_transcript_and_key_bounds_and_separates_domains
