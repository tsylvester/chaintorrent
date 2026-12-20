//! Unit tests for [`super::IpcFrameEnvelopeProduct`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyPrimitiveError,
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};

use super::{
    IPC_FRAME_ENVELOPE_MAX_HEADER_BYTES, IpcCallerAuthorityTier, IpcDeclarationDomain,
    IpcDeclarationError, IpcFrameBoundFormDescriptor, IpcFrameDirection,
    IpcFrameEnvelopeConstructorParamsOverrides, IpcFrameEnvelopeFormDescriptor,
    IpcFrameEnvelopeProduct, IpcFrameEnvelopeReceiptParamsOverrides, IpcFrameEnvelopeViewOverrides,
    IpcFrameFingerprintParamsOverrides, IpcOperationIdentifier, MAX_IPC_PAYLOAD_BODY_BYTES,
    MAX_PRE_PARSE_FRAME_BYTES, MIN_PRE_PARSE_FRAME_BYTES, RawIpcFrameEnvelopeDecodeParamsOverrides,
    build_ipc_frame_envelope_constructor_params, build_ipc_frame_envelope_product,
    build_ipc_frame_envelope_receipt_params, build_ipc_frame_envelope_view,
    build_ipc_frame_fingerprint_params, build_raw_ipc_frame_envelope_decode_params,
};

/// Covers: XA-01, XA-02, XA-09, BRANCH-FRAME-ENVELOPE-TRY-NEW-REFUSALS, BRANCH-FRAME-ENVELOPE-TRY-NEW-VALID, BRANCH-FRAME-ENVELOPE-DECODE-FORM-MISMATCH, BRANCH-FRAME-ENVELOPE-DECODE-RAW-PRE-PARSE-BOUND, BRANCH-FRAME-ENVELOPE-DECODE-RAW-MALFORMED, BRANCH-FRAME-ENVELOPE-DECODE-VALID, BRANCH-FRAME-ENVELOPE-INPUT-FINGERPRINT
/// Contract: IpcFrameEnvelopeProduct refuses authority, direction, idempotency-key, and pre-parse size violations; decode_raw_bytes enforces pre-parse bounds before version parsing; valid envelopes round-trip and compute deterministic InputFingerprint.
/// Arrange: bounded 256-byte mutating envelope form, read-only form, invalid view permutations, oversized raw slice starting with invalid version byte 0xFF, and valid mutating envelope.
/// Act: invoke try_new, decode_receipt, decode_raw_bytes, encoded_byte_length, and input_fingerprint.
/// Assert: exact refusal errors (with FrameSizeExceedsPreParseBound beating UnsupportedEncodingVersion on oversized raw bytes), exact round-trip view, and deterministic InputFingerprint propagating empty-key errors.
#[test]
fn frame_envelope_product_enforces_pre_parse_bounds_idempotency_and_fingerprint() {
    // Arrange
    let small_bound = IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
        max_inbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES,
        max_outbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES,
        max_inbound_queue_depth: 4,
    };
    let mut_form = IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
        direction: IpcFrameDirection::Inbound,
        frame_bound: small_bound,
        authority_tier: IpcCallerAuthorityTier::ControlPrincipal,
        requires_idempotency_key: true,
    };
    let ro_form = IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
        direction: IpcFrameDirection::Inbound,
        frame_bound: small_bound,
        authority_tier: IpcCallerAuthorityTier::ControlPrincipal,
        requires_idempotency_key: false,
    };
    let mismatched_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            correlation_id: Some([0xEE_u8; CORRELATION_ID_BYTE_LENGTH]),
            ..Default::default()
        });

    // Act & Assert: try_new refusals
    assert_eq!(
        IpcFrameEnvelopeProduct::try_new(build_ipc_frame_envelope_constructor_params(
            IpcFrameEnvelopeConstructorParamsOverrides {
                form_descriptor: Some(mut_form),
                view: Some(build_ipc_frame_envelope_view(
                    IpcFrameEnvelopeViewOverrides {
                        direction: Some(IpcFrameDirection::Outbound),
                        ..Default::default()
                    }
                )),
            },
        )),
        Err(IpcDeclarationError::FrameDirectionMismatch {
            expected: IpcFrameDirection::Inbound,
            actual: IpcFrameDirection::Outbound,
        })
    );
    assert_eq!(
        IpcFrameEnvelopeProduct::try_new(build_ipc_frame_envelope_constructor_params(
            IpcFrameEnvelopeConstructorParamsOverrides {
                form_descriptor: Some(mut_form),
                view: Some(build_ipc_frame_envelope_view(
                    IpcFrameEnvelopeViewOverrides {
                        operation: Some(IpcOperationIdentifier::IdentityCreate),
                        ..Default::default()
                    }
                )),
            },
        )),
        Err(IpcDeclarationError::OperationExceedsAuthorityTier {
            operation: IpcOperationIdentifier::IdentityCreate,
            required_tier: IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
            actual_tier: IpcCallerAuthorityTier::ControlPrincipal,
        })
    );
    assert_eq!(
        IpcFrameEnvelopeProduct::try_new(build_ipc_frame_envelope_constructor_params(
            IpcFrameEnvelopeConstructorParamsOverrides {
                form_descriptor: Some(mut_form),
                view: Some(build_ipc_frame_envelope_view(
                    IpcFrameEnvelopeViewOverrides {
                        correlation_id: Some([0_u8; CORRELATION_ID_BYTE_LENGTH]),
                        idempotency_key: Some(Some(mismatched_key)),
                        ..Default::default()
                    }
                )),
            },
        )),
        Err(IpcDeclarationError::ZeroCorrelationId)
    );
    assert_eq!(
        IpcFrameEnvelopeProduct::try_new(build_ipc_frame_envelope_constructor_params(
            IpcFrameEnvelopeConstructorParamsOverrides {
                form_descriptor: Some(mut_form),
                view: Some(build_ipc_frame_envelope_view(
                    IpcFrameEnvelopeViewOverrides {
                        operation: Some(IpcOperationIdentifier::StatusHealth),
                        idempotency_key: Some(None),
                        ..Default::default()
                    }
                )),
            },
        )),
        Err(IpcDeclarationError::IdempotencyKeyPolicyMismatch {
            operation: IpcOperationIdentifier::StatusHealth,
            form_requires_key: true,
        })
    );
    assert_eq!(
        IpcFrameEnvelopeProduct::try_new(build_ipc_frame_envelope_constructor_params(
            IpcFrameEnvelopeConstructorParamsOverrides {
                form_descriptor: Some(mut_form),
                view: Some(build_ipc_frame_envelope_view(
                    IpcFrameEnvelopeViewOverrides {
                        idempotency_key: Some(None),
                        ..Default::default()
                    }
                )),
            },
        )),
        Err(
            IpcDeclarationError::MissingIdempotencyKeyForMutatingOperation {
                operation: IpcOperationIdentifier::JobRepair,
            }
        )
    );
    assert_eq!(
        IpcFrameEnvelopeProduct::try_new(build_ipc_frame_envelope_constructor_params(
            IpcFrameEnvelopeConstructorParamsOverrides {
                form_descriptor: Some(ro_form),
                view: Some(build_ipc_frame_envelope_view(
                    IpcFrameEnvelopeViewOverrides {
                        operation: Some(IpcOperationIdentifier::StatusHealth),
                        idempotency_key: Some(Some(mismatched_key)),
                        ..Default::default()
                    }
                )),
            },
        )),
        Err(
            IpcDeclarationError::UnexpectedIdempotencyKeyForReadOnlyOperation {
                operation: IpcOperationIdentifier::StatusHealth,
            }
        )
    );
    assert_eq!(
        IpcFrameEnvelopeProduct::try_new(build_ipc_frame_envelope_constructor_params(
            IpcFrameEnvelopeConstructorParamsOverrides {
                form_descriptor: Some(mut_form),
                view: Some(build_ipc_frame_envelope_view(
                    IpcFrameEnvelopeViewOverrides {
                        idempotency_key: Some(Some(mismatched_key)),
                        ..Default::default()
                    }
                )),
            },
        )),
        Err(IpcDeclarationError::IdempotencyKeyCorrelationMismatch)
    );
    assert_eq!(
        IpcFrameEnvelopeProduct::try_new(build_ipc_frame_envelope_constructor_params(
            IpcFrameEnvelopeConstructorParamsOverrides {
                form_descriptor: Some(mut_form),
                view: Some(build_ipc_frame_envelope_view(
                    IpcFrameEnvelopeViewOverrides {
                        payload_body: Some(vec![0xAA_u8; 111]),
                        ..Default::default()
                    }
                )),
            },
        )),
        Err(IpcDeclarationError::FrameSizeExceedsPreParseBound {
            direction: IpcFrameDirection::Inbound,
            actual_bytes: 257,
            max_bound_bytes: MIN_PRE_PARSE_FRAME_BYTES,
        })
    );

    // Act & Assert: valid encode, decode_receipt, decode_raw_bytes pre-parse priority, fingerprint
    let expected_view = build_ipc_frame_envelope_view(IpcFrameEnvelopeViewOverrides {
        payload_body: Some(vec![0x55_u8; 110]),
        ..Default::default()
    });
    let envelope = build_ipc_frame_envelope_product(IpcFrameEnvelopeConstructorParamsOverrides {
        form_descriptor: Some(mut_form),
        view: Some(expected_view.clone()),
    });
    assert_eq!(
        envelope.encoded_byte_length(),
        IPC_FRAME_ENVELOPE_MAX_HEADER_BYTES + 110
    );
    assert_eq!(
        envelope.decode_receipt(build_ipc_frame_envelope_receipt_params(
            IpcFrameEnvelopeReceiptParamsOverrides {
                accepted_form: Some(ro_form),
            },
        )),
        Err(IpcDeclarationError::ReceiptFormMismatch {
            domain: IpcDeclarationDomain::FrameEnvelopeForm,
        })
    );
    assert_eq!(
        envelope.decode_receipt(build_ipc_frame_envelope_receipt_params(
            IpcFrameEnvelopeReceiptParamsOverrides {
                accepted_form: Some(mut_form),
            },
        )),
        Ok(expected_view)
    );

    // Pre-parse size bound fires BEFORE inspecting leading bad version byte 0xFF
    let oversized_bad_ver = vec![0xFF_u8; 257];
    assert_eq!(
        IpcFrameEnvelopeProduct::decode_raw_bytes(build_raw_ipc_frame_envelope_decode_params(
            &oversized_bad_ver,
            RawIpcFrameEnvelopeDecodeParamsOverrides {
                accepted_form: Some(mut_form),
            },
        )),
        Err(IpcDeclarationError::FrameSizeExceedsPreParseBound {
            direction: IpcFrameDirection::Inbound,
            actual_bytes: 257,
            max_bound_bytes: MIN_PRE_PARSE_FRAME_BYTES,
        })
    );
    assert_eq!(
        IpcFrameEnvelopeProduct::decode_raw_bytes(build_raw_ipc_frame_envelope_decode_params(
            &[9_u8; 41],
            RawIpcFrameEnvelopeDecodeParamsOverrides {
                accepted_form: Some(mut_form),
            },
        )),
        Err(IpcDeclarationError::UnsupportedEncodingVersion { version_tag: 9 })
    );

    let fp1 = envelope
        .input_fingerprint(build_ipc_frame_fingerprint_params(Default::default()))
        .expect("frame input_fingerprint succeeds");
    let fp2 = envelope
        .input_fingerprint(build_ipc_frame_fingerprint_params(Default::default()))
        .expect("frame input_fingerprint is deterministic");
    assert_eq!(fp1, fp2);
    assert_eq!(
        envelope.input_fingerprint(build_ipc_frame_fingerprint_params(
            IpcFrameFingerprintParamsOverrides {
                digest_key: Some(&[]),
                ..Default::default()
            },
        )),
        Err(IpcDeclarationError::IdempotencyPrimitive(
            IdempotencyPrimitiveError::EmptyFingerprintDigestKey,
        ))
    );
    assert_eq!(
        MAX_IPC_PAYLOAD_BODY_BYTES + IPC_FRAME_ENVELOPE_MAX_HEADER_BYTES,
        usize::try_from(MAX_PRE_PARSE_FRAME_BYTES).expect("1 MiB fits usize")
    );
} // frame_envelope_product_enforces_pre_parse_bounds_idempotency_and_fingerprint
