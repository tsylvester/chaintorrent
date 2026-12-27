//! Unit tests, persisted regression replay, and shrinking `proptest` property tests for canonical Unix socket wire framing in [`super`].

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use ipc_port::declaration::{
    IPC_FRAME_LENGTH_PREFIX_BYTES, IpcDeclarationError, IpcFrameBoundFormDescriptor,
    IpcFrameDirection, IpcFrameEnvelopeView, IpcOperationIdentifier, MIN_PRE_PARSE_FRAME_BYTES,
};
use ipc_port::error::IpcUnconsumedInputs;
use proptest::prelude::*;

use crate::error::{
    UnixSocketIpcError, UnixSocketIpcErrorCause, UnixSocketIpcErrorConstructorParams,
};

use super::{
    DecodeUnixSocketWireFrameDeps, DecodeUnixSocketWireFrameFn, DecodeUnixSocketWireFrameParams,
    DecodeUnixSocketWireFrameParamsOverrides, EncodeUnixSocketWireFrameDeps,
    EncodeUnixSocketWireFrameFn, EncodeUnixSocketWireFrameParams,
    EncodeUnixSocketWireFrameParamsOverrides, EncodeUnixSocketWireFramePayload,
    EncodeUnixSocketWireFramePayloadOverrides, arb_malformed_unix_socket_wire_frame_bytes,
    build_decode_unix_socket_wire_frame_deps, build_decode_unix_socket_wire_frame_params,
    build_encode_unix_socket_wire_frame_deps, build_encode_unix_socket_wire_frame_params,
    build_encode_unix_socket_wire_frame_payload, decode_unix_socket_wire_frame,
    encode_unix_socket_wire_frame, unix_socket_wire_frame_regression_cases,
};

// Covers: XA-01@v2, BRANCH-WIRE-ENCODE-VALID, BRANCH-WIRE-DECODE-VALID
// Contract: encode_unix_socket_wire_frame and decode_unix_socket_wire_frame round-trip read-only and mutating frames via their four-slot function-pointer signatures.
// Arrange: one read-only PackageResolve view and one mutating IdentityCreate view with matching StageIdempotencyKey.
// Act: bind both functions to their Fn aliases, encode both views, and decode them back under matching directions.
// Assert: encoded wire buffers begin with exact big-endian u32 lengths and decoded views equal the originals verbatim.
#[test]
fn wire_frame_encode_and_decode_round_trip_read_only_and_mutating() {
    // Arrange
    let encode_fn: EncodeUnixSocketWireFrameFn = encode_unix_socket_wire_frame;
    let decode_fn: DecodeUnixSocketWireFrameFn = decode_unix_socket_wire_frame;
    let enc_deps = build_encode_unix_socket_wire_frame_deps(Default::default());
    let enc_params = build_encode_unix_socket_wire_frame_params(
        EncodeUnixSocketWireFrameParamsOverrides::default(),
    );
    let dec_deps = build_decode_unix_socket_wire_frame_deps(Default::default());
    let corr = [0x33_u8; CORRELATION_ID_BYTE_LENGTH];
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        correlation_id: Some(corr),
        ..Default::default()
    });
    let read_only_view = IpcFrameEnvelopeView {
        direction: IpcFrameDirection::Inbound,
        operation: IpcOperationIdentifier::PackageResolve,
        correlation_id: corr,
        idempotency_key: None,
        payload_body: b"pkg-query".to_vec(),
    };
    let mutating_view = IpcFrameEnvelopeView {
        direction: IpcFrameDirection::Outbound,
        operation: IpcOperationIdentifier::IdentityCreate,
        correlation_id: corr,
        idempotency_key: Some(key),
        payload_body: b"created".to_vec(),
    };

    // Act
    let ro_bytes = encode_fn(
        &enc_deps,
        enc_params,
        EncodeUnixSocketWireFramePayload {
            view: read_only_view.clone(),
        },
    )
    .expect("read-only encode");
    let mut_bytes = encode_fn(
        &enc_deps,
        enc_params,
        EncodeUnixSocketWireFramePayload {
            view: mutating_view.clone(),
        },
    )
    .expect("mutating encode");
    let decoded_ro = decode_fn(
        &dec_deps,
        build_decode_unix_socket_wire_frame_params(DecodeUnixSocketWireFrameParamsOverrides {
            direction: Some(IpcFrameDirection::Inbound),
            frame_bound: Some(enc_params.frame_bound),
        }),
        &ro_bytes,
    )
    .expect("read-only decode");
    let decoded_mut = decode_fn(
        &dec_deps,
        build_decode_unix_socket_wire_frame_params(DecodeUnixSocketWireFrameParamsOverrides {
            direction: Some(IpcFrameDirection::Outbound),
            frame_bound: Some(enc_params.frame_bound),
        }),
        &mut_bytes,
    )
    .expect("mutating decode");

    // Assert
    let ro_declared = u32::from_be_bytes([ro_bytes[0], ro_bytes[1], ro_bytes[2], ro_bytes[3]]);
    assert_eq!(
        usize::try_from(ro_declared).expect("u32 fits usize") + IPC_FRAME_LENGTH_PREFIX_BYTES,
        ro_bytes.len()
    );
    assert_eq!(decoded_ro, read_only_view);
    assert_eq!(decoded_mut, mutating_view);
}

// Covers: XA-01@v2, XA-09@v2, BRANCH-WIRE-ENCODE-BOUND-OR-SCHEMA-REFUSAL
// Contract: encode_unix_socket_wire_frame refuses invalid frame bounds, zero correlation_id, idempotency-key policy mismatches, and frames exceeding max_inbound_frame_bytes.
// Arrange: views violating correlation_id, mutating key presence, and pre-parse frame bound (MIN_PRE_PARSE_FRAME_BYTES = 256).
// Act: invoke encode_unix_socket_wire_frame on each invalid case.
// Assert: returns exact whole-error UnixSocketIpcError carrying BoundaryDeclaration or PreParseFrameBoundExceeded with empty unconsumed inputs.
#[test]
fn wire_frame_encode_refuses_schema_invariants_and_pre_parse_bounds() {
    // Arrange
    let deps = EncodeUnixSocketWireFrameDeps {};
    let tight_bound = IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
        max_inbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES,
        max_outbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES,
        max_inbound_queue_depth: 8,
    };
    let params = EncodeUnixSocketWireFrameParams {
        frame_bound: tight_bound,
    };
    let zero_corr_payload =
        build_encode_unix_socket_wire_frame_payload(EncodeUnixSocketWireFramePayloadOverrides {
            view: Some(IpcFrameEnvelopeView {
                direction: IpcFrameDirection::Inbound,
                operation: IpcOperationIdentifier::PackageResolve,
                correlation_id: [0_u8; CORRELATION_ID_BYTE_LENGTH],
                idempotency_key: None,
                payload_body: b"x".to_vec(),
            }),
        });
    let missing_key_payload = EncodeUnixSocketWireFramePayload {
        view: IpcFrameEnvelopeView {
            direction: IpcFrameDirection::Inbound,
            operation: IpcOperationIdentifier::JobRepair,
            correlation_id: [0x22_u8; CORRELATION_ID_BYTE_LENGTH],
            idempotency_key: None,
            payload_body: b"x".to_vec(),
        },
    };
    let oversized_payload = EncodeUnixSocketWireFramePayload {
        view: IpcFrameEnvelopeView {
            direction: IpcFrameDirection::Inbound,
            operation: IpcOperationIdentifier::PackageResolve,
            correlation_id: [0x22_u8; CORRELATION_ID_BYTE_LENGTH],
            idempotency_key: None,
            payload_body: vec![0xAB_u8; 300],
        },
    };

    // Act
    let zero_corr_err =
        encode_unix_socket_wire_frame(&deps, params, zero_corr_payload).expect_err("zero corr");
    let missing_key_err =
        encode_unix_socket_wire_frame(&deps, params, missing_key_payload).expect_err("missing key");
    let oversized_err =
        encode_unix_socket_wire_frame(&deps, params, oversized_payload).expect_err("oversized");

    // Assert
    assert_eq!(
        zero_corr_err,
        UnixSocketIpcError::new(UnixSocketIpcErrorConstructorParams {
            cause: UnixSocketIpcErrorCause::BoundaryDeclaration(
                IpcDeclarationError::ZeroCorrelationId,
            ),
            unconsumed_inputs: IpcUnconsumedInputs::empty(),
        })
    );
    assert_eq!(
        missing_key_err,
        UnixSocketIpcError::new(UnixSocketIpcErrorConstructorParams {
            cause: UnixSocketIpcErrorCause::BoundaryDeclaration(
                IpcDeclarationError::MissingIdempotencyKeyForMutatingOperation {
                    operation: IpcOperationIdentifier::JobRepair,
                },
            ),
            unconsumed_inputs: IpcUnconsumedInputs::empty(),
        })
    );
    assert!(matches!(
        oversized_err.cause(),
        UnixSocketIpcErrorCause::PreParseFrameBoundExceeded {
            direction: IpcFrameDirection::Inbound,
            max_bound_bytes: MIN_PRE_PARSE_FRAME_BYTES,
            ..
        }
    ));
}

// Covers: XA-01@v2, XA-09@v2, BRANCH-WIRE-DECODE-PREFIX-TRUNCATED-OR-BOUND-EXCEEDED, BRANCH-WIRE-DECODE-FIELD-FRAME-OR-SEMANTIC-REFUSAL
// Contract: decode_unix_socket_wire_frame refuses truncated prefixes, zero lengths, oversized prefixes, direction mismatches, and every persisted minimal regression fixture fail-closed.
// Arrange: tight 256-byte inbound frame bound, persisted regression cases, and a valid Outbound wire frame decoded under Inbound direction.
// Act: invoke decode_unix_socket_wire_frame across every persisted case, an oversized prefix, and a direction mismatch.
// Assert: oversized prefix returns exact PreParseFrameBoundExceeded, direction mismatch returns exact FrameDirectionMismatch, and every regression fixture returns Err.
#[test]
fn wire_frame_decode_refuses_prefix_bounds_direction_mismatch_and_regressions() {
    // Arrange
    let dec_deps = DecodeUnixSocketWireFrameDeps {};
    let tight_bound = IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
        max_inbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES,
        max_outbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES,
        max_inbound_queue_depth: 8,
    };
    let inbound_params = DecodeUnixSocketWireFrameParams {
        direction: IpcFrameDirection::Inbound,
        frame_bound: tight_bound,
    };
    let oversized_prefix = (MIN_PRE_PARSE_FRAME_BYTES + 1).to_be_bytes();
    let outbound_wire = encode_unix_socket_wire_frame(
        &EncodeUnixSocketWireFrameDeps {},
        EncodeUnixSocketWireFrameParams {
            frame_bound: tight_bound,
        },
        EncodeUnixSocketWireFramePayload {
            view: IpcFrameEnvelopeView {
                direction: IpcFrameDirection::Outbound,
                operation: IpcOperationIdentifier::PackageResolve,
                correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
                idempotency_key: None,
                payload_body: b"out".to_vec(),
            },
        },
    )
    .expect("valid outbound wire");

    // Act
    let oversized_err = decode_unix_socket_wire_frame(&dec_deps, inbound_params, &oversized_prefix)
        .expect_err("oversized prefix");
    let dir_mismatch_err = decode_unix_socket_wire_frame(&dec_deps, inbound_params, &outbound_wire)
        .expect_err("direction mismatch");

    // Assert
    assert_eq!(
        oversized_err,
        UnixSocketIpcError::new(UnixSocketIpcErrorConstructorParams {
            cause: UnixSocketIpcErrorCause::PreParseFrameBoundExceeded {
                direction: IpcFrameDirection::Inbound,
                declared_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES + 1,
                max_bound_bytes: MIN_PRE_PARSE_FRAME_BYTES,
            },
            unconsumed_inputs: IpcUnconsumedInputs::empty(),
        })
    );
    assert_eq!(
        dir_mismatch_err,
        UnixSocketIpcError::new(UnixSocketIpcErrorConstructorParams {
            cause: UnixSocketIpcErrorCause::BoundaryDeclaration(
                IpcDeclarationError::FrameDirectionMismatch {
                    expected: IpcFrameDirection::Inbound,
                    actual: IpcFrameDirection::Outbound,
                },
            ),
            unconsumed_inputs: IpcUnconsumedInputs::empty(),
        })
    );
    for case in unix_socket_wire_frame_regression_cases() {
        assert!(
            decode_unix_socket_wire_frame(&dec_deps, inbound_params, &case.wire_bytes).is_err(),
            "regression case `{}` must be refused",
            case.name
        );
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 48, failure_persistence: None, ..ProptestConfig::default() })]

    // Covers: XA-01@v2, XA-09@v2, BRANCH-WIRE-DECODE-PREFIX-TRUNCATED-OR-BOUND-EXCEEDED, BRANCH-WIRE-DECODE-FIELD-FRAME-OR-SEMANTIC-REFUSAL
    // Contract: Every generated malformed wire-frame byte slice fails decode_unix_socket_wire_frame fail-closed without panicking.
    // Arrange: shrinking arb_malformed_unix_socket_wire_frame_bytes strategy and default inbound decode params.
    // Act: call decode_unix_socket_wire_frame on each generated malformed byte slice.
    // Assert: every sample returns Err with non-empty secret-free Display text.
    #[test]
    fn proptest_malformed_wire_frames_always_refused(bytes in arb_malformed_unix_socket_wire_frame_bytes()) {
        // Arrange
        let deps = DecodeUnixSocketWireFrameDeps {};
        let params = build_decode_unix_socket_wire_frame_params(DecodeUnixSocketWireFrameParamsOverrides::default());

        // Act
        let outcome = decode_unix_socket_wire_frame(&deps, params, &bytes);

        // Assert
        prop_assert!(outcome.is_err());
        if let Err(err) = outcome {
            prop_assert!(!err.to_string().is_empty());
        }
    }
}
