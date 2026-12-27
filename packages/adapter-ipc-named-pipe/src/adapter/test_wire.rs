//! Unit tests for `NamedPipeWireFrame`, `encode_named_pipe_wire_frame`, `decode_untrusted_named_pipe_wire_frame`, persisted malformed-wire-frame regressions, and seeded generation.

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::CORRELATION_ID_BYTE_LENGTH;
use ipc_port::declaration::{
    IPC_FRAME_ENVELOPE_IDEMPOTENCY_KEY_BYTES, IpcCallerAuthorityTier, IpcFrameBoundFormDescriptor,
    IpcFrameDirection, IpcOperationIdentifier, MAX_IPC_PAYLOAD_BODY_BYTES,
    MIN_PRE_PARSE_FRAME_BYTES,
};
use ipc_port::error::IpcPreEffectDisposition;

use crate::error::NamedPipeErrorKind;

use super::{
    DecodeNamedPipeWireFrameDeps, DecodeNamedPipeWireFrameFn, DecodeNamedPipeWireFrameParams,
    EncodeNamedPipeWireFrameDeps, EncodeNamedPipeWireFrameFn, EncodeNamedPipeWireFrameParams,
    NAMED_PIPE_WIRE_FRAME_FIELD_COUNT, NAMED_PIPE_WIRE_FRAME_MAGIC_PREFIX, NamedPipeWireFrame,
    NamedPipeWireFrameConstructorParamsOverrides, build_decode_named_pipe_wire_frame_deps,
    build_decode_named_pipe_wire_frame_params, build_encode_named_pipe_wire_frame_deps,
    build_encode_named_pipe_wire_frame_params, build_named_pipe_wire_frame,
    build_named_pipe_wire_frame_constructor_params, decode_untrusted_named_pipe_wire_frame,
    default_wire_frame_bound, encode_named_pipe_wire_frame,
    generate_malformed_named_pipe_wire_frame_bytes, persisted_malformed_wire_frame_fixtures,
};

/// Covers: XA-01@v2, XA-09@v2, BRANCH-WIRE-FRAME-TRY-NEW-VALID, BRANCH-WIRE-FRAME-TRY-NEW-INVALID
/// Contract: NamedPipeWireFrame::try_new accepts valid read-only and mutating frames and refuses zero correlation, oversized payload, invalid idempotency key presence/width, and authority tier violations.
/// Arrange: valid read-only and mutating params plus invalid variants for each invariant.
/// Act: call NamedPipeWireFrame::try_new on each parameter set.
/// Assert: valid inputs return Ok preserving all accessors and every invalid input returns Err with FrameEncodingOrBoundaryViolation and ValueRefusal.
#[test]
fn wire_frame_try_new_valid_and_invalid_invariants() {
    // Arrange
    assert_eq!(NAMED_PIPE_WIRE_FRAME_FIELD_COUNT, 6);

    // Act
    let read_only =
        build_named_pipe_wire_frame(NamedPipeWireFrameConstructorParamsOverrides::default());
    assert_eq!(read_only.direction(), IpcFrameDirection::Inbound);
    assert_eq!(
        read_only.authority_tier(),
        IpcCallerAuthorityTier::AnyLocalCaller
    );
    assert_eq!(
        read_only.operation(),
        IpcOperationIdentifier::PackageResolve
    );
    assert_eq!(
        read_only.correlation_id(),
        &[0x2A_u8; CORRELATION_ID_BYTE_LENGTH]
    );
    assert_eq!(read_only.idempotency_key_bytes(), None);
    assert_eq!(read_only.payload_body(), b"pkg-resolve");

    let mutating = build_named_pipe_wire_frame(NamedPipeWireFrameConstructorParamsOverrides {
        authority_tier: Some(IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence),
        operation: Some(IpcOperationIdentifier::IdentityCreate),
        idempotency_key_bytes: Some(Some(vec![
            0x11_u8;
            IPC_FRAME_ENVELOPE_IDEMPOTENCY_KEY_BYTES
        ])),
        payload_body: Some(b"create-id".to_vec()),
        ..Default::default()
    });
    assert_eq!(
        mutating.idempotency_key_bytes().map(<[u8]>::len),
        Some(IPC_FRAME_ENVELOPE_IDEMPOTENCY_KEY_BYTES)
    );

    let invalid_cases = [
        NamedPipeWireFrameConstructorParamsOverrides {
            correlation_id: Some([0_u8; CORRELATION_ID_BYTE_LENGTH]),
            ..Default::default()
        },
        NamedPipeWireFrameConstructorParamsOverrides {
            payload_body: Some(vec![0_u8; MAX_IPC_PAYLOAD_BODY_BYTES + 1]),
            ..Default::default()
        },
        NamedPipeWireFrameConstructorParamsOverrides {
            authority_tier: Some(IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence),
            operation: Some(IpcOperationIdentifier::IdentityCreate),
            idempotency_key_bytes: Some(None),
            ..Default::default()
        },
        NamedPipeWireFrameConstructorParamsOverrides {
            authority_tier: Some(IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence),
            operation: Some(IpcOperationIdentifier::IdentityCreate),
            idempotency_key_bytes: Some(Some(vec![0x11_u8; 10])),
            ..Default::default()
        },
        NamedPipeWireFrameConstructorParamsOverrides {
            authority_tier: Some(IpcCallerAuthorityTier::AnyLocalCaller),
            operation: Some(IpcOperationIdentifier::PackageResolve),
            idempotency_key_bytes: Some(Some(vec![
                0x11_u8;
                IPC_FRAME_ENVELOPE_IDEMPOTENCY_KEY_BYTES
            ])),
            ..Default::default()
        },
        NamedPipeWireFrameConstructorParamsOverrides {
            authority_tier: Some(IpcCallerAuthorityTier::ControlPrincipal),
            operation: Some(IpcOperationIdentifier::StatusHealth),
            idempotency_key_bytes: Some(Some(vec![
                0x11_u8;
                IPC_FRAME_ENVELOPE_IDEMPOTENCY_KEY_BYTES
            ])),
            ..Default::default()
        },
        NamedPipeWireFrameConstructorParamsOverrides {
            authority_tier: Some(IpcCallerAuthorityTier::AnyLocalCaller),
            operation: Some(IpcOperationIdentifier::IdentityCreate),
            idempotency_key_bytes: Some(Some(vec![
                0x11_u8;
                IPC_FRAME_ENVELOPE_IDEMPOTENCY_KEY_BYTES
            ])),
            ..Default::default()
        },
    ];

    // Assert
    for invalid in invalid_cases {
        let params = build_named_pipe_wire_frame_constructor_params(invalid);
        let err = NamedPipeWireFrame::try_new(params).expect_err("invalid wire frame must fail");
        assert_eq!(
            err.kind(),
            NamedPipeErrorKind::FrameEncodingOrBoundaryViolation
        );
        assert_eq!(
            err.pre_effect_disposition(),
            IpcPreEffectDisposition::ValueRefusal
        );
    }
}

/// Covers: XA-01@v2, XA-09@v2, BRANCH-WIRE-ENCODE-SUCCESS, BRANCH-WIRE-ENCODE-BOUND-OR-CODEC-REFUSAL, BRANCH-WIRE-DECODE-SUCCESS, BRANCH-WIRE-DECODE-PRE-PARSE-HEADER-OR-BOUND-REFUSAL, BRANCH-WIRE-DECODE-CODEC-OR-SEMANTIC-REFUSAL
/// Contract: encode_named_pipe_wire_frame and decode_untrusted_named_pipe_wire_frame satisfy their four-slot fn pointers, round-trip valid frames, and refuse invalid bounds, headers, and direction mismatches.
/// Arrange: valid read-only frame, valid and invalid frame bounds, and oversized payload frame.
/// Act: encode and decode valid frames, attempt encoding with invalid/tight bounds, and decode with mismatched direction.
/// Assert: valid round-trip equals original with CTNP magic and exact 8 + body_len bytes; bound and direction violations return ValueRefusal FrameEncodingOrBoundaryViolation.
#[test]
fn wire_frame_encode_decode_round_trip_and_bound_refusals() {
    // Arrange
    let encode_fn: EncodeNamedPipeWireFrameFn = encode_named_pipe_wire_frame;
    let decode_fn: DecodeNamedPipeWireFrameFn = decode_untrusted_named_pipe_wire_frame;
    let enc_deps = build_encode_named_pipe_wire_frame_deps();
    let enc_params = build_encode_named_pipe_wire_frame_params(Default::default());
    let dec_deps = build_decode_named_pipe_wire_frame_deps();
    let dec_params = build_decode_named_pipe_wire_frame_params(Default::default());
    let frame = build_named_pipe_wire_frame(Default::default());

    // Act
    let wire = encode_fn(&enc_deps, enc_params, &frame).expect("valid frame encodes");
    let decoded = decode_fn(&dec_deps, dec_params, &wire).expect("valid wire frame decodes");

    // Assert
    assert_eq!(
        wire.get(..4),
        Some(NAMED_PIPE_WIRE_FRAME_MAGIC_PREFIX.as_slice())
    );
    let declared_len = u32::from_be_bytes([wire[4], wire[5], wire[6], wire[7]]);
    assert_eq!(
        wire.len(),
        8 + usize::try_from(declared_len).expect("u32 fits usize")
    );
    assert_eq!(decoded, frame);

    let invalid_bound = IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
        max_inbound_frame_bytes: 10,
        max_outbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES,
        max_inbound_queue_depth: 16,
    };
    let bad_bound_err = encode_fn(
        &EncodeNamedPipeWireFrameDeps {},
        EncodeNamedPipeWireFrameParams {
            frame_bound: invalid_bound,
        },
        &frame,
    )
    .expect_err("invalid frame_bound must fail encode");
    assert_eq!(
        bad_bound_err.kind(),
        NamedPipeErrorKind::FrameEncodingOrBoundaryViolation
    );

    let oversized_frame =
        build_named_pipe_wire_frame(NamedPipeWireFrameConstructorParamsOverrides {
            payload_body: Some(vec![
                0xAB_u8;
                usize::try_from(MIN_PRE_PARSE_FRAME_BYTES)
                    .expect("u32 fits usize")
            ]),
            ..Default::default()
        });
    let too_large_err = encode_fn(&enc_deps, enc_params, &oversized_frame)
        .expect_err("encoded frame exceeding pre-parse bound must fail");
    assert_eq!(
        too_large_err.kind(),
        NamedPipeErrorKind::FrameEncodingOrBoundaryViolation
    );

    let wrong_dir_err = decode_fn(
        &DecodeNamedPipeWireFrameDeps {},
        DecodeNamedPipeWireFrameParams {
            direction: IpcFrameDirection::Outbound,
            frame_bound: default_wire_frame_bound(),
        },
        &wire,
    )
    .expect_err("direction mismatch must fail decode");
    assert_eq!(
        wrong_dir_err.kind(),
        NamedPipeErrorKind::FrameEncodingOrBoundaryViolation
    );
}

/// Covers: XA-01@v2, XA-09@v2, BRANCH-WIRE-DECODE-PRE-PARSE-HEADER-OR-BOUND-REFUSAL, BRANCH-WIRE-DECODE-CODEC-OR-SEMANTIC-REFUSAL
/// Contract: every persisted malformed wire-frame regression fixture and seeded shrinking proptest sample is refused fail-closed without panics.
/// Arrange: persisted_malformed_wire_frame_fixtures and 48 deterministic samples from generate_malformed_named_pipe_wire_frame_bytes.
/// Act: pass every raw byte slice into decode_untrusted_named_pipe_wire_frame.
/// Assert: every fixture and generated sample returns Err(NamedPipeIpcError) with FrameEncodingOrBoundaryViolation and ValueRefusal.
#[test]
fn wire_frame_persisted_and_seeded_malformed_regressions_refused() {
    // Arrange
    let deps = DecodeNamedPipeWireFrameDeps {};
    let params = DecodeNamedPipeWireFrameParams {
        direction: IpcFrameDirection::Inbound,
        frame_bound: default_wire_frame_bound(),
    };
    let fixtures = persisted_malformed_wire_frame_fixtures();
    let generated = generate_malformed_named_pipe_wire_frame_bytes(0x919E_5EED_0001_u64, 48);

    // Act / Assert
    assert!(!fixtures.is_empty());
    for fixture in fixtures {
        let err = decode_untrusted_named_pipe_wire_frame(&deps, params, &fixture.raw_bytes)
            .expect_err("persisted malformed wire frame must fail");
        assert_eq!(
            err.kind(),
            NamedPipeErrorKind::FrameEncodingOrBoundaryViolation
        );
        assert_eq!(
            err.pre_effect_disposition(),
            IpcPreEffectDisposition::ValueRefusal
        );
    }

    assert_eq!(generated.len(), 48);
    for sample in generated {
        let err = decode_untrusted_named_pipe_wire_frame(&deps, params, &sample.raw_bytes)
            .expect_err("generated malformed wire frame must fail");
        assert_eq!(
            err.kind(),
            NamedPipeErrorKind::FrameEncodingOrBoundaryViolation
        );
        assert_eq!(
            err.pre_effect_disposition(),
            IpcPreEffectDisposition::ValueRefusal
        );
    }
}
