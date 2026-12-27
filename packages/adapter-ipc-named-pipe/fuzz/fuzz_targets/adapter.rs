//! Coverage-guided `libfuzzer-sys` fuzz target exercising `adapter_ipc_named_pipe::adapter::decode_untrusted_named_pipe_wire_frame`, seeded from `persisted_malformed_wire_frame_fixtures` and `generate_malformed_named_pipe_wire_frame_bytes`.
//!
//! Configuration: `-max_len=16640 -max_total_time=60 -runs=100000` (bounded per-input length above `default_wire_frame_bound()` to exercise pre-parse frame-size ceilings, canonical `FieldFrameCodec` decoding, and semantic wire-frame validation; reduced failing cases are persisted as unit-test regression fixtures in `src/adapter/mock_generators.rs`).

#![no_main]

use std::error::Error;
use std::sync::Once;

use adapter_ipc_named_pipe::adapter::{
    DecodeNamedPipeWireFrameDeps, DecodeNamedPipeWireFrameParams, EncodeNamedPipeWireFrameDeps,
    EncodeNamedPipeWireFrameParams, NAMED_PIPE_WIRE_FRAME_MAGIC_PREFIX,
    decode_untrusted_named_pipe_wire_frame, default_wire_frame_bound, encode_named_pipe_wire_frame,
    generate_malformed_named_pipe_wire_frame_bytes, persisted_malformed_wire_frame_fixtures,
};
use adapter_ipc_named_pipe::error::{NamedPipeErrorKind, NamedPipeIpcErrorCause};
use ipc_port::declaration::{
    IpcDeclarationError, IpcFrameDirection, IpcIdentifier, MAX_IPC_PAYLOAD_BODY_BYTES,
};
use ipc_port::error::IpcPreEffectDisposition;
use libfuzzer_sys::fuzz_target;

const MAX_FUZZ_INPUT_BYTES: usize = 16_640;
const SEED_MALFORMED_CORPUS: u64 = 0x919E_ADAF_0001;

static SEED_CORPUS_REPLAY: Once = Once::new();

fn replay_seeded_corpora_once() {
    SEED_CORPUS_REPLAY.call_once(|| {
        let decode_deps = DecodeNamedPipeWireFrameDeps {};
        let decode_params = DecodeNamedPipeWireFrameParams {
            direction: IpcFrameDirection::Inbound,
            frame_bound: default_wire_frame_bound(),
        };

        for fixture in persisted_malformed_wire_frame_fixtures() {
            let refused = decode_untrusted_named_pipe_wire_frame(
                &decode_deps,
                decode_params,
                &fixture.raw_bytes,
            );
            assert!(
                refused.is_err(),
                "persisted malformed wire frame fixture `{}` must be refused",
                fixture.label,
            );
        }

        for sample in generate_malformed_named_pipe_wire_frame_bytes(SEED_MALFORMED_CORPUS, 32) {
            let refused = decode_untrusted_named_pipe_wire_frame(
                &decode_deps,
                decode_params,
                &sample.raw_bytes,
            );
            assert!(
                refused.is_err(),
                "generated malformed wire frame sample `{}` must be refused",
                sample.label,
            );
        }
    });
}

fn exercise_wire_frame_decode(direction: IpcFrameDirection, raw: &[u8]) {
    let frame_bound = default_wire_frame_bound();
    let decode_deps = DecodeNamedPipeWireFrameDeps {};
    let decode_params = DecodeNamedPipeWireFrameParams {
        direction,
        frame_bound,
    };

    match decode_untrusted_named_pipe_wire_frame(&decode_deps, decode_params, raw) {
        Ok(frame) => {
            assert!(raw.starts_with(&NAMED_PIPE_WIRE_FRAME_MAGIC_PREFIX));
            assert_eq!(frame.direction(), direction);
            assert!(frame.payload_body().len() <= MAX_IPC_PAYLOAD_BODY_BYTES);
            assert!(frame.correlation_id().iter().any(|byte| *byte != 0_u8));

            let reencoded = encode_named_pipe_wire_frame(
                &EncodeNamedPipeWireFrameDeps {},
                EncodeNamedPipeWireFrameParams { frame_bound },
                &frame,
            )
            .expect("decoded canonical NamedPipeWireFrame re-encodes within the same bound");
            assert_eq!(reencoded, raw);
        }
        Err(err) => {
            assert_eq!(err.member_id(), IpcIdentifier::NamedPipe);
            assert_eq!(err.kind(), NamedPipeErrorKind::FrameEncodingOrBoundaryViolation);
            assert_eq!(err.pre_effect_disposition(), IpcPreEffectDisposition::ValueRefusal);
            assert!(!err.to_string().is_empty());
            if let NamedPipeIpcErrorCause::FrameEncodingOrBoundaryViolation { detail, .. } =
                err.cause()
            {
                let recovered = err
                    .source()
                    .and_then(|src| src.downcast_ref::<IpcDeclarationError>());
                assert_eq!(recovered, Some(detail));
            }
        }
    }
}

fuzz_target!(|data: &[u8]| {
    replay_seeded_corpora_once();
    let bounded = data.get(..MAX_FUZZ_INPUT_BYTES).unwrap_or(data);
    exercise_wire_frame_decode(IpcFrameDirection::Inbound, bounded);
    exercise_wire_frame_decode(IpcFrameDirection::Outbound, bounded);
});
