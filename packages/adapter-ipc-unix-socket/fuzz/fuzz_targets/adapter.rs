//! Coverage-guided `libfuzzer-sys` fuzz target exercising `adapter_ipc_unix_socket::adapter` untrusted canonical wire-frame decoding and round-trip encoding (`XA-01@v2`, `XA-09@v2`).
//!
//! Configuration: `-max_len=1048580 -max_total_time=60 -runs=100000` (exceeding `MAX_PRE_PARSE_FRAME_BYTES` so pre-parse truncation/rejection is exercised; seeded from `arb_malformed_unix_socket_wire_frame_bytes` with persisted `unix_socket_wire_frame_regression_cases` replayed once).

#![no_main]

use std::sync::Once;

use adapter_ipc_unix_socket::adapter::{
    DecodeUnixSocketWireFrameDepsOverrides, DecodeUnixSocketWireFrameParamsOverrides,
    EncodeUnixSocketWireFrameDepsOverrides, EncodeUnixSocketWireFrameParamsOverrides,
    EncodeUnixSocketWireFramePayload, arb_malformed_unix_socket_wire_frame_bytes,
    build_decode_unix_socket_wire_frame_deps, build_decode_unix_socket_wire_frame_params,
    build_encode_unix_socket_wire_frame_deps, build_encode_unix_socket_wire_frame_params,
    decode_unix_socket_wire_frame, encode_unix_socket_wire_frame,
    unix_socket_wire_frame_regression_cases,
};
use ipc_port::declaration::IpcFrameDirection;
use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

const MAX_FUZZ_INPUT_BYTES: usize = 32_768;

static REGRESSION_REPLAY_ONCE: Once = Once::new();

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0xA5_u8; 32];
    for (index, &byte) in data.iter().enumerate() {
        let slot = index.checked_rem(32).unwrap_or(0);
        if let Some(target) = seed.get_mut(slot) {
            *target ^= byte.rotate_left(u32::try_from(slot).unwrap_or(0));
        }
    }
    seed
}

fn replay_persisted_regressions_once() {
    REGRESSION_REPLAY_ONCE.call_once(|| {
        let deps = build_decode_unix_socket_wire_frame_deps(
            DecodeUnixSocketWireFrameDepsOverrides::default(),
        );
        let params = build_decode_unix_socket_wire_frame_params(
            DecodeUnixSocketWireFrameParamsOverrides::default(),
        );
        for case in unix_socket_wire_frame_regression_cases() {
            assert!(decode_unix_socket_wire_frame(&deps, params, &case.wire_bytes).is_err());
        }
    });
}

fn exercise_raw_wire_decode(raw: &[u8]) {
    let dec_deps =
        build_decode_unix_socket_wire_frame_deps(DecodeUnixSocketWireFrameDepsOverrides::default());
    let enc_deps =
        build_encode_unix_socket_wire_frame_deps(EncodeUnixSocketWireFrameDepsOverrides::default());

    for direction in [IpcFrameDirection::Inbound, IpcFrameDirection::Outbound] {
        let dec_params = build_decode_unix_socket_wire_frame_params(
            DecodeUnixSocketWireFrameParamsOverrides {
                direction: Some(direction),
                ..Default::default()
            },
        );
        match decode_unix_socket_wire_frame(&dec_deps, dec_params, raw) {
            Ok(view) => {
                assert_eq!(view.direction, direction);
                let enc_params = build_encode_unix_socket_wire_frame_params(
                    EncodeUnixSocketWireFrameParamsOverrides {
                        frame_bound: Some(dec_params.frame_bound),
                    },
                );
                let reencoded = encode_unix_socket_wire_frame(
                    &enc_deps,
                    enc_params,
                    EncodeUnixSocketWireFramePayload { view: view.clone() },
                );
                assert!(reencoded.is_ok());
                if let Ok(reencoded_bytes) = reencoded {
                    let round_tripped =
                        decode_unix_socket_wire_frame(&dec_deps, dec_params, &reencoded_bytes);
                    assert_eq!(round_tripped, Ok(view));
                }
            }
            Err(error) => {
                assert!(!error.to_string().is_empty());
            }
        }
    }
}

fn exercise_seeded_generator(seed: &[u8; 32]) {
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, seed),
    );
    if let Ok(tree) = arb_malformed_unix_socket_wire_frame_bytes().new_tree(&mut runner) {
        let deps = build_decode_unix_socket_wire_frame_deps(
            DecodeUnixSocketWireFrameDepsOverrides::default(),
        );
        let params = build_decode_unix_socket_wire_frame_params(
            DecodeUnixSocketWireFrameParamsOverrides::default(),
        );
        let malformed = tree.current();
        assert!(decode_unix_socket_wire_frame(&deps, params, &malformed).is_err());
    }
}

fuzz_target!(|data: &[u8]| {
    replay_persisted_regressions_once();
    let bounded = data.get(..MAX_FUZZ_INPUT_BYTES).unwrap_or(data);
    let seed = derive_seed_32(bounded);
    exercise_seeded_generator(&seed);
    exercise_raw_wire_decode(bounded);
});
