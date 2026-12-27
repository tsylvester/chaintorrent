//! Coverage-guided `libfuzzer-sys` fuzz target exercising `adapter_custody_keyring::adapter::decode_custody_blob_frame` strictly through the public and `test-support` surface, seeded from `arb_malformed_custody_blob_frame_bytes` and persisted `CustodyBlobFrameRegressionCase` fixtures (`XA-01`, `IW-02@v4`, `CR-07@v4`).
//!
//! Configuration: `-max_len=1100000 -max_total_time=60 -runs=100000`, cadence: per custody-blob framing change and milestone verification.

#![no_main]

use std::sync::Once;

use adapter_custody_keyring::adapter::{
    DecodeCustodyBlobFrameDepsOverrides, DecodeCustodyBlobFrameParamsOverrides,
    EncodeCustodyBlobFrameDepsOverrides, EncodeCustodyBlobFrameParamsOverrides,
    EncodeCustodyBlobFramePayload, arb_malformed_custody_blob_frame_bytes,
    build_decode_custody_blob_frame_deps, build_decode_custody_blob_frame_params,
    build_encode_custody_blob_frame_deps, build_encode_custody_blob_frame_params,
    decode_custody_blob_frame, encode_custody_blob_frame,
    persisted_custody_blob_frame_regression_cases,
};
use adapter_custody_keyring::settings::DEFAULT_MAX_CUSTODY_BLOB_BYTES;
use custody_port::error::CustodyDisposition;
use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::TestRunner;

const MAX_FUZZ_INPUT_BYTES: usize = DEFAULT_MAX_CUSTODY_BLOB_BYTES + 128;

static SEED_CORPUS_REPLAY: Once = Once::new();

fn replay_seeded_corpus_once() {
    SEED_CORPUS_REPLAY.call_once(|| {
        let deps =
            build_decode_custody_blob_frame_deps(DecodeCustodyBlobFrameDepsOverrides::default());
        for case in persisted_custody_blob_frame_regression_cases() {
            let outcome = decode_custody_blob_frame(&deps, case.params, &case.raw_bytes);
            assert_eq!(outcome, Err(case.expected_error), "case {}", case.label);
        }

        let default_params = build_decode_custody_blob_frame_params(
            DecodeCustodyBlobFrameParamsOverrides::default(),
        );
        let strategy = arb_malformed_custody_blob_frame_bytes();
        let mut runner = TestRunner::deterministic();
        for _ in 0..16 {
            if let Ok(tree) = strategy.new_tree(&mut runner) {
                let sample = tree.current();
                if let Err(refusal) =
                    decode_custody_blob_frame(&deps, default_params.clone(), &sample)
                {
                    assert_eq!(refusal.disposition(), CustodyDisposition::ValueRefusal);
                    assert!(!refusal.has_unconsumed_inputs());
                }
            }
        }
    });
}

fuzz_target!(|data: &[u8]| {
    replay_seeded_corpus_once();
    let bounded = data.get(..MAX_FUZZ_INPUT_BYTES).unwrap_or(data);
    let dec_deps =
        build_decode_custody_blob_frame_deps(DecodeCustodyBlobFrameDepsOverrides::default());
    let dec_params =
        build_decode_custody_blob_frame_params(DecodeCustodyBlobFrameParamsOverrides::default());
    match decode_custody_blob_frame(&dec_deps, dec_params, bounded) {
        Ok(frame) => {
            let enc_deps = build_encode_custody_blob_frame_deps(
                EncodeCustodyBlobFrameDepsOverrides::default(),
            );
            let enc_params = build_encode_custody_blob_frame_params(
                EncodeCustodyBlobFrameParamsOverrides::default(),
            );
            let reencoded = encode_custody_blob_frame(
                &enc_deps,
                enc_params,
                EncodeCustodyBlobFramePayload {
                    header: *frame.header(),
                    ciphertext_bytes: frame.ciphertext_bytes().to_vec(),
                },
            );
            assert_eq!(reencoded.as_deref(), Ok(bounded));
        }
        Err(refusal) => {
            assert_eq!(refusal.disposition(), CustodyDisposition::ValueRefusal);
            assert!(!refusal.has_unconsumed_inputs());
            assert!(!refusal.to_string().is_empty());
        }
    }
});
