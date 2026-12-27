//! Coverage-guided `libfuzzer-sys` fuzz target exercising `adapter_submission_relayer::adapter` public and `test-support` untrusted HTTP/JSON wire-response decoding and closed-identifier admissions (`RO-04`, `XA-04`, `LC-13@v3`, `LC07@v3`).
//!
//! Configuration: `-max_len=263168 -max_total_time=60 -runs=10000` (seeded from `arb_malformed_relayer_wire_response_bytes`, with reduced failing inputs persisted as `RelayerAdapterFuzzRegressionCase` fixtures replayed by unit tests).

#![no_main]

use std::sync::Once;

use adapter_submission_relayer::adapter::{
    MAX_RELAYER_ADAPTER_FUZZ_INPUT_BYTES, RelayerWireDecodeDepsOverrides,
    RelayerWireDecodeParamsOverrides, RelayerWireDecodePayloadOverrides, RelayerWireResponse,
    RelayerWireResponseStatus, arb_malformed_relayer_wire_response_bytes,
    build_relayer_wire_decode_deps, build_relayer_wire_decode_params,
    build_relayer_wire_decode_payload, decode_relayer_wire_response,
    relayer_adapter_fuzz_regression_cases,
};
use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use submission_port::declaration::{
    SubmissionFinalityMode, SubmissionFundingMode, SubmissionIdentifier, SubmissionOperationKind,
    SubmissionReceiptReceiptParams,
};

static REGRESSION_REPLAY_ONCE: Once = Once::new();

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0x5B_u8; 32];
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
        let deps = build_relayer_wire_decode_deps(RelayerWireDecodeDepsOverrides {});
        let params = build_relayer_wire_decode_params(RelayerWireDecodeParamsOverrides::default());
        for case in relayer_adapter_fuzz_regression_cases() {
            assert!(
                decode_relayer_wire_response(
                    &deps,
                    params.clone(),
                    build_relayer_wire_decode_payload(
                        &case.raw_body,
                        RelayerWireDecodePayloadOverrides {
                            http_status_code: Some(case.http_status_code),
                        },
                    ),
                )
                .is_err()
            );
        }
    });
}

fn exercise_wire_status_admissions(raw: &[u8]) {
    if let Ok(text) = std::str::from_utf8(raw) {
        assert_eq!(
            RelayerWireResponseStatus::try_from_name(text),
            RelayerWireResponseStatus::try_from(text),
        );
    }
    if let Some(&first_byte) = raw.first() {
        assert_eq!(
            RelayerWireResponseStatus::try_from_wire_code(first_byte),
            RelayerWireResponseStatus::try_from(first_byte),
        );
    }
}

fn exercise_wire_decode(http_status_code: u16, raw_body: &[u8]) {
    let deps = build_relayer_wire_decode_deps(RelayerWireDecodeDepsOverrides {});
    let params = build_relayer_wire_decode_params(RelayerWireDecodeParamsOverrides {
        operation: Some(SubmissionOperationKind::QueryReceipt),
        finality_mode: Some(SubmissionFinalityMode::Resumable),
        ..Default::default()
    });
    match decode_relayer_wire_response(
        &deps,
        params.clone(),
        build_relayer_wire_decode_payload(
            raw_body,
            RelayerWireDecodePayloadOverrides {
                http_status_code: Some(http_status_code),
            },
        ),
    ) {
        Ok(RelayerWireResponse::Receipt(receipt)) => {
            if let Ok(view) = receipt.decode_receipt(SubmissionReceiptReceiptParams {
                accepted_form: receipt.form_descriptor(),
            }) {
                assert_eq!(view.identifier, SubmissionIdentifier::Relayer);
                assert_eq!(view.funding_mode, SubmissionFundingMode::Sponsored);
                assert!(view.sponsorship_units_consumed <= params.max_sponsor_units);
            }
        }
        Ok(RelayerWireResponse::Pending(status)) => {
            assert_eq!(status.identifier, SubmissionIdentifier::Relayer);
        }
        Ok(RelayerWireResponse::Absent(status)) => {
            assert_eq!(status.identifier, SubmissionIdentifier::Relayer);
        }
        Ok(RelayerWireResponse::ObservedRefusal(refusal)) => {
            assert_eq!(refusal.identifier, SubmissionIdentifier::Relayer);
        }
        Err(refusal) => {
            assert!(!refusal.to_string().is_empty());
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
    let deps = build_relayer_wire_decode_deps(RelayerWireDecodeDepsOverrides {});
    let params = build_relayer_wire_decode_params(RelayerWireDecodeParamsOverrides::default());
    if let Ok(tree) = arb_malformed_relayer_wire_response_bytes().new_tree(&mut runner) {
        let (http_status_code, raw_body) = tree.current();
        assert!(
            decode_relayer_wire_response(
                &deps,
                params,
                build_relayer_wire_decode_payload(
                    &raw_body,
                    RelayerWireDecodePayloadOverrides {
                        http_status_code: Some(http_status_code),
                    },
                ),
            )
            .is_err()
        );
    }
}

fuzz_target!(|data: &[u8]| {
    replay_persisted_regressions_once();
    let bounded = data.get(..MAX_RELAYER_ADAPTER_FUZZ_INPUT_BYTES).unwrap_or(data);
    let seed = derive_seed_32(bounded);
    exercise_seeded_generator(&seed);
    exercise_wire_status_admissions(bounded);
    let (http_status_code, body) = match bounded.split_first_chunk::<2>() {
        Some((prefix, rest)) => (u16::from_be_bytes(*prefix), rest),
        None => (200_u16, bounded),
    };
    exercise_wire_decode(http_status_code, body);
    exercise_wire_decode(200_u16, bounded);
});
