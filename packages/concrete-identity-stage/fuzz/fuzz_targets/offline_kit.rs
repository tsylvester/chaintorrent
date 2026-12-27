//! Coverage-guided `libfuzzer-sys` fuzz target for `concrete_identity_stage::offline_kit` exercising `decode_encrypted_paper_qr_record`, `encode_chunked_bech32m_lines`, `decode_chunked_bech32m_lines`, `render_companion_sheet_with_fingerprint`, `select_qr_version`, and all closed identifier `try_from_name` admissions over untrusted bytes and UTF-8 lines, seeded from `arb_malformed_offline_kit_input` (`XA-01`).
//!
//! Configuration: `-max_len=65536 -max_total_time=60 -runs=100000` (bounded per-input length of `65_536` bytes with explicit run and duration ceilings; reduced failing inputs are persisted as `OfflineKitRegressionCase` fixtures replayed by `src/offline_kit/test_render_and_proptest.rs`).

#![no_main]

use std::sync::Once;

use concrete_identity_stage::error::OfflineKitRefusal;
use concrete_identity_stage::offline_kit::{
    CompanionSheetWithFingerprintParamsOverrides, MAX_BECH32M_LINE_CHARS, MAX_QR_V16_EC_M_BYTES,
    OfflineKitKind, OfflineKitMalformedInput, OfflineKitRenderFormat, QrErrorCorrectionLevel,
    QrSymbolVersion, arb_malformed_offline_kit_input, arb_valid_offline_kit_bundle,
    build_companion_sheet_with_fingerprint_params, decode_chunked_bech32m_lines,
    decode_encrypted_paper_qr_record, encode_chunked_bech32m_lines,
    encode_encrypted_paper_qr_record, persisted_offline_kit_regression_cases,
    render_companion_sheet_with_fingerprint, select_qr_version,
};
use concrete_identity_stage::recovery_bundle::{
    AdmittedRecoveryBundleOverrides, build_admitted_recovery_bundle,
};
use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

const MAX_OFFLINE_KIT_FUZZ_INPUT_BYTES: usize = 65_536;

static REGRESSION_CHECK: Once = Once::new();

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0x5C_u8; 32];
    for (index, &byte) in data.iter().enumerate() {
        let slot = index.checked_rem(32).unwrap_or(0);
        if let Some(target) = seed.get_mut(slot) {
            *target ^= byte.rotate_left(u32::try_from(slot).unwrap_or(0));
        }
    }
    seed
}

fn verify_persisted_regressions_once() {
    REGRESSION_CHECK.call_once(|| {
        let baseline = build_admitted_recovery_bundle(AdmittedRecoveryBundleOverrides::default());
        let cases = persisted_offline_kit_regression_cases();
        assert!(!cases.is_empty());
        for case in cases {
            let outcome = match case.input {
                OfflineKitMalformedInput::QrRecordBytes(bytes) => {
                    decode_encrypted_paper_qr_record(&bytes).map(|_| ())
                }
                OfflineKitMalformedInput::Bech32mLines(lines) => {
                    let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
                    decode_chunked_bech32m_lines(&refs).map(|_| ())
                }
                OfflineKitMalformedInput::StorageLabel(label) => {
                    render_companion_sheet_with_fingerprint(
                        build_companion_sheet_with_fingerprint_params(
                            &baseline,
                            CompanionSheetWithFingerprintParamsOverrides {
                                storage_label: Some(Some(label.as_str())),
                                ..CompanionSheetWithFingerprintParamsOverrides::default()
                            },
                        ),
                    )
                    .map(|_| ())
                }
            };
            assert_eq!(outcome, Err(case.expected_refusal));
        }
    });
}

fn exercise_identifier_admissions(candidate: &str) {
    if let Ok(v) = OfflineKitKind::try_from_name(candidate) {
        assert_eq!(v.name(), candidate);
    }
    if let Ok(v) = QrErrorCorrectionLevel::try_from_name(candidate) {
        assert_eq!(v.name(), candidate);
    }
    if let Ok(v) = QrSymbolVersion::try_from_name(candidate) {
        assert_eq!(v.name(), candidate);
    }
    if let Ok(v) = OfflineKitRenderFormat::try_from_name(candidate) {
        assert_eq!(v.name(), candidate);
    }
}

fn exercise_raw_bytes(bounded: &[u8]) {
    if let Ok(bundle) = decode_encrypted_paper_qr_record(bounded) {
        let reencoded = encode_encrypted_paper_qr_record(&bundle, QrErrorCorrectionLevel::Medium);
        assert!(reencoded.is_ok());
    }

    if let Ok(lines) = encode_chunked_bech32m_lines(bounded) {
        assert!(lines.iter().all(|l| l.len() <= MAX_BECH32M_LINE_CHARS));
        let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
        assert_eq!(decode_chunked_bech32m_lines(&refs).as_deref(), Ok(bounded));
    }

    let _ = select_qr_version(bounded.len(), QrErrorCorrectionLevel::Medium);
    let _ = select_qr_version(bounded.len(), QrErrorCorrectionLevel::Quartile);

    if let Ok(text) = std::str::from_utf8(bounded) {
        let short_slice = text.get(..64).unwrap_or(text);
        exercise_identifier_admissions(short_slice);

        let lines: Vec<&str> = text.lines().take(40).collect();
        if let Ok(reassembled) = decode_chunked_bech32m_lines(&lines) {
            assert!(reassembled.len() <= MAX_QR_V16_EC_M_BYTES);
        }

        let baseline = build_admitted_recovery_bundle(AdmittedRecoveryBundleOverrides::default());
        let _ =
            render_companion_sheet_with_fingerprint(build_companion_sheet_with_fingerprint_params(
                &baseline,
                CompanionSheetWithFingerprintParamsOverrides {
                    storage_label: Some(Some(text)),
                    ..CompanionSheetWithFingerprintParamsOverrides::default()
                },
            ));
    }
}

fn exercise_seeded_generators(seed: &[u8; 32]) {
    let baseline = build_admitted_recovery_bundle(AdmittedRecoveryBundleOverrides::default());

    let mut malformed_runner = TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, seed),
    );
    if let Ok(tree) = arb_malformed_offline_kit_input().new_tree(&mut malformed_runner) {
        let refused = match tree.current() {
            OfflineKitMalformedInput::QrRecordBytes(bytes) => {
                decode_encrypted_paper_qr_record(&bytes).is_err()
            }
            OfflineKitMalformedInput::Bech32mLines(lines) => {
                let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
                decode_chunked_bech32m_lines(&refs).is_err()
            }
            OfflineKitMalformedInput::StorageLabel(label) => {
                render_companion_sheet_with_fingerprint(
                    build_companion_sheet_with_fingerprint_params(
                        &baseline,
                        CompanionSheetWithFingerprintParamsOverrides {
                            storage_label: Some(Some(label.as_str())),
                            ..CompanionSheetWithFingerprintParamsOverrides::default()
                        },
                    ),
                )
                .is_err()
            }
        };
        assert!(refused);
    }

    let mut valid_runner = TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, seed),
    );
    if let Ok(tree) = arb_valid_offline_kit_bundle().new_tree(&mut valid_runner) {
        let sample = tree.current();
        let sheet =
            render_companion_sheet_with_fingerprint(build_companion_sheet_with_fingerprint_params(
                &sample.bundle,
                CompanionSheetWithFingerprintParamsOverrides {
                    storage_label: Some(sample.storage_label.as_deref()),
                    ..CompanionSheetWithFingerprintParamsOverrides::default()
                },
            ));
        assert!(sheet.is_ok());
        match encode_encrypted_paper_qr_record(&sample.bundle, sample.ec_level) {
            Ok(encoded) => {
                let decoded = decode_encrypted_paper_qr_record(encoded.record_bytes());
                assert_eq!(decoded, Ok(sample.bundle));
            }
            Err(OfflineKitRefusal::QrCapacityExceeded { .. }) => {}
            Err(
                refusal @ (OfflineKitRefusal::PlaintextHolderSeedForbidden
                | OfflineKitRefusal::InvalidBech32mEncoding
                | OfflineKitRefusal::Bech32mLineLengthExceeded { .. }
                | OfflineKitRefusal::IncompleteBech32mSequence { .. }
                | OfflineKitRefusal::CompanionSheetRenderFailed),
            ) => {
                assert_eq!(
                    refusal,
                    OfflineKitRefusal::QrCapacityExceeded {
                        actual_bytes: 0,
                        max_bytes: sample.ec_level.max_v16_bytes(),
                    }
                );
            }
        }
    }
}

fuzz_target!(|data: &[u8]| {
    verify_persisted_regressions_once();
    let bounded = data.get(..MAX_OFFLINE_KIT_FUZZ_INPUT_BYTES).unwrap_or(data);
    exercise_raw_bytes(bounded);
    let seed = derive_seed_32(bounded);
    exercise_seeded_generators(&seed);
});
