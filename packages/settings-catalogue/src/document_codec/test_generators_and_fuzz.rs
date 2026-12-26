//! Property-based `proptest` tests over `document_codec::mock` generators and deterministic replay of `document_codec_fuzz_seed_corpus` plus persisted regression fixtures in [`super`].

#![allow(clippy::expect_used)]

use proptest::prelude::*;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

use super::{
    ImportSettingsDocumentDepsOverrides, ImportSettingsDocumentParamsOverrides,
    ImportSettingsDocumentPayload, arb_forbidden_or_protocol_fixed_document_bytes,
    arb_malformed_settings_document_bytes, arb_oversized_settings_document_bytes,
    arb_secret_bearing_document_bytes, arb_unsupported_version_document_bytes,
    arb_valid_settings_document_bytes, build_import_settings_document_deps,
    build_import_settings_document_params, document_codec_fuzz_seed_corpus,
    import_settings_document,
};

const SEEDED_PROPTEST_CASES: u32 = 24;
const FIXED_TEST_SEED: [u8; 32] = [0x6E_u8; 32];

/// Covers: ST-03@v2, ST-04@v2, ST-08, IC-04, XA-01, BRANCH-IMPORT-SUCCESS@v2, BRANCH-IMPORT-EMPTY-OR-CEILING-EXCEEDED@v2, BRANCH-IMPORT-SCHEMA-VERSION-INVALID-OR-UNSUPPORTED@v2, BRANCH-IMPORT-SECRET-SCAN-OR-DEPTH-REFUSED@v2, BRANCH-IMPORT-ENTRY-KEY-REFUSED@v2, BRANCH-IMPORT-MALFORMED-JSON-OR-NON-OBJECT-ROOT@v2
/// Contract: every seeded sample from arb_valid_settings_document_bytes is admitted, every sample from the five malformed/oversized/unsupported-version/secret/forbidden-or-fixed generators is refused fail-closed with zero panics, and every persisted regression fixture plus document_codec_fuzz_seed_corpus entry replays deterministically.
/// Arrange: fixed ChaCha TestRunner over all six proptest generators, document_codec_fuzz_seed_corpus(), and persisted regression fixtures.
/// Act: drive each generator and replay every corpus and regression payload through import_settings_document.
/// Assert: valid samples return Ok, all malformed samples return Err, and every corpus/regression entry finishes without panic.
#[test]
fn proptest_generators_and_persisted_regressions_replay_deterministically() {
    // Arrange
    let deps = build_import_settings_document_deps(ImportSettingsDocumentDepsOverrides::default());
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: SEEDED_PROPTEST_CASES,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &FIXED_TEST_SEED),
    );

    // Act & Assert: persisted regression fixtures replayed deterministically
    let persisted_refused_regressions: &[&[u8]] = &[
        b"",
        b"\x00\xFF\xFE",
        br#"{"schema_version":"v2","document_kind":"export","exported_at_unix_millis":1,"entries":[{"key":"pin_live_project_artifacts","value":true}]}"#,
        br#"{"schema_version":"v1","document_kind":"export","exported_at_unix_millis":1,"entries":[{"key":"piece_group_key","value":"00"}]}"#,
        br#"{"schema_version":"v1","document_kind":"export","exported_at_unix_millis":1,"entries":[{"key":"disable_hard_zeroization","value":true}]}"#,
        br#"{"schema_version":"v1","document_kind":"export","exported_at_unix_millis":1,"entries":[{"key":"chain_archive_endpoint","value":"https://u:p@example.com"}]}"#,
    ];
    for raw in persisted_refused_regressions {
        let result = import_settings_document(
            &deps,
            build_import_settings_document_params(ImportSettingsDocumentParamsOverrides::default()),
            ImportSettingsDocumentPayload::UntrustedBytes(raw.to_vec()),
        );
        assert!(result.is_err());
    }

    // Act & Assert: fuzz seed corpus replay (first 3 valid, remainder refused)
    let corpus = document_codec_fuzz_seed_corpus();
    assert!(corpus.len() >= 14);
    for (idx, raw) in corpus.into_iter().enumerate() {
        let result = import_settings_document(
            &deps,
            build_import_settings_document_params(ImportSettingsDocumentParamsOverrides::default()),
            ImportSettingsDocumentPayload::UntrustedBytes(raw),
        );
        if idx < 3 {
            assert!(result.is_ok(), "seed corpus entry {idx} must be admitted");
        } else {
            assert!(result.is_err(), "seed corpus entry {idx} must be refused");
        }
    }

    // Act & Assert: seeded proptest generators
    runner
        .run(&arb_valid_settings_document_bytes(), |bytes| {
            let res = import_settings_document(
                &deps,
                build_import_settings_document_params(
                    ImportSettingsDocumentParamsOverrides::default(),
                ),
                ImportSettingsDocumentPayload::UntrustedBytes(bytes),
            );
            prop_assert!(res.is_ok());
            Ok(())
        })
        .expect("arb_valid_settings_document_bytes must always admit");

    runner
        .run(&arb_oversized_settings_document_bytes(), |bytes| {
            let res = import_settings_document(
                &deps,
                build_import_settings_document_params(
                    ImportSettingsDocumentParamsOverrides::default(),
                ),
                ImportSettingsDocumentPayload::UntrustedBytes(bytes),
            );
            prop_assert!(res.is_err());
            Ok(())
        })
        .expect("arb_oversized_settings_document_bytes must always fail");

    runner
        .run(&arb_unsupported_version_document_bytes(), |bytes| {
            let res = import_settings_document(
                &deps,
                build_import_settings_document_params(
                    ImportSettingsDocumentParamsOverrides::default(),
                ),
                ImportSettingsDocumentPayload::UntrustedBytes(bytes),
            );
            prop_assert!(res.is_err());
            Ok(())
        })
        .expect("arb_unsupported_version_document_bytes must always fail");

    runner
        .run(&arb_secret_bearing_document_bytes(), |bytes| {
            let res = import_settings_document(
                &deps,
                build_import_settings_document_params(
                    ImportSettingsDocumentParamsOverrides::default(),
                ),
                ImportSettingsDocumentPayload::UntrustedBytes(bytes),
            );
            prop_assert!(res.is_err());
            Ok(())
        })
        .expect("arb_secret_bearing_document_bytes must always fail");

    runner
        .run(&arb_forbidden_or_protocol_fixed_document_bytes(), |bytes| {
            let res = import_settings_document(
                &deps,
                build_import_settings_document_params(
                    ImportSettingsDocumentParamsOverrides::default(),
                ),
                ImportSettingsDocumentPayload::UntrustedBytes(bytes),
            );
            prop_assert!(res.is_err());
            Ok(())
        })
        .expect("arb_forbidden_or_protocol_fixed_document_bytes must always fail");

    runner
        .run(&arb_malformed_settings_document_bytes(), |bytes| {
            let res = import_settings_document(
                &deps,
                build_import_settings_document_params(
                    ImportSettingsDocumentParamsOverrides::default(),
                ),
                ImportSettingsDocumentPayload::UntrustedBytes(bytes),
            );
            prop_assert!(res.is_err());
            Ok(())
        })
        .expect("arb_malformed_settings_document_bytes must always fail");
} // proptest_generators_and_persisted_regressions_replay_deterministically
