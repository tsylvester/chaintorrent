//! Coverage-guided `libfuzzer-sys` fuzz target for `settings_catalogue::document_codec` untrusted JSON document intake (`ST-03`, `ST-04`, `ST-08`, `IC-04`, `XA-01`).
//!
//! Configuration: `-max_len=1048576 -runs=100000 -max_total_time=60` (bounded to `MAX_SETTINGS_DOCUMENT_BYTES` with explicit run count and duration; run by the orchestrate role at configured cadence).

#![no_main]

use std::sync::Once;

use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use settings_catalogue::declaration::MAX_SETTINGS_DOCUMENT_BYTES;
use settings_catalogue::document_codec::{
    ImportSettingsDocumentDepsOverrides, ImportSettingsDocumentParamsOverrides,
    ImportSettingsDocumentPayload, SettingsDocumentCeilingPreset, SettingsDocumentEntryField,
    SettingsDocumentKind, SettingsDocumentV1Field, arb_forbidden_or_protocol_fixed_document_bytes,
    arb_malformed_settings_document_bytes, arb_oversized_settings_document_bytes,
    arb_secret_bearing_document_bytes, arb_unsupported_version_document_bytes,
    arb_valid_settings_document_bytes, build_import_settings_document_deps,
    build_import_settings_document_params, document_codec_fuzz_seed_corpus,
    import_settings_document,
};

const MAX_FUZZ_INPUT_BYTES: usize = 1_048_576;
const _: () = assert!(MAX_SETTINGS_DOCUMENT_BYTES == 1_048_576);
const FUZZ_PROPTEST_CASES: u32 = 1;

static CORPUS_WARMUP: Once = Once::new();

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0x6E_u8; 32];
    for (idx, &byte) in data.iter().enumerate() {
        let slot = idx.checked_rem(32).unwrap_or(0);
        seed[slot] ^= byte.rotate_left(u32::try_from(slot).unwrap_or(0));
    }
    seed
}

fn exercise_direct_boundary_intakes(data: &[u8]) {
    let deps = build_import_settings_document_deps(ImportSettingsDocumentDepsOverrides::default());
    let _ = import_settings_document(
        &deps,
        build_import_settings_document_params(ImportSettingsDocumentParamsOverrides::default()),
        ImportSettingsDocumentPayload::UntrustedBytes(data.to_vec()),
    );

    if let Ok(text) = std::str::from_utf8(data) {
        let _ = SettingsDocumentKind::try_from_name(text);
        let _ = SettingsDocumentV1Field::try_from_name(text);
        let _ = SettingsDocumentEntryField::try_from_name(text);
        let _ = SettingsDocumentCeilingPreset::try_from_name(text);
    }
    if let Some(&first) = data.first() {
        let _ = SettingsDocumentKind::try_from_wire_code(first);
        let _ = SettingsDocumentV1Field::try_from_wire_code(first);
        let _ = SettingsDocumentEntryField::try_from_wire_code(first);
        let _ = SettingsDocumentCeilingPreset::try_from_wire_code(first);
    }
}

fn exercise_seeded_generators(seed: &[u8; 32]) {
    let deps = build_import_settings_document_deps(ImportSettingsDocumentDepsOverrides::default());
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: FUZZ_PROPTEST_CASES,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, seed),
    );

    if let Ok(tree) = arb_valid_settings_document_bytes().new_tree(&mut runner) {
        assert!(
            import_settings_document(
                &deps,
                build_import_settings_document_params(
                    ImportSettingsDocumentParamsOverrides::default(),
                ),
                ImportSettingsDocumentPayload::UntrustedBytes(tree.current()),
            )
            .is_ok()
        );
    }
    for strategy in [
        arb_oversized_settings_document_bytes(),
        arb_unsupported_version_document_bytes(),
        arb_secret_bearing_document_bytes(),
        arb_forbidden_or_protocol_fixed_document_bytes(),
        arb_malformed_settings_document_bytes(),
    ] {
        if let Ok(tree) = strategy.new_tree(&mut runner) {
            assert!(
                import_settings_document(
                    &deps,
                    build_import_settings_document_params(
                        ImportSettingsDocumentParamsOverrides::default(),
                    ),
                    ImportSettingsDocumentPayload::UntrustedBytes(tree.current()),
                )
                .is_err()
            );
        }
    }
}

fuzz_target!(|data: &[u8]| {
    CORPUS_WARMUP.call_once(|| {
        let deps =
            build_import_settings_document_deps(ImportSettingsDocumentDepsOverrides::default());
        for raw in document_codec_fuzz_seed_corpus() {
            let _ = import_settings_document(
                &deps,
                build_import_settings_document_params(
                    ImportSettingsDocumentParamsOverrides::default(),
                ),
                ImportSettingsDocumentPayload::UntrustedBytes(raw),
            );
        }
    });

    let bounded = data.get(..MAX_FUZZ_INPUT_BYTES).unwrap_or(data);
    exercise_direct_boundary_intakes(bounded);
    let seed = derive_seed_32(bounded);
    exercise_seeded_generators(&seed);
});
