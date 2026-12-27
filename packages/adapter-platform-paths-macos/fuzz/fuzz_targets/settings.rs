//! Coverage-guided `libfuzzer-sys` fuzz target driving `adapter_platform_paths_macos::settings::admit_macos_platform_paths_settings_bytes` and closed-set identifier intakes over untrusted `&[u8]` inputs, bounded to `MAX_SETTINGS_JSON_BYTES` and seeded from `arb_malformed_macos_settings_json_bytes` (`XA-01`, `SI-03`, `SI-05`, `ST-02`).
//!
//! Configuration: `-max_len=16384 -max_total_time=60 -runs=100000`, cadence: on settings admission change and milestone close (bounded per-input length matching `MAX_SETTINGS_JSON_BYTES` and bounded run/duration budget; reduced failing inputs are persisted into `MACOS_SETTINGS_REGRESSION_FIXTURES`).

#![no_main]

use std::error::Error;
use std::sync::Once;

use adapter_platform_paths_macos::settings::{
    MACOS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION, MACOS_SETTINGS_REGRESSION_FIXTURES,
    MAX_SETTINGS_JSON_BYTES, MacosCallBoundsKey, MacosOverridePathRejectionReason,
    MacosPlatformPathsSettingsDomain, MacosPlatformPathsSettingsError, MacosSettingsTopLevelKey,
    admit_macos_platform_paths_settings_bytes, arb_malformed_macos_settings_json_bytes,
    build_admit_macos_platform_paths_settings_bytes_deps,
    build_admit_macos_platform_paths_settings_bytes_params,
};
use libfuzzer_sys::fuzz_target;
use platform_paths_port::declaration::{
    MAX_DISCOVERY_DEADLINE_MILLIS, MAX_DISCOVERY_RETRY_ATTEMPTS, MAX_STORE_ROOT_PATH_BYTES,
    MIN_DISCOVERY_DEADLINE_MILLIS, MIN_STORE_ROOT_PATH_BYTES, PlatformPathsDeclarationError,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

static REGRESSION_REPLAY_ONCE: Once = Once::new();

fn replay_persisted_regressions_once() {
    REGRESSION_REPLAY_ONCE.call_once(|| {
        let deps = build_admit_macos_platform_paths_settings_bytes_deps();
        for fixture in MACOS_SETTINGS_REGRESSION_FIXTURES {
            let outcome = admit_macos_platform_paths_settings_bytes(
                &deps,
                build_admit_macos_platform_paths_settings_bytes_params(),
                fixture,
            );
            assert!(outcome.is_err());
        }
    });
}

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0x5A_u8; 32];
    for (index, &byte) in data.iter().enumerate() {
        let slot = index.checked_rem(32).unwrap_or(0);
        if let Some(target) = seed.get_mut(slot) {
            *target ^= byte.rotate_left(u32::try_from(slot).unwrap_or(0));
        }
    }
    seed
}

fn exercise_seeded_malformed_bytes(seed: &[u8; 32]) {
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, seed),
    );
    let strategy = arb_malformed_macos_settings_json_bytes();
    if let Ok(tree) = strategy.new_tree(&mut runner) {
        let malformed = tree.current();
        let deps = build_admit_macos_platform_paths_settings_bytes_deps();
        let outcome = admit_macos_platform_paths_settings_bytes(
            &deps,
            build_admit_macos_platform_paths_settings_bytes_params(),
            &malformed,
        );
        assert!(outcome.is_err());
        if let Err(refusal) = outcome {
            assert!(!refusal.to_string().is_empty());
        }
    }
}

fn exercise_closed_identifiers(data: &[u8]) {
    if let Ok(text) = std::str::from_utf8(data) {
        assert_eq!(
            MacosPlatformPathsSettingsDomain::try_from_name(text),
            MacosPlatformPathsSettingsDomain::try_from(text)
        );
        assert_eq!(
            MacosSettingsTopLevelKey::try_from_name(text),
            MacosSettingsTopLevelKey::try_from(text)
        );
        assert_eq!(
            MacosCallBoundsKey::try_from_name(text),
            MacosCallBoundsKey::try_from(text)
        );
        assert_eq!(
            MacosOverridePathRejectionReason::try_from_name(text),
            MacosOverridePathRejectionReason::try_from(text)
        );
    }
    if let Some(&first_byte) = data.first() {
        assert_eq!(
            MacosPlatformPathsSettingsDomain::try_from_wire_code(first_byte),
            MacosPlatformPathsSettingsDomain::try_from(first_byte)
        );
        assert_eq!(
            MacosSettingsTopLevelKey::try_from_wire_code(first_byte),
            MacosSettingsTopLevelKey::try_from(first_byte)
        );
        assert_eq!(
            MacosCallBoundsKey::try_from_wire_code(first_byte),
            MacosCallBoundsKey::try_from(first_byte)
        );
        assert_eq!(
            MacosOverridePathRejectionReason::try_from_wire_code(first_byte),
            MacosOverridePathRejectionReason::try_from(first_byte)
        );
    }
}

fn exercise_raw_bytes_admission(data: &[u8]) {
    let deps = build_admit_macos_platform_paths_settings_bytes_deps();
    match admit_macos_platform_paths_settings_bytes(
        &deps,
        build_admit_macos_platform_paths_settings_bytes_params(),
        data,
    ) {
        Ok(settings) => {
            assert_eq!(
                settings.schema_version(),
                MACOS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION
            );
            assert!(
                (MIN_STORE_ROOT_PATH_BYTES..=MAX_STORE_ROOT_PATH_BYTES)
                    .contains(&settings.max_path_bytes())
            );
            assert!(
                (MIN_DISCOVERY_DEADLINE_MILLIS..=MAX_DISCOVERY_DEADLINE_MILLIS)
                    .contains(&settings.call_bounds().deadline_millis())
            );
            assert!(settings.call_bounds().max_retry_attempts() <= MAX_DISCOVERY_RETRY_ATTEMPTS);
            for path in settings.store_root_overrides().values() {
                assert!(path.as_str().starts_with('/'));
                assert!(path.byte_len() <= settings.max_path_bytes());
            }
        }
        Err(refusal) => {
            assert!(!refusal.to_string().is_empty());
            match &refusal {
                MacosPlatformPathsSettingsError::InvalidPathByteLimit(inner)
                | MacosPlatformPathsSettingsError::InvalidCallBounds(inner) => {
                    let recovered = refusal
                        .source()
                        .and_then(|src| src.downcast_ref::<PlatformPathsDeclarationError>());
                    assert_eq!(recovered, Some(inner));
                }
                MacosPlatformPathsSettingsError::UnknownIdentifierName { .. }
                | MacosPlatformPathsSettingsError::UnknownWireCode { .. }
                | MacosPlatformPathsSettingsError::JsonDocumentBytesExceedLimit { .. }
                | MacosPlatformPathsSettingsError::JsonDocumentDepthExceedsLimit { .. }
                | MacosPlatformPathsSettingsError::JsonDocumentNodesExceedLimit { .. }
                | MacosPlatformPathsSettingsError::JsonObjectKeysExceedLimit { .. }
                | MacosPlatformPathsSettingsError::JsonStringBytesExceedLimit { .. }
                | MacosPlatformPathsSettingsError::JsonArrayLengthExceedsLimit { .. }
                | MacosPlatformPathsSettingsError::InvalidJsonSyntax
                | MacosPlatformPathsSettingsError::RootDocumentMustBeObject
                | MacosPlatformPathsSettingsError::UnknownTopLevelKey
                | MacosPlatformPathsSettingsError::MissingSchemaVersion
                | MacosPlatformPathsSettingsError::UnsupportedSchemaVersion { .. }
                | MacosPlatformPathsSettingsError::InvalidFieldType { .. }
                | MacosPlatformPathsSettingsError::UnknownCallBoundsKey
                | MacosPlatformPathsSettingsError::InvalidCallBoundsFieldType { .. }
                | MacosPlatformPathsSettingsError::UnknownTransientFailureClassName
                | MacosPlatformPathsSettingsError::DuplicateTransientFailureClass { .. }
                | MacosPlatformPathsSettingsError::UnknownStoreRootKey
                | MacosPlatformPathsSettingsError::InvalidStoreRootOverrideValueType { .. }
                | MacosPlatformPathsSettingsError::InvalidStoreRootOverridePath { .. }
                | MacosPlatformPathsSettingsError::CoincidingStoreRootOverrides { .. }
                | MacosPlatformPathsSettingsError::OverlappingStoreRootOverrides { .. } => {
                    assert!(refusal.source().is_none());
                }
            }
        }
    }
}

fuzz_target!(|data: &[u8]| {
    replay_persisted_regressions_once();
    let bounded = data.get(..MAX_SETTINGS_JSON_BYTES).unwrap_or(data);
    let seed = derive_seed_32(bounded);
    exercise_seeded_malformed_bytes(&seed);
    exercise_closed_identifiers(bounded);
    exercise_raw_bytes_admission(data);
});
