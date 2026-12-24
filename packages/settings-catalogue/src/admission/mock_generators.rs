//! Seeded shrinking `proptest` valid-input and malformed-setting generators plus deterministic fuzz seed corpus in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;

use boundary_wrappers::secret_wrapper::SecretMaterialKind;
use platform_paths_port::declaration::{MAX_STORE_ROOT_PATH_BYTES, PathSyntaxKind, StoreRootKind};
use proptest::prelude::*;

use crate::declaration::{
    ForbiddenSettingKind, LogLevelIdentifier, ProtocolFixedFieldKind, SettingIdentifier,
};
use crate::error::DistinctStoreRootPair;

use super::interface::{
    MAX_RAW_ADMISSION_INPUT_BYTES, MAX_SETTING_KEY_BYTES, SecretKeyPatternKind,
    ValidatedStoreRootPath, ValidatedStoreRootPathConstructorParams,
    ValidatedStoreRootSetConstructorParams,
};
use super::mock_snapshot::{AdmittedSettingsSnapshotOverrides, build_admitted_settings_snapshot};
use super::mock_values::{
    ValidatedStoreRootPathConstructorParamsOverrides, build_validated_store_root_path,
};

/// Seeded shrinking strategy generating valid UTF-8 JSON boundary payloads accepted by [`super::admit_settings_mutation`].
pub fn arb_valid_settings_admission_bytes() -> BoxedStrategy<Vec<u8>> {
    let bool_toggle = prop_oneof![
        Just(SettingIdentifier::PinLiveProjectArtifacts),
        Just(SettingIdentifier::WarnBeforeNonReauthorizableEviction),
        Just(SettingIdentifier::SeedingPauseOnBattery),
        Just(SettingIdentifier::SeedingPauseOnMeteredConnection),
    ]
    .prop_flat_map(|setting| {
        any::<bool>().prop_map(move |flag| {
            serde_json::json!({
                "mode": "single_update",
                "key": setting.name(),
                "value": flag,
            })
            .to_string()
            .into_bytes()
        })
    });

    let log_level = (0..LogLevelIdentifier::ALL.len()).prop_map(|idx| {
        let level = LogLevelIdentifier::ALL[idx];
        serde_json::json!({
            "mode": "single_update",
            "key": SettingIdentifier::DiagnosticsLogLevel.name(),
            "value": level.name(),
        })
        .to_string()
        .into_bytes()
    });

    let metrics_retention = (1_u32..=8_760_u32).prop_map(|hours| {
        serde_json::json!({
            "mode": "single_update",
            "key": SettingIdentifier::DiagnosticsMetricsRetention.name(),
            "value": hours,
        })
        .to_string()
        .into_bytes()
    });

    let job_concurrency = (1_u16..=128_u16).prop_map(|max_concurrent_jobs| {
        serde_json::json!({
            "mode": "single_update",
            "key": SettingIdentifier::AdvancedJobConcurrency.name(),
            "value": max_concurrent_jobs,
        })
        .to_string()
        .into_bytes()
    });

    let full_snapshot = any::<bool>().prop_map(|pin_flag| {
        serde_json::json!({
            "mode": "full_snapshot",
            "entries": [
                {
                    "key": SettingIdentifier::PinLiveProjectArtifacts.name(),
                    "value": pin_flag,
                },
                {
                    "key": SettingIdentifier::DiagnosticsLogLevel.name(),
                    "value": LogLevelIdentifier::Info.name(),
                }
            ]
        })
        .to_string()
        .into_bytes()
    });

    prop_oneof![
        bool_toggle,
        log_level,
        metrics_retention,
        job_concurrency,
        full_snapshot,
    ]
    .boxed()
}

/// Seeded shrinking strategy generating malformed, oversized, unknown, forbidden, protocol-fixed, or secret-bearing raw setting keys.
pub fn arb_malformed_setting_key() -> BoxedStrategy<String> {
    let oversized = (1_usize..=64_usize)
        .prop_map(|extra| "k".repeat(MAX_SETTING_KEY_BYTES.saturating_add(extra)));
    let forbidden = (0..ForbiddenSettingKind::ALL.len())
        .prop_map(|idx| ForbiddenSettingKind::ALL[idx].name().to_owned());
    let protocol_fixed = (0..ProtocolFixedFieldKind::ALL.len())
        .prop_map(|idx| ProtocolFixedFieldKind::ALL[idx].name().to_owned());
    let secret_pattern = (0..SecretKeyPatternKind::ALL.len())
        .prop_map(|idx| SecretKeyPatternKind::ALL[idx].name().to_owned());
    let secret_material = (0..SecretMaterialKind::ALL.len())
        .prop_map(|idx| SecretMaterialKind::ALL[idx].name().to_owned());
    let unknown = prop_oneof![
        Just(String::new()),
        Just("unknown_setting_key".to_owned()),
        Just("CACHE_ONLY_MODE".to_owned()),
        Just("setting with spaces".to_owned()),
        "[a-z]{3,12}_invalid_[0-9]{1,4}".prop_map(|s| s),
    ];

    prop_oneof![
        oversized,
        forbidden,
        protocol_fixed,
        secret_pattern,
        secret_material,
        unknown,
    ]
    .boxed()
}

/// Seeded shrinking strategy generating invalid `ST-02` store-root path constructor inputs refused by [`ValidatedStoreRootPath::try_new`].
pub fn arb_malformed_store_root_path() -> BoxedStrategy<ValidatedStoreRootPathConstructorParams> {
    let store_root = (0..StoreRootKind::ALL.len()).prop_map(|idx| StoreRootKind::ALL[idx]);
    let invalid_case = prop_oneof![
        Just((PathSyntaxKind::PosixAbsolute, String::new())),
        Just((PathSyntaxKind::PosixAbsolute, "/".to_owned())),
        Just((PathSyntaxKind::PosixAbsolute, "relative/path".to_owned())),
        Just((
            PathSyntaxKind::PosixAbsolute,
            "/var/ct/../escape".to_owned()
        )),
        Just((PathSyntaxKind::PosixAbsolute, "/var/ct/./dot".to_owned())),
        Just((PathSyntaxKind::PosixAbsolute, " /var/ct/cas".to_owned())),
        Just((PathSyntaxKind::PosixAbsolute, "/var/ct\0cas".to_owned())),
        Just((
            PathSyntaxKind::PosixAbsolute,
            "/var/ct\\backslash".to_owned()
        )),
        Just((
            PathSyntaxKind::PosixAbsolute,
            format!("/{}", "a".repeat(usize::from(MAX_STORE_ROOT_PATH_BYTES))),
        )),
        Just((PathSyntaxKind::WindowsAbsolute, "C:\\".to_owned())),
        Just((PathSyntaxKind::WindowsAbsolute, "relative\\ct".to_owned())),
        Just((
            PathSyntaxKind::WindowsAbsolute,
            "C:\\ct\\..\\escape".to_owned()
        )),
        Just((
            PathSyntaxKind::WindowsAbsolute,
            "/posix/on/windows".to_owned()
        )),
        Just((PathSyntaxKind::WindowsAbsolute, "1:\\bad-drive".to_owned())),
    ];

    (store_root, invalid_case)
        .prop_map(
            |(store_root, (path_syntax, raw_path))| ValidatedStoreRootPathConstructorParams {
                store_root,
                path_syntax,
                raw_path,
            },
        )
        .boxed()
}

/// Seeded shrinking strategy generating six-root constructor inputs where two distinct `ST-02` store roots coincide after path normalization.
pub fn arb_coinciding_store_root_set_inputs()
-> BoxedStrategy<ValidatedStoreRootSetConstructorParams> {
    let pair_idx = 0..DistinctStoreRootPair::ALL.len();
    let syntax_idx = 0..PathSyntaxKind::ALL.len();

    (pair_idx, syntax_idx)
        .prop_map(|(pair_idx, syntax_idx)| {
            let pair = DistinctStoreRootPair::ALL[pair_idx];
            let path_syntax = PathSyntaxKind::ALL[syntax_idx];
            let (first_root, second_root) = store_root_pair_for_distinct_pair(pair);
            let mut roots: BTreeMap<StoreRootKind, ValidatedStoreRootPath> = BTreeMap::new();
            for root in StoreRootKind::ALL {
                roots.insert(
                    root,
                    build_validated_store_root_path(
                        ValidatedStoreRootPathConstructorParamsOverrides {
                            store_root: Some(root),
                            path_syntax: Some(path_syntax),
                            raw_path: None,
                        },
                    ),
                );
            }
            let colliding_raw = match path_syntax {
                PathSyntaxKind::PosixAbsolute => {
                    format!("{}/", roots[&first_root].raw_path())
                }
                PathSyntaxKind::WindowsAbsolute => {
                    roots[&first_root].raw_path().to_ascii_lowercase()
                }
            };
            roots.insert(
                second_root,
                build_validated_store_root_path(ValidatedStoreRootPathConstructorParamsOverrides {
                    store_root: Some(second_root),
                    path_syntax: Some(path_syntax),
                    raw_path: Some(colliding_raw),
                }),
            );
            ValidatedStoreRootSetConstructorParams { path_syntax, roots }
        })
        .boxed()
}

fn store_root_pair_for_distinct_pair(
    pair: DistinctStoreRootPair,
) -> (StoreRootKind, StoreRootKind) {
    match pair {
        DistinctStoreRootPair::ConfigurationAndPlaintextCas => {
            (StoreRootKind::Config, StoreRootKind::PlaintextCas)
        }
        DistinctStoreRootPair::ConfigurationAndOwnedCiphertext => {
            (StoreRootKind::Config, StoreRootKind::CiphertextStore)
        }
        DistinctStoreRootPair::ConfigurationAndJobStore => {
            (StoreRootKind::Config, StoreRootKind::JobStore)
        }
        DistinctStoreRootPair::ConfigurationAndLogsAndMetrics => {
            (StoreRootKind::Config, StoreRootKind::LogsAndMetrics)
        }
        DistinctStoreRootPair::ConfigurationAndTemporary => {
            (StoreRootKind::Config, StoreRootKind::Temporary)
        }
        DistinctStoreRootPair::PlaintextCasAndOwnedCiphertext => {
            (StoreRootKind::PlaintextCas, StoreRootKind::CiphertextStore)
        }
        DistinctStoreRootPair::PlaintextCasAndJobStore => {
            (StoreRootKind::PlaintextCas, StoreRootKind::JobStore)
        }
        DistinctStoreRootPair::PlaintextCasAndLogsAndMetrics => {
            (StoreRootKind::PlaintextCas, StoreRootKind::LogsAndMetrics)
        }
        DistinctStoreRootPair::PlaintextCasAndTemporary => {
            (StoreRootKind::PlaintextCas, StoreRootKind::Temporary)
        }
        DistinctStoreRootPair::OwnedCiphertextAndJobStore => {
            (StoreRootKind::CiphertextStore, StoreRootKind::JobStore)
        }
        DistinctStoreRootPair::OwnedCiphertextAndLogsAndMetrics => (
            StoreRootKind::CiphertextStore,
            StoreRootKind::LogsAndMetrics,
        ),
        DistinctStoreRootPair::OwnedCiphertextAndTemporary => {
            (StoreRootKind::CiphertextStore, StoreRootKind::Temporary)
        }
        DistinctStoreRootPair::JobStoreAndLogsAndMetrics => {
            (StoreRootKind::JobStore, StoreRootKind::LogsAndMetrics)
        }
        DistinctStoreRootPair::JobStoreAndTemporary => {
            (StoreRootKind::JobStore, StoreRootKind::Temporary)
        }
        DistinctStoreRootPair::LogsAndMetricsAndTemporary => {
            (StoreRootKind::LogsAndMetrics, StoreRootKind::Temporary)
        }
    }
}

/// Seeded shrinking strategy generating raw UTF-8 JSON boundary bytes targeting forbidden settings or protocol-fixed fields.
pub fn arb_forbidden_or_protocol_fixed_json_bytes() -> BoxedStrategy<Vec<u8>> {
    let forbidden = (0..ForbiddenSettingKind::ALL.len()).prop_map(|idx| {
        serde_json::json!({
            "mode": "single_update",
            "key": ForbiddenSettingKind::ALL[idx].name(),
            "value": true,
        })
        .to_string()
        .into_bytes()
    });
    let protocol_fixed = (0..ProtocolFixedFieldKind::ALL.len()).prop_map(|idx| {
        serde_json::json!({
            "mode": "single_update",
            "key": ProtocolFixedFieldKind::ALL[idx].name(),
            "value": 1,
        })
        .to_string()
        .into_bytes()
    });
    prop_oneof![forbidden, protocol_fixed].boxed()
}

/// Seeded shrinking strategy generating malformed untrusted boundary byte payloads refused fail-closed by [`super::admit_settings_mutation`].
pub fn arb_malformed_admission_boundary_bytes() -> BoxedStrategy<Vec<u8>> {
    let empty = Just(Vec::new());
    let over_ceiling = Just(vec![b' '; MAX_RAW_ADMISSION_INPUT_BYTES.saturating_add(1)]);
    let bad_json = prop_oneof![
        Just(b"{not-json".to_vec()),
        Just(b"[]".to_vec()),
        Just(b"42".to_vec()),
        Just(b"{\"mode\":\"unknown\"}".to_vec()),
        Just(b"{\"mode\":\"single_update\",\"key\":\"pin_live_project_artifacts\"}".to_vec()),
        Just(b"{\"mode\":\"single_update\",\"key\":\"pin_live_project_artifacts\",\"value\":true,\"extra\":1}".to_vec()),
        Just(b"{\"mode\":\"full_snapshot\",\"entries\":[]}".to_vec()),
        Just(b"{\"mode\":\"full_snapshot\",\"entries\":[{\"key\":\"pin_live_project_artifacts\",\"value\":true},{\"key\":\"pin_live_project_artifacts\",\"value\":false}]}".to_vec()),
        Just(b"{\"mode\":\"single_update\",\"key\":\"holder_seed\",\"value\":\"deadbeef\"}".to_vec()),
        Just(b"{\"mode\":\"single_update\",\"key\":\"chain_archive_endpoint\",\"value\":\"https://user:pass@archive.example/v1\"}".to_vec()),
        Just(b"{\"mode\":\"single_update\",\"key\":\"consent_website_account_link\",\"value\":\"reserved_unavailable_consent\"}".to_vec()),
        Just(b"{\"mode\":\"single_update\",\"key\":\"privacy_first_run_disclosure_replay\",\"value\":\"disclosure_replay_action\"}".to_vec()),
    ];
    let bad_key = arb_malformed_setting_key().prop_map(|key| {
        serde_json::json!({
            "mode": "single_update",
            "key": key,
            "value": true,
        })
        .to_string()
        .into_bytes()
    });

    prop_oneof![
        empty,
        over_ceiling,
        bad_json,
        bad_key,
        arb_forbidden_or_protocol_fixed_json_bytes(),
    ]
    .boxed()
}

/// Deterministic corpus of valid and malformed UTF-8 JSON boundary inputs seeding `fuzz/fuzz_targets/admission.rs` and replayed in unit tests.
#[must_use]
pub fn admission_fuzz_seed_corpus() -> Vec<Vec<u8>> {
    let snapshot = build_admitted_settings_snapshot(AdmittedSettingsSnapshotOverrides::default());
    let full_snapshot_bytes = serde_json::json!({
        "mode": "full_snapshot",
        "entries": snapshot.to_json_entries(),
    })
    .to_string()
    .into_bytes();

    vec![
        full_snapshot_bytes,
        br#"{"mode":"single_update","key":"pin_live_project_artifacts","value":false}"#.to_vec(),
        br#"{"mode":"single_update","key":"diagnostics_log_level","value":"debug"}"#.to_vec(),
        br#"{"mode":"single_update","key":"disable_hard_zeroization","value":true}"#.to_vec(),
        br#"{"mode":"single_update","key":"piece_group_size","value":4096}"#.to_vec(),
        br#"{"mode":"single_update","key":"holder_seed","value":"raw"}"#.to_vec(),
        br#"{"mode":"single_update","key":"consent_website_account_link","value":"reserved_unavailable_consent"}"#.to_vec(),
        br#"{"mode":"single_update","key":"privacy_first_run_disclosure_replay","value":"disclosure_replay_action"}"#.to_vec(),
        br#"{"mode":"single_update","key":"chain_archive_endpoint","value":"https://user:pass@archive.example/v1"}"#.to_vec(),
        br#"{"mode":"single_update","key":"plaintext_cas_root","value":{"path_syntax":"posix_absolute","path":"/var/ct/../escape"}}"#.to_vec(),
        br#"{"mode":"full_snapshot","entries":[]}"#.to_vec(),
        br#"{truncated"#.to_vec(),
        Vec::new(),
    ]
}
