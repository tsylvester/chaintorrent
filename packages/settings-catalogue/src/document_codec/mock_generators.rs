//! Seeded shrinking `proptest` valid-document and malformed-document generators plus deterministic fuzz seed corpus in [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::SecretMaterialKind;
use proptest::prelude::*;
use serde_json::{Map, Value, json};

use crate::admission::{
    MAX_ADMISSION_SNAPSHOT_ENTRIES, MAX_SETTING_KEY_BYTES, SecretKeyPatternKind,
};
use crate::declaration::{
    ForbiddenSettingKind, LogLevelIdentifier, ProtocolFixedFieldKind, SettingIdentifier,
    SettingsDocumentVersion,
};

use super::interface::{
    MAX_SETTINGS_DOCUMENT_JSON_DEPTH, SETTINGS_DOCUMENT_PEM_PRIVATE_KEY_MARKERS,
    STANDARD_SETTINGS_DOCUMENT_BYTES, SettingsDocumentKind,
};
use super::mock::{
    DEFAULT_EXPORTED_AT_UNIX_MILLIS, EncodedSettingsDocumentConstructorParamsOverrides,
    build_encoded_settings_document,
};

fn build_v1_envelope_bytes(kind: SettingsDocumentKind, ts: u64, entries: Value) -> Vec<u8> {
    json!({
        "schema_version": SettingsDocumentVersion::V1.name(),
        "document_kind": kind.name(),
        "exported_at_unix_millis": ts,
        "entries": entries,
    })
    .to_string()
    .into_bytes()
}

/// Seeded shrinking strategy generating valid UTF-8 V1 JSON settings documents admitted by [`super::import_settings_document`].
pub fn arb_valid_settings_document_bytes() -> BoxedStrategy<Vec<u8>> {
    let kind_strategy =
        (0..SettingsDocumentKind::ALL.len()).prop_map(|i| SettingsDocumentKind::ALL[i]);
    let ts_strategy = 1_u64..=4_102_444_800_000_u64;

    let single_bool = (
        kind_strategy.clone(),
        ts_strategy.clone(),
        prop_oneof![
            Just(SettingIdentifier::PinLiveProjectArtifacts),
            Just(SettingIdentifier::WarnBeforeNonReauthorizableEviction),
            Just(SettingIdentifier::SeedingPauseOnBattery),
            Just(SettingIdentifier::SeedingPauseOnMeteredConnection),
        ],
        any::<bool>(),
    )
        .prop_map(|(kind, ts, setting, flag)| {
            build_v1_envelope_bytes(
                kind,
                ts,
                json!([
                    {
                        "key": setting.name(),
                        "value": flag,
                    }
                ]),
            )
        });

    let log_and_retention = (
        kind_strategy.clone(),
        ts_strategy.clone(),
        0..LogLevelIdentifier::ALL.len(),
        1_u32..=8_760_u32,
    )
        .prop_map(|(kind, ts, level_idx, hours)| {
            let level = LogLevelIdentifier::ALL[level_idx];
            build_v1_envelope_bytes(
                kind,
                ts,
                json!([
                    {
                        "key": SettingIdentifier::DiagnosticsLogLevel.name(),
                        "value": level.name(),
                    },
                    {
                        "key": SettingIdentifier::DiagnosticsMetricsRetention.name(),
                        "value": hours,
                    }
                ]),
            )
        });

    let job_concurrency =
        (kind_strategy, ts_strategy, 1_u16..=128_u16).prop_map(|(kind, ts, jobs)| {
            build_v1_envelope_bytes(
                kind,
                ts,
                json!([
                    {
                        "key": SettingIdentifier::AdvancedJobConcurrency.name(),
                        "value": jobs,
                    }
                ]),
            )
        });

    prop_oneof![single_bool, log_and_retention, job_concurrency].boxed()
}

/// Seeded shrinking strategy generating UTF-8 byte payloads strictly exceeding [`STANDARD_SETTINGS_DOCUMENT_BYTES`].
pub fn arb_oversized_settings_document_bytes() -> BoxedStrategy<Vec<u8>> {
    let min_len = usize::try_from(STANDARD_SETTINGS_DOCUMENT_BYTES)
        .expect("u32 fits in usize")
        .saturating_add(1);
    let max_extra = 512_usize;
    (0_usize..=max_extra, any::<u8>())
        .prop_map(move |(extra, byte)| {
            let fill = if byte.is_ascii_alphanumeric() {
                byte
            } else {
                b'x'
            };
            vec![fill; min_len.saturating_add(extra)]
        })
        .boxed()
}

/// Seeded shrinking strategy generating V1-shaped JSON documents carrying unrecognized or future `"schema_version"` strings.
pub fn arb_unsupported_version_document_bytes() -> BoxedStrategy<Vec<u8>> {
    let version = prop_oneof![
        Just("v2".to_owned()),
        Just("v3".to_owned()),
        Just("v99".to_owned()),
        Just("v0".to_owned()),
        Just("V1".to_owned()),
        Just("1.0".to_owned()),
        Just(String::new()),
        "v[2-9][0-9]{0,2}".prop_map(|s| s),
    ];
    version
        .prop_map(|ver| {
            json!({
                "schema_version": ver,
                "document_kind": SettingsDocumentKind::Export.name(),
                "exported_at_unix_millis": DEFAULT_EXPORTED_AT_UNIX_MILLIS,
                "entries": [
                    {
                        "key": SettingIdentifier::PinLiveProjectArtifacts.name(),
                        "value": true,
                    }
                ]
            })
            .to_string()
            .into_bytes()
        })
        .boxed()
}

/// Seeded shrinking strategy generating JSON documents embedding secret keys, PEM private-key blocks, or HTTP(S) authority `@` credentials.
pub fn arb_secret_bearing_document_bytes() -> BoxedStrategy<Vec<u8>> {
    let secret_root_key = (0..SecretKeyPatternKind::ALL.len()).prop_map(|idx| {
        let key = SecretKeyPatternKind::ALL[idx].name();
        let mut root = Map::new();
        root.insert(
            "schema_version".to_owned(),
            Value::String(SettingsDocumentVersion::V1.name().to_owned()),
        );
        root.insert(
            "document_kind".to_owned(),
            Value::String(SettingsDocumentKind::Export.name().to_owned()),
        );
        root.insert(
            "exported_at_unix_millis".to_owned(),
            Value::from(DEFAULT_EXPORTED_AT_UNIX_MILLIS),
        );
        root.insert(
            "entries".to_owned(),
            json!([{ "key": SettingIdentifier::PinLiveProjectArtifacts.name(), "value": true }]),
        );
        root.insert(key.to_owned(), Value::String("redacted".to_owned()));
        Value::Object(root).to_string().into_bytes()
    });

    let secret_material_entry_key = (0..SecretMaterialKind::ALL.len()).prop_map(|idx| {
        let key = SecretMaterialKind::ALL[idx].name();
        build_v1_envelope_bytes(
            SettingsDocumentKind::Export,
            DEFAULT_EXPORTED_AT_UNIX_MILLIS,
            json!([{ "key": key, "value": "00" }]),
        )
    });

    let pem_marker = (0..SETTINGS_DOCUMENT_PEM_PRIVATE_KEY_MARKERS.len()).prop_map(|idx| {
        let marker = SETTINGS_DOCUMENT_PEM_PRIVATE_KEY_MARKERS[idx];
        build_v1_envelope_bytes(
            SettingsDocumentKind::Export,
            DEFAULT_EXPORTED_AT_UNIX_MILLIS,
            json!([
                {
                    "key": SettingIdentifier::ConfigDirectoryRoot.name(),
                    "value": {
                        "path_syntax": "posix_absolute",
                        "path": format!("/var/ct/{marker}"),
                    }
                }
            ]),
        )
    });

    let credential_url = prop_oneof![
        Just("https://user:pass@rpc.example.com/v1"),
        Just("http://admin:token@127.0.0.1:8080/api"),
        Just("HTTPS://token@archive.example.org"),
    ]
    .prop_map(|url| {
        build_v1_envelope_bytes(
            SettingsDocumentKind::Export,
            DEFAULT_EXPORTED_AT_UNIX_MILLIS,
            json!([
                {
                    "key": SettingIdentifier::ChainArchiveEndpoint.name(),
                    "value": url,
                }
            ]),
        )
    });

    prop_oneof![
        secret_root_key,
        secret_material_entry_key,
        pem_marker,
        credential_url,
    ]
    .boxed()
}

/// Seeded shrinking strategy generating JSON documents targeting specification-forbidden settings or protocol-fixed fields.
pub fn arb_forbidden_or_protocol_fixed_document_bytes() -> BoxedStrategy<Vec<u8>> {
    let forbidden_entry = (0..ForbiddenSettingKind::ALL.len()).prop_map(|idx| {
        let key = ForbiddenSettingKind::ALL[idx].name();
        build_v1_envelope_bytes(
            SettingsDocumentKind::Export,
            DEFAULT_EXPORTED_AT_UNIX_MILLIS,
            json!([{ "key": key, "value": true }]),
        )
    });

    let protocol_fixed_entry = (0..ProtocolFixedFieldKind::ALL.len()).prop_map(|idx| {
        let key = ProtocolFixedFieldKind::ALL[idx].name();
        build_v1_envelope_bytes(
            SettingsDocumentKind::Backup,
            DEFAULT_EXPORTED_AT_UNIX_MILLIS,
            json!([{ "key": key, "value": 42 }]),
        )
    });

    let forbidden_root = (0..ForbiddenSettingKind::ALL.len()).prop_map(|idx| {
        let key = ForbiddenSettingKind::ALL[idx].name();
        let mut root = Map::new();
        root.insert(
            "schema_version".to_owned(),
            Value::String(SettingsDocumentVersion::V1.name().to_owned()),
        );
        root.insert(
            "document_kind".to_owned(),
            Value::String(SettingsDocumentKind::Backup.name().to_owned()),
        );
        root.insert(
            "exported_at_unix_millis".to_owned(),
            Value::from(DEFAULT_EXPORTED_AT_UNIX_MILLIS),
        );
        root.insert(
            "entries".to_owned(),
            json!([{ "key": SettingIdentifier::PinLiveProjectArtifacts.name(), "value": true }]),
        );
        root.insert(key.to_owned(), Value::Bool(true));
        Value::Object(root).to_string().into_bytes()
    });

    let protocol_fixed_root = (0..ProtocolFixedFieldKind::ALL.len()).prop_map(|idx| {
        let key = ProtocolFixedFieldKind::ALL[idx].name();
        let mut root = Map::new();
        root.insert(
            "schema_version".to_owned(),
            Value::String(SettingsDocumentVersion::V1.name().to_owned()),
        );
        root.insert(
            "document_kind".to_owned(),
            Value::String(SettingsDocumentKind::Export.name().to_owned()),
        );
        root.insert(
            "exported_at_unix_millis".to_owned(),
            Value::from(DEFAULT_EXPORTED_AT_UNIX_MILLIS),
        );
        root.insert(
            "entries".to_owned(),
            json!([{ "key": SettingIdentifier::PinLiveProjectArtifacts.name(), "value": true }]),
        );
        root.insert(key.to_owned(), Value::from(1));
        Value::Object(root).to_string().into_bytes()
    });

    prop_oneof![
        forbidden_entry,
        protocol_fixed_entry,
        forbidden_root,
        protocol_fixed_root,
    ]
    .boxed()
}

/// Seeded shrinking strategy generating syntactically or structurally malformed settings documents refused fail-closed.
pub fn arb_malformed_settings_document_bytes() -> BoxedStrategy<Vec<u8>> {
    let deep_nested = {
        let mut val = Value::Bool(true);
        for _ in 0..=MAX_SETTINGS_DOCUMENT_JSON_DEPTH.saturating_add(2) {
            val = Value::Array(vec![val]);
        }
        build_v1_envelope_bytes(
            SettingsDocumentKind::Export,
            DEFAULT_EXPORTED_AT_UNIX_MILLIS,
            json!([{ "key": SettingIdentifier::PinLiveProjectArtifacts.name(), "value": val }]),
        )
    };
    let too_many_entries = {
        let list: Vec<Value> = (0..=MAX_ADMISSION_SNAPSHOT_ENTRIES)
            .map(|_| {
                json!({
                    "key": SettingIdentifier::PinLiveProjectArtifacts.name(),
                    "value": true,
                })
            })
            .collect();
        build_v1_envelope_bytes(
            SettingsDocumentKind::Export,
            DEFAULT_EXPORTED_AT_UNIX_MILLIS,
            Value::Array(list),
        )
    };
    let oversized_key = "k".repeat(MAX_SETTING_KEY_BYTES.saturating_add(1));

    prop_oneof![
        Just(Vec::new()),
        Just(b"{not-valid-json".to_vec()),
        Just(b"\xFF\xFE\x00".to_vec()),
        Just(b"[1, 2, 3]".to_vec()),
        Just(b"\"bare_string\"".to_vec()),
        Just(b"{}".to_vec()),
        Just(
            json!({
                "schema_version": "v1",
                "document_kind": "unknown_kind",
                "exported_at_unix_millis": DEFAULT_EXPORTED_AT_UNIX_MILLIS,
                "entries": [{ "key": "pin_live_project_artifacts", "value": true }]
            })
            .to_string()
            .into_bytes()
        ),
        Just(
            json!({
                "schema_version": "v1",
                "document_kind": "export",
                "exported_at_unix_millis": 0,
                "entries": [{ "key": "pin_live_project_artifacts", "value": true }]
            })
            .to_string()
            .into_bytes()
        ),
        Just(build_v1_envelope_bytes(
            SettingsDocumentKind::Export,
            DEFAULT_EXPORTED_AT_UNIX_MILLIS,
            json!([]),
        )),
        Just(build_v1_envelope_bytes(
            SettingsDocumentKind::Export,
            DEFAULT_EXPORTED_AT_UNIX_MILLIS,
            json!([
                { "key": "pin_live_project_artifacts", "value": true },
                { "key": "pin_live_project_artifacts", "value": false }
            ]),
        )),
        Just(build_v1_envelope_bytes(
            SettingsDocumentKind::Export,
            DEFAULT_EXPORTED_AT_UNIX_MILLIS,
            json!([{ "key": "nonexistent_setting_key", "value": true }]),
        )),
        Just(build_v1_envelope_bytes(
            SettingsDocumentKind::Export,
            DEFAULT_EXPORTED_AT_UNIX_MILLIS,
            json!([{ "key": oversized_key, "value": true }]),
        )),
        Just(build_v1_envelope_bytes(
            SettingsDocumentKind::Export,
            DEFAULT_EXPORTED_AT_UNIX_MILLIS,
            json!([{ "key": "pin_live_project_artifacts", "value": "not_a_bool" }]),
        )),
        Just(build_v1_envelope_bytes(
            SettingsDocumentKind::Export,
            DEFAULT_EXPORTED_AT_UNIX_MILLIS,
            json!([{ "key": "pin_live_project_artifacts", "value": true, "extra": 1 }]),
        )),
        Just(deep_nested),
        Just(too_many_entries),
    ]
    .boxed()
}

/// Deterministic fuzz seed corpus covering valid V1 backup/export documents (first 3 entries) and every refusal class.
#[must_use]
pub fn document_codec_fuzz_seed_corpus() -> Vec<Vec<u8>> {
    let valid_export = build_encoded_settings_document(
        EncodedSettingsDocumentConstructorParamsOverrides::default(),
    )
    .into_bytes();
    let valid_backup =
        build_encoded_settings_document(EncodedSettingsDocumentConstructorParamsOverrides {
            document_kind: Some(SettingsDocumentKind::Backup),
            ..Default::default()
        })
        .into_bytes();
    let valid_minimal = build_v1_envelope_bytes(
        SettingsDocumentKind::Export,
        DEFAULT_EXPORTED_AT_UNIX_MILLIS,
        json!([
            {
                "key": SettingIdentifier::PinLiveProjectArtifacts.name(),
                "value": true,
            }
        ]),
    );

    let mut deep = Value::Bool(true);
    for _ in 0..=MAX_SETTINGS_DOCUMENT_JSON_DEPTH.saturating_add(1) {
        deep = Value::Array(vec![deep]);
    }

    vec![
        valid_export,
        valid_backup,
        valid_minimal,
        Vec::new(),
        vec![
            b'a';
            usize::try_from(STANDARD_SETTINGS_DOCUMENT_BYTES)
                .expect("fits")
                .saturating_add(1)
        ],
        b"{malformed".to_vec(),
        b"[]".to_vec(),
        json!({
            "schema_version": "v2",
            "document_kind": "export",
            "exported_at_unix_millis": DEFAULT_EXPORTED_AT_UNIX_MILLIS,
            "entries": [{ "key": "pin_live_project_artifacts", "value": true }]
        })
        .to_string()
        .into_bytes(),
        json!({
            "schema_version": "v1",
            "document_kind": "backup",
            "exported_at_unix_millis": 0,
            "entries": [{ "key": "pin_live_project_artifacts", "value": true }]
        })
        .to_string()
        .into_bytes(),
        build_v1_envelope_bytes(
            SettingsDocumentKind::Export,
            DEFAULT_EXPORTED_AT_UNIX_MILLIS,
            json!([{ "key": "piece_group_key", "value": "00" }]),
        ),
        build_v1_envelope_bytes(
            SettingsDocumentKind::Export,
            DEFAULT_EXPORTED_AT_UNIX_MILLIS,
            json!([{ "key": "chain_archive_endpoint", "value": "https://u:p@example.com/v1" }]),
        ),
        build_v1_envelope_bytes(
            SettingsDocumentKind::Export,
            DEFAULT_EXPORTED_AT_UNIX_MILLIS,
            json!([
                {
                    "key": "config_directory_root",
                    "value": {
                        "path_syntax": "posix_absolute",
                        "path": format!("/var/ct/{}", SETTINGS_DOCUMENT_PEM_PRIVATE_KEY_MARKERS[0]),
                    }
                }
            ]),
        ),
        build_v1_envelope_bytes(
            SettingsDocumentKind::Export,
            DEFAULT_EXPORTED_AT_UNIX_MILLIS,
            json!([{ "key": "disable_hard_zeroization", "value": true }]),
        ),
        build_v1_envelope_bytes(
            SettingsDocumentKind::Export,
            DEFAULT_EXPORTED_AT_UNIX_MILLIS,
            json!([{ "key": "piece_group_size", "value": 4096 }]),
        ),
        build_v1_envelope_bytes(
            SettingsDocumentKind::Export,
            DEFAULT_EXPORTED_AT_UNIX_MILLIS,
            json!([{ "key": "pin_live_project_artifacts", "value": deep }]),
        ),
        build_v1_envelope_bytes(
            SettingsDocumentKind::Export,
            DEFAULT_EXPORTED_AT_UNIX_MILLIS,
            json!([
                { "key": "pin_live_project_artifacts", "value": true },
                { "key": "pin_live_project_artifacts", "value": false }
            ]),
        ),
    ]
}
