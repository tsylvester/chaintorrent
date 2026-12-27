//! Coverage-guided `libfuzzer-sys` fuzz target exercising `adapter_ipc_named_pipe::settings` untrusted boundary intakes (`admit_named_pipe_ipc_settings_bytes`, `NamedPipeSettingsSchemaVersion::try_from_name`, and `NamedPipeSettingsField::try_from_name`), seeded from `persisted_malformed_settings_bytes_fixtures`, `generate_malformed_named_pipe_settings_bytes`, and `generate_valid_named_pipe_settings_documents`.
//!
//! Configuration: `-max_len=16640 -max_total_time=60 -runs=100000` (bounded per-input length slightly above `16 KiB` to exercise the pre-parse ceiling, with bounded run/duration budget; reduced failing cases are persisted as unit-test regression fixtures in `src/settings/mock_generators.rs`).

#![no_main]

use std::error::Error;
use std::sync::Once;

use adapter_ipc_named_pipe::settings::{
    AdmitNamedPipeIpcSettingsBytesDepsOverrides, AdmitNamedPipeIpcSettingsBytesParamsOverrides,
    AdmitNamedPipeIpcSettingsDepsOverrides, AdmitNamedPipeIpcSettingsParamsOverrides,
    MAX_NAMED_PIPE_SETTINGS_JSON_BYTES, NAMED_PIPE_FIRST_INSTANCE_EXCLUSIVE,
    NAMED_PIPE_OWNER_ONLY_SDDL, NAMED_PIPE_PATH_PREFIX, NAMED_PIPE_REJECT_REMOTE_CLIENTS,
    NamedPipeIpcSettingsError, NamedPipeSettingsField, NamedPipeSettingsSchemaVersion,
    admit_named_pipe_ipc_settings, admit_named_pipe_ipc_settings_bytes,
    build_admit_named_pipe_ipc_settings_bytes_deps,
    build_admit_named_pipe_ipc_settings_bytes_params, build_admit_named_pipe_ipc_settings_deps,
    build_admit_named_pipe_ipc_settings_params, generate_malformed_named_pipe_settings_bytes,
    generate_valid_named_pipe_settings_documents, persisted_malformed_settings_bytes_fixtures,
};
use ipc_port::declaration::{IpcDeclarationError, IpcIdentifier};
use libfuzzer_sys::fuzz_target;

const MAX_FUZZ_INPUT_BYTES: usize = 16_640;
const SEED_MALFORMED_CORPUS: u64 = 0x919E_F022_0001;

static SEED_CORPUS_REPLAY: Once = Once::new();

fn replay_seeded_corpora_once() {
    SEED_CORPUS_REPLAY.call_once(|| {
        let json_deps = build_admit_named_pipe_ipc_settings_deps(
            AdmitNamedPipeIpcSettingsDepsOverrides::default(),
        );
        let json_params = build_admit_named_pipe_ipc_settings_params(
            AdmitNamedPipeIpcSettingsParamsOverrides::default(),
        );
        let bytes_deps = build_admit_named_pipe_ipc_settings_bytes_deps(
            AdmitNamedPipeIpcSettingsBytesDepsOverrides::default(),
        );
        let bytes_params = build_admit_named_pipe_ipc_settings_bytes_params(
            AdmitNamedPipeIpcSettingsBytesParamsOverrides::default(),
        );

        for valid in generate_valid_named_pipe_settings_documents() {
            let admitted = admit_named_pipe_ipc_settings(&json_deps, json_params, &valid.document)
                .expect("seeded valid settings document admits cleanly");
            assert_eq!(admitted.member_id(), IpcIdentifier::NamedPipe);
            assert_eq!(admitted.max_caller_authority_tier(), valid.tier);
            assert_eq!(admitted.control_auth_mechanism(), valid.mechanism);
        }

        for fixture in persisted_malformed_settings_bytes_fixtures() {
            let refused =
                admit_named_pipe_ipc_settings_bytes(&bytes_deps, bytes_params, &fixture.raw_bytes);
            assert!(refused.is_err());
        }

        for sample in generate_malformed_named_pipe_settings_bytes(SEED_MALFORMED_CORPUS, 32) {
            let refused =
                admit_named_pipe_ipc_settings_bytes(&bytes_deps, bytes_params, &sample.raw_bytes);
            assert!(refused.is_err());
        }
    });
}

fn exercise_closed_set_boundaries(raw: &[u8]) {
    if let Ok(text) = std::str::from_utf8(raw) {
        match NamedPipeSettingsSchemaVersion::try_from_name(text) {
            Ok(ver) => assert_eq!(ver.name(), text),
            Err(err) => assert_eq!(err, NamedPipeIpcSettingsError::UnsupportedSchemaVersion),
        }
        match NamedPipeSettingsField::try_from_name(text) {
            Ok(field) => assert_eq!(field.name(), text),
            Err(err) => assert_eq!(err, NamedPipeIpcSettingsError::UnknownSettingsField),
        }
    }
}

fn exercise_bytes_admission(raw: &[u8]) {
    let deps = build_admit_named_pipe_ipc_settings_bytes_deps(
        AdmitNamedPipeIpcSettingsBytesDepsOverrides::default(),
    );
    let params = build_admit_named_pipe_ipc_settings_bytes_params(
        AdmitNamedPipeIpcSettingsBytesParamsOverrides::default(),
    );
    match admit_named_pipe_ipc_settings_bytes(&deps, params, raw) {
        Ok(settings) => {
            assert!(!raw.is_empty());
            assert!(raw.len() <= MAX_NAMED_PIPE_SETTINGS_JSON_BYTES);
            assert_eq!(settings.member_id(), IpcIdentifier::NamedPipe);
            assert_eq!(settings.pipe_path_prefix(), NAMED_PIPE_PATH_PREFIX);
            assert_eq!(settings.owner_only_sddl(), NAMED_PIPE_OWNER_ONLY_SDDL);
            assert_eq!(
                settings.reject_remote_clients(),
                NAMED_PIPE_REJECT_REMOTE_CLIENTS
            );
            assert_eq!(
                settings.first_instance_exclusive(),
                NAMED_PIPE_FIRST_INSTANCE_EXCLUSIVE
            );
        }
        Err(err) => {
            let formatted = err.to_string();
            assert!(!formatted.is_empty());
            if let NamedPipeIpcSettingsError::Declaration(expected) = &err {
                let recovered = err
                    .source()
                    .and_then(|src| src.downcast_ref::<IpcDeclarationError>());
                assert_eq!(recovered, Some(expected));
            }
        }
    }
}

fuzz_target!(|data: &[u8]| {
    replay_seeded_corpora_once();
    let bounded = data.get(..MAX_FUZZ_INPUT_BYTES).unwrap_or(data);
    exercise_closed_set_boundaries(bounded);
    exercise_bytes_admission(bounded);
});
