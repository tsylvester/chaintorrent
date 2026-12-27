//! Coverage-guided `libfuzzer-sys` fuzz target exercising `adapter_ipc_unix_socket::settings` untrusted raw-byte intake, JSON admission, and closed-set name admission (`XA-01@v2`, `XA-02@v2`, `XA-09@v2`).
//!
//! Configuration: `-max_len=20480 -max_total_time=60 -runs=100000` (exceeding `MAX_UNIX_SOCKET_SETTINGS_JSON_BYTES` so pre-parse truncation/rejection is exercised; seeded from `arb_malformed_unix_socket_settings_bytes` with persisted `unix_socket_ipc_settings_regression_cases` replayed once).

#![no_main]

use std::sync::Once;

use adapter_ipc_unix_socket::settings::{
    AdmitUnixSocketIpcSettingsBytesDepsOverrides, AdmitUnixSocketIpcSettingsBytesParamsOverrides,
    AdmitUnixSocketIpcSettingsDepsOverrides, AdmitUnixSocketIpcSettingsParamsOverrides,
    MAX_UNIX_SOCKET_SETTINGS_JSON_BYTES, UNIX_SOCKET_IPC_MEMBER_IDENTIFIER,
    UNIX_SOCKET_OWNER_ONLY_DIR_MODE, UNIX_SOCKET_OWNER_ONLY_FILE_MODE, UnixSocketSettingsField,
    UnixSocketSettingsSchemaVersion, admit_unix_socket_ipc_settings,
    admit_unix_socket_ipc_settings_bytes, arb_malformed_unix_socket_settings_bytes,
    arb_valid_unix_socket_settings_json, build_admit_unix_socket_ipc_settings_bytes_deps,
    build_admit_unix_socket_ipc_settings_bytes_params, build_admit_unix_socket_ipc_settings_deps,
    build_admit_unix_socket_ipc_settings_params, unix_socket_ipc_settings_regression_cases,
};
use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

const MAX_FUZZ_INPUT_BYTES: usize = 20_480;

static REGRESSION_REPLAY_ONCE: Once = Once::new();

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0xC3_u8; 32];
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
        let deps = build_admit_unix_socket_ipc_settings_bytes_deps(
            AdmitUnixSocketIpcSettingsBytesDepsOverrides::default(),
        );
        let params = build_admit_unix_socket_ipc_settings_bytes_params(
            AdmitUnixSocketIpcSettingsBytesParamsOverrides::default(),
        );
        for case in unix_socket_ipc_settings_regression_cases() {
            assert!(
                admit_unix_socket_ipc_settings_bytes(&deps, params, &case.raw_json_bytes).is_err()
            );
        }
    });
}

fn exercise_closed_identifiers(raw: &[u8]) {
    if let Ok(text) = std::str::from_utf8(raw) {
        assert_eq!(
            UnixSocketSettingsSchemaVersion::try_from_name(text),
            UnixSocketSettingsSchemaVersion::try_from(text),
        );
        assert_eq!(
            UnixSocketSettingsField::try_from_name(text),
            UnixSocketSettingsField::try_from(text),
        );
    }
}

fn exercise_raw_bytes_admission(raw: &[u8]) {
    let deps = build_admit_unix_socket_ipc_settings_bytes_deps(
        AdmitUnixSocketIpcSettingsBytesDepsOverrides::default(),
    );
    let params = build_admit_unix_socket_ipc_settings_bytes_params(
        AdmitUnixSocketIpcSettingsBytesParamsOverrides::default(),
    );
    match admit_unix_socket_ipc_settings_bytes(&deps, params, raw) {
        Ok(settings) => {
            assert!(raw.len() <= MAX_UNIX_SOCKET_SETTINGS_JSON_BYTES);
            assert_eq!(settings.member_id(), UNIX_SOCKET_IPC_MEMBER_IDENTIFIER);
            assert_eq!(
                settings.schema_version(),
                UnixSocketSettingsSchemaVersion::V1
            );
            assert_eq!(
                settings.socket_file_mode(),
                UNIX_SOCKET_OWNER_ONLY_FILE_MODE
            );
            assert_eq!(settings.socket_dir_mode(), UNIX_SOCKET_OWNER_ONLY_DIR_MODE);
        }
        Err(error) => {
            assert!(!error.to_string().is_empty());
        }
    }
}

fn exercise_seeded_generators(seed: &[u8; 32]) {
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, seed),
    );
    if let Ok(tree) = arb_malformed_unix_socket_settings_bytes().new_tree(&mut runner) {
        let deps = build_admit_unix_socket_ipc_settings_bytes_deps(
            AdmitUnixSocketIpcSettingsBytesDepsOverrides::default(),
        );
        let params = build_admit_unix_socket_ipc_settings_bytes_params(
            AdmitUnixSocketIpcSettingsBytesParamsOverrides::default(),
        );
        let malformed = tree.current();
        assert!(admit_unix_socket_ipc_settings_bytes(&deps, params, &malformed).is_err());
    }
    if let Ok(tree) = arb_valid_unix_socket_settings_json().new_tree(&mut runner) {
        let deps = build_admit_unix_socket_ipc_settings_deps(
            AdmitUnixSocketIpcSettingsDepsOverrides::default(),
        );
        let params = build_admit_unix_socket_ipc_settings_params(
            AdmitUnixSocketIpcSettingsParamsOverrides::default(),
        );
        let valid = tree.current();
        assert!(admit_unix_socket_ipc_settings(&deps, params, &valid).is_ok());
    }
}

fuzz_target!(|data: &[u8]| {
    replay_persisted_regressions_once();
    let bounded = data.get(..MAX_FUZZ_INPUT_BYTES).unwrap_or(data);
    let seed = derive_seed_32(bounded);
    exercise_seeded_generators(&seed);
    exercise_closed_identifiers(bounded);
    exercise_raw_bytes_admission(bounded);
});
