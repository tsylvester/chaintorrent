//! Coverage-guided `libfuzzer-sys` fuzz target exercising `adapter_platform_paths_windows::settings::admit_windows_platform_paths_settings_bytes` over untrusted `&[u8]` inputs, seeded from `arb_malformed_windows_settings_json_bytes` and `windows_settings_regression_fixtures` (`XA-01`).
//!
//! Configuration: `-max_len=20480 -max_total_time=60 -runs=100000` (bounded per-input length exceeding `MAX_SETTINGS_JSON_BYTES` so oversized payloads are exercised alongside valid-size payloads; cadence: on settings-folder revision and release verification; reduced failing cases are persisted in `src/settings/mock.rs::windows_settings_regression_fixtures`).

#![no_main]

use std::sync::Once;

use adapter_platform_paths_windows::settings::{
    MAX_SETTINGS_JSON_BYTES, admit_windows_platform_paths_settings_bytes,
    arb_malformed_windows_settings_json_bytes,
    build_admit_windows_platform_paths_settings_bytes_deps,
    build_admit_windows_platform_paths_settings_bytes_params,
    windows_settings_regression_fixtures,
};
use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::TestRunner;

const MAX_FUZZ_INPUT_BYTES: usize = 20_480;
const SEED_SAMPLE_COUNT: usize = 64;

static SEED_CORPUS_REPLAY: Once = Once::new();

fn replay_seeded_corpora_once() {
    SEED_CORPUS_REPLAY.call_once(|| {
        let deps = build_admit_windows_platform_paths_settings_bytes_deps();
        for fixture in windows_settings_regression_fixtures() {
            let result = admit_windows_platform_paths_settings_bytes(
                &deps,
                build_admit_windows_platform_paths_settings_bytes_params(),
                &fixture,
            );
            assert!(result.is_err());
            if let Err(err) = result {
                let _formatted = err.to_string();
            }
        }
        let mut runner = TestRunner::deterministic();
        let strategy = arb_malformed_windows_settings_json_bytes();
        for _ in 0..SEED_SAMPLE_COUNT {
            if let Ok(tree) = strategy.new_tree(&mut runner) {
                let payload = tree.current();
                let result = admit_windows_platform_paths_settings_bytes(
                    &deps,
                    build_admit_windows_platform_paths_settings_bytes_params(),
                    &payload,
                );
                assert!(result.is_err());
                if let Err(err) = result {
                    let _formatted = err.to_string();
                }
            }
        }
    });
}

fuzz_target!(|data: &[u8]| {
    replay_seeded_corpora_once();
    let deps = build_admit_windows_platform_paths_settings_bytes_deps();
    let bounded = data.get(..MAX_FUZZ_INPUT_BYTES).unwrap_or(data);
    let result = admit_windows_platform_paths_settings_bytes(
        &deps,
        build_admit_windows_platform_paths_settings_bytes_params(),
        bounded,
    );
    match result {
        Ok(settings) => {
            assert!(bounded.len() <= MAX_SETTINGS_JSON_BYTES);
            for path in settings.store_root_overrides().values() {
                assert!(usize::from(path.byte_len()) <= usize::from(settings.max_path_bytes()));
            }
        }
        Err(err) => {
            let _formatted = err.to_string();
        }
    }
});
