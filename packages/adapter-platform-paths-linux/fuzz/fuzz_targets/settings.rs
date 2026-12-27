//! Coverage-guided `libfuzzer-sys` fuzz target exercising `adapter_platform_paths_linux::settings::admit_linux_platform_paths_settings_bytes` over untrusted `&[u8]` inputs, seeded from `arb_malformed_linux_settings_json_bytes` and `FUZZ_REGRESSION_FIXTURES` (`XA-01`).
//!
//! Configuration: `-max_len=16448 -max_total_time=60 -runs=100000` (bounded per-input length slightly above `MAX_SETTINGS_JSON_BYTES` and bounded run/duration budget; reduced failing cases are persisted in `src/settings/mock.rs::FUZZ_REGRESSION_FIXTURES` and replayed by unit tests).

#![no_main]

use std::sync::Once;

use adapter_platform_paths_linux::settings::{
    AdmitLinuxPlatformPathsSettingsBytesDepsOverrides,
    AdmitLinuxPlatformPathsSettingsBytesParamsOverrides, FUZZ_REGRESSION_FIXTURES,
    LINUX_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION, MAX_SETTINGS_JSON_BYTES,
    admit_linux_platform_paths_settings_bytes, arb_malformed_linux_settings_json_bytes,
    build_admit_linux_platform_paths_settings_bytes_deps,
    build_admit_linux_platform_paths_settings_bytes_params,
};
use libfuzzer_sys::fuzz_target;
use proptest::test_runner::{Config, TestRunner};

const MAX_FUZZ_INPUT_BYTES: usize = MAX_SETTINGS_JSON_BYTES + 64;
const SEED_PROPTEST_CASES: u32 = 32;

static SEED_CORPUS_REPLAY: Once = Once::new();

fn replay_seeded_corpus_once() {
    SEED_CORPUS_REPLAY.call_once(|| {
        let deps = build_admit_linux_platform_paths_settings_bytes_deps(
            AdmitLinuxPlatformPathsSettingsBytesDepsOverrides::default(),
        );
        let params = build_admit_linux_platform_paths_settings_bytes_params(
            AdmitLinuxPlatformPathsSettingsBytesParamsOverrides::default(),
        );
        for fixture in FUZZ_REGRESSION_FIXTURES {
            let res = admit_linux_platform_paths_settings_bytes(&deps, params, fixture);
            assert!(res.is_err());
            if let Err(err) = res {
                let _rendered = err.to_string();
            }
        }
        let mut runner = TestRunner::new(Config {
            cases: SEED_PROPTEST_CASES,
            ..Config::default()
        });
        let strategy = arb_malformed_linux_settings_json_bytes();
        let _ = runner.run(&strategy, |bytes| {
            let res = admit_linux_platform_paths_settings_bytes(&deps, params, &bytes);
            assert!(res.is_err());
            if let Err(err) = res {
                let _rendered = err.to_string();
            }
            Ok(())
        });
    });
}

fuzz_target!(|data: &[u8]| {
    replay_seeded_corpus_once();
    let deps = build_admit_linux_platform_paths_settings_bytes_deps(
        AdmitLinuxPlatformPathsSettingsBytesDepsOverrides::default(),
    );
    let params = build_admit_linux_platform_paths_settings_bytes_params(
        AdmitLinuxPlatformPathsSettingsBytesParamsOverrides::default(),
    );
    let bounded = data.get(..MAX_FUZZ_INPUT_BYTES).unwrap_or(data);
    match admit_linux_platform_paths_settings_bytes(&deps, params, bounded) {
        Ok(settings) => {
            assert_eq!(
                settings.schema_version(),
                LINUX_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION
            );
        }
        Err(err) => {
            let rendered = err.to_string();
            assert!(!rendered.is_empty());
        }
    }
});
