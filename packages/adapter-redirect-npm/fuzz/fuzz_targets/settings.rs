//! Coverage-guided `libfuzzer-sys` fuzz target exercising `adapter_redirect_npm::settings::admit_npm_redirect_settings_bytes` over untrusted `&[u8]` inputs, seeded from `arb_malformed_npm_redirect_settings_bytes` and `npm_redirect_settings_regression_fixtures` (`XA-01`, `SI-07`, `IC-06`).
//!
//! Configuration: `-max_len=20480 -max_total_time=60 -runs=100000` (bounded per-input length exceeding `MAX_NPM_REDIRECT_SETTINGS_JSON_BYTES` so oversized payloads are exercised alongside valid-size payloads; cadence: on settings-folder revision and release verification; reduced failing cases are persisted in `src/settings/mock.rs::npm_redirect_settings_regression_fixtures`).

#![no_main]

use std::sync::Once;

use adapter_redirect_npm::settings::{
    MAX_NPM_REDIRECT_SETTINGS_JSON_BYTES, NPM_REDIRECT_SETTINGS_SCHEMA_VERSION_V1,
    admit_npm_redirect_settings_bytes, arb_malformed_npm_redirect_settings_bytes,
    npm_redirect_settings_regression_fixtures,
};
use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::TestRunner;

const MAX_FUZZ_INPUT_BYTES: usize = 20_480;
const SEED_SAMPLE_COUNT: usize = 64;

static SEED_CORPUS_REPLAY: Once = Once::new();

fn replay_seeded_corpora_once() {
    SEED_CORPUS_REPLAY.call_once(|| {
        for fixture in npm_redirect_settings_regression_fixtures() {
            let result = admit_npm_redirect_settings_bytes(&fixture);
            assert!(result.is_err());
            if let Err(err) = result {
                let _formatted = err.to_string();
            }
        }
        let mut runner = TestRunner::deterministic();
        let strategy = arb_malformed_npm_redirect_settings_bytes();
        for _ in 0..SEED_SAMPLE_COUNT {
            if let Ok(tree) = strategy.new_tree(&mut runner) {
                let payload = tree.current();
                let result = admit_npm_redirect_settings_bytes(&payload);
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
    let bounded = data.get(..MAX_FUZZ_INPUT_BYTES).unwrap_or(data);
    let result = admit_npm_redirect_settings_bytes(bounded);
    match result {
        Ok(settings) => {
            assert!(bounded.len() <= MAX_NPM_REDIRECT_SETTINGS_JSON_BYTES);
            assert_eq!(
                settings.schema_version(),
                NPM_REDIRECT_SETTINGS_SCHEMA_VERSION_V1
            );
        }
        Err(err) => {
            let _formatted = err.to_string();
        }
    }
});
