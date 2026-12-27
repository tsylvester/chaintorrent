//! Coverage-guided `libfuzzer-sys` fuzz target exercising `adapter_firewall_macos::settings` across `admit_macos_firewall_settings` and closed-set `try_from_name` / `try_from_wire_code` admission (`XA-01`, `SI-19`, `ST-06`).
//!
//! Configuration: `-max_len=16384 -runs=100000 -max_total_time=60` (`MAX_FUZZ_INPUT_BYTES = 16_384` strictly exceeds `MAX_MACOS_SETTINGS_DOCUMENT_BYTES = 8_192` so both in-ceiling and over-ceiling documents execute; seeded from `arb_malformed_macos_firewall_settings_json_value`, `arb_malformed_macos_firewall_settings_json_bytes`, and `MACOS_FIREWALL_SETTINGS_REGRESSION_CASES`; cadence restricted to `orchestrate`-dispatched `run-checks` fuzz runs).

#![no_main]

use std::sync::Once;

use adapter_firewall_macos::settings::{
    AdmitMacosFirewallSettingsDepsOverrides, AdmitMacosFirewallSettingsParamsOverrides,
    MACOS_FIREWALL_PLATFORM, MACOS_FIREWALL_SETTINGS_REGRESSION_CASES, MacosFirewallBackendMode,
    MacosFirewallSettingsDomain, MacosFirewallSettingsField, admit_macos_firewall_settings,
    arb_malformed_macos_firewall_settings_json_bytes,
    arb_malformed_macos_firewall_settings_json_value, build_admit_macos_firewall_settings_deps,
    build_admit_macos_firewall_settings_params,
};
use libfuzzer_sys::fuzz_target;
use proptest::test_runner::{Config, TestRunner};

const MAX_FUZZ_INPUT_BYTES: usize = 16_384;
const SEED_PROPTEST_CASES: u32 = 32;

static SEED_CORPUS_REPLAY: Once = Once::new();

fn replay_seeded_corpus_once() {
    SEED_CORPUS_REPLAY.call_once(|| {
        let deps = build_admit_macos_firewall_settings_deps(
            AdmitMacosFirewallSettingsDepsOverrides::default(),
        );
        let params = build_admit_macos_firewall_settings_params(
            AdmitMacosFirewallSettingsParamsOverrides::default(),
        );

        for case in MACOS_FIREWALL_SETTINGS_REGRESSION_CASES {
            if let Ok(value) = serde_json::from_slice::<serde_json::Value>(case.raw_bytes) {
                let res = admit_macos_firewall_settings(&deps, params, value);
                assert!(res.is_err());
                if let Err(err) = res {
                    assert!(!err.to_string().is_empty());
                }
            }
        }

        let mut runner = TestRunner::new(Config {
            cases: SEED_PROPTEST_CASES,
            ..Config::default()
        });
        let value_replay = runner.run(
            &arb_malformed_macos_firewall_settings_json_value(),
            |value| {
                let res = admit_macos_firewall_settings(&deps, params, value);
                assert!(res.is_err());
                if let Err(err) = res {
                    assert!(!err.to_string().is_empty());
                }
                Ok(())
            },
        );
        assert!(value_replay.is_ok());

        let bytes_replay = runner.run(
            &arb_malformed_macos_firewall_settings_json_bytes(),
            |bytes| {
                if let Ok(value) = serde_json::from_slice::<serde_json::Value>(&bytes) {
                    let res = admit_macos_firewall_settings(&deps, params, value);
                    assert!(res.is_err());
                    if let Err(err) = res {
                        assert!(!err.to_string().is_empty());
                    }
                }
                Ok(())
            },
        );
        assert!(bytes_replay.is_ok());
    });
}

fuzz_target!(|data: &[u8]| {
    replay_seeded_corpus_once();

    let bounded = data.get(..MAX_FUZZ_INPUT_BYTES).unwrap_or(data);

    if let Ok(value) = serde_json::from_slice::<serde_json::Value>(bounded) {
        let deps = build_admit_macos_firewall_settings_deps(
            AdmitMacosFirewallSettingsDepsOverrides::default(),
        );
        let params = build_admit_macos_firewall_settings_params(
            AdmitMacosFirewallSettingsParamsOverrides::default(),
        );
        match admit_macos_firewall_settings(&deps, params, value) {
            Ok(settings) => {
                assert_eq!(settings.platform(), MACOS_FIREWALL_PLATFORM);
            }
            Err(err) => {
                assert!(!err.to_string().is_empty());
            }
        }
    }

    if let Some(&first_byte) = bounded.first() {
        let _ = MacosFirewallSettingsDomain::try_from_wire_code(first_byte);
        let _ = MacosFirewallSettingsField::try_from_wire_code(first_byte);
        let _ = MacosFirewallBackendMode::try_from_wire_code(first_byte);
    }

    if let Ok(text) = std::str::from_utf8(bounded) {
        let _ = MacosFirewallSettingsDomain::try_from_name(text);
        let _ = MacosFirewallSettingsField::try_from_name(text);
        let _ = MacosFirewallBackendMode::try_from_name(text);
    }
});
