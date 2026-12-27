//! Coverage-guided `libfuzzer-sys` fuzz target exercising `adapter_firewall_windows::settings` boundary admissions (`admit_windows_firewall_settings` and `try_from_name` / `try_from_wire_code` across `WindowsFirewallProfileScope`, `WindowsFirewallSettingsField`, and `WindowsFirewallSettingsDomain`), seeded from `arb_malformed_windows_firewall_settings_json` and persisted `WindowsFirewallSettingsRegressionCase` fixtures (`XA-01`, `SI-19`, `ST-06`).
//!
//! Configuration: `-max_len=8192 -max_total_time=30 -runs=65536`, cadence: owned exclusively by `orchestrate`-dispatched `run-checks`.

#![no_main]

use std::error::Error;
use std::sync::Once;

use adapter_firewall_windows::settings::{
    AdmitWindowsFirewallSettingsDepsOverrides, AdmitWindowsFirewallSettingsParamsOverrides,
    MAX_WINDOWS_FIREWALL_CALL_DEADLINE_MILLIS, MAX_WINDOWS_FIREWALL_EXPLICIT_RANGE_PORTS,
    MAX_WINDOWS_FIREWALL_RULE_PREFIX_BYTES, MIN_WINDOWS_FIREWALL_CALL_DEADLINE_MILLIS,
    WINDOWS_FIREWALL_SETTINGS_SCHEMA_VERSION, WINDOWS_FIREWALL_TARGET_PLATFORM,
    WindowsFirewallProfileScope, WindowsFirewallSettingsDomain, WindowsFirewallSettingsError,
    WindowsFirewallSettingsField, admit_windows_firewall_settings,
    arb_malformed_windows_firewall_settings_json, build_admit_windows_firewall_settings_deps,
    build_admit_windows_firewall_settings_params,
    build_valid_windows_firewall_settings_json_profiles,
    persisted_windows_firewall_settings_regression_cases,
};
use firewall_port::declaration::FirewallDeclarationError;
use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::TestRunner;

const MAX_FUZZ_INPUT_BYTES: usize = 8_192;

static SEED_CORPUS_REPLAY: Once = Once::new();

fn assert_error_invariants(error: &WindowsFirewallSettingsError) {
    assert!(!error.to_string().is_empty());
    match error {
        WindowsFirewallSettingsError::FirewallDeclaration(expected) => {
            let recovered = error
                .source()
                .and_then(|source| source.downcast_ref::<FirewallDeclarationError>());
            assert_eq!(recovered, Some(expected));
        }
        WindowsFirewallSettingsError::DocumentDepthExceedsMaximum { .. }
        | WindowsFirewallSettingsError::DocumentSizeExceedsMaximum { .. }
        | WindowsFirewallSettingsError::DocumentNotJsonObject
        | WindowsFirewallSettingsError::UnknownSettingsField { .. }
        | WindowsFirewallSettingsError::MissingSchemaVersion
        | WindowsFirewallSettingsError::UnsupportedSchemaVersion { .. }
        | WindowsFirewallSettingsError::FieldTypeMismatch { .. }
        | WindowsFirewallSettingsError::FieldIntegerOutOfRange { .. }
        | WindowsFirewallSettingsError::UnknownName { .. }
        | WindowsFirewallSettingsError::UnknownWireCode { .. }
        | WindowsFirewallSettingsError::RuleLabelPrefixExceedsMaximum { .. }
        | WindowsFirewallSettingsError::PrivilegedPortEnvelopeRequiresElevation { .. }
        | WindowsFirewallSettingsError::InvalidMaxExplicitRangePorts { .. }
        | WindowsFirewallSettingsError::CallDeadlineOutOfBounds { .. } => {
            assert!(error.source().is_none());
        }
    }
}

fn replay_seeded_corpus_once() {
    SEED_CORPUS_REPLAY.call_once(|| {
        let deps = build_admit_windows_firewall_settings_deps(
            AdmitWindowsFirewallSettingsDepsOverrides::default(),
        );
        let params = build_admit_windows_firewall_settings_params(
            AdmitWindowsFirewallSettingsParamsOverrides::default(),
        );
        for profile in build_valid_windows_firewall_settings_json_profiles() {
            assert!(admit_windows_firewall_settings(&deps, params, profile).is_ok());
        }
        for case in persisted_windows_firewall_settings_regression_cases() {
            let outcome = admit_windows_firewall_settings(&deps, params, case.payload);
            assert_eq!(outcome, Err(case.expected_error), "case {}", case.label);
        }
        let strategy = arb_malformed_windows_firewall_settings_json();
        let mut runner = TestRunner::deterministic();
        for _ in 0..16 {
            let tree = strategy.new_tree(&mut runner);
            assert!(tree.is_ok());
            if let Ok(valid_tree) = tree {
                let sample = valid_tree.current();
                if let Err(refusal) = admit_windows_firewall_settings(&deps, params, sample) {
                    assert_error_invariants(&refusal);
                }
            }
        }
    });
}

fn exercise_closed_enum_boundaries(data: &[u8]) {
    if let Some(&code) = data.first() {
        match WindowsFirewallProfileScope::try_from_wire_code(code) {
            Ok(variant) => assert_eq!(variant.wire_code(), code),
            Err(refusal) => assert_error_invariants(&refusal),
        }
        match WindowsFirewallSettingsField::try_from_wire_code(code) {
            Ok(variant) => assert_eq!(variant.wire_code(), code),
            Err(refusal) => assert_error_invariants(&refusal),
        }
        match WindowsFirewallSettingsDomain::try_from_wire_code(code) {
            Ok(variant) => assert_eq!(variant.wire_code(), code),
            Err(refusal) => assert_error_invariants(&refusal),
        }
    }
    if let Ok(text) = std::str::from_utf8(data) {
        match WindowsFirewallProfileScope::try_from_name(text) {
            Ok(variant) => assert_eq!(variant.name(), text),
            Err(refusal) => assert_error_invariants(&refusal),
        }
        match WindowsFirewallSettingsField::try_from_name(text) {
            Ok(variant) => assert_eq!(variant.name(), text),
            Err(refusal) => assert_error_invariants(&refusal),
        }
        match WindowsFirewallSettingsDomain::try_from_name(text) {
            Ok(variant) => assert_eq!(variant.name(), text),
            Err(refusal) => assert_error_invariants(&refusal),
        }
    }
}

fn exercise_settings_admission(data: &[u8]) {
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(data) else {
        return;
    };
    let deps = build_admit_windows_firewall_settings_deps(
        AdmitWindowsFirewallSettingsDepsOverrides::default(),
    );
    let params = build_admit_windows_firewall_settings_params(
        AdmitWindowsFirewallSettingsParamsOverrides::default(),
    );
    match admit_windows_firewall_settings(&deps, params, value) {
        Ok(settings) => {
            assert_eq!(settings.target_platform(), WINDOWS_FIREWALL_TARGET_PLATFORM);
            assert_eq!(
                settings.schema_version(),
                WINDOWS_FIREWALL_SETTINGS_SCHEMA_VERSION
            );
            assert!(
                settings.rule_label_prefix().as_str().len()
                    <= MAX_WINDOWS_FIREWALL_RULE_PREFIX_BYTES
            );
            assert!(settings.max_explicit_range_ports() <= MAX_WINDOWS_FIREWALL_EXPLICIT_RANGE_PORTS);
            assert!(
                (MIN_WINDOWS_FIREWALL_CALL_DEADLINE_MILLIS
                    ..=MAX_WINDOWS_FIREWALL_CALL_DEADLINE_MILLIS)
                    .contains(&settings.call_deadline_millis())
            );
        }
        Err(refusal) => assert_error_invariants(&refusal),
    }
}

fuzz_target!(|data: &[u8]| {
    replay_seeded_corpus_once();
    let bounded = data.get(..MAX_FUZZ_INPUT_BYTES).unwrap_or(data);
    exercise_closed_enum_boundaries(bounded);
    exercise_settings_admission(bounded);
});
