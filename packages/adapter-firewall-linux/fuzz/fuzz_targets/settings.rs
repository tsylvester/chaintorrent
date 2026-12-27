//! Coverage-guided `libfuzzer-sys` fuzz target exercising `adapter_firewall_linux::settings` boundary admissions (`admit_linux_firewall_settings_bytes`, `admit_linux_firewall_settings`, and `try_from_name` across `LinuxFirewallBackend`, `LinuxFirewallSettingsField`, and `LinuxFirewallPortEnvelopeField`), seeded from `malformed_linux_firewall_settings_bytes_strategy`, `malformed_linux_firewall_settings_json_strategy`, and persisted regression fixtures (`XA-01`, `SI-19`, `ST-06`).
//!
//! Configuration: `-max_len=8192 -max_total_time=30 -runs=65536`, cadence: owned exclusively by `orchestrate`-dispatched `run-checks`.

#![no_main]

use std::error::Error;
use std::sync::Once;

use adapter_firewall_linux::settings::{
    LinuxFirewallBackend, LinuxFirewallPortEnvelopeField, LinuxFirewallSettingsError,
    LinuxFirewallSettingsField, LinuxFirewallSettingsJsonOverrides, MAX_CALL_DEADLINE_MILLIS,
    MAX_LINUX_CHAIN_NAME_BYTES, MAX_RULE_LABEL_PREFIX_BYTES, MIN_CALL_DEADLINE_MILLIS,
    admit_linux_firewall_settings, admit_linux_firewall_settings_bytes,
    build_linux_firewall_settings_json, malformed_linux_firewall_settings_bytes_strategy,
    malformed_linux_firewall_settings_json_strategy,
    persisted_linux_firewall_settings_bytes_regression_cases,
    persisted_linux_firewall_settings_json_regression_cases,
};
use firewall_port::declaration::{
    FirewallDeclarationError, FirewallIdentifier, MAX_EXPLICIT_FIREWALL_PORT_SPAN,
};
use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::TestRunner;

const MAX_FUZZ_INPUT_BYTES: usize = 8_192;

static SEED_CORPUS_REPLAY: Once = Once::new();

fn assert_error_invariants(error: &LinuxFirewallSettingsError) {
    assert!(!error.to_string().is_empty());
    match error {
        LinuxFirewallSettingsError::FirewallDeclaration(expected) => {
            let recovered = error
                .source()
                .and_then(|source| source.downcast_ref::<FirewallDeclarationError>());
            assert_eq!(recovered, Some(expected));
        }
        LinuxFirewallSettingsError::DocumentExceedsMaximumBytes { .. }
        | LinuxFirewallSettingsError::InvalidJsonEncoding
        | LinuxFirewallSettingsError::DocumentExceedsMaximumDepth { .. }
        | LinuxFirewallSettingsError::DocumentNotJsonObject
        | LinuxFirewallSettingsError::TooManyObjectKeys { .. }
        | LinuxFirewallSettingsError::UnknownSettingKey { .. }
        | LinuxFirewallSettingsError::UnknownPortEnvelopeKey { .. }
        | LinuxFirewallSettingsError::InvalidFieldType { .. }
        | LinuxFirewallSettingsError::InvalidPortEnvelopeFieldType { .. }
        | LinuxFirewallSettingsError::MissingPortEnvelopeField { .. }
        | LinuxFirewallSettingsError::IntegerOutOfU16Range { .. }
        | LinuxFirewallSettingsError::PortOutOfU16Range { .. }
        | LinuxFirewallSettingsError::UnknownBackendName { .. }
        | LinuxFirewallSettingsError::EmptyChainName
        | LinuxFirewallSettingsError::ChainNameExceedsMaximum { .. }
        | LinuxFirewallSettingsError::InvalidChainNameSyntax { .. }
        | LinuxFirewallSettingsError::RulePrefixExceedsMaximum { .. }
        | LinuxFirewallSettingsError::PrivilegedPortEnvelopeRefused { .. }
        | LinuxFirewallSettingsError::PrivilegedPortsRequireElevatedScope
        | LinuxFirewallSettingsError::InvalidMaxExplicitRangePorts { .. }
        | LinuxFirewallSettingsError::CallDeadlineOutOfBounds { .. } => {
            assert!(error.source().is_none());
        }
    }
}

fn replay_seeded_corpus_once() {
    SEED_CORPUS_REPLAY.call_once(|| {
        let valid_doc =
            build_linux_firewall_settings_json(LinuxFirewallSettingsJsonOverrides::default());
        assert!(admit_linux_firewall_settings(&valid_doc).is_ok());

        for case in persisted_linux_firewall_settings_bytes_regression_cases() {
            let outcome = admit_linux_firewall_settings_bytes(&case.raw_bytes);
            assert_eq!(outcome, Err(case.expected_error), "case {}", case.label);
        }
        for case in persisted_linux_firewall_settings_json_regression_cases() {
            let outcome = admit_linux_firewall_settings(&case.document);
            assert_eq!(outcome, Err(case.expected_error), "case {}", case.label);
        }

        let bytes_strategy = malformed_linux_firewall_settings_bytes_strategy();
        let json_strategy = malformed_linux_firewall_settings_json_strategy();
        let mut runner = TestRunner::deterministic();
        for _ in 0..16 {
            if let Ok(tree) = bytes_strategy.new_tree(&mut runner)
                && let Err(refusal) = admit_linux_firewall_settings_bytes(&tree.current())
            {
                assert_error_invariants(&refusal);
            }
            if let Ok(tree) = json_strategy.new_tree(&mut runner)
                && let Err(refusal) = admit_linux_firewall_settings(&tree.current())
            {
                assert_error_invariants(&refusal);
            }
        }
    });
}

fn exercise_closed_enum_boundaries(data: &[u8]) {
    if let Ok(text) = std::str::from_utf8(data) {
        match LinuxFirewallBackend::try_from_name(text) {
            Ok(variant) => assert_eq!(variant.name(), text),
            Err(refusal) => assert_error_invariants(&refusal),
        }
        match LinuxFirewallSettingsField::try_from_name(text) {
            Ok(variant) => assert_eq!(variant.name(), text),
            Err(refusal) => assert_error_invariants(&refusal),
        }
        match LinuxFirewallPortEnvelopeField::try_from_name(text) {
            Ok(variant) => assert_eq!(variant.name(), text),
            Err(refusal) => assert_error_invariants(&refusal),
        }
    }
}

fn exercise_settings_admission(data: &[u8]) {
    match admit_linux_firewall_settings_bytes(data) {
        Ok(settings) => {
            assert_eq!(settings.member_identifier(), FirewallIdentifier::Linux);
            assert!(settings.chain_name().as_str().len() <= MAX_LINUX_CHAIN_NAME_BYTES);
            assert!(settings.rule_label_prefix().as_str().len() <= MAX_RULE_LABEL_PREFIX_BYTES);
            assert!(settings.max_explicit_range_ports() <= MAX_EXPLICIT_FIREWALL_PORT_SPAN);
            assert!(
                (MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS)
                    .contains(&settings.call_deadline().as_millis())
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
