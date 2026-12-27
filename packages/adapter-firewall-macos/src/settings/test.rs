//! Unit tests for closed-set identifiers, [`MacosFirewallSettings::try_new`], and [`MacosFirewallSettingsError`] in [`super`].

use std::collections::BTreeSet;

use firewall_port::declaration::{
    FirewallConsentPolicy, FirewallIdentifier, FirewallInterfaceScope, FirewallPortMappingPolicy,
    FirewallPortRangeConstructorParamsOverrides, FirewallPortSelectionMode, FirewallPrivilegeScope,
    FirewallRuleLabelConstructorParamsOverrides, build_firewall_port_range,
    build_firewall_rule_label,
};

use super::interface::{
    MACOS_FIREWALL_PLATFORM, MACOS_PF_ANCHOR_MAX_BYTES, MACOS_SETTINGS_SCHEMA_VERSION,
    MAX_MACOS_CALL_DEADLINE_MILLIS, MAX_MACOS_EXPLICIT_PORT_SPAN, MAX_MACOS_RETRY_ATTEMPTS,
    MAX_MACOS_RETRY_BACKOFF_MILLIS, MAX_MACOS_RULE_PREFIX_BYTES, MIN_MACOS_CALL_DEADLINE_MILLIS,
    MIN_MACOS_ENVELOPE_PORT, MIN_MACOS_EXPLICIT_PORT_SPAN, MIN_MACOS_RETRY_BACKOFF_MILLIS,
    MacosFirewallBackendMode, MacosFirewallSettings, MacosFirewallSettingsDomain,
    MacosFirewallSettingsError, MacosFirewallSettingsField,
};
use super::mock::{
    MacosFirewallSettingsConstructorParamsOverrides,
    build_macos_firewall_settings_constructor_params,
};

// Covers: XA-01, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE
// Contract: Every closed-set identifier's ALL slice is strictly ascending in Ord and wire_code, agrees with BTreeSet order, has distinct spellings/wire codes, and round-trips via try_from_name/TryFrom<&str> and try_from_wire_code/TryFrom<u8>.
// Arrange: ALL slices of MacosFirewallSettingsDomain, MacosFirewallSettingsField, and MacosFirewallBackendMode.
// Act:     collect each ALL slice into a BTreeSet and round-trip every variant's name() and wire_code() through try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8>.
// Assert:  BTreeSet order equals ALL, consecutive elements increase strictly in Ord and wire_code, wire codes are non-zero, field count is 15, and all round-trips return Ok(variant).
#[test]
fn closed_set_identifiers_order_spelling_wire_code_and_round_trip() {
    // Arrange
    let domains = MacosFirewallSettingsDomain::ALL;
    let fields = MacosFirewallSettingsField::ALL;
    let modes = MacosFirewallBackendMode::ALL;

    // Act
    let domain_set: Vec<_> = domains
        .iter()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let field_set: Vec<_> = fields
        .iter()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let mode_set: Vec<_> = modes
        .iter()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_eq!(domain_set.as_slice(), domains);
    assert_eq!(field_set.as_slice(), fields);
    assert_eq!(mode_set.as_slice(), modes);

    for pair in domains.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].wire_code() < pair[1].wire_code());
    }
    for &variant in domains {
        assert_ne!(variant.wire_code(), 0);
        assert_eq!(
            MacosFirewallSettingsDomain::try_from_name(variant.name()),
            Ok(variant)
        );
        assert_eq!(
            MacosFirewallSettingsDomain::try_from(variant.name()),
            Ok(variant)
        );
        assert_eq!(
            MacosFirewallSettingsDomain::try_from_wire_code(variant.wire_code()),
            Ok(variant)
        );
        assert_eq!(
            MacosFirewallSettingsDomain::try_from(variant.wire_code()),
            Ok(variant)
        );
    }

    for pair in fields.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].wire_code() < pair[1].wire_code());
    }
    assert_eq!(fields.len(), 15);
    for &variant in fields {
        assert_ne!(variant.wire_code(), 0);
        assert_eq!(
            MacosFirewallSettingsField::try_from_name(variant.name()),
            Ok(variant)
        );
        assert_eq!(
            MacosFirewallSettingsField::try_from(variant.name()),
            Ok(variant)
        );
        assert_eq!(
            MacosFirewallSettingsField::try_from_wire_code(variant.wire_code()),
            Ok(variant)
        );
        assert_eq!(
            MacosFirewallSettingsField::try_from(variant.wire_code()),
            Ok(variant)
        );
    }

    for pair in modes.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].wire_code() < pair[1].wire_code());
    }
    for &variant in modes {
        assert_ne!(variant.wire_code(), 0);
        assert_eq!(
            MacosFirewallBackendMode::try_from_name(variant.name()),
            Ok(variant)
        );
        assert_eq!(
            MacosFirewallBackendMode::try_from(variant.name()),
            Ok(variant)
        );
        assert_eq!(
            MacosFirewallBackendMode::try_from_wire_code(variant.wire_code()),
            Ok(variant)
        );
        assert_eq!(
            MacosFirewallBackendMode::try_from(variant.wire_code()),
            Ok(variant)
        );
    }
}

// Covers: XA-01, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
// Contract: Unknown spellings and wire codes fail closed with exact UnknownIdentifierName and UnknownWireCode carrying the target MacosFirewallSettingsDomain.
// Arrange: unrecognized name "not_a_valid_identifier" and unrecognized wire codes 0 and 99.
// Act:     call try_from_name/TryFrom<&str> and try_from_wire_code/TryFrom<u8> across all three closed-set identifiers.
// Assert:  each call returns exact whole-error UnknownIdentifierName or UnknownWireCode tagged with its target domain.
#[test]
fn closed_set_identifiers_refuse_unknown_name_and_wire_code() {
    // Arrange
    let bad_name = "not_a_valid_identifier";
    let bad_code = 99_u8;

    // Act
    let domain_name_err = MacosFirewallSettingsDomain::try_from_name(bad_name);
    let field_name_err = MacosFirewallSettingsField::try_from(bad_name);
    let mode_name_err = MacosFirewallBackendMode::try_from_name(bad_name);
    let domain_code_err = MacosFirewallSettingsDomain::try_from_wire_code(0_u8);
    let field_code_err = MacosFirewallSettingsField::try_from(bad_code);
    let mode_code_err = MacosFirewallBackendMode::try_from_wire_code(bad_code);

    // Assert
    assert_eq!(
        domain_name_err,
        Err(MacosFirewallSettingsError::UnknownIdentifierName {
            domain: MacosFirewallSettingsDomain::Domain,
            unrecognized_name: bad_name.to_owned(),
        })
    );
    assert_eq!(
        field_name_err,
        Err(MacosFirewallSettingsError::UnknownIdentifierName {
            domain: MacosFirewallSettingsDomain::SettingsField,
            unrecognized_name: bad_name.to_owned(),
        })
    );
    assert_eq!(
        mode_name_err,
        Err(MacosFirewallSettingsError::UnknownIdentifierName {
            domain: MacosFirewallSettingsDomain::BackendMode,
            unrecognized_name: bad_name.to_owned(),
        })
    );
    assert_eq!(
        domain_code_err,
        Err(MacosFirewallSettingsError::UnknownWireCode {
            domain: MacosFirewallSettingsDomain::Domain,
            unrecognized_code: 0_u8,
        })
    );
    assert_eq!(
        field_code_err,
        Err(MacosFirewallSettingsError::UnknownWireCode {
            domain: MacosFirewallSettingsDomain::SettingsField,
            unrecognized_code: bad_code,
        })
    );
    assert_eq!(
        mode_code_err,
        Err(MacosFirewallSettingsError::UnknownWireCode {
            domain: MacosFirewallSettingsDomain::BackendMode,
            unrecognized_code: bad_code,
        })
    );
}

// Covers: SI-19, BRANCH-BACKEND-MODE-PRIVILEGE-SCOPE-ADMITTED, BRANCH-BACKEND-MODE-PRIVILEGE-SCOPE-REFUSED
// Contract: MacosFirewallBackendMode::admits_privilege_scope admits only privilege scopes compatible with the selected macOS backend posture.
// Arrange: all six (MacosFirewallBackendMode, FirewallPrivilegeScope) combinations with expected admission outcomes.
// Act:     evaluate admits_privilege_scope across every pair.
// Assert:  the boolean results equal the expected compatibility matrix.
#[test]
fn backend_mode_privilege_scope_matrix() {
    // Arrange
    let cases = [
        (
            MacosFirewallBackendMode::ApplicationFirewallOnly,
            FirewallPrivilegeScope::UnprivilegedApplicationPrompt,
            true,
        ),
        (
            MacosFirewallBackendMode::ApplicationFirewallOnly,
            FirewallPrivilegeScope::ElevatedSystemRule,
            false,
        ),
        (
            MacosFirewallBackendMode::PfAnchorWithAppFallback,
            FirewallPrivilegeScope::UnprivilegedApplicationPrompt,
            true,
        ),
        (
            MacosFirewallBackendMode::PfAnchorWithAppFallback,
            FirewallPrivilegeScope::ElevatedSystemRule,
            true,
        ),
        (
            MacosFirewallBackendMode::PfAnchorOnly,
            FirewallPrivilegeScope::UnprivilegedApplicationPrompt,
            false,
        ),
        (
            MacosFirewallBackendMode::PfAnchorOnly,
            FirewallPrivilegeScope::ElevatedSystemRule,
            true,
        ),
    ];

    // Act
    let results: Vec<bool> = cases
        .iter()
        .map(|(mode, scope, _)| mode.admits_privilege_scope(*scope))
        .collect();

    // Assert
    let expected: Vec<bool> = cases.iter().map(|(_, _, allowed)| *allowed).collect();
    assert_eq!(results, expected);
}

// Covers: SI-19, ST-06, BRANCH-SETTINGS-VALID
// Contract: MacosFirewallSettings::try_new constructs a validated value object whose getters and platform() match every admitted field.
// Arrange: valid MacosFirewallSettingsConstructorParams overriding backend_mode to PfAnchorWithAppFallback and default_privilege_scope to ElevatedSystemRule.
// Act:     call MacosFirewallSettings::try_new.
// Assert:  returns Ok(settings) with platform() == MACOS_FIREWALL_PLATFORM (FirewallIdentifier::Macos) and every getter matching the input params.
#[test]
fn settings_try_new_admits_valid_params_and_exposes_getters() {
    // Arrange
    let params = build_macos_firewall_settings_constructor_params(
        MacosFirewallSettingsConstructorParamsOverrides {
            backend_mode: Some(MacosFirewallBackendMode::PfAnchorWithAppFallback),
            default_privilege_scope: Some(FirewallPrivilegeScope::ElevatedSystemRule),
            ..MacosFirewallSettingsConstructorParamsOverrides::default()
        },
    );

    // Act
    let result = MacosFirewallSettings::try_new(params.clone());

    // Assert
    assert!(result.is_ok());
    if let Ok(settings) = result {
        assert_eq!(settings.platform(), MACOS_FIREWALL_PLATFORM);
        assert_eq!(settings.platform(), FirewallIdentifier::Macos);
        assert_eq!(settings.schema_version(), params.schema_version);
        assert_eq!(settings.pf_anchor_name(), &params.pf_anchor_name);
        assert_eq!(settings.rule_label_prefix(), &params.rule_label_prefix);
        assert_eq!(
            settings.backend_mode(),
            MacosFirewallBackendMode::PfAnchorWithAppFallback
        );
        assert_eq!(
            settings.admitted_port_envelope(),
            params.admitted_port_envelope
        );
        assert_eq!(
            settings.max_explicit_port_span(),
            params.max_explicit_port_span
        );
        assert_eq!(
            settings.default_port_selection_mode(),
            FirewallPortSelectionMode::Random
        );
        assert_eq!(
            settings.default_interface_scope(),
            FirewallInterfaceScope::All
        );
        assert_eq!(
            settings.default_port_mapping_policy(),
            FirewallPortMappingPolicy::On
        );
        assert_eq!(
            settings.default_consent_policy(),
            FirewallConsentPolicy::Prompt
        );
        assert_eq!(
            settings.default_privilege_scope(),
            FirewallPrivilegeScope::ElevatedSystemRule
        );
        assert_eq!(settings.call_deadline_millis(), params.call_deadline_millis);
        assert_eq!(settings.max_retry_attempts(), params.max_retry_attempts);
        assert_eq!(settings.retry_backoff_millis(), params.retry_backoff_millis);
    }
}

// Covers: XA-01, BRANCH-SETTINGS-UNSUPPORTED-SCHEMA-VERSION, BRANCH-SETTINGS-PF-ANCHOR-EXCEEDS-MAXIMUM, BRANCH-SETTINGS-RULE-PREFIX-EXCEEDS-MAXIMUM
// Contract: MacosFirewallSettings::try_new refuses unsupported schema versions, pf anchor names > 63 bytes, and rule-label prefixes > 48 bytes with exact whole-error values.
// Arrange: constructor params with schema_version 2, a 64-byte pf_anchor_name, and a 49-byte rule_label_prefix.
// Act:     call MacosFirewallSettings::try_new on each invalid parameter set.
// Assert:  returns exact whole-error UnsupportedSchemaVersion, PfAnchorNameExceedsMaximum, and RuleLabelPrefixExceedsMaximum values.
#[test]
fn settings_try_new_refuses_schema_version_anchor_and_prefix_violations() {
    // Arrange
    let bad_schema = build_macos_firewall_settings_constructor_params(
        MacosFirewallSettingsConstructorParamsOverrides {
            schema_version: Some(2_u16),
            ..MacosFirewallSettingsConstructorParamsOverrides::default()
        },
    );
    let oversized_anchor = build_macos_firewall_settings_constructor_params(
        MacosFirewallSettingsConstructorParamsOverrides {
            pf_anchor_name: Some(build_firewall_rule_label(
                FirewallRuleLabelConstructorParamsOverrides {
                    label: Some("a".repeat(MACOS_PF_ANCHOR_MAX_BYTES + 1)),
                },
            )),
            ..MacosFirewallSettingsConstructorParamsOverrides::default()
        },
    );
    let oversized_prefix = build_macos_firewall_settings_constructor_params(
        MacosFirewallSettingsConstructorParamsOverrides {
            rule_label_prefix: Some(build_firewall_rule_label(
                FirewallRuleLabelConstructorParamsOverrides {
                    label: Some("p".repeat(MAX_MACOS_RULE_PREFIX_BYTES + 1)),
                },
            )),
            ..MacosFirewallSettingsConstructorParamsOverrides::default()
        },
    );

    // Act
    let schema_res = MacosFirewallSettings::try_new(bad_schema);
    let anchor_res = MacosFirewallSettings::try_new(oversized_anchor);
    let prefix_res = MacosFirewallSettings::try_new(oversized_prefix);

    // Assert
    assert_eq!(
        schema_res,
        Err(MacosFirewallSettingsError::UnsupportedSchemaVersion {
            found_version: 2_u16,
            supported_version: MACOS_SETTINGS_SCHEMA_VERSION,
        })
    );
    assert_eq!(
        anchor_res,
        Err(MacosFirewallSettingsError::PfAnchorNameExceedsMaximum {
            actual_bytes: MACOS_PF_ANCHOR_MAX_BYTES + 1,
            max_bytes: MACOS_PF_ANCHOR_MAX_BYTES,
        })
    );
    assert_eq!(
        prefix_res,
        Err(MacosFirewallSettingsError::RuleLabelPrefixExceedsMaximum {
            actual_bytes: MAX_MACOS_RULE_PREFIX_BYTES + 1,
            max_bytes: MAX_MACOS_RULE_PREFIX_BYTES,
        })
    );
}

// Covers: SI-19, ST-06, BRANCH-SETTINGS-PRIVILEGED-PORT-ENVELOPE-REFUSED, BRANCH-SETTINGS-EXPLICIT-SPAN-OUT-OF-BOUNDS, BRANCH-SETTINGS-BACKEND-PRIVILEGE-INCOMPATIBLE
// Contract: MacosFirewallSettings::try_new refuses privileged port envelopes (< 1024), spans outside 1..=64.min(envelope.port_count()), and incompatible backend/privilege pairs.
// Arrange: constructor params with start_port 1023, span 0, span 6 on a 5-port envelope, and ApplicationFirewallOnly paired with ElevatedSystemRule.
// Act:     call MacosFirewallSettings::try_new on each invalid parameter set.
// Assert:  returns exact whole-error PrivilegedPortEnvelopeRefused, ExplicitPortSpanOutOfBounds (for both 0 and narrow envelope), and IncompatibleBackendAndPrivilegeScope values.
#[test]
fn settings_try_new_refuses_port_span_and_backend_privilege_violations() {
    // Arrange
    let privileged = build_macos_firewall_settings_constructor_params(
        MacosFirewallSettingsConstructorParamsOverrides {
            admitted_port_envelope: Some(build_firewall_port_range(
                FirewallPortRangeConstructorParamsOverrides {
                    start_port: Some(1_023),
                    end_port: Some(50_000),
                },
            )),
            ..MacosFirewallSettingsConstructorParamsOverrides::default()
        },
    );
    let zero_span = build_macos_firewall_settings_constructor_params(
        MacosFirewallSettingsConstructorParamsOverrides {
            max_explicit_port_span: Some(0_u16),
            ..MacosFirewallSettingsConstructorParamsOverrides::default()
        },
    );
    let narrow_envelope_span = build_macos_firewall_settings_constructor_params(
        MacosFirewallSettingsConstructorParamsOverrides {
            admitted_port_envelope: Some(build_firewall_port_range(
                FirewallPortRangeConstructorParamsOverrides {
                    start_port: Some(50_000),
                    end_port: Some(50_004),
                },
            )),
            max_explicit_port_span: Some(6_u16),
            ..MacosFirewallSettingsConstructorParamsOverrides::default()
        },
    );
    let incompatible = build_macos_firewall_settings_constructor_params(
        MacosFirewallSettingsConstructorParamsOverrides {
            backend_mode: Some(MacosFirewallBackendMode::ApplicationFirewallOnly),
            default_privilege_scope: Some(FirewallPrivilegeScope::ElevatedSystemRule),
            ..MacosFirewallSettingsConstructorParamsOverrides::default()
        },
    );

    // Act
    let privileged_res = MacosFirewallSettings::try_new(privileged);
    let zero_span_res = MacosFirewallSettings::try_new(zero_span);
    let narrow_span_res = MacosFirewallSettings::try_new(narrow_envelope_span);
    let incompatible_res = MacosFirewallSettings::try_new(incompatible);

    // Assert
    assert_eq!(
        privileged_res,
        Err(MacosFirewallSettingsError::PrivilegedPortEnvelopeRefused {
            start_port: 1_023,
            min_unprivileged_port: MIN_MACOS_ENVELOPE_PORT,
        })
    );
    assert_eq!(
        zero_span_res,
        Err(MacosFirewallSettingsError::ExplicitPortSpanOutOfBounds {
            span: 0_u16,
            min_span: MIN_MACOS_EXPLICIT_PORT_SPAN,
            max_allowed_span: MAX_MACOS_EXPLICIT_PORT_SPAN,
        })
    );
    assert_eq!(
        narrow_span_res,
        Err(MacosFirewallSettingsError::ExplicitPortSpanOutOfBounds {
            span: 6_u16,
            min_span: MIN_MACOS_EXPLICIT_PORT_SPAN,
            max_allowed_span: 5_u16,
        })
    );
    assert_eq!(
        incompatible_res,
        Err(
            MacosFirewallSettingsError::IncompatibleBackendAndPrivilegeScope {
                backend_mode: MacosFirewallBackendMode::ApplicationFirewallOnly,
                privilege_scope: FirewallPrivilegeScope::ElevatedSystemRule,
            }
        )
    );
}

// Covers: XA-01, BRANCH-SETTINGS-CALL-DEADLINE-OUT-OF-BOUNDS, BRANCH-SETTINGS-RETRY-ATTEMPTS-EXCEED-MAXIMUM, BRANCH-SETTINGS-RETRY-BACKOFF-OUT-OF-BOUNDS
// Contract: MacosFirewallSettings::try_new refuses call deadlines outside 500..=60000 ms, retries > 5, and backoffs outside 100..=5000.min(deadline) ms.
// Arrange: constructor params with deadline 499 ms, deadline 60001 ms, retries 6, backoff 99 ms, and backoff 900 ms exceeding an 800 ms deadline.
// Act:     call MacosFirewallSettings::try_new on each invalid parameter set.
// Assert:  returns exact whole-error CallDeadlineOutOfBounds, RetryAttemptsExceedMaximum, and RetryBackoffOutOfBounds values.
#[test]
fn settings_try_new_refuses_deadline_retry_and_backoff_violations() {
    // Arrange
    let low_deadline = build_macos_firewall_settings_constructor_params(
        MacosFirewallSettingsConstructorParamsOverrides {
            call_deadline_millis: Some(MIN_MACOS_CALL_DEADLINE_MILLIS - 1),
            ..MacosFirewallSettingsConstructorParamsOverrides::default()
        },
    );
    let high_deadline = build_macos_firewall_settings_constructor_params(
        MacosFirewallSettingsConstructorParamsOverrides {
            call_deadline_millis: Some(MAX_MACOS_CALL_DEADLINE_MILLIS + 1),
            ..MacosFirewallSettingsConstructorParamsOverrides::default()
        },
    );
    let high_retries = build_macos_firewall_settings_constructor_params(
        MacosFirewallSettingsConstructorParamsOverrides {
            max_retry_attempts: Some(MAX_MACOS_RETRY_ATTEMPTS + 1),
            ..MacosFirewallSettingsConstructorParamsOverrides::default()
        },
    );
    let low_backoff = build_macos_firewall_settings_constructor_params(
        MacosFirewallSettingsConstructorParamsOverrides {
            retry_backoff_millis: Some(MIN_MACOS_RETRY_BACKOFF_MILLIS - 1),
            ..MacosFirewallSettingsConstructorParamsOverrides::default()
        },
    );
    let backoff_exceeds_deadline = build_macos_firewall_settings_constructor_params(
        MacosFirewallSettingsConstructorParamsOverrides {
            call_deadline_millis: Some(800_u64),
            retry_backoff_millis: Some(900_u64),
            ..MacosFirewallSettingsConstructorParamsOverrides::default()
        },
    );

    // Act
    let low_deadline_res = MacosFirewallSettings::try_new(low_deadline);
    let high_deadline_res = MacosFirewallSettings::try_new(high_deadline);
    let high_retries_res = MacosFirewallSettings::try_new(high_retries);
    let low_backoff_res = MacosFirewallSettings::try_new(low_backoff);
    let backoff_deadline_res = MacosFirewallSettings::try_new(backoff_exceeds_deadline);

    // Assert
    assert_eq!(
        low_deadline_res,
        Err(MacosFirewallSettingsError::CallDeadlineOutOfBounds {
            deadline_millis: MIN_MACOS_CALL_DEADLINE_MILLIS - 1,
            min_millis: MIN_MACOS_CALL_DEADLINE_MILLIS,
            max_millis: MAX_MACOS_CALL_DEADLINE_MILLIS,
        })
    );
    assert_eq!(
        high_deadline_res,
        Err(MacosFirewallSettingsError::CallDeadlineOutOfBounds {
            deadline_millis: MAX_MACOS_CALL_DEADLINE_MILLIS + 1,
            min_millis: MIN_MACOS_CALL_DEADLINE_MILLIS,
            max_millis: MAX_MACOS_CALL_DEADLINE_MILLIS,
        })
    );
    assert_eq!(
        high_retries_res,
        Err(MacosFirewallSettingsError::RetryAttemptsExceedMaximum {
            attempts: MAX_MACOS_RETRY_ATTEMPTS + 1,
            max_attempts: MAX_MACOS_RETRY_ATTEMPTS,
        })
    );
    assert_eq!(
        low_backoff_res,
        Err(MacosFirewallSettingsError::RetryBackoffOutOfBounds {
            backoff_millis: MIN_MACOS_RETRY_BACKOFF_MILLIS - 1,
            min_millis: MIN_MACOS_RETRY_BACKOFF_MILLIS,
            max_allowed_millis: MAX_MACOS_RETRY_BACKOFF_MILLIS,
        })
    );
    assert_eq!(
        backoff_deadline_res,
        Err(MacosFirewallSettingsError::RetryBackoffOutOfBounds {
            backoff_millis: 900_u64,
            min_millis: MIN_MACOS_RETRY_BACKOFF_MILLIS,
            max_allowed_millis: 800_u64,
        })
    );
}
