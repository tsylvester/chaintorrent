//! Unit tests for closed-set identifiers, `WindowsFirewallSettings::try_new`, and `WindowsFirewallSettingsError`.

use std::collections::BTreeSet;
use std::error::Error;

use firewall_port::declaration::{
    FirewallDeclarationError, FirewallDomain, FirewallPortRangeConstructorParamsOverrides,
    FirewallPrivilegeScope, FirewallRuleLabelConstructorParamsOverrides,
    MIN_UNPRIVILEGED_FIREWALL_PORT, build_firewall_port_range, build_firewall_rule_label,
};

use super::interface::{
    DEFAULT_WINDOWS_FIREWALL_CALL_DEADLINE_MILLIS, DEFAULT_WINDOWS_FIREWALL_CONSENT_POLICY,
    DEFAULT_WINDOWS_FIREWALL_INTERFACE_SCOPE, DEFAULT_WINDOWS_FIREWALL_MAX_EXPLICIT_RANGE_PORTS,
    DEFAULT_WINDOWS_FIREWALL_PORT_ENVELOPE_END, DEFAULT_WINDOWS_FIREWALL_PORT_ENVELOPE_START,
    DEFAULT_WINDOWS_FIREWALL_PORT_MAPPING_POLICY, DEFAULT_WINDOWS_FIREWALL_PORT_SELECTION_MODE,
    DEFAULT_WINDOWS_FIREWALL_PRIVILEGE_SCOPE, DEFAULT_WINDOWS_FIREWALL_PROFILE_SCOPE,
    DEFAULT_WINDOWS_FIREWALL_PROTOCOL, DEFAULT_WINDOWS_FIREWALL_RULE_PREFIX,
    MAX_WINDOWS_FIREWALL_CALL_DEADLINE_MILLIS, MAX_WINDOWS_FIREWALL_EXPLICIT_RANGE_PORTS,
    MAX_WINDOWS_FIREWALL_RULE_PREFIX_BYTES, MAX_WINDOWS_FIREWALL_SETTINGS_JSON_BYTES,
    MAX_WINDOWS_FIREWALL_SETTINGS_JSON_DEPTH, MIN_WINDOWS_FIREWALL_CALL_DEADLINE_MILLIS,
    WINDOWS_FIREWALL_SETTINGS_SCHEMA_VERSION, WINDOWS_FIREWALL_TARGET_PLATFORM,
    WindowsFirewallProfileScope, WindowsFirewallSettings, WindowsFirewallSettingsDomain,
    WindowsFirewallSettingsError, WindowsFirewallSettingsField,
};
use super::mock::{
    WindowsFirewallSettingsConstructorParamsOverrides,
    build_windows_firewall_settings_constructor_params,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

fn collect_closed_set_canonical<T: Copy + Ord>(
    all: &[T],
    wire_code: fn(T) -> u8,
    name: fn(T) -> &'static str,
) -> (Vec<T>, Vec<u8>, BTreeSet<&'static str>) {
    let ordered: Vec<_> = all
        .iter()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let codes: Vec<_> = all.iter().map(|v| wire_code(*v)).collect();
    let names: BTreeSet<_> = all.iter().map(|v| name(*v)).collect();
    (ordered, codes, names)
}

fn assert_closed_set_canonical<T: Copy + Eq + std::fmt::Debug>(
    all: &[T],
    (ordered, codes, names): (Vec<T>, Vec<u8>, BTreeSet<&'static str>),
) {
    assert_eq!(ordered.as_slice(), all);
    assert_eq!(codes.first().copied(), Some(1_u8));
    assert!(codes.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(names.len(), all.len());
    assert!(names.iter().all(|name| !name.is_empty()));
}

fn collect_closed_set_round_trip<T>(
    all: &[T],
    wire_code: fn(T) -> u8,
    name: fn(T) -> &'static str,
    from_code: fn(u8) -> Result<T, WindowsFirewallSettingsError>,
    from_name: fn(&str) -> Result<T, WindowsFirewallSettingsError>,
) -> Vec<(T, [Result<T, WindowsFirewallSettingsError>; 4])>
where
    T: Copy + TryFrom<u8, Error = WindowsFirewallSettingsError>,
    for<'a> T: TryFrom<&'a str, Error = WindowsFirewallSettingsError>,
{
    all.iter()
        .copied()
        .map(|v| {
            (
                v,
                [
                    from_code(wire_code(v)),
                    T::try_from(wire_code(v)),
                    from_name(name(v)),
                    T::try_from(name(v)),
                ],
            )
        })
        .collect()
}

/// Covers: XA-01, SI-19, ST-06, BRANCH-CLOSED-SET-ORDER-AND-WIRE-CODE
/// Contract: ALL on WindowsFirewallProfileScope, WindowsFirewallSettingsField, and WindowsFirewallSettingsDomain agrees strictly ascending with Ord, BTreeSet iteration, wire_code, and distinct canonical names.
/// Arrange: the ALL slices of all three closed-set identifier enums.
/// Act: collect into BTreeSet, inspect adjacent wire_code pairs, and collect distinct canonical names.
/// Assert: BTreeSet order matches ALL, wire_code values strictly ascend from 1, and every name is distinct and non-empty.
#[test]
fn closed_set_all_order_wire_codes_and_names_are_strictly_canonical() {
    // Arrange
    let profile_all = WindowsFirewallProfileScope::ALL;
    let field_all = WindowsFirewallSettingsField::ALL;
    let domain_all = WindowsFirewallSettingsDomain::ALL;

    // Act
    let profile = collect_closed_set_canonical(
        profile_all,
        WindowsFirewallProfileScope::wire_code,
        WindowsFirewallProfileScope::name,
    );
    let field = collect_closed_set_canonical(
        field_all,
        WindowsFirewallSettingsField::wire_code,
        WindowsFirewallSettingsField::name,
    );
    let domain = collect_closed_set_canonical(
        domain_all,
        WindowsFirewallSettingsDomain::wire_code,
        WindowsFirewallSettingsDomain::name,
    );

    // Assert
    assert_closed_set_canonical(profile_all, profile);
    assert_closed_set_canonical(field_all, field);
    assert_closed_set_canonical(domain_all, domain);
} // closed_set_all_order_wire_codes_and_names_are_strictly_canonical

/// Covers: XA-01, BRANCH-CLOSED-SET-ADMIT-KNOWN-WIRE-CODE, BRANCH-CLOSED-SET-ADMIT-KNOWN-NAME
/// Contract: try_from_wire_code, TryFrom<u8>, try_from_name, and TryFrom<&str> round-trip every variant across all three closed-set identifiers.
/// Arrange: every variant in ALL for WindowsFirewallProfileScope, WindowsFirewallSettingsField, and WindowsFirewallSettingsDomain.
/// Act: admit each variant via wire_code and name through both inherent methods and TryFrom traits.
/// Assert: every admission returns Ok(variant).
#[test]
fn closed_set_known_wire_codes_and_names_round_trip() {
    // Arrange
    let profiles = WindowsFirewallProfileScope::ALL;
    let fields = WindowsFirewallSettingsField::ALL;
    let domains = WindowsFirewallSettingsDomain::ALL;

    // Act
    let profile_results = collect_closed_set_round_trip(
        profiles,
        WindowsFirewallProfileScope::wire_code,
        WindowsFirewallProfileScope::name,
        WindowsFirewallProfileScope::try_from_wire_code,
        WindowsFirewallProfileScope::try_from_name,
    );
    let field_results = collect_closed_set_round_trip(
        fields,
        WindowsFirewallSettingsField::wire_code,
        WindowsFirewallSettingsField::name,
        WindowsFirewallSettingsField::try_from_wire_code,
        WindowsFirewallSettingsField::try_from_name,
    );
    let domain_results = collect_closed_set_round_trip(
        domains,
        WindowsFirewallSettingsDomain::wire_code,
        WindowsFirewallSettingsDomain::name,
        WindowsFirewallSettingsDomain::try_from_wire_code,
        WindowsFirewallSettingsDomain::try_from_name,
    );

    // Assert
    for (variant, results) in profile_results {
        for result in results {
            assert_eq!(result, Ok(variant));
        }
    }
    for (variant, results) in field_results {
        for result in results {
            assert_eq!(result, Ok(variant));
        }
    }
    for (variant, results) in domain_results {
        for result in results {
            assert_eq!(result, Ok(variant));
        }
    }
} // closed_set_known_wire_codes_and_names_round_trip

/// Covers: XA-01, BRANCH-CLOSED-SET-REFUSE-UNKNOWN-WIRE-CODE, BRANCH-CLOSED-SET-REFUSE-UNKNOWN-NAME
/// Contract: unknown wire codes and spellings fail closed with exact UnknownWireCode and UnknownName tagged by each enum's WindowsFirewallSettingsDomain.
/// Arrange: unknown wire code 0_u8 / 99_u8 and unknown names "unknown_scope", "unknown_field", "unknown_domain".
/// Act: call try_from_wire_code and try_from_name on all three closed-set enums.
/// Assert: each call returns the exact expected UnknownWireCode or UnknownName error.
#[test]
fn closed_set_unknown_wire_codes_and_names_fail_closed() {
    // Arrange
    let bad_code = 0_u8;
    let high_code = 99_u8;

    // Act
    let profile_code = WindowsFirewallProfileScope::try_from_wire_code(bad_code);
    let field_code = WindowsFirewallSettingsField::try_from_wire_code(high_code);
    let domain_code = WindowsFirewallSettingsDomain::try_from_wire_code(high_code);
    let profile_name = WindowsFirewallProfileScope::try_from_name("unknown_scope");
    let field_name = WindowsFirewallSettingsField::try_from_name("unknown_field");
    let domain_name = WindowsFirewallSettingsDomain::try_from_name("unknown_domain");

    // Assert
    assert_eq!(
        profile_code,
        Err(WindowsFirewallSettingsError::UnknownWireCode {
            domain: WindowsFirewallSettingsDomain::ProfileScope,
            unrecognized_code: bad_code,
        })
    );
    assert_eq!(
        field_code,
        Err(WindowsFirewallSettingsError::UnknownWireCode {
            domain: WindowsFirewallSettingsDomain::SettingsField,
            unrecognized_code: high_code,
        })
    );
    assert_eq!(
        domain_code,
        Err(WindowsFirewallSettingsError::UnknownWireCode {
            domain: WindowsFirewallSettingsDomain::Domain,
            unrecognized_code: high_code,
        })
    );
    assert_eq!(
        profile_name,
        Err(WindowsFirewallSettingsError::UnknownName {
            domain: WindowsFirewallSettingsDomain::ProfileScope,
            unrecognized_name: "unknown_scope".to_owned(),
        })
    );
    assert_eq!(
        field_name,
        Err(WindowsFirewallSettingsError::UnknownName {
            domain: WindowsFirewallSettingsDomain::SettingsField,
            unrecognized_name: "unknown_field".to_owned(),
        })
    );
    assert_eq!(
        domain_name,
        Err(WindowsFirewallSettingsError::UnknownName {
            domain: WindowsFirewallSettingsDomain::Domain,
            unrecognized_name: "unknown_domain".to_owned(),
        })
    );
} // closed_set_unknown_wire_codes_and_names_fail_closed

/// Covers: XA-01, SI-19, ST-06, BRANCH-SETTINGS-TRY-NEW-VALID
/// Contract: WindowsFirewallSettings::try_new admits valid parameters and exposes exact accessors including Windows target platform and schema version 1.
/// Arrange: valid WindowsFirewallSettingsConstructorParams from builder defaults.
/// Act: construct WindowsFirewallSettings via WindowsFirewallSettings::try_new.
/// Assert: returns Ok and every getter matches the configured defaults and fixed platform/schema constants.
#[test]
fn settings_try_new_admits_valid_defaults_and_exposes_accessors() {
    // Arrange
    let params = build_windows_firewall_settings_constructor_params(
        WindowsFirewallSettingsConstructorParamsOverrides::default(),
    );

    // Act
    let outcome = WindowsFirewallSettings::try_new(params);

    // Assert
    assert!(outcome.is_ok());
    if let Ok(settings) = outcome {
        assert_eq!(settings.target_platform(), WINDOWS_FIREWALL_TARGET_PLATFORM);
        assert_eq!(
            settings.schema_version(),
            WINDOWS_FIREWALL_SETTINGS_SCHEMA_VERSION
        );
        assert_eq!(
            settings.rule_label_prefix().as_str(),
            DEFAULT_WINDOWS_FIREWALL_RULE_PREFIX
        );
        assert_eq!(
            settings.port_envelope().start_port(),
            DEFAULT_WINDOWS_FIREWALL_PORT_ENVELOPE_START
        );
        assert_eq!(
            settings.port_envelope().end_port(),
            DEFAULT_WINDOWS_FIREWALL_PORT_ENVELOPE_END
        );
        assert_eq!(
            settings.max_explicit_range_ports(),
            DEFAULT_WINDOWS_FIREWALL_MAX_EXPLICIT_RANGE_PORTS
        );
        assert_eq!(
            settings.consent_policy(),
            DEFAULT_WINDOWS_FIREWALL_CONSENT_POLICY
        );
        assert_eq!(
            settings.privilege_scope(),
            DEFAULT_WINDOWS_FIREWALL_PRIVILEGE_SCOPE
        );
        assert_eq!(
            settings.default_protocol(),
            DEFAULT_WINDOWS_FIREWALL_PROTOCOL
        );
        assert_eq!(
            settings.default_port_selection_mode(),
            DEFAULT_WINDOWS_FIREWALL_PORT_SELECTION_MODE
        );
        assert_eq!(
            settings.default_interface_scope(),
            DEFAULT_WINDOWS_FIREWALL_INTERFACE_SCOPE
        );
        assert_eq!(
            settings.default_port_mapping_policy(),
            DEFAULT_WINDOWS_FIREWALL_PORT_MAPPING_POLICY
        );
        assert_eq!(
            settings.profile_scope(),
            DEFAULT_WINDOWS_FIREWALL_PROFILE_SCOPE
        );
        assert_eq!(
            settings.call_deadline_millis(),
            DEFAULT_WINDOWS_FIREWALL_CALL_DEADLINE_MILLIS
        );
    }
} // settings_try_new_admits_valid_defaults_and_exposes_accessors

/// Covers: XA-01, BRANCH-SETTINGS-RULE-PREFIX-EXCEEDS-MAXIMUM
/// Contract: WindowsFirewallSettings::try_new refuses rule_label_prefix longer than 64 bytes with RuleLabelPrefixExceedsMaximum.
/// Arrange: constructor params with a 65-byte valid FirewallRuleLabel.
/// Act: call WindowsFirewallSettings::try_new.
/// Assert: returns Err(RuleLabelPrefixExceedsMaximum { actual_bytes: 65, max_bytes: 64 }).
#[test]
fn settings_try_new_refuses_rule_prefix_exceeding_maximum() {
    // Arrange
    let oversized_label = build_firewall_rule_label(FirewallRuleLabelConstructorParamsOverrides {
        label: Some("a".repeat(65)),
    });
    let params = build_windows_firewall_settings_constructor_params(
        WindowsFirewallSettingsConstructorParamsOverrides {
            rule_label_prefix: Some(oversized_label),
            ..Default::default()
        },
    );

    // Act
    let outcome = WindowsFirewallSettings::try_new(params);

    // Assert
    assert_eq!(
        outcome,
        Err(
            WindowsFirewallSettingsError::RuleLabelPrefixExceedsMaximum {
                actual_bytes: 65,
                max_bytes: MAX_WINDOWS_FIREWALL_RULE_PREFIX_BYTES,
            }
        )
    );
} // settings_try_new_refuses_rule_prefix_exceeding_maximum

/// Covers: SI-19, BRANCH-SETTINGS-PRIVILEGED-PORT-REQUIRES-ELEVATION
/// Contract: WindowsFirewallSettings::try_new refuses port envelopes starting below 1_024 when privilege_scope is UnprivilegedApplicationPrompt, while admitting them under ElevatedSystemRule.
/// Arrange: constructor params with port_envelope 80..=2_000 under UnprivilegedApplicationPrompt and the same range under ElevatedSystemRule.
/// Act: call WindowsFirewallSettings::try_new for both parameter sets.
/// Assert: unprivileged fails with PrivilegedPortEnvelopeRequiresElevation; elevated returns Ok.
#[test]
fn settings_try_new_refuses_privileged_port_without_elevation() {
    // Arrange
    let privileged_range = build_firewall_port_range(FirewallPortRangeConstructorParamsOverrides {
        start_port: Some(80_u16),
        end_port: Some(2_000_u16),
    });
    let unprivileged_params = build_windows_firewall_settings_constructor_params(
        WindowsFirewallSettingsConstructorParamsOverrides {
            port_envelope: Some(privileged_range),
            privilege_scope: Some(FirewallPrivilegeScope::UnprivilegedApplicationPrompt),
            ..Default::default()
        },
    );
    let elevated_params = build_windows_firewall_settings_constructor_params(
        WindowsFirewallSettingsConstructorParamsOverrides {
            port_envelope: Some(privileged_range),
            privilege_scope: Some(FirewallPrivilegeScope::ElevatedSystemRule),
            ..Default::default()
        },
    );

    // Act
    let refused = WindowsFirewallSettings::try_new(unprivileged_params);
    let admitted = WindowsFirewallSettings::try_new(elevated_params);

    // Assert
    assert_eq!(
        refused,
        Err(
            WindowsFirewallSettingsError::PrivilegedPortEnvelopeRequiresElevation {
                start_port: 80_u16,
                min_unprivileged_port: MIN_UNPRIVILEGED_FIREWALL_PORT,
            }
        )
    );
    assert!(admitted.is_ok());
} // settings_try_new_refuses_privileged_port_without_elevation

/// Covers: ST-06, BRANCH-SETTINGS-INVALID-MAX-EXPLICIT-RANGE-PORTS
/// Contract: WindowsFirewallSettings::try_new refuses max_explicit_range_ports of 0, > 64, or exceeding port_envelope.port_count().
/// Arrange: three constructor param variants with max_explicit_range_ports = 0, 65, and 5 over a 3-port envelope 6_881..=6_883.
/// Act: call WindowsFirewallSettings::try_new on each variant.
/// Assert: each fails with exact InvalidMaxExplicitRangePorts carrying its span and envelope port count.
#[test]
fn settings_try_new_refuses_invalid_max_explicit_range_ports() {
    // Arrange
    let default_envelope_count =
        build_firewall_port_range(FirewallPortRangeConstructorParamsOverrides {
            start_port: Some(DEFAULT_WINDOWS_FIREWALL_PORT_ENVELOPE_START),
            end_port: Some(DEFAULT_WINDOWS_FIREWALL_PORT_ENVELOPE_END),
        })
        .port_count();
    let narrow_envelope = build_firewall_port_range(FirewallPortRangeConstructorParamsOverrides {
        start_port: Some(6_881_u16),
        end_port: Some(6_883_u16),
    });
    let cases = [
        (
            build_windows_firewall_settings_constructor_params(
                WindowsFirewallSettingsConstructorParamsOverrides {
                    max_explicit_range_ports: Some(0_u16),
                    ..Default::default()
                },
            ),
            0_u16,
            default_envelope_count,
        ),
        (
            build_windows_firewall_settings_constructor_params(
                WindowsFirewallSettingsConstructorParamsOverrides {
                    max_explicit_range_ports: Some(65_u16),
                    ..Default::default()
                },
            ),
            65_u16,
            default_envelope_count,
        ),
        (
            build_windows_firewall_settings_constructor_params(
                WindowsFirewallSettingsConstructorParamsOverrides {
                    port_envelope: Some(narrow_envelope),
                    max_explicit_range_ports: Some(5_u16),
                    ..Default::default()
                },
            ),
            5_u16,
            3_u16,
        ),
    ];

    // Act
    let outcomes: Vec<_> = cases
        .into_iter()
        .map(|(params, span, count)| (WindowsFirewallSettings::try_new(params), span, count))
        .collect();

    // Assert
    for (outcome, max_explicit_range_ports, envelope_port_count) in outcomes {
        assert_eq!(
            outcome,
            Err(WindowsFirewallSettingsError::InvalidMaxExplicitRangePorts {
                max_explicit_range_ports,
                max_allowed_span: MAX_WINDOWS_FIREWALL_EXPLICIT_RANGE_PORTS,
                envelope_port_count,
            })
        );
    }
} // settings_try_new_refuses_invalid_max_explicit_range_ports

/// Covers: XA-01, BRANCH-SETTINGS-CALL-DEADLINE-OUT-OF-BOUNDS
/// Contract: WindowsFirewallSettings::try_new refuses call_deadline_millis below 500 or above 60_000.
/// Arrange: constructor params with call_deadline_millis = 499 and 60_001.
/// Act: call WindowsFirewallSettings::try_new on both.
/// Assert: both fail with exact CallDeadlineOutOfBounds.
#[test]
fn settings_try_new_refuses_out_of_bounds_call_deadline() {
    // Arrange
    let cases = [499_u64, 60_001_u64].map(|millis| {
        (
            build_windows_firewall_settings_constructor_params(
                WindowsFirewallSettingsConstructorParamsOverrides {
                    call_deadline_millis: Some(millis),
                    ..Default::default()
                },
            ),
            millis,
        )
    });

    // Act
    let outcomes: Vec<_> = cases
        .into_iter()
        .map(|(params, millis)| (WindowsFirewallSettings::try_new(params), millis))
        .collect();

    // Assert
    for (outcome, actual_millis) in outcomes {
        assert_eq!(
            outcome,
            Err(WindowsFirewallSettingsError::CallDeadlineOutOfBounds {
                actual_millis,
                min_millis: MIN_WINDOWS_FIREWALL_CALL_DEADLINE_MILLIS,
                max_millis: MAX_WINDOWS_FIREWALL_CALL_DEADLINE_MILLIS,
            })
        );
    }
} // settings_try_new_refuses_out_of_bounds_call_deadline

/// Covers: XA-01, BRANCH-ERROR-DISPLAY-SECRET-FREE, BRANCH-ERROR-SOURCE-DELEGATE, BRANCH-ERROR-SOURCE-NONE
/// Contract: WindowsFirewallSettingsError is Send + Sync + 'static, formats non-empty secret-free Display text for every variant, delegates source() for FirewallDeclaration, and returns None for every local variant.
/// Arrange: one sample of every WindowsFirewallSettingsError variant.
/// Act: check Send + Sync + 'static, format via Display, and inspect Error::source() with downcast_ref.
/// Assert: every Display string is non-empty; FirewallDeclaration downcasts to the inner FirewallDeclarationError; every local variant returns source() == None.
#[test]
fn error_display_and_source_cover_every_variant() {
    // Arrange
    assert_send_sync_static::<WindowsFirewallSettingsError>();
    let inner = FirewallDeclarationError::UnknownIdentifierName {
        domain: FirewallDomain::ConsentPolicy,
        unrecognized_name: "allow_all".to_owned(),
    };
    let delegated = WindowsFirewallSettingsError::FirewallDeclaration(inner.clone());
    let local_variants = [
        WindowsFirewallSettingsError::DocumentDepthExceedsMaximum {
            actual_depth: 5,
            max_depth: MAX_WINDOWS_FIREWALL_SETTINGS_JSON_DEPTH,
        },
        WindowsFirewallSettingsError::DocumentSizeExceedsMaximum {
            actual_bytes: 5_000,
            max_bytes: MAX_WINDOWS_FIREWALL_SETTINGS_JSON_BYTES,
        },
        WindowsFirewallSettingsError::DocumentNotJsonObject,
        WindowsFirewallSettingsError::UnknownSettingsField {
            field_name: "extra".to_owned(),
        },
        WindowsFirewallSettingsError::MissingSchemaVersion,
        WindowsFirewallSettingsError::UnsupportedSchemaVersion {
            actual_version: 2,
            expected_version: WINDOWS_FIREWALL_SETTINGS_SCHEMA_VERSION,
        },
        WindowsFirewallSettingsError::FieldTypeMismatch {
            field: WindowsFirewallSettingsField::RuleLabelPrefix,
        },
        WindowsFirewallSettingsError::FieldIntegerOutOfRange {
            field: WindowsFirewallSettingsField::PortEnvelopeStart,
        },
        WindowsFirewallSettingsError::UnknownName {
            domain: WindowsFirewallSettingsDomain::ProfileScope,
            unrecognized_name: "public_only".to_owned(),
        },
        WindowsFirewallSettingsError::UnknownWireCode {
            domain: WindowsFirewallSettingsDomain::Domain,
            unrecognized_code: 99,
        },
        WindowsFirewallSettingsError::RuleLabelPrefixExceedsMaximum {
            actual_bytes: 65,
            max_bytes: MAX_WINDOWS_FIREWALL_RULE_PREFIX_BYTES,
        },
        WindowsFirewallSettingsError::PrivilegedPortEnvelopeRequiresElevation {
            start_port: 80,
            min_unprivileged_port: MIN_UNPRIVILEGED_FIREWALL_PORT,
        },
        WindowsFirewallSettingsError::InvalidMaxExplicitRangePorts {
            max_explicit_range_ports: 0,
            max_allowed_span: MAX_WINDOWS_FIREWALL_EXPLICIT_RANGE_PORTS,
            envelope_port_count: 10,
        },
        WindowsFirewallSettingsError::CallDeadlineOutOfBounds {
            actual_millis: 100,
            min_millis: MIN_WINDOWS_FIREWALL_CALL_DEADLINE_MILLIS,
            max_millis: MAX_WINDOWS_FIREWALL_CALL_DEADLINE_MILLIS,
        },
    ];

    // Act
    let delegated_display = delegated.to_string();
    let recovered = delegated
        .source()
        .and_then(|src| src.downcast_ref::<FirewallDeclarationError>());

    // Assert
    assert!(!delegated_display.is_empty());
    assert_eq!(recovered, Some(&inner));
    for variant in &local_variants {
        assert!(!variant.to_string().is_empty());
        assert!(variant.source().is_none());
    }
} // error_display_and_source_cover_every_variant
