//! Unit tests for closed-set identifiers, validated value objects, [`LinuxFirewallSettings`], and [`LinuxFirewallSettingsError`] in [`super`].

use std::collections::BTreeSet;
use std::time::Duration;

use firewall_port::declaration::{
    FirewallDeclarationError, FirewallIdentifier, FirewallPortRangeConstructorParamsOverrides,
    FirewallPrivilegeScope, MAX_EXPLICIT_FIREWALL_PORT_SPAN, MIN_UNPRIVILEGED_FIREWALL_PORT,
    build_firewall_port_range,
};

use super::{
    DEFAULT_ALLOW_PRIVILEGED_PORTS, DEFAULT_CALL_DEADLINE_MILLIS, DEFAULT_CONSENT_POLICY,
    DEFAULT_ENVELOPE_END_PORT, DEFAULT_ENVELOPE_START_PORT, DEFAULT_LINUX_CHAIN_NAME,
    DEFAULT_MAX_EXPLICIT_RANGE_PORTS, DEFAULT_PORT_MAPPING_POLICY, DEFAULT_PRIVILEGE_SCOPE,
    DEFAULT_RULE_LABEL_PREFIX, LinuxFirewallBackend, LinuxFirewallCallDeadline,
    LinuxFirewallCallDeadlineConstructorParams,
    LinuxFirewallCallDeadlineConstructorParamsOverrides, LinuxFirewallChainName,
    LinuxFirewallChainNameConstructorParams, LinuxFirewallChainNameConstructorParamsOverrides,
    LinuxFirewallPortEnvelopeField, LinuxFirewallRulePrefix,
    LinuxFirewallRulePrefixConstructorParams, LinuxFirewallRulePrefixConstructorParamsOverrides,
    LinuxFirewallSettings, LinuxFirewallSettingsConstructorParamsOverrides,
    LinuxFirewallSettingsError, LinuxFirewallSettingsField, MAX_CALL_DEADLINE_MILLIS,
    MAX_LINUX_CHAIN_NAME_BYTES, MAX_RULE_LABEL_PREFIX_BYTES, MIN_CALL_DEADLINE_MILLIS,
    build_linux_firewall_call_deadline_constructor_params,
    build_linux_firewall_chain_name_constructor_params,
    build_linux_firewall_rule_prefix_constructor_params,
    build_linux_firewall_settings_constructor_params,
};

/// Covers: XA-01, BRANCH-CLOSED-SET-ORDER
/// Contract: `ALL` on every closed-set identifier in settings is strictly ascending under `Ord` and matches `BTreeSet` iteration order.
/// Arrange: `ALL` slices for `LinuxFirewallBackend`, `LinuxFirewallSettingsField`, and `LinuxFirewallPortEnvelopeField`.
/// Act: insert each `ALL` slice into a `BTreeSet` and collect sorted vectors.
/// Assert: every `BTreeSet` matches `ALL` in exact strictly ascending order.
#[test]
fn closed_set_all_matches_strictly_ascending_btree_set_order() {
    // Arrange
    let backends = LinuxFirewallBackend::ALL;
    let settings_fields = LinuxFirewallSettingsField::ALL;
    let envelope_fields = LinuxFirewallPortEnvelopeField::ALL;

    // Act
    let sorted_backends: Vec<_> = backends
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let sorted_settings: Vec<_> = settings_fields
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let sorted_envelope: Vec<_> = envelope_fields
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_eq!(sorted_backends.as_slice(), &backends);
    assert_eq!(sorted_settings.as_slice(), &settings_fields);
    assert_eq!(sorted_envelope.as_slice(), &envelope_fields);
    assert!(backends.windows(2).all(|pair| pair[0] < pair[1]));
    assert!(settings_fields.windows(2).all(|pair| pair[0] < pair[1]));
    assert!(envelope_fields.windows(2).all(|pair| pair[0] < pair[1]));
} // closed_set_all_matches_strictly_ascending_btree_set_order

/// Covers: XA-01, BRANCH-BACKEND-SPELLING, BRANCH-BACKEND-ADMIT-KNOWN, BRANCH-BACKEND-REFUSE-UNKNOWN
/// Contract: `LinuxFirewallBackend` maps `Nftables`/`Ufw` to `"nftables"`/`"ufw"`, admits known spellings via `try_from_name` and `TryFrom<&str>`, and refuses unknown names.
/// Arrange: `LinuxFirewallBackend::ALL` and unknown backend `"iptables"`.
/// Act: query `name()`, admit via `try_from_name` and `TryFrom<&str>`, and attempt admission of `"iptables"`.
/// Assert: known spellings round-trip identically and `"iptables"` yields exact `UnknownBackendName`.
#[test]
fn backend_identifier_spellings_and_admission() {
    // Arrange
    let expected = [
        (LinuxFirewallBackend::Nftables, "nftables"),
        (LinuxFirewallBackend::Ufw, "ufw"),
    ];

    // Act
    let round_tripped: Vec<_> = LinuxFirewallBackend::ALL
        .into_iter()
        .map(|variant| {
            let name = variant.name();
            (
                variant,
                name,
                LinuxFirewallBackend::try_from_name(name),
                LinuxFirewallBackend::try_from(name),
            )
        })
        .collect();
    let unknown = LinuxFirewallBackend::try_from_name("iptables");
    let unknown_try_from = LinuxFirewallBackend::try_from("iptables");

    // Assert
    for ((variant, name, from_name, from_trait), (exp_variant, exp_name)) in
        round_tripped.into_iter().zip(expected)
    {
        assert_eq!(variant, exp_variant);
        assert_eq!(name, exp_name);
        assert_eq!(from_name, Ok(exp_variant));
        assert_eq!(from_trait, Ok(exp_variant));
    }
    let expected_err = Err(LinuxFirewallSettingsError::UnknownBackendName {
        unrecognized_name: "iptables".to_owned(),
    });
    assert_eq!(unknown, expected_err);
    assert_eq!(unknown_try_from, expected_err);
} // backend_identifier_spellings_and_admission

/// Covers: XA-01, BRANCH-SETTINGS-FIELD-SPELLING, BRANCH-SETTINGS-FIELD-ADMIT-KNOWN, BRANCH-SETTINGS-FIELD-REFUSE-UNKNOWN
/// Contract: `LinuxFirewallSettingsField` maps all ten fields to canonical snake-case JSON keys, admits known keys, and refuses unknown keys.
/// Arrange: all ten `LinuxFirewallSettingsField` variants and unknown key `"extra_key"`.
/// Act: query `name()`, admit via `try_from_name` and `TryFrom<&str>`, and attempt admission of `"extra_key"`.
/// Assert: all ten canonical spellings round-trip and `"extra_key"` yields exact `UnknownSettingKey`.
#[test]
fn settings_field_spellings_and_admission() {
    // Arrange
    let expected = [
        (LinuxFirewallSettingsField::Backend, "backend"),
        (LinuxFirewallSettingsField::ChainName, "chain_name"),
        (
            LinuxFirewallSettingsField::RuleLabelPrefix,
            "rule_label_prefix",
        ),
        (
            LinuxFirewallSettingsField::AdmittedPortEnvelope,
            "admitted_port_envelope",
        ),
        (
            LinuxFirewallSettingsField::MaxExplicitRangePorts,
            "max_explicit_range_ports",
        ),
        (
            LinuxFirewallSettingsField::AllowPrivilegedPorts,
            "allow_privileged_ports",
        ),
        (LinuxFirewallSettingsField::ConsentPolicy, "consent_policy"),
        (
            LinuxFirewallSettingsField::PrivilegeScope,
            "privilege_scope",
        ),
        (
            LinuxFirewallSettingsField::PortMappingPolicy,
            "port_mapping_policy",
        ),
        (
            LinuxFirewallSettingsField::CallDeadlineMillis,
            "call_deadline_millis",
        ),
    ];

    // Act
    let unknown = LinuxFirewallSettingsField::try_from_name("extra_key");
    let unknown_try_from = LinuxFirewallSettingsField::try_from("extra_key");

    // Assert
    for (variant, exp_name) in expected {
        assert_eq!(variant.name(), exp_name);
        assert_eq!(
            LinuxFirewallSettingsField::try_from_name(exp_name),
            Ok(variant)
        );
        assert_eq!(LinuxFirewallSettingsField::try_from(exp_name), Ok(variant));
    }
    let expected_err = Err(LinuxFirewallSettingsError::UnknownSettingKey {
        key: "extra_key".to_owned(),
    });
    assert_eq!(unknown, expected_err);
    assert_eq!(unknown_try_from, expected_err);
} // settings_field_spellings_and_admission

/// Covers: XA-01, BRANCH-PORT-ENVELOPE-FIELD-SPELLING, BRANCH-PORT-ENVELOPE-FIELD-ADMIT-KNOWN, BRANCH-PORT-ENVELOPE-FIELD-REFUSE-UNKNOWN
/// Contract: `LinuxFirewallPortEnvelopeField` maps `StartPort`/`EndPort` to `"start_port"`/`"end_port"`, admits known keys, and refuses unknown keys.
/// Arrange: `StartPort`, `EndPort`, and unknown key `"protocol"`.
/// Act: query `name()`, admit via `try_from_name` and `TryFrom<&str>`, and attempt admission of `"protocol"`.
/// Assert: both known keys round-trip and `"protocol"` yields exact `UnknownPortEnvelopeKey`.
#[test]
fn port_envelope_field_spellings_and_admission() {
    // Arrange
    let expected = [
        (LinuxFirewallPortEnvelopeField::StartPort, "start_port"),
        (LinuxFirewallPortEnvelopeField::EndPort, "end_port"),
    ];

    // Act
    let unknown = LinuxFirewallPortEnvelopeField::try_from_name("protocol");
    let unknown_try_from = LinuxFirewallPortEnvelopeField::try_from("protocol");

    // Assert
    for (variant, exp_name) in expected {
        assert_eq!(variant.name(), exp_name);
        assert_eq!(
            LinuxFirewallPortEnvelopeField::try_from_name(exp_name),
            Ok(variant)
        );
        assert_eq!(
            LinuxFirewallPortEnvelopeField::try_from(exp_name),
            Ok(variant)
        );
    }
    let expected_err = Err(LinuxFirewallSettingsError::UnknownPortEnvelopeKey {
        key: "protocol".to_owned(),
    });
    assert_eq!(unknown, expected_err);
    assert_eq!(unknown_try_from, expected_err);
} // port_envelope_field_spellings_and_admission

/// Covers: XA-01, BRANCH-CHAIN-NAME-EMPTY, BRANCH-CHAIN-NAME-EXCEEDS-MAXIMUM, BRANCH-CHAIN-NAME-INVALID-SYNTAX, BRANCH-CHAIN-NAME-VALID
/// Contract: `LinuxFirewallChainName::try_new` rejects empty, over-64-byte, leading-non-alnum, and invalid-byte names, and admits valid `[A-Za-z0-9][A-Za-z0-9._-]*` names.
/// Arrange: empty, 65-byte, leading-hyphen, space-containing, and valid 64-byte chain name constructor params.
/// Act: invoke `LinuxFirewallChainName::try_new` on each candidate.
/// Assert: invalid candidates return exact typed errors and valid candidate exposes `as_str` and `Display`.
#[test]
fn chain_name_constructor_enforces_bounds_and_syntax() {
    // Arrange
    let empty = LinuxFirewallChainNameConstructorParams {
        name: String::new(),
    };
    let oversized = LinuxFirewallChainNameConstructorParams {
        name: "a".repeat(MAX_LINUX_CHAIN_NAME_BYTES + 1),
    };
    let leading_hyphen = LinuxFirewallChainNameConstructorParams {
        name: "-A".to_owned(),
    };
    let interior_space = LinuxFirewallChainNameConstructorParams {
        name: "chain name".to_owned(),
    };
    let valid_params = build_linux_firewall_chain_name_constructor_params(
        LinuxFirewallChainNameConstructorParamsOverrides {
            name: Some("ct_chain.0-9".to_owned()),
        },
    );

    // Act
    let empty_res = LinuxFirewallChainName::try_new(empty);
    let oversized_res = LinuxFirewallChainName::try_new(oversized);
    let leading_res = LinuxFirewallChainName::try_new(leading_hyphen);
    let space_res = LinuxFirewallChainName::try_new(interior_space);
    let valid_res = LinuxFirewallChainName::try_new(valid_params);

    // Assert
    assert_eq!(empty_res, Err(LinuxFirewallSettingsError::EmptyChainName));
    assert_eq!(
        oversized_res,
        Err(LinuxFirewallSettingsError::ChainNameExceedsMaximum {
            actual_bytes: MAX_LINUX_CHAIN_NAME_BYTES + 1,
            max_bytes: MAX_LINUX_CHAIN_NAME_BYTES,
        })
    );
    assert_eq!(
        leading_res,
        Err(LinuxFirewallSettingsError::InvalidChainNameSyntax {
            offending_byte: b'-',
            byte_offset: 0,
        })
    );
    assert_eq!(
        space_res,
        Err(LinuxFirewallSettingsError::InvalidChainNameSyntax {
            offending_byte: b' ',
            byte_offset: 5,
        })
    );
    assert!(valid_res.is_ok());
    if let Ok(chain_name) = valid_res {
        assert_eq!(chain_name.as_str(), "ct_chain.0-9");
        assert_eq!(chain_name.to_string(), "ct_chain.0-9");
    }
} // chain_name_constructor_enforces_bounds_and_syntax

/// Covers: XA-01, BRANCH-RULE-PREFIX-EXCEEDS-MAXIMUM, BRANCH-RULE-PREFIX-LABEL-REFUSAL, BRANCH-RULE-PREFIX-VALID
/// Contract: `LinuxFirewallRulePrefix::try_new` enforces the 64-byte ceiling, delegates syntax validation to `FirewallRuleLabel::try_new`, and exposes `as_str`, `as_rule_label`, and `Display`.
/// Arrange: 65-byte prefix, empty prefix, invalid-syntax prefix, and valid default prefix.
/// Act: invoke `LinuxFirewallRulePrefix::try_new` on each candidate.
/// Assert: oversized returns `RulePrefixExceedsMaximum`, label refusals wrap `FirewallDeclarationError`, and valid prefix formats cleanly.
#[test]
fn rule_prefix_constructor_enforces_ceiling_and_delegates_label_validation() {
    // Arrange
    let oversized = LinuxFirewallRulePrefixConstructorParams {
        prefix: "p".repeat(MAX_RULE_LABEL_PREFIX_BYTES + 1),
    };
    let empty = LinuxFirewallRulePrefixConstructorParams {
        prefix: String::new(),
    };
    let invalid_syntax = LinuxFirewallRulePrefixConstructorParams {
        prefix: "-bad".to_owned(),
    };
    let valid_params = build_linux_firewall_rule_prefix_constructor_params(
        LinuxFirewallRulePrefixConstructorParamsOverrides::default(),
    );

    // Act
    let oversized_res = LinuxFirewallRulePrefix::try_new(oversized);
    let empty_res = LinuxFirewallRulePrefix::try_new(empty);
    let invalid_res = LinuxFirewallRulePrefix::try_new(invalid_syntax);
    let valid_res = LinuxFirewallRulePrefix::try_new(valid_params);

    // Assert
    assert_eq!(
        oversized_res,
        Err(LinuxFirewallSettingsError::RulePrefixExceedsMaximum {
            actual_bytes: MAX_RULE_LABEL_PREFIX_BYTES + 1,
            max_bytes: MAX_RULE_LABEL_PREFIX_BYTES,
        })
    );
    assert_eq!(
        empty_res,
        Err(LinuxFirewallSettingsError::FirewallDeclaration(
            FirewallDeclarationError::EmptyRuleLabel
        ))
    );
    assert_eq!(
        invalid_res,
        Err(LinuxFirewallSettingsError::FirewallDeclaration(
            FirewallDeclarationError::InvalidRuleLabelSyntax {
                offending_byte: b'-',
                byte_offset: 0,
            }
        ))
    );
    assert!(valid_res.is_ok());
    if let Ok(prefix) = valid_res {
        assert_eq!(prefix.as_str(), DEFAULT_RULE_LABEL_PREFIX);
        assert_eq!(prefix.as_rule_label().as_str(), DEFAULT_RULE_LABEL_PREFIX);
        assert_eq!(prefix.to_string(), DEFAULT_RULE_LABEL_PREFIX);
    }
} // rule_prefix_constructor_enforces_ceiling_and_delegates_label_validation

/// Covers: XA-01, BRANCH-CALL-DEADLINE-BELOW-MINIMUM, BRANCH-CALL-DEADLINE-ABOVE-MAXIMUM, BRANCH-CALL-DEADLINE-VALID
/// Contract: `LinuxFirewallCallDeadline::try_new` enforces `100..=120_000` ms and projects `as_millis`, `as_duration`, and `<millis>ms` Display.
/// Arrange: sub-minimum (`99`), above-maximum (`120_001`), minimum (`100`), and maximum (`120_000`) deadlines.
/// Act: invoke `LinuxFirewallCallDeadline::try_new` on each candidate.
/// Assert: out-of-bounds values return exact `CallDeadlineOutOfBounds` and boundary values succeed with exact projections.
#[test]
fn call_deadline_constructor_enforces_bounds_and_projects_duration() {
    // Arrange
    let below_min = LinuxFirewallCallDeadlineConstructorParams {
        millis: MIN_CALL_DEADLINE_MILLIS - 1,
    };
    let above_max = LinuxFirewallCallDeadlineConstructorParams {
        millis: MAX_CALL_DEADLINE_MILLIS + 1,
    };
    let at_min = build_linux_firewall_call_deadline_constructor_params(
        LinuxFirewallCallDeadlineConstructorParamsOverrides {
            millis: Some(MIN_CALL_DEADLINE_MILLIS),
        },
    );
    let at_max = build_linux_firewall_call_deadline_constructor_params(
        LinuxFirewallCallDeadlineConstructorParamsOverrides {
            millis: Some(MAX_CALL_DEADLINE_MILLIS),
        },
    );

    // Act
    let below_res = LinuxFirewallCallDeadline::try_new(below_min);
    let above_res = LinuxFirewallCallDeadline::try_new(above_max);
    let min_res = LinuxFirewallCallDeadline::try_new(at_min);
    let max_res = LinuxFirewallCallDeadline::try_new(at_max);

    // Assert
    assert_eq!(
        below_res,
        Err(LinuxFirewallSettingsError::CallDeadlineOutOfBounds {
            actual_millis: MIN_CALL_DEADLINE_MILLIS - 1,
            min_millis: MIN_CALL_DEADLINE_MILLIS,
            max_millis: MAX_CALL_DEADLINE_MILLIS,
        })
    );
    assert_eq!(
        above_res,
        Err(LinuxFirewallSettingsError::CallDeadlineOutOfBounds {
            actual_millis: MAX_CALL_DEADLINE_MILLIS + 1,
            min_millis: MIN_CALL_DEADLINE_MILLIS,
            max_millis: MAX_CALL_DEADLINE_MILLIS,
        })
    );
    assert!(min_res.is_ok());
    assert!(max_res.is_ok());
    if let Ok(deadline) = min_res {
        assert_eq!(deadline.as_millis(), MIN_CALL_DEADLINE_MILLIS);
        assert_eq!(
            deadline.as_duration(),
            Duration::from_millis(MIN_CALL_DEADLINE_MILLIS)
        );
        assert_eq!(
            deadline.to_string(),
            format!("{MIN_CALL_DEADLINE_MILLIS}ms")
        );
    }
    if let Ok(deadline) = max_res {
        assert_eq!(deadline.as_millis(), MAX_CALL_DEADLINE_MILLIS);
        assert_eq!(
            deadline.as_duration(),
            Duration::from_millis(MAX_CALL_DEADLINE_MILLIS)
        );
        assert_eq!(
            deadline.to_string(),
            format!("{MAX_CALL_DEADLINE_MILLIS}ms")
        );
    }
} // call_deadline_constructor_enforces_bounds_and_projects_duration

/// Covers: SI-19, ST-06, BRANCH-SETTINGS-PRIVILEGED-SCOPE-MISMATCH, BRANCH-SETTINGS-PRIVILEGED-ENVELOPE-REFUSED, BRANCH-SETTINGS-MAX-EXPLICIT-SPAN-INVALID, BRANCH-SETTINGS-VALID-AND-DEFAULT
/// Contract: `LinuxFirewallSettings::try_new` enforces privileged-port scope, unprivileged envelope floor, and explicit span bounds, while `default_settings` produces canonical Linux defaults.
/// Arrange: invalid scope mismatch, privileged envelope without opt-in, zero/over-64/over-envelope explicit spans, and default params.
/// Act: invoke `LinuxFirewallSettings::try_new` on each case and `LinuxFirewallSettings::default_settings()`.
/// Assert: each invalid case returns its exact error and `default_settings` matches all declared constants and getters.
#[test]
fn settings_constructor_enforces_cross_field_invariants_and_defaults() {
    // Arrange
    let scope_mismatch = build_linux_firewall_settings_constructor_params(
        LinuxFirewallSettingsConstructorParamsOverrides {
            allow_privileged_ports: Some(true),
            privilege_scope: Some(FirewallPrivilegeScope::UnprivilegedApplicationPrompt),
            ..Default::default()
        },
    );
    let priv_envelope_refused = build_linux_firewall_settings_constructor_params(
        LinuxFirewallSettingsConstructorParamsOverrides {
            allow_privileged_ports: Some(false),
            admitted_port_envelope: Some(build_firewall_port_range(
                FirewallPortRangeConstructorParamsOverrides {
                    start_port: Some(80_u16),
                    end_port: Some(2_000_u16),
                },
            )),
            ..Default::default()
        },
    );
    let zero_span = build_linux_firewall_settings_constructor_params(
        LinuxFirewallSettingsConstructorParamsOverrides {
            max_explicit_range_ports: Some(0_u16),
            ..Default::default()
        },
    );
    let over_ceiling_span = build_linux_firewall_settings_constructor_params(
        LinuxFirewallSettingsConstructorParamsOverrides {
            max_explicit_range_ports: Some(MAX_EXPLICIT_FIREWALL_PORT_SPAN + 1),
            ..Default::default()
        },
    );
    let over_envelope_span = build_linux_firewall_settings_constructor_params(
        LinuxFirewallSettingsConstructorParamsOverrides {
            admitted_port_envelope: Some(build_firewall_port_range(
                FirewallPortRangeConstructorParamsOverrides {
                    start_port: Some(50_000_u16),
                    end_port: Some(50_004_u16),
                },
            )),
            max_explicit_range_ports: Some(6_u16),
            ..Default::default()
        },
    );

    // Act
    let scope_res = LinuxFirewallSettings::try_new(scope_mismatch);
    let priv_res = LinuxFirewallSettings::try_new(priv_envelope_refused);
    let zero_res = LinuxFirewallSettings::try_new(zero_span);
    let ceiling_res = LinuxFirewallSettings::try_new(over_ceiling_span);
    let envelope_res = LinuxFirewallSettings::try_new(over_envelope_span);
    let defaults = LinuxFirewallSettings::default_settings();

    // Assert
    assert_eq!(
        scope_res,
        Err(LinuxFirewallSettingsError::PrivilegedPortsRequireElevatedScope)
    );
    assert_eq!(
        priv_res,
        Err(LinuxFirewallSettingsError::PrivilegedPortEnvelopeRefused {
            start_port: 80_u16,
            min_unprivileged_port: MIN_UNPRIVILEGED_FIREWALL_PORT,
        })
    );
    assert_eq!(
        zero_res,
        Err(LinuxFirewallSettingsError::InvalidMaxExplicitRangePorts {
            max_explicit_range_ports: 0_u16,
            envelope_port_count: defaults.admitted_port_envelope().port_count(),
            max_allowed_span: MAX_EXPLICIT_FIREWALL_PORT_SPAN,
        })
    );
    assert_eq!(
        ceiling_res,
        Err(LinuxFirewallSettingsError::InvalidMaxExplicitRangePorts {
            max_explicit_range_ports: MAX_EXPLICIT_FIREWALL_PORT_SPAN + 1,
            envelope_port_count: defaults.admitted_port_envelope().port_count(),
            max_allowed_span: MAX_EXPLICIT_FIREWALL_PORT_SPAN,
        })
    );
    assert_eq!(
        envelope_res,
        Err(LinuxFirewallSettingsError::InvalidMaxExplicitRangePorts {
            max_explicit_range_ports: 6_u16,
            envelope_port_count: 5_u16,
            max_allowed_span: MAX_EXPLICIT_FIREWALL_PORT_SPAN,
        })
    );
    assert_eq!(defaults.member_identifier(), FirewallIdentifier::Linux);
    assert_eq!(defaults.backend(), LinuxFirewallBackend::Nftables);
    assert_eq!(defaults.chain_name().as_str(), DEFAULT_LINUX_CHAIN_NAME);
    assert_eq!(
        defaults.rule_label_prefix().as_str(),
        DEFAULT_RULE_LABEL_PREFIX
    );
    assert_eq!(
        defaults.admitted_port_envelope().start_port(),
        DEFAULT_ENVELOPE_START_PORT
    );
    assert_eq!(
        defaults.admitted_port_envelope().end_port(),
        DEFAULT_ENVELOPE_END_PORT
    );
    assert_eq!(
        defaults.max_explicit_range_ports(),
        DEFAULT_MAX_EXPLICIT_RANGE_PORTS
    );
    assert_eq!(
        defaults.allow_privileged_ports(),
        DEFAULT_ALLOW_PRIVILEGED_PORTS
    );
    assert_eq!(defaults.consent_policy(), DEFAULT_CONSENT_POLICY);
    assert_eq!(defaults.privilege_scope(), DEFAULT_PRIVILEGE_SCOPE);
    assert_eq!(defaults.port_mapping_policy(), DEFAULT_PORT_MAPPING_POLICY);
    assert_eq!(
        defaults.call_deadline().as_millis(),
        DEFAULT_CALL_DEADLINE_MILLIS
    );
} // settings_constructor_enforces_cross_field_invariants_and_defaults
