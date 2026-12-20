//! Unit tests for validated FirewallRuleLabel, FirewallPortRange, and FirewallInterfaceTarget value objects.

use protocol_products::swarm_locators::{
    Ipv4PeerEndpointOverrides, Ipv6PeerEndpointOverrides, PeerIpReachability,
    build_ipv4_peer_endpoint, build_ipv6_peer_endpoint,
};

use super::interface::{
    FirewallDeclarationError, FirewallInterfaceScope, FirewallInterfaceTarget,
    FirewallInterfaceTargetKind, FirewallPortRange, FirewallPortSelectionMode, FirewallRuleLabel,
    MAX_EXPLICIT_FIREWALL_PORT_SPAN, MAX_FIREWALL_PORT, MAX_FIREWALL_RULE_LABEL_BYTES,
    MIN_FIREWALL_PORT,
};
use super::mock::{
    FirewallInterfaceTargetConstructorParamsOverrides, FirewallPortRangeConstructorParamsOverrides,
    FirewallRuleLabelConstructorParamsOverrides,
    build_firewall_interface_target_constructor_params, build_firewall_port_range,
    build_firewall_port_range_constructor_params, build_firewall_rule_label_constructor_params,
};

/// Covers: SI-19, BRANCH-RULE-LABEL-EMPTY, BRANCH-RULE-LABEL-EXCEEDS-MAXIMUM, BRANCH-RULE-LABEL-INVALID-SYNTAX, BRANCH-RULE-LABEL-VALID
/// Contract: FirewallRuleLabel::try_new refuses empty, >128-byte, leading-non-alphanumeric, and invalid-byte labels and admits [A-Za-z0-9][A-Za-z0-9._-]* labels up to 128 bytes.
/// Arrange: empty, 129-byte, leading-dash, embedded-space, 1-byte, and 128-byte candidate FirewallRuleLabelConstructorParams.
/// Act: invoke FirewallRuleLabel::try_new on each candidate and inspect as_str() and Display on valid labels.
/// Assert: invalid labels return exact EmptyRuleLabel, RuleLabelExceedsMaximum, or InvalidRuleLabelSyntax errors; valid labels preserve exact text.
#[test]
fn rule_label_validates_bounds_and_os_safe_syntax() {
    // Arrange
    let empty_params =
        build_firewall_rule_label_constructor_params(FirewallRuleLabelConstructorParamsOverrides {
            label: Some(String::new()),
        });
    let oversized_len = MAX_FIREWALL_RULE_LABEL_BYTES.saturating_add(1);
    let oversized_params =
        build_firewall_rule_label_constructor_params(FirewallRuleLabelConstructorParamsOverrides {
            label: Some("a".repeat(oversized_len)),
        });
    let leading_dash_params =
        build_firewall_rule_label_constructor_params(FirewallRuleLabelConstructorParamsOverrides {
            label: Some("-flag-injection".to_owned()),
        });
    let space_params =
        build_firewall_rule_label_constructor_params(FirewallRuleLabelConstructorParamsOverrides {
            label: Some("rule name".to_owned()),
        });
    let max_valid_text = format!("A{}", "b._-9".repeat(25)) + "xy";
    assert_eq!(max_valid_text.len(), MAX_FIREWALL_RULE_LABEL_BYTES);
    let min_valid_params =
        build_firewall_rule_label_constructor_params(FirewallRuleLabelConstructorParamsOverrides {
            label: Some("Z".to_owned()),
        });
    let max_valid_params =
        build_firewall_rule_label_constructor_params(FirewallRuleLabelConstructorParamsOverrides {
            label: Some(max_valid_text.clone()),
        });

    // Act
    let empty_res = FirewallRuleLabel::try_new(empty_params);
    let oversized_res = FirewallRuleLabel::try_new(oversized_params);
    let leading_dash_res = FirewallRuleLabel::try_new(leading_dash_params);
    let space_res = FirewallRuleLabel::try_new(space_params);
    let min_valid = FirewallRuleLabel::try_new(min_valid_params).expect("1-byte label is valid");
    let max_valid = FirewallRuleLabel::try_new(max_valid_params).expect("128-byte label is valid");

    // Assert
    assert_eq!(empty_res, Err(FirewallDeclarationError::EmptyRuleLabel));
    assert_eq!(
        oversized_res,
        Err(FirewallDeclarationError::RuleLabelExceedsMaximum {
            actual_bytes: oversized_len,
            max_bytes: MAX_FIREWALL_RULE_LABEL_BYTES,
        })
    );
    assert_eq!(
        leading_dash_res,
        Err(FirewallDeclarationError::InvalidRuleLabelSyntax {
            offending_byte: b'-',
            byte_offset: 0,
        })
    );
    assert_eq!(
        space_res,
        Err(FirewallDeclarationError::InvalidRuleLabelSyntax {
            offending_byte: b' ',
            byte_offset: 4,
        })
    );
    assert_eq!(min_valid.as_str(), "Z");
    assert_eq!(min_valid.to_string(), "Z");
    assert_eq!(max_valid.as_str(), max_valid_text.as_str());
    assert_eq!(max_valid.to_string(), max_valid_text);
} // rule_label_validates_bounds_and_os_safe_syntax

/// Covers: ST-06, BRANCH-PORT-RANGE-ZERO-PORT, BRANCH-PORT-RANGE-INVERTED, BRANCH-PORT-RANGE-VALID
/// Contract: FirewallPortRange::try_new refuses port 0 and inverted bounds, and computes exact port_count, contains_port, is_within, and Display for valid ranges including 1..=65_535.
/// Arrange: zero-start, zero-end, inverted, single-port, subrange, and full 1..=65_535 FirewallPortRangeConstructorParams.
/// Act: invoke FirewallPortRange::try_new and query start_port, end_port, port_count, contains_port, is_within, and Display.
/// Assert: zero and inverted bounds fail with exact errors while valid ranges produce exact counts, containment checks, and "<start>..=<end>" formatting.
#[test]
fn port_range_validates_bounds_counts_and_containment() {
    // Arrange
    let zero_start =
        build_firewall_port_range_constructor_params(FirewallPortRangeConstructorParamsOverrides {
            start_port: Some(0),
            end_port: Some(6_881),
        });
    let zero_end =
        build_firewall_port_range_constructor_params(FirewallPortRangeConstructorParamsOverrides {
            start_port: Some(6_881),
            end_port: Some(0),
        });
    let inverted =
        build_firewall_port_range_constructor_params(FirewallPortRangeConstructorParamsOverrides {
            start_port: Some(7_000),
            end_port: Some(6_881),
        });
    let full_params =
        build_firewall_port_range_constructor_params(FirewallPortRangeConstructorParamsOverrides {
            start_port: Some(MIN_FIREWALL_PORT),
            end_port: Some(MAX_FIREWALL_PORT),
        });
    let sub_params =
        build_firewall_port_range_constructor_params(FirewallPortRangeConstructorParamsOverrides {
            start_port: Some(6_881),
            end_port: Some(6_890),
        });

    // Act
    let zero_start_err = FirewallPortRange::try_new(zero_start);
    let zero_end_err = FirewallPortRange::try_new(zero_end);
    let inverted_err = FirewallPortRange::try_new(inverted);
    let full = FirewallPortRange::try_new(full_params).expect("full 1..=65535 range is valid");
    let sub = FirewallPortRange::try_new(sub_params).expect("6881..=6890 range is valid");

    // Assert
    assert_eq!(
        zero_start_err,
        Err(FirewallDeclarationError::ZeroFirewallPort)
    );
    assert_eq!(
        zero_end_err,
        Err(FirewallDeclarationError::ZeroFirewallPort)
    );
    assert_eq!(
        inverted_err,
        Err(FirewallDeclarationError::InvertedPortRange {
            start_port: 7_000,
            end_port: 6_881,
        })
    );
    assert_eq!(full.start_port(), MIN_FIREWALL_PORT);
    assert_eq!(full.end_port(), MAX_FIREWALL_PORT);
    assert_eq!(full.port_count(), u16::MAX);
    assert_eq!(sub.port_count(), 10);
    assert!(sub.contains_port(6_881));
    assert!(sub.contains_port(6_890));
    assert!(!sub.contains_port(6_880));
    assert!(!sub.contains_port(6_891));
    assert!(sub.is_within(full));
    assert!(!full.is_within(sub));
    assert_eq!(sub.to_string(), "6881..=6890");
} // port_range_validates_bounds_counts_and_containment

/// Covers: ST-06, BRANCH-PORT-RANGE-SELECTION-MODE-ADMITTED, BRANCH-PORT-RANGE-SELECTION-MODE-REFUSED
/// Contract: FirewallPortRange::validate_for_selection_mode enforces 1 <= max_explicit_span <= 64, single-port count for ExplicitPort, 2..=max_explicit_span count for ExplicitRange, and any range for Random.
/// Arrange: single-port, 10-port, and 65-port FirewallPortRange instances across Random, ExplicitPort, and ExplicitRange with boundary max_explicit_span values.
/// Act: invoke validate_for_selection_mode across valid and invalid combinations.
/// Assert: valid combinations return Ok(range) and invalid combinations return Err(PortRangeCountMismatchForSelectionMode) with exact fields.
#[test]
fn port_range_selection_mode_validation_enforces_span_ceilings() {
    // Arrange
    let single = build_firewall_port_range(FirewallPortRangeConstructorParamsOverrides {
        start_port: Some(6_881),
        end_port: Some(6_881),
    });
    let ten_ports = build_firewall_port_range(FirewallPortRangeConstructorParamsOverrides {
        start_port: Some(6_881),
        end_port: Some(6_890),
    });
    let wide_65 = build_firewall_port_range(FirewallPortRangeConstructorParamsOverrides {
        start_port: Some(6_881),
        end_port: Some(6_945),
    });

    // Act
    let random_ok = wide_65.validate_for_selection_mode(
        FirewallPortSelectionMode::Random,
        MAX_EXPLICIT_FIREWALL_PORT_SPAN,
    );
    let explicit_port_ok = single.validate_for_selection_mode(
        FirewallPortSelectionMode::ExplicitPort,
        MAX_EXPLICIT_FIREWALL_PORT_SPAN,
    );
    let explicit_range_ok =
        ten_ports.validate_for_selection_mode(FirewallPortSelectionMode::ExplicitRange, 10);
    let zero_span_err = single.validate_for_selection_mode(FirewallPortSelectionMode::Random, 0);
    let over_cap_span = MAX_EXPLICIT_FIREWALL_PORT_SPAN.saturating_add(1);
    let over_cap_span_err =
        single.validate_for_selection_mode(FirewallPortSelectionMode::ExplicitPort, over_cap_span);
    let explicit_port_multi_err = ten_ports.validate_for_selection_mode(
        FirewallPortSelectionMode::ExplicitPort,
        MAX_EXPLICIT_FIREWALL_PORT_SPAN,
    );
    let explicit_range_single_err = single.validate_for_selection_mode(
        FirewallPortSelectionMode::ExplicitRange,
        MAX_EXPLICIT_FIREWALL_PORT_SPAN,
    );
    let explicit_range_over_err = wide_65.validate_for_selection_mode(
        FirewallPortSelectionMode::ExplicitRange,
        MAX_EXPLICIT_FIREWALL_PORT_SPAN,
    );

    // Assert
    assert_eq!(random_ok, Ok(wide_65));
    assert_eq!(explicit_port_ok, Ok(single));
    assert_eq!(explicit_range_ok, Ok(ten_ports));
    assert_eq!(
        zero_span_err,
        Err(
            FirewallDeclarationError::PortRangeCountMismatchForSelectionMode {
                mode: FirewallPortSelectionMode::Random,
                port_count: 1,
                max_explicit_span: 0,
            }
        )
    );
    assert_eq!(
        over_cap_span_err,
        Err(
            FirewallDeclarationError::PortRangeCountMismatchForSelectionMode {
                mode: FirewallPortSelectionMode::ExplicitPort,
                port_count: 1,
                max_explicit_span: over_cap_span,
            }
        )
    );
    assert_eq!(
        explicit_port_multi_err,
        Err(
            FirewallDeclarationError::PortRangeCountMismatchForSelectionMode {
                mode: FirewallPortSelectionMode::ExplicitPort,
                port_count: 10,
                max_explicit_span: MAX_EXPLICIT_FIREWALL_PORT_SPAN,
            }
        )
    );
    assert_eq!(
        explicit_range_single_err,
        Err(
            FirewallDeclarationError::PortRangeCountMismatchForSelectionMode {
                mode: FirewallPortSelectionMode::ExplicitRange,
                port_count: 1,
                max_explicit_span: MAX_EXPLICIT_FIREWALL_PORT_SPAN,
            }
        )
    );
    assert_eq!(
        explicit_range_over_err,
        Err(
            FirewallDeclarationError::PortRangeCountMismatchForSelectionMode {
                mode: FirewallPortSelectionMode::ExplicitRange,
                port_count: 65,
                max_explicit_span: MAX_EXPLICIT_FIREWALL_PORT_SPAN,
            }
        )
    );
} // port_range_selection_mode_validation_enforces_span_ceilings

/// Covers: SI-19, ST-06, BRANCH-INTERFACE-TARGET-SCOPE-WIDE-VALID, BRANCH-INTERFACE-TARGET-SPECIFIC-ZERO-PORT, BRANCH-INTERFACE-TARGET-SPECIFIC-BOGON-REFUSED, BRANCH-INTERFACE-TARGET-SPECIFIC-VALID
/// Contract: FirewallInterfaceTarget::try_new admits scope-wide targets and non-bogon nonzero-port IPv4/IPv6 sockets while refusing port 0 and bogon endpoints.
/// Arrange: all four scope-wide variants, zero-port IPv4/IPv6 endpoints, bogon IPv4 (0.0.0.0) and IPv6 (::) endpoints, and valid loopback/private/global IPv4/IPv6 endpoints.
/// Act: invoke FirewallInterfaceTarget::try_new and query kind(), scope(), and specific_port() on admitted values.
/// Assert: scope-wide and non-bogon sockets succeed with exact scope/port projections; zero-port returns ZeroFirewallPort; bogon returns BogonInterfaceEndpointRefused.
#[test]
fn interface_target_admits_valid_categories_and_sockets_and_refuses_zero_port_and_bogon() {
    // Arrange
    let scope_wide_cases = [
        (
            FirewallInterfaceTargetKind::AllInterfaces,
            FirewallInterfaceScope::All,
        ),
        (
            FirewallInterfaceTargetKind::LoopbackOnly,
            FirewallInterfaceScope::Loopback,
        ),
        (
            FirewallInterfaceTargetKind::LocalNetworkOnly,
            FirewallInterfaceScope::LocalNetwork,
        ),
        (
            FirewallInterfaceTargetKind::GlobalUnicastOnly,
            FirewallInterfaceScope::GlobalUnicast,
        ),
    ];
    let zero_v4 = build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
        port: Some(0),
        ..Default::default()
    });
    let zero_v6 = build_ipv6_peer_endpoint(Ipv6PeerEndpointOverrides {
        port: Some(0),
        ..Default::default()
    });
    let bogon_v4 = build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
        octets: Some([0, 0, 0, 0]),
        port: Some(6_881),
    });
    let bogon_v6 = build_ipv6_peer_endpoint(Ipv6PeerEndpointOverrides {
        octets: Some([0_u8; 16]),
        port: Some(6_881),
    });
    let valid_v4 = build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
        octets: Some([127, 0, 0, 1]),
        port: Some(6_881),
    });
    let valid_v6 = build_ipv6_peer_endpoint(Ipv6PeerEndpointOverrides {
        port: Some(6_882),
        ..Default::default()
    });

    // Act
    let scope_wide_results: Vec<(
        FirewallInterfaceTargetKind,
        FirewallInterfaceScope,
        FirewallInterfaceTarget,
    )> = scope_wide_cases
        .into_iter()
        .map(|(kind, expected_scope)| {
            let target = FirewallInterfaceTarget::try_new(
                build_firewall_interface_target_constructor_params(
                    FirewallInterfaceTargetConstructorParamsOverrides { target: Some(kind) },
                ),
            )
            .expect("scope-wide target is valid");
            (kind, expected_scope, target)
        })
        .collect();
    let zero_v4_res =
        FirewallInterfaceTarget::try_new(build_firewall_interface_target_constructor_params(
            FirewallInterfaceTargetConstructorParamsOverrides {
                target: Some(FirewallInterfaceTargetKind::SpecificIpv4(zero_v4)),
            },
        ));
    let zero_v6_res =
        FirewallInterfaceTarget::try_new(build_firewall_interface_target_constructor_params(
            FirewallInterfaceTargetConstructorParamsOverrides {
                target: Some(FirewallInterfaceTargetKind::SpecificIpv6(zero_v6)),
            },
        ));
    let bogon_v4_res =
        FirewallInterfaceTarget::try_new(build_firewall_interface_target_constructor_params(
            FirewallInterfaceTargetConstructorParamsOverrides {
                target: Some(FirewallInterfaceTargetKind::SpecificIpv4(bogon_v4)),
            },
        ));
    let bogon_v6_res =
        FirewallInterfaceTarget::try_new(build_firewall_interface_target_constructor_params(
            FirewallInterfaceTargetConstructorParamsOverrides {
                target: Some(FirewallInterfaceTargetKind::SpecificIpv6(bogon_v6)),
            },
        ));
    let admitted_v4 =
        FirewallInterfaceTarget::try_new(build_firewall_interface_target_constructor_params(
            FirewallInterfaceTargetConstructorParamsOverrides {
                target: Some(FirewallInterfaceTargetKind::SpecificIpv4(valid_v4)),
            },
        ))
        .expect("loopback IPv4 target is valid");
    let admitted_v6 =
        FirewallInterfaceTarget::try_new(build_firewall_interface_target_constructor_params(
            FirewallInterfaceTargetConstructorParamsOverrides {
                target: Some(FirewallInterfaceTargetKind::SpecificIpv6(valid_v6)),
            },
        ))
        .expect("global IPv6 target is valid");

    // Assert
    for (kind, expected_scope, target) in scope_wide_results {
        assert_eq!(target.kind(), kind);
        assert_eq!(target.scope(), expected_scope);
        assert_eq!(target.specific_port(), None);
    }
    assert_eq!(zero_v4_res, Err(FirewallDeclarationError::ZeroFirewallPort));
    assert_eq!(zero_v6_res, Err(FirewallDeclarationError::ZeroFirewallPort));
    assert_eq!(
        bogon_v4_res,
        Err(FirewallDeclarationError::BogonInterfaceEndpointRefused {
            reachability: PeerIpReachability::Bogon,
        })
    );
    assert_eq!(
        bogon_v6_res,
        Err(FirewallDeclarationError::BogonInterfaceEndpointRefused {
            reachability: PeerIpReachability::Bogon,
        })
    );

    assert_eq!(
        admitted_v4.kind(),
        FirewallInterfaceTargetKind::SpecificIpv4(valid_v4)
    );
    assert_eq!(
        admitted_v4.scope(),
        FirewallInterfaceScope::SpecificEndpoint
    );
    assert_eq!(admitted_v4.specific_port(), Some(6_881));
    assert_eq!(
        admitted_v6.kind(),
        FirewallInterfaceTargetKind::SpecificIpv6(valid_v6)
    );
    assert_eq!(
        admitted_v6.scope(),
        FirewallInterfaceScope::SpecificEndpoint
    );
    assert_eq!(admitted_v6.specific_port(), Some(6_882));
} // interface_target_admits_valid_categories_and_sockets_and_refuses_zero_port_and_bogon
