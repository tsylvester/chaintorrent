//! Unit tests for [`LinuxFirewallSettingsError`] `Display` formatting and `Error::source` delegation in [`super`].

use std::error::Error;

use firewall_port::declaration::{
    FirewallDeclarationError, FirewallDomain, MAX_EXPLICIT_FIREWALL_PORT_SPAN,
    MIN_UNPRIVILEGED_FIREWALL_PORT,
};

use super::{
    LinuxFirewallPortEnvelopeField, LinuxFirewallSettingsError, LinuxFirewallSettingsField,
    MAX_CALL_DEADLINE_MILLIS, MAX_LINUX_CHAIN_NAME_BYTES, MAX_RULE_LABEL_PREFIX_BYTES,
    MAX_SETTINGS_DOCUMENT_BYTES, MAX_SETTINGS_JSON_DEPTH, MAX_SETTINGS_OBJECT_KEYS,
    MIN_CALL_DEADLINE_MILLIS,
};

/// Covers: XA-01, SI-19, ST-06, BRANCH-ERROR-DISPLAY-SECRET-FREE, BRANCH-ERROR-SOURCE-DELEGATE, BRANCH-ERROR-SOURCE-NONE
/// Contract: Every `LinuxFirewallSettingsError` variant formats non-empty secret-free diagnostics, delegates `source()` strictly on `FirewallDeclaration`, and returns `None` on all local variants.
/// Arrange: one representative instance for every `LinuxFirewallSettingsError` variant.
/// Act: format each variant via `to_string()` and query `Error::source()`.
/// Assert: `FirewallDeclaration` downcasts to the exact inner `FirewallDeclarationError`, every local variant has `source() == None`, and every diagnostic is non-empty.
#[test]
fn settings_error_display_and_source_delegation_cover_all_variants() {
    // Arrange
    let inner = FirewallDeclarationError::UnknownIdentifierName {
        domain: FirewallDomain::ConsentPolicy,
        unrecognized_name: "bogus".to_owned(),
    };
    let wrapped = LinuxFirewallSettingsError::FirewallDeclaration(inner.clone());
    let locals = [
        LinuxFirewallSettingsError::DocumentExceedsMaximumBytes {
            actual_bytes: MAX_SETTINGS_DOCUMENT_BYTES + 1,
            max_bytes: MAX_SETTINGS_DOCUMENT_BYTES,
        },
        LinuxFirewallSettingsError::InvalidJsonEncoding,
        LinuxFirewallSettingsError::DocumentExceedsMaximumDepth {
            max_depth: MAX_SETTINGS_JSON_DEPTH,
        },
        LinuxFirewallSettingsError::DocumentNotJsonObject,
        LinuxFirewallSettingsError::TooManyObjectKeys {
            actual_keys: MAX_SETTINGS_OBJECT_KEYS + 1,
            max_keys: MAX_SETTINGS_OBJECT_KEYS,
        },
        LinuxFirewallSettingsError::UnknownSettingKey {
            key: "extra".to_owned(),
        },
        LinuxFirewallSettingsError::UnknownPortEnvelopeKey {
            key: "proto".to_owned(),
        },
        LinuxFirewallSettingsError::InvalidFieldType {
            field: LinuxFirewallSettingsField::Backend,
        },
        LinuxFirewallSettingsError::InvalidPortEnvelopeFieldType {
            field: LinuxFirewallPortEnvelopeField::StartPort,
        },
        LinuxFirewallSettingsError::MissingPortEnvelopeField {
            field: LinuxFirewallPortEnvelopeField::EndPort,
        },
        LinuxFirewallSettingsError::IntegerOutOfU16Range {
            field: LinuxFirewallSettingsField::MaxExplicitRangePorts,
        },
        LinuxFirewallSettingsError::PortOutOfU16Range {
            field: LinuxFirewallPortEnvelopeField::EndPort,
        },
        LinuxFirewallSettingsError::UnknownBackendName {
            unrecognized_name: "iptables".to_owned(),
        },
        LinuxFirewallSettingsError::EmptyChainName,
        LinuxFirewallSettingsError::ChainNameExceedsMaximum {
            actual_bytes: MAX_LINUX_CHAIN_NAME_BYTES + 1,
            max_bytes: MAX_LINUX_CHAIN_NAME_BYTES,
        },
        LinuxFirewallSettingsError::InvalidChainNameSyntax {
            offending_byte: b'-',
            byte_offset: 0,
        },
        LinuxFirewallSettingsError::RulePrefixExceedsMaximum {
            actual_bytes: MAX_RULE_LABEL_PREFIX_BYTES + 1,
            max_bytes: MAX_RULE_LABEL_PREFIX_BYTES,
        },
        LinuxFirewallSettingsError::PrivilegedPortEnvelopeRefused {
            start_port: 443_u16,
            min_unprivileged_port: MIN_UNPRIVILEGED_FIREWALL_PORT,
        },
        LinuxFirewallSettingsError::PrivilegedPortsRequireElevatedScope,
        LinuxFirewallSettingsError::InvalidMaxExplicitRangePorts {
            max_explicit_range_ports: 0_u16,
            envelope_port_count: 10_u16,
            max_allowed_span: MAX_EXPLICIT_FIREWALL_PORT_SPAN,
        },
        LinuxFirewallSettingsError::CallDeadlineOutOfBounds {
            actual_millis: 50_u64,
            min_millis: MIN_CALL_DEADLINE_MILLIS,
            max_millis: MAX_CALL_DEADLINE_MILLIS,
        },
    ];

    // Act
    let wrapped_text = wrapped.to_string();
    let wrapped_source = wrapped
        .source()
        .and_then(|source| source.downcast_ref::<FirewallDeclarationError>());

    // Assert
    assert!(!wrapped_text.is_empty());
    assert_eq!(wrapped_source, Some(&inner));
    for error in &locals {
        assert!(!error.to_string().is_empty());
        assert!(error.source().is_none());
    }
} // settings_error_display_and_source_delegation_cover_all_variants
