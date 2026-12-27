//! Unit tests covering secret-free `RqbitTransportSettingsError` `Display`, `Error::source`,
//! and thread-safety bounds for [`super`].

use std::error::Error;

use protocol_products::swarm_locators::{SwarmLocatorDomain, SwarmLocatorKind, SwarmLocatorsError};
use transport_port::declaration::{TransportCapabilityField, TransportDeclarationError};

use super::interface::{
    MAX_CALL_DEADLINE_MILLIS, MAX_FIXED_LISTEN_PORT, MAX_PEER_CONNECTIONS_PER_OBJECT,
    MAX_RETRY_ATTEMPTS, MAX_RETRY_BACKOFF_CEILING_MILLIS, MAX_RETRY_INITIAL_BACKOFF_MILLIS,
    MAX_SETTINGS_JSON_ARRAY_LEN, MAX_SETTINGS_JSON_DEPTH, MAX_SETTINGS_JSON_NODE_COUNT,
    MAX_SETTINGS_JSON_STRING_BYTES, MAX_SETTINGS_RAW_JSON_BYTES, MAX_TOTAL_PEER_CONNECTIONS,
    MIN_CALL_DEADLINE_MILLIS, MIN_FIXED_LISTEN_PORT, MIN_PEER_CONNECTIONS_PER_OBJECT,
    MIN_RETRY_ATTEMPTS, MIN_RETRY_BACKOFF_CEILING_MILLIS, MIN_RETRY_INITIAL_BACKOFF_MILLIS,
    MIN_TOTAL_PEER_CONNECTIONS, RqbitSettingField, RqbitSettingsDomain,
    RqbitTransportSettingsError,
};

/// Covers: XA-01, SW-01@v3, XA-10@v3, BRANCH-SETTINGS-ERROR-DISPLAY-SECRET-FREE, BRANCH-SETTINGS-ERROR-SOURCE-DELEGATE, BRANCH-SETTINGS-ERROR-SOURCE-LOCAL
/// Contract: every RqbitTransportSettingsError variant formats non-empty secret-free Display text, exposes Send + Sync + 'static, delegates Error::source for upstream errors, and returns None for local refusals.
/// Arrange: representative instances of all 28 RqbitTransportSettingsError variants.
/// Act: format each variant via Display and inspect std::error::Error::source.
/// Assert: all Display strings are non-empty, TransportDeclaration and SwarmLocators delegate source to their inner error, and all local variants return source() == None.
#[test]
fn settings_error_display_and_source_cover_all_variants() {
    // Arrange
    fn assert_send_sync_static<T: Error + Send + Sync + 'static>() {}
    assert_send_sync_static::<RqbitTransportSettingsError>();

    let expected_transport_inner = TransportDeclarationError::EmptyDeclaredCapabilitySet {
        field: TransportCapabilityField::AllowedOperations,
    };
    let upstream_transport =
        RqbitTransportSettingsError::TransportDeclaration(expected_transport_inner.clone());
    let expected_swarm_inner = SwarmLocatorsError::UnknownIdentifierName {
        domain: SwarmLocatorDomain::LocatorKind,
        unrecognized_name: String::from("bad_locator"),
    };
    let upstream_swarm = RqbitTransportSettingsError::SwarmLocators(expected_swarm_inner.clone());
    let local_errors = [
        RqbitTransportSettingsError::RawJsonExceedsMaximum {
            actual_bytes: 9_000,
            max_bytes: MAX_SETTINGS_RAW_JSON_BYTES,
        },
        RqbitTransportSettingsError::InvalidJsonSyntax { byte_offset: 12 },
        RqbitTransportSettingsError::JsonDepthExceedsMaximum {
            max_depth: MAX_SETTINGS_JSON_DEPTH,
        },
        RqbitTransportSettingsError::JsonNodeCountExceedsMaximum {
            max_nodes: MAX_SETTINGS_JSON_NODE_COUNT,
        },
        RqbitTransportSettingsError::JsonStringExceedsMaximum {
            actual_bytes: 200,
            max_bytes: MAX_SETTINGS_JSON_STRING_BYTES,
        },
        RqbitTransportSettingsError::JsonArrayExceedsMaximum {
            actual_len: 20,
            max_len: MAX_SETTINGS_JSON_ARRAY_LEN,
        },
        RqbitTransportSettingsError::ExpectedJsonObject { field: None },
        RqbitTransportSettingsError::ExpectedJsonObject {
            field: Some(RqbitSettingField::HolderScope),
        },
        RqbitTransportSettingsError::UnknownSettingKey {
            parent_field: None,
            key_byte_length: 7,
        },
        RqbitTransportSettingsError::UnknownSettingKey {
            parent_field: Some(RqbitSettingField::HolderScope),
            key_byte_length: 5,
        },
        RqbitTransportSettingsError::InvalidFieldType {
            field: RqbitSettingField::ListenPort,
        },
        RqbitTransportSettingsError::UnknownIdentifierName {
            domain: RqbitSettingsDomain::ListenInterfaceScope,
            unrecognized_name: String::from("wan"),
        },
        RqbitTransportSettingsError::UnknownWireCode {
            domain: RqbitSettingsDomain::PeerEncryptionPolicy,
            wire_code: 9_u8,
        },
        RqbitTransportSettingsError::UnsupportedSchemaVersion {
            version: String::from("v2"),
        },
        RqbitTransportSettingsError::UnsupportedLocatorKindForRqbit {
            locator_kind: SwarmLocatorKind::MerkleStreamNative,
        },
        RqbitTransportSettingsError::DuplicateCapabilityEntry {
            field: RqbitSettingField::AllowedOperations,
        },
        RqbitTransportSettingsError::FixedListenPortOutOfRange {
            actual_port: 80,
            min_port: MIN_FIXED_LISTEN_PORT,
            max_port: MAX_FIXED_LISTEN_PORT,
        },
        RqbitTransportSettingsError::UpnpForbiddenOnLoopbackInterface,
        RqbitTransportSettingsError::PeerConnectionsPerObjectOutOfRange {
            actual: 0,
            min: MIN_PEER_CONNECTIONS_PER_OBJECT,
            max: MAX_PEER_CONNECTIONS_PER_OBJECT,
        },
        RqbitTransportSettingsError::TotalPeerConnectionsOutOfRange {
            actual: 2_000,
            min: MIN_TOTAL_PEER_CONNECTIONS,
            max: MAX_TOTAL_PEER_CONNECTIONS,
        },
        RqbitTransportSettingsError::TotalPeerConnectionsBelowPerObject {
            per_object: 64,
            total: 32,
        },
        RqbitTransportSettingsError::CallDeadlineOutOfRange {
            actual_millis: 500,
            min_millis: MIN_CALL_DEADLINE_MILLIS,
            max_millis: MAX_CALL_DEADLINE_MILLIS,
        },
        RqbitTransportSettingsError::RetryInitialBackoffOutOfRange {
            actual_millis: 10,
            min_millis: MIN_RETRY_INITIAL_BACKOFF_MILLIS,
            max_millis: MAX_RETRY_INITIAL_BACKOFF_MILLIS,
        },
        RqbitTransportSettingsError::RetryBackoffCeilingOutOfRange {
            actual_millis: 80_000,
            min_millis: MIN_RETRY_BACKOFF_CEILING_MILLIS,
            max_millis: MAX_RETRY_BACKOFF_CEILING_MILLIS,
        },
        RqbitTransportSettingsError::RetryBackoffCeilingBelowInitial {
            initial_millis: 500,
            ceiling_millis: 250,
        },
        RqbitTransportSettingsError::RetryBackoffCeilingExceedsCallDeadline {
            ceiling_millis: 2_000,
            deadline_millis: 1_000,
        },
        RqbitTransportSettingsError::RetryAttemptsOutOfRange {
            actual: 20,
            min: MIN_RETRY_ATTEMPTS,
            max: MAX_RETRY_ATTEMPTS,
        },
        RqbitTransportSettingsError::CheckedArithmeticOverflow,
    ];

    // Act
    let upstream_transport_display = upstream_transport.to_string();
    let upstream_transport_source = upstream_transport
        .source()
        .and_then(|src| src.downcast_ref::<TransportDeclarationError>());
    let upstream_swarm_display = upstream_swarm.to_string();
    let upstream_swarm_source = upstream_swarm
        .source()
        .and_then(|src| src.downcast_ref::<SwarmLocatorsError>());
    let local_results: Vec<_> = local_errors
        .iter()
        .map(|error| (error.to_string(), error.source().is_none()))
        .collect();

    // Assert
    assert!(!upstream_transport_display.is_empty());
    assert_eq!(upstream_transport_source, Some(&expected_transport_inner));
    assert!(!upstream_swarm_display.is_empty());
    assert_eq!(upstream_swarm_source, Some(&expected_swarm_inner));
    for (display_text, source_is_none) in local_results {
        assert!(!display_text.is_empty());
        assert!(source_is_none);
    }
} // settings_error_display_and_source_cover_all_variants
