//! Unit tests covering JSON byte and `serde_json::Value` pre-admission ceilings and field
//! narrowing for [`super`].

use protocol_products::swarm_locators::{
    CandidatePeerPolicy, SwarmLocatorDomain, SwarmLocatorKind, SwarmLocatorsError,
};
use serde_json::{Map, Value, json};
use transport_port::declaration::{
    TransportCapabilityField, TransportDeclarationError, TransportDomain, TransportObjectKind,
    TransportOperationKind,
};

use super::interface::{
    DEFAULT_CALL_DEADLINE_MILLIS, DEFAULT_ENABLE_UPNP_PORT_MAPPING,
    DEFAULT_PEER_CONNECTIONS_PER_OBJECT, DEFAULT_PEER_ENCRYPTION_POLICY, DEFAULT_RETRY_ATTEMPTS,
    DEFAULT_RETRY_BACKOFF_CEILING_MILLIS, DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS,
    DEFAULT_SETTINGS_SCHEMA_VERSION, DEFAULT_TOTAL_PEER_CONNECTIONS, ListenInterfaceScope,
    ListenPortPolicy, MAX_FIXED_LISTEN_PORT, MAX_PEER_CONNECTIONS_PER_OBJECT, MAX_RETRY_ATTEMPTS,
    MAX_SETTINGS_JSON_ARRAY_LEN, MAX_SETTINGS_JSON_DEPTH, MAX_SETTINGS_JSON_NODE_COUNT,
    MAX_SETTINGS_JSON_STRING_BYTES, MAX_SETTINGS_RAW_JSON_BYTES, MAX_TOTAL_PEER_CONNECTIONS,
    MIN_FIXED_LISTEN_PORT, MIN_PEER_CONNECTIONS_PER_OBJECT, MIN_RETRY_ATTEMPTS,
    MIN_TOTAL_PEER_CONNECTIONS, PeerEncryptionPolicy, RqbitSettingField, RqbitSettingsDomain,
    RqbitTransportSettingsError,
};
use super::mock::{
    RqbitTransportSettingsOverrides, build_rqbit_transport_settings,
    build_valid_rqbit_settings_json,
};
use super::{admit_rqbit_transport_settings, admit_rqbit_transport_settings_json_bytes};

/// Covers: XA-01, BRANCH-SETTINGS-RAW-BYTES-EXCEEDS-CEILING, BRANCH-SETTINGS-RAW-BYTES-INVALID-JSON, BRANCH-SETTINGS-RAW-BYTES-DELEGATE
/// Contract: raw JSON byte admission refuses payloads exceeding 8192 bytes ahead of parsing, refuses invalid syntax without echoing input, and delegates valid JSON to document admission.
/// Arrange: an 8193-byte buffer, invalid JSON syntax bytes, and serialized valid settings JSON bytes.
/// Act: invoke admit_rqbit_transport_settings_json_bytes on each input.
/// Assert: returns RawJsonExceedsMaximum, InvalidJsonSyntax, and Ok matching build_rqbit_transport_settings.
#[test]
fn raw_json_bytes_admission_enforces_size_ceiling_syntax_and_delegates() {
    // Arrange
    let oversized = vec![b' '; MAX_SETTINGS_RAW_JSON_BYTES.saturating_add(1)];
    let invalid_syntax = b"{\"schema_version\": ";
    let valid_json = build_valid_rqbit_settings_json(RqbitTransportSettingsOverrides::default());
    let valid_bytes = serde_json::to_vec(&valid_json).unwrap_or_default();
    let expected_settings =
        build_rqbit_transport_settings(RqbitTransportSettingsOverrides::default());

    // Act
    let oversized_result = admit_rqbit_transport_settings_json_bytes(&oversized);
    let syntax_result = admit_rqbit_transport_settings_json_bytes(invalid_syntax);
    let valid_result = admit_rqbit_transport_settings_json_bytes(&valid_bytes);

    // Assert
    assert_eq!(
        oversized_result,
        Err(RqbitTransportSettingsError::RawJsonExceedsMaximum {
            actual_bytes: MAX_SETTINGS_RAW_JSON_BYTES.saturating_add(1),
            max_bytes: MAX_SETTINGS_RAW_JSON_BYTES,
        })
    );
    assert_eq!(
        syntax_result,
        Err(RqbitTransportSettingsError::InvalidJsonSyntax { byte_offset: 19 })
    );
    assert_eq!(valid_result, Ok(expected_settings));
} // raw_json_bytes_admission_enforces_size_ceiling_syntax_and_delegates

/// Covers: XA-01, BRANCH-SETTINGS-JSON-STRUCTURE-EXCEEDS-CEILING
/// Contract: pre-admission structural walk refuses documents exceeding depth 8, node count 128, string/key byte length 128, or array length 16.
/// Arrange: JSON values violating depth, node count, string length, key length, and array length by 1.
/// Act: invoke admit_rqbit_transport_settings on each structurally oversized document.
/// Assert: returns exact JsonDepthExceedsMaximum, JsonNodeCountExceedsMaximum, JsonStringExceedsMaximum, and JsonArrayExceedsMaximum errors.
#[test]
fn document_admission_refuses_structural_ceiling_violations() {
    // Arrange
    let mut deep = Value::Null;
    for _ in 0..MAX_SETTINGS_JSON_DEPTH.saturating_add(1) {
        let mut map = Map::new();
        map.insert(String::from("n"), deep);
        deep = Value::Object(map);
    }
    let mut wide_map = Map::new();
    for index in 0..MAX_SETTINGS_JSON_NODE_COUNT {
        wide_map.insert(format!("k{index}"), Value::Null);
    }
    let wide_nodes = Value::Object(wide_map);
    let long_value = "v".repeat(MAX_SETTINGS_JSON_STRING_BYTES.saturating_add(1));
    let long_key = "k".repeat(MAX_SETTINGS_JSON_STRING_BYTES.saturating_add(1));
    let mut long_key_map = Map::new();
    long_key_map.insert(long_key, Value::Null);
    let long_array =
        vec![Value::String(String::from("x")); MAX_SETTINGS_JSON_ARRAY_LEN.saturating_add(1)];

    // Act
    let depth_result = admit_rqbit_transport_settings(&deep);
    let nodes_result = admit_rqbit_transport_settings(&wide_nodes);
    let value_str_result = admit_rqbit_transport_settings(&json!({ "schema_version": long_value }));
    let key_str_result = admit_rqbit_transport_settings(&Value::Object(long_key_map));
    let array_result = admit_rqbit_transport_settings(&json!({
        "holder_scope": { "allowed_operations": long_array }
    }));

    // Assert
    assert_eq!(
        depth_result,
        Err(RqbitTransportSettingsError::JsonDepthExceedsMaximum {
            max_depth: MAX_SETTINGS_JSON_DEPTH,
        })
    );
    assert_eq!(
        nodes_result,
        Err(RqbitTransportSettingsError::JsonNodeCountExceedsMaximum {
            max_nodes: MAX_SETTINGS_JSON_NODE_COUNT,
        })
    );
    assert_eq!(
        value_str_result,
        Err(RqbitTransportSettingsError::JsonStringExceedsMaximum {
            actual_bytes: MAX_SETTINGS_JSON_STRING_BYTES.saturating_add(1),
            max_bytes: MAX_SETTINGS_JSON_STRING_BYTES,
        })
    );
    assert_eq!(
        key_str_result,
        Err(RqbitTransportSettingsError::JsonStringExceedsMaximum {
            actual_bytes: MAX_SETTINGS_JSON_STRING_BYTES.saturating_add(1),
            max_bytes: MAX_SETTINGS_JSON_STRING_BYTES,
        })
    );
    assert_eq!(
        array_result,
        Err(RqbitTransportSettingsError::JsonArrayExceedsMaximum {
            actual_len: MAX_SETTINGS_JSON_ARRAY_LEN.saturating_add(1),
            max_len: MAX_SETTINGS_JSON_ARRAY_LEN,
        })
    );
} // document_admission_refuses_structural_ceiling_violations

/// Covers: XA-01, BRANCH-SETTINGS-JSON-ROOT-OR-UNKNOWN-KEY-REFUSAL, BRANCH-SETTINGS-JSON-SCHEMA-VERSION-REFUSAL
/// Contract: document admission refuses non-object roots, non-object holder_scope, unknown keys at root or inside holder_scope, non-string schema_version, and unsupported schema versions.
/// Arrange: JSON documents covering each root, key, and schema_version refusal condition.
/// Act: invoke admit_rqbit_transport_settings on each document.
/// Assert: returns ExpectedJsonObject, UnknownSettingKey, InvalidFieldType(SchemaVersion), and UnsupportedSchemaVersion.
#[test]
fn document_admission_refuses_non_object_unknown_keys_and_bad_schema_version() {
    // Arrange
    let cases = [
        (
            json!([]),
            RqbitTransportSettingsError::ExpectedJsonObject { field: None },
        ),
        (
            json!({ "holder_scope": [] }),
            RqbitTransportSettingsError::ExpectedJsonObject {
                field: Some(RqbitSettingField::HolderScope),
            },
        ),
        (
            json!({ "unexpected": true }),
            RqbitTransportSettingsError::UnknownSettingKey {
                parent_field: None,
                key_byte_length: 10,
            },
        ),
        (
            json!({ "allowed_operations": [] }),
            RqbitTransportSettingsError::UnknownSettingKey {
                parent_field: None,
                key_byte_length: 18,
            },
        ),
        (
            json!({ "holder_scope": { "extra": [] } }),
            RqbitTransportSettingsError::UnknownSettingKey {
                parent_field: Some(RqbitSettingField::HolderScope),
                key_byte_length: 5,
            },
        ),
        (
            json!({ "schema_version": 1 }),
            RqbitTransportSettingsError::InvalidFieldType {
                field: RqbitSettingField::SchemaVersion,
            },
        ),
        (
            json!({ "schema_version": "v2" }),
            RqbitTransportSettingsError::UnsupportedSchemaVersion {
                version: String::from("v2"),
            },
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(document, expected_error)| {
            (admit_rqbit_transport_settings(&document), expected_error)
        })
        .collect();

    // Assert
    for (actual, expected_error) in results {
        assert_eq!(actual, Err(expected_error));
    }
} // document_admission_refuses_non_object_unknown_keys_and_bad_schema_version

/// Covers: XA-01, SW-01@v3, BRANCH-SETTINGS-JSON-HOLDER-SCOPE-REFUSAL
/// Contract: holder_scope admission refuses non-array or non-string capability entries, duplicates, unknown operation/object/locator/dial spellings, and invalid TransportHolderScope invariants.
/// Arrange: JSON documents triggering each holder_scope refusal arm.
/// Act: invoke admit_rqbit_transport_settings on each document.
/// Assert: returns exact InvalidFieldType, DuplicateCapabilityEntry, TransportDeclaration, and SwarmLocators errors.
#[test]
fn document_admission_refuses_malformed_holder_scope_fields() {
    // Arrange
    let cases = [
        (
            json!({ "holder_scope": { "allowed_operations": "acquire_verified_pieces" } }),
            RqbitTransportSettingsError::InvalidFieldType {
                field: RqbitSettingField::AllowedOperations,
            },
        ),
        (
            json!({ "holder_scope": { "allowed_object_kinds": [123] } }),
            RqbitTransportSettingsError::InvalidFieldType {
                field: RqbitSettingField::AllowedObjectKinds,
            },
        ),
        (
            json!({
                "holder_scope": {
                    "allowed_operations": ["acquire_verified_pieces", "acquire_verified_pieces"],
                    "allowed_object_kinds": ["deployment_ciphertext"],
                    "allowed_locator_kinds": ["bittorrent_v1"],
                    "allowed_peer_dial_policies": ["global_unicast_admitted"],
                }
            }),
            RqbitTransportSettingsError::DuplicateCapabilityEntry {
                field: RqbitSettingField::AllowedOperations,
            },
        ),
        (
            json!({
                "holder_scope": {
                    "allowed_operations": ["acquire_verified_pieces"],
                    "allowed_object_kinds": ["deployment_ciphertext"],
                    "allowed_locator_kinds": ["bittorrent_v1"],
                    "allowed_peer_dial_policies": ["observed_unfiltered"],
                }
            }),
            RqbitTransportSettingsError::TransportDeclaration(
                TransportDeclarationError::UnknownIdentifierName {
                    domain: TransportDomain::PeerDialPolicy,
                    unrecognized_name: String::from("observed_unfiltered"),
                },
            ),
        ),
        (
            json!({
                "holder_scope": {
                    "allowed_operations": ["acquire_verified_pieces"],
                    "allowed_object_kinds": ["deployment_ciphertext"],
                    "allowed_locator_kinds": ["unknown_locator"],
                    "allowed_peer_dial_policies": ["global_unicast_admitted"],
                }
            }),
            RqbitTransportSettingsError::SwarmLocators(SwarmLocatorsError::UnknownIdentifierName {
                domain: SwarmLocatorDomain::LocatorKind,
                unrecognized_name: String::from("unknown_locator"),
            }),
        ),
        (
            json!({
                "holder_scope": {
                    "allowed_operations": [],
                    "allowed_object_kinds": ["deployment_ciphertext"],
                    "allowed_locator_kinds": ["bittorrent_v1"],
                    "allowed_peer_dial_policies": [],
                }
            }),
            RqbitTransportSettingsError::TransportDeclaration(
                TransportDeclarationError::EmptyDeclaredCapabilitySet {
                    field: TransportCapabilityField::AllowedOperations,
                },
            ),
        ),
        (
            json!({
                "holder_scope": {
                    "allowed_operations": ["translate_root_to_locator"],
                    "allowed_object_kinds": ["deployment_ciphertext"],
                    "allowed_locator_kinds": ["bittorrent_v1"],
                    "allowed_peer_dial_policies": ["global_unicast_admitted"],
                }
            }),
            RqbitTransportSettingsError::TransportDeclaration(
                TransportDeclarationError::PeerDialPoliciesForbiddenOnTranslationOnlyScope,
            ),
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(document, expected_error)| {
            (admit_rqbit_transport_settings(&document), expected_error)
        })
        .collect();

    // Assert
    for (actual, expected_error) in results {
        assert_eq!(actual, Err(expected_error));
    }
} // document_admission_refuses_malformed_holder_scope_fields

/// Covers: XA-01, XA-10@v3, BRANCH-SETTINGS-JSON-FIELD-TYPE-OR-RANGE-REFUSAL
/// Contract: operational field admission refuses incompatible JSON types, negative/fractional numbers, unknown enum spellings, and u16/u8 overflow values without lossy casts.
/// Arrange: JSON documents triggering field type, enum spelling, and integer narrowing refusals.
/// Act: invoke admit_rqbit_transport_settings on each document.
/// Assert: returns exact InvalidFieldType, UnknownIdentifierName, and *OutOfRange errors.
#[test]
fn document_admission_refuses_field_type_spelling_and_narrowing_overflows() {
    // Arrange
    let cases = [
        (
            json!({ "listen_interface": 42 }),
            RqbitTransportSettingsError::InvalidFieldType {
                field: RqbitSettingField::ListenInterface,
            },
        ),
        (
            json!({ "listen_interface": "wan_only" }),
            RqbitTransportSettingsError::UnknownIdentifierName {
                domain: RqbitSettingsDomain::ListenInterfaceScope,
                unrecognized_name: String::from("wan_only"),
            },
        ),
        (
            json!({ "listen_port": "6881" }),
            RqbitTransportSettingsError::InvalidFieldType {
                field: RqbitSettingField::ListenPort,
            },
        ),
        (
            json!({ "listen_port": -5 }),
            RqbitTransportSettingsError::InvalidFieldType {
                field: RqbitSettingField::ListenPort,
            },
        ),
        (
            json!({ "listen_port": 70_000 }),
            RqbitTransportSettingsError::FixedListenPortOutOfRange {
                actual_port: 70_000,
                min_port: MIN_FIXED_LISTEN_PORT,
                max_port: MAX_FIXED_LISTEN_PORT,
            },
        ),
        (
            json!({ "enable_upnp_port_mapping": "true" }),
            RqbitTransportSettingsError::InvalidFieldType {
                field: RqbitSettingField::EnableUpnpPortMapping,
            },
        ),
        (
            json!({ "max_peer_connections_per_object": 70_000 }),
            RqbitTransportSettingsError::PeerConnectionsPerObjectOutOfRange {
                actual: 70_000,
                min: MIN_PEER_CONNECTIONS_PER_OBJECT,
                max: MAX_PEER_CONNECTIONS_PER_OBJECT,
            },
        ),
        (
            json!({ "max_total_peer_connections": 70_000 }),
            RqbitTransportSettingsError::TotalPeerConnectionsOutOfRange {
                actual: 70_000,
                min: MIN_TOTAL_PEER_CONNECTIONS,
                max: MAX_TOTAL_PEER_CONNECTIONS,
            },
        ),
        (
            json!({ "peer_encryption_policy": "disabled" }),
            RqbitTransportSettingsError::UnknownIdentifierName {
                domain: RqbitSettingsDomain::PeerEncryptionPolicy,
                unrecognized_name: String::from("disabled"),
            },
        ),
        (
            json!({ "call_deadline_millis": 1.5 }),
            RqbitTransportSettingsError::InvalidFieldType {
                field: RqbitSettingField::CallDeadlineMillis,
            },
        ),
        (
            json!({ "max_retry_attempts": 300 }),
            RqbitTransportSettingsError::RetryAttemptsOutOfRange {
                actual: 300,
                min: MIN_RETRY_ATTEMPTS,
                max: MAX_RETRY_ATTEMPTS,
            },
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(document, expected_error)| {
            (admit_rqbit_transport_settings(&document), expected_error)
        })
        .collect();

    // Assert
    for (actual, expected_error) in results {
        assert_eq!(actual, Err(expected_error));
    }
} // document_admission_refuses_field_type_spelling_and_narrowing_overflows

/// Covers: XA-01, SW-01@v3, XA-10@v3, BRANCH-SETTINGS-JSON-ADMIT-AND-DELEGATE
/// Contract: omitting optional fields applies declared defaults (including BitTorrentV1-only GlobalUnicastAdmitted holder_scope), and explicit valid fields are admitted verbatim.
/// Arrange: an empty JSON object {} and an explicit translation-only settings JSON document.
/// Act: invoke admit_rqbit_transport_settings on both documents.
/// Assert: empty object yields declared defaults and explicit document yields matching getters and translation-only holder scope.
#[test]
fn document_admission_applies_declared_defaults_and_admits_explicit_fields() {
    // Arrange
    let empty_doc = json!({});
    let explicit_doc = json!({
        "schema_version": "v1",
        "holder_scope": {
            "allowed_operations": ["translate_root_to_locator"],
            "allowed_object_kinds": ["header_sidecar"],
            "allowed_locator_kinds": ["bittorrent_v1"],
        },
        "listen_interface": "loopback_only",
        "listen_port": 6881,
        "enable_upnp_port_mapping": false,
        "max_peer_connections_per_object": 16,
        "max_total_peer_connections": 64,
        "peer_encryption_policy": "preferred",
        "call_deadline_millis": 15_000,
        "retry_initial_backoff_millis": 100,
        "retry_backoff_ceiling_millis": 5_000,
        "max_retry_attempts": 2,
    });

    // Act
    let defaulted_result = admit_rqbit_transport_settings(&empty_doc);
    let explicit_result = admit_rqbit_transport_settings(&explicit_doc);

    // Assert
    let Ok(defaulted) = defaulted_result else {
        assert_eq!(defaulted_result.err(), None);
        return;
    };
    assert_eq!(defaulted.schema_version(), DEFAULT_SETTINGS_SCHEMA_VERSION);
    assert_eq!(
        defaulted.listen_interface(),
        ListenInterfaceScope::AllInterfaces
    );
    assert_eq!(defaulted.listen_port(), ListenPortPolicy::RandomEphemeral);
    assert_eq!(
        defaulted.enable_upnp_port_mapping(),
        DEFAULT_ENABLE_UPNP_PORT_MAPPING
    );
    assert_eq!(
        defaulted.max_peer_connections_per_object(),
        DEFAULT_PEER_CONNECTIONS_PER_OBJECT
    );
    assert_eq!(
        defaulted.max_total_peer_connections(),
        DEFAULT_TOTAL_PEER_CONNECTIONS
    );
    assert_eq!(
        defaulted.peer_encryption_policy(),
        DEFAULT_PEER_ENCRYPTION_POLICY
    );
    assert_eq!(
        defaulted.call_deadline_millis(),
        DEFAULT_CALL_DEADLINE_MILLIS
    );
    assert_eq!(
        defaulted.retry_initial_backoff_millis(),
        DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS
    );
    assert_eq!(
        defaulted.retry_backoff_ceiling_millis(),
        DEFAULT_RETRY_BACKOFF_CEILING_MILLIS
    );
    assert_eq!(defaulted.max_retry_attempts(), DEFAULT_RETRY_ATTEMPTS);
    assert_eq!(
        defaulted.holder_scope().allowed_operations().len(),
        TransportOperationKind::ALL.len()
    );
    assert_eq!(
        defaulted.holder_scope().allowed_object_kinds().len(),
        TransportObjectKind::ALL.len()
    );
    assert_eq!(defaulted.holder_scope().allowed_locator_kinds().len(), 1);
    assert!(
        defaulted
            .holder_scope()
            .allowed_locator_kinds()
            .contains(&SwarmLocatorKind::BitTorrentV1)
    );
    assert_eq!(
        defaulted.holder_scope().allowed_peer_dial_policies().len(),
        1
    );
    assert!(
        defaulted
            .holder_scope()
            .allowed_peer_dial_policies()
            .contains(&CandidatePeerPolicy::GlobalUnicastAdmitted)
    );

    let Ok(explicit) = explicit_result else {
        assert_eq!(explicit_result.err(), None);
        return;
    };
    assert_eq!(
        explicit.listen_interface(),
        ListenInterfaceScope::LoopbackOnly
    );
    assert_eq!(
        explicit.listen_port(),
        ListenPortPolicy::FixedPort { port: 6_881 }
    );
    assert!(!explicit.enable_upnp_port_mapping());
    assert_eq!(explicit.max_peer_connections_per_object(), 16);
    assert_eq!(explicit.max_total_peer_connections(), 64);
    assert_eq!(
        explicit.peer_encryption_policy(),
        PeerEncryptionPolicy::Preferred
    );
    assert_eq!(explicit.call_deadline_millis(), 15_000);
    assert_eq!(explicit.retry_initial_backoff_millis(), 100);
    assert_eq!(explicit.retry_backoff_ceiling_millis(), 5_000);
    assert_eq!(explicit.max_retry_attempts(), 2);
    assert!(
        explicit
            .holder_scope()
            .allowed_peer_dial_policies()
            .is_empty()
    );
} // document_admission_applies_declared_defaults_and_admits_explicit_fields
