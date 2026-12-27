//! Unit tests for closed-set settings identifiers and `UnixSocketIpcSettingsError` Display/source formatting.

use std::collections::BTreeSet;
use std::error::Error;

use ipc_port::declaration::{
    IpcCallerAuthorityTier, IpcDeclarationError, IpcPrincipalAuthMechanism,
    MAX_CONTROL_AUTH_TOKEN_BYTES, MAX_PRESENCE_NONCE_BYTES, MIN_CONTROL_AUTH_TOKEN_BYTES,
    MIN_PRESENCE_NONCE_BYTES,
};

use super::super::interface::{
    MAX_UNIX_SOCKET_CONCURRENT_CONNECTIONS, MAX_UNIX_SOCKET_PENDING_PRESENCE_NONCES,
    MAX_UNIX_SOCKET_SETTINGS_JSON_BYTES, MIN_UNIX_SOCKET_CONCURRENT_CONNECTIONS,
    MIN_UNIX_SOCKET_PENDING_PRESENCE_NONCES, UnixSocketIpcSettingsError, UnixSocketSettingsField,
    UnixSocketSettingsSchemaVersion, UnixSocketSettingsValueKind,
};

/// Covers: XA-01@v2, BRANCH-SETTINGS-CLOSED-SET-ORDER-AND-NAME
/// Contract: every closed settings enum declares ALL in strictly ascending Ord order with distinct canonical lowercase snake-case names.
/// Arrange: ALL arrays of UnixSocketSettingsSchemaVersion, UnixSocketSettingsField, and UnixSocketSettingsValueKind.
/// Act: compare adjacent pairs, collect into BTreeSet, and collect canonical names.
/// Assert: ALL is strictly ascending, matches BTreeSet iteration order, and every name is distinct and non-empty.
#[test]
fn closed_set_enums_preserve_strict_ord_and_distinct_canonical_names() {
    // Arrange
    let versions = UnixSocketSettingsSchemaVersion::ALL;
    let fields = UnixSocketSettingsField::ALL;
    let kinds = UnixSocketSettingsValueKind::ALL;

    // Act
    let version_set: BTreeSet<UnixSocketSettingsSchemaVersion> = versions.into_iter().collect();
    let field_set: BTreeSet<UnixSocketSettingsField> = fields.into_iter().collect();
    let kind_set: BTreeSet<UnixSocketSettingsValueKind> = kinds.into_iter().collect();
    let field_names: BTreeSet<&str> = fields
        .into_iter()
        .map(UnixSocketSettingsField::name)
        .collect();
    let kind_names: BTreeSet<&str> = kinds
        .into_iter()
        .map(UnixSocketSettingsValueKind::name)
        .collect();

    // Assert
    assert_eq!(versions, [UnixSocketSettingsSchemaVersion::V1]);
    assert_eq!(version_set.into_iter().collect::<Vec<_>>(), versions);
    assert_eq!(UnixSocketSettingsSchemaVersion::V1.name(), "v1");

    assert_eq!(fields.len(), 15);
    assert!(fields.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(field_set.into_iter().collect::<Vec<_>>(), fields);
    assert_eq!(field_names.len(), fields.len());
    assert!(field_names.iter().all(|name| !name.is_empty()));

    assert_eq!(kinds.len(), 4);
    assert!(kinds.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(kind_set.into_iter().collect::<Vec<_>>(), kinds);
    assert_eq!(kind_names.len(), kinds.len());
    assert_eq!(
        kinds.map(UnixSocketSettingsValueKind::name),
        ["object", "string", "unsigned_integer", "string_array"]
    );
}

/// Covers: XA-01@v2, BRANCH-SCHEMA-VERSION-ADMIT-VALID, BRANCH-SCHEMA-VERSION-ADMIT-UNSUPPORTED
/// Contract: UnixSocketSettingsSchemaVersion::try_from_name and TryFrom<&str> admit "v1" and refuse all other strings fail-closed.
/// Arrange: valid "v1" and invalid candidates "", "V1", " v1", "v2".
/// Act: call try_from_name and TryFrom::try_from on each candidate.
/// Assert: "v1" returns Ok(V1) and every invalid candidate returns Err(UnsupportedSchemaVersion).
#[test]
fn schema_version_admission_accepts_v1_and_refuses_others() {
    // Arrange
    let invalid = ["", "V1", " v1", "v1 ", "v2", "1"];

    // Act
    let ok_direct = UnixSocketSettingsSchemaVersion::try_from_name("v1");
    let ok_try_from = UnixSocketSettingsSchemaVersion::try_from("v1");

    // Assert
    assert_eq!(ok_direct, Ok(UnixSocketSettingsSchemaVersion::V1));
    assert_eq!(ok_try_from, Ok(UnixSocketSettingsSchemaVersion::V1));
    for candidate in invalid {
        assert_eq!(
            UnixSocketSettingsSchemaVersion::try_from_name(candidate),
            Err(UnixSocketIpcSettingsError::UnsupportedSchemaVersion)
        );
        assert_eq!(
            UnixSocketSettingsSchemaVersion::try_from(candidate),
            Err(UnixSocketIpcSettingsError::UnsupportedSchemaVersion)
        );
    }
}

/// Covers: XA-01@v2, BRANCH-SETTINGS-FIELD-ADMIT-VALID, BRANCH-SETTINGS-FIELD-ADMIT-UNKNOWN
/// Contract: UnixSocketSettingsField::try_from_name and TryFrom<&str> round-trip all 15 fields and refuse unknown keys fail-closed.
/// Arrange: all 15 UnixSocketSettingsField::ALL variants and unknown key strings.
/// Act: round-trip every variant's name() and test unknown keys through try_from_name and TryFrom<&str>.
/// Assert: every declared variant round-trips identically and every unknown key returns Err(UnknownSettingsField).
#[test]
fn settings_field_admission_round_trips_all_variants_and_refuses_unknown() {
    // Arrange
    let unknown = [
        "",
        "SCHEMA_VERSION",
        "endpoint_label ",
        "socket_file_mode",
        "extra",
    ];

    // Act & Assert
    for field in UnixSocketSettingsField::ALL {
        assert_eq!(
            UnixSocketSettingsField::try_from_name(field.name()),
            Ok(field)
        );
        assert_eq!(UnixSocketSettingsField::try_from(field.name()), Ok(field));
    }
    for candidate in unknown {
        assert_eq!(
            UnixSocketSettingsField::try_from_name(candidate),
            Err(UnixSocketIpcSettingsError::UnknownSettingsField)
        );
        assert_eq!(
            UnixSocketSettingsField::try_from(candidate),
            Err(UnixSocketIpcSettingsError::UnknownSettingsField)
        );
    }
}

/// Covers: XA-01@v2, XA-02@v2, XA-09@v2, BRANCH-SETTINGS-ERROR-DISPLAY-AND-SOURCE
/// Contract: Display renders secret-free diagnostics for every UnixSocketIpcSettingsError variant and Error::source returns Some(inner) strictly for Declaration.
/// Arrange: one sample instance of every UnixSocketIpcSettingsError variant.
/// Act: format each variant via Display and inspect std::error::Error::source().
/// Assert: every Display string is non-empty, direct variants return None from source(), and Declaration returns Some downcastable to the exact IpcDeclarationError.
#[test]
fn settings_error_display_and_source_cover_every_variant() {
    // Arrange
    let direct_variants = [
        UnixSocketIpcSettingsError::EmptySettingsDocument,
        UnixSocketIpcSettingsError::SettingsDocumentExceedsMaximum {
            actual_bytes: MAX_UNIX_SOCKET_SETTINGS_JSON_BYTES.saturating_add(1),
            max_bytes: MAX_UNIX_SOCKET_SETTINGS_JSON_BYTES,
        },
        UnixSocketIpcSettingsError::MalformedJsonDocument,
        UnixSocketIpcSettingsError::RootMustBeJsonObject,
        UnixSocketIpcSettingsError::UnknownSettingsField,
        UnixSocketIpcSettingsError::MissingRequiredField {
            field: UnixSocketSettingsField::SchemaVersion,
        },
        UnixSocketIpcSettingsError::UnsupportedSchemaVersion,
        UnixSocketIpcSettingsError::InvalidFieldType {
            field: UnixSocketSettingsField::EndpointLabel,
            expected: UnixSocketSettingsValueKind::String,
        },
        UnixSocketIpcSettingsError::IntegerOutOfTypeRange {
            field: UnixSocketSettingsField::MaxConcurrentConnections,
        },
        UnixSocketIpcSettingsError::DuplicateListEntry {
            field: UnixSocketSettingsField::AllowedOperations,
        },
        UnixSocketIpcSettingsError::AuthMechanismRefusesAuthorityTier {
            mechanism: IpcPrincipalAuthMechanism::UnauthenticatedLocal,
            tier: IpcCallerAuthorityTier::ControlPrincipal,
        },
        UnixSocketIpcSettingsError::MissingControlAuthTokenLengthForTokenFile,
        UnixSocketIpcSettingsError::UnexpectedControlAuthTokenLengthForMechanism {
            mechanism: IpcPrincipalAuthMechanism::OsPeerCredentials,
        },
        UnixSocketIpcSettingsError::ControlAuthTokenLengthOutOfRange {
            declared_bytes: 16,
            min_bytes: MIN_CONTROL_AUTH_TOKEN_BYTES,
            max_bytes: MAX_CONTROL_AUTH_TOKEN_BYTES,
        },
        UnixSocketIpcSettingsError::MissingPresenceNonceLengthForEscalation,
        UnixSocketIpcSettingsError::UnexpectedPresenceNonceLengthWithoutEscalation,
        UnixSocketIpcSettingsError::PresenceNonceLengthOutOfRange {
            declared_bytes: 16,
            min_bytes: MIN_PRESENCE_NONCE_BYTES,
            max_bytes: MAX_PRESENCE_NONCE_BYTES,
        },
        UnixSocketIpcSettingsError::MissingPendingPresenceNoncesForEscalation,
        UnixSocketIpcSettingsError::UnexpectedPendingPresenceNoncesWithoutEscalation,
        UnixSocketIpcSettingsError::PendingPresenceNoncesOutOfRange {
            count: 0,
            min_count: MIN_UNIX_SOCKET_PENDING_PRESENCE_NONCES,
            max_count: MAX_UNIX_SOCKET_PENDING_PRESENCE_NONCES,
        },
        UnixSocketIpcSettingsError::ConcurrentConnectionsOutOfRange {
            count: 0,
            min_count: MIN_UNIX_SOCKET_CONCURRENT_CONNECTIONS,
            max_count: MAX_UNIX_SOCKET_CONCURRENT_CONNECTIONS,
        },
    ];
    let wrapped =
        UnixSocketIpcSettingsError::Declaration(IpcDeclarationError::EndpointLabelTraversalRefused);

    // Act & Assert
    for err in &direct_variants {
        assert!(!err.to_string().is_empty());
        assert!(err.source().is_none());
    }
    assert!(!wrapped.to_string().is_empty());
    let source = wrapped
        .source()
        .and_then(|src| src.downcast_ref::<IpcDeclarationError>());
    assert_eq!(
        source,
        Some(&IpcDeclarationError::EndpointLabelTraversalRefused)
    );
}
