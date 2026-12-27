//! Unit tests for JSON and raw-byte settings admission, persisted regression replay, and seeded `proptest` valid/malformed generators.

use ipc_port::declaration::{
    IpcCallerAuthorityTier, IpcDeclarationDomain, IpcDeclarationError, IpcOperationIdentifier,
    IpcPresenceConfirmationSurface, IpcPrincipalAuthMechanism,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use serde_json::{Value, json};

use super::super::interface::{
    AdmitUnixSocketIpcSettingsBytesFn, AdmitUnixSocketIpcSettingsFn,
    DEFAULT_CONTROL_AUTH_TOKEN_BYTES, DEFAULT_PRESENCE_CONFIRMATION_TTL_MILLIS,
    DEFAULT_PRESENCE_NONCE_BYTES, DEFAULT_UNIX_SOCKET_ENDPOINT_LABEL,
    DEFAULT_UNIX_SOCKET_PENDING_PRESENCE_NONCES, MAX_UNIX_SOCKET_SETTINGS_JSON_BYTES,
    UnixSocketIpcSettingsError, UnixSocketSettingsField, UnixSocketSettingsValueKind,
};
use super::super::mock::{
    AdmitUnixSocketIpcSettingsBytesDepsOverrides, AdmitUnixSocketIpcSettingsBytesParamsOverrides,
    AdmitUnixSocketIpcSettingsDepsOverrides, AdmitUnixSocketIpcSettingsParamsOverrides,
    arb_malformed_unix_socket_settings_bytes, arb_malformed_unix_socket_settings_json,
    arb_valid_unix_socket_settings_json, build_admit_unix_socket_ipc_settings_bytes_deps,
    build_admit_unix_socket_ipc_settings_bytes_params, build_admit_unix_socket_ipc_settings_deps,
    build_admit_unix_socket_ipc_settings_params, build_valid_unix_socket_settings_json,
    unix_socket_ipc_settings_regression_cases,
};
use super::super::{admit_unix_socket_ipc_settings, admit_unix_socket_ipc_settings_bytes};

/// Covers: XA-01@v2, BRANCH-ADMIT-NON-OBJECT-ROOT
/// Contract: admit_unix_socket_ipc_settings refuses every non-object JSON root fail-closed.
/// Arrange: JSON null, bool, number, string, and array values.
/// Act: call admit_unix_socket_ipc_settings via its four-slot function pointer signature on each value.
/// Assert: every non-object value returns Err(RootMustBeJsonObject).
#[test]
fn admit_refuses_non_object_json_roots() {
    // Arrange
    let admit_fn: AdmitUnixSocketIpcSettingsFn = admit_unix_socket_ipc_settings;
    let deps = build_admit_unix_socket_ipc_settings_deps(
        AdmitUnixSocketIpcSettingsDepsOverrides::default(),
    );
    let params = build_admit_unix_socket_ipc_settings_params(
        AdmitUnixSocketIpcSettingsParamsOverrides::default(),
    );
    let non_objects = [
        Value::Null,
        json!(true),
        json!(42),
        json!("v1"),
        json!(["v1"]),
    ];

    // Act & Assert
    for payload in &non_objects {
        assert_eq!(
            admit_fn(&deps, params, payload),
            Err(UnixSocketIpcSettingsError::RootMustBeJsonObject)
        );
    }
}

/// Covers: XA-01@v2, BRANCH-ADMIT-UNKNOWN-FIELD
/// Contract: admit_unix_socket_ipc_settings refuses extra or unrecognized JSON object keys fail-closed without echoing untrusted key text.
/// Arrange: JSON object containing schema_version and an unrecognized extra key.
/// Act: call admit_unix_socket_ipc_settings on the object.
/// Assert: returns Err(UnknownSettingsField) and Display does not echo the untrusted key text.
#[test]
fn admit_refuses_unknown_fields_without_echoing_key() {
    // Arrange
    let deps = build_admit_unix_socket_ipc_settings_deps(
        AdmitUnixSocketIpcSettingsDepsOverrides::default(),
    );
    let params = build_admit_unix_socket_ipc_settings_params(
        AdmitUnixSocketIpcSettingsParamsOverrides::default(),
    );
    let payload = json!({
        "schema_version": "v1",
        "secret_unrecognized_key_name": 1
    });

    // Act
    let result = admit_unix_socket_ipc_settings(&deps, params, &payload);

    // Assert
    assert_eq!(
        result,
        Err(UnixSocketIpcSettingsError::UnknownSettingsField)
    );
    let Err(err) = result else {
        panic!("expected unknown field error");
    };
    assert!(!err.to_string().contains("secret_unrecognized_key_name"));
}

/// Covers: XA-01@v2, BRANCH-ADMIT-SCHEMA-VERSION-MISSING-OR-INVALID
/// Contract: admit_unix_socket_ipc_settings requires an explicit string "v1" schema_version ahead of operational fields.
/// Arrange: empty object, integer schema_version, and unsupported "v2" schema_version.
/// Act: call admit_unix_socket_ipc_settings on each.
/// Assert: returns MissingRequiredField, InvalidFieldType, and UnsupportedSchemaVersion respectively.
#[test]
fn admit_refuses_missing_wrong_type_or_unsupported_schema_version() {
    // Arrange
    let deps = build_admit_unix_socket_ipc_settings_deps(
        AdmitUnixSocketIpcSettingsDepsOverrides::default(),
    );
    let params = build_admit_unix_socket_ipc_settings_params(
        AdmitUnixSocketIpcSettingsParamsOverrides::default(),
    );

    // Act
    let missing = admit_unix_socket_ipc_settings(&deps, params, &json!({}));
    let wrong_type = admit_unix_socket_ipc_settings(&deps, params, &json!({"schema_version": 1}));
    let unsupported =
        admit_unix_socket_ipc_settings(&deps, params, &json!({"schema_version": "v2"}));

    // Assert
    assert_eq!(
        missing,
        Err(UnixSocketIpcSettingsError::MissingRequiredField {
            field: UnixSocketSettingsField::SchemaVersion,
        })
    );
    assert_eq!(
        wrong_type,
        Err(UnixSocketIpcSettingsError::InvalidFieldType {
            field: UnixSocketSettingsField::SchemaVersion,
            expected: UnixSocketSettingsValueKind::String,
        })
    );
    assert_eq!(
        unsupported,
        Err(UnixSocketIpcSettingsError::UnsupportedSchemaVersion)
    );
}

/// Covers: XA-01@v2, BRANCH-ADMIT-FIELD-TYPE-OR-INTEGER-RANGE-REFUSAL
/// Contract: admit_unix_socket_ipc_settings refuses wrong JSON field kinds, negative/fractional/overflow integers, and non-string array elements.
/// Arrange: payloads with wrong types for string, unsigned_integer, and string_array fields, plus negative, fractional, and u16-overflow numbers.
/// Act: call admit_unix_socket_ipc_settings on each payload.
/// Assert: each returns the exact InvalidFieldType or IntegerOutOfTypeRange error for the offending field.
#[test]
fn admit_refuses_wrong_field_types_and_integer_range_overflows() {
    // Arrange
    let deps = build_admit_unix_socket_ipc_settings_deps(
        AdmitUnixSocketIpcSettingsDepsOverrides::default(),
    );
    let params = build_admit_unix_socket_ipc_settings_params(
        AdmitUnixSocketIpcSettingsParamsOverrides::default(),
    );
    let cases = [
        (
            json!({"schema_version": "v1", "endpoint_label": 123}),
            UnixSocketIpcSettingsError::InvalidFieldType {
                field: UnixSocketSettingsField::EndpointLabel,
                expected: UnixSocketSettingsValueKind::String,
            },
        ),
        (
            json!({"schema_version": "v1", "max_inbound_frame_bytes": "256"}),
            UnixSocketIpcSettingsError::InvalidFieldType {
                field: UnixSocketSettingsField::MaxInboundFrameBytes,
                expected: UnixSocketSettingsValueKind::UnsignedInteger,
            },
        ),
        (
            json!({"schema_version": "v1", "max_inbound_frame_bytes": -1}),
            UnixSocketIpcSettingsError::IntegerOutOfTypeRange {
                field: UnixSocketSettingsField::MaxInboundFrameBytes,
            },
        ),
        (
            json!({"schema_version": "v1", "max_outbound_frame_bytes": 256.5}),
            UnixSocketIpcSettingsError::IntegerOutOfTypeRange {
                field: UnixSocketSettingsField::MaxOutboundFrameBytes,
            },
        ),
        (
            json!({"schema_version": "v1", "max_inbound_queue_depth": 70_000_u64}),
            UnixSocketIpcSettingsError::IntegerOutOfTypeRange {
                field: UnixSocketSettingsField::MaxInboundQueueDepth,
            },
        ),
        (
            json!({"schema_version": "v1", "allowed_operations": "package.resolve"}),
            UnixSocketIpcSettingsError::InvalidFieldType {
                field: UnixSocketSettingsField::AllowedOperations,
                expected: UnixSocketSettingsValueKind::StringArray,
            },
        ),
        (
            json!({"schema_version": "v1", "allowed_operations": [42]}),
            UnixSocketIpcSettingsError::InvalidFieldType {
                field: UnixSocketSettingsField::AllowedOperations,
                expected: UnixSocketSettingsValueKind::StringArray,
            },
        ),
        (
            json!({"schema_version": "v1", "required_presence_surfaces": [null]}),
            UnixSocketIpcSettingsError::InvalidFieldType {
                field: UnixSocketSettingsField::RequiredPresenceSurfaces,
                expected: UnixSocketSettingsValueKind::StringArray,
            },
        ),
    ];

    // Act & Assert
    for (payload, expected) in cases {
        assert_eq!(
            admit_unix_socket_ipc_settings(&deps, params, &payload),
            Err(expected)
        );
    }
}

/// Covers: XA-01@v2, XA-02@v2, BRANCH-ADMIT-CLOSED-IDENTIFIER-OR-DUPLICATE-LIST-ENTRY
/// Contract: admit_unix_socket_ipc_settings refuses unknown closed-set identifiers via Declaration(UnknownIdentifierName) and duplicate list entries via DuplicateListEntry.
/// Arrange: payloads with unknown tier, unknown auth mechanism, unknown operation, unknown surface, duplicate operation, and duplicate surface.
/// Act: call admit_unix_socket_ipc_settings on each payload.
/// Assert: each returns the exact Declaration(UnknownIdentifierName) or DuplicateListEntry error.
#[test]
fn admit_refuses_unknown_closed_identifiers_and_duplicate_list_entries() {
    // Arrange
    let deps = build_admit_unix_socket_ipc_settings_deps(
        AdmitUnixSocketIpcSettingsDepsOverrides::default(),
    );
    let params = build_admit_unix_socket_ipc_settings_params(
        AdmitUnixSocketIpcSettingsParamsOverrides::default(),
    );
    let cases = [
        (
            json!({"schema_version": "v1", "max_caller_authority_tier": "root"}),
            UnixSocketIpcSettingsError::Declaration(IpcDeclarationError::UnknownIdentifierName {
                domain: IpcDeclarationDomain::CallerAuthorityTier,
            }),
        ),
        (
            json!({"schema_version": "v1", "control_auth_mechanism": "magic_cookie"}),
            UnixSocketIpcSettingsError::Declaration(IpcDeclarationError::UnknownIdentifierName {
                domain: IpcDeclarationDomain::PrincipalAuthMechanism,
            }),
        ),
        (
            json!({"schema_version": "v1", "allowed_operations": ["unknown.op"]}),
            UnixSocketIpcSettingsError::Declaration(IpcDeclarationError::UnknownIdentifierName {
                domain: IpcDeclarationDomain::IpcOperation,
            }),
        ),
        (
            json!({"schema_version": "v1", "required_presence_surfaces": ["ipc_message"]}),
            UnixSocketIpcSettingsError::Declaration(IpcDeclarationError::UnknownIdentifierName {
                domain: IpcDeclarationDomain::PresenceConfirmationSurface,
            }),
        ),
        (
            json!({
                "schema_version": "v1",
                "allowed_operations": [
                    IpcOperationIdentifier::PackageResolve.name(),
                    IpcOperationIdentifier::PackageResolve.name()
                ]
            }),
            UnixSocketIpcSettingsError::DuplicateListEntry {
                field: UnixSocketSettingsField::AllowedOperations,
            },
        ),
        (
            json!({
                "schema_version": "v1",
                "required_presence_surfaces": [
                    IpcPresenceConfirmationSurface::DaemonDesktopDialog.name(),
                    IpcPresenceConfirmationSurface::DaemonDesktopDialog.name()
                ]
            }),
            UnixSocketIpcSettingsError::DuplicateListEntry {
                field: UnixSocketSettingsField::RequiredPresenceSurfaces,
            },
        ),
    ];

    // Act & Assert
    for (payload, expected) in cases {
        assert_eq!(
            admit_unix_socket_ipc_settings(&deps, params, &payload),
            Err(expected)
        );
    }
}

/// Covers: XA-01@v2, XA-02@v2, XA-09@v2, BRANCH-ADMIT-DEFAULTS-AND-DELEGATE
/// Contract: admit_unix_socket_ipc_settings fills omitted defaults according to resolved tier and auth mechanism and delegates to try_new.
/// Arrange: minimal v1 payloads for default escalation tier, AnyLocalCaller tier, ControlPrincipal tier, and UserOnlyTokenFile mechanism.
/// Act: call admit_unix_socket_ipc_settings on each payload.
/// Assert: each returns Ok with exact tier-specific defaults for auth mechanism, token bytes, operations, and presence fields.
#[test]
fn admit_fills_tier_and_mechanism_defaults_correctly() {
    // Arrange
    let deps = build_admit_unix_socket_ipc_settings_deps(
        AdmitUnixSocketIpcSettingsDepsOverrides::default(),
    );
    let params = build_admit_unix_socket_ipc_settings_params(
        AdmitUnixSocketIpcSettingsParamsOverrides::default(),
    );

    // Act
    let minimal = admit_unix_socket_ipc_settings(&deps, params, &json!({"schema_version": "v1"}));
    let any_local = admit_unix_socket_ipc_settings(
        &deps,
        params,
        &json!({
            "schema_version": "v1",
            "max_caller_authority_tier": "any_local_caller"
        }),
    );
    let control_only = admit_unix_socket_ipc_settings(
        &deps,
        params,
        &json!({
            "schema_version": "v1",
            "max_caller_authority_tier": "control_principal"
        }),
    );
    let token_file = admit_unix_socket_ipc_settings(
        &deps,
        params,
        &json!({
            "schema_version": "v1",
            "control_auth_mechanism": "user_only_token_file"
        }),
    );

    // Assert
    let Ok(minimal) = minimal else {
        panic!("expected minimal v1 settings to succeed");
    };
    assert_eq!(
        minimal.endpoint_label().as_str(),
        DEFAULT_UNIX_SOCKET_ENDPOINT_LABEL
    );
    assert_eq!(
        minimal.max_caller_authority_tier(),
        IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence
    );
    assert_eq!(
        minimal.control_auth_mechanism(),
        IpcPrincipalAuthMechanism::OsPeerCredentials
    );
    assert_eq!(minimal.control_auth_token_bytes(), None);
    assert_eq!(
        minimal.presence_nonce_bytes(),
        Some(DEFAULT_PRESENCE_NONCE_BYTES)
    );
    assert_eq!(
        minimal.presence_ttl_millis(),
        Some(DEFAULT_PRESENCE_CONFIRMATION_TTL_MILLIS)
    );
    assert_eq!(
        minimal.max_pending_presence_nonces(),
        Some(DEFAULT_UNIX_SOCKET_PENDING_PRESENCE_NONCES)
    );

    let Ok(any_local) = any_local else {
        panic!("expected any_local_caller settings to succeed");
    };
    assert_eq!(
        any_local.control_auth_mechanism(),
        IpcPrincipalAuthMechanism::UnauthenticatedLocal
    );
    assert_eq!(any_local.allowed_operations().len(), 2);
    assert!(any_local.required_presence_surfaces().is_empty());
    assert_eq!(any_local.presence_nonce_bytes(), None);
    assert_eq!(any_local.presence_ttl_millis(), None);
    assert_eq!(any_local.max_pending_presence_nonces(), None);

    let Ok(control_only) = control_only else {
        panic!("expected control_principal settings to succeed");
    };
    assert_eq!(
        control_only.control_auth_mechanism(),
        IpcPrincipalAuthMechanism::OsPeerCredentials
    );
    assert!(control_only.required_presence_surfaces().is_empty());
    assert_eq!(control_only.presence_nonce_bytes(), None);

    let Ok(token_file) = token_file else {
        panic!("expected user_only_token_file settings to succeed");
    };
    assert_eq!(
        token_file.control_auth_token_bytes(),
        Some(DEFAULT_CONTROL_AUTH_TOKEN_BYTES)
    );
}

/// Covers: XA-01@v2, BRANCH-ADMIT-BYTES-EMPTY, BRANCH-ADMIT-BYTES-EXCEEDS-MAXIMUM, BRANCH-ADMIT-BYTES-MALFORMED-JSON, BRANCH-ADMIT-BYTES-DELEGATED
/// Contract: admit_unix_socket_ipc_settings_bytes enforces empty, 16 KiB pre-parse ceiling, JSON syntax, and delegates valid documents.
/// Arrange: empty slice, 16_385-byte slice, malformed JSON bytes, invalid UTF-8 bytes, and valid serialized settings JSON across all tiers.
/// Act: invoke admit_unix_socket_ipc_settings_bytes via its four-slot function pointer signature.
/// Assert: empty returns EmptySettingsDocument, oversized returns SettingsDocumentExceedsMaximum, corrupt returns MalformedJsonDocument, and valid documents succeed.
#[test]
fn admit_bytes_enforces_pre_parse_limits_and_delegates_valid_documents() {
    // Arrange
    let admit_bytes_fn: AdmitUnixSocketIpcSettingsBytesFn = admit_unix_socket_ipc_settings_bytes;
    let deps = build_admit_unix_socket_ipc_settings_bytes_deps(
        AdmitUnixSocketIpcSettingsBytesDepsOverrides::default(),
    );
    let params = build_admit_unix_socket_ipc_settings_bytes_params(
        AdmitUnixSocketIpcSettingsBytesParamsOverrides::default(),
    );
    let oversized = vec![b' '; MAX_UNIX_SOCKET_SETTINGS_JSON_BYTES.saturating_add(1)];

    // Act
    let empty_res = admit_bytes_fn(&deps, params, b"");
    let oversized_res = admit_bytes_fn(&deps, params, &oversized);
    let bad_syntax = admit_bytes_fn(&deps, params, b"{bad");
    let bad_utf8 = admit_bytes_fn(&deps, params, &[0xFF, 0xFE]);

    // Assert
    assert_eq!(
        empty_res,
        Err(UnixSocketIpcSettingsError::EmptySettingsDocument)
    );
    assert_eq!(
        oversized_res,
        Err(UnixSocketIpcSettingsError::SettingsDocumentExceedsMaximum {
            actual_bytes: MAX_UNIX_SOCKET_SETTINGS_JSON_BYTES.saturating_add(1),
            max_bytes: MAX_UNIX_SOCKET_SETTINGS_JSON_BYTES,
        })
    );
    assert_eq!(
        bad_syntax,
        Err(UnixSocketIpcSettingsError::MalformedJsonDocument)
    );
    assert_eq!(
        bad_utf8,
        Err(UnixSocketIpcSettingsError::MalformedJsonDocument)
    );

    for tier in IpcCallerAuthorityTier::ALL {
        for mechanism in IpcPrincipalAuthMechanism::ALL {
            let doc = build_valid_unix_socket_settings_json(tier, mechanism);
            let bytes = serde_json::to_vec(&doc).expect("valid JSON value serializes");
            let admitted = admit_bytes_fn(&deps, params, &bytes);
            assert!(admitted.is_ok(), "tier={tier:?} mechanism={mechanism:?}");
        }
    }
}

/// Covers: XA-01@v2, XA-02@v2, XA-09@v2, BRANCH-ADMIT-BYTES-DELEGATED, BRANCH-ADMIT-DEFAULTS-AND-DELEGATE
/// Contract: persisted minimal regression cases all fail admission, and deterministic seeded proptest valid/malformed generators pass/fail accordingly.
/// Arrange: all unix_socket_ipc_settings_regression_cases() fixtures plus a fixed-seed TestRunner over valid and malformed strategies.
/// Act: replay every persisted regression fixture and sample 32 cases from each proptest strategy.
/// Assert: every regression fixture and malformed sample returns Err with non-empty Display, and every valid sample returns Ok.
#[test]
fn persisted_regressions_and_seeded_proptest_generators_match_admission_contract() {
    // Arrange
    let bytes_deps = build_admit_unix_socket_ipc_settings_bytes_deps(
        AdmitUnixSocketIpcSettingsBytesDepsOverrides::default(),
    );
    let bytes_params = build_admit_unix_socket_ipc_settings_bytes_params(
        AdmitUnixSocketIpcSettingsBytesParamsOverrides::default(),
    );
    let json_deps = build_admit_unix_socket_ipc_settings_deps(
        AdmitUnixSocketIpcSettingsDepsOverrides::default(),
    );
    let json_params = build_admit_unix_socket_ipc_settings_params(
        AdmitUnixSocketIpcSettingsParamsOverrides::default(),
    );
    let regressions = unix_socket_ipc_settings_regression_cases();

    // Act & Assert: persisted regression fixtures replayed first
    assert!(!regressions.is_empty());
    for case in regressions {
        let outcome =
            admit_unix_socket_ipc_settings_bytes(&bytes_deps, bytes_params, &case.raw_json_bytes);
        let Err(err) = outcome else {
            panic!("regression case '{}' unexpectedly succeeded", case.name);
        };
        assert!(!err.to_string().is_empty());
    }

    // Act & Assert: seeded proptest samples
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 32,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0xA5_u8; 32]),
    );
    let valid_strategy = arb_valid_unix_socket_settings_json();
    let malformed_json_strategy = arb_malformed_unix_socket_settings_json();
    let malformed_bytes_strategy = arb_malformed_unix_socket_settings_bytes();

    for _ in 0..32_u8 {
        let valid_tree = valid_strategy
            .new_tree(&mut runner)
            .expect("valid strategy generates tree");
        let valid_doc = valid_tree.current();
        assert!(admit_unix_socket_ipc_settings(&json_deps, json_params, &valid_doc).is_ok());

        let bad_json_tree = malformed_json_strategy
            .new_tree(&mut runner)
            .expect("malformed JSON strategy generates tree");
        let bad_json_doc = bad_json_tree.current();
        assert!(admit_unix_socket_ipc_settings(&json_deps, json_params, &bad_json_doc).is_err());

        let bad_bytes_tree = malformed_bytes_strategy
            .new_tree(&mut runner)
            .expect("malformed bytes strategy generates tree");
        let bad_bytes = bad_bytes_tree.current();
        assert!(
            admit_unix_socket_ipc_settings_bytes(&bytes_deps, bytes_params, &bad_bytes).is_err()
        );
    }
}
