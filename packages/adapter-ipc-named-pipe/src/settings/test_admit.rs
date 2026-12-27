//! Unit tests and shrinking `proptest` suites for `admit_named_pipe_ipc_settings` and `admit_named_pipe_ipc_settings_bytes`, replaying persisted minimal regression fixtures ahead of seeded generation.

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use ipc_port::declaration::{
    IpcCallerAuthorityTier, IpcDeclarationDomain, IpcDeclarationError,
    IpcPresenceConfirmationSurface, IpcPrincipalAuthMechanism,
};
use proptest::prelude::*;

use super::interface::{
    AdmitNamedPipeIpcSettingsBytesFn, AdmitNamedPipeIpcSettingsFn,
    DEFAULT_CONTROL_AUTH_TOKEN_BYTES, DEFAULT_NAMED_PIPE_CONCURRENT_CONNECTIONS,
    DEFAULT_NAMED_PIPE_ENDPOINT_LABEL, DEFAULT_NAMED_PIPE_PENDING_PRESENCE_NONCES,
    DEFAULT_PRESENCE_CONFIRMATION_TTL_MILLIS, DEFAULT_PRESENCE_NONCE_BYTES,
    DEFAULT_REQUEST_DEADLINE_MILLIS, MAX_NAMED_PIPE_SETTINGS_JSON_BYTES, NamedPipeIpcSettingsError,
    NamedPipeSettingsField, NamedPipeSettingsValueKind,
};
use super::mock::{
    AdmitNamedPipeIpcSettingsBytesDepsOverrides, AdmitNamedPipeIpcSettingsBytesParamsOverrides,
    AdmitNamedPipeIpcSettingsDepsOverrides, AdmitNamedPipeIpcSettingsParamsOverrides,
    NamedPipeIpcSettingsJsonCorruptions, arb_malformed_named_pipe_settings_bytes,
    arb_malformed_named_pipe_settings_json, build_admit_named_pipe_ipc_settings_bytes_deps,
    build_admit_named_pipe_ipc_settings_bytes_params, build_admit_named_pipe_ipc_settings_deps,
    build_admit_named_pipe_ipc_settings_params, default_operations_for_tier,
    generate_malformed_named_pipe_settings_bytes, generate_malformed_named_pipe_settings_json,
    generate_valid_named_pipe_settings_documents, invalidate_named_pipe_ipc_settings_json,
    mock_admit_named_pipe_ipc_settings, mock_admit_named_pipe_ipc_settings_bytes,
    persisted_malformed_settings_bytes_fixtures, persisted_malformed_settings_json_fixtures,
};
use super::{admit_named_pipe_ipc_settings, admit_named_pipe_ipc_settings_bytes};

type JsonCorruptions = NamedPipeIpcSettingsJsonCorruptions;
type SettingsErr = NamedPipeIpcSettingsError;

/// Covers: XA-01@v2, BRANCH-ADMIT-NON-OBJECT-ROOT, BRANCH-ADMIT-UNKNOWN-FIELD
/// Contract: admit_named_pipe_ipc_settings refuses non-object JSON roots and unrecognized object keys fail-closed.
/// Arrange: fieldless deps/params, function-pointer bindings, five non-object JSON values, and an object with an unrecognized key.
/// Act: invoke mock and real admit_named_pipe_ipc_settings over each non-object and the unknown-field object.
/// Assert: mock returns Ok, every non-object returns RootMustBeJsonObject, and unknown key returns UnknownSettingsField.
#[test]
fn admit_refuses_non_object_roots_and_unknown_fields() {
    // Arrange
    let deps =
        build_admit_named_pipe_ipc_settings_deps(AdmitNamedPipeIpcSettingsDepsOverrides::default());
    let params = build_admit_named_pipe_ipc_settings_params(
        AdmitNamedPipeIpcSettingsParamsOverrides::default(),
    );
    let fn_ptr: AdmitNamedPipeIpcSettingsFn = admit_named_pipe_ipc_settings;
    let mock_ptr: AdmitNamedPipeIpcSettingsFn = mock_admit_named_pipe_ipc_settings;
    let non_objects = [
        serde_json::Value::Null,
        serde_json::Value::Bool(true),
        serde_json::json!(42),
        serde_json::json!("v1"),
        serde_json::json!([]),
    ];
    let unknown = invalidate_named_pipe_ipc_settings_json(JsonCorruptions::default());

    // Act
    let mock_res = mock_ptr(&deps, params, &serde_json::Value::Null);
    let non_obj_results: Vec<_> = non_objects
        .iter()
        .map(|val| fn_ptr(&deps, params, val))
        .collect();
    let unknown_res = admit_named_pipe_ipc_settings(&deps, params, &unknown);

    // Assert
    assert!(mock_res.is_ok());
    for res in non_obj_results {
        assert_eq!(res, Err(SettingsErr::RootMustBeJsonObject));
    }
    assert_eq!(unknown_res, Err(SettingsErr::UnknownSettingsField));
}

/// Covers: XA-01@v2, BRANCH-ADMIT-SCHEMA-VERSION-MISSING-OR-INVALID
/// Contract: admit_named_pipe_ipc_settings requires string schema_version equal to "v1" ahead of operational fields.
/// Arrange: documents missing schema_version, carrying integer schema_version, and carrying unsupported "v9".
/// Act: invoke admit_named_pipe_ipc_settings on all three documents.
/// Assert: returns exact MissingRequiredField, InvalidFieldType, and UnsupportedSchemaVersion errors.
#[test]
fn admit_enforces_schema_version_presence_type_and_value() {
    // Arrange
    let deps =
        build_admit_named_pipe_ipc_settings_deps(AdmitNamedPipeIpcSettingsDepsOverrides::default());
    let params = build_admit_named_pipe_ipc_settings_params(
        AdmitNamedPipeIpcSettingsParamsOverrides::default(),
    );
    let missing = invalidate_named_pipe_ipc_settings_json(JsonCorruptions {
        remove_fields: BTreeSet::from([NamedPipeSettingsField::SchemaVersion]),
        ..JsonCorruptions::default()
    });
    let wrong_type = invalidate_named_pipe_ipc_settings_json(JsonCorruptions {
        replace_fields: BTreeMap::from([(
            NamedPipeSettingsField::SchemaVersion,
            serde_json::json!(1),
        )]),
        ..JsonCorruptions::default()
    });
    let unsupported = invalidate_named_pipe_ipc_settings_json(JsonCorruptions {
        replace_fields: BTreeMap::from([(
            NamedPipeSettingsField::SchemaVersion,
            serde_json::json!("v9"),
        )]),
        ..JsonCorruptions::default()
    });

    // Act
    let missing_res = admit_named_pipe_ipc_settings(&deps, params, &missing);
    let wrong_type_res = admit_named_pipe_ipc_settings(&deps, params, &wrong_type);
    let unsupported_res = admit_named_pipe_ipc_settings(&deps, params, &unsupported);

    // Assert
    assert_eq!(
        missing_res,
        Err(SettingsErr::MissingRequiredField {
            field: NamedPipeSettingsField::SchemaVersion,
        })
    );
    assert_eq!(
        wrong_type_res,
        Err(SettingsErr::InvalidFieldType {
            field: NamedPipeSettingsField::SchemaVersion,
            expected: NamedPipeSettingsValueKind::String,
        })
    );
    assert_eq!(unsupported_res, Err(SettingsErr::UnsupportedSchemaVersion));
}

/// Covers: XA-01@v2, BRANCH-ADMIT-FIELD-TYPE-OR-INTEGER-RANGE-REFUSAL
/// Contract: admit_named_pipe_ipc_settings rejects wrong JSON value kinds and out-of-range/negative/fractional unsigned integers.
/// Arrange: corrupt documents for six wrong-type cases and six integer-range overflow/negative/fractional cases.
/// Act: invoke admit_named_pipe_ipc_settings across all type and range cases.
/// Assert: each case returns its exact InvalidFieldType or IntegerOutOfTypeRange error.
#[test]
fn admit_enforces_field_types_and_exact_unsigned_integer_ranges() {
    // Arrange
    let deps =
        build_admit_named_pipe_ipc_settings_deps(AdmitNamedPipeIpcSettingsDepsOverrides::default());
    let params = build_admit_named_pipe_ipc_settings_params(
        AdmitNamedPipeIpcSettingsParamsOverrides::default(),
    );
    let type_cases = [
        (
            NamedPipeSettingsField::EndpointLabel,
            serde_json::json!(123),
            NamedPipeSettingsValueKind::String,
        ),
        (
            NamedPipeSettingsField::MaxInboundFrameBytes,
            serde_json::json!("256"),
            NamedPipeSettingsValueKind::UnsignedInteger,
        ),
        (
            NamedPipeSettingsField::MaxCallerAuthorityTier,
            serde_json::json!(false),
            NamedPipeSettingsValueKind::String,
        ),
        (
            NamedPipeSettingsField::AllowedOperations,
            serde_json::json!("package.resolve"),
            NamedPipeSettingsValueKind::StringArray,
        ),
        (
            NamedPipeSettingsField::AllowedOperations,
            serde_json::json!(["package.resolve", 7]),
            NamedPipeSettingsValueKind::StringArray,
        ),
        (
            NamedPipeSettingsField::RequiredPresenceSurfaces,
            serde_json::json!([true]),
            NamedPipeSettingsValueKind::StringArray,
        ),
    ];
    let range_cases = [
        (
            NamedPipeSettingsField::MaxInboundFrameBytes,
            serde_json::json!(-1),
        ),
        (
            NamedPipeSettingsField::MaxOutboundFrameBytes,
            serde_json::json!(1.5),
        ),
        (
            NamedPipeSettingsField::MaxInboundFrameBytes,
            serde_json::json!(u64::from(u32::MAX).saturating_add(1)),
        ),
        (
            NamedPipeSettingsField::MaxInboundQueueDepth,
            serde_json::json!(u32::from(u16::MAX).saturating_add(1)),
        ),
        (
            NamedPipeSettingsField::MaxConcurrentConnections,
            serde_json::json!(u32::from(u16::MAX).saturating_add(1)),
        ),
        (
            NamedPipeSettingsField::MaxPendingPresenceNonces,
            serde_json::json!(u32::from(u16::MAX).saturating_add(1)),
        ),
    ];

    // Act
    let type_results: Vec<_> = type_cases
        .into_iter()
        .map(|(field, value, expected)| {
            let doc = invalidate_named_pipe_ipc_settings_json(JsonCorruptions {
                replace_fields: BTreeMap::from([(field, value)]),
                ..JsonCorruptions::default()
            });
            (
                admit_named_pipe_ipc_settings(&deps, params, &doc),
                field,
                expected,
            )
        })
        .collect();
    let range_results: Vec<_> = range_cases
        .into_iter()
        .map(|(field, value)| {
            let doc = invalidate_named_pipe_ipc_settings_json(JsonCorruptions {
                replace_fields: BTreeMap::from([(field, value)]),
                ..JsonCorruptions::default()
            });
            (admit_named_pipe_ipc_settings(&deps, params, &doc), field)
        })
        .collect();

    // Assert
    for (res, field, expected) in type_results {
        assert_eq!(res, Err(SettingsErr::InvalidFieldType { field, expected }));
    }
    for (res, field) in range_results {
        assert_eq!(res, Err(SettingsErr::IntegerOutOfTypeRange { field }));
    }
}

/// Covers: XA-01@v2, XA-02@v2, BRANCH-ADMIT-CLOSED-IDENTIFIER-OR-DUPLICATE-LIST-ENTRY
/// Contract: admit_named_pipe_ipc_settings refuses unknown closed-set identifiers and duplicate list entries fail-closed.
/// Arrange: documents with unknown authority tier, unknown auth mechanism, duplicate allowed_operations, and duplicate required_presence_surfaces.
/// Act: invoke admit_named_pipe_ipc_settings on all four documents.
/// Assert: returns exact Declaration(UnknownIdentifierName) and DuplicateListEntry errors.
#[test]
fn admit_refuses_unknown_closed_identifiers_and_duplicate_list_entries() {
    // Arrange
    let deps =
        build_admit_named_pipe_ipc_settings_deps(AdmitNamedPipeIpcSettingsDepsOverrides::default());
    let params = build_admit_named_pipe_ipc_settings_params(
        AdmitNamedPipeIpcSettingsParamsOverrides::default(),
    );
    let unknown_tier = invalidate_named_pipe_ipc_settings_json(JsonCorruptions {
        replace_fields: BTreeMap::from([(
            NamedPipeSettingsField::MaxCallerAuthorityTier,
            serde_json::json!("super_admin"),
        )]),
        ..JsonCorruptions::default()
    });
    let unknown_mech = invalidate_named_pipe_ipc_settings_json(JsonCorruptions {
        replace_fields: BTreeMap::from([(
            NamedPipeSettingsField::ControlAuthMechanism,
            serde_json::json!("magic_cookie"),
        )]),
        ..JsonCorruptions::default()
    });
    let dup_ops = invalidate_named_pipe_ipc_settings_json(JsonCorruptions {
        replace_fields: BTreeMap::from([(
            NamedPipeSettingsField::AllowedOperations,
            serde_json::json!(["package.resolve", "package.resolve"]),
        )]),
        ..JsonCorruptions::default()
    });
    let dup_surfaces = invalidate_named_pipe_ipc_settings_json(JsonCorruptions {
        replace_fields: BTreeMap::from([(
            NamedPipeSettingsField::RequiredPresenceSurfaces,
            serde_json::json!(["daemon_desktop_dialog", "daemon_desktop_dialog"]),
        )]),
        ..JsonCorruptions::default()
    });

    // Act
    let tier_res = admit_named_pipe_ipc_settings(&deps, params, &unknown_tier);
    let mech_res = admit_named_pipe_ipc_settings(&deps, params, &unknown_mech);
    let ops_res = admit_named_pipe_ipc_settings(&deps, params, &dup_ops);
    let surfaces_res = admit_named_pipe_ipc_settings(&deps, params, &dup_surfaces);

    // Assert
    assert_eq!(
        tier_res,
        Err(SettingsErr::Declaration(
            IpcDeclarationError::UnknownIdentifierName {
                domain: IpcDeclarationDomain::CallerAuthorityTier,
            }
        ))
    );
    assert_eq!(
        mech_res,
        Err(SettingsErr::Declaration(
            IpcDeclarationError::UnknownIdentifierName {
                domain: IpcDeclarationDomain::PrincipalAuthMechanism,
            }
        ))
    );
    assert_eq!(
        ops_res,
        Err(SettingsErr::DuplicateListEntry {
            field: NamedPipeSettingsField::AllowedOperations,
        })
    );
    assert_eq!(
        surfaces_res,
        Err(SettingsErr::DuplicateListEntry {
            field: NamedPipeSettingsField::RequiredPresenceSurfaces,
        })
    );
}

/// Covers: XA-01@v2, XA-02@v2, XA-09@v2, BRANCH-ADMIT-DEFAULTS-AND-DELEGATE
/// Contract: admit_named_pipe_ipc_settings fills exact tier- and mechanism-specific defaults and admits all valid combinations.
/// Arrange: minimal v1, any_local_caller, user_only_token_file documents, plus all generated valid combination samples.
/// Act: invoke admit_named_pipe_ipc_settings across each document.
/// Assert: minimal documents receive exact declared defaults and every generated sample admits with matching tier and mechanism.
#[test]
fn admit_applies_tier_and_mechanism_defaults_and_accepts_all_valid_combinations() {
    // Arrange
    let deps =
        build_admit_named_pipe_ipc_settings_deps(AdmitNamedPipeIpcSettingsDepsOverrides::default());
    let params = build_admit_named_pipe_ipc_settings_params(
        AdmitNamedPipeIpcSettingsParamsOverrides::default(),
    );
    let minimal_doc = serde_json::json!({"schema_version": "v1"});
    let any_local_doc = serde_json::json!({
        "schema_version": "v1",
        "max_caller_authority_tier": "any_local_caller"
    });
    let token_file_doc = serde_json::json!({
        "schema_version": "v1",
        "control_auth_mechanism": "user_only_token_file"
    });
    let samples = generate_valid_named_pipe_settings_documents();

    // Act
    let minimal =
        admit_named_pipe_ipc_settings(&deps, params, &minimal_doc).expect("minimal v1 admits");
    let any_local = admit_named_pipe_ipc_settings(&deps, params, &any_local_doc)
        .expect("any_local_caller minimal admits");
    let token_file = admit_named_pipe_ipc_settings(&deps, params, &token_file_doc)
        .expect("user_only_token_file minimal admits");
    let admitted_samples: Vec<_> = samples
        .into_iter()
        .map(|s| {
            let admitted = admit_named_pipe_ipc_settings(&deps, params, &s.document)
                .expect("generated valid document admits");
            (admitted, s.tier, s.mechanism)
        })
        .collect();

    // Assert
    assert_eq!(
        minimal.endpoint_label().as_str(),
        DEFAULT_NAMED_PIPE_ENDPOINT_LABEL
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
        minimal.allowed_operations(),
        &default_operations_for_tier(IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence)
    );
    assert_eq!(
        minimal.required_presence_surfaces(),
        &IpcPresenceConfirmationSurface::ALL
            .into_iter()
            .collect::<BTreeSet<_>>()
    );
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
        Some(DEFAULT_NAMED_PIPE_PENDING_PRESENCE_NONCES)
    );
    assert_eq!(
        minimal.request_deadline_millis(),
        DEFAULT_REQUEST_DEADLINE_MILLIS
    );
    assert_eq!(
        minimal.max_concurrent_connections(),
        DEFAULT_NAMED_PIPE_CONCURRENT_CONNECTIONS
    );
    assert_eq!(
        any_local.control_auth_mechanism(),
        IpcPrincipalAuthMechanism::UnauthenticatedLocal
    );
    assert_eq!(any_local.control_auth_token_bytes(), None);
    assert!(any_local.required_presence_surfaces().is_empty());
    assert_eq!(any_local.presence_nonce_bytes(), None);
    assert_eq!(any_local.presence_ttl_millis(), None);
    assert_eq!(any_local.max_pending_presence_nonces(), None);
    assert_eq!(
        token_file.control_auth_token_bytes(),
        Some(DEFAULT_CONTROL_AUTH_TOKEN_BYTES)
    );
    for (admitted, expected_tier, expected_mech) in admitted_samples {
        assert_eq!(admitted.max_caller_authority_tier(), expected_tier);
        assert_eq!(admitted.control_auth_mechanism(), expected_mech);
    }
}

/// Covers: XA-01@v2, BRANCH-ADMIT-BYTES-EMPTY, BRANCH-ADMIT-BYTES-EXCEEDS-MAXIMUM, BRANCH-ADMIT-BYTES-MALFORMED-JSON, BRANCH-ADMIT-BYTES-DELEGATED
/// Contract: admit_named_pipe_ipc_settings_bytes refuses empty, oversized, and malformed JSON bytes and delegates exact-boundary valid bytes.
/// Arrange: empty bytes, 16 KiB + 1 oversized bytes, invalid UTF-8, truncated JSON, and an exact 16 KiB padded valid v1 document.
/// Act: invoke mock and real admit_named_pipe_ipc_settings_bytes on each buffer.
/// Assert: mock returns Ok, invalid buffers return exact EmptySettingsDocument/SettingsDocumentExceedsMaximum/MalformedJsonDocument errors, and exact 16 KiB admits.
#[test]
fn admit_bytes_enforces_empty_ceiling_syntax_and_delegation() {
    // Arrange
    let deps = build_admit_named_pipe_ipc_settings_bytes_deps(
        AdmitNamedPipeIpcSettingsBytesDepsOverrides::default(),
    );
    let params = build_admit_named_pipe_ipc_settings_bytes_params(
        AdmitNamedPipeIpcSettingsBytesParamsOverrides::default(),
    );
    let fn_ptr: AdmitNamedPipeIpcSettingsBytesFn = admit_named_pipe_ipc_settings_bytes;
    let mock_ptr: AdmitNamedPipeIpcSettingsBytesFn = mock_admit_named_pipe_ipc_settings_bytes;
    let oversized = vec![b' '; MAX_NAMED_PIPE_SETTINGS_JSON_BYTES.saturating_add(1)];
    let prefix = br#"{"schema_version":"v1"}"#;
    let mut exact_max = Vec::with_capacity(MAX_NAMED_PIPE_SETTINGS_JSON_BYTES);
    exact_max.extend_from_slice(prefix);
    exact_max.resize(MAX_NAMED_PIPE_SETTINGS_JSON_BYTES, b' ');

    // Act
    let mock_res = mock_ptr(&deps, params, b"");
    let empty_res = fn_ptr(&deps, params, b"");
    let over_res = fn_ptr(&deps, params, &oversized);
    let utf8_res = fn_ptr(&deps, params, &[0xFF, 0xFE]);
    let trunc_res = fn_ptr(&deps, params, br#"{"schema_version":"#);
    let admitted = fn_ptr(&deps, params, &exact_max).expect("exact 16 KiB document admits");

    // Assert
    assert!(mock_res.is_ok());
    assert_eq!(empty_res, Err(SettingsErr::EmptySettingsDocument));
    assert_eq!(
        over_res,
        Err(SettingsErr::SettingsDocumentExceedsMaximum {
            actual_bytes: MAX_NAMED_PIPE_SETTINGS_JSON_BYTES.saturating_add(1),
            max_bytes: MAX_NAMED_PIPE_SETTINGS_JSON_BYTES,
        })
    );
    assert_eq!(utf8_res, Err(SettingsErr::MalformedJsonDocument));
    assert_eq!(trunc_res, Err(SettingsErr::MalformedJsonDocument));
    assert_eq!(
        admitted.endpoint_label().as_str(),
        DEFAULT_NAMED_PIPE_ENDPOINT_LABEL
    );
}

/// Covers: XA-01@v2, XA-02@v2, XA-09@v2, BRANCH-ADMIT-BYTES-EMPTY, BRANCH-ADMIT-BYTES-EXCEEDS-MAXIMUM, BRANCH-ADMIT-BYTES-MALFORMED-JSON, BRANCH-ADMIT-NON-OBJECT-ROOT
/// Contract: persisted minimal regression fixtures and seeded malformed byte/JSON corpora are always refused with non-empty error messages.
/// Arrange: persisted malformed byte/JSON fixtures and 24 seeded malformed samples of each kind.
/// Act: feed every persisted fixture and seeded sample into admit_named_pipe_ipc_settings_bytes or admit_named_pipe_ipc_settings.
/// Assert: every fixture and seeded sample returns Err with a non-empty Display diagnostic.
#[test]
fn persisted_regression_fixtures_replay_ahead_of_seeded_malformed_generation() {
    // Arrange
    let json_deps =
        build_admit_named_pipe_ipc_settings_deps(AdmitNamedPipeIpcSettingsDepsOverrides::default());
    let json_params = build_admit_named_pipe_ipc_settings_params(
        AdmitNamedPipeIpcSettingsParamsOverrides::default(),
    );
    let bytes_deps = build_admit_named_pipe_ipc_settings_bytes_deps(
        AdmitNamedPipeIpcSettingsBytesDepsOverrides::default(),
    );
    let bytes_params = build_admit_named_pipe_ipc_settings_bytes_params(
        AdmitNamedPipeIpcSettingsBytesParamsOverrides::default(),
    );
    let byte_fixtures = persisted_malformed_settings_bytes_fixtures();
    let json_fixtures = persisted_malformed_settings_json_fixtures();
    let seeded_bytes = generate_malformed_named_pipe_settings_bytes(0x5E77_1A65_0001, 24);
    let seeded_json = generate_malformed_named_pipe_settings_json(0x5E77_1A65_0002, 24);

    // Act
    let byte_fixture_errs: Vec<_> = byte_fixtures
        .into_iter()
        .map(|f| {
            admit_named_pipe_ipc_settings_bytes(&bytes_deps, bytes_params, &f.raw_bytes)
                .expect_err(f.label)
        })
        .collect();
    let json_fixture_errs: Vec<_> = json_fixtures
        .into_iter()
        .map(|f| {
            admit_named_pipe_ipc_settings(&json_deps, json_params, &f.document).expect_err(f.label)
        })
        .collect();
    let seeded_byte_res: Vec<_> = seeded_bytes
        .into_iter()
        .map(|s| {
            (
                s.label,
                admit_named_pipe_ipc_settings_bytes(&bytes_deps, bytes_params, &s.raw_bytes),
            )
        })
        .collect();
    let seeded_json_res: Vec<_> = seeded_json
        .into_iter()
        .map(|s| {
            (
                s.label,
                admit_named_pipe_ipc_settings(&json_deps, json_params, &s.document),
            )
        })
        .collect();

    // Assert
    for err in byte_fixture_errs.into_iter().chain(json_fixture_errs) {
        assert!(!err.to_string().is_empty());
    }
    for (label, res) in seeded_byte_res {
        assert!(
            res.is_err(),
            "seeded malformed byte sample {label} must fail"
        );
    }
    for (label, res) in seeded_json_res {
        assert!(
            res.is_err(),
            "seeded malformed json sample {label} must fail"
        );
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    /// Covers: XA-01@v2, BRANCH-ADMIT-BYTES-EMPTY, BRANCH-ADMIT-BYTES-EXCEEDS-MAXIMUM, BRANCH-ADMIT-BYTES-MALFORMED-JSON
    /// Contract: every shrinking malformed raw-byte case from arb_malformed_named_pipe_settings_bytes is refused by admit_named_pipe_ipc_settings_bytes.
    /// Arrange: generated malformed byte case and fieldless bytes deps/params.
    /// Act: invoke admit_named_pipe_ipc_settings_bytes on case.raw_bytes.
    /// Assert: result is Err.
    #[test]
    fn proptest_shrinking_malformed_bytes_are_always_refused(
        case in arb_malformed_named_pipe_settings_bytes()
    ) {
        // Arrange
        let deps = build_admit_named_pipe_ipc_settings_bytes_deps(
            AdmitNamedPipeIpcSettingsBytesDepsOverrides::default(),
        );
        let params = build_admit_named_pipe_ipc_settings_bytes_params(
            AdmitNamedPipeIpcSettingsBytesParamsOverrides::default(),
        );

        // Act
        let result = admit_named_pipe_ipc_settings_bytes(&deps, params, &case.raw_bytes);

        // Assert
        prop_assert!(result.is_err());
    }

    /// Covers: XA-01@v2, XA-02@v2, XA-09@v2, BRANCH-ADMIT-NON-OBJECT-ROOT, BRANCH-ADMIT-UNKNOWN-FIELD
    /// Contract: every shrinking malformed JSON document from arb_malformed_named_pipe_settings_json is refused by admit_named_pipe_ipc_settings.
    /// Arrange: generated malformed JSON case and fieldless JSON deps/params.
    /// Act: invoke admit_named_pipe_ipc_settings on case.document.
    /// Assert: result is Err.
    #[test]
    fn proptest_shrinking_malformed_json_is_always_refused(
        case in arb_malformed_named_pipe_settings_json()
    ) {
        // Arrange
        let deps = build_admit_named_pipe_ipc_settings_deps(
            AdmitNamedPipeIpcSettingsDepsOverrides::default(),
        );
        let params = build_admit_named_pipe_ipc_settings_params(
            AdmitNamedPipeIpcSettingsParamsOverrides::default(),
        );

        // Act
        let result = admit_named_pipe_ipc_settings(&deps, params, &case.document);

        // Assert
        prop_assert!(result.is_err());
    }
}
