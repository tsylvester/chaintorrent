//! Unit and property tests covering `admit_npm_redirect_settings_bytes`, `admit_npm_redirect_settings_value`, regression fixtures, and `proptest` generators for [`super`].

use std::error::Error;

use proptest::prelude::*;
use redirect_port::declaration::{
    RedirectBackupPolicy, RedirectDeclarationDomain, RedirectDeclarationError, RedirectScope,
    RedirectTargetBindingKind,
};
use serde_json::{Value, json};

use super::{
    DEFAULT_APPLY_DEADLINE_MILLIS, DEFAULT_BACKUP_POLICY, DEFAULT_FINALIZE_DEADLINE_MILLIS,
    DEFAULT_MAX_LOOPBACK_PORT, DEFAULT_MAX_NPMRC_FILE_BYTES, DEFAULT_MAX_PASSTHROUGH_SCOPES,
    DEFAULT_MIN_LOOPBACK_PORT, DEFAULT_OBSERVE_DEADLINE_MILLIS, DEFAULT_RESTORE_DEADLINE_MILLIS,
    MAX_NPM_REDIRECT_SETTINGS_JSON_BYTES, MAX_NPM_REDIRECT_SETTINGS_JSON_DEPTH,
    NPM_REDIRECT_SETTINGS_SCHEMA_VERSION_V1, NpmRedirectJsonValueKind, NpmRedirectSettingsError,
    NpmRedirectSettingsField, admit_npm_redirect_settings_bytes, admit_npm_redirect_settings_value,
    arb_malformed_npm_redirect_settings_bytes, arb_valid_npm_redirect_settings_json,
    npm_redirect_settings_regression_fixtures,
};

/// Covers: XA-01, BRANCH-SETTINGS-BYTES-EXCEEDS-CEILING, BRANCH-SETTINGS-BYTES-INVALID-UTF8, BRANCH-SETTINGS-BYTES-INVALID-JSON
/// Contract: admit_npm_redirect_settings_bytes refuses oversized byte slices, invalid UTF-8, and malformed JSON syntax.
/// Arrange: an oversized byte buffer, invalid UTF-8 bytes, and malformed JSON bytes.
/// Act: call admit_npm_redirect_settings_bytes on each input.
/// Assert: each returns DocumentTooLarge, InvalidUtf8Document, and InvalidJsonSyntax respectively.
#[test]
fn admit_bytes_refuses_oversized_invalid_utf8_and_invalid_json() {
    // Arrange
    let oversized = vec![b' '; MAX_NPM_REDIRECT_SETTINGS_JSON_BYTES.saturating_add(1)];
    let bad_utf8 = [0xFF_u8, 0xFE_u8];
    let bad_json = b"{not_json";

    // Act
    let oversized_res = admit_npm_redirect_settings_bytes(&oversized);
    let utf8_res = admit_npm_redirect_settings_bytes(&bad_utf8);
    let json_res = admit_npm_redirect_settings_bytes(bad_json);

    // Assert
    assert_eq!(
        oversized_res,
        Err(NpmRedirectSettingsError::DocumentTooLarge {
            actual_bytes: MAX_NPM_REDIRECT_SETTINGS_JSON_BYTES.saturating_add(1),
            max_bytes: MAX_NPM_REDIRECT_SETTINGS_JSON_BYTES,
        })
    );
    assert_eq!(utf8_res, Err(NpmRedirectSettingsError::InvalidUtf8Document));
    assert!(matches!(
        json_res,
        Err(NpmRedirectSettingsError::InvalidJsonSyntax { .. })
    ));
}

/// Covers: XA-01, BRANCH-SETTINGS-VALUE-DEPTH-EXCEEDED, BRANCH-SETTINGS-VALUE-NON-OBJECT-ROOT, BRANCH-SETTINGS-VALUE-UNKNOWN-FIELD, BRANCH-SETTINGS-VALUE-INVALID-FIELD-TYPE
/// Contract: admit_npm_redirect_settings_value refuses excessive nesting depth, non-object roots, unknown keys, missing schema_version, and mistyped or overflowing fields.
/// Arrange: JSON values violating depth, root object, closed keys, required schema_version, string-array, string, and u16 bounds.
/// Act: call admit_npm_redirect_settings_value on each JSON value.
/// Assert: each returns the exact corresponding JsonDepthExceeded, RootMustBeJsonObject, UnknownField, or InvalidFieldType refusal.
#[test]
fn admit_value_refuses_depth_exceeded_non_object_unknown_field_and_bad_types() {
    // Arrange
    let deep_value = json!({"a": {"b": {"c": {"d": {"e": 1}}}}});
    let non_object = json!([1, 2, 3]);
    let unknown_field = json!({
        "schema_version": 1,
        "extra_key": true
    });
    let missing_schema_version = json!({
        "user_npmrc_root_prefix": "/home/alice",
        "workspace_root_prefix": "/workspaces/app"
    });
    let wrong_scopes_type = json!({
        "schema_version": 1,
        "allowed_scopes": "user",
        "user_npmrc_root_prefix": "/home/alice",
        "workspace_root_prefix": "/workspaces/app"
    });
    let wrong_prefix_type = json!({
        "schema_version": 1,
        "user_npmrc_root_prefix": 123,
        "workspace_root_prefix": "/workspaces/app"
    });
    let overflow_port = json!({
        "schema_version": 1,
        "min_loopback_port": 70_000,
        "user_npmrc_root_prefix": "/home/alice",
        "workspace_root_prefix": "/workspaces/app"
    });

    // Act
    let deep_res = admit_npm_redirect_settings_value(&deep_value);
    let non_obj_res = admit_npm_redirect_settings_value(&non_object);
    let unknown_res = admit_npm_redirect_settings_value(&unknown_field);
    let missing_sv_res = admit_npm_redirect_settings_value(&missing_schema_version);
    let scopes_type_res = admit_npm_redirect_settings_value(&wrong_scopes_type);
    let prefix_type_res = admit_npm_redirect_settings_value(&wrong_prefix_type);
    let overflow_port_res = admit_npm_redirect_settings_value(&overflow_port);

    // Assert
    assert_eq!(
        deep_res,
        Err(NpmRedirectSettingsError::JsonDepthExceeded {
            max_depth: MAX_NPM_REDIRECT_SETTINGS_JSON_DEPTH,
        })
    );
    assert_eq!(
        non_obj_res,
        Err(NpmRedirectSettingsError::RootMustBeJsonObject)
    );
    assert_eq!(
        unknown_res,
        Err(NpmRedirectSettingsError::UnknownField {
            field_name: String::from("extra_key"),
        })
    );
    assert_eq!(
        missing_sv_res,
        Err(NpmRedirectSettingsError::InvalidFieldType {
            field: NpmRedirectSettingsField::SchemaVersion,
            expected_kind: NpmRedirectJsonValueKind::UnsignedInteger,
        })
    );
    assert_eq!(
        scopes_type_res,
        Err(NpmRedirectSettingsError::InvalidFieldType {
            field: NpmRedirectSettingsField::AllowedScopes,
            expected_kind: NpmRedirectJsonValueKind::StringArray,
        })
    );
    assert_eq!(
        prefix_type_res,
        Err(NpmRedirectSettingsError::InvalidFieldType {
            field: NpmRedirectSettingsField::UserNpmrcRootPrefix,
            expected_kind: NpmRedirectJsonValueKind::String,
        })
    );
    assert_eq!(
        overflow_port_res,
        Err(NpmRedirectSettingsError::InvalidFieldType {
            field: NpmRedirectSettingsField::MinLoopbackPort,
            expected_kind: NpmRedirectJsonValueKind::UnsignedInteger,
        })
    );
}

/// Covers: XA-01, SI-07, BRANCH-SETTINGS-VALUE-UNSUPPORTED-SCHEMA-VERSION, BRANCH-SETTINGS-VALUE-UNKNOWN-IDENTIFIER-SPELLING
/// Contract: admit_npm_redirect_settings_value refuses undeclared schema_version and propagates RedirectDeclarationError for unknown scope, binding, or backup-policy spellings.
/// Arrange: JSON objects with schema_version 99 and with unknown allowed_scopes, allowed_target_bindings, and default_backup_policy spellings.
/// Act: call admit_npm_redirect_settings_value on each object.
/// Assert: returns UnsupportedSchemaVersion for version 99 and exact RedirectDeclaration(UnknownIdentifierName) for each unknown spelling.
#[test]
fn admit_value_refuses_unsupported_schema_version_and_unknown_identifier_spellings() {
    // Arrange
    let unsupported_version = json!({
        "schema_version": 99,
        "user_npmrc_root_prefix": "/home/alice",
        "workspace_root_prefix": "/workspaces/app"
    });
    let unknown_scope = json!({
        "schema_version": 1,
        "allowed_scopes": ["yarn"],
        "user_npmrc_root_prefix": "/home/alice",
        "workspace_root_prefix": "/workspaces/app"
    });
    let unknown_binding = json!({
        "schema_version": 1,
        "allowed_target_bindings": ["global_etc"],
        "user_npmrc_root_prefix": "/home/alice",
        "workspace_root_prefix": "/workspaces/app"
    });
    let unknown_policy = json!({
        "schema_version": 1,
        "default_backup_policy": "ignore_drift",
        "user_npmrc_root_prefix": "/home/alice",
        "workspace_root_prefix": "/workspaces/app"
    });

    // Act
    let version_res = admit_npm_redirect_settings_value(&unsupported_version);
    let scope_res = admit_npm_redirect_settings_value(&unknown_scope);
    let binding_res = admit_npm_redirect_settings_value(&unknown_binding);
    let policy_res = admit_npm_redirect_settings_value(&unknown_policy);

    // Assert
    assert_eq!(
        version_res,
        Err(NpmRedirectSettingsError::UnsupportedSchemaVersion {
            actual_version: 99,
            supported_version: NPM_REDIRECT_SETTINGS_SCHEMA_VERSION_V1,
        })
    );
    assert_eq!(
        scope_res,
        Err(NpmRedirectSettingsError::RedirectDeclaration(
            RedirectDeclarationError::UnknownIdentifierName {
                domain: RedirectDeclarationDomain::RedirectScope,
                unrecognized_name: String::from("yarn"),
            }
        ))
    );
    assert_eq!(
        binding_res,
        Err(NpmRedirectSettingsError::RedirectDeclaration(
            RedirectDeclarationError::UnknownIdentifierName {
                domain: RedirectDeclarationDomain::TargetBindingKind,
                unrecognized_name: String::from("global_etc"),
            }
        ))
    );
    assert_eq!(
        policy_res,
        Err(NpmRedirectSettingsError::RedirectDeclaration(
            RedirectDeclarationError::UnknownIdentifierName {
                domain: RedirectDeclarationDomain::BackupPolicy,
                unrecognized_name: String::from("ignore_drift"),
            }
        ))
    );
}

/// Covers: XA-01, SI-07, IC-06, BRANCH-SETTINGS-BYTES-DELEGATES-VALUE, BRANCH-SETTINGS-VALUE-APPLIES-DEFAULTS-AND-DELEGATES
/// Contract: admit_npm_redirect_settings_bytes delegates valid JSON to admit_npm_redirect_settings_value, applying shipped defaults and propagating declaration refusals.
/// Arrange: minimal valid v1 JSON bytes with explicit root prefixes and a JSON object with privileged min_loopback_port 80.
/// Act: call admit_npm_redirect_settings_bytes on the minimal bytes and admit_npm_redirect_settings_value on the privileged port object.
/// Assert: minimal bytes produce NpmRedirectSettings with all shipped defaults; port 80 returns RedirectDeclaration(PrivilegedOrZeroLoopbackPort).
#[test]
fn admit_bytes_applies_shipped_defaults_and_delegates_declaration_and_domain_checks()
-> Result<(), NpmRedirectSettingsError> {
    // Arrange
    let minimal_bytes = br#"{"schema_version":1,"user_npmrc_root_prefix":"/home/alice","workspace_root_prefix":"/workspaces/app"}"#;
    let privileged_port_value: Value = json!({
        "schema_version": 1,
        "min_loopback_port": 80,
        "user_npmrc_root_prefix": "/home/alice",
        "workspace_root_prefix": "/workspaces/app"
    });

    // Act
    let settings = admit_npm_redirect_settings_bytes(minimal_bytes)?;
    let port_res = admit_npm_redirect_settings_value(&privileged_port_value);

    // Assert
    assert_eq!(
        settings.schema_version(),
        NPM_REDIRECT_SETTINGS_SCHEMA_VERSION_V1
    );
    assert_eq!(
        settings.target_bounds().allowed_scopes().len(),
        RedirectScope::ALL.len()
    );
    assert_eq!(
        settings.target_bounds().allowed_target_bindings().len(),
        RedirectTargetBindingKind::ALL.len()
    );
    assert_eq!(
        settings.target_bounds().max_npmrc_file_bytes(),
        DEFAULT_MAX_NPMRC_FILE_BYTES
    );
    assert_eq!(
        settings.loopback_port_bounds().min_port().get(),
        DEFAULT_MIN_LOOPBACK_PORT
    );
    assert_eq!(
        settings.loopback_port_bounds().max_port().get(),
        DEFAULT_MAX_LOOPBACK_PORT
    );
    assert_eq!(
        settings.backup_and_passthrough().default_backup_policy(),
        DEFAULT_BACKUP_POLICY
    );
    assert_eq!(
        settings
            .backup_and_passthrough()
            .allowed_backup_policies()
            .len(),
        RedirectBackupPolicy::ALL.len()
    );
    assert_eq!(
        settings
            .backup_and_passthrough()
            .max_passthrough_scopes()
            .get(),
        DEFAULT_MAX_PASSTHROUGH_SCOPES
    );
    assert_eq!(
        settings.call_deadlines().apply_deadline_millis(),
        DEFAULT_APPLY_DEADLINE_MILLIS
    );
    assert_eq!(
        settings.call_deadlines().restore_deadline_millis(),
        DEFAULT_RESTORE_DEADLINE_MILLIS
    );
    assert_eq!(
        settings.call_deadlines().finalize_deadline_millis(),
        DEFAULT_FINALIZE_DEADLINE_MILLIS
    );
    assert_eq!(
        settings.call_deadlines().observe_deadline_millis(),
        DEFAULT_OBSERVE_DEADLINE_MILLIS
    );
    assert_eq!(
        port_res,
        Err(NpmRedirectSettingsError::RedirectDeclaration(
            RedirectDeclarationError::PrivilegedOrZeroLoopbackPort { port: 80 }
        ))
    );
    Ok(())
}

/// Covers: XA-01, SI-07, IC-06
/// Contract: every persisted malformed regression fixture is refused cleanly by admit_npm_redirect_settings_bytes without panicking.
/// Arrange: npm_redirect_settings_regression_fixtures().
/// Act: invoke admit_npm_redirect_settings_bytes on every fixture payload.
/// Assert: fixture list is non-empty and every result is Err.
#[test]
fn persisted_regression_fixtures_are_all_refused_without_panicking() {
    // Arrange
    let fixtures = npm_redirect_settings_regression_fixtures();

    // Act
    let results: Vec<_> = fixtures
        .iter()
        .map(|payload| admit_npm_redirect_settings_bytes(payload))
        .collect();

    // Assert
    assert!(!results.is_empty());
    for result in results {
        assert!(result.is_err());
    }
}

proptest! {
    // Covers: XA-01, SI-07, IC-06, BRANCH-SETTINGS-BYTES-DELEGATES-VALUE, BRANCH-SETTINGS-VALUE-APPLIES-DEFAULTS-AND-DELEGATES
    // Contract: every JSON document produced by arb_valid_npm_redirect_settings_json is admitted by admit_npm_redirect_settings_bytes.
    // Arrange: raw UTF-8 bytes of a generated valid v1 settings JSON document.
    // Act: call admit_npm_redirect_settings_bytes on the raw bytes.
    // Assert: admission returns Ok.
    #[test]
    fn valid_generated_settings_json_always_admits(raw_json in arb_valid_npm_redirect_settings_json()) {
        // Arrange
        let raw_bytes = raw_json.as_bytes();

        // Act
        let result = admit_npm_redirect_settings_bytes(raw_bytes);

        // Assert
        prop_assert!(result.is_ok());
    }

    // Covers: XA-01, SI-07, IC-06
    // Contract: every byte payload produced by arb_malformed_npm_redirect_settings_bytes is refused by admit_npm_redirect_settings_bytes.
    // Arrange: generated malformed byte slice.
    // Act: call admit_npm_redirect_settings_bytes on the slice.
    // Assert: admission returns Err.
    #[test]
    fn malformed_generated_settings_bytes_always_refuse(raw_bytes in arb_malformed_npm_redirect_settings_bytes()) {
        // Arrange
        let payload = raw_bytes.as_slice();

        // Act
        let result = admit_npm_redirect_settings_bytes(payload);

        // Assert
        prop_assert!(result.is_err());
    }
}

/// Covers: XA-01, SI-07, IC-06
/// Contract: NpmRedirectSettingsError is Send + Sync + 'static and preserves RedirectDeclarationError as its Error::source.
/// Arrange: a RedirectDeclarationError wrapped in NpmRedirectSettingsError::RedirectDeclaration.
/// Act: check Send + Sync + 'static bound, downcast Error::source, format Display, and check non-wrapped source.
/// Assert: source downcasts to the inner RedirectDeclarationError, Display includes the prefix, and RootMustBeJsonObject has no source.
#[test]
fn settings_error_is_send_sync_static_and_preserves_declaration_source() {
    // Arrange
    fn assert_send_sync_static<T: Send + Sync + 'static>() {}
    let inner = RedirectDeclarationError::UnknownIdentifierName {
        domain: RedirectDeclarationDomain::RedirectScope,
        unrecognized_name: String::from("yarn"),
    };
    let wrapped = NpmRedirectSettingsError::RedirectDeclaration(inner.clone());

    // Act
    assert_send_sync_static::<NpmRedirectSettingsError>();
    let source_downcast = wrapped
        .source()
        .and_then(|err| err.downcast_ref::<RedirectDeclarationError>());
    let display = wrapped.to_string();

    // Assert
    assert_eq!(source_downcast, Some(&inner));
    assert!(display.contains("redirect declaration refusal"));
    assert!(
        NpmRedirectSettingsError::RootMustBeJsonObject
            .source()
            .is_none()
    );
}
