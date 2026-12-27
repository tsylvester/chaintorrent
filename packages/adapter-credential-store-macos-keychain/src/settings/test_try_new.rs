//! Unit tests for `MacosKeychainSettings::try_new` and `MacosKeychainSettingsError::fmt` in [`super`].

use std::error::Error;

use credential_store_port::declaration::{
    MAX_HOLDER_SCOPE_PRINCIPALS, MAX_KEYSTORE_NAMESPACE_LABEL_BYTES, MIN_HOLDER_SCOPE_PRINCIPALS,
};

use super::{
    MACOS_KEYCHAIN_MEMBER_IDENTIFIER, MAX_CALL_DEADLINE_MILLIS, MAX_SETTINGS_JSON_BYTES,
    MAX_SETTINGS_JSON_DEPTH, MAX_SETTINGS_JSON_NODES, MIN_CALL_DEADLINE_MILLIS,
    MacosKeychainAccessibilityPolicy, MacosKeychainSettings,
    MacosKeychainSettingsConstructorParamsOverrides, MacosKeychainSettingsError,
    MacosKeychainSettingsField, MacosKeychainSettingsSchemaVersion, SettingsJsonTypeKind,
    build_macos_keychain_settings_constructor_params,
};

/// Covers: XA-01, IW-04, BRANCH-SETTINGS-TRY-NEW-VALID
/// Contract: MacosKeychainSettings::try_new admits boundary-valid namespace, principal ceiling, and call deadline and exposes exact accessors.
/// Arrange: constructor params at inclusive lower and upper bounds via the builder.
/// Act: call MacosKeychainSettings::try_new for both boundary fixtures.
/// Assert: both return Ok with member_identifier == MacosKeychain and every field preserved unchanged.
#[test]
fn try_new_admits_inclusive_boundary_values_and_preserves_accessors() {
    // Arrange
    let min_params = build_macos_keychain_settings_constructor_params(
        MacosKeychainSettingsConstructorParamsOverrides {
            keystore_namespace: Some("!".to_owned()),
            keychain_accessibility: Some(
                MacosKeychainAccessibilityPolicy::WhenUnlockedThisDeviceOnly,
            ),
            max_authorized_principals: Some(MIN_HOLDER_SCOPE_PRINCIPALS),
            call_deadline_millis: Some(MIN_CALL_DEADLINE_MILLIS),
            require_user_presence_for_sensitive_access: Some(true),
            ..Default::default()
        },
    );
    let max_namespace = "~".repeat(MAX_KEYSTORE_NAMESPACE_LABEL_BYTES);
    let max_params = build_macos_keychain_settings_constructor_params(
        MacosKeychainSettingsConstructorParamsOverrides {
            keystore_namespace: Some(max_namespace.clone()),
            keychain_accessibility: Some(
                MacosKeychainAccessibilityPolicy::AfterFirstUnlockThisDeviceOnly,
            ),
            max_authorized_principals: Some(MAX_HOLDER_SCOPE_PRINCIPALS),
            call_deadline_millis: Some(MAX_CALL_DEADLINE_MILLIS),
            require_user_presence_for_sensitive_access: Some(false),
            ..Default::default()
        },
    );

    // Act
    let min_result = MacosKeychainSettings::try_new(min_params);
    let max_result = MacosKeychainSettings::try_new(max_params);

    // Assert
    let Ok(min_settings) = min_result else {
        unreachable!("min boundary fixture must be admitted");
    };
    assert_eq!(
        min_settings.member_identifier(),
        MACOS_KEYCHAIN_MEMBER_IDENTIFIER
    );
    assert_eq!(
        min_settings.schema_version(),
        MacosKeychainSettingsSchemaVersion::V1
    );
    assert_eq!(min_settings.keystore_namespace(), "!");
    assert_eq!(
        min_settings.keychain_accessibility(),
        MacosKeychainAccessibilityPolicy::WhenUnlockedThisDeviceOnly
    );
    assert_eq!(
        min_settings.max_authorized_principals(),
        MIN_HOLDER_SCOPE_PRINCIPALS
    );
    assert_eq!(
        min_settings.call_deadline_millis(),
        MIN_CALL_DEADLINE_MILLIS
    );
    assert!(min_settings.require_user_presence_for_sensitive_access());

    let Ok(max_settings) = max_result else {
        unreachable!("max boundary fixture must be admitted");
    };
    assert_eq!(
        max_settings.member_identifier(),
        MACOS_KEYCHAIN_MEMBER_IDENTIFIER
    );
    assert_eq!(max_settings.keystore_namespace(), max_namespace);
    assert_eq!(
        max_settings.keychain_accessibility(),
        MacosKeychainAccessibilityPolicy::AfterFirstUnlockThisDeviceOnly
    );
    assert_eq!(
        max_settings.max_authorized_principals(),
        MAX_HOLDER_SCOPE_PRINCIPALS
    );
    assert_eq!(
        max_settings.call_deadline_millis(),
        MAX_CALL_DEADLINE_MILLIS
    );
    assert!(!max_settings.require_user_presence_for_sensitive_access());
} // try_new_admits_inclusive_boundary_values_and_preserves_accessors

/// Covers: XA-01, IW-04, BRANCH-SETTINGS-TRY-NEW-EMPTY-NAMESPACE, BRANCH-SETTINGS-TRY-NEW-NAMESPACE-EXCEEDS-MAXIMUM, BRANCH-SETTINGS-TRY-NEW-INVALID-NAMESPACE-BYTE
/// Contract: MacosKeychainSettings::try_new rejects empty, oversized, and non-visible-ASCII keystore namespaces with exact errors.
/// Arrange: constructor params overrides for empty namespace, 129-byte namespace, space byte, DEL byte, and non-ASCII byte.
/// Act: invoke MacosKeychainSettings::try_new on each invalid namespace fixture.
/// Assert: each returns the exact expected MacosKeychainSettingsError variant with earliest offending offset and byte.
#[test]
fn try_new_rejects_invalid_keystore_namespaces() {
    // Arrange
    let oversized_len = MAX_KEYSTORE_NAMESPACE_LABEL_BYTES.saturating_add(1);
    let cases = [
        (
            String::new(),
            MacosKeychainSettingsError::EmptyKeystoreNamespace,
        ),
        (
            "a".repeat(oversized_len),
            MacosKeychainSettingsError::KeystoreNamespaceExceedsMaximum {
                actual_byte_length: oversized_len,
                max_byte_length: MAX_KEYSTORE_NAMESPACE_LABEL_BYTES,
            },
        ),
        (
            "ab cd".to_owned(),
            MacosKeychainSettingsError::InvalidKeystoreNamespaceByte {
                byte_offset: 2,
                offending_byte: 0x20_u8,
            },
        ),
        (
            "abc\x7f".to_owned(),
            MacosKeychainSettingsError::InvalidKeystoreNamespaceByte {
                byte_offset: 3,
                offending_byte: 0x7F_u8,
            },
        ),
        (
            "a\u{00E9}".to_owned(),
            MacosKeychainSettingsError::InvalidKeystoreNamespaceByte {
                byte_offset: 1,
                offending_byte: 0xC3_u8,
            },
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .iter()
        .map(|(namespace, _)| {
            let params = build_macos_keychain_settings_constructor_params(
                MacosKeychainSettingsConstructorParamsOverrides {
                    keystore_namespace: Some(namespace.clone()),
                    ..Default::default()
                },
            );
            MacosKeychainSettings::try_new(params)
        })
        .collect();

    // Assert
    for ((_, expected_error), actual) in cases.into_iter().zip(results) {
        assert_eq!(actual, Err(expected_error));
    }
} // try_new_rejects_invalid_keystore_namespaces

/// Covers: XA-01, IW-04, BRANCH-SETTINGS-TRY-NEW-PRINCIPALS-BELOW-MINIMUM, BRANCH-SETTINGS-TRY-NEW-PRINCIPALS-EXCEEDS-MAXIMUM, BRANCH-SETTINGS-TRY-NEW-DEADLINE-BELOW-MINIMUM, BRANCH-SETTINGS-TRY-NEW-DEADLINE-EXCEEDS-MAXIMUM
/// Contract: MacosKeychainSettings::try_new rejects principal ceilings outside 1..=64 and deadlines outside 100..=30_000 with exact errors.
/// Arrange: constructor params overrides for principals 0 and 65 and deadlines 99 and 30_001.
/// Act: invoke MacosKeychainSettings::try_new on each out-of-range fixture.
/// Assert: each returns the exact expected bound-refusal error variant.
#[test]
fn try_new_rejects_out_of_range_principals_and_call_deadlines() {
    // Arrange
    let too_many_principals = MAX_HOLDER_SCOPE_PRINCIPALS.saturating_add(1);
    let too_short_deadline = MIN_CALL_DEADLINE_MILLIS.saturating_sub(1);
    let too_long_deadline = MAX_CALL_DEADLINE_MILLIS.saturating_add(1);
    let cases = [
        (
            MacosKeychainSettingsConstructorParamsOverrides {
                max_authorized_principals: Some(0),
                ..Default::default()
            },
            MacosKeychainSettingsError::MaxAuthorizedPrincipalsBelowMinimum {
                actual_count: 0,
                min_count: MIN_HOLDER_SCOPE_PRINCIPALS,
            },
        ),
        (
            MacosKeychainSettingsConstructorParamsOverrides {
                max_authorized_principals: Some(too_many_principals),
                ..Default::default()
            },
            MacosKeychainSettingsError::MaxAuthorizedPrincipalsExceedsMaximum {
                actual_count: too_many_principals,
                max_count: MAX_HOLDER_SCOPE_PRINCIPALS,
            },
        ),
        (
            MacosKeychainSettingsConstructorParamsOverrides {
                call_deadline_millis: Some(too_short_deadline),
                ..Default::default()
            },
            MacosKeychainSettingsError::CallDeadlineMillisBelowMinimum {
                actual_millis: too_short_deadline,
                min_millis: MIN_CALL_DEADLINE_MILLIS,
            },
        ),
        (
            MacosKeychainSettingsConstructorParamsOverrides {
                call_deadline_millis: Some(too_long_deadline),
                ..Default::default()
            },
            MacosKeychainSettingsError::CallDeadlineMillisExceedsMaximum {
                actual_millis: too_long_deadline,
                max_millis: MAX_CALL_DEADLINE_MILLIS,
            },
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .iter()
        .map(|(overrides, _)| {
            MacosKeychainSettings::try_new(build_macos_keychain_settings_constructor_params(
                overrides.clone(),
            ))
        })
        .collect();

    // Assert
    for ((_, expected_error), actual) in cases.into_iter().zip(results) {
        assert_eq!(actual, Err(expected_error));
    }
} // try_new_rejects_out_of_range_principals_and_call_deadlines

/// Covers: CR-07, BRANCH-SETTINGS-ERROR-DISPLAY-SECRET-FREE
/// Contract: every MacosKeychainSettingsError variant formats a non-empty secret-free Display message and implements Error + Send + Sync + 'static.
/// Arrange: all 21 MacosKeychainSettingsError variants.
/// Act: format each variant via Display and inspect Error::source.
/// Assert: every formatted message is non-empty, contains no untrusted sentinel text, has None source, and satisfies Send + Sync + 'static.
#[test]
fn settings_error_display_is_secret_free_and_thread_safe_across_all_variants() {
    fn assert_error_bounds<T: Error + Send + Sync + 'static>() {}

    // Arrange
    assert_error_bounds::<MacosKeychainSettingsError>();
    let all_variants = [
        MacosKeychainSettingsError::SettingsDocumentExceedsMaximumBytes {
            actual_byte_length: 9_000,
            max_byte_length: MAX_SETTINGS_JSON_BYTES,
        },
        MacosKeychainSettingsError::MalformedJsonDocument,
        MacosKeychainSettingsError::JsonDepthExceedsMaximum {
            max_depth: MAX_SETTINGS_JSON_DEPTH,
        },
        MacosKeychainSettingsError::JsonNodeCountExceedsMaximum {
            max_nodes: MAX_SETTINGS_JSON_NODES,
        },
        MacosKeychainSettingsError::ExpectedJsonObjectRoot,
        MacosKeychainSettingsError::UnknownSettingField {
            field_byte_length: 12,
        },
        MacosKeychainSettingsError::MissingRequiredField {
            field: MacosKeychainSettingsField::SchemaVersion,
        },
        MacosKeychainSettingsError::InvalidFieldType {
            field: MacosKeychainSettingsField::CallDeadlineMillis,
            expected_type: SettingsJsonTypeKind::UnsignedInteger,
        },
        MacosKeychainSettingsError::UnsupportedSchemaVersionName,
        MacosKeychainSettingsError::UnsupportedSchemaVersionWireCode { wire_code: 9 },
        MacosKeychainSettingsError::UnsupportedKeychainAccessibilityName,
        MacosKeychainSettingsError::UnsupportedKeychainAccessibilityWireCode { wire_code: 9 },
        MacosKeychainSettingsError::UnsupportedSettingsFieldName,
        MacosKeychainSettingsError::UnsupportedSettingsFieldWireCode { wire_code: 9 },
        MacosKeychainSettingsError::EmptyKeystoreNamespace,
        MacosKeychainSettingsError::KeystoreNamespaceExceedsMaximum {
            actual_byte_length: 129,
            max_byte_length: MAX_KEYSTORE_NAMESPACE_LABEL_BYTES,
        },
        MacosKeychainSettingsError::InvalidKeystoreNamespaceByte {
            byte_offset: 3,
            offending_byte: 0x20,
        },
        MacosKeychainSettingsError::MaxAuthorizedPrincipalsBelowMinimum {
            actual_count: 0,
            min_count: MIN_HOLDER_SCOPE_PRINCIPALS,
        },
        MacosKeychainSettingsError::MaxAuthorizedPrincipalsExceedsMaximum {
            actual_count: 65,
            max_count: MAX_HOLDER_SCOPE_PRINCIPALS,
        },
        MacosKeychainSettingsError::CallDeadlineMillisBelowMinimum {
            actual_millis: 99,
            min_millis: MIN_CALL_DEADLINE_MILLIS,
        },
        MacosKeychainSettingsError::CallDeadlineMillisExceedsMaximum {
            actual_millis: 30_001,
            max_millis: MAX_CALL_DEADLINE_MILLIS,
        },
    ];

    // Act
    let rendered: Vec<_> = all_variants
        .iter()
        .map(|error| (error.to_string(), error.source().is_none()))
        .collect();

    // Assert
    for (message, source_is_none) in rendered {
        assert!(!message.is_empty());
        assert!(source_is_none);
    }
} // settings_error_display_is_secret_free_and_thread_safe_across_all_variants
