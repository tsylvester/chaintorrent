//! Unit tests for constants and closed-set identifiers in [`super`].

use std::collections::BTreeSet;

use credential_store_port::declaration::{
    CredentialStoreIdentifier, MAX_KEYSTORE_NAMESPACE_LABEL_BYTES, MIN_HOLDER_SCOPE_PRINCIPALS,
    MIN_KEYSTORE_NAMESPACE_LABEL_BYTES,
};

use super::{
    DEFAULT_CALL_DEADLINE_MILLIS, DEFAULT_KEYSTORE_NAMESPACE, DEFAULT_MAX_AUTHORIZED_PRINCIPALS,
    DEFAULT_REQUIRE_USER_PRESENCE_FOR_SENSITIVE_ACCESS, MACOS_KEYCHAIN_MEMBER_IDENTIFIER,
    MACOS_KEYCHAIN_PERSISTS_DECRYPTED_MATERIAL, MACOS_KEYCHAIN_SYNCHRONIZABLE,
    MAX_CALL_DEADLINE_MILLIS, MAX_SETTINGS_JSON_BYTES, MAX_SETTINGS_JSON_DEPTH,
    MAX_SETTINGS_JSON_NODES, MIN_CALL_DEADLINE_MILLIS, MacosKeychainAccessibilityPolicy,
    MacosKeychainSettingsError, MacosKeychainSettingsField, MacosKeychainSettingsSchemaVersion,
    SettingsJsonTypeKind,
};

/// Covers: XA-01, IW-04, CR-07, BRANCH-CLOSED-SET-ORDER
/// Contract: non-configurable macOS Keychain constants and fail-closed defaults match platform invariants and port bounds.
/// Arrange: the exported constants and defaults of the settings module.
/// Act: inspect each fixed constant and default against credential_store_port::declaration bounds.
/// Assert: member identifier is MacosKeychain, synchronizable and persists_decrypted_material are false, and all defaults lie within inclusive bounds.
#[test]
fn non_configurable_constants_and_defaults_hold_fail_closed_invariants() {
    // Arrange
    let namespace_len = DEFAULT_KEYSTORE_NAMESPACE.len();

    // Act
    let member = MACOS_KEYCHAIN_MEMBER_IDENTIFIER;
    let synchronizable = MACOS_KEYCHAIN_SYNCHRONIZABLE;
    let persists_decrypted = MACOS_KEYCHAIN_PERSISTS_DECRYPTED_MATERIAL;
    let require_user_presence = DEFAULT_REQUIRE_USER_PRESENCE_FOR_SENSITIVE_ACCESS;

    // Assert
    assert_eq!(member, CredentialStoreIdentifier::MacosKeychain);
    assert!(!synchronizable);
    assert!(!persists_decrypted);
    assert_eq!(MAX_SETTINGS_JSON_BYTES, 8_192);
    assert_eq!(MAX_SETTINGS_JSON_DEPTH, 4);
    assert_eq!(MAX_SETTINGS_JSON_NODES, 64);
    assert_eq!(namespace_len, 44);
    assert!(namespace_len >= MIN_KEYSTORE_NAMESPACE_LABEL_BYTES);
    assert!(namespace_len <= MAX_KEYSTORE_NAMESPACE_LABEL_BYTES);
    assert_eq!(
        DEFAULT_MAX_AUTHORIZED_PRINCIPALS,
        MIN_HOLDER_SCOPE_PRINCIPALS
    );
    assert_eq!(MIN_CALL_DEADLINE_MILLIS, 100);
    assert_eq!(DEFAULT_CALL_DEADLINE_MILLIS, 5_000);
    assert_eq!(MAX_CALL_DEADLINE_MILLIS, 30_000);
    assert!(require_user_presence);
} // non_configurable_constants_and_defaults_hold_fail_closed_invariants

/// Covers: XA-01, IW-04, BRANCH-CLOSED-SET-ORDER
/// Contract: ALL across every closed-set enum is strictly ascending in Ord and nonzero wire_code order matching BTreeSet iteration.
/// Arrange: ALL arrays for MacosKeychainSettingsSchemaVersion, MacosKeychainAccessibilityPolicy, MacosKeychainSettingsField, and SettingsJsonTypeKind.
/// Act: insert each ALL array into a BTreeSet and inspect adjacent pairs and wire codes.
/// Assert: BTreeSet order matches ALL identically and wire codes form strictly ascending 1..=N sequences.
#[test]
fn closed_sets_order_strictly_ascending_in_all_and_btreeset() {
    // Arrange
    let versions = MacosKeychainSettingsSchemaVersion::ALL;
    let policies = MacosKeychainAccessibilityPolicy::ALL;
    let fields = MacosKeychainSettingsField::ALL;
    let types = SettingsJsonTypeKind::ALL;

    // Act
    let version_set: Vec<_> = versions
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let policy_set: Vec<_> = policies
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let field_set: Vec<_> = fields
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let type_set: Vec<_> = types
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_eq!(version_set, versions);
    assert_eq!(policy_set, policies);
    assert_eq!(field_set, fields);
    assert_eq!(type_set, types);
    assert_eq!(
        versions.map(MacosKeychainSettingsSchemaVersion::wire_code),
        [1_u8]
    );
    assert_eq!(
        policies.map(MacosKeychainAccessibilityPolicy::wire_code),
        [1_u8, 2_u8]
    );
    assert_eq!(
        fields.map(MacosKeychainSettingsField::wire_code),
        [1_u8, 2_u8, 3_u8, 4_u8, 5_u8, 6_u8]
    );
    assert_eq!(
        types.map(SettingsJsonTypeKind::wire_code),
        [1_u8, 2_u8, 3_u8, 4_u8]
    );
    assert!(policies.windows(2).all(|pair| pair[0] < pair[1]));
    assert!(fields.windows(2).all(|pair| pair[0] < pair[1]));
    assert!(types.windows(2).all(|pair| pair[0] < pair[1]));
} // closed_sets_order_strictly_ascending_in_all_and_btreeset

/// Covers: XA-01, BRANCH-SCHEMA-VERSION-SPELLING-AND-WIRE-CODE, BRANCH-SCHEMA-VERSION-FROM-NAME-VALID, BRANCH-SCHEMA-VERSION-FROM-NAME-UNSUPPORTED, BRANCH-SCHEMA-VERSION-FROM-WIRE-CODE-VALID, BRANCH-SCHEMA-VERSION-FROM-WIRE-CODE-UNSUPPORTED
/// Contract: MacosKeychainSettingsSchemaVersion maps V1 to "v1" and 1_u8 and rejects all other names and wire codes.
/// Arrange: valid V1 spelling/code alongside invalid spellings and wire codes (0 and 2).
/// Act: query name/wire_code and invoke try_from_name and try_from_wire_code for valid and invalid inputs.
/// Assert: V1 round-trips identically and unsupported inputs return exact whole-error refusals.
#[test]
fn schema_version_spelling_wire_code_and_parsers_enforce_closed_set() {
    // Arrange
    let variant = MacosKeychainSettingsSchemaVersion::V1;
    let invalid_names = ["", "V1", "v2", "1"];
    let invalid_codes = [0_u8, 2_u8, 255_u8];

    // Act
    let name = variant.name();
    let code = variant.wire_code();
    let parsed_name = MacosKeychainSettingsSchemaVersion::try_from_name(name);
    let parsed_code = MacosKeychainSettingsSchemaVersion::try_from_wire_code(code);
    let rejected_names: Vec<_> = invalid_names
        .iter()
        .map(|candidate| MacosKeychainSettingsSchemaVersion::try_from_name(candidate))
        .collect();
    let rejected_codes: Vec<_> = invalid_codes
        .iter()
        .map(|&candidate| MacosKeychainSettingsSchemaVersion::try_from_wire_code(candidate))
        .collect();

    // Assert
    assert_eq!(name, "v1");
    assert_eq!(code, 1_u8);
    assert_eq!(parsed_name, Ok(MacosKeychainSettingsSchemaVersion::V1));
    assert_eq!(parsed_code, Ok(MacosKeychainSettingsSchemaVersion::V1));
    for result in rejected_names {
        assert_eq!(
            result,
            Err(MacosKeychainSettingsError::UnsupportedSchemaVersionName)
        );
    }
    for (candidate, result) in invalid_codes.into_iter().zip(rejected_codes) {
        assert_eq!(
            result,
            Err(
                MacosKeychainSettingsError::UnsupportedSchemaVersionWireCode {
                    wire_code: candidate,
                }
            )
        );
    }
} // schema_version_spelling_wire_code_and_parsers_enforce_closed_set

/// Covers: IW-04, BRANCH-ACCESSIBILITY-SPELLING-AND-WIRE-CODE, BRANCH-ACCESSIBILITY-FROM-NAME-VALID, BRANCH-ACCESSIBILITY-FROM-NAME-UNSUPPORTED, BRANCH-ACCESSIBILITY-FROM-WIRE-CODE-VALID, BRANCH-ACCESSIBILITY-FROM-WIRE-CODE-UNSUPPORTED, BRANCH-ACCESSIBILITY-LOCKED-BACKGROUND-READ
/// Contract: MacosKeychainAccessibilityPolicy maps both ThisDeviceOnly variants to exact names, wire codes, and locked-background-read flags, rejecting all others.
/// Arrange: both valid variants alongside invalid spellings and wire codes (0 and 3).
/// Act: query name, wire_code, permits_locked_background_daemon_read, try_from_name, and try_from_wire_code.
/// Assert: both variants round-trip with exact background-read flags and invalid inputs return exact refusals.
#[test]
fn accessibility_policy_spelling_wire_code_background_read_and_parsers_enforce_closed_set() {
    // Arrange
    let cases = [
        (
            MacosKeychainAccessibilityPolicy::WhenUnlockedThisDeviceOnly,
            "when_unlocked_this_device_only",
            1_u8,
            false,
        ),
        (
            MacosKeychainAccessibilityPolicy::AfterFirstUnlockThisDeviceOnly,
            "after_first_unlock_this_device_only",
            2_u8,
            true,
        ),
    ];
    let invalid_names = ["when_unlocked", "after_first_unlock", "always", ""];
    let invalid_codes = [0_u8, 3_u8, 255_u8];

    // Act
    let round_trips: Vec<_> = cases
        .iter()
        .map(|&(policy, _, _, _)| {
            (
                policy.name(),
                policy.wire_code(),
                policy.permits_locked_background_daemon_read(),
                MacosKeychainAccessibilityPolicy::try_from_name(policy.name()),
                MacosKeychainAccessibilityPolicy::try_from_wire_code(policy.wire_code()),
            )
        })
        .collect();
    let rejected_names: Vec<_> = invalid_names
        .iter()
        .map(|candidate| MacosKeychainAccessibilityPolicy::try_from_name(candidate))
        .collect();
    let rejected_codes: Vec<_> = invalid_codes
        .iter()
        .map(|&candidate| MacosKeychainAccessibilityPolicy::try_from_wire_code(candidate))
        .collect();

    // Assert
    for ((expected_policy, expected_name, expected_code, expected_bg), actual) in
        cases.into_iter().zip(round_trips)
    {
        assert_eq!(actual.0, expected_name);
        assert_eq!(actual.1, expected_code);
        assert_eq!(actual.2, expected_bg);
        assert_eq!(actual.3, Ok(expected_policy));
        assert_eq!(actual.4, Ok(expected_policy));
    }
    for result in rejected_names {
        assert_eq!(
            result,
            Err(MacosKeychainSettingsError::UnsupportedKeychainAccessibilityName)
        );
    }
    for (candidate, result) in invalid_codes.into_iter().zip(rejected_codes) {
        assert_eq!(
            result,
            Err(
                MacosKeychainSettingsError::UnsupportedKeychainAccessibilityWireCode {
                    wire_code: candidate,
                }
            )
        );
    }
} // accessibility_policy_spelling_wire_code_background_read_and_parsers_enforce_closed_set

/// Covers: XA-01, BRANCH-SETTINGS-FIELD-SPELLING-AND-WIRE-CODE, BRANCH-SETTINGS-FIELD-FROM-NAME-VALID, BRANCH-SETTINGS-FIELD-FROM-NAME-UNSUPPORTED, BRANCH-SETTINGS-FIELD-FROM-WIRE-CODE-VALID, BRANCH-SETTINGS-FIELD-FROM-WIRE-CODE-UNSUPPORTED
/// Contract: MacosKeychainSettingsField and SettingsJsonTypeKind map every variant to canonical snake-case names and nonzero wire codes, rejecting unknown names and wire codes.
/// Arrange: all six MacosKeychainSettingsField variants, all four SettingsJsonTypeKind variants, and invalid field names/codes.
/// Act: inspect name and wire_code on every variant and invoke try_from_name / try_from_wire_code on MacosKeychainSettingsField.
/// Assert: all valid variants round-trip and invalid field names and codes return exact refusal variants.
#[test]
fn settings_field_and_json_type_kind_enforce_canonical_mappings() {
    // Arrange
    let expected_fields = [
        (
            MacosKeychainSettingsField::SchemaVersion,
            "schema_version",
            1_u8,
        ),
        (
            MacosKeychainSettingsField::KeystoreNamespace,
            "keystore_namespace",
            2_u8,
        ),
        (
            MacosKeychainSettingsField::KeychainAccessibility,
            "keychain_accessibility",
            3_u8,
        ),
        (
            MacosKeychainSettingsField::MaxAuthorizedPrincipals,
            "max_authorized_principals",
            4_u8,
        ),
        (
            MacosKeychainSettingsField::CallDeadlineMillis,
            "call_deadline_millis",
            5_u8,
        ),
        (
            MacosKeychainSettingsField::RequireUserPresenceForSensitiveAccess,
            "require_user_presence_for_sensitive_access",
            6_u8,
        ),
    ];
    let expected_types = [
        (SettingsJsonTypeKind::Object, "object", 1_u8),
        (SettingsJsonTypeKind::String, "string", 2_u8),
        (
            SettingsJsonTypeKind::UnsignedInteger,
            "unsigned_integer",
            3_u8,
        ),
        (SettingsJsonTypeKind::Boolean, "boolean", 4_u8),
    ];
    let invalid_names = ["", "synchronizable", "member_identifier"];
    let invalid_codes = [0_u8, 7_u8, 255_u8];

    // Act
    let field_results: Vec<_> = expected_fields
        .iter()
        .map(|&(field, _, _)| {
            (
                field.name(),
                field.wire_code(),
                MacosKeychainSettingsField::try_from_name(field.name()),
                MacosKeychainSettingsField::try_from_wire_code(field.wire_code()),
            )
        })
        .collect();
    let type_results: Vec<_> = expected_types
        .iter()
        .map(|&(kind, _, _)| (kind.name(), kind.wire_code()))
        .collect();
    let rejected_names: Vec<_> = invalid_names
        .iter()
        .map(|candidate| MacosKeychainSettingsField::try_from_name(candidate))
        .collect();
    let rejected_codes: Vec<_> = invalid_codes
        .iter()
        .map(|&candidate| MacosKeychainSettingsField::try_from_wire_code(candidate))
        .collect();

    // Assert
    for ((expected_field, expected_name, expected_code), actual) in
        expected_fields.into_iter().zip(field_results)
    {
        assert_eq!(actual.0, expected_name);
        assert_eq!(actual.1, expected_code);
        assert_eq!(actual.2, Ok(expected_field));
        assert_eq!(actual.3, Ok(expected_field));
    }
    for ((_, expected_name, expected_code), actual) in expected_types.into_iter().zip(type_results)
    {
        assert_eq!(actual.0, expected_name);
        assert_eq!(actual.1, expected_code);
    }
    for result in rejected_names {
        assert_eq!(
            result,
            Err(MacosKeychainSettingsError::UnsupportedSettingsFieldName)
        );
    }
    for (candidate, result) in invalid_codes.into_iter().zip(rejected_codes) {
        assert_eq!(
            result,
            Err(
                MacosKeychainSettingsError::UnsupportedSettingsFieldWireCode {
                    wire_code: candidate,
                }
            )
        );
    }
} // settings_field_and_json_type_kind_enforce_canonical_mappings
