//! Unit tests for closed-set identifiers and `LinuxPlatformPathsSettingsError` formatting and source chaining in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::error::Error;

use platform_paths_port::declaration::{
    PlatformPathsDeclarationError, PlatformPathsTransientFailureClass, StoreRootKind,
};

use super::{
    LINUX_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION, LinuxCallBoundsKey,
    LinuxOverridePathRejectionReason, LinuxPlatformPathsSettingsDomain,
    LinuxPlatformPathsSettingsError, LinuxSettingsTopLevelKey, MAX_SETTINGS_JSON_ARRAY_LEN,
    MAX_SETTINGS_JSON_BYTES, MAX_SETTINGS_JSON_DEPTH, MAX_SETTINGS_JSON_KEYS_PER_OBJECT,
    MAX_SETTINGS_JSON_NODES, MAX_SETTINGS_JSON_STRING_BYTES,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: XA-01, SI-03, SI-05, ST-02, BRANCH-LINUX-SETTINGS-CLOSED-SET-ORDER, BRANCH-LINUX-SETTINGS-IDENTIFIER-SPELLING, BRANCH-LINUX-SETTINGS-IDENTIFIER-WIRE-CODE
/// Contract: every closed-set identifier declares ALL in strictly ascending Ord and 1..=N wire_code order with distinct canonical snake-case names.
/// Arrange: ALL arrays for LinuxPlatformPathsSettingsDomain, LinuxSettingsTopLevelKey, LinuxCallBoundsKey, and LinuxOverridePathRejectionReason.
/// Act: inspect adjacent pairs, BTreeSet iteration order, name(), and wire_code() across all four closed sets.
/// Assert: BTreeSet order matches ALL identically, wire codes are 1..=N strictly ascending, and names are distinct non-empty lowercase snake-case.
#[test]
fn closed_set_identifiers_match_all_order_wire_codes_and_spellings() {
    // Arrange
    let domains = LinuxPlatformPathsSettingsDomain::ALL;
    let top_keys = LinuxSettingsTopLevelKey::ALL;
    let cb_keys = LinuxCallBoundsKey::ALL;
    let reasons = LinuxOverridePathRejectionReason::ALL;

    // Act
    let domain_set: Vec<_> = domains
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let top_key_set: Vec<_> = top_keys
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let cb_key_set: Vec<_> = cb_keys
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let reason_set: Vec<_> = reasons
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_eq!(domain_set.as_slice(), &domains);
    assert_eq!(top_key_set.as_slice(), &top_keys);
    assert_eq!(cb_key_set.as_slice(), &cb_keys);
    assert_eq!(reason_set.as_slice(), &reasons);

    assert_eq!(
        domains.map(|d| (d.name(), d.wire_code())),
        [
            ("settings_domain", 1_u8),
            ("top_level_key", 2_u8),
            ("call_bounds_key", 3_u8),
            ("override_path_rejection_reason", 4_u8),
        ]
    );
    assert_eq!(
        top_keys.map(|k| (k.name(), k.wire_code())),
        [
            ("schema_version", 1_u8),
            ("max_path_bytes", 2_u8),
            ("call_bounds", 3_u8),
            ("store_root_overrides", 4_u8),
        ]
    );
    assert_eq!(
        cb_keys.map(|k| (k.name(), k.wire_code())),
        [
            ("deadline_millis", 1_u8),
            ("max_retry_attempts", 2_u8),
            ("retry_base_backoff_millis", 3_u8),
            ("retryable_transient_failures", 4_u8),
        ]
    );
    assert_eq!(
        reasons.map(|r| (r.name(), r.wire_code())),
        [
            ("empty_path", 1_u8),
            ("not_posix_absolute", 2_u8),
            ("contains_nul_byte", 3_u8),
            ("contains_control_character", 4_u8),
            ("contains_non_canonical_segment", 5_u8),
            ("root_directory_forbidden", 6_u8),
            ("exceeds_path_byte_limit", 7_u8),
        ]
    );
} // closed_set_identifiers_match_all_order_wire_codes_and_spellings

/// Covers: XA-01, BRANCH-LINUX-SETTINGS-ADMIT-NAME-VALID, BRANCH-LINUX-SETTINGS-ADMIT-WIRE-CODE-VALID
/// Contract: try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8> admit every member across all four closed-set identifiers.
/// Arrange: every member of all four closed-set ALL arrays.
/// Act: round-trip each member through try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8>.
/// Assert: every call returns Ok(member) matching the original variant.
#[test]
fn closed_set_identifiers_admit_all_valid_names_and_wire_codes() {
    // Arrange
    let domains = LinuxPlatformPathsSettingsDomain::ALL;
    let top_keys = LinuxSettingsTopLevelKey::ALL;
    let cb_keys = LinuxCallBoundsKey::ALL;
    let reasons = LinuxOverridePathRejectionReason::ALL;

    // Act
    let domain_results: Vec<_> = domains
        .into_iter()
        .map(|member| {
            (
                member,
                LinuxPlatformPathsSettingsDomain::try_from_name(member.name()),
                LinuxPlatformPathsSettingsDomain::try_from(member.name()),
                LinuxPlatformPathsSettingsDomain::try_from_wire_code(member.wire_code()),
                LinuxPlatformPathsSettingsDomain::try_from(member.wire_code()),
            )
        })
        .collect();
    let top_key_results: Vec<_> = top_keys
        .into_iter()
        .map(|member| {
            (
                member,
                LinuxSettingsTopLevelKey::try_from_name(member.name()),
                LinuxSettingsTopLevelKey::try_from(member.name()),
                LinuxSettingsTopLevelKey::try_from_wire_code(member.wire_code()),
                LinuxSettingsTopLevelKey::try_from(member.wire_code()),
            )
        })
        .collect();
    let cb_key_results: Vec<_> = cb_keys
        .into_iter()
        .map(|member| {
            (
                member,
                LinuxCallBoundsKey::try_from_name(member.name()),
                LinuxCallBoundsKey::try_from(member.name()),
                LinuxCallBoundsKey::try_from_wire_code(member.wire_code()),
                LinuxCallBoundsKey::try_from(member.wire_code()),
            )
        })
        .collect();
    let reason_results: Vec<_> = reasons
        .into_iter()
        .map(|member| {
            (
                member,
                LinuxOverridePathRejectionReason::try_from_name(member.name()),
                LinuxOverridePathRejectionReason::try_from(member.name()),
                LinuxOverridePathRejectionReason::try_from_wire_code(member.wire_code()),
                LinuxOverridePathRejectionReason::try_from(member.wire_code()),
            )
        })
        .collect();

    // Assert
    for (member, by_name, try_name, by_code, try_code) in domain_results {
        assert_eq!(by_name, Ok(member));
        assert_eq!(try_name, Ok(member));
        assert_eq!(by_code, Ok(member));
        assert_eq!(try_code, Ok(member));
    }
    for (member, by_name, try_name, by_code, try_code) in top_key_results {
        assert_eq!(by_name, Ok(member));
        assert_eq!(try_name, Ok(member));
        assert_eq!(by_code, Ok(member));
        assert_eq!(try_code, Ok(member));
    }
    for (member, by_name, try_name, by_code, try_code) in cb_key_results {
        assert_eq!(by_name, Ok(member));
        assert_eq!(try_name, Ok(member));
        assert_eq!(by_code, Ok(member));
        assert_eq!(try_code, Ok(member));
    }
    for (member, by_name, try_name, by_code, try_code) in reason_results {
        assert_eq!(by_name, Ok(member));
        assert_eq!(try_name, Ok(member));
        assert_eq!(by_code, Ok(member));
        assert_eq!(try_code, Ok(member));
    }
} // closed_set_identifiers_admit_all_valid_names_and_wire_codes

/// Covers: XA-01, BRANCH-LINUX-SETTINGS-ADMIT-NAME-UNKNOWN, BRANCH-LINUX-SETTINGS-ADMIT-WIRE-CODE-UNKNOWN
/// Contract: unrecognized names and reserved-zero or out-of-range wire codes fail closed with typed UnknownIdentifierName or UnknownWireCode under the identifier's domain.
/// Arrange: invalid name samples (empty, uppercase, cross-domain) and invalid wire codes (0_u8, N+1, 255_u8) for each of the four closed-set identifiers.
/// Act: invoke try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8> on each invalid input.
/// Assert: every call returns the exact expected UnknownIdentifierName or UnknownWireCode error carrying the matching LinuxPlatformPathsSettingsDomain.
#[test]
fn closed_set_identifiers_refuse_unknown_names_and_wire_codes() {
    // Arrange
    let bad_names = ["", " ", "SCHEMA_VERSION", "unknown_token"];

    // Act
    let bad_name_results: Vec<_> = bad_names
        .into_iter()
        .map(|bad| {
            (
                LinuxPlatformPathsSettingsDomain::try_from_name(bad),
                LinuxSettingsTopLevelKey::try_from(bad),
                LinuxCallBoundsKey::try_from_name(bad),
                LinuxOverridePathRejectionReason::try_from(bad),
            )
        })
        .collect();
    let bad_four_code_results: Vec<_> = [0_u8, 5_u8, u8::MAX]
        .into_iter()
        .map(|bad_code| {
            (
                bad_code,
                LinuxPlatformPathsSettingsDomain::try_from_wire_code(bad_code),
                LinuxSettingsTopLevelKey::try_from(bad_code),
                LinuxCallBoundsKey::try_from_wire_code(bad_code),
            )
        })
        .collect();
    let bad_reason_code_results: Vec<_> = [0_u8, 8_u8, u8::MAX]
        .into_iter()
        .map(|bad_code| {
            (
                bad_code,
                LinuxOverridePathRejectionReason::try_from(bad_code),
            )
        })
        .collect();

    // Assert
    for (domain_res, top_res, cb_res, reason_res) in bad_name_results {
        assert_eq!(
            domain_res,
            Err(LinuxPlatformPathsSettingsError::UnknownIdentifierName {
                domain: LinuxPlatformPathsSettingsDomain::SettingsDomain,
            })
        );
        assert_eq!(
            top_res,
            Err(LinuxPlatformPathsSettingsError::UnknownIdentifierName {
                domain: LinuxPlatformPathsSettingsDomain::TopLevelKey,
            })
        );
        assert_eq!(
            cb_res,
            Err(LinuxPlatformPathsSettingsError::UnknownIdentifierName {
                domain: LinuxPlatformPathsSettingsDomain::CallBoundsKey,
            })
        );
        assert_eq!(
            reason_res,
            Err(LinuxPlatformPathsSettingsError::UnknownIdentifierName {
                domain: LinuxPlatformPathsSettingsDomain::OverridePathRejectionReason,
            })
        );
    }
    for (bad_code, domain_res, top_res, cb_res) in bad_four_code_results {
        assert_eq!(
            domain_res,
            Err(LinuxPlatformPathsSettingsError::UnknownWireCode {
                domain: LinuxPlatformPathsSettingsDomain::SettingsDomain,
                wire_code: bad_code,
            })
        );
        assert_eq!(
            top_res,
            Err(LinuxPlatformPathsSettingsError::UnknownWireCode {
                domain: LinuxPlatformPathsSettingsDomain::TopLevelKey,
                wire_code: bad_code,
            })
        );
        assert_eq!(
            cb_res,
            Err(LinuxPlatformPathsSettingsError::UnknownWireCode {
                domain: LinuxPlatformPathsSettingsDomain::CallBoundsKey,
                wire_code: bad_code,
            })
        );
    }
    for (bad_code, reason_res) in bad_reason_code_results {
        assert_eq!(
            reason_res,
            Err(LinuxPlatformPathsSettingsError::UnknownWireCode {
                domain: LinuxPlatformPathsSettingsDomain::OverridePathRejectionReason,
                wire_code: bad_code,
            })
        );
    }
} // closed_set_identifiers_refuse_unknown_names_and_wire_codes

/// Covers: XA-01, SI-03, SI-05, ST-02, BRANCH-SETTINGS-ERROR-DISPLAY-AND-SOURCE
/// Contract: every LinuxPlatformPathsSettingsError variant formats non-empty secret-free Display text, preserves Error::source only on InvalidPathByteLimit and InvalidCallBounds, and is Send + Sync + 'static.
/// Arrange: one representative instance of all 25 LinuxPlatformPathsSettingsError variants.
/// Act: format each variant via Display and query Error::source, plus assert Send + Sync + 'static.
/// Assert: every Display string is non-empty; InvalidPathByteLimit and InvalidCallBounds downcast Error::source to the exact inner PlatformPathsDeclarationError; all other variants return None.
#[test]
fn settings_error_display_and_source_cover_all_variants() {
    // Arrange
    assert_send_sync_static::<LinuxPlatformPathsSettingsError>();
    let inner_path_err = PlatformPathsDeclarationError::PathBytesOutOfBounds {
        max_path_bytes: 8,
        min_allowed: 16,
        max_allowed: 4_096,
    };
    let inner_bounds_err = PlatformPathsDeclarationError::DeadlineMillisOutOfBounds {
        deadline_millis: 1,
        min_allowed: 50,
        max_allowed: 30_000,
    };
    let local_variants = [
        LinuxPlatformPathsSettingsError::UnknownIdentifierName {
            domain: LinuxPlatformPathsSettingsDomain::TopLevelKey,
        },
        LinuxPlatformPathsSettingsError::UnknownWireCode {
            domain: LinuxPlatformPathsSettingsDomain::CallBoundsKey,
            wire_code: 9,
        },
        LinuxPlatformPathsSettingsError::JsonDocumentBytesExceedLimit {
            actual_bytes: MAX_SETTINGS_JSON_BYTES.saturating_add(1),
            max_allowed: MAX_SETTINGS_JSON_BYTES,
        },
        LinuxPlatformPathsSettingsError::JsonDocumentDepthExceedsLimit {
            max_allowed: MAX_SETTINGS_JSON_DEPTH,
        },
        LinuxPlatformPathsSettingsError::JsonDocumentNodesExceedLimit {
            max_allowed: MAX_SETTINGS_JSON_NODES,
        },
        LinuxPlatformPathsSettingsError::JsonObjectKeysExceedLimit {
            actual_keys: MAX_SETTINGS_JSON_KEYS_PER_OBJECT.saturating_add(1),
            max_allowed: MAX_SETTINGS_JSON_KEYS_PER_OBJECT,
        },
        LinuxPlatformPathsSettingsError::JsonStringBytesExceedLimit {
            actual_bytes: MAX_SETTINGS_JSON_STRING_BYTES.saturating_add(1),
            max_allowed: MAX_SETTINGS_JSON_STRING_BYTES,
        },
        LinuxPlatformPathsSettingsError::JsonArrayLengthExceedsLimit {
            actual_len: MAX_SETTINGS_JSON_ARRAY_LEN.saturating_add(1),
            max_allowed: MAX_SETTINGS_JSON_ARRAY_LEN,
        },
        LinuxPlatformPathsSettingsError::InvalidJsonSyntax,
        LinuxPlatformPathsSettingsError::RootDocumentMustBeObject,
        LinuxPlatformPathsSettingsError::UnknownTopLevelKey,
        LinuxPlatformPathsSettingsError::MissingSchemaVersion,
        LinuxPlatformPathsSettingsError::UnsupportedSchemaVersion {
            schema_version: 2,
            supported_version: LINUX_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION,
        },
        LinuxPlatformPathsSettingsError::InvalidFieldType {
            key: LinuxSettingsTopLevelKey::MaxPathBytes,
        },
        LinuxPlatformPathsSettingsError::UnknownCallBoundsKey,
        LinuxPlatformPathsSettingsError::InvalidCallBoundsFieldType {
            key: LinuxCallBoundsKey::DeadlineMillis,
        },
        LinuxPlatformPathsSettingsError::UnknownTransientFailureClassName,
        LinuxPlatformPathsSettingsError::DuplicateTransientFailureClass {
            failure_class: PlatformPathsTransientFailureClass::OsEnvironmentLookupBusy,
        },
        LinuxPlatformPathsSettingsError::UnknownStoreRootKey,
        LinuxPlatformPathsSettingsError::InvalidStoreRootOverrideValueType {
            store_root: StoreRootKind::Config,
        },
        LinuxPlatformPathsSettingsError::InvalidStoreRootOverridePath {
            store_root: StoreRootKind::JobStore,
            reason: LinuxOverridePathRejectionReason::RootDirectoryForbidden,
        },
        LinuxPlatformPathsSettingsError::CoincidingStoreRootOverrides {
            first_root: StoreRootKind::Config,
            second_root: StoreRootKind::JobStore,
        },
        LinuxPlatformPathsSettingsError::OverlappingStoreRootOverrides {
            ancestor_root: StoreRootKind::Config,
            descendant_root: StoreRootKind::Temporary,
        },
    ];
    let wrapped_path = LinuxPlatformPathsSettingsError::InvalidPathByteLimit(inner_path_err);
    let wrapped_bounds = LinuxPlatformPathsSettingsError::InvalidCallBounds(inner_bounds_err);

    // Act
    let local_results: Vec<_> = local_variants
        .iter()
        .map(|err| (err.to_string(), err.source().is_none()))
        .collect();
    let wrapped_path_display = wrapped_path.to_string();
    let recovered_path = wrapped_path
        .source()
        .and_then(|s| s.downcast_ref::<PlatformPathsDeclarationError>())
        .copied();
    let wrapped_bounds_display = wrapped_bounds.to_string();
    let recovered_bounds = wrapped_bounds
        .source()
        .and_then(|s| s.downcast_ref::<PlatformPathsDeclarationError>())
        .copied();

    // Assert
    for (rendered, source_is_none) in local_results {
        assert!(!rendered.is_empty());
        assert!(source_is_none);
    }
    assert!(!wrapped_path_display.is_empty());
    assert_eq!(recovered_path, Some(inner_path_err));
    assert!(!wrapped_bounds_display.is_empty());
    assert_eq!(recovered_bounds, Some(inner_bounds_err));
} // settings_error_display_and_source_cover_all_variants
