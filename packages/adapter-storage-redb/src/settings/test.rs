//! Unit tests proving declared constants, closed identifiers, and error invariants of [`super`].

use std::collections::BTreeSet;
use std::error::Error;

use storage_port::declaration::{
    StorageDeclarationDomain, StorageDeclarationError, StorageRootIdentifier,
};

use super::interface::{
    DEFAULT_REDB_CACHE_SIZE_BYTES, DEFAULT_REDB_CALL_DEADLINE_MILLIS, DatabasePathRefusalReason,
    MAX_DATABASE_PATH_BYTES, MAX_REDB_CACHE_SIZE_BYTES, MAX_REDB_CALL_DEADLINE_MILLIS,
    MAX_SETTINGS_DOCUMENT_BYTES, MIN_REDB_CACHE_SIZE_BYTES, MIN_REDB_CALL_DEADLINE_MILLIS,
    RedbStorageSettingKey, RedbStorageSettingKeyAdmissionReturn, RedbStorageSettingsError,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: XA-01, XA-03@v2, ST-02, BRANCH-SETTING-KEY-SPELLING
/// Contract: declared intake, path, cache, and call-deadline bounds and defaults match specification, and name() maps every closed variant of RedbStorageSettingKey and DatabasePathRefusalReason to its distinct canonical spelling in ascending Ord order.
/// Arrange: ALL slices of RedbStorageSettingKey and DatabasePathRefusalReason plus all declared constants.
/// Act: project name() over both ALL slices, check Ord windows and BTreeSet round-trips, and inspect every constant.
/// Assert: spellings, strict Ord order, and every constant equal their declared values.
#[test]
fn closed_identifiers_and_declared_constants_match_specification() {
    // Arrange
    let all_keys = RedbStorageSettingKey::ALL;
    let all_reasons = DatabasePathRefusalReason::ALL;

    // Act
    let key_names: Vec<&'static str> = all_keys
        .into_iter()
        .map(RedbStorageSettingKey::name)
        .collect();
    let reason_names: Vec<&'static str> = all_reasons
        .into_iter()
        .map(DatabasePathRefusalReason::name)
        .collect();
    let keys_ordered: Vec<RedbStorageSettingKey> = all_keys
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let reasons_ordered: Vec<DatabasePathRefusalReason> = all_reasons
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_eq!(
        key_names,
        vec![
            "scoped_store_roots",
            "database_path",
            "cache_size_bytes",
            "call_deadline_millis",
        ]
    );
    assert_eq!(
        reason_names,
        vec![
            "empty",
            "exceeds_maximum_bytes",
            "contains_nul_or_control_char",
            "contains_parent_traversal",
            "ends_with_path_separator",
        ]
    );
    assert!(all_keys.windows(2).all(|w| w[0] < w[1]));
    assert!(all_reasons.windows(2).all(|w| w[0] < w[1]));
    assert_eq!(keys_ordered, all_keys);
    assert_eq!(reasons_ordered, all_reasons);
    assert_eq!(MAX_SETTINGS_DOCUMENT_BYTES, 16_384_usize);
    assert_eq!(MAX_DATABASE_PATH_BYTES, 4_096_usize);
    assert_eq!(MIN_REDB_CACHE_SIZE_BYTES, 1_048_576_u64);
    assert_eq!(DEFAULT_REDB_CACHE_SIZE_BYTES, 16_777_216_u64);
    assert_eq!(MAX_REDB_CACHE_SIZE_BYTES, 1_073_741_824_u64);
    assert_eq!(MIN_REDB_CALL_DEADLINE_MILLIS, 50_u64);
    assert_eq!(DEFAULT_REDB_CALL_DEADLINE_MILLIS, 5_000_u64);
    assert_eq!(MAX_REDB_CALL_DEADLINE_MILLIS, 60_000_u64);
} // closed_identifiers_and_declared_constants_match_specification

/// Covers: XA-01, ST-02, BRANCH-SETTING-KEY-ADMIT-KNOWN, BRANCH-SETTING-KEY-REFUSE-UNKNOWN
/// Contract: RedbStorageSettingKey::try_from_name and TryFrom<&str> admit every canonical spelling in ALL and fail closed on unrecognized spellings with UnknownSettingKey.
/// Arrange: all variants in RedbStorageSettingKey::ALL and a table of unrecognized spellings.
/// Act: invoke try_from_name and TryFrom::try_from on every known and unknown spelling.
/// Assert: known spellings return Ok(variant) and unknown spellings return Err(UnknownSettingKey { key }) with source() == None.
#[test]
fn setting_key_admits_known_and_refuses_unknown_spellings() {
    // Arrange
    let unknown_cases = [
        "",
        "SCOPED_STORE_ROOTS",
        "databasePath",
        " database_path",
        "database_path ",
        "journal_mode",
    ];

    // Act
    let known_results: Vec<(
        RedbStorageSettingKey,
        RedbStorageSettingKeyAdmissionReturn,
        RedbStorageSettingKeyAdmissionReturn,
    )> = RedbStorageSettingKey::ALL
        .into_iter()
        .map(|expected| {
            let spelling = expected.name();
            (
                expected,
                RedbStorageSettingKey::try_from_name(spelling),
                RedbStorageSettingKey::try_from(spelling),
            )
        })
        .collect();
    let unknown_results: Vec<(
        &str,
        RedbStorageSettingKeyAdmissionReturn,
        RedbStorageSettingKeyAdmissionReturn,
    )> = unknown_cases
        .into_iter()
        .map(|unknown| {
            (
                unknown,
                RedbStorageSettingKey::try_from_name(unknown),
                RedbStorageSettingKey::try_from(unknown),
            )
        })
        .collect();

    // Assert
    for (expected, by_method, by_trait) in known_results {
        assert_eq!(by_method, Ok(expected));
        assert_eq!(by_trait, Ok(expected));
    }

    for (unknown, by_method, by_trait) in unknown_results {
        let expected_err = RedbStorageSettingsError::UnknownSettingKey {
            key: unknown.to_owned(),
        };
        assert_eq!(by_method, Err(expected_err.clone()));
        assert_eq!(by_trait, Err(expected_err));
        if let Err(err) = by_method {
            assert!(err.source().is_none());
        }
    }
} // setting_key_admits_known_and_refuses_unknown_spellings

/// Covers: XA-01, XA-03@v2, ST-02, BRANCH-INVALID-SCOPED-STORE-ROOTS
/// Contract: RedbStorageSettingsError is Send + Sync + 'static, formats every variant non-emptily via Display, and returns Error::source() solely on StorageDeclaration.
/// Arrange: one instance of every RedbStorageSettingsError variant.
/// Act: verify Send + Sync + 'static, format via Display, and inspect Error::source().
/// Assert: every variant formats non-emptily, StorageDeclaration downcasts to StorageDeclarationError, and all 10 local variants return source() == None.
#[test]
fn settings_error_traits_display_and_source_invariants_hold() {
    // Arrange
    assert_send_sync_static::<RedbStorageSettingsError>();
    let decl_err = StorageDeclarationError::UnknownIdentifierName {
        domain: StorageDeclarationDomain::StoreRoot,
        unrecognized_name: "bad".to_owned(),
    };
    let wrapped = RedbStorageSettingsError::from(decl_err.clone());
    let local_variants = [
        RedbStorageSettingsError::DocumentExceedsMaximumBytes {
            actual_bytes: 20_000,
            max_bytes: MAX_SETTINGS_DOCUMENT_BYTES,
        },
        RedbStorageSettingsError::ExpectedJsonObject,
        RedbStorageSettingsError::UnknownSettingKey {
            key: "mystery".to_owned(),
        },
        RedbStorageSettingsError::MissingRequiredSetting {
            key: RedbStorageSettingKey::DatabasePath,
        },
        RedbStorageSettingsError::InvalidSettingType {
            key: RedbStorageSettingKey::CacheSizeBytes,
        },
        RedbStorageSettingsError::EmptyScopedStoreRoots,
        RedbStorageSettingsError::ScopedStoreRootsExceedMaximum {
            actual_count: 7,
            max_count: StorageRootIdentifier::ALL.len(),
        },
        RedbStorageSettingsError::DuplicateScopedStoreRoot {
            store_root: StorageRootIdentifier::Temporary,
        },
        RedbStorageSettingsError::InvalidDatabasePath {
            reason: DatabasePathRefusalReason::ContainsParentTraversal,
        },
        RedbStorageSettingsError::SettingOutOfBounds {
            key: RedbStorageSettingKey::CallDeadlineMillis,
            actual_value: 10,
            min_value: MIN_REDB_CALL_DEADLINE_MILLIS,
            max_value: MAX_REDB_CALL_DEADLINE_MILLIS,
        },
    ];

    // Act
    let wrapped_msg = wrapped.to_string();
    let recovered = wrapped
        .source()
        .and_then(|source| source.downcast_ref::<StorageDeclarationError>());

    // Assert
    assert!(!wrapped_msg.is_empty());
    assert_eq!(recovered, Some(&decl_err));
    for variant in local_variants {
        assert!(!variant.to_string().is_empty(), "{variant:?}");
        assert!(variant.source().is_none(), "{variant:?}: no source");
    }
} // settings_error_traits_display_and_source_invariants_hold
