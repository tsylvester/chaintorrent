//! Unit tests proving closed-set identifiers, canonical ordering, and error traits for [`super`].

use std::collections::BTreeSet;
use std::error::Error;

use idempotency_store_port::declaration::{
    IdempotencyNamespaceOverrides, IdempotencyRecordTableKind, IdempotencyStoreDeclarationError,
    IdempotencyStoreOperationKind, LeaseDurationBoundsOverrides, MAX_SCAN_BATCH_RECORDS,
    MIN_LEASE_DURATION_MILLIS, MIN_RETENTION_DURATION_MILLIS, RetentionBoundsOverrides,
    build_idempotency_namespace, build_lease_duration_bounds, build_retention_bounds,
};

use super::interface::{
    DEFAULT_CALL_DEADLINE_MILLIS, DEFAULT_LEASE_DURATION_MILLIS, DEFAULT_MAX_LEASE_DURATION_MILLIS,
    DEFAULT_MAX_RETENTION_DURATION_MILLIS, DEFAULT_MIN_LEASE_DURATION_MILLIS,
    DEFAULT_MIN_RETENTION_DURATION_MILLIS, DEFAULT_RETENTION_DURATION_MILLIS,
    DEFAULT_SCAN_BATCH_RECORDS, ExpectedJsonValueKind, JsonValueKind,
    MAX_ADMITTED_OPERATIONS_ENTRIES, MAX_ADMITTED_TABLES_ENTRIES, MAX_CALL_DEADLINE_MILLIS,
    MAX_SETTINGS_OBJECT_KEYS, MIN_CALL_DEADLINE_MILLIS, MIN_SCAN_BATCH_RECORDS,
    RedbIdempotencyStoreSettings, RedbSettingKey, RedbSettingsAdmissionError,
};
use super::mock::{RedbIdempotencyStoreSettingsOverrides, build_redb_idempotency_store_settings};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: XA-03@v2, BRANCH-SETTING-KEY-SPELLING
/// Contract: declared operational bounds, defaults, and intake ceilings match their specified values, and name() exhaustively maps every variant of RedbSettingKey, JsonValueKind, and ExpectedJsonValueKind to its distinct canonical spelling.
/// Arrange: ALL slices of RedbSettingKey, JsonValueKind, and ExpectedJsonValueKind plus all declared bound and default constants.
/// Act: project name() over each ALL slice and inspect every declared constant.
/// Assert: every ALL slice maps to its exact distinct canonical snake-case spellings and every bound/default constant equals its declared value.
#[test]
fn closed_set_spellings_and_declared_constants_match_specification() {
    // Arrange
    let all_keys = RedbSettingKey::ALL;
    let all_json_kinds = JsonValueKind::ALL;
    let all_expected_kinds = ExpectedJsonValueKind::ALL;

    // Act
    let key_names: Vec<&'static str> = all_keys.into_iter().map(RedbSettingKey::name).collect();
    let json_kind_names: Vec<&'static str> = all_json_kinds
        .into_iter()
        .map(JsonValueKind::name)
        .collect();
    let expected_kind_names: Vec<&'static str> = all_expected_kinds
        .into_iter()
        .map(ExpectedJsonValueKind::name)
        .collect();

    // Assert
    assert_eq!(
        key_names,
        vec![
            "namespace",
            "admitted_tables",
            "admitted_operations",
            "min_lease_duration_millis",
            "max_lease_duration_millis",
            "min_retention_duration_millis",
            "max_retention_duration_millis",
            "default_lease_duration_millis",
            "default_retention_duration_millis",
            "call_deadline_millis",
            "max_scan_batch_records",
        ]
    );
    assert_eq!(
        json_kind_names,
        vec!["null", "boolean", "number", "string", "array", "object"]
    );
    assert_eq!(
        expected_kind_names,
        vec!["string", "string_array", "unsigned_integer"]
    );
    assert_eq!(MIN_CALL_DEADLINE_MILLIS, MIN_LEASE_DURATION_MILLIS);
    assert_eq!(MIN_CALL_DEADLINE_MILLIS, 100_u64);
    assert_eq!(MAX_CALL_DEADLINE_MILLIS, 60_000_u64);
    assert_eq!(DEFAULT_CALL_DEADLINE_MILLIS, 5_000_u64);
    assert_eq!(DEFAULT_MIN_LEASE_DURATION_MILLIS, MIN_LEASE_DURATION_MILLIS);
    assert_eq!(DEFAULT_MAX_LEASE_DURATION_MILLIS, 300_000_u64);
    assert_eq!(DEFAULT_LEASE_DURATION_MILLIS, 30_000_u64);
    assert_eq!(
        DEFAULT_MIN_RETENTION_DURATION_MILLIS,
        MIN_RETENTION_DURATION_MILLIS
    );
    assert_eq!(DEFAULT_MAX_RETENTION_DURATION_MILLIS, 604_800_000_u64);
    assert_eq!(DEFAULT_RETENTION_DURATION_MILLIS, 86_400_000_u64);
    assert_eq!(MIN_SCAN_BATCH_RECORDS, 1_u16);
    assert_eq!(DEFAULT_SCAN_BATCH_RECORDS, 128_u16);
    assert_eq!(MAX_SETTINGS_OBJECT_KEYS, all_keys.len());
    assert_eq!(MAX_SETTINGS_OBJECT_KEYS, 11_usize);
    assert_eq!(
        MAX_ADMITTED_TABLES_ENTRIES,
        IdempotencyRecordTableKind::ALL.len()
    );
    assert_eq!(MAX_ADMITTED_TABLES_ENTRIES, 2_usize);
    assert_eq!(
        MAX_ADMITTED_OPERATIONS_ENTRIES,
        IdempotencyStoreOperationKind::ALL.len()
    );
    assert_eq!(MAX_ADMITTED_OPERATIONS_ENTRIES, 8_usize);
} // closed_set_spellings_and_declared_constants_match_specification

/// Covers: XA-03@v2, BRANCH-SETTING-KEY-ADMIT-KNOWN-NAME
/// Contract: RedbSettingKey::try_from_name and TryFrom<&str> admit every canonical spelling in RedbSettingKey::ALL into its unique closed variant.
/// Arrange: every variant in RedbSettingKey::ALL paired with its canonical name() and an unrecognized counterfactual spelling.
/// Act: invoke try_from_name and TryFrom::try_from on each canonical spelling and on the counterfactual spelling.
/// Assert: both admission entrypoints return Ok(variant) for every canonical spelling and reject the counterfactual spelling.
#[test]
fn setting_key_admits_all_canonical_spellings_via_method_and_try_from() {
    // Arrange
    let counterfactual = "redb_file_path";

    for expected in RedbSettingKey::ALL {
        let spelling = expected.name();

        // Act
        let via_method = RedbSettingKey::try_from_name(spelling);
        let via_trait = RedbSettingKey::try_from(spelling);
        let rejected = RedbSettingKey::try_from_name(counterfactual);

        // Assert
        assert_eq!(via_method, Ok(expected), "try_from_name({spelling})");
        assert_eq!(via_trait, Ok(expected), "TryFrom({spelling})");
        assert_ne!(rejected, Ok(expected), "counterfactual must not alias");
    }
} // setting_key_admits_all_canonical_spellings_via_method_and_try_from

/// Covers: XA-03@v2, BRANCH-SETTING-KEY-REFUSE-UNKNOWN-NAME
/// Contract: RedbSettingKey::try_from_name and TryFrom<&str> refuse empty, non-canonical case, whitespace-padded, and unrecognized spellings with UnknownSettingKey.
/// Arrange: table of unrecognized boundary key spellings.
/// Act: call try_from_name and TryFrom::try_from for each unrecognized spelling.
/// Assert: both return Err(RedbSettingsAdmissionError::UnknownSettingKey { unrecognized_key }) with source() == None.
#[test]
fn setting_key_refuses_unknown_spellings_closed() {
    // Arrange
    let cases = [
        ("BRANCH-SETTING-KEY-REFUSE-UNKNOWN-NAME:empty", ""),
        (
            "BRANCH-SETTING-KEY-REFUSE-UNKNOWN-NAME:uppercase",
            "NAMESPACE",
        ),
        (
            "BRANCH-SETTING-KEY-REFUSE-UNKNOWN-NAME:camel-case",
            "callDeadlineMillis",
        ),
        (
            "BRANCH-SETTING-KEY-REFUSE-UNKNOWN-NAME:leading-space",
            " namespace",
        ),
        (
            "BRANCH-SETTING-KEY-REFUSE-UNKNOWN-NAME:trailing-space",
            "admitted_tables ",
        ),
        (
            "BRANCH-SETTING-KEY-REFUSE-UNKNOWN-NAME:unrecognized",
            "storage_path",
        ),
    ];

    for (case_name, spelling) in cases {
        // Act
        let via_method = RedbSettingKey::try_from_name(spelling);
        let via_trait = RedbSettingKey::try_from(spelling);

        // Assert
        let expected = RedbSettingsAdmissionError::UnknownSettingKey {
            unrecognized_key: spelling.to_owned(),
        };
        assert_eq!(via_method, Err(expected.clone()), "{case_name}");
        assert_eq!(via_trait, Err(expected), "{case_name}");
        if let Err(err) = via_method {
            assert!(err.source().is_none(), "{case_name}: no wrapped source");
        }
    }
} // setting_key_refuses_unknown_spellings_closed

/// Covers: XA-03@v2, BRANCH-CLOSED-SET-ORDER
/// Contract: derived Ord strictly orders RedbSettingKey::ALL, JsonValueKind::ALL, ExpectedJsonValueKind::ALL, and every single-field variation of RedbIdempotencyStoreSettings in declared order.
/// Arrange: all three ALL slices plus pairs of RedbIdempotencyStoreSettings differing in each declared field one at a time.
/// Act: check adjacent Ord windows, BTreeSet round-trips, and single-field comparisons.
/// Assert: every ALL slice is strictly ascending and every single-field pair compares strictly lesser < greater.
#[test]
fn closed_set_enums_and_settings_record_satisfy_canonical_ord_and_btreeset_order() {
    // Arrange
    let base = build_redb_idempotency_store_settings(Default::default());
    let higher_plan_params =
        build_redb_idempotency_store_settings(RedbIdempotencyStoreSettingsOverrides {
            namespace: Some(build_idempotency_namespace(IdempotencyNamespaceOverrides {
                namespace: Some("zz.higher.holder".to_owned()),
            })),
            ..Default::default()
        });
    let higher_lease_bounds =
        build_redb_idempotency_store_settings(RedbIdempotencyStoreSettingsOverrides {
            lease_duration_bounds: Some(build_lease_duration_bounds(
                LeaseDurationBoundsOverrides {
                    min_millis: Some(200),
                    max_millis: Some(DEFAULT_MAX_LEASE_DURATION_MILLIS),
                },
            )),
            ..Default::default()
        });
    let higher_retention_bounds =
        build_redb_idempotency_store_settings(RedbIdempotencyStoreSettingsOverrides {
            retention_bounds: Some(build_retention_bounds(RetentionBoundsOverrides {
                min_millis: Some(2_000),
                max_millis: Some(DEFAULT_MAX_RETENTION_DURATION_MILLIS),
            })),
            ..Default::default()
        });
    let higher_deadline =
        build_redb_idempotency_store_settings(RedbIdempotencyStoreSettingsOverrides {
            call_deadline_millis: Some(5_001),
            ..Default::default()
        });
    let higher_scan_batch =
        build_redb_idempotency_store_settings(RedbIdempotencyStoreSettingsOverrides {
            max_scan_batch_records: Some(129),
            ..Default::default()
        });

    // Act
    let keys_ordered: Vec<RedbSettingKey> = RedbSettingKey::ALL
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let json_kinds_ordered: Vec<JsonValueKind> = JsonValueKind::ALL
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let expected_kinds_ordered: Vec<ExpectedJsonValueKind> = ExpectedJsonValueKind::ALL
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let settings_set: BTreeSet<RedbIdempotencyStoreSettings> = BTreeSet::from([
        higher_plan_params.clone(),
        higher_lease_bounds.clone(),
        higher_retention_bounds.clone(),
        higher_deadline.clone(),
        higher_scan_batch.clone(),
        base.clone(),
    ]);
    let settings_ordered: Vec<RedbIdempotencyStoreSettings> = settings_set.into_iter().collect();

    // Assert
    assert!(RedbSettingKey::ALL.windows(2).all(|w| w[0] < w[1]));
    assert!(JsonValueKind::ALL.windows(2).all(|w| w[0] < w[1]));
    assert!(ExpectedJsonValueKind::ALL.windows(2).all(|w| w[0] < w[1]));
    assert_eq!(keys_ordered, RedbSettingKey::ALL);
    assert_eq!(json_kinds_ordered, JsonValueKind::ALL);
    assert_eq!(expected_kinds_ordered, ExpectedJsonValueKind::ALL);
    assert_eq!(
        settings_ordered,
        vec![
            base,
            higher_scan_batch,
            higher_deadline,
            higher_retention_bounds,
            higher_lease_bounds,
            higher_plan_params,
        ]
    );
} // closed_set_enums_and_settings_record_satisfy_canonical_ord_and_btreeset_order

/// Covers: XA-03@v2, BRANCH-ADMIT-DECLARATION-VALIDATION-REFUSED
/// Contract: RedbSettingsAdmissionError is Send + Sync + 'static, formats every variant non-emptily via Display, and returns Error::source() solely on Declaration(source).
/// Arrange: one instance of every variant of RedbSettingsAdmissionError.
/// Act: assert Send + Sync + 'static, format each variant via Display, and inspect Error::source().
/// Assert: every Display message is non-empty, Declaration downcasts to IdempotencyStoreDeclarationError, and all 10 local variants return source() == None.
#[test]
fn settings_admission_error_traits_display_and_source_invariants_hold() {
    // Arrange
    assert_send_sync_static::<RedbSettingsAdmissionError>();
    let decl_err = IdempotencyStoreDeclarationError::EmptyAdmittedSet;
    let wrapped = RedbSettingsAdmissionError::from(decl_err.clone());
    let local_variants = [
        RedbSettingsAdmissionError::DocumentNotObject {
            actual_kind: JsonValueKind::Array,
        },
        RedbSettingsAdmissionError::ObjectKeyCountExceedsMaximum {
            actual_keys: 12,
            max_keys: MAX_SETTINGS_OBJECT_KEYS,
        },
        RedbSettingsAdmissionError::UnknownSettingKey {
            unrecognized_key: "mystery_key".to_owned(),
        },
        RedbSettingsAdmissionError::MissingRequiredSetting {
            key: RedbSettingKey::Namespace,
        },
        RedbSettingsAdmissionError::InvalidFieldType {
            key: RedbSettingKey::CallDeadlineMillis,
            expected_kind: ExpectedJsonValueKind::UnsignedInteger,
            actual_kind: JsonValueKind::Text,
        },
        RedbSettingsAdmissionError::ArrayLengthExceedsMaximum {
            key: RedbSettingKey::AdmittedTables,
            actual_entries: 3,
            max_entries: MAX_ADMITTED_TABLES_ENTRIES,
        },
        RedbSettingsAdmissionError::DuplicateTableEntry {
            table_kind: IdempotencyRecordTableKind::SagaRuns,
        },
        RedbSettingsAdmissionError::DuplicateOperationEntry {
            operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
        },
        RedbSettingsAdmissionError::CallDeadlineOutOfBounds {
            min_millis: MIN_CALL_DEADLINE_MILLIS,
            max_millis: MAX_CALL_DEADLINE_MILLIS,
            actual_millis: 50,
        },
        RedbSettingsAdmissionError::ScanBatchOutOfBounds {
            min_records: MIN_SCAN_BATCH_RECORDS,
            max_records: MAX_SCAN_BATCH_RECORDS,
            actual_records: 0,
        },
    ];

    // Act
    let wrapped_text = wrapped.to_string();
    let wrapped_source = wrapped
        .source()
        .and_then(|source| source.downcast_ref::<IdempotencyStoreDeclarationError>());

    // Assert
    assert!(!wrapped_text.is_empty());
    assert_eq!(wrapped_source, Some(&decl_err));
    for variant in local_variants {
        assert!(!variant.to_string().is_empty(), "{variant:?}");
        assert!(variant.source().is_none(), "{variant:?}: no source");
    }
} // settings_admission_error_traits_display_and_source_invariants_hold
