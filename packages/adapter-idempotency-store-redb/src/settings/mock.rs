//! Reusable `test-support` builders, untrusted JSON invalidator, and production-typed function mock for [`super`].

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use idempotency_store_port::declaration::{
    IdempotencyNamespace, IdempotencyRecordTableKind, IdempotencyStoreOperationKind,
    LeaseDurationBounds, LeaseDurationBoundsOverrides, RetentionAndLeasePolicy,
    RetentionAndLeasePolicyOverrides, RetentionBounds, RetentionBoundsOverrides,
    build_idempotency_namespace, build_lease_duration_bounds, build_retention_and_lease_policy,
    build_retention_bounds,
};

use super::interface::{
    AdmitRedbIdempotencyStoreSettingsDeps, AdmitRedbIdempotencyStoreSettingsParams,
    AdmitRedbIdempotencyStoreSettingsReturn, DEFAULT_CALL_DEADLINE_MILLIS,
    DEFAULT_LEASE_DURATION_MILLIS, DEFAULT_MAX_LEASE_DURATION_MILLIS,
    DEFAULT_MAX_RETENTION_DURATION_MILLIS, DEFAULT_MIN_LEASE_DURATION_MILLIS,
    DEFAULT_MIN_RETENTION_DURATION_MILLIS, DEFAULT_RETENTION_DURATION_MILLIS,
    DEFAULT_SCAN_BATCH_RECORDS, RedbIdempotencyStoreSettings,
    RedbIdempotencyStoreSettingsConstructorParams, RedbSettingKey,
};

pub(super) fn default_admitted_tables() -> BTreeSet<IdempotencyRecordTableKind> {
    BTreeSet::from([IdempotencyRecordTableKind::StageLeasesAndOutcomes])
}

pub(super) fn default_admitted_operations() -> BTreeSet<IdempotencyStoreOperationKind> {
    BTreeSet::from([
        IdempotencyStoreOperationKind::AcquireStageLease,
        IdempotencyStoreOperationKind::ResumeStageByKey,
        IdempotencyStoreOperationKind::RenewStageLease,
        IdempotencyStoreOperationKind::SettleStageOutcome,
    ])
}

/// Optional field overrides for [`build_admit_redb_idempotency_store_settings_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdmitRedbIdempotencyStoreSettingsDepsOverrides {}

/// Builds a valid fieldless [`AdmitRedbIdempotencyStoreSettingsDeps`] instance.
#[must_use]
pub const fn build_admit_redb_idempotency_store_settings_deps(
    overrides: AdmitRedbIdempotencyStoreSettingsDepsOverrides,
) -> AdmitRedbIdempotencyStoreSettingsDeps {
    let AdmitRedbIdempotencyStoreSettingsDepsOverrides {} = overrides;
    AdmitRedbIdempotencyStoreSettingsDeps {}
}

/// Optional field overrides for [`build_admit_redb_idempotency_store_settings_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdmitRedbIdempotencyStoreSettingsParamsOverrides {}

/// Builds a valid fieldless [`AdmitRedbIdempotencyStoreSettingsParams`] instance.
#[must_use]
pub const fn build_admit_redb_idempotency_store_settings_params(
    overrides: AdmitRedbIdempotencyStoreSettingsParamsOverrides,
) -> AdmitRedbIdempotencyStoreSettingsParams {
    let AdmitRedbIdempotencyStoreSettingsParamsOverrides {} = overrides;
    AdmitRedbIdempotencyStoreSettingsParams {}
}

/// Optional field overrides for [`build_redb_idempotency_store_settings_constructor_params`] and [`build_redb_idempotency_store_settings`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RedbIdempotencyStoreSettingsConstructorParamsOverrides {
    /// Optional replacement holder-scoped [`IdempotencyNamespace`].
    pub namespace: Option<IdempotencyNamespace>,
    /// Optional replacement admitted [`IdempotencyRecordTableKind`] set.
    pub admitted_tables: Option<BTreeSet<IdempotencyRecordTableKind>>,
    /// Optional replacement admitted [`IdempotencyStoreOperationKind`] set.
    pub admitted_operations: Option<BTreeSet<IdempotencyStoreOperationKind>>,
    /// Optional replacement [`LeaseDurationBounds`].
    pub lease_duration_bounds: Option<LeaseDurationBounds>,
    /// Optional replacement [`RetentionBounds`].
    pub retention_bounds: Option<RetentionBounds>,
    /// Optional replacement default [`RetentionAndLeasePolicy`].
    pub default_timing_policy: Option<RetentionAndLeasePolicy>,
    /// Optional replacement operational call deadline in milliseconds.
    pub call_deadline_millis: Option<u64>,
    /// Optional replacement bounded scan batch record ceiling.
    pub max_scan_batch_records: Option<u16>,
}

/// Alias for [`RedbIdempotencyStoreSettingsConstructorParamsOverrides`].
pub type RedbIdempotencyStoreSettingsOverrides =
    RedbIdempotencyStoreSettingsConstructorParamsOverrides;

/// Builds valid [`RedbIdempotencyStoreSettingsConstructorParams`] defaulting to shipped operational defaults and stage-table authority.
#[must_use]
pub fn build_redb_idempotency_store_settings_constructor_params(
    overrides: RedbIdempotencyStoreSettingsConstructorParamsOverrides,
) -> RedbIdempotencyStoreSettingsConstructorParams {
    let lease_duration_bounds = overrides.lease_duration_bounds.unwrap_or_else(|| {
        build_lease_duration_bounds(LeaseDurationBoundsOverrides {
            min_millis: Some(DEFAULT_MIN_LEASE_DURATION_MILLIS),
            max_millis: Some(DEFAULT_MAX_LEASE_DURATION_MILLIS),
        })
    });
    let retention_bounds = overrides.retention_bounds.unwrap_or_else(|| {
        build_retention_bounds(RetentionBoundsOverrides {
            min_millis: Some(DEFAULT_MIN_RETENTION_DURATION_MILLIS),
            max_millis: Some(DEFAULT_MAX_RETENTION_DURATION_MILLIS),
        })
    });
    let default_timing_policy = overrides.default_timing_policy.unwrap_or_else(|| {
        build_retention_and_lease_policy(RetentionAndLeasePolicyOverrides {
            lease_duration_millis: Some(DEFAULT_LEASE_DURATION_MILLIS),
            retention_duration_millis: Some(DEFAULT_RETENTION_DURATION_MILLIS),
        })
    });
    RedbIdempotencyStoreSettingsConstructorParams {
        namespace: overrides
            .namespace
            .unwrap_or_else(|| build_idempotency_namespace(Default::default())),
        admitted_tables: overrides
            .admitted_tables
            .unwrap_or_else(default_admitted_tables),
        admitted_operations: overrides
            .admitted_operations
            .unwrap_or_else(default_admitted_operations),
        lease_duration_bounds,
        retention_bounds,
        default_timing_policy,
        call_deadline_millis: overrides
            .call_deadline_millis
            .unwrap_or(DEFAULT_CALL_DEADLINE_MILLIS),
        max_scan_batch_records: overrides
            .max_scan_batch_records
            .unwrap_or(DEFAULT_SCAN_BATCH_RECORDS),
    }
}

/// Builds a validated [`RedbIdempotencyStoreSettings`] via [`RedbIdempotencyStoreSettings::try_new`].
#[must_use]
pub fn build_redb_idempotency_store_settings(
    overrides: RedbIdempotencyStoreSettingsOverrides,
) -> RedbIdempotencyStoreSettings {
    RedbIdempotencyStoreSettings::try_new(build_redb_idempotency_store_settings_constructor_params(
        overrides,
    ))
    .expect("built RedbIdempotencyStoreSettingsConstructorParams satisfy all settings invariants")
}

/// Optional field overrides for [`build_redb_settings_json_document`].
///
/// For optional numeric keys, outer `None` emits the shipped default, `Some(None)` omits the key from the JSON object, and `Some(Some(value))` emits `value`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RedbSettingsJsonDocumentOverrides {
    /// Optional replacement holder-scoped [`IdempotencyNamespace`].
    pub namespace: Option<IdempotencyNamespace>,
    /// Optional replacement admitted [`IdempotencyRecordTableKind`] set.
    pub admitted_tables: Option<BTreeSet<IdempotencyRecordTableKind>>,
    /// Optional replacement admitted [`IdempotencyStoreOperationKind`] set.
    pub admitted_operations: Option<BTreeSet<IdempotencyStoreOperationKind>>,
    /// Optional override for `"min_lease_duration_millis"`.
    pub min_lease_duration_millis: Option<Option<u64>>,
    /// Optional override for `"max_lease_duration_millis"`.
    pub max_lease_duration_millis: Option<Option<u64>>,
    /// Optional override for `"min_retention_duration_millis"`.
    pub min_retention_duration_millis: Option<Option<u64>>,
    /// Optional override for `"max_retention_duration_millis"`.
    pub max_retention_duration_millis: Option<Option<u64>>,
    /// Optional override for `"default_lease_duration_millis"`.
    pub default_lease_duration_millis: Option<Option<u64>>,
    /// Optional override for `"default_retention_duration_millis"`.
    pub default_retention_duration_millis: Option<Option<u64>>,
    /// Optional override for `"call_deadline_millis"`.
    pub call_deadline_millis: Option<Option<u64>>,
    /// Optional override for `"max_scan_batch_records"`.
    pub max_scan_batch_records: Option<Option<u16>>,
}

/// Builds a valid untrusted [`serde_json::Value`] settings document matching `adapter-idempotency-store-redb` configuration syntax.
#[must_use]
pub fn build_redb_settings_json_document(
    overrides: RedbSettingsJsonDocumentOverrides,
) -> serde_json::Value {
    let namespace = overrides
        .namespace
        .unwrap_or_else(|| build_idempotency_namespace(Default::default()));
    let admitted_tables = overrides
        .admitted_tables
        .unwrap_or_else(default_admitted_tables);
    let admitted_operations = overrides
        .admitted_operations
        .unwrap_or_else(default_admitted_operations);

    let mut map = serde_json::Map::new();
    map.insert(
        RedbSettingKey::Namespace.name().to_owned(),
        serde_json::Value::String(namespace.as_str().to_owned()),
    );
    map.insert(
        RedbSettingKey::AdmittedTables.name().to_owned(),
        serde_json::Value::Array(
            admitted_tables
                .into_iter()
                .map(|table| serde_json::Value::String(table.name().to_owned()))
                .collect(),
        ),
    );
    map.insert(
        RedbSettingKey::AdmittedOperations.name().to_owned(),
        serde_json::Value::Array(
            admitted_operations
                .into_iter()
                .map(|operation| serde_json::Value::String(operation.name().to_owned()))
                .collect(),
        ),
    );

    let optional_u64_fields = [
        (
            RedbSettingKey::MinLeaseDurationMillis,
            overrides
                .min_lease_duration_millis
                .unwrap_or(Some(DEFAULT_MIN_LEASE_DURATION_MILLIS)),
        ),
        (
            RedbSettingKey::MaxLeaseDurationMillis,
            overrides
                .max_lease_duration_millis
                .unwrap_or(Some(DEFAULT_MAX_LEASE_DURATION_MILLIS)),
        ),
        (
            RedbSettingKey::MinRetentionDurationMillis,
            overrides
                .min_retention_duration_millis
                .unwrap_or(Some(DEFAULT_MIN_RETENTION_DURATION_MILLIS)),
        ),
        (
            RedbSettingKey::MaxRetentionDurationMillis,
            overrides
                .max_retention_duration_millis
                .unwrap_or(Some(DEFAULT_MAX_RETENTION_DURATION_MILLIS)),
        ),
        (
            RedbSettingKey::DefaultLeaseDurationMillis,
            overrides
                .default_lease_duration_millis
                .unwrap_or(Some(DEFAULT_LEASE_DURATION_MILLIS)),
        ),
        (
            RedbSettingKey::DefaultRetentionDurationMillis,
            overrides
                .default_retention_duration_millis
                .unwrap_or(Some(DEFAULT_RETENTION_DURATION_MILLIS)),
        ),
        (
            RedbSettingKey::CallDeadlineMillis,
            overrides
                .call_deadline_millis
                .unwrap_or(Some(DEFAULT_CALL_DEADLINE_MILLIS)),
        ),
        (
            RedbSettingKey::MaxScanBatchRecords,
            overrides
                .max_scan_batch_records
                .unwrap_or(Some(DEFAULT_SCAN_BATCH_RECORDS))
                .map(u64::from),
        ),
    ];

    for (key, maybe_value) in optional_u64_fields {
        if let Some(value) = maybe_value {
            map.insert(
                key.name().to_owned(),
                serde_json::Value::Number(value.into()),
            );
        }
    }

    serde_json::Value::Object(map)
}

/// Targeted untrusted-JSON corruptions for [`invalidate_redb_settings_json_document`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RedbSettingsJsonDocumentCorruptions {
    /// Optional replacement root JSON value (for non-object document corruption).
    pub replacement_document: Option<serde_json::Value>,
    /// Optional set of key spellings to remove from the built JSON object.
    pub remove_keys: BTreeSet<String>,
    /// Optional replacement raw JSON values keyed by JSON property name.
    pub field_overrides: BTreeMap<String, serde_json::Value>,
    /// Optional additional raw key-value entries inserted into the JSON object.
    pub extra_entries: BTreeMap<String, serde_json::Value>,
}

/// Produces a corrupt untrusted [`serde_json::Value`] settings document from [`build_redb_settings_json_document`], defaulting to inserting an unrecognized key when no corruption is specified.
#[must_use]
pub fn invalidate_redb_settings_json_document(
    corruptions: RedbSettingsJsonDocumentCorruptions,
) -> serde_json::Value {
    if let Some(replacement) = corruptions.replacement_document {
        return replacement;
    }

    let mut document = build_redb_settings_json_document(Default::default());
    let fields = document
        .as_object_mut()
        .expect("build_redb_settings_json_document returns a JSON object");

    let mut mutated = false;
    for key in corruptions.remove_keys {
        fields.remove(&key);
        mutated = true;
    }
    for (key, value) in corruptions.field_overrides {
        fields.insert(key, value);
        mutated = true;
    }
    for (key, value) in corruptions.extra_entries {
        fields.insert(key, value);
        mutated = true;
    }
    if !mutated {
        fields.insert(
            "unexpected_setting".to_owned(),
            serde_json::Value::Bool(true),
        );
    }

    document
}

/// Production-typed function mock implementing [`super::AdmitRedbIdempotencyStoreSettingsFn`] and returning built default [`RedbIdempotencyStoreSettings`].
pub fn mock_admit_redb_idempotency_store_settings(
    _deps: &AdmitRedbIdempotencyStoreSettingsDeps,
    _params: AdmitRedbIdempotencyStoreSettingsParams,
    _payload: serde_json::Value,
) -> AdmitRedbIdempotencyStoreSettingsReturn {
    Ok(build_redb_idempotency_store_settings(Default::default()))
}
