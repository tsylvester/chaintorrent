//! Closed-set spelling, error trait, operational bound validation, and [`RedbIdempotencyStoreSettings`] constructor/accessor implementations for [`super`].

use std::collections::BTreeSet;
use std::fmt;

use idempotency_store_port::declaration::{
    IdempotencyNamespace, IdempotencyRecordTableKind, IdempotencyStoreDeclarationError,
    IdempotencyStoreIdentifier, IdempotencyStoreOperationKind, IdempotencyStorePlanParams,
    IdempotencyStorePlanParamsConstructorParams, LeaseDurationBounds, MAX_SCAN_BATCH_RECORDS,
    RetentionAndLeasePolicy, RetentionBounds,
};

use super::interface::{
    ExpectedJsonValueKind, JsonValueKind, MAX_CALL_DEADLINE_MILLIS, MAX_SETTINGS_OBJECT_KEYS,
    MIN_CALL_DEADLINE_MILLIS, MIN_SCAN_BATCH_RECORDS, RedbIdempotencyStoreSettings,
    RedbIdempotencyStoreSettingsConstructorParams, RedbIdempotencyStoreSettingsReturn,
    RedbSettingKey, RedbSettingKeyAdmissionReturn, RedbSettingsAdmissionError,
};

const _: () = assert!(MAX_SETTINGS_OBJECT_KEYS == RedbSettingKey::ALL.len());

impl RedbSettingKey {
    /// Complete closed set of `adapter-idempotency-store-redb` configuration keys in canonical declaration order.
    pub const ALL: [Self; 11] = [
        Self::Namespace,
        Self::AdmittedTables,
        Self::AdmittedOperations,
        Self::MinLeaseDurationMillis,
        Self::MaxLeaseDurationMillis,
        Self::MinRetentionDurationMillis,
        Self::MaxRetentionDurationMillis,
        Self::DefaultLeaseDurationMillis,
        Self::DefaultRetentionDurationMillis,
        Self::CallDeadlineMillis,
        Self::MaxScanBatchRecords,
    ];

    /// Total canonical lowercase snake-case boundary spelling for this configuration key.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Namespace => "namespace",
            Self::AdmittedTables => "admitted_tables",
            Self::AdmittedOperations => "admitted_operations",
            Self::MinLeaseDurationMillis => "min_lease_duration_millis",
            Self::MaxLeaseDurationMillis => "max_lease_duration_millis",
            Self::MinRetentionDurationMillis => "min_retention_duration_millis",
            Self::MaxRetentionDurationMillis => "max_retention_duration_millis",
            Self::DefaultLeaseDurationMillis => "default_lease_duration_millis",
            Self::DefaultRetentionDurationMillis => "default_retention_duration_millis",
            Self::CallDeadlineMillis => "call_deadline_millis",
            Self::MaxScanBatchRecords => "max_scan_batch_records",
        }
    }

    /// Admits a boundary key spelling into its closed [`RedbSettingKey`] variant or fails closed with [`RedbSettingsAdmissionError::UnknownSettingKey`].
    pub fn try_from_name(name: &str) -> RedbSettingKeyAdmissionReturn {
        for key in Self::ALL {
            if key.name() == name {
                return Ok(key);
            }
        }
        Err(RedbSettingsAdmissionError::UnknownSettingKey {
            unrecognized_key: name.to_owned(),
        })
    }
}

impl TryFrom<&str> for RedbSettingKey {
    type Error = RedbSettingsAdmissionError;

    fn try_from(value: &str) -> RedbSettingKeyAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl JsonValueKind {
    /// Complete closed set of JSON value kinds in canonical declaration order.
    pub const ALL: [Self; 6] = [
        Self::Null,
        Self::Boolean,
        Self::Number,
        Self::Text,
        Self::Array,
        Self::Object,
    ];

    /// Total canonical lowercase spelling for this JSON value kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Null => "null",
            Self::Boolean => "boolean",
            Self::Number => "number",
            Self::Text => "string",
            Self::Array => "array",
            Self::Object => "object",
        }
    }
}

impl ExpectedJsonValueKind {
    /// Complete closed set of expected JSON value shapes in canonical declaration order.
    pub const ALL: [Self; 3] = [Self::Text, Self::TextArray, Self::UnsignedInteger];

    /// Total canonical lowercase spelling for this expected JSON value shape.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Text => "string",
            Self::TextArray => "string_array",
            Self::UnsignedInteger => "unsigned_integer",
        }
    }
}

impl From<IdempotencyStoreDeclarationError> for RedbSettingsAdmissionError {
    fn from(source: IdempotencyStoreDeclarationError) -> Self {
        Self::Declaration(source)
    }
}

impl fmt::Display for RedbSettingsAdmissionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Declaration(source) => {
                write!(f, "redb idempotency store declaration refusal: {source}")
            }
            Self::DocumentNotObject { actual_kind } => write!(
                f,
                "redb idempotency store settings document must be a JSON object, got {}",
                actual_kind.name()
            ),
            Self::ObjectKeyCountExceedsMaximum {
                actual_keys,
                max_keys,
            } => write!(
                f,
                "redb idempotency store settings object has {actual_keys} keys, exceeding maximum {max_keys}"
            ),
            Self::UnknownSettingKey { unrecognized_key } => {
                write!(
                    f,
                    "unknown redb idempotency store setting key `{unrecognized_key}`"
                )
            }
            Self::MissingRequiredSetting { key } => write!(
                f,
                "missing required redb idempotency store setting `{}`",
                key.name()
            ),
            Self::InvalidFieldType {
                key,
                expected_kind,
                actual_kind,
            } => write!(
                f,
                "invalid JSON value type for redb idempotency store setting `{}`: expected {}, got {}",
                key.name(),
                expected_kind.name(),
                actual_kind.name()
            ),
            Self::ArrayLengthExceedsMaximum {
                key,
                actual_entries,
                max_entries,
            } => write!(
                f,
                "redb idempotency store setting `{}` has {actual_entries} entries, exceeding maximum {max_entries}",
                key.name()
            ),
            Self::DuplicateTableEntry { table_kind } => write!(
                f,
                "duplicate admitted table `{}` in redb idempotency store settings",
                table_kind.name()
            ),
            Self::DuplicateOperationEntry { operation_kind } => write!(
                f,
                "duplicate admitted operation `{}` in redb idempotency store settings",
                operation_kind.name()
            ),
            Self::CallDeadlineOutOfBounds {
                min_millis,
                max_millis,
                actual_millis,
            } => write!(
                f,
                "redb idempotency store call_deadline_millis {actual_millis} is outside {min_millis}..={max_millis}"
            ),
            Self::ScanBatchOutOfBounds {
                min_records,
                max_records,
                actual_records,
            } => write!(
                f,
                "redb idempotency store max_scan_batch_records {actual_records} is outside {min_records}..={max_records}"
            ),
        }
    }
}

impl std::error::Error for RedbSettingsAdmissionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Declaration(source) => Some(source),
            Self::DocumentNotObject { .. }
            | Self::ObjectKeyCountExceedsMaximum { .. }
            | Self::UnknownSettingKey { .. }
            | Self::MissingRequiredSetting { .. }
            | Self::InvalidFieldType { .. }
            | Self::ArrayLengthExceedsMaximum { .. }
            | Self::DuplicateTableEntry { .. }
            | Self::DuplicateOperationEntry { .. }
            | Self::CallDeadlineOutOfBounds { .. }
            | Self::ScanBatchOutOfBounds { .. } => None,
        }
    }
}

fn validate_call_deadline_millis(
    call_deadline_millis: u64,
) -> Result<(), RedbSettingsAdmissionError> {
    if !(MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS).contains(&call_deadline_millis) {
        tracing::warn!(
            member_id = IdempotencyStoreIdentifier::Redb.name(),
            setting = RedbSettingKey::CallDeadlineMillis.name(),
            min_millis = MIN_CALL_DEADLINE_MILLIS,
            max_millis = MAX_CALL_DEADLINE_MILLIS,
            actual_millis = call_deadline_millis,
            "redb idempotency store operational call deadline bound reached"
        );
        return Err(RedbSettingsAdmissionError::CallDeadlineOutOfBounds {
            min_millis: MIN_CALL_DEADLINE_MILLIS,
            max_millis: MAX_CALL_DEADLINE_MILLIS,
            actual_millis: call_deadline_millis,
        });
    }
    Ok(())
}

fn validate_and_narrow_scan_batch_records(
    max_scan_batch_records: u64,
) -> Result<u16, RedbSettingsAdmissionError> {
    let min_u64 = u64::from(MIN_SCAN_BATCH_RECORDS);
    let max_u64 = u64::from(MAX_SCAN_BATCH_RECORDS);
    if !(min_u64..=max_u64).contains(&max_scan_batch_records) {
        tracing::warn!(
            member_id = IdempotencyStoreIdentifier::Redb.name(),
            setting = RedbSettingKey::MaxScanBatchRecords.name(),
            min_records = MIN_SCAN_BATCH_RECORDS,
            max_records = MAX_SCAN_BATCH_RECORDS,
            actual_records = max_scan_batch_records,
            "redb idempotency store scan batch record bound reached"
        );
        return Err(RedbSettingsAdmissionError::ScanBatchOutOfBounds {
            min_records: MIN_SCAN_BATCH_RECORDS,
            max_records: MAX_SCAN_BATCH_RECORDS,
            actual_records: max_scan_batch_records,
        });
    }
    u16::try_from(max_scan_batch_records).map_err(|_| {
        RedbSettingsAdmissionError::ScanBatchOutOfBounds {
            min_records: MIN_SCAN_BATCH_RECORDS,
            max_records: MAX_SCAN_BATCH_RECORDS,
            actual_records: max_scan_batch_records,
        }
    })
}

pub(super) struct SettingsConstructionInput {
    pub(super) namespace: IdempotencyNamespace,
    pub(super) admitted_tables: BTreeSet<IdempotencyRecordTableKind>,
    pub(super) admitted_operations: BTreeSet<IdempotencyStoreOperationKind>,
    pub(super) lease_duration_bounds: LeaseDurationBounds,
    pub(super) retention_bounds: RetentionBounds,
    pub(super) default_timing_policy: RetentionAndLeasePolicy,
    pub(super) call_deadline_millis: u64,
    pub(super) max_scan_batch_records: u64,
}

impl RedbIdempotencyStoreSettings {
    pub(super) fn try_new_inner(
        input: SettingsConstructionInput,
    ) -> RedbIdempotencyStoreSettingsReturn {
        let _validated_policy = input
            .default_timing_policy
            .validate_against_bounds(input.lease_duration_bounds, input.retention_bounds)?;
        validate_call_deadline_millis(input.call_deadline_millis)?;
        let max_scan_batch_records =
            validate_and_narrow_scan_batch_records(input.max_scan_batch_records)?;
        let plan_params =
            IdempotencyStorePlanParams::try_new(IdempotencyStorePlanParamsConstructorParams {
                namespace: input.namespace,
                timing_policy: input.default_timing_policy,
                admitted_tables: input.admitted_tables,
                admitted_operations: input.admitted_operations,
            })?;
        Ok(Self {
            plan_params,
            lease_duration_bounds: input.lease_duration_bounds,
            retention_bounds: input.retention_bounds,
            call_deadline_millis: input.call_deadline_millis,
            max_scan_batch_records,
        })
    }

    /// Validates and constructs [`RedbIdempotencyStoreSettings`] from narrowed [`RedbIdempotencyStoreSettingsConstructorParams`].
    pub fn try_new(
        params: RedbIdempotencyStoreSettingsConstructorParams,
    ) -> RedbIdempotencyStoreSettingsReturn {
        Self::try_new_inner(SettingsConstructionInput {
            namespace: params.namespace,
            admitted_tables: params.admitted_tables,
            admitted_operations: params.admitted_operations,
            lease_duration_bounds: params.lease_duration_bounds,
            retention_bounds: params.retention_bounds,
            default_timing_policy: params.default_timing_policy,
            call_deadline_millis: params.call_deadline_millis,
            max_scan_batch_records: u64::from(params.max_scan_batch_records),
        })
    }

    /// Always returns [`IdempotencyStoreIdentifier::Redb`].
    #[must_use]
    pub const fn member_identifier(&self) -> IdempotencyStoreIdentifier {
        IdempotencyStoreIdentifier::Redb
    }

    /// Returns the admitted least-authority [`IdempotencyStorePlanParams`].
    #[must_use]
    pub const fn plan_params(&self) -> &IdempotencyStorePlanParams {
        &self.plan_params
    }

    /// Returns the admitted inclusive [`LeaseDurationBounds`].
    #[must_use]
    pub const fn lease_duration_bounds(&self) -> LeaseDurationBounds {
        self.lease_duration_bounds
    }

    /// Returns the admitted inclusive [`RetentionBounds`].
    #[must_use]
    pub const fn retention_bounds(&self) -> RetentionBounds {
        self.retention_bounds
    }

    /// Returns the admitted operational call deadline in milliseconds.
    #[must_use]
    pub const fn call_deadline_millis(&self) -> u64 {
        self.call_deadline_millis
    }

    /// Returns the admitted bounded per-call scan ceiling in records.
    #[must_use]
    pub const fn max_scan_batch_records(&self) -> u16 {
        self.max_scan_batch_records
    }
}
