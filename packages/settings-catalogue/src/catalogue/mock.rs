//! Reusable `test-support` `*Overrides` structs, `build_*` builders, stateful `InMemoryStoragePort` +
//! `ClockPortSubstitute`/`read_clock` wiring, and standalone function mock re-exports for [`super`].

#![allow(clippy::expect_used)]

use std::num::NonZeroU64;

use protocol_products::deployment_identity::{
    PrincipalId, PrincipalIdConstructorParamsOverrides, build_principal_id,
};
use storage_port::declaration::StorageSchemaVersion;

use crate::admission::SettingValue;
use crate::declaration::{
    ConsentItemIdentifier, ConsentTraceOperationKind, SettingIdentifier, SettingScopeIdentifier,
    SettingsSurfaceIdentifier,
};
use crate::document_codec::{
    SettingsDocumentTimestamp, SettingsDocumentTimestampConstructorParamsOverrides,
    build_settings_document_timestamp,
};

use super::interface::{
    ConsentDisclosureFlags, ConsentTraceEventId, ConsentTraceEventIdConstructorParams,
    ConsentTraceInput, ConsentTraceInputConstructorParams, ConsentTraceRecord, SettingsBackupId,
    SettingsBackupIdConstructorParams, SettingsStorageRecordVersion,
    ValidatedConsentTraceEventIdParams, ValidatedSettingsBackupIdParams,
};

pub use super::mock_deps::{
    SettingsCatalogueDepsOverrides, SettingsCatalogueParamsOverrides,
    build_settings_catalogue_deps, build_settings_catalogue_params,
    mock_execute_settings_catalogue,
};
pub use super::mock_receipts::{
    ConsentTraceBatchReceiptOverrides, ConsentTraceQueryViewOverrides,
    InitializeOrReinstallReceiptOverrides, SettingMutationReceiptOverrides,
    SettingsSnapshotApplyReceiptOverrides, StoreRootMigrationPlanDescriptorOverrides,
    build_consent_trace_batch_receipt, build_consent_trace_query_view,
    build_initialize_or_reinstall_receipt, build_setting_mutation_receipt,
    build_settings_snapshot_apply_receipt, build_store_root_migration_plan_descriptor,
};
pub use super::mock_requests::{
    ExportSettingsRequestOverrides, ImportSettingsRequestOverrides,
    InitializeOrReinstallRequestOverrides, PrepareStoreRootMigrationPlanRequestOverrides,
    QuerySchemaRequestOverrides, ReadConsentTraceRequestOverrides,
    ReadEffectiveSettingsRequestOverrides, RecordConsentTraceRequestOverrides,
    ResetSettingRequestOverrides, RestoreBackupRequestOverrides, UpdateSettingRequestOverrides,
    build_export_settings_request, build_import_settings_request,
    build_initialize_or_reinstall_request, build_prepare_store_root_migration_plan_request,
    build_query_schema_request, build_read_consent_trace_request,
    build_read_effective_settings_request, build_record_consent_trace_request,
    build_reset_setting_request, build_restore_backup_request, build_update_setting_request,
};
pub use super::mock_views::{
    EffectiveSettingsViewOverrides, SettingsDiagnosticSummaryOverrides,
    SettingsSchemaItemViewOverrides, SettingsSchemaViewOverrides, StoredSettingRecordOverrides,
    build_effective_settings_view, build_settings_diagnostic_summary,
    build_settings_schema_item_view, build_settings_schema_view, build_stored_setting_record,
};

pub(super) const DEFAULT_CATALOGUE_UNIX_MILLIS: u64 = 1_700_000_000_000;
const DEFAULT_BACKUP_ID_U64: u64 = 1;
const DEFAULT_CONSENT_SEQUENCE_U64: u64 = 1;

/// Optional field overrides for [`build_settings_backup_id_constructor_params`] and [`build_settings_backup_id`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SettingsBackupIdConstructorParamsOverrides {
    /// Optional replacement backup identifier (`>= 1`).
    pub id: Option<u64>,
}

/// Builds valid [`SettingsBackupIdConstructorParams`] defaulting to `1`.
#[must_use]
pub fn build_settings_backup_id_constructor_params(
    overrides: SettingsBackupIdConstructorParamsOverrides,
) -> SettingsBackupIdConstructorParams {
    SettingsBackupIdConstructorParams {
        id: overrides.id.unwrap_or(DEFAULT_BACKUP_ID_U64),
    }
}

/// Optional field overrides for [`build_validated_settings_backup_id_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedSettingsBackupIdParamsOverrides {
    /// Optional replacement non-zero backup identifier.
    pub id: Option<NonZeroU64>,
}

/// Builds valid [`ValidatedSettingsBackupIdParams`] defaulting to `NonZeroU64(1)`.
#[must_use]
pub fn build_validated_settings_backup_id_params(
    overrides: ValidatedSettingsBackupIdParamsOverrides,
) -> ValidatedSettingsBackupIdParams {
    ValidatedSettingsBackupIdParams {
        id: overrides.id.unwrap_or_else(|| {
            NonZeroU64::new(DEFAULT_BACKUP_ID_U64).expect("DEFAULT_BACKUP_ID_U64 is non-zero")
        }),
    }
}

/// Builds a validated [`SettingsBackupId`] via [`SettingsBackupId::try_new`].
#[must_use]
pub fn build_settings_backup_id(
    overrides: SettingsBackupIdConstructorParamsOverrides,
) -> SettingsBackupId {
    SettingsBackupId::try_new(build_settings_backup_id_constructor_params(overrides))
        .expect("built SettingsBackupIdConstructorParams satisfy non-zero constraint")
}

/// Optional field overrides for [`build_consent_trace_event_id_constructor_params`] and [`build_consent_trace_event_id`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConsentTraceEventIdConstructorParamsOverrides {
    /// Optional replacement timestamp.
    pub recorded_at_unix_millis: Option<SettingsDocumentTimestamp>,
    /// Optional replacement sequence (`>= 1`).
    pub sequence: Option<u64>,
}

/// Builds valid [`ConsentTraceEventIdConstructorParams`].
#[must_use]
pub fn build_consent_trace_event_id_constructor_params(
    overrides: ConsentTraceEventIdConstructorParamsOverrides,
) -> ConsentTraceEventIdConstructorParams {
    ConsentTraceEventIdConstructorParams {
        recorded_at_unix_millis: overrides.recorded_at_unix_millis.unwrap_or_else(|| {
            build_settings_document_timestamp(
                SettingsDocumentTimestampConstructorParamsOverrides::default(),
            )
        }),
        sequence: overrides.sequence.unwrap_or(DEFAULT_CONSENT_SEQUENCE_U64),
    }
}

/// Optional field overrides for [`build_validated_consent_trace_event_id_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedConsentTraceEventIdParamsOverrides {
    /// Optional replacement timestamp.
    pub recorded_at_unix_millis: Option<SettingsDocumentTimestamp>,
    /// Optional replacement non-zero sequence.
    pub sequence: Option<NonZeroU64>,
}

/// Builds valid [`ValidatedConsentTraceEventIdParams`].
#[must_use]
pub fn build_validated_consent_trace_event_id_params(
    overrides: ValidatedConsentTraceEventIdParamsOverrides,
) -> ValidatedConsentTraceEventIdParams {
    ValidatedConsentTraceEventIdParams {
        recorded_at_unix_millis: overrides.recorded_at_unix_millis.unwrap_or_else(|| {
            build_settings_document_timestamp(
                SettingsDocumentTimestampConstructorParamsOverrides::default(),
            )
        }),
        sequence: overrides.sequence.unwrap_or_else(|| {
            NonZeroU64::new(DEFAULT_CONSENT_SEQUENCE_U64)
                .expect("DEFAULT_CONSENT_SEQUENCE_U64 is non-zero")
        }),
    }
}

/// Builds a validated [`ConsentTraceEventId`] via [`ConsentTraceEventId::try_new`].
#[must_use]
pub fn build_consent_trace_event_id(
    overrides: ConsentTraceEventIdConstructorParamsOverrides,
) -> ConsentTraceEventId {
    ConsentTraceEventId::try_new(build_consent_trace_event_id_constructor_params(overrides))
        .expect("built ConsentTraceEventIdConstructorParams satisfy non-zero sequence constraint")
}

/// Optional field overrides for [`build_consent_disclosure_flags`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConsentDisclosureFlagsOverrides {
    /// Optional replacement `shown` flag.
    pub shown: Option<bool>,
    /// Optional replacement `acted` flag.
    pub acted: Option<bool>,
}

/// Builds valid [`ConsentDisclosureFlags`] defaulting to `(shown: true, acted: true)`.
#[must_use]
pub fn build_consent_disclosure_flags(
    overrides: ConsentDisclosureFlagsOverrides,
) -> ConsentDisclosureFlags {
    ConsentDisclosureFlags {
        shown: overrides.shown.unwrap_or(true),
        acted: overrides.acted.unwrap_or(true),
    }
}

/// Optional field overrides for [`build_consent_trace_input_constructor_params`] and [`build_consent_trace_input`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConsentTraceInputConstructorParamsOverrides {
    /// Optional replacement operation kind.
    pub operation: Option<ConsentTraceOperationKind>,
    /// Optional replacement linked setting identifier.
    pub setting: Option<Option<SettingIdentifier>>,
    /// Optional replacement scope.
    pub scope: Option<SettingScopeIdentifier>,
    /// Optional replacement consent item identifier.
    pub consent_item: Option<ConsentItemIdentifier>,
    /// Optional replacement old setting value.
    pub old_value: Option<Option<SettingValue>>,
    /// Optional replacement new setting value.
    pub new_value: Option<Option<SettingValue>>,
    /// Optional replacement disclosure flags.
    pub flags: Option<ConsentDisclosureFlags>,
}

/// Builds valid [`ConsentTraceInputConstructorParams`] defaulting to `FirstRunClosureDoublingDisclosure`.
#[must_use]
pub fn build_consent_trace_input_constructor_params(
    overrides: ConsentTraceInputConstructorParamsOverrides,
) -> ConsentTraceInputConstructorParams {
    let consent_item = overrides
        .consent_item
        .unwrap_or(ConsentItemIdentifier::FirstRunClosureDoublingDisclosure);
    let setting = overrides
        .setting
        .unwrap_or_else(|| consent_item.linked_setting());
    let scope = overrides.scope.unwrap_or_else(|| {
        setting
            .map(|id| id.catalogue_entry().scope)
            .unwrap_or(SettingScopeIdentifier::Machine)
    });
    ConsentTraceInputConstructorParams {
        operation: overrides
            .operation
            .unwrap_or(ConsentTraceOperationKind::InstallConsent),
        setting,
        scope,
        consent_item,
        old_value: overrides.old_value.unwrap_or(None),
        new_value: overrides.new_value.unwrap_or(None),
        flags: overrides.flags.unwrap_or_else(|| {
            build_consent_disclosure_flags(ConsentDisclosureFlagsOverrides {
                shown: Some(true),
                acted: Some(consent_item != ConsentItemIdentifier::AccountLink),
            })
        }),
    }
}

/// Builds a validated [`ConsentTraceInput`] via [`ConsentTraceInput::try_new`].
#[must_use]
pub fn build_consent_trace_input(
    overrides: ConsentTraceInputConstructorParamsOverrides,
) -> ConsentTraceInput {
    ConsentTraceInput::try_new(build_consent_trace_input_constructor_params(overrides))
        .expect("built ConsentTraceInputConstructorParams satisfy consent coherence invariants")
}

/// Optional field overrides for [`build_consent_trace_record`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConsentTraceRecordOverrides {
    /// Optional replacement event identifier.
    pub event_id: Option<ConsentTraceEventId>,
    /// Optional replacement storage schema version.
    pub schema_version: Option<StorageSchemaVersion>,
    /// Optional replacement record payload version.
    pub record_version: Option<SettingsStorageRecordVersion>,
    /// Optional replacement control surface.
    pub surface: Option<SettingsSurfaceIdentifier>,
    /// Optional replacement acting principal.
    pub principal: Option<Option<PrincipalId>>,
    /// Optional replacement setting identifier.
    pub setting: Option<Option<SettingIdentifier>>,
    /// Optional replacement scope.
    pub scope: Option<SettingScopeIdentifier>,
    /// Optional replacement consent item identifier.
    pub consent_item: Option<Option<ConsentItemIdentifier>>,
    /// Optional replacement old value.
    pub old_value: Option<Option<SettingValue>>,
    /// Optional replacement new value.
    pub new_value: Option<Option<SettingValue>>,
    /// Optional replacement operation kind.
    pub operation: Option<ConsentTraceOperationKind>,
    /// Optional replacement disclosure flags.
    pub flags: Option<ConsentDisclosureFlags>,
    /// Optional replacement recorded timestamp.
    pub recorded_at_unix_millis: Option<SettingsDocumentTimestamp>,
}

/// Builds a valid [`ConsentTraceRecord`].
#[must_use]
pub fn build_consent_trace_record(overrides: ConsentTraceRecordOverrides) -> ConsentTraceRecord {
    let recorded_at_unix_millis = overrides.recorded_at_unix_millis.unwrap_or_else(|| {
        build_settings_document_timestamp(
            SettingsDocumentTimestampConstructorParamsOverrides::default(),
        )
    });
    let event_id = overrides.event_id.unwrap_or_else(|| {
        build_consent_trace_event_id(ConsentTraceEventIdConstructorParamsOverrides {
            recorded_at_unix_millis: Some(recorded_at_unix_millis),
            sequence: None,
        })
    });
    ConsentTraceRecord {
        event_id,
        schema_version: overrides.schema_version.unwrap_or(StorageSchemaVersion::V1),
        record_version: overrides
            .record_version
            .unwrap_or(SettingsStorageRecordVersion::V1),
        surface: overrides.surface.unwrap_or(SettingsSurfaceIdentifier::Cli),
        principal: overrides.principal.unwrap_or_else(|| {
            Some(build_principal_id(
                PrincipalIdConstructorParamsOverrides::default(),
            ))
        }),
        setting: overrides
            .setting
            .unwrap_or(Some(SettingIdentifier::PrivacyFirstRunDisclosureReplay)),
        scope: overrides.scope.unwrap_or(SettingScopeIdentifier::Machine),
        consent_item: overrides.consent_item.unwrap_or(Some(
            ConsentItemIdentifier::FirstRunClosureDoublingDisclosure,
        )),
        old_value: overrides.old_value.unwrap_or(None),
        new_value: overrides.new_value.unwrap_or(None),
        operation: overrides
            .operation
            .unwrap_or(ConsentTraceOperationKind::InstallConsent),
        flags: overrides.flags.unwrap_or_else(|| {
            build_consent_disclosure_flags(ConsentDisclosureFlagsOverrides::default())
        }),
        recorded_at_unix_millis,
    }
}
