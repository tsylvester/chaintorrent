//! Reusable `test-support` builders (`*Overrides` and `build_*`), untrusted payload invalidator, standalone function mock, and seeded `proptest` generator re-exports for [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::num::NonZeroU64;

use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
};
use ipc_port::declaration::MIN_PRESENCE_NONCE_BYTES;
use serde_json::{Map, Value};

use crate::admission::{
    AdmitSettingsMutationFn, AdmittedSettingsSnapshot, AdmittedSettingsSnapshotOverrides,
    SettingsAdmissionDeps, SettingsAdmissionDepsOverrides, SettingsAdmissionParams,
    SettingsAdmissionParamsOverrides, ValidatedStoreRootSet,
    ValidatedStoreRootSetConstructorParamsOverrides, admit_settings_mutation,
    build_admitted_settings_snapshot, build_settings_admission_deps,
    build_settings_admission_params, build_validated_store_root_set,
};
use crate::declaration::{
    PreParseIntakeBoundsConfig, PreParseIntakeBoundsConfigConstructorParamsOverrides,
    SettingsDocumentVersion, SettingsSurfaceIdentifier, build_pre_parse_intake_bounds_config,
};

use super::interface::{
    AdmittedSettingsDocument, AdmittedSettingsDocumentParts, DocumentCeilingFromIntakeBoundsParams,
    DocumentCeilingPresetParams, EncodedSettingsDocument, EncodedSettingsDocumentConstructorParams,
    ImportSettingsDocumentDeps, ImportSettingsDocumentParams, ImportSettingsDocumentPayload,
    ImportSettingsDocumentReturn, STANDARD_SETTINGS_DOCUMENT_BYTES, SettingsDocumentByteCeiling,
    SettingsDocumentByteCeilingConstructorParams, SettingsDocumentCeilingPreset,
    SettingsDocumentKind, SettingsDocumentMetadata, SettingsDocumentTimestamp,
    SettingsDocumentTimestampConstructorParams, SettingsDocumentV1Field,
    ValidatedSettingsDocumentTimestampParams,
};
pub use super::mock_generators::{
    arb_forbidden_or_protocol_fixed_document_bytes, arb_malformed_settings_document_bytes,
    arb_oversized_settings_document_bytes, arb_secret_bearing_document_bytes,
    arb_unsupported_version_document_bytes, arb_valid_settings_document_bytes,
    document_codec_fuzz_seed_corpus,
};

pub(super) const DEFAULT_EXPORTED_AT_UNIX_MILLIS: u64 = 1_700_000_000_000;

fn build_default_presence_nonce() -> SingleUseWrapper {
    build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            declared_byte_length: MIN_PRESENCE_NONCE_BYTES,
        }),
        material: Some(SingleUseMaterial::Public(vec![
            0x5A_u8;
            MIN_PRESENCE_NONCE_BYTES
        ])),
    })
}

/// Optional field overrides for [`build_settings_document_byte_ceiling_constructor_params`] and [`build_settings_document_byte_ceiling`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SettingsDocumentByteCeilingConstructorParamsOverrides {
    /// Optional replacement pre-parse document byte ceiling.
    pub max_bytes: Option<u32>,
}

/// Builds valid [`SettingsDocumentByteCeilingConstructorParams`] defaulting to [`STANDARD_SETTINGS_DOCUMENT_BYTES`].
#[must_use]
pub fn build_settings_document_byte_ceiling_constructor_params(
    overrides: SettingsDocumentByteCeilingConstructorParamsOverrides,
) -> SettingsDocumentByteCeilingConstructorParams {
    SettingsDocumentByteCeilingConstructorParams {
        max_bytes: overrides
            .max_bytes
            .unwrap_or(STANDARD_SETTINGS_DOCUMENT_BYTES),
    }
}

/// Optional field overrides for [`build_document_ceiling_from_intake_bounds_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DocumentCeilingFromIntakeBoundsParamsOverrides {
    /// Optional replacement validated pre-parse intake bounds config.
    pub bounds: Option<PreParseIntakeBoundsConfig>,
}

/// Builds valid [`DocumentCeilingFromIntakeBoundsParams`].
#[must_use]
pub fn build_document_ceiling_from_intake_bounds_params(
    overrides: DocumentCeilingFromIntakeBoundsParamsOverrides,
) -> DocumentCeilingFromIntakeBoundsParams {
    DocumentCeilingFromIntakeBoundsParams {
        bounds: overrides.bounds.unwrap_or_else(|| {
            build_pre_parse_intake_bounds_config(
                PreParseIntakeBoundsConfigConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_document_ceiling_preset_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DocumentCeilingPresetParamsOverrides {
    /// Optional replacement document byte-ceiling preset.
    pub preset: Option<SettingsDocumentCeilingPreset>,
}

/// Builds valid [`DocumentCeilingPresetParams`] defaulting to [`SettingsDocumentCeilingPreset::Standard64KiB`].
#[must_use]
pub fn build_document_ceiling_preset_params(
    overrides: DocumentCeilingPresetParamsOverrides,
) -> DocumentCeilingPresetParams {
    DocumentCeilingPresetParams {
        preset: overrides
            .preset
            .unwrap_or(SettingsDocumentCeilingPreset::Standard64KiB),
    }
}

/// Builds a validated [`SettingsDocumentByteCeiling`] via [`SettingsDocumentByteCeiling::try_new`].
#[must_use]
pub fn build_settings_document_byte_ceiling(
    overrides: SettingsDocumentByteCeilingConstructorParamsOverrides,
) -> SettingsDocumentByteCeiling {
    SettingsDocumentByteCeiling::try_new(build_settings_document_byte_ceiling_constructor_params(
        overrides,
    ))
    .expect("built SettingsDocumentByteCeilingConstructorParams satisfy declared bounds")
}

/// Optional field overrides for [`build_settings_document_timestamp_constructor_params`] and [`build_settings_document_timestamp`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SettingsDocumentTimestampConstructorParamsOverrides {
    /// Optional replacement non-zero Unix millisecond timestamp.
    pub unix_millis: Option<u64>,
}

/// Builds valid [`SettingsDocumentTimestampConstructorParams`] defaulting to `1_700_000_000_000`.
#[must_use]
pub fn build_settings_document_timestamp_constructor_params(
    overrides: SettingsDocumentTimestampConstructorParamsOverrides,
) -> SettingsDocumentTimestampConstructorParams {
    SettingsDocumentTimestampConstructorParams {
        unix_millis: overrides
            .unix_millis
            .unwrap_or(DEFAULT_EXPORTED_AT_UNIX_MILLIS),
    }
}

/// Optional field overrides for [`build_validated_settings_document_timestamp_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedSettingsDocumentTimestampParamsOverrides {
    /// Optional replacement validated non-zero Unix millisecond timestamp.
    pub unix_millis: Option<NonZeroU64>,
}

/// Builds valid [`ValidatedSettingsDocumentTimestampParams`].
#[must_use]
pub fn build_validated_settings_document_timestamp_params(
    overrides: ValidatedSettingsDocumentTimestampParamsOverrides,
) -> ValidatedSettingsDocumentTimestampParams {
    ValidatedSettingsDocumentTimestampParams {
        unix_millis: overrides.unix_millis.unwrap_or_else(|| {
            NonZeroU64::new(DEFAULT_EXPORTED_AT_UNIX_MILLIS)
                .expect("DEFAULT_EXPORTED_AT_UNIX_MILLIS is non-zero")
        }),
    }
}

/// Builds a validated [`SettingsDocumentTimestamp`] via [`SettingsDocumentTimestamp::try_new`].
#[must_use]
pub fn build_settings_document_timestamp(
    overrides: SettingsDocumentTimestampConstructorParamsOverrides,
) -> SettingsDocumentTimestamp {
    SettingsDocumentTimestamp::try_new(build_settings_document_timestamp_constructor_params(
        overrides,
    ))
    .expect("built SettingsDocumentTimestampConstructorParams satisfy non-zero constraint")
}

/// Optional field overrides for [`build_settings_document_metadata`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SettingsDocumentMetadataOverrides {
    /// Optional replacement additive schema version.
    pub schema_version: Option<SettingsDocumentVersion>,
    /// Optional replacement document kind.
    pub document_kind: Option<SettingsDocumentKind>,
    /// Optional replacement export timestamp.
    pub exported_at_unix_millis: Option<SettingsDocumentTimestamp>,
}

/// Builds a valid [`SettingsDocumentMetadata`] defaulting to `V1`, `Export`, and `1_700_000_000_000`.
#[must_use]
pub fn build_settings_document_metadata(
    overrides: SettingsDocumentMetadataOverrides,
) -> SettingsDocumentMetadata {
    SettingsDocumentMetadata {
        schema_version: overrides
            .schema_version
            .unwrap_or(SettingsDocumentVersion::V1),
        document_kind: overrides
            .document_kind
            .unwrap_or(SettingsDocumentKind::Export),
        exported_at_unix_millis: overrides.exported_at_unix_millis.unwrap_or_else(|| {
            build_settings_document_timestamp(
                SettingsDocumentTimestampConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_encoded_settings_document_constructor_params`] and [`build_encoded_settings_document`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EncodedSettingsDocumentConstructorParamsOverrides {
    /// Optional replacement additive schema version.
    pub schema_version: Option<SettingsDocumentVersion>,
    /// Optional replacement document kind.
    pub document_kind: Option<SettingsDocumentKind>,
    /// Optional replacement export timestamp.
    pub exported_at_unix_millis: Option<SettingsDocumentTimestamp>,
    /// Optional replacement maximum encoded byte ceiling.
    pub max_document_bytes: Option<SettingsDocumentByteCeiling>,
    /// Optional replacement control surface.
    pub surface: Option<SettingsSurfaceIdentifier>,
    /// Optional replacement admitted settings snapshot.
    pub snapshot: Option<AdmittedSettingsSnapshot>,
}

/// Builds valid [`EncodedSettingsDocumentConstructorParams`].
#[must_use]
pub fn build_encoded_settings_document_constructor_params(
    overrides: EncodedSettingsDocumentConstructorParamsOverrides,
) -> EncodedSettingsDocumentConstructorParams {
    EncodedSettingsDocumentConstructorParams {
        schema_version: overrides
            .schema_version
            .unwrap_or(SettingsDocumentVersion::V1),
        document_kind: overrides
            .document_kind
            .unwrap_or(SettingsDocumentKind::Export),
        exported_at_unix_millis: overrides.exported_at_unix_millis.unwrap_or_else(|| {
            build_settings_document_timestamp(
                SettingsDocumentTimestampConstructorParamsOverrides::default(),
            )
        }),
        max_document_bytes: overrides.max_document_bytes.unwrap_or_else(|| {
            build_settings_document_byte_ceiling(
                SettingsDocumentByteCeilingConstructorParamsOverrides::default(),
            )
        }),
        surface: overrides.surface.unwrap_or(SettingsSurfaceIdentifier::Cli),
        snapshot: overrides.snapshot.unwrap_or_else(|| {
            build_admitted_settings_snapshot(AdmittedSettingsSnapshotOverrides::default())
        }),
    }
}

/// Builds a validated [`EncodedSettingsDocument`] via [`EncodedSettingsDocument::try_new`].
#[must_use]
pub fn build_encoded_settings_document(
    overrides: EncodedSettingsDocumentConstructorParamsOverrides,
) -> EncodedSettingsDocument {
    EncodedSettingsDocument::try_new(build_encoded_settings_document_constructor_params(
        overrides,
    ))
    .expect("built EncodedSettingsDocumentConstructorParams satisfy document codec invariants")
}

/// Targeted field corruptions and extra fields applied by [`invalidate_import_settings_document_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImportSettingsDocumentPayloadCorruptions {
    /// Optional replacement JSON value for `"schema_version"`.
    pub schema_version: Option<Value>,
    /// Optional replacement JSON value for `"document_kind"`.
    pub document_kind: Option<Value>,
    /// Optional replacement JSON value for `"exported_at_unix_millis"`.
    pub exported_at_unix_millis: Option<Value>,
    /// Optional replacement JSON value for `"entries"`.
    pub entries: Option<Value>,
    /// Extra top-level JSON fields merged into the root envelope.
    pub extra_fields: BTreeMap<String, Value>,
}

/// Constructs an untrusted V1 settings document JSON value from a valid baseline and applies `corruptions`.
#[must_use]
pub fn invalidate_import_settings_document_payload(
    corruptions: ImportSettingsDocumentPayloadCorruptions,
) -> Value {
    let encoded = build_encoded_settings_document(
        EncodedSettingsDocumentConstructorParamsOverrides::default(),
    );
    let parsed: Value = serde_json::from_str(encoded.as_str())
        .expect("EncodedSettingsDocument always produces valid JSON");
    let mut root: Map<String, Value> = match parsed {
        Value::Object(map) => map,
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) | Value::Array(_) => {
            unreachable!("EncodedSettingsDocument root is always a JSON object")
        }
    };
    if let Some(schema_version) = corruptions.schema_version {
        root.insert(
            SettingsDocumentV1Field::SchemaVersion.name().to_owned(),
            schema_version,
        );
    }
    if let Some(document_kind) = corruptions.document_kind {
        root.insert(
            SettingsDocumentV1Field::DocumentKind.name().to_owned(),
            document_kind,
        );
    }
    if let Some(exported_at_unix_millis) = corruptions.exported_at_unix_millis {
        root.insert(
            SettingsDocumentV1Field::ExportedAtUnixMillis
                .name()
                .to_owned(),
            exported_at_unix_millis,
        );
    }
    if let Some(entries) = corruptions.entries {
        root.insert(SettingsDocumentV1Field::Entries.name().to_owned(), entries);
    }
    for (key, value) in corruptions.extra_fields {
        root.insert(key, value);
    }
    Value::Object(root)
}

/// Optional field overrides for [`build_import_settings_document_deps`].
#[derive(Clone, Copy, Debug, Default)]
pub struct ImportSettingsDocumentDepsOverrides {
    /// Optional replacement admission dependency bundle.
    pub admission_deps: Option<SettingsAdmissionDeps>,
    /// Optional replacement settings admission function pointer.
    pub admit_settings_mutation: Option<AdmitSettingsMutationFn>,
}

/// Builds valid [`ImportSettingsDocumentDeps`] defaulting to [`admit_settings_mutation`].
#[must_use]
pub fn build_import_settings_document_deps(
    overrides: ImportSettingsDocumentDepsOverrides,
) -> ImportSettingsDocumentDeps {
    ImportSettingsDocumentDeps {
        admission_deps: overrides.admission_deps.unwrap_or_else(|| {
            build_settings_admission_deps(SettingsAdmissionDepsOverrides::default())
        }),
        admit_settings_mutation: overrides
            .admit_settings_mutation
            .unwrap_or(admit_settings_mutation),
    }
}

/// Optional field overrides for [`build_import_settings_document_params`].
#[derive(Debug, Default)]
pub struct ImportSettingsDocumentParamsOverrides {
    /// Optional replacement maximum pre-parse document byte ceiling.
    pub max_document_bytes: Option<SettingsDocumentByteCeiling>,
    /// Optional replacement expected document kind filter.
    pub expected_kind: Option<Option<SettingsDocumentKind>>,
    /// Optional replacement move-only admission parameters.
    pub admission_params: Option<SettingsAdmissionParams>,
}

/// Builds valid move-only [`ImportSettingsDocumentParams`].
#[must_use]
pub fn build_import_settings_document_params(
    overrides: ImportSettingsDocumentParamsOverrides,
) -> ImportSettingsDocumentParams {
    ImportSettingsDocumentParams {
        max_document_bytes: overrides.max_document_bytes.unwrap_or_else(|| {
            build_settings_document_byte_ceiling(
                SettingsDocumentByteCeilingConstructorParamsOverrides::default(),
            )
        }),
        expected_kind: overrides.expected_kind.unwrap_or(None),
        admission_params: overrides.admission_params.unwrap_or_else(|| {
            build_settings_admission_params(SettingsAdmissionParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_admitted_settings_document_parts`] and [`build_admitted_settings_document`].
#[derive(Debug, Default)]
pub struct AdmittedSettingsDocumentPartsOverrides {
    /// Optional replacement document metadata.
    pub metadata: Option<SettingsDocumentMetadata>,
    /// Optional replacement admitted settings snapshot.
    pub snapshot: Option<AdmittedSettingsSnapshot>,
    /// Optional replacement effective six-store-root set.
    pub effective_store_roots: Option<ValidatedStoreRootSet>,
    /// Optional replacement effective cache-only mode state.
    pub effective_cache_only_mode: Option<bool>,
    /// Optional replacement daemon restart flag.
    pub requires_daemon_restart: Option<bool>,
    /// Optional replacement store-root migration job flag.
    pub requires_migration_job: Option<bool>,
    /// Optional replacement unconsumed move-only presence nonce wrapper.
    pub presence_nonce: Option<Option<SingleUseWrapper>>,
}

/// Builds valid move-only [`AdmittedSettingsDocumentParts`].
#[must_use]
pub fn build_admitted_settings_document_parts(
    overrides: AdmittedSettingsDocumentPartsOverrides,
) -> AdmittedSettingsDocumentParts {
    AdmittedSettingsDocumentParts {
        metadata: overrides.metadata.unwrap_or_else(|| {
            build_settings_document_metadata(SettingsDocumentMetadataOverrides::default())
        }),
        snapshot: overrides.snapshot.unwrap_or_else(|| {
            build_admitted_settings_snapshot(AdmittedSettingsSnapshotOverrides::default())
        }),
        effective_store_roots: overrides.effective_store_roots.unwrap_or_else(|| {
            build_validated_store_root_set(
                ValidatedStoreRootSetConstructorParamsOverrides::default(),
            )
        }),
        effective_cache_only_mode: overrides.effective_cache_only_mode.unwrap_or(false),
        requires_daemon_restart: overrides.requires_daemon_restart.unwrap_or(false),
        requires_migration_job: overrides.requires_migration_job.unwrap_or(false),
        presence_nonce: overrides
            .presence_nonce
            .unwrap_or_else(|| Some(build_default_presence_nonce())),
    }
}

/// Builds a valid move-only [`AdmittedSettingsDocument`].
#[must_use]
pub fn build_admitted_settings_document(
    overrides: AdmittedSettingsDocumentPartsOverrides,
) -> AdmittedSettingsDocument {
    let parts = build_admitted_settings_document_parts(overrides);
    AdmittedSettingsDocument {
        metadata: parts.metadata,
        snapshot: parts.snapshot,
        effective_store_roots: parts.effective_store_roots,
        effective_cache_only_mode: parts.effective_cache_only_mode,
        requires_daemon_restart: parts.requires_daemon_restart,
        requires_migration_job: parts.requires_migration_job,
        presence_nonce: parts.presence_nonce,
    }
}

/// Standalone function mock matching [`super::ImportSettingsDocumentFn`], returning built defaults.
pub fn mock_import_settings_document(
    _deps: &ImportSettingsDocumentDeps,
    _params: ImportSettingsDocumentParams,
    _payload: ImportSettingsDocumentPayload,
) -> ImportSettingsDocumentReturn {
    Ok(build_admitted_settings_document(
        AdmittedSettingsDocumentPartsOverrides::default(),
    ))
}
