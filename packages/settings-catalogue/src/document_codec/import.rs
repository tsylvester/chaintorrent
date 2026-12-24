//! Primary four-slot standalone entrypoint [`import_settings_document`] enforcing pre-parse byte ceilings, V1 envelope narrowing, bounded secret-free scanning, per-entry value narrowing, full settings admission, move-only `SingleUseWrapper` presence-nonce preservation, and direct secret-free `tracing` telemetry (`ST-03`, `ST-04`, `ST-08`, `IC-04`, `XA-01`).

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{FencingToken, StageIdempotencyKey};
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use serde_json::{Map, Value};

use crate::admission::{
    AdmittedSettingsMutationOutcome, MAX_ADMISSION_SNAPSHOT_ENTRIES, ProposedSettingsSnapshot,
    SettingValue, SettingValueJsonConstructorParams, SettingsAdmissionKeyClassification,
    SettingsAdmissionPayload,
};
use crate::declaration::{SettingIdentifier, SettingsDocumentVersion, SettingsSurfaceIdentifier};
use crate::error::{
    LocalRefusalSettingsErrorParams, ScopedSettingsCatalogueFailureContextParams,
    SettingsCatalogueError, SettingsCatalogueFailureContext, SettingsCatalogueFailureScope,
    SettingsClassifiedErrorCause, SettingsDocumentParseFailureKind, SettingsLocalRefusalCause,
    SettingsSingleUseRecoveryInput, StorageSettingsErrorParams,
};

use super::interface::{
    AdmittedSettingsDocument, ImportSettingsDocumentDeps, ImportSettingsDocumentParams,
    ImportSettingsDocumentPayload, ImportSettingsDocumentReturn, SettingsDocumentEntryField,
    SettingsDocumentKind, SettingsDocumentMetadata, SettingsDocumentTimestamp,
    SettingsDocumentTimestampConstructorParams, SettingsDocumentV1Field,
};
use super::scan::{SecretScanError, scan_json_value_for_secrets};

#[derive(Clone, Copy)]
struct ImportCorrelation {
    surface: SettingsSurfaceIdentifier,
    stage_idempotency_key: Option<StageIdempotencyKey>,
    fencing_token: Option<FencingToken>,
}

fn emit_import_refusal_event(surface: SettingsSurfaceIdentifier, err: &SettingsCatalogueError) {
    tracing::warn!(
        target: "settings_catalogue::document_codec",
        stage = "document_codec",
        surface = surface.name(),
        refusal_kind = err.kind().name(),
        capability = err.capability().name(),
        recovery_action = err.recovery_action().name(),
        "settings_document_import_refused"
    );
}

fn build_local_refusal(
    corr: ImportCorrelation,
    setting: Option<SettingIdentifier>,
    cause: SettingsLocalRefusalCause,
    presence_nonce: Option<SingleUseWrapper>,
) -> SettingsCatalogueError {
    let context = Some(SettingsCatalogueFailureContext::from_scope(
        ScopedSettingsCatalogueFailureContextParams {
            scope: match setting {
                Some(id) => SettingsCatalogueFailureScope::Setting(id),
                None => SettingsCatalogueFailureScope::Unscoped {
                    scope: None,
                    consent_item: None,
                    store_root: None,
                },
            },
            surface: Some(corr.surface),
            consent_operation: None,
            table_id: None,
            stage_idempotency_key: corr.stage_idempotency_key,
            fencing_token: corr.fencing_token,
        },
    ));
    let err = SettingsCatalogueError::from_local_refusal(LocalRefusalSettingsErrorParams {
        cause,
        context,
        unconsumed_single_use_input: presence_nonce
            .map(SettingsSingleUseRecoveryInput::PresenceConfirmationNonce),
    });
    emit_import_refusal_event(corr.surface, &err);
    err
}

fn classify_unexpected_field_cause(key: &str) -> SettingsLocalRefusalCause {
    match SettingsAdmissionKeyClassification::classify(key) {
        SettingsAdmissionKeyClassification::SecretKeyPattern {
            material_kind,
            custody_class,
            ..
        } => SettingsLocalRefusalCause::SecretMaterialRefused {
            material_kind,
            custody_class,
        },
        SettingsAdmissionKeyClassification::ForbiddenSetting(kind) => {
            SettingsLocalRefusalCause::ForbiddenSetting { kind }
        }
        SettingsAdmissionKeyClassification::ProtocolFixedField(field) => {
            SettingsLocalRefusalCause::ProtocolFixedOverride { field }
        }
        SettingsAdmissionKeyClassification::DeclaredSetting(_)
        | SettingsAdmissionKeyClassification::KeyCeilingExceeded { .. }
        | SettingsAdmissionKeyClassification::UnknownKey => {
            SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
                setting: None,
            }
        }
    }
}

fn parse_payload_root(
    payload: ImportSettingsDocumentPayload,
    max_bytes: u32,
) -> Result<Map<String, Value>, SettingsLocalRefusalCause> {
    let json_value = match payload {
        ImportSettingsDocumentPayload::UntrustedBytes(raw_bytes) => {
            if raw_bytes.is_empty() {
                return Err(SettingsLocalRefusalCause::DocumentParseFailure {
                    kind: SettingsDocumentParseFailureKind::EmptyDocument,
                    setting: None,
                });
            }
            let ceiling_exceeded = match u32::try_from(raw_bytes.len()) {
                Ok(len_u32) => len_u32 > max_bytes,
                Err(_) => true,
            };
            if ceiling_exceeded {
                return Err(SettingsLocalRefusalCause::DocumentCeilingExceeded {
                    actual_bytes: raw_bytes.len(),
                    max_bytes,
                });
            }
            serde_json::from_slice::<Value>(&raw_bytes).map_err(|_| {
                SettingsLocalRefusalCause::DocumentParseFailure {
                    kind: SettingsDocumentParseFailureKind::MalformedJsonSyntax,
                    setting: None,
                }
            })?
        }
        ImportSettingsDocumentPayload::UntrustedJson(value) => value,
    };

    match json_value {
        Value::Object(root) => Ok(root),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) | Value::Array(_) => {
            Err(SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::NonObjectRoot,
                setting: None,
            })
        }
    }
}

fn parse_metadata(
    root: &Map<String, Value>,
    expected_kind: Option<SettingsDocumentKind>,
) -> Result<SettingsDocumentMetadata, SettingsLocalRefusalCause> {
    for key in root.keys() {
        if SettingsDocumentV1Field::try_from_name(key).is_err() {
            return Err(classify_unexpected_field_cause(key));
        }
    }

    let Some(version_val) = root.get(SettingsDocumentV1Field::SchemaVersion.name()) else {
        return Err(SettingsLocalRefusalCause::DocumentParseFailure {
            kind: SettingsDocumentParseFailureKind::MissingRequiredField,
            setting: None,
        });
    };
    let Some(version_str) = version_val.as_str() else {
        return Err(SettingsLocalRefusalCause::DocumentParseFailure {
            kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
            setting: None,
        });
    };
    let Ok(schema_version) = SettingsDocumentVersion::try_from_name(version_str) else {
        return Err(SettingsLocalRefusalCause::UnsupportedDocumentVersion {
            highest_supported: SettingsDocumentVersion::V1,
        });
    };

    let Some(kind_val) = root.get(SettingsDocumentV1Field::DocumentKind.name()) else {
        return Err(SettingsLocalRefusalCause::DocumentParseFailure {
            kind: SettingsDocumentParseFailureKind::MissingRequiredField,
            setting: None,
        });
    };
    let Some(kind_str) = kind_val.as_str() else {
        return Err(SettingsLocalRefusalCause::DocumentParseFailure {
            kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
            setting: None,
        });
    };
    let Ok(document_kind) = SettingsDocumentKind::try_from_name(kind_str) else {
        return Err(SettingsLocalRefusalCause::DocumentParseFailure {
            kind: SettingsDocumentParseFailureKind::InvalidIdentifierSpelling,
            setting: None,
        });
    };
    if let Some(expected) = expected_kind
        && expected != document_kind
    {
        return Err(SettingsLocalRefusalCause::DocumentParseFailure {
            kind: SettingsDocumentParseFailureKind::InvalidIdentifierSpelling,
            setting: None,
        });
    }

    let Some(ts_val) = root.get(SettingsDocumentV1Field::ExportedAtUnixMillis.name()) else {
        return Err(SettingsLocalRefusalCause::DocumentParseFailure {
            kind: SettingsDocumentParseFailureKind::MissingRequiredField,
            setting: None,
        });
    };
    let Some(unix_millis) = ts_val.as_u64() else {
        return Err(SettingsLocalRefusalCause::DocumentParseFailure {
            kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
            setting: None,
        });
    };
    let Ok(exported_at_unix_millis) =
        SettingsDocumentTimestamp::try_new(SettingsDocumentTimestampConstructorParams {
            unix_millis,
        })
    else {
        return Err(SettingsLocalRefusalCause::DocumentParseFailure {
            kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
            setting: None,
        });
    };

    Ok(SettingsDocumentMetadata {
        schema_version,
        document_kind,
        exported_at_unix_millis,
    })
}

enum EntriesNarrowingFailure {
    Local {
        setting: Option<SettingIdentifier>,
        cause: SettingsLocalRefusalCause,
    },
    ValueNarrowing {
        setting: SettingIdentifier,
        error: SettingsCatalogueError,
    },
}

fn narrow_entries(
    root: &Map<String, Value>,
) -> Result<BTreeMap<SettingIdentifier, SettingValue>, EntriesNarrowingFailure> {
    let Some(entries_val) = root.get(SettingsDocumentV1Field::Entries.name()) else {
        return Err(EntriesNarrowingFailure::Local {
            setting: None,
            cause: SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::MissingRequiredField,
                setting: None,
            },
        });
    };

    if let Err(scan_err) = scan_json_value_for_secrets(entries_val) {
        let cause = match scan_err {
            SecretScanError::SecretDetected {
                material_kind,
                custody_class,
            } => SettingsLocalRefusalCause::SecretMaterialRefused {
                material_kind,
                custody_class,
            },
            SecretScanError::BudgetExceeded => SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
                setting: None,
            },
        };
        return Err(EntriesNarrowingFailure::Local {
            setting: None,
            cause,
        });
    }

    let Some(items) = entries_val.as_array() else {
        return Err(EntriesNarrowingFailure::Local {
            setting: None,
            cause: SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
                setting: None,
            },
        });
    };
    if items.is_empty() || items.len() > MAX_ADMISSION_SNAPSHOT_ENTRIES {
        return Err(EntriesNarrowingFailure::Local {
            setting: None,
            cause: SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
                setting: None,
            },
        });
    }

    let mut entries = BTreeMap::new();
    for item in items {
        let Some(entry_obj) = item.as_object() else {
            return Err(EntriesNarrowingFailure::Local {
                setting: None,
                cause: SettingsLocalRefusalCause::DocumentParseFailure {
                    kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
                    setting: None,
                },
            });
        };
        for key in entry_obj.keys() {
            if SettingsDocumentEntryField::try_from_name(key).is_err() {
                return Err(EntriesNarrowingFailure::Local {
                    setting: None,
                    cause: classify_unexpected_field_cause(key),
                });
            }
        }

        let Some(key_val) = entry_obj.get(SettingsDocumentEntryField::Key.name()) else {
            return Err(EntriesNarrowingFailure::Local {
                setting: None,
                cause: SettingsLocalRefusalCause::DocumentParseFailure {
                    kind: SettingsDocumentParseFailureKind::MissingRequiredField,
                    setting: None,
                },
            });
        };
        let Some(raw_value) = entry_obj.get(SettingsDocumentEntryField::Value.name()) else {
            return Err(EntriesNarrowingFailure::Local {
                setting: None,
                cause: SettingsLocalRefusalCause::DocumentParseFailure {
                    kind: SettingsDocumentParseFailureKind::MissingRequiredField,
                    setting: None,
                },
            });
        };
        let Some(key_str) = key_val.as_str() else {
            return Err(EntriesNarrowingFailure::Local {
                setting: None,
                cause: SettingsLocalRefusalCause::DocumentParseFailure {
                    kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
                    setting: None,
                },
            });
        };

        let setting = match SettingsAdmissionKeyClassification::classify(key_str) {
            SettingsAdmissionKeyClassification::DeclaredSetting(id) => id,
            SettingsAdmissionKeyClassification::ForbiddenSetting(kind) => {
                return Err(EntriesNarrowingFailure::Local {
                    setting: None,
                    cause: SettingsLocalRefusalCause::ForbiddenSetting { kind },
                });
            }
            SettingsAdmissionKeyClassification::ProtocolFixedField(field) => {
                return Err(EntriesNarrowingFailure::Local {
                    setting: None,
                    cause: SettingsLocalRefusalCause::ProtocolFixedOverride { field },
                });
            }
            SettingsAdmissionKeyClassification::SecretKeyPattern {
                material_kind,
                custody_class,
                ..
            } => {
                return Err(EntriesNarrowingFailure::Local {
                    setting: None,
                    cause: SettingsLocalRefusalCause::SecretMaterialRefused {
                        material_kind,
                        custody_class,
                    },
                });
            }
            SettingsAdmissionKeyClassification::KeyCeilingExceeded { .. }
            | SettingsAdmissionKeyClassification::UnknownKey => {
                return Err(EntriesNarrowingFailure::Local {
                    setting: None,
                    cause: SettingsLocalRefusalCause::DocumentParseFailure {
                        kind: SettingsDocumentParseFailureKind::UnknownSettingKey,
                        setting: None,
                    },
                });
            }
        };

        if entries.contains_key(&setting) {
            return Err(EntriesNarrowingFailure::Local {
                setting: Some(setting),
                cause: SettingsLocalRefusalCause::DocumentParseFailure {
                    kind: SettingsDocumentParseFailureKind::DuplicateSettingKey,
                    setting: Some(setting),
                },
            });
        }

        let value = SettingValue::try_new(SettingValueJsonConstructorParams { setting, raw_value })
            .map_err(|error| EntriesNarrowingFailure::ValueNarrowing { setting, error })?;
        entries.insert(setting, value);
    }

    Ok(entries)
}

fn wrap_value_narrowing_error(
    error: SettingsCatalogueError,
    setting: SettingIdentifier,
    corr: ImportCorrelation,
    presence_nonce: Option<SingleUseWrapper>,
) -> SettingsCatalogueError {
    let parts = error.into_parts();
    let context = Some(SettingsCatalogueFailureContext::from_scope(
        ScopedSettingsCatalogueFailureContextParams {
            scope: SettingsCatalogueFailureScope::Setting(setting),
            surface: Some(corr.surface),
            consent_operation: parts.context.and_then(|c| c.consent_operation()),
            table_id: parts.context.and_then(|c| c.table_id()),
            stage_idempotency_key: parts
                .context
                .and_then(|c| c.stage_idempotency_key())
                .or(corr.stage_idempotency_key),
            fencing_token: parts
                .context
                .and_then(|c| c.fencing_token())
                .or(corr.fencing_token),
        },
    ));
    let unconsumed_single_use_input = parts
        .unconsumed_single_use_input
        .or_else(|| presence_nonce.map(SettingsSingleUseRecoveryInput::PresenceConfirmationNonce));
    let finalized = match parts.cause.classify_cause() {
        SettingsClassifiedErrorCause::Local(local) => {
            SettingsCatalogueError::from_local_refusal(LocalRefusalSettingsErrorParams {
                cause: local,
                context,
                unconsumed_single_use_input,
            })
        }
        SettingsClassifiedErrorCause::Storage { source, .. } => {
            SettingsCatalogueError::from_storage(StorageSettingsErrorParams {
                source: *source,
                context,
            })
        }
    };
    emit_import_refusal_event(corr.surface, &finalized);
    finalized
}

/// Primary four-slot standalone entrypoint matching [`super::ImportSettingsDocumentFn`] enforcing pre-parse byte ceilings, additive-versioned JSON envelope narrowing, secret-free scanning, and full settings admission (`ST-03`, `ST-04`, `ST-08`, `IC-04`, `XA-01`).
pub fn import_settings_document(
    deps: &ImportSettingsDocumentDeps,
    params: ImportSettingsDocumentParams,
    payload: ImportSettingsDocumentPayload,
) -> ImportSettingsDocumentReturn {
    let corr = ImportCorrelation {
        surface: params.admission_params.caller.surface(),
        stage_idempotency_key: params
            .admission_params
            .policy_context
            .stage_idempotency_key(),
        fencing_token: params.admission_params.policy_context.fencing_token(),
    };

    let span = tracing::info_span!(
        target: "settings_catalogue::document_codec",
        "import_settings_document",
        stage = "document_codec",
        surface = corr.surface.name(),
    );
    let _entered = span.enter();

    let root = match parse_payload_root(payload, params.max_document_bytes.max_bytes()) {
        Ok(root) => root,
        Err(cause) => {
            return Err(build_local_refusal(
                corr,
                None,
                cause,
                params.admission_params.caller.into_presence_nonce(),
            ));
        }
    };

    let metadata = match parse_metadata(&root, params.expected_kind) {
        Ok(meta) => meta,
        Err(cause) => {
            return Err(build_local_refusal(
                corr,
                None,
                cause,
                params.admission_params.caller.into_presence_nonce(),
            ));
        }
    };

    let entries = match narrow_entries(&root) {
        Ok(entries) => entries,
        Err(EntriesNarrowingFailure::Local { setting, cause }) => {
            return Err(build_local_refusal(
                corr,
                setting,
                cause,
                params.admission_params.caller.into_presence_nonce(),
            ));
        }
        Err(EntriesNarrowingFailure::ValueNarrowing { setting, error }) => {
            return Err(wrap_value_narrowing_error(
                error,
                setting,
                corr,
                params.admission_params.caller.into_presence_nonce(),
            ));
        }
    };

    let proposed_snapshot = ProposedSettingsSnapshot {
        entries,
        extra_targets: Vec::new(),
    };
    let admitted_mutation = match (deps.admit_settings_mutation)(
        &deps.admission_deps,
        params.admission_params,
        SettingsAdmissionPayload::FullSnapshot(proposed_snapshot),
    ) {
        Ok(admitted) => admitted,
        Err(err) => {
            emit_import_refusal_event(corr.surface, &err);
            return Err(err);
        }
    };

    let parts = admitted_mutation.into_parts();
    let snapshot = match parts.outcome {
        AdmittedSettingsMutationOutcome::FullSnapshot(snapshot) => snapshot,
        AdmittedSettingsMutationOutcome::SingleUpdate(_) => {
            return Err(build_local_refusal(
                corr,
                None,
                SettingsLocalRefusalCause::DocumentParseFailure {
                    kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
                    setting: None,
                },
                parts.presence_nonce,
            ));
        }
    };

    let entry_count = snapshot.entries().len();
    tracing::info!(
        target: "settings_catalogue::document_codec",
        stage = "document_codec",
        schema_version = metadata.schema_version.name(),
        document_kind = metadata.document_kind.name(),
        surface = corr.surface.name(),
        entry_count,
        "settings_document_imported"
    );

    Ok(AdmittedSettingsDocument {
        metadata,
        snapshot,
        effective_store_roots: parts.effective_store_roots,
        effective_cache_only_mode: parts.effective_cache_only_mode,
        requires_daemon_restart: parts.requires_daemon_restart,
        requires_migration_job: parts.requires_migration_job,
        presence_nonce: parts.presence_nonce,
    })
}
