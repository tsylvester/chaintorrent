//! Transactional `storage-port` read/write primitives, child idempotency derivation,
//! `InputFingerprint` construction, and lossless `StorageError` propagation in [`super`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    ChildIdempotencyKeyParams, CompositeInputFingerprintParams, ExecutionStageIdempotencyKey,
    FencingToken, IdempotencyScopeKind, InputFingerprint, StageIdempotencyKey,
};
use protocol_products::deployment_identity::{PrincipalId, PrincipalIdFormDescriptor};
use storage_port::call::StorageCallParams;
use storage_port::declaration::{
    DecodeStorageTransactionResponseParams, MAX_SNAPSHOT_RETURNED_RECORDS,
    MAX_TRANSACTION_OPERATIONS_U16, PrincipalScopedMetadataRecordView, StorageIdentifier,
    StoragePlanParams, StoragePlanParamsConstructorParams, StorageSchemaVersion,
    StorageStageOperationPlan, StorageTableId, StorageTableKeyView, StorageTableOperationView,
    StorageTableRecordView, StorageTableSchemaForm, StorageTransactionFencingView,
    StorageTransactionForm, StorageTransactionMode, StorageTransactionRequestConstructorParams,
    StorageTransactionRequestProduct, StorageTransactionRequestView,
    StorageTransactionResponseView, StorageTransactionResultForm,
};
use storage_port::error::{
    EmptyStorageUnconsumedInputsParams, PreCustodyMemberStorageErrorParams,
    PreCustodyRefusalStorageErrorParams, StorageClassifiedRefusalDetail, StorageCustodyDisposition,
    StorageError, StorageErrorCause, StorageUnconsumedInputs,
    ZeroRecoveryRefusalStorageErrorParams,
};
use storage_port::port::{
    StorageInput, StorageInvocationEnvelope, StorageOutput, StoragePayload,
    StorageTransactionInvocationInputs, StorageTransactionInvocationInputsParts,
};

use crate::declaration::{SettingIdentifier, SettingsSurfaceIdentifier};
use crate::document_codec::SettingsDocumentTimestamp;
use crate::error::{
    LocalRefusalSettingsErrorParams, PreCustodyRecoverableStorageSource,
    PreCustodyStorageSettingsErrorParams, ScopedSettingsCatalogueFailureContextParams,
    SettingsCatalogueError, SettingsCatalogueFailureContext, SettingsCatalogueFailureScope,
    SettingsDocumentParseFailureKind, SettingsLocalRefusalCause, SettingsSingleUseRecoveryInput,
    StorageSettingsErrorParams,
};

use super::codec::decode_stored_setting_row;
use super::interface::{
    SETTINGS_CATALOGUE_FINGERPRINT_CUSTOMIZATION, SETTINGS_CATALOGUE_FINGERPRINT_KEY,
    SettingsCatalogueDeps, SettingsStorageKeyNamespace, StoredSettingRecord,
};
use super::values::{increment_bytes64_key, namespace_range_bounds};

const MAX_RANGE_SCAN_PAGES: usize = 65;

pub(super) struct RangeScanParams<'a> {
    pub(super) table_id: StorageTableId,
    pub(super) start_key: StorageTableKeyView,
    pub(super) end_key: StorageTableKeyView,
    pub(super) max_total: usize,
    pub(super) label_prefix: &'a str,
}

#[derive(Clone)]
pub(super) struct StorageExecContext {
    pub(super) storage_identifier: StorageIdentifier,
    pub(super) schema_version: StorageSchemaVersion,
    pub(super) principal_id_form: PrincipalIdFormDescriptor,
    pub(super) idempotency_key: ExecutionStageIdempotencyKey,
    pub(super) fencing_token: Option<FencingToken>,
    pub(super) timestamp: SettingsDocumentTimestamp,
    pub(super) surface: SettingsSurfaceIdentifier,
    pub(super) principal: Option<PrincipalId>,
}

impl StorageExecContext {
    pub(super) fn table_schema_for(&self, table_id: StorageTableId) -> StorageTableSchemaForm {
        match table_id {
            StorageTableId::ConsentTrace => StorageTableSchemaForm::ConsentTrace {
                schema_version: self.schema_version,
                principal_id_form: self.principal_id_form,
            },
            StorageTableId::Settings
            | StorageTableId::Jobs
            | StorageTableId::Resolutions
            | StorageTableId::CiphertextIndex
            | StorageTableId::CasIndex
            | StorageTableId::Entitlements
            | StorageTableId::Requests
            | StorageTableId::Independence
            | StorageTableId::StateViews
            | StorageTableId::Health => StorageTableSchemaForm::Settings {
                schema_version: self.schema_version,
                principal_id_form: self.principal_id_form,
            },
        }
    }

    pub(super) fn failure_context(
        &self,
        setting: Option<SettingIdentifier>,
        table_id: Option<StorageTableId>,
    ) -> SettingsCatalogueFailureContext {
        SettingsCatalogueFailureContext::from_scope(ScopedSettingsCatalogueFailureContextParams {
            scope: match setting {
                Some(id) => SettingsCatalogueFailureScope::Setting(id),
                None => SettingsCatalogueFailureScope::Unscoped {
                    scope: None,
                    consent_item: None,
                    store_root: None,
                },
            },
            surface: Some(self.surface),
            consent_operation: None,
            table_id,
            stage_idempotency_key: Some(self.idempotency_key.into_stage_idempotency_key()),
            fencing_token: self.fencing_token,
        })
    }

    pub(super) fn local_error(
        &self,
        setting: Option<SettingIdentifier>,
        table_id: Option<StorageTableId>,
        cause: SettingsLocalRefusalCause,
        unconsumed: Option<SettingsSingleUseRecoveryInput>,
    ) -> SettingsCatalogueError {
        SettingsCatalogueError::from_local_refusal(LocalRefusalSettingsErrorParams {
            cause,
            context: Some(self.failure_context(setting, table_id)),
            unconsumed_single_use_input: unconsumed,
        })
    }

    pub(super) fn map_storage_error(
        &self,
        setting: Option<SettingIdentifier>,
        table_id: StorageTableId,
        storage_error: StorageError,
        unconsumed: Option<SettingsSingleUseRecoveryInput>,
    ) -> SettingsCatalogueError {
        let context = Some(self.failure_context(setting, Some(table_id)));
        let Some(proof) = unconsumed else {
            return SettingsCatalogueError::from_storage(StorageSettingsErrorParams {
                source: storage_error,
                context,
            });
        };
        match storage_error.disposition().classify_custody() {
            StorageCustodyDisposition::PreCustody(pre_custody) => {
                let parts = storage_error.into_parts();
                let unconsumed_storage =
                    StorageUnconsumedInputs::from_empty(EmptyStorageUnconsumedInputsParams);
                match parts.cause {
                    StorageErrorCause::MemberSource { member_id, source } => {
                        SettingsCatalogueError::from_pre_custody_storage(
                            PreCustodyStorageSettingsErrorParams {
                                pre_custody_storage: PreCustodyRecoverableStorageSource::Member(
                                    PreCustodyMemberStorageErrorParams {
                                        disposition: pre_custody,
                                        member_id,
                                        source,
                                        context: parts.context,
                                        unconsumed_single_use_inputs: unconsumed_storage,
                                    },
                                ),
                                context,
                                unconsumed_single_use_input: Some(proof),
                            },
                        )
                    }
                    StorageErrorCause::RefusalDetail(detail) => match detail.classify_recovery() {
                        StorageClassifiedRefusalDetail::RecoveryPermitted(rec_detail) => {
                            SettingsCatalogueError::from_pre_custody_storage(
                                PreCustodyStorageSettingsErrorParams {
                                    pre_custody_storage:
                                        PreCustodyRecoverableStorageSource::Refusal(
                                            PreCustodyRefusalStorageErrorParams {
                                                disposition: pre_custody,
                                                detail: rec_detail,
                                                context: parts.context,
                                                unconsumed_single_use_inputs: unconsumed_storage,
                                            },
                                        ),
                                    context,
                                    unconsumed_single_use_input: Some(proof),
                                },
                            )
                        }
                        StorageClassifiedRefusalDetail::ZeroRecovery(zero_detail) => {
                            let rebuilt = StorageError::from_zero_recovery_refusal(
                                ZeroRecoveryRefusalStorageErrorParams {
                                    disposition: parts.disposition,
                                    detail: zero_detail,
                                    context: parts.context,
                                },
                            );
                            SettingsCatalogueError::from_storage(StorageSettingsErrorParams {
                                source: rebuilt,
                                context,
                            })
                        }
                    },
                }
            }
            StorageCustodyDisposition::PostCustody(_) => {
                SettingsCatalogueError::from_storage(StorageSettingsErrorParams {
                    source: storage_error,
                    context,
                })
            }
        }
    }

    pub(super) fn derive_child_key(
        &self,
        label: &[u8],
    ) -> Result<StageIdempotencyKey, SettingsLocalRefusalCause> {
        let base = self.idempotency_key.into_stage_idempotency_key();
        base.derive_child(ChildIdempotencyKeyParams {
            child_scope_kind: IdempotencyScopeKind::InnerFamilyCall,
            child_identity_label: label,
            issued_at_unix_millis: self.timestamp.unix_millis(),
        })
        .map_err(|_| SettingsLocalRefusalCause::DocumentParseFailure {
            kind: SettingsDocumentParseFailureKind::SerializationFailed,
            setting: None,
        })
    }

    pub(super) fn fingerprint_bytes(
        public_input_bytes: &[u8],
    ) -> Result<InputFingerprint, SettingsLocalRefusalCause> {
        let non_empty: &[u8] = if public_input_bytes.is_empty() {
            b"empty"
        } else {
            public_input_bytes
        };
        InputFingerprint::from_components(CompositeInputFingerprintParams {
            digest_key: SETTINGS_CATALOGUE_FINGERPRINT_KEY,
            customization: SETTINGS_CATALOGUE_FINGERPRINT_CUSTOMIZATION,
            public_input_bytes: non_empty,
            secret_digests: &[],
        })
        .map_err(|_| SettingsLocalRefusalCause::DocumentParseFailure {
            kind: SettingsDocumentParseFailureKind::SerializationFailed,
            setting: None,
        })
    }
}

async fn execute_read_snapshot_op(
    deps: &SettingsCatalogueDeps,
    ctx: &StorageExecContext,
    table_id: StorageTableId,
    op: StorageTableOperationView,
    label: &[u8],
    unconsumed: &mut Option<SettingsSingleUseRecoveryInput>,
) -> Result<Vec<([u8; 64], PrincipalScopedMetadataRecordView)>, SettingsCatalogueError> {
    let table_schema = ctx.table_schema_for(table_id);
    let tx_form = StorageTransactionForm::ReadSnapshot { table_schema };
    let res_form = StorageTransactionResultForm::from_request_form(tx_form);
    let child_key = match ctx.derive_child_key(label) {
        Ok(k) => k,
        Err(cause) => return Err(ctx.local_error(None, Some(table_id), cause, unconsumed.take())),
    };
    let request = match StorageTransactionRequestProduct::try_new(
        StorageTransactionRequestConstructorParams {
            form: tx_form,
            view: StorageTransactionRequestView {
                fencing: StorageTransactionFencingView::ReadOnly,
                operations: vec![op],
            },
        },
    ) {
        Ok(r) => r,
        Err(_) => {
            return Err(ctx.local_error(
                None,
                Some(table_id),
                SettingsLocalRefusalCause::DocumentParseFailure {
                    kind: SettingsDocumentParseFailureKind::SerializationFailed,
                    setting: None,
                },
                unconsumed.take(),
            ));
        }
    };
    let plan_params = match StoragePlanParams::try_new(StoragePlanParamsConstructorParams {
        operation_plan: StorageStageOperationPlan::Transaction {
            expected_table_schema: table_schema,
            required_mode: StorageTransactionMode::ReadOnlySnapshot,
            requires_fencing_token: false,
            max_batch_operations: MAX_TRANSACTION_OPERATIONS_U16,
        },
    }) {
        Ok(p) => p,
        Err(_) => {
            return Err(ctx.local_error(
                None,
                Some(table_id),
                SettingsLocalRefusalCause::DocumentParseFailure {
                    kind: SettingsDocumentParseFailureKind::SerializationFailed,
                    setting: None,
                },
                unconsumed.take(),
            ));
        }
    };
    let output = match (deps.call_storage)(
        &deps.storage_call_deps,
        StorageCallParams {
            identifier: ctx.storage_identifier,
            plan_params,
        },
        StoragePayload {
            idempotency_key: child_key,
            fencing_token: None,
            input_fingerprint: None,
            envelope: StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
                StorageTransactionInvocationInputs::from_parts(
                    StorageTransactionInvocationInputsParts {
                        request,
                        attached_single_use_inputs: StorageUnconsumedInputs::from_empty(
                            EmptyStorageUnconsumedInputsParams,
                        ),
                    },
                ),
            )),
        },
    )
    .await
    {
        Ok(out) => out,
        Err(err) => return Err(ctx.map_storage_error(None, table_id, err, unconsumed.take())),
    };
    let StorageOutput::Transaction(product) = output else {
        return Err(ctx.local_error(
            None,
            Some(table_id),
            SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
                setting: None,
            },
            unconsumed.take(),
        ));
    };
    let decoded = match product.decode_receipt(DecodeStorageTransactionResponseParams {
        accepted_form: res_form,
        expected_request_form: Some(tx_form),
    }) {
        Ok(d) => d,
        Err(_) => {
            return Err(ctx.local_error(
                None,
                Some(table_id),
                SettingsLocalRefusalCause::DocumentParseFailure {
                    kind: SettingsDocumentParseFailureKind::MalformedJsonSyntax,
                    setting: None,
                },
                unconsumed.take(),
            ));
        }
    };
    let StorageTransactionResponseView::SnapshotRecords { records } = decoded.view else {
        return Err(ctx.local_error(
            None,
            Some(table_id),
            SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
                setting: None,
            },
            unconsumed.take(),
        ));
    };
    let mut rows = Vec::with_capacity(records.len());
    for item in records {
        let StorageTableKeyView::Bytes64Key(raw_key) = item.key else {
            return Err(ctx.local_error(
                None,
                Some(table_id),
                SettingsLocalRefusalCause::DocumentParseFailure {
                    kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
                    setting: None,
                },
                unconsumed.take(),
            ));
        };
        let StorageTableRecordView::PrincipalScopedMetadata(meta) = item.record else {
            return Err(ctx.local_error(
                None,
                Some(table_id),
                SettingsLocalRefusalCause::DocumentParseFailure {
                    kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
                    setting: None,
                },
                unconsumed.take(),
            ));
        };
        rows.push((raw_key, *meta));
    }
    Ok(rows)
}

pub(super) async fn read_single_row(
    deps: &SettingsCatalogueDeps,
    ctx: &StorageExecContext,
    table_id: StorageTableId,
    key: StorageTableKeyView,
    label: &[u8],
    unconsumed: &mut Option<SettingsSingleUseRecoveryInput>,
) -> Result<Option<PrincipalScopedMetadataRecordView>, SettingsCatalogueError> {
    let mut rows = execute_read_snapshot_op(
        deps,
        ctx,
        table_id,
        StorageTableOperationView::GetByKey { key },
        label,
        unconsumed,
    )
    .await?;
    Ok(rows.pop().map(|(_, meta)| meta))
}

pub(super) async fn range_scan_rows(
    deps: &SettingsCatalogueDeps,
    ctx: &StorageExecContext,
    params: RangeScanParams<'_>,
    unconsumed: &mut Option<SettingsSingleUseRecoveryInput>,
) -> Result<Vec<([u8; 64], PrincipalScopedMetadataRecordView)>, SettingsCatalogueError> {
    let table_id = params.table_id;
    let StorageTableKeyView::Bytes64Key(mut cursor) = params.start_key else {
        return Err(ctx.local_error(
            None,
            Some(table_id),
            SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
                setting: None,
            },
            unconsumed.take(),
        ));
    };
    let StorageTableKeyView::Bytes64Key(end_bytes) = params.end_key else {
        return Err(ctx.local_error(
            None,
            Some(table_id),
            SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
                setting: None,
            },
            unconsumed.take(),
        ));
    };

    let mut collected = Vec::new();
    let page_limit = u16::try_from(MAX_SNAPSHOT_RETURNED_RECORDS).unwrap_or(16_u16);
    for page_idx in 0..MAX_RANGE_SCAN_PAGES {
        if cursor > end_bytes || collected.len() >= params.max_total {
            break;
        }
        let label = format!("{}:{page_idx}", params.label_prefix);
        let page = execute_read_snapshot_op(
            deps,
            ctx,
            table_id,
            StorageTableOperationView::RangeScan {
                start_key_inclusive: StorageTableKeyView::Bytes64Key(cursor),
                end_key_inclusive: StorageTableKeyView::Bytes64Key(end_bytes),
                max_records: page_limit,
            },
            label.as_bytes(),
            unconsumed,
        )
        .await?;
        let returned_count = page.len();
        let mut last_key: Option<[u8; 64]> = None;
        for (raw_key, meta) in page {
            last_key = Some(raw_key);
            collected.push((raw_key, meta));
            if collected.len() >= params.max_total {
                break;
            }
        }
        if returned_count < MAX_SNAPSHOT_RETURNED_RECORDS {
            break;
        }
        let Some(prev) = last_key else {
            break;
        };
        let Some(next) = increment_bytes64_key(prev) else {
            break;
        };
        cursor = next;
    }
    Ok(collected)
}

pub(super) async fn load_active_settings(
    deps: &SettingsCatalogueDeps,
    ctx: &StorageExecContext,
    label_prefix: &str,
    unconsumed: &mut Option<SettingsSingleUseRecoveryInput>,
) -> Result<BTreeMap<SettingIdentifier, StoredSettingRecord>, SettingsCatalogueError> {
    let (start, end) = namespace_range_bounds(
        SettingsStorageKeyNamespace::ActiveSettingEntry,
        ctx.schema_version,
    );
    let rows = range_scan_rows(
        deps,
        ctx,
        RangeScanParams {
            table_id: StorageTableId::Settings,
            start_key: start,
            end_key: end,
            max_total: crate::declaration::SETTINGS_CATALOGUE_COUNT.saturating_add(16),
            label_prefix,
        },
        unconsumed,
    )
    .await?;
    let mut map = BTreeMap::new();
    for (_key, meta) in rows {
        let decoded = match decode_stored_setting_row(&meta) {
            Ok(rec) => rec,
            Err(cause) => {
                return Err(ctx.local_error(
                    None,
                    Some(StorageTableId::Settings),
                    cause,
                    unconsumed.take(),
                ));
            }
        };
        map.insert(decoded.setting, decoded);
    }
    Ok(map)
}
