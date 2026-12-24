//! Batched atomic transactional writes (`<= MAX_TRANSACTION_OPERATIONS` = `16`) over `storage-port`
//! with deterministic child idempotency keys, `InputFingerprint`, and single-use custody handoff in [`super`].

use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use storage_port::call::StorageCallParams;
use storage_port::declaration::{
    DecodeStorageTransactionResponseParams, MAX_TRANSACTION_OPERATIONS,
    MAX_TRANSACTION_OPERATIONS_U16, StoragePlanParams, StoragePlanParamsConstructorParams,
    StorageStageOperationPlan, StorageTableId, StorageTableKeyView, StorageTableOperationView,
    StorageTableRecordView, StorageTransactionFencingView, StorageTransactionForm,
    StorageTransactionMode, StorageTransactionRequestConstructorParams,
    StorageTransactionRequestProduct, StorageTransactionRequestView, StorageTransactionResultForm,
};
use storage_port::error::{
    EmptyStorageUnconsumedInputsParams, SingleStorageUnconsumedInputParams, StorageSingleUseInput,
    StorageUnconsumedInputs,
};
use storage_port::port::{
    StorageInput, StorageInvocationEnvelope, StorageOutput, StoragePayload,
    StorageTransactionInvocationInputs, StorageTransactionInvocationInputsParts,
};

use crate::error::{
    SettingsCatalogueError, SettingsDocumentParseFailureKind, SettingsLocalRefusalCause,
    SettingsSingleUseRecoveryInput,
};

use super::interface::SettingsCatalogueDeps;
use super::storage_ops::StorageExecContext;

pub(super) async fn commit_batched_ops(
    deps: &SettingsCatalogueDeps,
    ctx: &StorageExecContext,
    table_id: StorageTableId,
    ops: Vec<StorageTableOperationView>,
    label_prefix: &str,
    mut custody_nonce: Option<SingleUseWrapper>,
) -> Result<(), SettingsCatalogueError> {
    if ops.is_empty() {
        return Ok(());
    }
    let table_schema = ctx.table_schema_for(table_id);
    let (tx_form, requires_fencing) = match ctx.fencing_token {
        Some(_) => (
            StorageTransactionForm::LeaseFencedAtomicWrite { table_schema },
            true,
        ),
        None => (StorageTransactionForm::AtomicWrite { table_schema }, false),
    };
    let res_form = StorageTransactionResultForm::from_request_form(tx_form);
    let plan_params = match StoragePlanParams::try_new(StoragePlanParamsConstructorParams {
        operation_plan: StorageStageOperationPlan::Transaction {
            expected_table_schema: table_schema,
            required_mode: StorageTransactionMode::ReadWriteAtomic,
            requires_fencing_token: requires_fencing,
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
                custody_nonce.map(SettingsSingleUseRecoveryInput::PresenceConfirmationNonce),
            ));
        }
    };

    for (batch_idx, chunk) in ops.chunks(MAX_TRANSACTION_OPERATIONS).enumerate() {
        let label = format!("{label_prefix}:{batch_idx}");
        let child_key = match ctx.derive_child_key(label.as_bytes()) {
            Ok(k) => k,
            Err(cause) => {
                return Err(ctx.local_error(
                    None,
                    Some(table_id),
                    cause,
                    custody_nonce.map(SettingsSingleUseRecoveryInput::PresenceConfirmationNonce),
                ));
            }
        };
        let mut fp_buf = label.as_bytes().to_vec();
        for op in chunk {
            match op {
                StorageTableOperationView::UpsertRecord { key, record } => {
                    if let StorageTableKeyView::Bytes64Key(k) = key {
                        fp_buf.extend_from_slice(k);
                    }
                    if let StorageTableRecordView::PrincipalScopedMetadata(m) = record {
                        fp_buf.extend_from_slice(&m.canonical_data_bytes);
                    }
                }
                StorageTableOperationView::DeleteByKey { key } => {
                    if let StorageTableKeyView::Bytes64Key(k) = key {
                        fp_buf.extend_from_slice(k);
                    }
                }
                StorageTableOperationView::GetByKey { .. }
                | StorageTableOperationView::RangeScan { .. }
                | StorageTableOperationView::CompareAndSwapRecord { .. } => {}
            }
        }
        let fp = match StorageExecContext::fingerprint_bytes(&fp_buf) {
            Ok(f) => f,
            Err(cause) => {
                return Err(ctx.local_error(
                    None,
                    Some(table_id),
                    cause,
                    custody_nonce.map(SettingsSingleUseRecoveryInput::PresenceConfirmationNonce),
                ));
            }
        };
        let fencing = match ctx.fencing_token {
            Some(token) => StorageTransactionFencingView::LeaseFenced {
                idempotency_key: child_key,
                fencing_token: token,
                input_fingerprint: fp,
            },
            None => StorageTransactionFencingView::StageIdempotent {
                idempotency_key: child_key,
                input_fingerprint: fp,
            },
        };
        let request = match StorageTransactionRequestProduct::try_new(
            StorageTransactionRequestConstructorParams {
                form: tx_form,
                view: StorageTransactionRequestView {
                    fencing,
                    operations: chunk.to_vec(),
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
                    custody_nonce.map(SettingsSingleUseRecoveryInput::PresenceConfirmationNonce),
                ));
            }
        };
        let attached = match custody_nonce.take() {
            Some(wrapper) => {
                StorageUnconsumedInputs::from_single_input(SingleStorageUnconsumedInputParams {
                    input: StorageSingleUseInput::BoundaryWrapper(wrapper),
                })
            }
            None => StorageUnconsumedInputs::from_empty(EmptyStorageUnconsumedInputsParams),
        };
        let output = match (deps.call_storage)(
            &deps.storage_call_deps,
            StorageCallParams {
                identifier: ctx.storage_identifier,
                plan_params,
            },
            StoragePayload {
                idempotency_key: child_key,
                fencing_token: ctx.fencing_token,
                input_fingerprint: Some(fp),
                envelope: StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
                    StorageTransactionInvocationInputs::from_parts(
                        StorageTransactionInvocationInputsParts {
                            request,
                            attached_single_use_inputs: attached,
                        },
                    ),
                )),
            },
        )
        .await
        {
            Ok(out) => out,
            Err(err) => {
                let remaining =
                    custody_nonce.map(SettingsSingleUseRecoveryInput::PresenceConfirmationNonce);
                return Err(ctx.map_storage_error(None, table_id, err, remaining));
            }
        };
        let StorageOutput::Transaction(product) = output else {
            return Err(ctx.local_error(
                None,
                Some(table_id),
                SettingsLocalRefusalCause::DocumentParseFailure {
                    kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
                    setting: None,
                },
                None,
            ));
        };
        if product
            .decode_receipt(DecodeStorageTransactionResponseParams {
                accepted_form: res_form,
                expected_request_form: Some(tx_form),
            })
            .is_err()
        {
            return Err(ctx.local_error(
                None,
                Some(table_id),
                SettingsLocalRefusalCause::DocumentParseFailure {
                    kind: SettingsDocumentParseFailureKind::MalformedJsonSyntax,
                    setting: None,
                },
                None,
            ));
        }
    }
    Ok(())
}
