//! `storage-port` family-call helpers strictly targeting `StorageTableId::CasIndex` (`PlaintextCas`) for [`super`].

use boundary_wrappers::idempotency_primitives::{
    InputFingerprint, InputFingerprintConstructorParams, StageIdempotencyKey,
    StageIdempotencyKeyConstructorParams,
};
use boundary_wrappers::secret_wrapper::KeyedDigest;
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use cas_port::declaration::CasOperationKind;
use cas_port::error::CasError;
use protocol_products::merkle_commitment::CtMerkle512Root;
use storage_port::call::{StorageCallParams, call_storage};
use storage_port::declaration::{
    CasIndexRecordView, DecodeStorageTransactionResponseParams, MAX_TRANSACTION_OPERATIONS_U16,
    StoragePlanParams, StoragePlanParamsConstructorParams, StorageSchemaVersion,
    StorageStageOperationPlan, StorageTableKeyView, StorageTableOperationView,
    StorageTableRecordView, StorageTableSchemaForm, StorageTransactionFencingView,
    StorageTransactionForm, StorageTransactionMode, StorageTransactionRequestConstructorParams,
    StorageTransactionRequestProduct, StorageTransactionRequestView,
    StorageTransactionResponseView, StorageTransactionResultForm,
};
use storage_port::error::{EmptyStorageUnconsumedInputsParams, StorageUnconsumedInputs};
use storage_port::port::{
    StorageInput, StorageInvocationEnvelope, StorageOutput, StoragePayload,
    StorageTransactionInvocationInputs, StorageTransactionInvocationInputsParts,
};

use super::inner_calls::{await_inner_call_with_deadline, lift_storage_error};
use super::interface::FilesystemCasAdapter;

fn derive_sub_stage_key(base: StageIdempotencyKey, salt: u8) -> StageIdempotencyKey {
    let mut digest = *base.stage_identity_digest();
    digest[0] ^= salt;
    if digest == [0_u8; 64] {
        digest[0] = salt.max(1);
    }
    StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
        scope_kind: base.scope_kind(),
        correlation_id: *base.correlation_id(),
        stage_identity_digest: digest,
        issued_at_unix_millis: base.issued_at_unix_millis(),
    })
    .unwrap_or(base)
}

/// Performs a read-only `GetByKey` lookup in `StorageTableId::CasIndex` via `call_storage` (`PR-05`, `PR-06`).
pub(super) async fn invoke_storage_get_cas_index(
    adapter: &FilesystemCasAdapter,
    operation: CasOperationKind,
    stage_key: StageIdempotencyKey,
    verified_root: CtMerkle512Root,
) -> Result<Option<CasIndexRecordView>, Box<CasError>> {
    let cas_schema = StorageTableSchemaForm::CasIndex {
        schema_version: StorageSchemaVersion::V1,
    };
    let req_form = StorageTransactionForm::ReadSnapshot {
        table_schema: cas_schema,
    };
    let res_form = StorageTransactionResultForm::from_request_form(req_form);
    let request =
        StorageTransactionRequestProduct::try_new(StorageTransactionRequestConstructorParams {
            form: req_form,
            view: StorageTransactionRequestView {
                fencing: StorageTransactionFencingView::ReadOnly,
                operations: vec![StorageTableOperationView::GetByKey {
                    key: StorageTableKeyView::CasAssetRoot(verified_root.into_merkle_root()),
                }],
            },
        })
        .unwrap_or_else(|_| unreachable!());
    let plan_params = StoragePlanParams::try_new(StoragePlanParamsConstructorParams {
        operation_plan: StorageStageOperationPlan::Transaction {
            expected_table_schema: cas_schema,
            required_mode: StorageTransactionMode::ReadOnlySnapshot,
            requires_fencing_token: false,
            max_batch_operations: MAX_TRANSACTION_OPERATIONS_U16,
        },
    })
    .unwrap_or_else(|_| unreachable!());
    let payload = StoragePayload {
        idempotency_key: stage_key,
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
    };
    let call_fut = call_storage(
        &adapter.deps.storage_deps,
        StorageCallParams {
            identifier: adapter.deps.storage_identifier,
            plan_params,
        },
        payload,
    );
    let (storage_res, _) = await_inner_call_with_deadline(
        adapter.settings.call_deadline().as_duration(),
        operation,
        "storage",
        "read_cas_index",
        false,
        None,
        call_fut,
    )
    .await?;
    match storage_res {
        Ok(StorageOutput::Transaction(resp)) => {
            let decoded = resp
                .decode_receipt(DecodeStorageTransactionResponseParams {
                    accepted_form: res_form,
                    expected_request_form: Some(req_form),
                })
                .ok();
            let found = decoded.and_then(|d| match d.view {
                StorageTransactionResponseView::SnapshotRecords { records } => records
                    .into_iter()
                    .next()
                    .and_then(|entry| match entry.record {
                        StorageTableRecordView::CasIndex(view) => Some(*view),
                        StorageTableRecordView::CiphertextHolding(_)
                        | StorageTableRecordView::Entitlement(_)
                        | StorageTableRecordView::PrincipalScopedMetadata(_)
                        | StorageTableRecordView::TransactionalMetadata(_) => None,
                    }),
                StorageTransactionResponseView::CommittedWrite { .. } => None,
            });
            Ok(found)
        }
        Ok(StorageOutput::Checkpoint(_)) => Ok(None),
        Err(storage_err) => Err(lift_storage_error(operation, storage_err, false, None)),
    }
}

/// Bundled parameters for [`invoke_storage_mutate_cas_index`].
pub(super) struct StorageMutateCasIndexParams {
    pub(super) operation: CasOperationKind,
    pub(super) base_stage_key: StageIdempotencyKey,
    pub(super) sub_op_salt: u8,
    pub(super) verified_root: CtMerkle512Root,
    pub(super) upsert_record: Option<CasIndexRecordView>,
    pub(super) post_custody: bool,
    pub(super) ticket: Option<SingleUseWrapper>,
}

/// Upserts or deletes a `StorageTableId::CasIndex` row via `call_storage` (`PR-05`).
pub(super) async fn invoke_storage_mutate_cas_index(
    adapter: &FilesystemCasAdapter,
    params: StorageMutateCasIndexParams,
) -> Result<Option<SingleUseWrapper>, Box<CasError>> {
    let StorageMutateCasIndexParams {
        operation,
        base_stage_key,
        sub_op_salt,
        verified_root,
        upsert_record,
        post_custody,
        ticket,
    } = params;
    let stage_key = derive_sub_stage_key(base_stage_key, sub_op_salt);
    let cas_schema = StorageTableSchemaForm::CasIndex {
        schema_version: StorageSchemaVersion::V1,
    };
    let req_form = StorageTransactionForm::AtomicWrite {
        table_schema: cas_schema,
    };
    let mut fp_bytes = *verified_root.as_bytes();
    fp_bytes[0] ^= sub_op_salt;
    if fp_bytes == [0_u8; 64] {
        fp_bytes[0] = sub_op_salt.max(1);
    }
    let fp = InputFingerprint::try_new(InputFingerprintConstructorParams {
        digest: KeyedDigest { bytes: fp_bytes },
    })
    .unwrap_or_else(|_| unreachable!());
    let key = StorageTableKeyView::CasAssetRoot(verified_root.into_merkle_root());
    let op = match upsert_record {
        Some(record) => StorageTableOperationView::UpsertRecord {
            key,
            record: StorageTableRecordView::CasIndex(Box::new(record)),
        },
        None => StorageTableOperationView::DeleteByKey { key },
    };
    let request =
        StorageTransactionRequestProduct::try_new(StorageTransactionRequestConstructorParams {
            form: req_form,
            view: StorageTransactionRequestView {
                fencing: StorageTransactionFencingView::StageIdempotent {
                    idempotency_key: stage_key,
                    input_fingerprint: fp,
                },
                operations: vec![op],
            },
        })
        .unwrap_or_else(|_| unreachable!());
    let plan_params = StoragePlanParams::try_new(StoragePlanParamsConstructorParams {
        operation_plan: StorageStageOperationPlan::Transaction {
            expected_table_schema: cas_schema,
            required_mode: StorageTransactionMode::ReadWriteAtomic,
            requires_fencing_token: false,
            max_batch_operations: MAX_TRANSACTION_OPERATIONS_U16,
        },
    })
    .unwrap_or_else(|_| unreachable!());
    let payload = StoragePayload {
        idempotency_key: stage_key,
        fencing_token: None,
        input_fingerprint: Some(fp),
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
    };
    let call_fut = call_storage(
        &adapter.deps.storage_deps,
        StorageCallParams {
            identifier: adapter.deps.storage_identifier,
            plan_params,
        },
        payload,
    );
    let (storage_res, ticket) = await_inner_call_with_deadline(
        adapter.settings.call_deadline().as_duration(),
        operation,
        "storage",
        "write_cas_index",
        post_custody,
        ticket,
        call_fut,
    )
    .await?;
    match storage_res {
        Ok(_) => Ok(ticket),
        Err(storage_err) => Err(lift_storage_error(
            operation,
            storage_err,
            post_custody,
            ticket,
        )),
    }
}
