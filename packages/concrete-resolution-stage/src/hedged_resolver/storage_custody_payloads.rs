//! Production inner-port payload builders for storage and custody calls inside [`super`].

use boundary_wrappers::idempotency_primitives::{InputFingerprint, StageIdempotencyKey};
use custody_port::call::{CustodyCallParams, CustodyCallPayload};
use custody_port::declaration::RecipientEnvelopeAlgebra;
use custody_port::port::{
    CustodyFamilyInput, CustodyInvocationEnvelope, CustodyReadQuery, ReadCustodiedMaterialRequest,
};
use protocol_products::deployment_identity::{
    DeploymentId, DeploymentIdReceiptParams, PrincipalIdFormDescriptor,
};
use protocol_products::merkle_commitment::CtMerkle512Root;
use resolution_stage_port::declaration::{
    ResolutionOperatingMode, ResolutionStageDeclarationError,
};
use storage_port::call::StorageCallParams;
use storage_port::declaration::{
    STORAGE_BYTES64_WIDTH, StoragePlanParams, StoragePlanParamsConstructorParams,
    StorageSchemaVersion, StorageStageOperationPlan, StorageTableId, StorageTableKeyView,
    StorageTableOperationView, StorageTableRecordView, StorageTableSchemaForm,
    StorageTransactionFencingView, StorageTransactionForm, StorageTransactionMode,
    StorageTransactionRequestConstructorParams, StorageTransactionRequestProduct,
    StorageTransactionRequestView, TransactionalMetadataRecordView,
};
use storage_port::error::{EmptyStorageUnconsumedInputsParams, StorageUnconsumedInputs};
use storage_port::port::{
    StorageInput, StorageInvocationEnvelope, StoragePayload, StorageTransactionInvocationInputs,
    StorageTransactionInvocationInputsParts,
};

use crate::error::HedgedResolutionError;

fn mode_mismatch_err() -> HedgedResolutionError {
    HedgedResolutionError::StageDeclaration(Box::new(
        ResolutionStageDeclarationError::OperatingModePolicyPresenceMismatch {
            operating_mode: ResolutionOperatingMode::DefaultHedged,
        },
    ))
}

/// Builds a `ReadOnlySnapshot` storage payload checking whether local ciphertext exists for `target_root`.
pub(super) fn build_storage_local_ciphertext_read_payload(
    target_root: CtMerkle512Root,
    storage_params: &StorageCallParams,
    idempotency_key: StageIdempotencyKey,
) -> Result<(StorageCallParams, StoragePayload), HedgedResolutionError> {
    let table_schema = StorageTableSchemaForm::Resolutions {
        schema_version: StorageSchemaVersion::V1,
    };
    let read_plan = StoragePlanParams::try_new(StoragePlanParamsConstructorParams {
        operation_plan: StorageStageOperationPlan::Transaction {
            expected_table_schema: table_schema,
            required_mode: StorageTransactionMode::ReadOnlySnapshot,
            requires_fencing_token: false,
            max_batch_operations: 1_u16,
        },
    })
    .map_err(|_| mode_mismatch_err())?;
    let read_params = StorageCallParams {
        identifier: storage_params.identifier,
        plan_params: read_plan,
    };
    let tx_form = StorageTransactionForm::ReadSnapshot { table_schema };
    let key = StorageTableKeyView::Bytes64Key(target_root.to_bytes());
    let request =
        StorageTransactionRequestProduct::try_new(StorageTransactionRequestConstructorParams {
            form: tx_form,
            view: StorageTransactionRequestView {
                fencing: StorageTransactionFencingView::ReadOnly,
                operations: vec![StorageTableOperationView::GetByKey { key }],
            },
        })
        .map_err(|_| mode_mismatch_err())?;
    let inputs =
        StorageTransactionInvocationInputs::from_parts(StorageTransactionInvocationInputsParts {
            request,
            attached_single_use_inputs: StorageUnconsumedInputs::from_empty(
                EmptyStorageUnconsumedInputsParams,
            ),
        });
    Ok((
        read_params,
        StoragePayload {
            idempotency_key,
            fencing_token: None,
            input_fingerprint: None,
            envelope: StorageInvocationEnvelope::Fresh(StorageInput::Transaction(inputs)),
        },
    ))
}

/// Builds an atomic write storage payload persisting a dead-root marker for `deployment_id`.
pub(super) fn build_storage_mark_dead_root_payload(
    deployment_id: DeploymentId,
    storage_params: &StorageCallParams,
    idempotency_key: StageIdempotencyKey,
    input_fingerprint: InputFingerprint,
) -> Result<StoragePayload, HedgedResolutionError> {
    let table_schema = match storage_params.plan_params.operation_plan() {
        StorageStageOperationPlan::Transaction {
            expected_table_schema,
            ..
        } => expected_table_schema,
        StorageStageOperationPlan::Checkpoint { .. } => StorageTableSchemaForm::Resolutions {
            schema_version: StorageSchemaVersion::V1,
        },
    };
    let tx_form = StorageTransactionForm::AtomicWrite { table_schema };
    let dep_view = deployment_id
        .decode_receipt(DeploymentIdReceiptParams {
            accepted_form: deployment_id.form_descriptor(),
        })
        .map_err(|_| mode_mismatch_err())?;
    let mut key_bytes = [0_u8; STORAGE_BYTES64_WIDTH];
    key_bytes.copy_from_slice(&dep_view.bytes);
    let record =
        StorageTableRecordView::TransactionalMetadata(Box::new(TransactionalMetadataRecordView {
            record_schema_version: StorageSchemaVersion::V1,
            settlement_tier: None,
            stage_idempotency_key: (table_schema.table_id() == StorageTableId::Jobs)
                .then_some(idempotency_key),
            updated_at_unix_millis: 1_700_000_000_000_u64,
            canonical_data_bytes: b"DEPLOYMENT_DEAD".to_vec(),
        }));
    let request =
        StorageTransactionRequestProduct::try_new(StorageTransactionRequestConstructorParams {
            form: tx_form,
            view: StorageTransactionRequestView {
                fencing: StorageTransactionFencingView::StageIdempotent {
                    idempotency_key,
                    input_fingerprint,
                },
                operations: vec![StorageTableOperationView::UpsertRecord {
                    key: StorageTableKeyView::Bytes64Key(key_bytes),
                    record,
                }],
            },
        })
        .map_err(|_| mode_mismatch_err())?;
    let inputs =
        StorageTransactionInvocationInputs::from_parts(StorageTransactionInvocationInputsParts {
            request,
            attached_single_use_inputs: StorageUnconsumedInputs::from_empty(
                EmptyStorageUnconsumedInputsParams,
            ),
        });
    Ok(StoragePayload {
        idempotency_key,
        fencing_token: None,
        input_fingerprint: Some(input_fingerprint),
        envelope: StorageInvocationEnvelope::Fresh(StorageInput::Transaction(inputs)),
    })
}

/// Builds a `ReadCustodiedMaterial` custody payload checking for a held recipient credential.
pub(super) fn build_custody_read_payload(
    _custody_params: &CustodyCallParams,
    idempotency_key: StageIdempotencyKey,
) -> CustodyCallPayload {
    CustodyCallPayload {
        idempotency_key,
        envelope: CustodyInvocationEnvelope::Fresh(Box::new(
            CustodyFamilyInput::ReadCustodiedMaterial(Box::new(ReadCustodiedMaterialRequest {
                principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
                expected_blob_header: None,
                query: CustodyReadQuery::RecipientEnvelopeSecret {
                    recipient_algebra: RecipientEnvelopeAlgebra::ModuleLweCat5,
                },
            })),
        )),
    }
}
