//! Frame normalization and `CompareAndSwapRecord` plus `CreateCheckpoint`/`PrepareMigration` prerequisite staging
//! for [`super`]'s producer-contract and consumer-contract runners.

use std::collections::{BTreeMap, BTreeSet};

use crate::declaration::{
    DecodeSingleUseStorageCheckpointTicketParams, DecodeStorageCheckpointRequestParams,
    DecodeStorageTransactionRequestParams, STORAGE_PRESENCE_NONCE_BYTES,
    SingleUseCheckpointTicketView, SingleUseStorageCheckpointTicket,
    SingleUseStorageCheckpointTicketConstructorParams, StorageCheckpointForm,
    StorageCheckpointRequestConstructorParams, StorageCheckpointRequestProduct,
    StorageCheckpointRequestView, StorageDeclaration, StoragePlanParams,
    StoragePlanParamsConstructorParams, StorageStageOperationPlan, StorageTableOperationView,
    StorageTableRecordView, StorageTableSchemaForm, StorageTransactionFencingView,
    StorageTransactionForm, StorageTransactionRequestConstructorParams,
    StorageTransactionRequestProduct, StorageTransactionRequestView,
};

use super::interface_contract::{
    ContractCallCursor, InternalNormalizedCpReturn, InternalNormalizedTxReturn,
    InternalPlanDrawReturn, InternalTicketDrawReturn, NormalizedCheckpointInvocation,
    NormalizedTransactionInvocation,
};

pub(super) fn plan_for_transaction_form(
    form: StorageTransactionForm,
    max_batch_operations: u16,
) -> InternalPlanDrawReturn {
    StoragePlanParams::try_new(StoragePlanParamsConstructorParams {
        operation_plan: StorageStageOperationPlan::Transaction {
            expected_table_schema: form.table_schema(),
            required_mode: form.mode(),
            requires_fencing_token: form.requires_fencing_token(),
            max_batch_operations,
        },
    })
    .map_err(|err| format!("StoragePlanParams::try_new failed for transaction: {err}"))
}

pub(super) fn plan_for_checkpoint_form(form: StorageCheckpointForm) -> InternalPlanDrawReturn {
    StoragePlanParams::try_new(StoragePlanParamsConstructorParams {
        operation_plan: StorageStageOperationPlan::Checkpoint {
            target_store_root: form.store_root(),
            operation_kind: form.operation_kind(),
            source_or_active_version: form.source_or_active_version(),
            target_version: form.target_version(),
        },
    })
    .map_err(|err| format!("StoragePlanParams::try_new failed for checkpoint: {err}"))
}

pub(super) fn normalize_transaction_invocation(
    cursor: &mut ContractCallCursor,
    declaration: &StorageDeclaration,
    form: StorageTransactionForm,
    generated: &StorageTransactionRequestProduct,
) -> InternalNormalizedTxReturn {
    let decoded = generated
        .decode_receipt(DecodeStorageTransactionRequestParams {
            accepted_form: form,
        })
        .map_err(|err| format!("generated transaction request failed decode_receipt: {err}"))?;
    let max_ops = declaration.max_operations_per_transaction();
    let max_ops_usize = usize::from(max_ops);
    let mut operations = decoded.view.operations;
    operations.truncate(max_ops_usize.max(1));

    let mut running_keys: BTreeMap<Vec<u8>, Option<StorageTableRecordView>> = BTreeMap::new();
    let mut staging_ops: Vec<StorageTableOperationView> = Vec::new();

    for op in &mut operations {
        match op {
            StorageTableOperationView::GetByKey { .. }
            | StorageTableOperationView::RangeScan { .. } => {}
            StorageTableOperationView::UpsertRecord { key, record } => {
                let sort_bytes = key
                    .canonical_sort_bytes()
                    .map_err(|err| format!("key canonical_sort_bytes failed: {err}"))?;
                running_keys.insert(sort_bytes, Some(record.clone()));
            }
            StorageTableOperationView::DeleteByKey { key } => {
                let sort_bytes = key
                    .canonical_sort_bytes()
                    .map_err(|err| format!("key canonical_sort_bytes failed: {err}"))?;
                running_keys.insert(sort_bytes, None);
            }
            StorageTableOperationView::CompareAndSwapRecord {
                key,
                expected_existing,
                replacement,
            } => {
                let sort_bytes = key
                    .canonical_sort_bytes()
                    .map_err(|err| format!("key canonical_sort_bytes failed: {err}"))?;
                if let Some(current) = running_keys.get(&sort_bytes) {
                    *expected_existing = current.clone();
                } else {
                    let stage_op = match expected_existing {
                        Some(record) => StorageTableOperationView::UpsertRecord {
                            key: key.clone(),
                            record: record.clone(),
                        },
                        None => StorageTableOperationView::DeleteByKey { key: key.clone() },
                    };
                    staging_ops.push(stage_op);
                }
                running_keys.insert(sort_bytes, Some(replacement.clone()));
            }
        }
    }

    let plan_params = plan_for_transaction_form(form, max_ops)?;

    let (
        prerequisite_request,
        prerequisite_idempotency_key,
        prerequisite_fencing_token,
        prerequisite_fingerprint,
    ) = if staging_ops.is_empty() {
        (None, None, None, None)
    } else {
        let stage_key = cursor.next_admitted_stage_key()?;
        let stage_fp = cursor.next_fingerprint(0x11_u8)?;
        let (stage_fencing, stage_tok_opt) = if form.requires_fencing_token() {
            let tok = cursor.next_fencing_token()?;
            (
                StorageTransactionFencingView::LeaseFenced {
                    idempotency_key: stage_key,
                    fencing_token: tok,
                    input_fingerprint: stage_fp,
                },
                Some(tok),
            )
        } else {
            (
                StorageTransactionFencingView::StageIdempotent {
                    idempotency_key: stage_key,
                    input_fingerprint: stage_fp,
                },
                None,
            )
        };
        let prereq_product =
            StorageTransactionRequestProduct::try_new(StorageTransactionRequestConstructorParams {
                form,
                view: StorageTransactionRequestView {
                    fencing: stage_fencing,
                    operations: staging_ops,
                },
            })
            .map_err(|err| format!("prerequisite CAS staging transaction try_new failed: {err}"))?;
        (
            Some(prereq_product),
            Some(stage_key),
            stage_tok_opt,
            Some(stage_fp),
        )
    };

    let target_key = cursor.next_admitted_stage_key()?;
    let (target_fencing_view, target_tok_opt, target_fp_opt) = match form {
        StorageTransactionForm::ReadSnapshot { .. } => {
            (StorageTransactionFencingView::ReadOnly, None, None)
        }
        StorageTransactionForm::AtomicWrite { .. } => {
            let fp = cursor.next_fingerprint(0x22_u8)?;
            (
                StorageTransactionFencingView::StageIdempotent {
                    idempotency_key: target_key,
                    input_fingerprint: fp,
                },
                None,
                Some(fp),
            )
        }
        StorageTransactionForm::LeaseFencedAtomicWrite { .. } => {
            let tok = cursor.next_fencing_token()?;
            let fp = cursor.next_fingerprint(0x33_u8)?;
            (
                StorageTransactionFencingView::LeaseFenced {
                    idempotency_key: target_key,
                    fencing_token: tok,
                    input_fingerprint: fp,
                },
                Some(tok),
                Some(fp),
            )
        }
    };

    let target_request =
        StorageTransactionRequestProduct::try_new(StorageTransactionRequestConstructorParams {
            form,
            view: StorageTransactionRequestView {
                fencing: target_fencing_view,
                operations,
            },
        })
        .map_err(|err| format!("normalized transaction request try_new failed: {err}"))?;

    Ok(NormalizedTransactionInvocation {
        plan_params,
        prerequisite_request,
        prerequisite_idempotency_key,
        prerequisite_fencing_token,
        prerequisite_fingerprint,
        target_request,
        target_idempotency_key: target_key,
        target_fencing_token: target_tok_opt,
        target_fingerprint: target_fp_opt,
    })
}

pub(super) fn select_scoped_checkpoint_table_schemas(
    declaration: &StorageDeclaration,
    checkpoint_form: StorageCheckpointForm,
    candidate_schemas: &BTreeSet<StorageTableSchemaForm>,
) -> BTreeSet<StorageTableSchemaForm> {
    let target_root = checkpoint_form.store_root();
    let expected_ver = checkpoint_form.source_or_active_version();
    let root_and_ver: BTreeSet<StorageTableSchemaForm> = declaration
        .accepted_table_schemas()
        .iter()
        .copied()
        .filter(|s| s.store_root() == target_root && s.schema_version() == expected_ver)
        .collect();
    if !root_and_ver.is_empty() {
        let intersected: BTreeSet<StorageTableSchemaForm> = candidate_schemas
            .intersection(&root_and_ver)
            .copied()
            .collect();
        if !intersected.is_empty() {
            return intersected;
        }
        let wanted = candidate_schemas.len().clamp(1, root_and_ver.len());
        return root_and_ver.into_iter().take(wanted).collect();
    }

    let ver_only: BTreeSet<StorageTableSchemaForm> = declaration
        .accepted_table_schemas()
        .iter()
        .copied()
        .filter(|s| s.schema_version() == expected_ver)
        .collect();
    if !ver_only.is_empty() {
        let intersected: BTreeSet<StorageTableSchemaForm> =
            candidate_schemas.intersection(&ver_only).copied().collect();
        if !intersected.is_empty() {
            return intersected;
        }
        let wanted = candidate_schemas.len().clamp(1, ver_only.len());
        return ver_only.into_iter().take(wanted).collect();
    }

    candidate_schemas.clone()
}

pub(super) const fn mutating_prerequisite_for_checkpoint(
    checkpoint_form: StorageCheckpointForm,
) -> Option<StorageCheckpointForm> {
    match checkpoint_form {
        StorageCheckpointForm::CreateCheckpoint { .. }
        | StorageCheckpointForm::PrepareMigration { .. } => None,
        StorageCheckpointForm::VerifyCheckpoint {
            store_root,
            schema_version,
        } => Some(StorageCheckpointForm::CreateCheckpoint {
            store_root,
            schema_version,
        }),
        StorageCheckpointForm::RollbackCheckpoint {
            store_root,
            target_version,
        } => Some(StorageCheckpointForm::CreateCheckpoint {
            store_root,
            schema_version: target_version,
        }),
        StorageCheckpointForm::CommitMigration {
            store_root,
            source_version,
            target_version,
        } => Some(StorageCheckpointForm::PrepareMigration {
            store_root,
            source_version,
            target_version,
        }),
    }
}

pub(super) fn reconstruct_ticket_from_view(
    checkpoint_form: StorageCheckpointForm,
    view: SingleUseCheckpointTicketView,
) -> InternalTicketDrawReturn {
    SingleUseStorageCheckpointTicket::try_new(SingleUseStorageCheckpointTicketConstructorParams {
        checkpoint_form,
        view,
    })
    .map_err(|err| format!("SingleUseStorageCheckpointTicket::try_new failed: {err}"))
}

fn derive_distinct_presence_nonce(
    nonce: [u8; STORAGE_PRESENCE_NONCE_BYTES],
) -> [u8; STORAGE_PRESENCE_NONCE_BYTES] {
    let mut alt = nonce;
    alt[0] ^= 0x5A_u8;
    if alt == [0_u8; STORAGE_PRESENCE_NONCE_BYTES] {
        alt[0] = 0x5A_u8;
    }
    alt
}

pub(super) fn normalize_checkpoint_invocation(
    cursor: &mut ContractCallCursor,
    declaration: &StorageDeclaration,
    form: StorageCheckpointForm,
    generated_request: &StorageCheckpointRequestProduct,
    generated_ticket: Option<&SingleUseStorageCheckpointTicket>,
) -> InternalNormalizedCpReturn {
    let decoded_req = generated_request
        .decode_receipt(DecodeStorageCheckpointRequestParams {
            accepted_form: form,
        })
        .map_err(|err| format!("generated checkpoint request failed decode_receipt: {err}"))?;
    let target_ticket_view = if form.requires_single_use_ticket() {
        let Some(ticket) = generated_ticket else {
            return Err(String::from(
                "missing generated migration ticket for ticket-bearing checkpoint form",
            ));
        };
        let view = ticket
            .decode_receipt(DecodeSingleUseStorageCheckpointTicketParams {
                accepted_form: form,
            })
            .map_err(|err| format!("generated migration ticket failed decode_receipt: {err}"))?;
        Some(view)
    } else {
        None
    };

    let scoped_schemas =
        select_scoped_checkpoint_table_schemas(declaration, form, &decoded_req.view.table_schemas);
    let checkpoint_id_bytes64 = cursor.next_checkpoint_id();
    let wants_fencing = decoded_req.view.fencing_token.is_some();

    let prerequisite_form = mutating_prerequisite_for_checkpoint(form);
    let prerequisite_accepted = match prerequisite_form {
        None => true,
        Some(prereq) => declaration.accepted_checkpoint_forms().contains(&prereq),
    };

    let (
        prerequisite_plan,
        prerequisite_request,
        prerequisite_ticket_view,
        prerequisite_idempotency_key,
        prerequisite_fencing_token,
        prerequisite_fingerprint,
    ) = match prerequisite_form {
        Some(prereq) if prerequisite_accepted => {
            let prereq_plan = plan_for_checkpoint_form(prereq)?;
            let prereq_key = cursor.next_admitted_stage_key()?;
            let prereq_tok = if wants_fencing {
                Some(cursor.next_fencing_token()?)
            } else {
                None
            };
            let prereq_fp = cursor.next_fingerprint(0x44_u8)?;
            let prereq_req = StorageCheckpointRequestProduct::try_new(
                StorageCheckpointRequestConstructorParams {
                    form: prereq,
                    view: StorageCheckpointRequestView {
                        idempotency_key: prereq_key,
                        fencing_token: prereq_tok,
                        input_fingerprint: prereq_fp,
                        checkpoint_id_bytes64,
                        requested_at_unix_millis: decoded_req.view.requested_at_unix_millis,
                        table_schemas: scoped_schemas.clone(),
                    },
                },
            )
            .map_err(|err| format!("prerequisite checkpoint request try_new failed: {err}"))?;
            let prereq_ticket_view = if prereq.requires_single_use_ticket() {
                let Some(target_tv) = target_ticket_view else {
                    return Err(String::from(
                        "missing target ticket view for CommitMigration",
                    ));
                };
                Some(SingleUseCheckpointTicketView {
                    presence_nonce: derive_distinct_presence_nonce(target_tv.presence_nonce),
                    migration_target_commitment: target_tv.migration_target_commitment,
                    issued_at_unix_millis: target_tv.issued_at_unix_millis,
                })
            } else {
                None
            };
            (
                Some(prereq_plan),
                Some(prereq_req),
                prereq_ticket_view,
                Some(prereq_key),
                prereq_tok,
                Some(prereq_fp),
            )
        }
        Some(_) | None => (None, None, None, None, None, None),
    };

    let target_plan = plan_for_checkpoint_form(form)?;
    let target_key = cursor.next_admitted_stage_key()?;
    let target_tok = if wants_fencing {
        Some(cursor.next_fencing_token()?)
    } else {
        None
    };
    let target_fp = cursor.next_fingerprint(0x55_u8)?;
    let target_request =
        StorageCheckpointRequestProduct::try_new(StorageCheckpointRequestConstructorParams {
            form,
            view: StorageCheckpointRequestView {
                idempotency_key: target_key,
                fencing_token: target_tok,
                input_fingerprint: target_fp,
                checkpoint_id_bytes64,
                requested_at_unix_millis: decoded_req.view.requested_at_unix_millis,
                table_schemas: scoped_schemas,
            },
        })
        .map_err(|err| format!("normalized checkpoint request try_new failed: {err}"))?;

    Ok(NormalizedCheckpointInvocation {
        prerequisite_form,
        prerequisite_accepted,
        prerequisite_plan,
        prerequisite_request,
        prerequisite_ticket_view,
        prerequisite_idempotency_key,
        prerequisite_fencing_token,
        prerequisite_fingerprint,
        target_plan,
        target_request,
        target_ticket_view,
        target_idempotency_key: target_key,
        target_fencing_token: target_tok,
        target_fingerprint: target_fp,
    })
}
