//! Implementation of [`super::StoragePortContractCheck::CheckpointVerifyRestoreAndSchemaMigrationLifecycle`].

use crate::declaration::{
    DecodeStorageCheckpointRequestParams, DecodeStorageCheckpointResponseParams,
    DecodeStorageTransactionResponseParams, MIN_STORAGE_UNIX_MILLIS, StorageCheckpointForm,
    StorageCheckpointInvocationInputs, StorageCheckpointRequestConstructorParams,
    StorageCheckpointRequestProduct, StorageCheckpointRequestView, StorageCheckpointResultForm,
    StorageKeyedRecordEntryView, StorageTableOperationView, StorageTableSchemaForm,
    StorageTransactionForm, StorageTransactionResponseView, StorageTransactionResultForm,
};
use crate::port::{StorageInput, StorageInvocationEnvelope, StorageOutput, StoragePayload};

use super::interface_contract::{
    InternalPortContractStepReturn, InternalPortEntriesReturn, MigrationLifecycleParams,
    PortCaseTarget, PortContractCallCursor, PortContractStepFailure, PortExecutionLeg,
    PortExpectedRefusalCheck, PortSampleDrawCoordinates, ReadWriteTablePair,
    StoragePortContractSubject,
};
use super::port_contract_checks::preferred_write_form_for_schema;
use super::port_contract_draws::{
    assert_port_refusal_with_recovery, build_coherent_tx_payload, draw_distinct_upsert_entries,
    draw_valid_cp_request, invoke_port_leg, plan_for_checkpoint, plan_for_transaction,
    select_scoped_checkpoint_schemas,
};
use super::port_contract_migration::verify_migration_ticket_lifecycle;

fn find_read_write_schema_for_root(
    target: PortCaseTarget<'_>,
    want_same_root: bool,
    store_root: crate::declaration::StorageRootIdentifier,
) -> Option<ReadWriteTablePair> {
    for &schema in target.member.declaration.accepted_table_schemas() {
        let matches_root = if want_same_root {
            schema.store_root() == store_root
        } else {
            schema.store_root() != store_root
        };
        if !matches_root {
            continue;
        }
        let read_form = StorageTransactionForm::ReadSnapshot {
            table_schema: schema,
        };
        if !target
            .member
            .declaration
            .accepted_transaction_forms()
            .contains(&read_form)
        {
            continue;
        }
        if let Some(write_form) = preferred_write_form_for_schema(target, schema) {
            return Some(ReadWriteTablePair { schema, write_form });
        }
    }
    None
}

async fn write_and_verify_single_entry(
    target: PortCaseTarget<'_>,
    cursor: &mut PortContractCallCursor,
    write_form: StorageTransactionForm,
    entry: &StorageKeyedRecordEntryView,
    tag: u8,
) -> InternalPortContractStepReturn {
    let max_ops = target.member.declaration.max_operations_per_transaction();
    let plan = plan_for_transaction(write_form, max_ops)?;
    let payload = build_coherent_tx_payload(
        cursor,
        write_form,
        vec![StorageTableOperationView::UpsertRecord {
            key: entry.key.clone(),
            record: entry.record.clone(),
        }],
        Vec::new(),
        tag,
    )?;
    invoke_port_leg(PortExecutionLeg::FamilyCall, target, plan, payload)
        .await
        .map_err(|err| format!("lifecycle table write failed: {err}"))?;
    Ok(())
}

async fn read_single_key_entries(
    target: PortCaseTarget<'_>,
    cursor: &mut PortContractCallCursor,
    schema: StorageTableSchemaForm,
    key: &crate::declaration::StorageTableKeyView,
) -> InternalPortEntriesReturn {
    let read_form = StorageTransactionForm::ReadSnapshot {
        table_schema: schema,
    };
    let max_ops = target.member.declaration.max_operations_per_transaction();
    let plan = plan_for_transaction(read_form, max_ops)?;
    let payload = build_coherent_tx_payload(
        cursor,
        read_form,
        vec![StorageTableOperationView::GetByKey { key: key.clone() }],
        Vec::new(),
        0x40_u8,
    )?;
    let out = invoke_port_leg(PortExecutionLeg::DirectPort, target, plan, payload)
        .await
        .map_err(|err| format!("lifecycle table read failed: {err}"))?;
    let StorageOutput::Transaction(resp) = out else {
        return Err(String::from(
            "expected Transaction output on lifecycle read",
        ));
    };
    let decoded = resp
        .decode_receipt(DecodeStorageTransactionResponseParams {
            accepted_form: StorageTransactionResultForm::SnapshotRecords {
                table_schema: schema,
            },
            expected_request_form: Some(read_form),
        })
        .map_err(|err| format!("lifecycle read decode failed: {err}"))?;
    let StorageTransactionResponseView::SnapshotRecords { records } = decoded.view else {
        return Err(String::from("expected SnapshotRecords view"));
    };
    Ok(records)
}

pub(super) async fn verify_checkpoint_restore_and_migration_lifecycle(
    target: PortCaseTarget<'_>,
    cursor: &mut PortContractCallCursor,
    subject: StoragePortContractSubject,
    draw: PortSampleDrawCoordinates<'_>,
) -> InternalPortContractStepReturn {
    let cp_form = match subject {
        StoragePortContractSubject::Checkpoint(form) => form,
        StoragePortContractSubject::TableSchema(schema) => {
            let Some(&form) = target
                .member
                .declaration
                .accepted_checkpoint_forms()
                .iter()
                .find(|f| f.store_root() == schema.store_root())
            else {
                return Ok(());
            };
            form
        }
        StoragePortContractSubject::Transaction(tx_form) => {
            let Some(&form) = target
                .member
                .declaration
                .accepted_checkpoint_forms()
                .iter()
                .find(|f| f.store_root() == tx_form.table_schema().store_root())
            else {
                return Ok(());
            };
            form
        }
    };
    if !target
        .member
        .declaration
        .accepted_checkpoint_forms()
        .contains(&cp_form)
    {
        return Ok(());
    }

    let generated_cp =
        draw_valid_cp_request(cp_form, draw.sample_seed, draw.case_index, draw.decisions)?;
    let decoded_cp = generated_cp
        .decode_receipt(DecodeStorageCheckpointRequestParams {
            accepted_form: cp_form,
        })
        .map_err(|err| format!("generated checkpoint decode_receipt failed: {err}"))?;
    let scoped_schemas = select_scoped_checkpoint_schemas(
        &target.member.declaration,
        cp_form,
        &decoded_cp.view.table_schemas,
    );
    let store_root = cp_form.store_root();
    let ver = cp_form.source_or_active_version();

    match cp_form {
        StorageCheckpointForm::CreateCheckpoint { .. }
        | StorageCheckpointForm::VerifyCheckpoint { .. }
        | StorageCheckpointForm::RollbackCheckpoint { .. } => {
            let create_form = StorageCheckpointForm::CreateCheckpoint {
                store_root,
                schema_version: ver,
            };
            let verify_form = StorageCheckpointForm::VerifyCheckpoint {
                store_root,
                schema_version: ver,
            };
            let rollback_form = StorageCheckpointForm::RollbackCheckpoint {
                store_root,
                target_version: ver,
            };
            let accepted_cps = target.member.declaration.accepted_checkpoint_forms();

            if accepted_cps.contains(&verify_form) || accepted_cps.contains(&rollback_form) {
                let unseeded_form = if accepted_cps.contains(&verify_form) {
                    verify_form
                } else {
                    rollback_form
                };
                let unseeded_plan = plan_for_checkpoint(unseeded_form)?;
                for leg in PortExecutionLeg::ALL {
                    let key = cursor.next_admitted_stage_key()?;
                    let fp = cursor.next_fingerprint(0x41_u8)?;
                    let req = StorageCheckpointRequestProduct::try_new(
                        StorageCheckpointRequestConstructorParams {
                            form: unseeded_form,
                            view: StorageCheckpointRequestView {
                                idempotency_key: key,
                                fencing_token: None,
                                input_fingerprint: fp,
                                checkpoint_id_bytes64: cursor.next_checkpoint_id(),
                                requested_at_unix_millis: MIN_STORAGE_UNIX_MILLIS,
                                table_schemas: scoped_schemas.clone(),
                            },
                        },
                    )
                    .map_err(|err| format!("unseeded cp try_new failed: {err}"))?;
                    assert_port_refusal_with_recovery(
                        target,
                        PortExpectedRefusalCheck {
                            leg,
                            plan_params: unseeded_plan,
                            payload: StoragePayload {
                                idempotency_key: key,
                                fencing_token: None,
                                input_fingerprint: Some(fp),
                                envelope: StorageInvocationEnvelope::Fresh(
                                    StorageInput::Checkpoint(StorageCheckpointInvocationInputs {
                                        request: req,
                                        migration_ticket: None,
                                    }),
                                ),
                            },
                            expected_recovered: Vec::new(),
                            context_label: "unseeded_verify_or_rollback_checkpoint_refusal",
                        },
                    )
                    .await?;
                }
            }

            if accepted_cps.contains(&create_form) {
                let same_root_rw = find_read_write_schema_for_root(target, true, store_root);
                let other_root_rw = find_read_write_schema_for_root(target, false, store_root);

                let same_entries = match same_root_rw {
                    Some(pair) => Some((
                        pair,
                        draw_distinct_upsert_entries(pair.schema, draw.sample_seed)?,
                    )),
                    None => None,
                };
                let other_entries = match other_root_rw {
                    Some(pair) => Some((
                        pair,
                        draw_distinct_upsert_entries(pair.schema, draw.sample_seed)?,
                    )),
                    None => None,
                };

                if let Some((pair, ref entries)) = same_entries {
                    write_and_verify_single_entry(
                        target,
                        cursor,
                        pair.write_form,
                        &entries[0],
                        0x42,
                    )
                    .await?;
                }
                if let Some((pair, ref entries)) = other_entries {
                    write_and_verify_single_entry(
                        target,
                        cursor,
                        pair.write_form,
                        &entries[0],
                        0x43,
                    )
                    .await?;
                }

                let cp_id = cursor.next_checkpoint_id();
                let c_key = cursor.next_admitted_stage_key()?;
                let c_fp = cursor.next_fingerprint(0x44_u8)?;
                let c_req = StorageCheckpointRequestProduct::try_new(
                    StorageCheckpointRequestConstructorParams {
                        form: create_form,
                        view: StorageCheckpointRequestView {
                            idempotency_key: c_key,
                            fencing_token: None,
                            input_fingerprint: c_fp,
                            checkpoint_id_bytes64: cp_id,
                            requested_at_unix_millis: decoded_cp.view.requested_at_unix_millis,
                            table_schemas: scoped_schemas.clone(),
                        },
                    },
                )
                .map_err(|err| format!("CreateCheckpoint try_new failed: {err}"))?;
                let c_out = invoke_port_leg(
                    PortExecutionLeg::FamilyCall,
                    target,
                    plan_for_checkpoint(create_form)?,
                    StoragePayload {
                        idempotency_key: c_key,
                        fencing_token: None,
                        input_fingerprint: Some(c_fp),
                        envelope: StorageInvocationEnvelope::Fresh(StorageInput::Checkpoint(
                            StorageCheckpointInvocationInputs {
                                request: c_req,
                                migration_ticket: None,
                            },
                        )),
                    },
                )
                .await
                .map_err(|err| format!("CreateCheckpoint failed: {err}"))?;
                let StorageOutput::Checkpoint(c_resp) = c_out else {
                    return Err(PortContractStepFailure::Violation(String::from(
                        "expected Checkpoint output on CreateCheckpoint",
                    )));
                };
                let c_decoded = c_resp
                    .decode_receipt(DecodeStorageCheckpointResponseParams {
                        accepted_form: StorageCheckpointResultForm::from_request_form(create_form),
                        expected_request_form: Some(create_form),
                    })
                    .map_err(|err| format!("CreateCheckpoint response decode failed: {err}"))?;

                if accepted_cps.contains(&verify_form) {
                    let v_key = cursor.next_admitted_stage_key()?;
                    let v_fp = cursor.next_fingerprint(0x45_u8)?;
                    let v_req = StorageCheckpointRequestProduct::try_new(
                        StorageCheckpointRequestConstructorParams {
                            form: verify_form,
                            view: StorageCheckpointRequestView {
                                idempotency_key: v_key,
                                fencing_token: None,
                                input_fingerprint: v_fp,
                                checkpoint_id_bytes64: cp_id,
                                requested_at_unix_millis: decoded_cp.view.requested_at_unix_millis,
                                table_schemas: scoped_schemas.clone(),
                            },
                        },
                    )
                    .map_err(|err| format!("VerifyCheckpoint try_new failed: {err}"))?;
                    let v_out = invoke_port_leg(
                        PortExecutionLeg::DirectPort,
                        target,
                        plan_for_checkpoint(verify_form)?,
                        StoragePayload {
                            idempotency_key: v_key,
                            fencing_token: None,
                            input_fingerprint: Some(v_fp),
                            envelope: StorageInvocationEnvelope::Fresh(StorageInput::Checkpoint(
                                StorageCheckpointInvocationInputs {
                                    request: v_req,
                                    migration_ticket: None,
                                },
                            )),
                        },
                    )
                    .await
                    .map_err(|err| format!("VerifyCheckpoint failed: {err}"))?;
                    let StorageOutput::Checkpoint(v_resp) = v_out else {
                        return Err(PortContractStepFailure::Violation(String::from(
                            "expected Checkpoint output on VerifyCheckpoint",
                        )));
                    };
                    let v_decoded = v_resp
                        .decode_receipt(DecodeStorageCheckpointResponseParams {
                            accepted_form: StorageCheckpointResultForm::from_request_form(
                                verify_form,
                            ),
                            expected_request_form: Some(verify_form),
                        })
                        .map_err(|err| format!("VerifyCheckpoint response decode failed: {err}"))?;
                    if v_decoded.view.state_digest_bytes64 != c_decoded.view.state_digest_bytes64 {
                        return Err(PortContractStepFailure::Violation(String::from(
                            "VerifyCheckpoint state_digest_bytes64 disagreed with CreateCheckpoint",
                        )));
                    }
                }

                if accepted_cps.contains(&rollback_form) {
                    if let Some((pair, ref entries)) = same_entries {
                        if pair.schema.table_id()
                            != crate::declaration::StorageTableId::CiphertextIndex
                        {
                            let mutated = StorageKeyedRecordEntryView {
                                key: entries[0].key.clone(),
                                record: entries[1].record.clone(),
                            };
                            write_and_verify_single_entry(
                                target,
                                cursor,
                                pair.write_form,
                                &mutated,
                                0x46,
                            )
                            .await?;
                        } else {
                            let max_ops =
                                target.member.declaration.max_operations_per_transaction();
                            let delete_plan = plan_for_transaction(pair.write_form, max_ops)?;
                            let delete_payload = build_coherent_tx_payload(
                                cursor,
                                pair.write_form,
                                vec![StorageTableOperationView::DeleteByKey {
                                    key: entries[0].key.clone(),
                                }],
                                Vec::new(),
                                0x46,
                            )?;
                            invoke_port_leg(
                                PortExecutionLeg::FamilyCall,
                                target,
                                delete_plan,
                                delete_payload,
                            )
                            .await
                            .map_err(|err| {
                                format!("lifecycle post-checkpoint DeleteByKey failed: {err}")
                            })?;
                        }
                    }
                    if let Some((pair, ref entries)) = other_entries {
                        write_and_verify_single_entry(
                            target,
                            cursor,
                            pair.write_form,
                            &entries[1],
                            0x47,
                        )
                        .await?;
                    }

                    let r_key = cursor.next_admitted_stage_key()?;
                    let r_fp = cursor.next_fingerprint(0x48_u8)?;
                    let r_req = StorageCheckpointRequestProduct::try_new(
                        StorageCheckpointRequestConstructorParams {
                            form: rollback_form,
                            view: StorageCheckpointRequestView {
                                idempotency_key: r_key,
                                fencing_token: None,
                                input_fingerprint: r_fp,
                                checkpoint_id_bytes64: cp_id,
                                requested_at_unix_millis: decoded_cp.view.requested_at_unix_millis,
                                table_schemas: scoped_schemas,
                            },
                        },
                    )
                    .map_err(|err| format!("RollbackCheckpoint try_new failed: {err}"))?;
                    let r_out = invoke_port_leg(
                        PortExecutionLeg::FamilyCall,
                        target,
                        plan_for_checkpoint(rollback_form)?,
                        StoragePayload {
                            idempotency_key: r_key,
                            fencing_token: None,
                            input_fingerprint: Some(r_fp),
                            envelope: StorageInvocationEnvelope::Fresh(StorageInput::Checkpoint(
                                StorageCheckpointInvocationInputs {
                                    request: r_req,
                                    migration_ticket: None,
                                },
                            )),
                        },
                    )
                    .await
                    .map_err(|err| format!("RollbackCheckpoint failed: {err}"))?;
                    let StorageOutput::Checkpoint(r_resp) = r_out else {
                        return Err(PortContractStepFailure::Violation(String::from(
                            "expected Checkpoint output on RollbackCheckpoint",
                        )));
                    };
                    r_resp
                        .decode_receipt(DecodeStorageCheckpointResponseParams {
                            accepted_form: StorageCheckpointResultForm::from_request_form(
                                rollback_form,
                            ),
                            expected_request_form: Some(rollback_form),
                        })
                        .map_err(|err| {
                            format!("RollbackCheckpoint response decode failed: {err}")
                        })?;

                    if let Some((pair, ref entries)) = same_entries {
                        let restored_k0 =
                            read_single_key_entries(target, cursor, pair.schema, &entries[0].key)
                                .await?;
                        if restored_k0 != vec![entries[0].clone()] {
                            return Err(PortContractStepFailure::Violation(String::from(
                                "RollbackCheckpoint failed to restore pre-checkpoint row on target store_root",
                            )));
                        }
                    }
                    if let Some((pair, ref entries)) = other_entries {
                        let untouched_other =
                            read_single_key_entries(target, cursor, pair.schema, &entries[1].key)
                                .await?;
                        if untouched_other != vec![entries[1].clone()] {
                            return Err(PortContractStepFailure::Violation(String::from(
                                "RollbackCheckpoint disturbed table state on an unrelated StorageRootIdentifier",
                            )));
                        }
                    }
                }
            }
        }
        StorageCheckpointForm::PrepareMigration {
            source_version,
            target_version,
            ..
        }
        | StorageCheckpointForm::CommitMigration {
            source_version,
            target_version,
            ..
        } => {
            verify_migration_ticket_lifecycle(
                target,
                cursor,
                MigrationLifecycleParams {
                    cp_form,
                    store_root,
                    source_version,
                    target_version,
                    requested_at_unix_millis: decoded_cp.view.requested_at_unix_millis,
                    scoped_schemas,
                },
                draw,
            )
            .await?;
        }
    }

    Ok(())
}
