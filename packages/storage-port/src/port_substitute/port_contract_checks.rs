//! Implementations of [`super::StoragePortContractCheck::SnapshotReadWriteAndCanonicalOrdering`] and
//! [`super::StoragePortContractCheck::AtomicBatchRollbackAndSnapshotIsolation`].

use crate::declaration::{
    DecodeStorageTransactionResponseParams, StorageTableId, StorageTableOperationView,
    StorageTableSchemaForm, StorageTransactionForm, StorageTransactionResponseView,
    StorageTransactionResultForm,
};
use crate::port::StorageOutput;

use super::interface_contract::{
    InternalPortContractStepReturn, PortCaseTarget, PortContractCallCursor,
    PortContractStepFailure, PortExecutionLeg, PortExpectedRefusalCheck, PortSampleDrawCoordinates,
    StoragePortContractSubject,
};
use super::port_contract_draws::{
    assert_port_refusal_with_recovery, build_coherent_tx_payload, build_non_secret_single_use_vec,
    draw_distinct_upsert_entries, draw_valid_tx_request, invoke_port_leg, plan_for_transaction,
};

fn resolve_subject_table_schema(
    target: PortCaseTarget<'_>,
    subject: StoragePortContractSubject,
) -> Option<StorageTableSchemaForm> {
    match subject {
        StoragePortContractSubject::TableSchema(schema) => Some(schema),
        StoragePortContractSubject::Transaction(tx_form) => Some(tx_form.table_schema()),
        StoragePortContractSubject::Checkpoint(cp_form) => target
            .member
            .declaration
            .accepted_table_schemas()
            .iter()
            .copied()
            .find(|s| s.store_root() == cp_form.store_root()),
    }
}

pub(super) fn preferred_write_form_for_schema(
    target: PortCaseTarget<'_>,
    table_schema: StorageTableSchemaForm,
) -> Option<StorageTransactionForm> {
    let unfenced = StorageTransactionForm::AtomicWrite { table_schema };
    if target
        .member
        .declaration
        .accepted_transaction_forms()
        .contains(&unfenced)
    {
        return Some(unfenced);
    }
    let fenced = StorageTransactionForm::LeaseFencedAtomicWrite { table_schema };
    if target
        .member
        .declaration
        .accepted_transaction_forms()
        .contains(&fenced)
    {
        return Some(fenced);
    }
    None
}

pub(super) async fn verify_snapshot_read_write_and_ordering(
    target: PortCaseTarget<'_>,
    cursor: &mut PortContractCallCursor,
    subject: StoragePortContractSubject,
    draw: PortSampleDrawCoordinates<'_>,
) -> InternalPortContractStepReturn {
    let Some(table_schema) = resolve_subject_table_schema(target, subject) else {
        return Ok(());
    };
    let read_form = StorageTransactionForm::ReadSnapshot { table_schema };
    let read_accepted = target
        .member
        .declaration
        .accepted_transaction_forms()
        .contains(&read_form);
    let maybe_write_form = preferred_write_form_for_schema(target, table_schema);
    let max_ops = target.member.declaration.max_operations_per_transaction();

    let entries = draw_distinct_upsert_entries(table_schema, draw.sample_seed)?;
    let e0 = entries[0].clone();
    let e1 = entries[1].clone();
    let e2 = entries[2].clone();

    if let Some(write_form) = maybe_write_form {
        let _ = draw_valid_tx_request(
            write_form,
            draw.sample_seed,
            draw.case_index,
            draw.decisions,
        )?;
        let write_plan = plan_for_transaction(write_form, max_ops)?;
        let expected_write_res = StorageTransactionResultForm::from_request_form(write_form);

        if max_ops >= 3 {
            let batch_payload = build_coherent_tx_payload(
                cursor,
                write_form,
                vec![
                    StorageTableOperationView::UpsertRecord {
                        key: e2.key.clone(),
                        record: e2.record.clone(),
                    },
                    StorageTableOperationView::UpsertRecord {
                        key: e0.key.clone(),
                        record: e0.record.clone(),
                    },
                    StorageTableOperationView::UpsertRecord {
                        key: e1.key.clone(),
                        record: e1.record.clone(),
                    },
                ],
                Vec::new(),
                0x11_u8,
            )?;
            let out = invoke_port_leg(
                PortExecutionLeg::FamilyCall,
                target,
                write_plan,
                batch_payload,
            )
            .await
            .map_err(|err| format!("3-key UpsertRecord batch failed: {err}"))?;
            let StorageOutput::Transaction(write_resp) = out else {
                return Err(PortContractStepFailure::Violation(String::from(
                    "expected Transaction output on UpsertRecord",
                )));
            };
            let write_decoded = write_resp
                .decode_receipt(DecodeStorageTransactionResponseParams {
                    accepted_form: expected_write_res,
                    expected_request_form: Some(write_form),
                })
                .map_err(|err| format!("CommittedWriteReceipt decode_receipt failed: {err}"))?;
            let StorageTransactionResponseView::CommittedWrite {
                applied_operation_count,
                retained_holding_kind,
                ..
            } = write_decoded.view
            else {
                return Err(PortContractStepFailure::Violation(String::from(
                    "expected CommittedWrite view",
                )));
            };
            if applied_operation_count != 3 {
                return Err(PortContractStepFailure::Violation(format!(
                    "expected applied_operation_count=3, got {applied_operation_count}"
                )));
            }
            let expects_holding = table_schema.table_id() == StorageTableId::CiphertextIndex;
            if retained_holding_kind.is_some() != expects_holding {
                return Err(PortContractStepFailure::Violation(format!(
                    "retained_holding_kind presence mismatch on `{}`",
                    table_schema.name()
                )));
            }
        } else {
            for entry in [&e0, &e1, &e2] {
                let single_payload = build_coherent_tx_payload(
                    cursor,
                    write_form,
                    vec![StorageTableOperationView::UpsertRecord {
                        key: entry.key.clone(),
                        record: entry.record.clone(),
                    }],
                    Vec::new(),
                    0x12_u8,
                )?;
                invoke_port_leg(
                    PortExecutionLeg::FamilyCall,
                    target,
                    write_plan,
                    single_payload,
                )
                .await
                .map_err(|err| format!("single UpsertRecord failed: {err}"))?;
            }
        }

        if read_accepted {
            let read_plan = plan_for_transaction(read_form, max_ops)?;
            for leg in PortExecutionLeg::ALL {
                let scan_payload = build_coherent_tx_payload(
                    cursor,
                    read_form,
                    vec![StorageTableOperationView::RangeScan {
                        start_key_inclusive: e0.key.clone(),
                        end_key_inclusive: e2.key.clone(),
                        max_records: 3,
                    }],
                    Vec::new(),
                    0x13_u8,
                )?;
                let read_out = invoke_port_leg(leg, target, read_plan, scan_payload)
                    .await
                    .map_err(|err| {
                        format!("leg `{}` RangeScan ReadSnapshot failed: {err}", leg.name())
                    })?;
                let StorageOutput::Transaction(read_resp) = read_out else {
                    return Err(PortContractStepFailure::Violation(String::from(
                        "expected Transaction output on ReadSnapshot",
                    )));
                };
                let read_decoded = read_resp
                    .decode_receipt(DecodeStorageTransactionResponseParams {
                        accepted_form: StorageTransactionResultForm::SnapshotRecords {
                            table_schema,
                        },
                        expected_request_form: Some(read_form),
                    })
                    .map_err(|err| format!("SnapshotRecords decode_receipt failed: {err}"))?;
                let StorageTransactionResponseView::SnapshotRecords { records } = read_decoded.view
                else {
                    return Err(PortContractStepFailure::Violation(String::from(
                        "expected SnapshotRecords view",
                    )));
                };
                if records != vec![e0.clone(), e1.clone(), e2.clone()] {
                    return Err(PortContractStepFailure::Violation(format!(
                        "leg `{}` RangeScan snapshot records did not match strictly ascending written entries on `{}`",
                        leg.name(),
                        table_schema.name()
                    )));
                }
            }
        }

        let cas_payload = build_coherent_tx_payload(
            cursor,
            write_form,
            vec![StorageTableOperationView::CompareAndSwapRecord {
                key: e1.key.clone(),
                expected_existing: Some(e1.record.clone()),
                replacement: e1.record.clone(),
            }],
            Vec::new(),
            0x14_u8,
        )?;
        invoke_port_leg(
            PortExecutionLeg::DirectPort,
            target,
            write_plan,
            cas_payload,
        )
        .await
        .map_err(|err| format!("matching CompareAndSwapRecord failed: {err}"))?;

        let del_payload = build_coherent_tx_payload(
            cursor,
            write_form,
            vec![StorageTableOperationView::DeleteByKey {
                key: e0.key.clone(),
            }],
            Vec::new(),
            0x15_u8,
        )?;
        invoke_port_leg(
            PortExecutionLeg::FamilyCall,
            target,
            write_plan,
            del_payload,
        )
        .await
        .map_err(|err| format!("DeleteByKey failed: {err}"))?;

        if read_accepted {
            let read_plan = plan_for_transaction(read_form, max_ops)?;
            let get_deleted = build_coherent_tx_payload(
                cursor,
                read_form,
                vec![StorageTableOperationView::GetByKey {
                    key: e0.key.clone(),
                }],
                Vec::new(),
                0x16_u8,
            )?;
            let out = invoke_port_leg(PortExecutionLeg::FamilyCall, target, read_plan, get_deleted)
                .await
                .map_err(|err| format!("post-DeleteByKey GetByKey failed: {err}"))?;
            let StorageOutput::Transaction(resp) = out else {
                return Err(PortContractStepFailure::Violation(String::from(
                    "expected Transaction output",
                )));
            };
            let decoded = resp
                .decode_receipt(DecodeStorageTransactionResponseParams {
                    accepted_form: StorageTransactionResultForm::SnapshotRecords { table_schema },
                    expected_request_form: Some(read_form),
                })
                .map_err(|err| format!("post-DeleteByKey SnapshotRecords decode failed: {err}"))?;
            if decoded.view
                != (StorageTransactionResponseView::SnapshotRecords {
                    records: Vec::new(),
                })
            {
                return Err(PortContractStepFailure::Violation(String::from(
                    "DeleteByKey left deleted key visible to ReadSnapshot",
                )));
            }
        }
    } else if read_accepted {
        let _ =
            draw_valid_tx_request(read_form, draw.sample_seed, draw.case_index, draw.decisions)?;
        let read_plan = plan_for_transaction(read_form, max_ops)?;
        for leg in PortExecutionLeg::ALL {
            let get_payload = build_coherent_tx_payload(
                cursor,
                read_form,
                vec![StorageTableOperationView::GetByKey {
                    key: e0.key.clone(),
                }],
                Vec::new(),
                0x17_u8,
            )?;
            let out = invoke_port_leg(leg, target, read_plan, get_payload)
                .await
                .map_err(|err| format!("read-only GetByKey failed: {err}"))?;
            let StorageOutput::Transaction(resp) = out else {
                return Err(PortContractStepFailure::Violation(String::from(
                    "expected Transaction output",
                )));
            };
            resp.decode_receipt(DecodeStorageTransactionResponseParams {
                accepted_form: StorageTransactionResultForm::SnapshotRecords { table_schema },
                expected_request_form: Some(read_form),
            })
            .map_err(|err| format!("read-only SnapshotRecords decode failed: {err}"))?;
        }
    }

    Ok(())
}

pub(super) async fn verify_atomic_batch_rollback_and_isolation(
    target: PortCaseTarget<'_>,
    cursor: &mut PortContractCallCursor,
    subject: StoragePortContractSubject,
    draw: PortSampleDrawCoordinates<'_>,
) -> InternalPortContractStepReturn {
    let write_form = match subject {
        StoragePortContractSubject::Transaction(tx_form) if tx_form.mode().mutates_state() => {
            tx_form
        }
        StoragePortContractSubject::TableSchema(schema) => {
            let Some(form) = preferred_write_form_for_schema(target, schema) else {
                return Ok(());
            };
            form
        }
        StoragePortContractSubject::Transaction(_) | StoragePortContractSubject::Checkpoint(_) => {
            return Ok(());
        }
    };
    if !target
        .member
        .declaration
        .accepted_transaction_forms()
        .contains(&write_form)
    {
        return Ok(());
    }

    let table_schema = write_form.table_schema();
    let max_ops = target.member.declaration.max_operations_per_transaction();
    let write_plan = plan_for_transaction(write_form, max_ops)?;
    let entries = draw_distinct_upsert_entries(table_schema, draw.sample_seed)?;
    let uncommitted_entry = entries[0].clone();
    let conflict_entry = entries[1].clone();

    for entry in [&uncommitted_entry, &conflict_entry] {
        let clear_payload = build_coherent_tx_payload(
            cursor,
            write_form,
            vec![StorageTableOperationView::DeleteByKey {
                key: entry.key.clone(),
            }],
            Vec::new(),
            0x21_u8,
        )?;
        invoke_port_leg(
            PortExecutionLeg::FamilyCall,
            target,
            write_plan,
            clear_payload,
        )
        .await
        .map_err(|err| format!("pre-rollback DeleteByKey cleanup failed: {err}"))?;
    }

    for leg in PortExecutionLeg::ALL {
        let ops = if max_ops >= 2 {
            vec![
                StorageTableOperationView::UpsertRecord {
                    key: uncommitted_entry.key.clone(),
                    record: uncommitted_entry.record.clone(),
                },
                StorageTableOperationView::CompareAndSwapRecord {
                    key: conflict_entry.key.clone(),
                    expected_existing: Some(conflict_entry.record.clone()),
                    replacement: conflict_entry.record.clone(),
                },
            ]
        } else {
            vec![StorageTableOperationView::CompareAndSwapRecord {
                key: uncommitted_entry.key.clone(),
                expected_existing: Some(uncommitted_entry.record.clone()),
                replacement: uncommitted_entry.record.clone(),
            }]
        };
        let attached = build_non_secret_single_use_vec(0x22_u8)?;
        let expected_recovered = build_non_secret_single_use_vec(0x22_u8)?;
        let conflict_payload =
            build_coherent_tx_payload(cursor, write_form, ops, attached, 0x23_u8)?;
        assert_port_refusal_with_recovery(
            target,
            PortExpectedRefusalCheck {
                leg,
                plan_params: write_plan,
                payload: conflict_payload,
                expected_recovered,
                context_label: "mid_batch_compare_and_swap_conflict_rollback",
            },
        )
        .await?;
    }

    let read_form = StorageTransactionForm::ReadSnapshot { table_schema };
    if target
        .member
        .declaration
        .accepted_transaction_forms()
        .contains(&read_form)
    {
        let read_plan = plan_for_transaction(read_form, max_ops)?;
        let check_uncommitted = build_coherent_tx_payload(
            cursor,
            read_form,
            vec![StorageTableOperationView::GetByKey {
                key: uncommitted_entry.key,
            }],
            Vec::new(),
            0x24_u8,
        )?;
        let out = invoke_port_leg(
            PortExecutionLeg::DirectPort,
            target,
            read_plan,
            check_uncommitted,
        )
        .await
        .map_err(|err| format!("post-rollback isolation ReadSnapshot failed: {err}"))?;
        let StorageOutput::Transaction(resp) = out else {
            return Err(PortContractStepFailure::Violation(String::from(
                "expected Transaction output",
            )));
        };
        let decoded = resp
            .decode_receipt(DecodeStorageTransactionResponseParams {
                accepted_form: StorageTransactionResultForm::SnapshotRecords { table_schema },
                expected_request_form: Some(read_form),
            })
            .map_err(|err| format!("post-rollback SnapshotRecords decode failed: {err}"))?;
        if decoded.view
            != (StorageTransactionResponseView::SnapshotRecords {
                records: Vec::new(),
            })
        {
            return Err(PortContractStepFailure::Violation(String::from(
                "mid-batch CompareAndSwapRecord conflict leaked uncommitted earlier batch write to ReadSnapshot",
            )));
        }
    }

    Ok(())
}
