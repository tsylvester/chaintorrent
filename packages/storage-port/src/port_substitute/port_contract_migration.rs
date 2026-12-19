//! Ticket-gated `PrepareMigration` and `CommitMigration` verification steps for
//! [`super::StoragePortContractCheck::CheckpointVerifyRestoreAndSchemaMigrationLifecycle`].

use crate::declaration::{
    DecodeSingleUseStorageCheckpointTicketParams, DecodeStorageCheckpointResponseParams,
    MIN_STORAGE_UNIX_MILLIS, STORAGE_BYTES64_WIDTH, STORAGE_PRESENCE_NONCE_BYTES,
    SingleUseCheckpointTicketView, StorageCheckpointForm, StorageCheckpointInvocationInputs,
    StorageCheckpointRequestConstructorParams, StorageCheckpointRequestProduct,
    StorageCheckpointRequestView, StorageCheckpointResultForm,
};
use crate::error::StorageSingleUseInput;
use crate::port::{StorageInput, StorageInvocationEnvelope, StorageOutput, StoragePayload};

use super::interface_contract::{
    InternalPortContractStepReturn, MigrationLifecycleParams, PortCaseTarget,
    PortContractCallCursor, PortContractStepFailure, PortExecutionLeg, PortExpectedRefusalCheck,
    PortSampleDrawCoordinates,
};
use super::port_contract_draws::{
    assert_port_refusal_with_recovery, build_ticket_from_view, draw_valid_ticket, invoke_port_leg,
    plan_for_checkpoint,
};

fn distinct_nonce(
    base: [u8; STORAGE_PRESENCE_NONCE_BYTES],
    mask: u8,
) -> [u8; STORAGE_PRESENCE_NONCE_BYTES] {
    let mut out = base;
    out[0] ^= mask;
    if out == [0_u8; STORAGE_PRESENCE_NONCE_BYTES] {
        out[0] = mask;
    }
    out
}

pub(super) async fn verify_migration_ticket_lifecycle(
    target: PortCaseTarget<'_>,
    cursor: &mut PortContractCallCursor,
    migration: MigrationLifecycleParams,
    draw: PortSampleDrawCoordinates<'_>,
) -> InternalPortContractStepReturn {
    let drawn_ticket = draw_valid_ticket(
        migration.cp_form,
        draw.sample_seed,
        draw.case_index,
        draw.decisions,
    )?;
    let base_tv = drawn_ticket
        .decode_receipt(DecodeSingleUseStorageCheckpointTicketParams {
            accepted_form: migration.cp_form,
        })
        .map_err(|err| format!("drawn ticket decode failed: {err}"))?;
    let prep_form = StorageCheckpointForm::PrepareMigration {
        store_root: migration.store_root,
        source_version: migration.source_version,
        target_version: migration.target_version,
    };
    let commit_form = StorageCheckpointForm::CommitMigration {
        store_root: migration.store_root,
        source_version: migration.source_version,
        target_version: migration.target_version,
    };
    let accepted_cps = target.member.declaration.accepted_checkpoint_forms();

    if accepted_cps.contains(&commit_form) {
        let commit_plan = plan_for_checkpoint(commit_form)?;
        for leg in PortExecutionLeg::ALL {
            let u_key = cursor.next_admitted_stage_key()?;
            let u_fp = cursor.next_fingerprint(0x49_u8)?;
            let u_req = StorageCheckpointRequestProduct::try_new(
                StorageCheckpointRequestConstructorParams {
                    form: commit_form,
                    view: StorageCheckpointRequestView {
                        idempotency_key: u_key,
                        fencing_token: None,
                        input_fingerprint: u_fp,
                        checkpoint_id_bytes64: cursor.next_checkpoint_id(),
                        requested_at_unix_millis: MIN_STORAGE_UNIX_MILLIS,
                        table_schemas: migration.scoped_schemas.clone(),
                    },
                },
            )
            .map_err(|err| format!("unseeded CommitMigration try_new failed: {err}"))?;
            assert_port_refusal_with_recovery(
                target,
                PortExpectedRefusalCheck {
                    leg,
                    plan_params: commit_plan,
                    payload: StoragePayload {
                        idempotency_key: u_key,
                        fencing_token: None,
                        input_fingerprint: Some(u_fp),
                        envelope: StorageInvocationEnvelope::Fresh(StorageInput::Checkpoint(
                            StorageCheckpointInvocationInputs {
                                request: u_req,
                                migration_ticket: Some(build_ticket_from_view(
                                    commit_form,
                                    base_tv,
                                )?),
                            },
                        )),
                    },
                    expected_recovered: vec![StorageSingleUseInput::CheckpointTicket(
                        build_ticket_from_view(commit_form, base_tv)?,
                    )],
                    context_label: "unseeded_commit_migration_refusal",
                },
            )
            .await?;
        }
    }

    if accepted_cps.contains(&prep_form) {
        let mig_id = cursor.next_checkpoint_id();
        let p_key = cursor.next_admitted_stage_key()?;
        let p_fp = cursor.next_fingerprint(0x4A_u8)?;
        let p_req =
            StorageCheckpointRequestProduct::try_new(StorageCheckpointRequestConstructorParams {
                form: prep_form,
                view: StorageCheckpointRequestView {
                    idempotency_key: p_key,
                    fencing_token: None,
                    input_fingerprint: p_fp,
                    checkpoint_id_bytes64: mig_id,
                    requested_at_unix_millis: migration.requested_at_unix_millis,
                    table_schemas: migration.scoped_schemas.clone(),
                },
            })
            .map_err(|err| format!("PrepareMigration try_new failed: {err}"))?;
        let p_out = invoke_port_leg(
            PortExecutionLeg::FamilyCall,
            target,
            plan_for_checkpoint(prep_form)?,
            StoragePayload {
                idempotency_key: p_key,
                fencing_token: None,
                input_fingerprint: Some(p_fp),
                envelope: StorageInvocationEnvelope::Fresh(StorageInput::Checkpoint(
                    StorageCheckpointInvocationInputs {
                        request: p_req,
                        migration_ticket: Some(build_ticket_from_view(prep_form, base_tv)?),
                    },
                )),
            },
        )
        .await
        .map_err(|err| format!("PrepareMigration failed: {err}"))?;
        let StorageOutput::Checkpoint(p_resp) = p_out else {
            return Err(PortContractStepFailure::Violation(String::from(
                "expected Checkpoint output on PrepareMigration",
            )));
        };
        p_resp
            .decode_receipt(DecodeStorageCheckpointResponseParams {
                accepted_form: StorageCheckpointResultForm::from_request_form(prep_form),
                expected_request_form: Some(prep_form),
            })
            .map_err(|err| format!("PrepareMigration response decode failed: {err}"))?;

        if accepted_cps.contains(&commit_form) {
            let commit_plan = plan_for_checkpoint(commit_form)?;
            let mut wrong_commitment = base_tv.migration_target_commitment;
            wrong_commitment[0] ^= 0x3C_u8;
            if wrong_commitment == [0_u8; STORAGE_BYTES64_WIDTH] {
                wrong_commitment[0] = 0x3C_u8;
            }
            let wrong_tv = SingleUseCheckpointTicketView {
                presence_nonce: distinct_nonce(base_tv.presence_nonce, 0x19_u8),
                migration_target_commitment: wrong_commitment,
                issued_at_unix_millis: base_tv.issued_at_unix_millis,
            };
            let w_key = cursor.next_admitted_stage_key()?;
            let w_fp = cursor.next_fingerprint(0x4B_u8)?;
            let w_req = StorageCheckpointRequestProduct::try_new(
                StorageCheckpointRequestConstructorParams {
                    form: commit_form,
                    view: StorageCheckpointRequestView {
                        idempotency_key: w_key,
                        fencing_token: None,
                        input_fingerprint: w_fp,
                        checkpoint_id_bytes64: mig_id,
                        requested_at_unix_millis: migration.requested_at_unix_millis,
                        table_schemas: migration.scoped_schemas.clone(),
                    },
                },
            )
            .map_err(|err| format!("mismatched CommitMigration try_new failed: {err}"))?;
            assert_port_refusal_with_recovery(
                target,
                PortExpectedRefusalCheck {
                    leg: PortExecutionLeg::DirectPort,
                    plan_params: commit_plan,
                    payload: StoragePayload {
                        idempotency_key: w_key,
                        fencing_token: None,
                        input_fingerprint: Some(w_fp),
                        envelope: StorageInvocationEnvelope::Fresh(StorageInput::Checkpoint(
                            StorageCheckpointInvocationInputs {
                                request: w_req,
                                migration_ticket: Some(build_ticket_from_view(
                                    commit_form,
                                    wrong_tv,
                                )?),
                            },
                        )),
                    },
                    expected_recovered: vec![StorageSingleUseInput::CheckpointTicket(
                        build_ticket_from_view(commit_form, wrong_tv)?,
                    )],
                    context_label: "mismatched_commitment_commit_migration_refusal",
                },
            )
            .await?;

            let valid_commit_tv = SingleUseCheckpointTicketView {
                presence_nonce: distinct_nonce(base_tv.presence_nonce, 0x73_u8),
                migration_target_commitment: base_tv.migration_target_commitment,
                issued_at_unix_millis: base_tv.issued_at_unix_millis,
            };
            let cm_key = cursor.next_admitted_stage_key()?;
            let cm_fp = cursor.next_fingerprint(0x4C_u8)?;
            let cm_req = StorageCheckpointRequestProduct::try_new(
                StorageCheckpointRequestConstructorParams {
                    form: commit_form,
                    view: StorageCheckpointRequestView {
                        idempotency_key: cm_key,
                        fencing_token: None,
                        input_fingerprint: cm_fp,
                        checkpoint_id_bytes64: mig_id,
                        requested_at_unix_millis: migration.requested_at_unix_millis,
                        table_schemas: migration.scoped_schemas,
                    },
                },
            )
            .map_err(|err| format!("CommitMigration try_new failed: {err}"))?;
            let cm_out = invoke_port_leg(
                PortExecutionLeg::FamilyCall,
                target,
                commit_plan,
                StoragePayload {
                    idempotency_key: cm_key,
                    fencing_token: None,
                    input_fingerprint: Some(cm_fp),
                    envelope: StorageInvocationEnvelope::Fresh(StorageInput::Checkpoint(
                        StorageCheckpointInvocationInputs {
                            request: cm_req,
                            migration_ticket: Some(build_ticket_from_view(
                                commit_form,
                                valid_commit_tv,
                            )?),
                        },
                    )),
                },
            )
            .await
            .map_err(|err| format!("CommitMigration failed: {err}"))?;
            let StorageOutput::Checkpoint(cm_resp) = cm_out else {
                return Err(PortContractStepFailure::Violation(String::from(
                    "expected Checkpoint output on CommitMigration",
                )));
            };
            cm_resp
                .decode_receipt(DecodeStorageCheckpointResponseParams {
                    accepted_form: StorageCheckpointResultForm::from_request_form(commit_form),
                    expected_request_form: Some(commit_form),
                })
                .map_err(|err| format!("CommitMigration response decode failed: {err}"))?;
        }
    }

    Ok(())
}
