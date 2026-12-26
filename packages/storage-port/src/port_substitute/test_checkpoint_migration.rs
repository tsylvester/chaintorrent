//! Unit tests covering single-use-ticket-gated schema migration (`PrepareMigration` and `CommitMigration`)
//! and checkpoint missing/duplicate identifier refusals over `InMemoryStoragePort`.

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};

use crate::declaration::{
    STORAGE_BYTES64_WIDTH, STORAGE_PRESENCE_NONCE_BYTES, SingleUseCheckpointTicketViewOverrides,
    SingleUseStorageCheckpointTicketConstructorParamsOverrides, StorageCheckpointForm,
    StorageCheckpointInvocationInputsOverrides, StorageCheckpointOperationKind,
    StorageCheckpointRequestConstructorParamsOverrides, StorageCheckpointRequestViewOverrides,
    StorageIdentifier, StoragePlanParamsConstructorParamsOverrides, StorageRootIdentifier,
    StorageSchemaVersion, StorageStageOperationPlan, StorageTableSchemaForm,
    build_single_use_checkpoint_ticket_view, build_single_use_storage_checkpoint_ticket,
    build_storage_checkpoint_invocation_inputs, build_storage_checkpoint_request_product,
    build_storage_checkpoint_request_view, build_storage_plan_params,
};
use crate::error::{
    CheckpointTicketUnconsumedInputParams, EmptyStorageUnconsumedInputsParams,
    PreCustodyMemberStorageErrorParams, ScopedStorageFailureContextParams, StorageError,
    StorageFailureContext, StorageFailureScope, StoragePreCustodyDisposition,
    StorageSingleUseInput, StorageUnconsumedInputs,
};
use crate::port::{
    IStoragePort, StorageInput, StorageInvocationEnvelope, StorageOutput, StoragePayloadOverrides,
    StoragePortParamsOverrides, build_storage_payload, build_storage_port_params,
};

use super::test::poll_ready;
use super::{
    InMemoryStoragePortConstructorParamsOverrides, StorageSubstituteMemberError,
    build_in_memory_storage_port,
};

/// Covers: XA-03@v3, BRANCH-INVOKE-MUTATING-CHECKPOINT-COMMIT-RESTORE-AND-MIGRATION@v3, BRANCH-INVOKE-TRANSACTION-OR-CHECKPOINT-CONFLICT-ROLLBACK@v3
/// Contract: PrepareMigration and CommitMigration enforce single-use checkpoint ticket presence nonces and target commitments, rejecting replayed-nonce CommitMigration with MigrationTargetOrNonceConflict while recovering its unconsumed ticket and committing valid CommitMigration cleanly.
/// Arrange: operational InMemoryStoragePort with PrepareMigration and CommitMigration forms, shared migration identifier and target commitment, and distinct prepare and commit presence nonces.
/// Act: run PrepareMigration, replayed-nonce CommitMigration, and valid CommitMigration.
/// Assert: replayed-nonce CommitMigration returns MigrationTargetOrNonceConflict recovering its unconsumed ticket by move, and valid CommitMigration commits cleanly.
#[test]
fn invoke_prepare_and_commit_migration_enforce_single_use_ticket_nonces() {
    // Arrange
    let port =
        build_in_memory_storage_port(InMemoryStoragePortConstructorParamsOverrides::default());
    let jobs_schema = StorageTableSchemaForm::Jobs {
        schema_version: StorageSchemaVersion::V1,
    };
    let mig_id = [0x99_u8; STORAGE_BYTES64_WIDTH];
    let prep_form = StorageCheckpointForm::PrepareMigration {
        store_root: StorageRootIdentifier::JobStore,
        source_version: StorageSchemaVersion::V1,
        target_version: StorageSchemaVersion::V1,
    };
    let commit_form = StorageCheckpointForm::CommitMigration {
        store_root: StorageRootIdentifier::JobStore,
        source_version: StorageSchemaVersion::V1,
        target_version: StorageSchemaVersion::V1,
    };
    let commitment = [0xAB_u8; STORAGE_BYTES64_WIDTH];
    let prep_nonce = [0x11_u8; STORAGE_PRESENCE_NONCE_BYTES];
    let commit_nonce = [0x22_u8; STORAGE_PRESENCE_NONCE_BYTES];
    let k_prep = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        issued_at_unix_millis: Some(1_700_000_010_000),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    let k_replayed_nonce =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            issued_at_unix_millis: Some(1_700_000_011_000),
            ..StageIdempotencyKeyConstructorParamsOverrides::default()
        });
    let k_commit = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        issued_at_unix_millis: Some(1_700_000_012_000),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });

    // Act
    poll_ready(port.invoke(
        build_storage_port_params(StoragePortParamsOverrides {
            plan_params: Some(build_storage_plan_params(
                StoragePlanParamsConstructorParamsOverrides {
                    operation_plan: Some(StorageStageOperationPlan::Checkpoint {
                        target_store_root: StorageRootIdentifier::JobStore,
                        operation_kind: StorageCheckpointOperationKind::PrepareSchemaMigration,
                        source_or_active_version: StorageSchemaVersion::V1,
                        target_version: StorageSchemaVersion::V1,
                    }),
                },
            )),
        }),
        build_storage_payload(StoragePayloadOverrides {
            idempotency_key: Some(k_prep),
            fencing_token: Some(None),
            envelope: Some(StorageInvocationEnvelope::Fresh(StorageInput::Checkpoint(
                build_storage_checkpoint_invocation_inputs(
                    StorageCheckpointInvocationInputsOverrides {
                        request: Some(build_storage_checkpoint_request_product(
                            StorageCheckpointRequestConstructorParamsOverrides {
                                form: Some(prep_form),
                                view: Some(build_storage_checkpoint_request_view(
                                    StorageCheckpointRequestViewOverrides {
                                        idempotency_key: Some(k_prep),
                                        fencing_token: Some(None),
                                        checkpoint_id_bytes64: Some(mig_id),
                                        table_schemas: Some(BTreeSet::from([jobs_schema])),
                                        ..StorageCheckpointRequestViewOverrides::default()
                                    },
                                )),
                            },
                        )),
                        migration_ticket: Some(Some(build_single_use_storage_checkpoint_ticket(
                            SingleUseStorageCheckpointTicketConstructorParamsOverrides {
                                checkpoint_form: Some(prep_form),
                                view: Some(build_single_use_checkpoint_ticket_view(
                                    SingleUseCheckpointTicketViewOverrides {
                                        presence_nonce: Some(prep_nonce),
                                        migration_target_commitment: Some(commitment),
                                        ..SingleUseCheckpointTicketViewOverrides::default()
                                    },
                                )),
                            },
                        ))),
                    },
                ),
            ))),
            ..StoragePayloadOverrides::default()
        }),
    ))
    .expect("PrepareMigration must succeed");

    let nonce_conflict_err = poll_ready(port.invoke(
        build_storage_port_params(StoragePortParamsOverrides {
            plan_params: Some(build_storage_plan_params(
                StoragePlanParamsConstructorParamsOverrides {
                    operation_plan: Some(StorageStageOperationPlan::Checkpoint {
                        target_store_root: StorageRootIdentifier::JobStore,
                        operation_kind: StorageCheckpointOperationKind::CommitSchemaMigration,
                        source_or_active_version: StorageSchemaVersion::V1,
                        target_version: StorageSchemaVersion::V1,
                    }),
                },
            )),
        }),
        build_storage_payload(StoragePayloadOverrides {
            idempotency_key: Some(k_replayed_nonce),
            fencing_token: Some(None),
            envelope: Some(StorageInvocationEnvelope::Fresh(StorageInput::Checkpoint(
                build_storage_checkpoint_invocation_inputs(
                    StorageCheckpointInvocationInputsOverrides {
                        request: Some(build_storage_checkpoint_request_product(
                            StorageCheckpointRequestConstructorParamsOverrides {
                                form: Some(commit_form),
                                view: Some(build_storage_checkpoint_request_view(
                                    StorageCheckpointRequestViewOverrides {
                                        idempotency_key: Some(k_replayed_nonce),
                                        fencing_token: Some(None),
                                        checkpoint_id_bytes64: Some(mig_id),
                                        table_schemas: Some(BTreeSet::from([jobs_schema])),
                                        ..StorageCheckpointRequestViewOverrides::default()
                                    },
                                )),
                            },
                        )),
                        migration_ticket: Some(Some(build_single_use_storage_checkpoint_ticket(
                            SingleUseStorageCheckpointTicketConstructorParamsOverrides {
                                checkpoint_form: Some(commit_form),
                                view: Some(build_single_use_checkpoint_ticket_view(
                                    SingleUseCheckpointTicketViewOverrides {
                                        presence_nonce: Some(prep_nonce),
                                        migration_target_commitment: Some(commitment),
                                        ..SingleUseCheckpointTicketViewOverrides::default()
                                    },
                                )),
                            },
                        ))),
                    },
                ),
            ))),
            ..StoragePayloadOverrides::default()
        }),
    ))
    .expect_err("replaying PrepareMigration presence_nonce on CommitMigration must fail");

    let commit_out = poll_ready(port.invoke(
        build_storage_port_params(StoragePortParamsOverrides {
            plan_params: Some(build_storage_plan_params(
                StoragePlanParamsConstructorParamsOverrides {
                    operation_plan: Some(StorageStageOperationPlan::Checkpoint {
                        target_store_root: StorageRootIdentifier::JobStore,
                        operation_kind: StorageCheckpointOperationKind::CommitSchemaMigration,
                        source_or_active_version: StorageSchemaVersion::V1,
                        target_version: StorageSchemaVersion::V1,
                    }),
                },
            )),
        }),
        build_storage_payload(StoragePayloadOverrides {
            idempotency_key: Some(k_commit),
            fencing_token: Some(None),
            envelope: Some(StorageInvocationEnvelope::Fresh(StorageInput::Checkpoint(
                build_storage_checkpoint_invocation_inputs(
                    StorageCheckpointInvocationInputsOverrides {
                        request: Some(build_storage_checkpoint_request_product(
                            StorageCheckpointRequestConstructorParamsOverrides {
                                form: Some(commit_form),
                                view: Some(build_storage_checkpoint_request_view(
                                    StorageCheckpointRequestViewOverrides {
                                        idempotency_key: Some(k_commit),
                                        fencing_token: Some(None),
                                        checkpoint_id_bytes64: Some(mig_id),
                                        table_schemas: Some(BTreeSet::from([jobs_schema])),
                                        ..StorageCheckpointRequestViewOverrides::default()
                                    },
                                )),
                            },
                        )),
                        migration_ticket: Some(Some(build_single_use_storage_checkpoint_ticket(
                            SingleUseStorageCheckpointTicketConstructorParamsOverrides {
                                checkpoint_form: Some(commit_form),
                                view: Some(build_single_use_checkpoint_ticket_view(
                                    SingleUseCheckpointTicketViewOverrides {
                                        presence_nonce: Some(commit_nonce),
                                        migration_target_commitment: Some(commitment),
                                        ..SingleUseCheckpointTicketViewOverrides::default()
                                    },
                                )),
                            },
                        ))),
                    },
                ),
            ))),
            ..StoragePayloadOverrides::default()
        }),
    ))
    .expect("CommitMigration with distinct presence_nonce and matching commitment must succeed");

    // Assert
    let expected_nonce_member = StorageSubstituteMemberError::MigrationTargetOrNonceConflict {
        checkpoint_form: commit_form,
    };
    assert_eq!(
        nonce_conflict_err,
        StorageError::from_pre_custody_member(PreCustodyMemberStorageErrorParams {
            disposition: StoragePreCustodyDisposition::ValueRefusal,
            member_id: StorageIdentifier::Redb,
            source: Box::new(expected_nonce_member.clone()),
            context: Some(StorageFailureContext::from_scope(
                ScopedStorageFailureContextParams {
                    scope: StorageFailureScope::Checkpoint(commit_form),
                    stage_idempotency_key: Some(k_replayed_nonce),
                    fencing_token: None,
                },
            )),
            unconsumed_single_use_inputs: StorageUnconsumedInputs::from_checkpoint_ticket(
                CheckpointTicketUnconsumedInputParams {
                    migration_ticket: Some(build_single_use_storage_checkpoint_ticket(
                        SingleUseStorageCheckpointTicketConstructorParamsOverrides {
                            checkpoint_form: Some(commit_form),
                            view: Some(build_single_use_checkpoint_ticket_view(
                                SingleUseCheckpointTicketViewOverrides {
                                    presence_nonce: Some(prep_nonce),
                                    migration_target_commitment: Some(commitment),
                                    ..SingleUseCheckpointTicketViewOverrides::default()
                                },
                            )),
                        },
                    )),
                },
            ),
        })
    );
    assert_eq!(
        nonce_conflict_err.downcast_member_source::<StorageSubstituteMemberError>(),
        Some(&expected_nonce_member)
    );
    assert_eq!(
        nonce_conflict_err.into_unconsumed_single_use_inputs(),
        vec![StorageSingleUseInput::CheckpointTicket(
            build_single_use_storage_checkpoint_ticket(
                SingleUseStorageCheckpointTicketConstructorParamsOverrides {
                    checkpoint_form: Some(commit_form),
                    view: Some(build_single_use_checkpoint_ticket_view(
                        SingleUseCheckpointTicketViewOverrides {
                            presence_nonce: Some(prep_nonce),
                            migration_target_commitment: Some(commitment),
                            ..SingleUseCheckpointTicketViewOverrides::default()
                        },
                    )),
                },
            )
        )]
    );
    assert!(matches!(commit_out, StorageOutput::Checkpoint(_)));
} // invoke_prepare_and_commit_migration_enforce_single_use_ticket_nonces

/// Covers: XA-03@v3, BRANCH-INVOKE-VERIFY-CHECKPOINT@v3, BRANCH-INVOKE-TRANSACTION-OR-CHECKPOINT-CONFLICT-ROLLBACK@v3
/// Contract: VerifyCheckpoint before CreateCheckpoint returns CheckpointNotFound and CreateCheckpoint reusing an existing checkpoint identifier returns DuplicateCheckpointIdentifier with empty unconsumed inputs.
/// Arrange: operational InMemoryStoragePort, a JobStore Jobs V1 checkpoint identifier, and VerifyCheckpoint plus CreateCheckpoint plans.
/// Act: poll VerifyCheckpoint before creation, create the checkpoint, and poll a duplicate CreateCheckpoint with the same identifier.
/// Assert: missing VerifyCheckpoint returns whole-error-equal StorageError downcasting to CheckpointNotFound, and duplicate CreateCheckpoint returns whole-error-equal StorageError downcasting to DuplicateCheckpointIdentifier with empty unconsumed inputs.
#[test]
fn invoke_checkpoint_verify_missing_and_duplicate_create_refusals() {
    // Arrange
    let port =
        build_in_memory_storage_port(InMemoryStoragePortConstructorParamsOverrides::default());
    let jobs_schema = StorageTableSchemaForm::Jobs {
        schema_version: StorageSchemaVersion::V1,
    };
    let cp_id = [0x88_u8; STORAGE_BYTES64_WIDTH];
    let create_form = StorageCheckpointForm::CreateCheckpoint {
        store_root: StorageRootIdentifier::JobStore,
        schema_version: StorageSchemaVersion::V1,
    };
    let verify_form = StorageCheckpointForm::VerifyCheckpoint {
        store_root: StorageRootIdentifier::JobStore,
        schema_version: StorageSchemaVersion::V1,
    };
    let verify_params = build_storage_port_params(StoragePortParamsOverrides {
        plan_params: Some(build_storage_plan_params(
            StoragePlanParamsConstructorParamsOverrides {
                operation_plan: Some(StorageStageOperationPlan::Checkpoint {
                    target_store_root: StorageRootIdentifier::JobStore,
                    operation_kind: StorageCheckpointOperationKind::VerifyCheckpointIntegrity,
                    source_or_active_version: StorageSchemaVersion::V1,
                    target_version: StorageSchemaVersion::V1,
                }),
            },
        )),
    });
    let create_params = build_storage_port_params(StoragePortParamsOverrides {
        plan_params: Some(build_storage_plan_params(
            StoragePlanParamsConstructorParamsOverrides {
                operation_plan: Some(StorageStageOperationPlan::Checkpoint {
                    target_store_root: StorageRootIdentifier::JobStore,
                    operation_kind: StorageCheckpointOperationKind::CreateConsistentCheckpoint,
                    source_or_active_version: StorageSchemaVersion::V1,
                    target_version: StorageSchemaVersion::V1,
                }),
            },
        )),
    });
    let k_missing = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        issued_at_unix_millis: Some(1_700_000_003_000),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    let k_create = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        issued_at_unix_millis: Some(1_700_000_004_000),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    let k_dup = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        issued_at_unix_millis: Some(1_700_000_005_000),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });

    // Act
    let missing_verify_err = poll_ready(port.invoke(
        verify_params,
        build_storage_payload(StoragePayloadOverrides {
            idempotency_key: Some(k_missing),
            fencing_token: Some(None),
            envelope: Some(StorageInvocationEnvelope::Fresh(StorageInput::Checkpoint(
                build_storage_checkpoint_invocation_inputs(
                    StorageCheckpointInvocationInputsOverrides {
                        request: Some(build_storage_checkpoint_request_product(
                            StorageCheckpointRequestConstructorParamsOverrides {
                                form: Some(verify_form),
                                view: Some(build_storage_checkpoint_request_view(
                                    StorageCheckpointRequestViewOverrides {
                                        idempotency_key: Some(k_missing),
                                        fencing_token: Some(None),
                                        checkpoint_id_bytes64: Some(cp_id),
                                        table_schemas: Some(BTreeSet::from([jobs_schema])),
                                        ..StorageCheckpointRequestViewOverrides::default()
                                    },
                                )),
                            },
                        )),
                        ..StorageCheckpointInvocationInputsOverrides::default()
                    },
                ),
            ))),
            ..StoragePayloadOverrides::default()
        }),
    ))
    .expect_err("VerifyCheckpoint before CreateCheckpoint must return CheckpointNotFound");

    poll_ready(port.invoke(
        create_params,
        build_storage_payload(StoragePayloadOverrides {
            idempotency_key: Some(k_create),
            fencing_token: Some(None),
            envelope: Some(StorageInvocationEnvelope::Fresh(StorageInput::Checkpoint(
                build_storage_checkpoint_invocation_inputs(
                    StorageCheckpointInvocationInputsOverrides {
                        request: Some(build_storage_checkpoint_request_product(
                            StorageCheckpointRequestConstructorParamsOverrides {
                                form: Some(create_form),
                                view: Some(build_storage_checkpoint_request_view(
                                    StorageCheckpointRequestViewOverrides {
                                        idempotency_key: Some(k_create),
                                        fencing_token: Some(None),
                                        checkpoint_id_bytes64: Some(cp_id),
                                        table_schemas: Some(BTreeSet::from([jobs_schema])),
                                        ..StorageCheckpointRequestViewOverrides::default()
                                    },
                                )),
                            },
                        )),
                        ..StorageCheckpointInvocationInputsOverrides::default()
                    },
                ),
            ))),
            ..StoragePayloadOverrides::default()
        }),
    ))
    .expect("CreateCheckpoint must succeed");

    let dup_err = poll_ready(port.invoke(
        create_params,
        build_storage_payload(StoragePayloadOverrides {
            idempotency_key: Some(k_dup),
            fencing_token: Some(None),
            envelope: Some(StorageInvocationEnvelope::Fresh(StorageInput::Checkpoint(
                build_storage_checkpoint_invocation_inputs(
                    StorageCheckpointInvocationInputsOverrides {
                        request: Some(build_storage_checkpoint_request_product(
                            StorageCheckpointRequestConstructorParamsOverrides {
                                form: Some(create_form),
                                view: Some(build_storage_checkpoint_request_view(
                                    StorageCheckpointRequestViewOverrides {
                                        idempotency_key: Some(k_dup),
                                        fencing_token: Some(None),
                                        checkpoint_id_bytes64: Some(cp_id),
                                        table_schemas: Some(BTreeSet::from([jobs_schema])),
                                        ..StorageCheckpointRequestViewOverrides::default()
                                    },
                                )),
                            },
                        )),
                        ..StorageCheckpointInvocationInputsOverrides::default()
                    },
                ),
            ))),
            ..StoragePayloadOverrides::default()
        }),
    ))
    .expect_err("duplicate checkpoint_id_bytes64 on CreateCheckpoint must fail");

    // Assert
    let expected_missing_member = StorageSubstituteMemberError::CheckpointNotFound {
        store_root: StorageRootIdentifier::JobStore,
    };
    assert_eq!(
        missing_verify_err,
        StorageError::from_pre_custody_member(PreCustodyMemberStorageErrorParams {
            disposition: StoragePreCustodyDisposition::ValueRefusal,
            member_id: StorageIdentifier::Redb,
            source: Box::new(expected_missing_member.clone()),
            context: Some(StorageFailureContext::from_scope(
                ScopedStorageFailureContextParams {
                    scope: StorageFailureScope::Checkpoint(verify_form),
                    stage_idempotency_key: Some(k_missing),
                    fencing_token: None,
                },
            )),
            unconsumed_single_use_inputs: StorageUnconsumedInputs::from_empty(
                EmptyStorageUnconsumedInputsParams,
            ),
        })
    );
    assert_eq!(
        missing_verify_err.downcast_member_source::<StorageSubstituteMemberError>(),
        Some(&expected_missing_member)
    );
    assert!(
        missing_verify_err
            .into_unconsumed_single_use_inputs()
            .is_empty()
    );
    let expected_dup_member = StorageSubstituteMemberError::DuplicateCheckpointIdentifier {
        store_root: StorageRootIdentifier::JobStore,
    };
    assert_eq!(
        dup_err,
        StorageError::from_pre_custody_member(PreCustodyMemberStorageErrorParams {
            disposition: StoragePreCustodyDisposition::ValueRefusal,
            member_id: StorageIdentifier::Redb,
            source: Box::new(expected_dup_member.clone()),
            context: Some(StorageFailureContext::from_scope(
                ScopedStorageFailureContextParams {
                    scope: StorageFailureScope::Checkpoint(create_form),
                    stage_idempotency_key: Some(k_dup),
                    fencing_token: None,
                },
            )),
            unconsumed_single_use_inputs: StorageUnconsumedInputs::from_empty(
                EmptyStorageUnconsumedInputsParams,
            ),
        })
    );
    assert_eq!(
        dup_err.downcast_member_source::<StorageSubstituteMemberError>(),
        Some(&expected_dup_member)
    );
    assert!(dup_err.into_unconsumed_single_use_inputs().is_empty());
} // invoke_checkpoint_verify_missing_and_duplicate_create_refusals
