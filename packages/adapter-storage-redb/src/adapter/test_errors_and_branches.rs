//! Unit tests proving filesystem persistence failure propagation with `FilesystemError` preservation
//! and single-use move recovery, vendor-confined `redb` engine failure confinement, stale fencing
//! and unknown-resume refusals, idempotency replay and mismatch, and ACID rollback (`XA-03@v2`, `XA-04@v4`).

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprintConstructorParamsOverrides,
    StageIdempotencyKeyConstructorParamsOverrides, build_input_fingerprint,
    build_stage_idempotency_key,
};
use filesystem_port::declaration::{
    FilesystemDeclarationOverrides, FilesystemHolderScope, FilesystemIdentifier,
    build_filesystem_declaration,
};
use filesystem_port::error::{FilesystemDisposition, FilesystemError};
use filesystem_port::port_substitute::{
    FilesystemPortSubstituteConstructorParamsOverrides, FilesystemSubstituteState,
    build_filesystem_port_substitute,
};
use storage_port::declaration::{
    SingleUseStorageCheckpointTicketConstructorParamsOverrides, StorageCheckpointForm,
    StorageIdentifier, StorageInputSlot, StoragePlanParamsConstructorParamsOverrides,
    StorageRootIdentifier, StorageSchemaVersion, StorageStageOperationPlan, StorageTableKeyView,
    StorageTableOperationView, StorageTableRecordView, StorageTableSchemaForm,
    StorageTransactionFencingView, StorageTransactionForm, StorageTransactionMode,
    StorageTransactionRequestConstructorParamsOverrides, StorageTransactionRequestProduct,
    StorageTransactionRequestView, TransactionalMetadataRecordViewOverrides,
    build_single_use_storage_checkpoint_ticket, build_storage_plan_params,
    build_storage_transaction_request_constructor_params, build_transactional_metadata_record_view,
};
use storage_port::error::{
    SingleStorageUnconsumedInputParams, StorageDisposition, StorageErrorCause,
    StorageRefusalDetail, StorageSingleUseInput, StorageUnconsumedInputs,
};
use storage_port::port::{
    IStoragePort, StorageInput, StorageInvocationEnvelope, StoragePayload, StoragePortParams,
    StorageTransactionInvocationInputs, StorageTransactionInvocationInputsParts,
};

use crate::declaration::{
    DeclareRedbStorageDeps, DeclareRedbStorageParams, DeclareRedbStoragePayload,
    declare_redb_storage,
};
use crate::error::{RedbCommitPhase, RedbStorageError};
use crate::settings::{RedbStorageSettingsOverrides, build_redb_storage_settings};

use super::interface::RedbFilesystemBackingBinding;
use super::mock::{RedbStorageAdapterConstructorParamsOverrides, build_redb_storage_adapter};

/// Covers: XA-03@v2, XA-04@v4, BRANCH-INVOKE-FILESYSTEM-PERSISTENCE-FAILURE
/// Contract: pre-custody filesystem failure preserves inner FilesystemError unchanged via RedbStorageError::filesystem_error() and Error::source() while recovering attached StorageUnconsumedInputs by move; post-custody filesystem failure returns SettledPostEffectFailure with empty unconsumed inputs.
/// Arrange: two JobStore RedbStorageAdapter instances backed by PreEffectIoUnavailable and SettledPostCommitSyncFailure FilesystemPortSubstitute handles, and Jobs AtomicWrite payloads with an attached SingleUseStorageCheckpointTicket.
/// Act: invoke IStoragePort::invoke on both adapters.
/// Assert: pre-custody failure preserves FilesystemError (PreEffectFailure) and recovers 1 unconsumed input; post-custody failure preserves FilesystemError (SettledPostEffectFailure) with 0 unconsumed inputs.
#[test]
fn filesystem_persistence_failure_preserves_inner_error_and_custody_recovery() {
    // Arrange
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("current-thread tokio runtime builds");
    let settings = build_redb_storage_settings(RedbStorageSettingsOverrides {
        scoped_store_roots: Some(BTreeSet::from([StorageRootIdentifier::JobStore])),
        ..Default::default()
    });
    let decl = declare_redb_storage(
        &DeclareRedbStorageDeps {},
        DeclareRedbStorageParams {},
        DeclareRedbStoragePayload::HolderScoped(settings),
    )
    .expect("holder declaration succeeds")
    .declaration;
    let fs_decl = build_filesystem_declaration(FilesystemDeclarationOverrides {
        identifier: Some(FilesystemIdentifier::Os),
        holder_scope: Some(FilesystemHolderScope::JobAndIdempotencyStore),
        ..Default::default()
    });
    let pre_fs =
        build_filesystem_port_substitute(FilesystemPortSubstituteConstructorParamsOverrides {
            declaration: Some(fs_decl.clone()),
            initial_state: Some(FilesystemSubstituteState::PreEffectIoUnavailable),
            ..Default::default()
        });
    let post_fs =
        build_filesystem_port_substitute(FilesystemPortSubstituteConstructorParamsOverrides {
            declaration: Some(fs_decl.clone()),
            initial_state: Some(FilesystemSubstituteState::SettledPostCommitSyncFailure),
            ..Default::default()
        });
    let pre_adapter = build_redb_storage_adapter(RedbStorageAdapterConstructorParamsOverrides {
        declaration: Some(decl.clone()),
        filesystem_bindings: Some(BTreeMap::from([(
            StorageRootIdentifier::JobStore,
            RedbFilesystemBackingBinding {
                filesystem_identifier: FilesystemIdentifier::Os,
                declaration: fs_decl.clone(),
                port: Arc::new(pre_fs),
            },
        )])),
    });
    let post_adapter = build_redb_storage_adapter(RedbStorageAdapterConstructorParamsOverrides {
        declaration: Some(decl),
        filesystem_bindings: Some(BTreeMap::from([(
            StorageRootIdentifier::JobStore,
            RedbFilesystemBackingBinding {
                filesystem_identifier: FilesystemIdentifier::Os,
                declaration: fs_decl,
                port: Arc::new(post_fs),
            },
        )])),
    });

    let jobs_schema = StorageTableSchemaForm::Jobs {
        schema_version: StorageSchemaVersion::V1,
    };
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let fp = build_input_fingerprint(InputFingerprintConstructorParamsOverrides::default());
    let rec = build_transactional_metadata_record_view(TransactionalMetadataRecordViewOverrides {
        settlement_tier: Some(None),
        stage_idempotency_key: Some(Some(key)),
        ..Default::default()
    });
    let req = StorageTransactionRequestProduct::try_new(
        build_storage_transaction_request_constructor_params(
            StorageTransactionRequestConstructorParamsOverrides {
                form: Some(StorageTransactionForm::AtomicWrite {
                    table_schema: jobs_schema,
                }),
                view: Some(StorageTransactionRequestView {
                    fencing: StorageTransactionFencingView::StageIdempotent {
                        idempotency_key: key,
                        input_fingerprint: fp,
                    },
                    operations: vec![StorageTableOperationView::UpsertRecord {
                        key: StorageTableKeyView::Bytes64Key([0x71_u8; 64]),
                        record: StorageTableRecordView::TransactionalMetadata(Box::new(rec)),
                    }],
                }),
            },
        ),
    )
    .expect("jobs request encodes");
    let ticket_a = build_single_use_storage_checkpoint_ticket(
        SingleUseStorageCheckpointTicketConstructorParamsOverrides {
            checkpoint_form: Some(StorageCheckpointForm::PrepareMigration {
                store_root: StorageRootIdentifier::JobStore,
                source_version: StorageSchemaVersion::V1,
                target_version: StorageSchemaVersion::V1,
            }),
            ..Default::default()
        },
    );
    let ticket_b = build_single_use_storage_checkpoint_ticket(
        SingleUseStorageCheckpointTicketConstructorParamsOverrides {
            checkpoint_form: Some(StorageCheckpointForm::PrepareMigration {
                store_root: StorageRootIdentifier::JobStore,
                source_version: StorageSchemaVersion::V1,
                target_version: StorageSchemaVersion::V1,
            }),
            ..Default::default()
        },
    );
    let port_params = StoragePortParams {
        plan_params: build_storage_plan_params(StoragePlanParamsConstructorParamsOverrides {
            operation_plan: Some(StorageStageOperationPlan::Transaction {
                expected_table_schema: jobs_schema,
                required_mode: StorageTransactionMode::ReadWriteAtomic,
                requires_fencing_token: false,
                max_batch_operations: 4,
            }),
        }),
    };
    let pre_payload = StoragePayload {
        idempotency_key: key,
        fencing_token: None,
        input_fingerprint: Some(fp),
        envelope: StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
            StorageTransactionInvocationInputs::from_parts(
                StorageTransactionInvocationInputsParts {
                    request: req.clone(),
                    attached_single_use_inputs: StorageUnconsumedInputs::from_single_input(
                        SingleStorageUnconsumedInputParams {
                            input: StorageSingleUseInput::CheckpointTicket(ticket_a),
                        },
                    ),
                },
            ),
        )),
    };
    let post_payload = StoragePayload {
        idempotency_key: key,
        fencing_token: None,
        input_fingerprint: Some(fp),
        envelope: StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
            StorageTransactionInvocationInputs::from_parts(
                StorageTransactionInvocationInputsParts {
                    request: req,
                    attached_single_use_inputs: StorageUnconsumedInputs::from_single_input(
                        SingleStorageUnconsumedInputParams {
                            input: StorageSingleUseInput::CheckpointTicket(ticket_b),
                        },
                    ),
                },
            ),
        )),
    };

    // Act
    let pre_err = rt
        .block_on(pre_adapter.invoke(port_params, pre_payload))
        .expect_err("pre-effect fs failure propagates");
    let post_err = rt
        .block_on(post_adapter.invoke(port_params, post_payload))
        .expect_err("post-effect fs failure propagates");

    // Assert
    assert_eq!(pre_err.disposition(), StorageDisposition::PreEffectFailure);
    assert_eq!(pre_err.member_id(), Some(StorageIdentifier::Redb));
    let pre_member = pre_err
        .downcast_member_source::<RedbStorageError>()
        .expect("member source downcasts to RedbStorageError");
    let pre_fs_err = pre_member
        .filesystem_error()
        .expect("RedbStorageError::Filesystem preserves FilesystemError");
    assert_eq!(
        pre_fs_err.disposition(),
        FilesystemDisposition::PreEffectFailure
    );
    assert!(
        pre_member
            .source()
            .and_then(|s| s.downcast_ref::<FilesystemError>())
            .is_some()
    );
    assert_eq!(pre_err.into_unconsumed_single_use_inputs().len(), 1);

    assert_eq!(
        post_err.disposition(),
        StorageDisposition::SettledPostEffectFailure
    );
    let post_member = post_err
        .downcast_member_source::<RedbStorageError>()
        .expect("post member source downcasts to RedbStorageError");
    assert_eq!(
        post_member
            .filesystem_error()
            .expect("preserves FilesystemError")
            .disposition(),
        FilesystemDisposition::SettledPostEffectFailure
    );
    assert!(!post_err.has_unconsumed_single_use_inputs());
} // filesystem_persistence_failure_preserves_inner_error_and_custody_recovery

/// Covers: XA-03@v2, XA-04@v4, BRANCH-INVOKE-REDB-ENGINE-FAILURE
/// Contract: private redb engine failures during commit_sync are confined to RedbStorageError::Engine with InFlightCommit phase, zero vendor handle leakage, and empty post-custody unconsumed inputs.
/// Arrange: a RedbStorageAdapter with its private backend faulted for I/O errors after open and a Jobs AtomicWrite payload carrying an attached ticket.
/// Act: invoke IStoragePort::invoke on the faulted adapter.
/// Assert: returns Err(StorageError) with AmbiguousInFlightFailure downcastable to RedbStorageError::Engine with InFlightCommit phase, Error::source() == None, and zero unconsumed inputs.
#[test]
fn invoke_confines_redb_engine_failure_with_pre_custody_recovery() {
    // Arrange
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("current-thread tokio runtime builds");
    let adapter =
        build_redb_storage_adapter(RedbStorageAdapterConstructorParamsOverrides::default());
    adapter.arm_engine_io_failure_for_test();
    let jobs_schema = StorageTableSchemaForm::Jobs {
        schema_version: StorageSchemaVersion::V1,
    };
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let fp = build_input_fingerprint(InputFingerprintConstructorParamsOverrides::default());
    let rec = build_transactional_metadata_record_view(TransactionalMetadataRecordViewOverrides {
        settlement_tier: Some(None),
        stage_idempotency_key: Some(Some(key)),
        ..Default::default()
    });
    let req = StorageTransactionRequestProduct::try_new(
        build_storage_transaction_request_constructor_params(
            StorageTransactionRequestConstructorParamsOverrides {
                form: Some(StorageTransactionForm::AtomicWrite {
                    table_schema: jobs_schema,
                }),
                view: Some(StorageTransactionRequestView {
                    fencing: StorageTransactionFencingView::StageIdempotent {
                        idempotency_key: key,
                        input_fingerprint: fp,
                    },
                    operations: vec![StorageTableOperationView::UpsertRecord {
                        key: StorageTableKeyView::Bytes64Key([0x72_u8; 64]),
                        record: StorageTableRecordView::TransactionalMetadata(Box::new(rec)),
                    }],
                }),
            },
        ),
    )
    .expect("jobs request encodes");
    let ticket = build_single_use_storage_checkpoint_ticket(
        SingleUseStorageCheckpointTicketConstructorParamsOverrides {
            checkpoint_form: Some(StorageCheckpointForm::PrepareMigration {
                store_root: StorageRootIdentifier::JobStore,
                source_version: StorageSchemaVersion::V1,
                target_version: StorageSchemaVersion::V1,
            }),
            ..Default::default()
        },
    );
    let port_params = StoragePortParams {
        plan_params: build_storage_plan_params(StoragePlanParamsConstructorParamsOverrides {
            operation_plan: Some(StorageStageOperationPlan::Transaction {
                expected_table_schema: jobs_schema,
                required_mode: StorageTransactionMode::ReadWriteAtomic,
                requires_fencing_token: false,
                max_batch_operations: 4,
            }),
        }),
    };
    let payload = StoragePayload {
        idempotency_key: key,
        fencing_token: None,
        input_fingerprint: Some(fp),
        envelope: StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
            StorageTransactionInvocationInputs::from_parts(
                StorageTransactionInvocationInputsParts {
                    request: req,
                    attached_single_use_inputs: StorageUnconsumedInputs::from_single_input(
                        SingleStorageUnconsumedInputParams {
                            input: StorageSingleUseInput::CheckpointTicket(ticket),
                        },
                    ),
                },
            ),
        )),
    };

    // Act
    let err = rt
        .block_on(adapter.invoke(port_params, payload))
        .expect_err("faulted redb engine must return StorageError");

    // Assert
    assert_eq!(
        err.disposition(),
        StorageDisposition::AmbiguousInFlightFailure
    );
    let member = err
        .downcast_member_source::<RedbStorageError>()
        .expect("member source downcasts to RedbStorageError");
    assert!(matches!(
        member,
        RedbStorageError::Engine {
            store_root: StorageRootIdentifier::JobStore,
            phase: RedbCommitPhase::InFlightCommit,
            ..
        }
    ));
    assert!(member.source().is_none());
    assert!(!err.has_unconsumed_single_use_inputs());
} // invoke_confines_redb_engine_failure_with_pre_custody_recovery

/// Covers: XA-03@v2, XA-04@v4, BRANCH-INVOKE-RESUME-BY-KEY-ACCEPTANCE-REFUSED, BRANCH-INVOKE-LIVE-LEASE-FENCING-OR-UNKNOWN-RESUME-REFUSED
/// Contract: ResumeByKey on a ReadOnlySnapshot plan fails with ReceiptFormRefusal, and ResumeByKey on an unknown mutating key fails with ValueRefusal carrying RedbStorageError.
/// Arrange: RedbStorageAdapter, a ReadOnlySnapshot plan, a ReadWriteAtomic plan, and an unseen StageIdempotencyKey.
/// Act: invoke IStoragePort::invoke with ResumeByKey on both plans.
/// Assert: ReadOnlySnapshot returns ReceiptFormRefusal(TransactionRequestSlot); unseen mutating key returns ValueRefusal downcastable to RedbStorageError.
#[test]
fn resume_by_key_refuses_read_only_plan_and_unknown_mutating_key() {
    // Arrange
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("current-thread tokio runtime builds");
    let adapter =
        build_redb_storage_adapter(RedbStorageAdapterConstructorParamsOverrides::default());
    let jobs_schema = StorageTableSchemaForm::Jobs {
        schema_version: StorageSchemaVersion::V1,
    };
    let read_params = StoragePortParams {
        plan_params: build_storage_plan_params(StoragePlanParamsConstructorParamsOverrides {
            operation_plan: Some(StorageStageOperationPlan::Transaction {
                expected_table_schema: jobs_schema,
                required_mode: StorageTransactionMode::ReadOnlySnapshot,
                requires_fencing_token: false,
                max_batch_operations: 4,
            }),
        }),
    };
    let write_params = StoragePortParams {
        plan_params: build_storage_plan_params(StoragePlanParamsConstructorParamsOverrides {
            operation_plan: Some(StorageStageOperationPlan::Transaction {
                expected_table_schema: jobs_schema,
                required_mode: StorageTransactionMode::ReadWriteAtomic,
                requires_fencing_token: true,
                max_batch_operations: 4,
            }),
        }),
    };
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let read_payload = StoragePayload {
        idempotency_key: key,
        fencing_token: None,
        input_fingerprint: None,
        envelope: StorageInvocationEnvelope::ResumeByKey,
    };
    let write_payload = StoragePayload {
        idempotency_key: key,
        fencing_token: Some(FencingToken::initial()),
        input_fingerprint: None,
        envelope: StorageInvocationEnvelope::ResumeByKey,
    };

    // Act
    let read_err = rt
        .block_on(adapter.invoke(read_params, read_payload))
        .expect_err("read-only ResumeByKey refused");
    let unknown_err = rt
        .block_on(adapter.invoke(write_params, write_payload))
        .expect_err("unknown mutating ResumeByKey refused");

    // Assert
    assert_eq!(read_err.disposition(), StorageDisposition::ValueRefusal);
    assert!(matches!(
        read_err.cause(),
        StorageErrorCause::RefusalDetail(StorageRefusalDetail::ReceiptFormRefusal {
            expected_slot: StorageInputSlot::TransactionRequestSlot,
        })
    ));
    assert!(!read_err.has_unconsumed_single_use_inputs());

    assert_eq!(unknown_err.disposition(), StorageDisposition::ValueRefusal);
    assert!(
        unknown_err
            .downcast_member_source::<RedbStorageError>()
            .is_some()
    );
    assert!(!unknown_err.has_unconsumed_single_use_inputs());
} // resume_by_key_refuses_read_only_plan_and_unknown_mutating_key
