//! Telemetry tests proving required direct `tracing` spans, parent-child links, structured outcome
//! events, setting-named bound/deadline/scope events, zero secret/path leakage, and zero measured
//! duration fields exclusively via `telemetry_capture::capture` (`RO-04`, `RO-05@v2`).

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, InputFingerprintConstructorParamsOverrides,
    StageIdempotencyKeyConstructorParamsOverrides, build_input_fingerprint,
    build_stage_idempotency_key,
};
use filesystem_port::declaration::{
    FilesystemDeclarationOverrides, FilesystemHolderScope, FilesystemIdentifier,
    build_filesystem_declaration,
};
use filesystem_port::port_substitute::{
    FilesystemPortSubstituteConstructorParamsOverrides, FilesystemSubstituteState,
    build_filesystem_port_substitute,
};
use storage_port::declaration::{
    StorageIdentifier, StoragePlanParamsConstructorParamsOverrides, StorageRootIdentifier,
    StorageSchemaVersion, StorageStageOperationPlan, StorageTableKeyView,
    StorageTableOperationView, StorageTableRecordView, StorageTableSchemaForm,
    StorageTransactionFencingView, StorageTransactionForm, StorageTransactionMode,
    StorageTransactionRequestConstructorParamsOverrides, StorageTransactionRequestProduct,
    StorageTransactionRequestView, TransactionalMetadataRecordViewOverrides,
    build_storage_plan_params, build_storage_transaction_request_constructor_params,
    build_transactional_metadata_record_view,
};
use storage_port::error::{
    EmptyStorageUnconsumedInputsParams, StorageDisposition, StorageUnconsumedInputs,
};
use storage_port::port::{
    IStoragePort, StorageInput, StorageInvocationEnvelope, StoragePayload, StoragePortParams,
    StorageTransactionInvocationInputs, StorageTransactionInvocationInputsParts,
};
use telemetry_capture::capture::{ArmCaptureParams, arm};

use crate::declaration::{
    DeclareRedbStorageDeps, DeclareRedbStorageParams, DeclareRedbStoragePayload,
    declare_redb_storage,
};
use crate::settings::{
    RedbStorageSettingKey, RedbStorageSettingsOverrides, build_redb_storage_settings,
};

use super::interface::{REDB_STORAGE_TRACING_TARGET, RedbFilesystemBackingBinding};
use super::mock::{RedbStorageAdapterConstructorParamsOverrides, build_redb_storage_adapter};

/// Covers: RO-04, RO-05@v2, ST-02, XA-03@v2, BRANCH-INVOKE-MUTATING-COMMIT-SUCCESS
/// Contract: mutating invoke emits "redb_storage_invoke" with closed identifier fields, child "redb_storage_filesystem_call" linked to invoke span, "ok" outcome events, zero database_path leakage, and zero duration fields.
/// Arrange: armed telemetry_capture on REDB_STORAGE_TRACING_TARGET, RedbStorageAdapter with sentinel database_path, and a valid Jobs AtomicWrite payload.
/// Act: invoke IStoragePort::invoke on a current-thread tokio runtime and finish the CaptureGuard.
/// Assert: invoke and child filesystem spans carry required fields and parent link, ok outcome events are recorded, sentinel database_path never appears, and zero duration fields appear.
#[test]
fn telemetry_records_invoke_and_child_filesystem_spans_without_durations_or_paths() {
    // Arrange
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("current-thread tokio runtime builds");
    let sentinel_path = "var/lib/chaintorrent/telemetry_sentinel_path.redb";
    let settings = build_redb_storage_settings(RedbStorageSettingsOverrides {
        scoped_store_roots: Some(BTreeSet::from([StorageRootIdentifier::JobStore])),
        database_path: Some(sentinel_path.to_owned()),
        ..Default::default()
    });
    let decl = declare_redb_storage(
        &DeclareRedbStorageDeps {},
        DeclareRedbStorageParams {},
        DeclareRedbStoragePayload::HolderScoped(settings),
    )
    .expect("holder declaration succeeds")
    .declaration;
    let adapter = build_redb_storage_adapter(RedbStorageAdapterConstructorParamsOverrides {
        declaration: Some(decl),
        ..Default::default()
    });
    let jobs_schema = StorageTableSchemaForm::Jobs {
        schema_version: StorageSchemaVersion::V1,
    };
    let tx_form = StorageTransactionForm::AtomicWrite {
        table_schema: jobs_schema,
    };
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::StageExecution),
        ..Default::default()
    });
    let fp = build_input_fingerprint(InputFingerprintConstructorParamsOverrides::default());
    let record =
        build_transactional_metadata_record_view(TransactionalMetadataRecordViewOverrides {
            settlement_tier: Some(None),
            stage_idempotency_key: Some(Some(key)),
            ..Default::default()
        });
    let request = StorageTransactionRequestProduct::try_new(
        build_storage_transaction_request_constructor_params(
            StorageTransactionRequestConstructorParamsOverrides {
                form: Some(tx_form),
                view: Some(StorageTransactionRequestView {
                    fencing: StorageTransactionFencingView::StageIdempotent {
                        idempotency_key: key,
                        input_fingerprint: fp,
                    },
                    operations: vec![StorageTableOperationView::UpsertRecord {
                        key: StorageTableKeyView::Bytes64Key([0x44_u8; 64]),
                        record: StorageTableRecordView::TransactionalMetadata(Box::new(record)),
                    }],
                }),
            },
        ),
    )
    .expect("jobs request encodes");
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
                    request,
                    attached_single_use_inputs: StorageUnconsumedInputs::from_empty(
                        EmptyStorageUnconsumedInputsParams,
                    ),
                },
            ),
        )),
    };
    let guard = arm(ArmCaptureParams {
        targets: vec![REDB_STORAGE_TRACING_TARGET.to_owned()],
        max_records: 64,
    });

    // Act
    let outcome = rt.block_on(adapter.invoke(port_params, payload));
    let captured = guard.finish();

    // Assert
    assert!(outcome.is_ok());
    let invoke_span = captured
        .spans
        .iter()
        .find(|s| s.name == "redb_storage_invoke")
        .expect("redb_storage_invoke span recorded");
    assert_eq!(
        invoke_span.field("member_id"),
        Some(StorageIdentifier::Redb.name())
    );
    assert_eq!(invoke_span.field("operation_domain"), Some("transaction"));
    assert_eq!(
        invoke_span.field("store_root"),
        Some(StorageRootIdentifier::JobStore.name())
    );
    assert_eq!(invoke_span.field("operation_form"), Some(tx_form.name()));
    assert_eq!(
        invoke_span.field("idempotency_scope"),
        Some(IdempotencyScopeKind::StageExecution.name())
    );
    assert_eq!(invoke_span.field("envelope_kind"), Some("fresh"));

    let fs_span = captured
        .spans
        .iter()
        .find(|s| s.name == "redb_storage_filesystem_call")
        .expect("redb_storage_filesystem_call child span recorded");
    assert_eq!(fs_span.parent_span_id, Some(invoke_span.id));
    assert_eq!(
        fs_span.field("member_id"),
        Some(StorageIdentifier::Redb.name())
    );
    assert_eq!(
        fs_span.field("filesystem_identifier"),
        Some(FilesystemIdentifier::Os.name())
    );
    assert_eq!(
        fs_span.field("holder_scope"),
        Some(FilesystemHolderScope::JobAndIdempotencyStore.name())
    );
    assert!(fs_span.field("filesystem_operation").is_some());

    let invoke_ok_event = captured
        .events
        .iter()
        .find(|e| e.parent_span_id == Some(invoke_span.id) && e.field("outcome") == Some("ok"))
        .expect("invoke ok outcome event recorded");
    assert!(invoke_ok_event.field("result_form").is_some());
    assert!(
        captured
            .events
            .iter()
            .any(|e| e.parent_span_id == Some(fs_span.id) && e.field("outcome") == Some("ok"))
    );

    let forbidden_duration_keys = [
        "duration_millis",
        "duration_micros",
        "elapsed",
        "duration_ms",
    ];
    for span in &captured.spans {
        for (k, v) in &span.fields {
            assert!(!forbidden_duration_keys.contains(&k.as_str()));
            assert!(!v.contains(sentinel_path));
        }
    }
    for event in &captured.events {
        for (k, v) in &event.fields {
            assert!(!forbidden_duration_keys.contains(&k.as_str()));
            assert!(!v.contains(sentinel_path));
        }
    }
} // telemetry_records_invoke_and_child_filesystem_spans_without_durations_or_paths

/// Covers: RO-04, RO-05@v2, ST-02, XA-04@v4, BRANCH-INVOKE-FRESH-RECEIPT-ACCEPTANCE-REFUSED, BRANCH-INVOKE-FILESYSTEM-PERSISTENCE-FAILURE
/// Contract: scope refusals emit a setting-named "scoped_store_roots" event and deadline-elapsed filesystem failures emit a setting-named "call_deadline_millis" event plus "err" outcome events.
/// Arrange: a JobStore-only adapter probed with an out-of-scope CasIndex request, and a JobStore adapter backed by a DeadlineElapsedBeforeEffect FilesystemPortSubstitute.
/// Act: invoke both under armed telemetry_capture on REDB_STORAGE_TRACING_TARGET.
/// Assert: first capture records "scoped_store_roots" and outcome="err"; second capture records "call_deadline_millis" and outcome="err" with PreEffectFailure disposition.
#[test]
fn telemetry_emits_setting_named_events_for_scope_and_deadline_bounds() {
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
    let scope_adapter = build_redb_storage_adapter(RedbStorageAdapterConstructorParamsOverrides {
        declaration: Some(decl.clone()),
        ..Default::default()
    });

    let fs_decl = build_filesystem_declaration(FilesystemDeclarationOverrides {
        identifier: Some(FilesystemIdentifier::Os),
        holder_scope: Some(FilesystemHolderScope::JobAndIdempotencyStore),
        ..Default::default()
    });
    let deadline_fs =
        build_filesystem_port_substitute(FilesystemPortSubstituteConstructorParamsOverrides {
            declaration: Some(fs_decl.clone()),
            initial_state: Some(FilesystemSubstituteState::DeadlineElapsedBeforeEffect),
            ..Default::default()
        });
    let deadline_bindings = BTreeMap::from([(
        StorageRootIdentifier::JobStore,
        RedbFilesystemBackingBinding {
            filesystem_identifier: FilesystemIdentifier::Os,
            declaration: fs_decl,
            port: Arc::new(deadline_fs),
        },
    )]);
    let deadline_adapter =
        build_redb_storage_adapter(RedbStorageAdapterConstructorParamsOverrides {
            declaration: Some(decl),
            filesystem_bindings: Some(deadline_bindings),
        });

    let cas_schema = StorageTableSchemaForm::CasIndex {
        schema_version: StorageSchemaVersion::V1,
    };
    let cas_req = StorageTransactionRequestProduct::try_new(
        build_storage_transaction_request_constructor_params(
            StorageTransactionRequestConstructorParamsOverrides {
                form: Some(StorageTransactionForm::ReadSnapshot {
                    table_schema: cas_schema,
                }),
                ..Default::default()
            },
        ),
    )
    .expect("cas read request encodes");
    let cas_plan = StoragePortParams {
        plan_params: build_storage_plan_params(StoragePlanParamsConstructorParamsOverrides {
            operation_plan: Some(StorageStageOperationPlan::Transaction {
                expected_table_schema: cas_schema,
                required_mode: StorageTransactionMode::ReadOnlySnapshot,
                requires_fencing_token: false,
                max_batch_operations: 2,
            }),
        }),
    };
    let cas_payload = StoragePayload {
        idempotency_key: build_stage_idempotency_key(
            StageIdempotencyKeyConstructorParamsOverrides::default(),
        ),
        fencing_token: None,
        input_fingerprint: None,
        envelope: StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
            StorageTransactionInvocationInputs::from_parts(
                StorageTransactionInvocationInputsParts {
                    request: cas_req,
                    attached_single_use_inputs: StorageUnconsumedInputs::from_empty(
                        EmptyStorageUnconsumedInputsParams,
                    ),
                },
            ),
        )),
    };

    let jobs_schema = StorageTableSchemaForm::Jobs {
        schema_version: StorageSchemaVersion::V1,
    };
    let jobs_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let jobs_fp = build_input_fingerprint(InputFingerprintConstructorParamsOverrides::default());
    let jobs_rec =
        build_transactional_metadata_record_view(TransactionalMetadataRecordViewOverrides {
            settlement_tier: Some(None),
            stage_idempotency_key: Some(Some(jobs_key)),
            ..Default::default()
        });
    let jobs_req = StorageTransactionRequestProduct::try_new(
        build_storage_transaction_request_constructor_params(
            StorageTransactionRequestConstructorParamsOverrides {
                form: Some(StorageTransactionForm::AtomicWrite {
                    table_schema: jobs_schema,
                }),
                view: Some(StorageTransactionRequestView {
                    fencing: StorageTransactionFencingView::StageIdempotent {
                        idempotency_key: jobs_key,
                        input_fingerprint: jobs_fp,
                    },
                    operations: vec![StorageTableOperationView::UpsertRecord {
                        key: StorageTableKeyView::Bytes64Key([0x55_u8; 64]),
                        record: StorageTableRecordView::TransactionalMetadata(Box::new(jobs_rec)),
                    }],
                }),
            },
        ),
    )
    .expect("jobs write request encodes");
    let jobs_plan = StoragePortParams {
        plan_params: build_storage_plan_params(StoragePlanParamsConstructorParamsOverrides {
            operation_plan: Some(StorageStageOperationPlan::Transaction {
                expected_table_schema: jobs_schema,
                required_mode: StorageTransactionMode::ReadWriteAtomic,
                requires_fencing_token: false,
                max_batch_operations: 2,
            }),
        }),
    };
    let jobs_payload = StoragePayload {
        idempotency_key: jobs_key,
        fencing_token: None,
        input_fingerprint: Some(jobs_fp),
        envelope: StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
            StorageTransactionInvocationInputs::from_parts(
                StorageTransactionInvocationInputsParts {
                    request: jobs_req,
                    attached_single_use_inputs: StorageUnconsumedInputs::from_empty(
                        EmptyStorageUnconsumedInputsParams,
                    ),
                },
            ),
        )),
    };

    // Act
    let scope_guard = arm(ArmCaptureParams {
        targets: vec![REDB_STORAGE_TRACING_TARGET.to_owned()],
        max_records: 32,
    });
    let scope_err = rt
        .block_on(scope_adapter.invoke(cas_plan, cas_payload))
        .expect_err("out-of-scope CasIndex must be refused");
    let scope_captured = scope_guard.finish();

    let deadline_guard = arm(ArmCaptureParams {
        targets: vec![REDB_STORAGE_TRACING_TARGET.to_owned()],
        max_records: 32,
    });
    let deadline_err = rt
        .block_on(deadline_adapter.invoke(jobs_plan, jobs_payload))
        .expect_err("deadline-elapsed filesystem must fail");
    let deadline_captured = deadline_guard.finish();

    // Assert
    assert_eq!(scope_err.disposition(), StorageDisposition::ValueRefusal);
    assert!(scope_captured.events.iter().any(|e| {
        e.field("setting_key") == Some(RedbStorageSettingKey::ScopedStoreRoots.name())
    }));
    assert!(
        scope_captured
            .events
            .iter()
            .any(|e| e.field("outcome") == Some("err"))
    );

    assert_eq!(
        deadline_err.disposition(),
        StorageDisposition::PreEffectFailure
    );
    assert!(deadline_captured.events.iter().any(|e| {
        e.field("setting_key") == Some(RedbStorageSettingKey::CallDeadlineMillis.name())
    }));
    assert!(deadline_captured.events.iter().any(|e| {
        e.field("outcome") == Some("err")
            && e.field("disposition") == Some(StorageDisposition::PreEffectFailure.name())
    }));
} // telemetry_emits_setting_named_events_for_scope_and_deadline_bounds
