//! Unit tests proving [`super::call_storage`] post-acceptance port error surfacing, opaque member-source reference
//! downcasting, and direct `StorageOutput` success returns inside `tracing` spans across `XA-03@v2`.

#![allow(clippy::expect_used)]

use std::sync::Arc;

use boundary_wrappers::secret_wrapper::SecretWrapperConstructorParamsOverrides;

use crate::acceptance::StorageOperationDomain;
use crate::declaration::{
    StorageCheckpointForm, StorageCheckpointInvocationInputsOverrides,
    StorageCheckpointRequestConstructorParamsOverrides,
    StorageCheckpointResponseConstructorParamsOverrides, StorageCheckpointResultForm,
    StorageIdentifier, StoragePlanParamsConstructorParamsOverrides, StorageRootIdentifier,
    StorageSchemaVersion, StorageStageOperationPlan, StorageTableId, StorageTableSchemaForm,
    StorageTransactionForm, StorageTransactionResponseConstructorParamsOverrides,
    StorageTransactionResultForm, build_storage_checkpoint_invocation_inputs,
    build_storage_checkpoint_request_product, build_storage_checkpoint_response_product,
    build_storage_plan_params, build_storage_transaction_response_product,
};
use crate::error::{
    PreCustodyMemberStorageErrorParamsOverrides, ScopedStorageFailureContextParams, StorageError,
    StorageFailureContext, StorageFailureScope, StoragePreCustodyDisposition,
    StorageUnconsumedInputs, SyntheticStorageMemberError, SyntheticStorageMemberErrorOverrides,
    build_boxed_storage_member_error, build_pre_custody_member_storage_error_params,
    build_secret_wrapper_single_use_input, build_synthetic_storage_member_error,
};
use crate::port::{
    StorageInput, StorageInvocationEnvelope, StorageOutput, StoragePayloadOverrides,
    StoragePortParams, build_storage_payload,
};

use super::test_telemetry::{CapturedTelemetry, QueueStoragePort, RecordingSubscriber, poll_ready};
use super::{
    SharedStoragePort, StorageCallDepsConstructorParamsOverrides, StorageCallParamsOverrides,
    StorageRegisteredMemberOverrides, build_storage_call_deps, build_storage_call_params,
    build_storage_registered_member, call_storage,
};

/// Covers: XA-03@v2, BRANCH-CALL-PORT-ERROR-SURFACED-INTACT
/// Contract: when on-receipt accept_storage_forms succeeds and member.port.invoke returns Err(error), call_storage emits a secret-free tracing error event and surfaces StorageError unchanged with opaque member-source downcasting and unconsumed single-use inputs intact.
/// Arrange: QueueStoragePort returning a PreEffectFailure StorageError carrying SyntheticStorageMemberError and a SecretWrapper-backed BoundaryWrapper single-use recovery item.
/// Act:     invoke call_storage with an admitted Fresh(Transaction) payload under a recording tracing subscriber, assert whole-error equality, downcast SyntheticStorageMemberError by reference, and extract unconsumed single-use inputs.
/// Assert:  IStoragePort::invoke is called once, outer StorageError matches expected_error via assert_eq!, downcast_member_source::<SyntheticStorageMemberError>() matches expected_member_error, single-use input is recovered intact, and telemetry records pre_effect_failure and duration_micros without leaking secret bytes.
#[test]
fn call_storage_surfaces_port_member_error_and_downcasts_opaque_source_unchanged() {
    // Arrange
    let secret_marker: &[u8; 32] = b"PORT_ERR_SECRET_SINGLE_USE_00314";
    let jobs_schema = StorageTableSchemaForm::Jobs {
        schema_version: StorageSchemaVersion::V1,
    };
    let tx_form = StorageTransactionForm::AtomicWrite {
        table_schema: jobs_schema,
    };
    let expected_member_error =
        build_synthetic_storage_member_error(SyntheticStorageMemberErrorOverrides {
            member_id: Some(StorageIdentifier::Redb),
            table_id: Some(StorageTableId::Jobs),
            detail: Some(String::from("write transaction conflicted on jobs root")),
        });
    let payload = build_storage_payload(StoragePayloadOverrides::default());
    let context = StorageFailureContext::from_scope(ScopedStorageFailureContextParams {
        scope: StorageFailureScope::Transaction(tx_form),
        stage_idempotency_key: Some(payload.idempotency_key),
        fencing_token: payload.fencing_token,
    });
    let port_error =
        StorageError::from_pre_custody_member(build_pre_custody_member_storage_error_params(
            PreCustodyMemberStorageErrorParamsOverrides {
                disposition: Some(StoragePreCustodyDisposition::PreEffectFailure),
                member_id: Some(StorageIdentifier::Redb),
                source: Some(build_boxed_storage_member_error(
                    SyntheticStorageMemberErrorOverrides {
                        member_id: Some(StorageIdentifier::Redb),
                        table_id: Some(StorageTableId::Jobs),
                        detail: Some(String::from("write transaction conflicted on jobs root")),
                    },
                )),
                context: Some(Some(context.clone())),
                unconsumed_single_use_inputs: Some(StorageUnconsumedInputs::from_single_input(
                    crate::error::SingleStorageUnconsumedInputParams {
                        input: build_secret_wrapper_single_use_input(
                            SecretWrapperConstructorParamsOverrides {
                                secret_bytes: Some(secret_marker.to_vec()),
                                ..SecretWrapperConstructorParamsOverrides::default()
                            },
                        ),
                    },
                )),
            },
        ));
    let expected_error =
        StorageError::from_pre_custody_member(build_pre_custody_member_storage_error_params(
            PreCustodyMemberStorageErrorParamsOverrides {
                disposition: Some(StoragePreCustodyDisposition::PreEffectFailure),
                member_id: Some(StorageIdentifier::Redb),
                source: Some(build_boxed_storage_member_error(
                    SyntheticStorageMemberErrorOverrides {
                        member_id: Some(StorageIdentifier::Redb),
                        table_id: Some(StorageTableId::Jobs),
                        detail: Some(String::from("write transaction conflicted on jobs root")),
                    },
                )),
                context: Some(Some(context)),
                unconsumed_single_use_inputs: Some(StorageUnconsumedInputs::from_single_input(
                    crate::error::SingleStorageUnconsumedInputParams {
                        input: build_secret_wrapper_single_use_input(
                            SecretWrapperConstructorParamsOverrides {
                                secret_bytes: Some(secret_marker.to_vec()),
                                ..SecretWrapperConstructorParamsOverrides::default()
                            },
                        ),
                    },
                )),
            },
        ));
    let expected_recovered = vec![build_secret_wrapper_single_use_input(
        SecretWrapperConstructorParamsOverrides {
            secret_bytes: Some(secret_marker.to_vec()),
            ..SecretWrapperConstructorParamsOverrides::default()
        },
    )];

    let queue_port = QueueStoragePort::with_outcomes(vec![Err(port_error)]);
    let recorded_params = Arc::clone(&queue_port.invocations);
    let port: SharedStoragePort = Arc::new(queue_port);
    let deps = build_storage_call_deps(StorageCallDepsConstructorParamsOverrides {
        members: Some(vec![build_storage_registered_member(
            port,
            StorageRegisteredMemberOverrides::default(),
        )]),
    });
    let call_params = build_storage_call_params(StorageCallParamsOverrides::default());

    let telemetry = CapturedTelemetry::default();
    let subscriber = RecordingSubscriber::new(telemetry.clone());

    // Act
    let surfaced = tracing::subscriber::with_default(subscriber, || {
        poll_ready(call_storage(&deps, call_params, payload))
            .expect_err("port error must surface intact")
    });

    // Assert
    assert_eq!(
        recorded_params.lock().expect("recorded_params mutex").len(),
        1
    );
    assert_eq!(surfaced, expected_error);
    let downcast = surfaced
        .downcast_member_source::<SyntheticStorageMemberError>()
        .expect("opaque SyntheticStorageMemberError must downcast by reference");
    assert_eq!(downcast, &expected_member_error);
    assert_eq!(
        surfaced.into_unconsumed_single_use_inputs(),
        expected_recovered
    );

    let rendered = telemetry.rendered_summary();
    assert!(rendered.contains("pre_effect_failure"));
    assert!(rendered.contains("duration_micros="));
    assert!(!rendered.contains("PORT_ERR_SECRET_SINGLE_USE_00314"));
} // call_storage_surfaces_port_member_error_and_downcasts_opaque_source_unchanged

/// Covers: XA-03@v2, BRANCH-CALL-PORT-SUCCESS
/// Contract: when on-receipt accept_storage_forms succeeds and member.port.invoke returns Ok(output), call_storage emits a structured tracing success event naming duration_micros, member, operation_domain, and output result_form identifiers and returns StorageOutput directly.
/// Arrange: QueueStoragePort loaded with a CommittedWriteReceipt Transaction output and a CheckpointSnapshotReceipt Checkpoint output.
/// Act:     invoke call_storage for an admitted Fresh(Transaction) write, an admitted ResumeByKey write, and an admitted Fresh(Checkpoint) snapshot under a recording tracing subscriber.
/// Assert:  each call returns Ok matching the expected StorageOutput directly, forwards exact StoragePortParams, and records duration_micros plus canonical member, operation_domain, and result_form spellings in tracing spans and events.
#[test]
fn call_storage_dispatches_admitted_transaction_and_checkpoint_inside_secret_free_tracing_span() {
    // Arrange
    let jobs_schema = StorageTableSchemaForm::Jobs {
        schema_version: StorageSchemaVersion::V1,
    };
    let tx_form = StorageTransactionForm::AtomicWrite {
        table_schema: jobs_schema,
    };
    let tx_res_form = StorageTransactionResultForm::from_request_form(tx_form);
    let expected_tx_output =
        StorageOutput::Transaction(build_storage_transaction_response_product(
            StorageTransactionResponseConstructorParamsOverrides {
                form: Some(tx_res_form),
                view: None,
            },
        ));
    let cp_form = StorageCheckpointForm::CreateCheckpoint {
        store_root: StorageRootIdentifier::JobStore,
        schema_version: StorageSchemaVersion::V1,
    };
    let cp_res_form = StorageCheckpointResultForm::from_request_form(cp_form);
    let expected_cp_output = StorageOutput::Checkpoint(build_storage_checkpoint_response_product(
        StorageCheckpointResponseConstructorParamsOverrides {
            form: Some(cp_res_form),
            view: None,
        },
    ));

    let queue_port = QueueStoragePort::with_outcomes(vec![
        Ok(expected_tx_output.clone()),
        Ok(expected_tx_output.clone()),
        Ok(expected_cp_output.clone()),
    ]);
    let recorded_params = Arc::clone(&queue_port.invocations);
    let port: SharedStoragePort = Arc::new(queue_port);
    let deps = build_storage_call_deps(StorageCallDepsConstructorParamsOverrides {
        members: Some(vec![build_storage_registered_member(
            port,
            StorageRegisteredMemberOverrides::default(),
        )]),
    });
    let tx_params = build_storage_call_params(StorageCallParamsOverrides::default());
    let cp_params = build_storage_call_params(StorageCallParamsOverrides {
        plan_params: Some(build_storage_plan_params(
            StoragePlanParamsConstructorParamsOverrides {
                operation_plan: Some(StorageStageOperationPlan::Checkpoint {
                    target_store_root: StorageRootIdentifier::JobStore,
                    operation_kind: cp_form.operation_kind(),
                    source_or_active_version: StorageSchemaVersion::V1,
                    target_version: StorageSchemaVersion::V1,
                }),
            },
        )),
        ..StorageCallParamsOverrides::default()
    });
    let fresh_tx_payload = build_storage_payload(StoragePayloadOverrides::default());
    let resume_tx_payload = build_storage_payload(StoragePayloadOverrides {
        envelope: Some(StorageInvocationEnvelope::ResumeByKey),
        fencing_token: Some(None),
        input_fingerprint: Some(None),
        ..StoragePayloadOverrides::default()
    });
    let fresh_cp_payload = build_storage_payload(StoragePayloadOverrides {
        envelope: Some(StorageInvocationEnvelope::Fresh(StorageInput::Checkpoint(
            build_storage_checkpoint_invocation_inputs(
                StorageCheckpointInvocationInputsOverrides {
                    request: Some(build_storage_checkpoint_request_product(
                        StorageCheckpointRequestConstructorParamsOverrides {
                            form: Some(cp_form),
                            view: None,
                        },
                    )),
                    migration_ticket: Some(None),
                },
            ),
        ))),
        ..StoragePayloadOverrides::default()
    });

    let telemetry = CapturedTelemetry::default();
    let subscriber = RecordingSubscriber::new(telemetry.clone());

    // Act
    let (tx_fresh_res, tx_resume_res, cp_fresh_res) =
        tracing::subscriber::with_default(subscriber, || {
            (
                poll_ready(call_storage(&deps, tx_params, fresh_tx_payload)),
                poll_ready(call_storage(&deps, tx_params, resume_tx_payload)),
                poll_ready(call_storage(&deps, cp_params, fresh_cp_payload)),
            )
        });

    // Assert
    assert_eq!(
        tx_fresh_res.expect("Fresh tx must succeed"),
        expected_tx_output
    );
    assert_eq!(
        tx_resume_res.expect("ResumeByKey tx must succeed"),
        expected_tx_output
    );
    assert_eq!(
        cp_fresh_res.expect("Fresh cp must succeed"),
        expected_cp_output
    );
    assert_eq!(
        *recorded_params.lock().expect("recorded_params mutex"),
        vec![
            StoragePortParams {
                plan_params: tx_params.plan_params,
            },
            StoragePortParams {
                plan_params: tx_params.plan_params,
            },
            StoragePortParams {
                plan_params: cp_params.plan_params,
            },
        ]
    );

    let spans_len = telemetry.spans.lock().expect("spans mutex").len();
    let events_len = telemetry.events.lock().expect("events mutex").len();
    assert_eq!(spans_len, 3);
    assert_eq!(events_len, 3);
    let rendered = telemetry.rendered_summary();
    assert!(rendered.contains("duration_micros="));
    assert!(rendered.contains(StorageIdentifier::Redb.name()));
    assert!(rendered.contains(&format!(
        "operation_domain={}",
        StorageOperationDomain::Transaction.name()
    )));
    assert!(rendered.contains(&format!(
        "operation_domain={}",
        StorageOperationDomain::Checkpoint.name()
    )));
    assert!(rendered.contains(tx_res_form.name()));
    assert!(rendered.contains(cp_res_form.name()));
} // call_storage_dispatches_admitted_transaction_and_checkpoint_inside_secret_free_tracing_span
