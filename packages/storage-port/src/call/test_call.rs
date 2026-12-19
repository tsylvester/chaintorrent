//! Unit tests proving [`super::call_storage`] dispatch, pre-custody descriptor refusals, single-use move recovery,
//! opaque member-source downcasting, and secret-free `tracing` spans and structured outcome events across `XA-03@v2`.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::SecretWrapperConstructorParamsOverrides;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdViewOverrides,
    SingleUseDeploymentIdConstructorParamsOverrides, build_deployment_id_view,
};

use crate::declaration::{
    STORAGE_PRESENCE_NONCE_BYTES, SingleUseCheckpointTicketViewOverrides,
    SingleUseStorageCheckpointTicketConstructorParamsOverrides, StorageCheckpointForm,
    StorageCheckpointInvocationInputsOverrides, StorageCheckpointRequestConstructorParamsOverrides,
    StorageCrossSlotRelation, StorageDeclarationConstructorParamsOverrides, StorageIdentifier,
    StorageInputSlot, StoragePlanParamsConstructorParamsOverrides, StorageRootIdentifier,
    StorageSchemaVersion, StorageStageOperationPlan, StorageTableSchemaForm,
    StorageTransactionForm, StorageTransactionRequestConstructorParamsOverrides,
    build_single_use_checkpoint_ticket_view, build_single_use_storage_checkpoint_ticket,
    build_storage_checkpoint_invocation_inputs, build_storage_checkpoint_request_product,
    build_storage_declaration, build_storage_plan_params,
    build_storage_transaction_request_product,
};
use crate::error::{
    CheckpointTicketUnconsumedInputParams, EmptyStorageUnconsumedInputsParams,
    PreCustodyRefusalStorageErrorParams, ScopedStorageFailureContextParams, StorageError,
    StorageFailureContext, StorageFailureScope, StoragePreCustodyDisposition,
    StorageRecoverableRefusalDetail, StorageUnconsumedInputs,
    build_checkpoint_ticket_single_use_input, build_deployment_id_single_use_input,
    build_secret_wrapper_single_use_input,
};
use crate::port::{
    StorageInput, StorageInvocationEnvelope, StoragePayloadOverrides,
    StorageTransactionInvocationInputsConstructorParamsOverrides, build_storage_payload,
    build_storage_transaction_invocation_inputs,
};

use super::test_telemetry::{CapturedTelemetry, QueueStoragePort, RecordingSubscriber, poll_ready};
use super::{
    SharedStoragePort, StorageCallDeps, StorageCallDepsConstructorParamsOverrides,
    StorageCallParamsOverrides, StorageRegisteredMemberOverrides, build_storage_call_deps,
    build_storage_call_params, build_storage_registered_member, call_storage,
};

/// Covers: XA-03@v2, BRANCH-CALL-UNSELECTED-IDENTIFIER
/// Contract: when deps.member(params.identifier) returns None, call_storage refuses dispatch before invoking any IStoragePort, builds coherent StorageFailureContext, emits a secret-free tracing refusal event, and preserves all unconsumed StorageSingleUseInput items in submission order.
/// Arrange: empty StorageCallDeps, a Fresh(Transaction) payload carrying [CheckpointTicket, DeploymentId, SecretWrapper-backed BoundaryWrapper], and a ResumeByKey Checkpoint payload.
/// Act:     invoke call_storage against the empty registry for both payloads under a recording tracing subscriber.
/// Assert:  both resolve to Err matching the whole expected StorageError (ValueRefusal, UnselectedIdentifier { Redb }, coherent Transaction or Checkpoint context), recover all 3 attached single-use inputs in submission order, and emit secret-free span and refusal event fields including duration_micros while omitting secret marker bytes.
#[test]
fn call_storage_refuses_unselected_identifier_and_recovers_single_use_inputs_in_order() {
    // Arrange
    let secret_marker: &[u8; 32] = b"UNSELECTED_MEMBER_RAW_SECRET_077";
    let empty_deps = build_storage_call_deps(StorageCallDepsConstructorParamsOverrides::default());
    let jobs_schema = StorageTableSchemaForm::Jobs {
        schema_version: StorageSchemaVersion::V1,
    };
    let tx_form = StorageTransactionForm::AtomicWrite {
        table_schema: jobs_schema,
    };
    let tx_inputs = build_storage_transaction_invocation_inputs(
        StorageTransactionInvocationInputsConstructorParamsOverrides {
            request: Some(build_storage_transaction_request_product(
                StorageTransactionRequestConstructorParamsOverrides {
                    form: Some(tx_form),
                    view: None,
                },
            )),
            attached_single_use_inputs: Some(vec![
                build_checkpoint_ticket_single_use_input(
                    SingleUseStorageCheckpointTicketConstructorParamsOverrides {
                        view: Some(build_single_use_checkpoint_ticket_view(
                            SingleUseCheckpointTicketViewOverrides {
                                presence_nonce: Some([0x11_u8; STORAGE_PRESENCE_NONCE_BYTES]),
                                ..SingleUseCheckpointTicketViewOverrides::default()
                            },
                        )),
                        ..SingleUseStorageCheckpointTicketConstructorParamsOverrides::default()
                    },
                ),
                build_deployment_id_single_use_input(
                    SingleUseDeploymentIdConstructorParamsOverrides {
                        view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                            bytes: Some([0x22_u8; BYTES64_IDENTIFIER_BYTES]),
                        })),
                        ..SingleUseDeploymentIdConstructorParamsOverrides::default()
                    },
                ),
                build_secret_wrapper_single_use_input(SecretWrapperConstructorParamsOverrides {
                    secret_bytes: Some(secret_marker.to_vec()),
                    ..SecretWrapperConstructorParamsOverrides::default()
                }),
            ]),
        },
    );
    let expected_unconsumed =
        StorageUnconsumedInputs::try_new(crate::error::StorageUnconsumedInputsConstructorParams {
            inputs: vec![
                build_checkpoint_ticket_single_use_input(
                    SingleUseStorageCheckpointTicketConstructorParamsOverrides {
                        view: Some(build_single_use_checkpoint_ticket_view(
                            SingleUseCheckpointTicketViewOverrides {
                                presence_nonce: Some([0x11_u8; STORAGE_PRESENCE_NONCE_BYTES]),
                                ..SingleUseCheckpointTicketViewOverrides::default()
                            },
                        )),
                        ..SingleUseStorageCheckpointTicketConstructorParamsOverrides::default()
                    },
                ),
                build_deployment_id_single_use_input(
                    SingleUseDeploymentIdConstructorParamsOverrides {
                        view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                            bytes: Some([0x22_u8; BYTES64_IDENTIFIER_BYTES]),
                        })),
                        ..SingleUseDeploymentIdConstructorParamsOverrides::default()
                    },
                ),
                build_secret_wrapper_single_use_input(SecretWrapperConstructorParamsOverrides {
                    secret_bytes: Some(secret_marker.to_vec()),
                    ..SecretWrapperConstructorParamsOverrides::default()
                }),
            ],
        })
        .expect("3 expected single-use inputs lie within MAX_UNCONSUMED_SINGLE_USE_INPUTS");

    let expected_fresh_recovered = vec![
        build_checkpoint_ticket_single_use_input(
            SingleUseStorageCheckpointTicketConstructorParamsOverrides {
                view: Some(build_single_use_checkpoint_ticket_view(
                    SingleUseCheckpointTicketViewOverrides {
                        presence_nonce: Some([0x11_u8; STORAGE_PRESENCE_NONCE_BYTES]),
                        ..SingleUseCheckpointTicketViewOverrides::default()
                    },
                )),
                ..SingleUseStorageCheckpointTicketConstructorParamsOverrides::default()
            },
        ),
        build_deployment_id_single_use_input(SingleUseDeploymentIdConstructorParamsOverrides {
            view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                bytes: Some([0x22_u8; BYTES64_IDENTIFIER_BYTES]),
            })),
            ..SingleUseDeploymentIdConstructorParamsOverrides::default()
        }),
        build_secret_wrapper_single_use_input(SecretWrapperConstructorParamsOverrides {
            secret_bytes: Some(secret_marker.to_vec()),
            ..SecretWrapperConstructorParamsOverrides::default()
        }),
    ];

    let fresh_payload = build_storage_payload(StoragePayloadOverrides {
        envelope: Some(StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
            tx_inputs,
        ))),
        ..StoragePayloadOverrides::default()
    });
    let expected_fresh_context =
        StorageFailureContext::from_scope(ScopedStorageFailureContextParams {
            scope: StorageFailureScope::Transaction(tx_form),
            stage_idempotency_key: Some(fresh_payload.idempotency_key),
            fencing_token: fresh_payload.fencing_token,
        });
    let expected_fresh_error =
        StorageError::from_pre_custody_refusal(PreCustodyRefusalStorageErrorParams {
            disposition: StoragePreCustodyDisposition::ValueRefusal,
            detail: StorageRecoverableRefusalDetail::UnselectedIdentifier {
                identifier: StorageIdentifier::Redb,
            },
            context: Some(expected_fresh_context),
            unconsumed_single_use_inputs: expected_unconsumed,
        });
    let tx_call_params = build_storage_call_params(StorageCallParamsOverrides::default());

    let cp_form = StorageCheckpointForm::CreateCheckpoint {
        store_root: StorageRootIdentifier::JobStore,
        schema_version: StorageSchemaVersion::V1,
    };
    let cp_plan_params = build_storage_plan_params(StoragePlanParamsConstructorParamsOverrides {
        operation_plan: Some(StorageStageOperationPlan::Checkpoint {
            target_store_root: StorageRootIdentifier::JobStore,
            operation_kind: cp_form.operation_kind(),
            source_or_active_version: StorageSchemaVersion::V1,
            target_version: StorageSchemaVersion::V1,
        }),
    });
    let resume_payload = build_storage_payload(StoragePayloadOverrides {
        envelope: Some(StorageInvocationEnvelope::ResumeByKey),
        input_fingerprint: Some(None),
        ..StoragePayloadOverrides::default()
    });
    let expected_resume_error =
        StorageError::from_pre_custody_refusal(PreCustodyRefusalStorageErrorParams {
            disposition: StoragePreCustodyDisposition::ValueRefusal,
            detail: StorageRecoverableRefusalDetail::UnselectedIdentifier {
                identifier: StorageIdentifier::Redb,
            },
            context: Some(StorageFailureContext::from_scope(
                ScopedStorageFailureContextParams {
                    scope: StorageFailureScope::Checkpoint(cp_form),
                    stage_idempotency_key: Some(resume_payload.idempotency_key),
                    fencing_token: resume_payload.fencing_token,
                },
            )),
            unconsumed_single_use_inputs: StorageUnconsumedInputs::from_empty(
                EmptyStorageUnconsumedInputsParams,
            ),
        });

    let telemetry = CapturedTelemetry::default();
    let subscriber = RecordingSubscriber::new(telemetry.clone());

    // Act
    let (fresh_outcome, resume_outcome) = tracing::subscriber::with_default(subscriber, || {
        let first = poll_ready(call_storage(&empty_deps, tx_call_params, fresh_payload));
        let second = poll_ready(call_storage(
            &empty_deps,
            build_storage_call_params(StorageCallParamsOverrides {
                plan_params: Some(cp_plan_params),
                ..StorageCallParamsOverrides::default()
            }),
            resume_payload,
        ));
        (first, second)
    });

    // Assert
    let fresh_err = fresh_outcome.expect_err("unselected member must refuse Fresh call");
    assert_eq!(fresh_err, expected_fresh_error);
    let recovered = fresh_err.into_unconsumed_single_use_inputs();
    assert_eq!(recovered, expected_fresh_recovered);

    let resume_err = resume_outcome.expect_err("unselected member must refuse ResumeByKey call");
    assert_eq!(resume_err, expected_resume_error);
    assert!(resume_err.into_unconsumed_single_use_inputs().is_empty());

    let spans_len = telemetry
        .spans
        .lock()
        .expect("telemetry spans mutex must not poison")
        .len();
    let events_len = telemetry
        .events
        .lock()
        .expect("telemetry events mutex must not poison")
        .len();
    assert_eq!(spans_len, 2);
    assert_eq!(events_len, 2);
    let rendered_all = telemetry.rendered_summary();
    assert!(!rendered_all.contains("UNSELECTED_MEMBER_RAW_SECRET_077"));
    assert!(rendered_all.contains("unselected_identifier"));
    assert!(rendered_all.contains("duration_micros="));
} // call_storage_refuses_unselected_identifier_and_recovers_single_use_inputs_in_order

/// Covers: XA-03@v2, BRANCH-CALL-FRESH-RECEIPT-ACCEPTANCE-REFUSED
/// Contract: when on-receipt accept_storage_forms rejects a Fresh Transaction or Checkpoint payload, call_storage refuses ahead of byte decoding, single-use consumption, or IStoragePort::invoke with ReceiptFormRefusal and full by-move single-use recovery.
/// Arrange: JobStore-scoped Redb member backed by QueueStoragePort, a disallowed SagaRun Transaction payload carrying a SecretWrapper-backed BoundaryWrapper, and a PrepareMigration Checkpoint payload carrying a mismatched CommitMigration ticket.
/// Act:     invoke call_storage for both invalid Fresh payloads under a recording tracing subscriber.
/// Assert:  QueueStoragePort receives 0 invocations, both calls return Err matching the whole expected StorageError (ReceiptFormRefusal on TransactionRequestSlot and MigrationTicketSlot), all attached single-use inputs are recovered intact by move, and tracing records duration_micros while omitting secret marker bytes.
#[test]
fn call_storage_refuses_fresh_transaction_and_checkpoint_descriptor_mismatches_before_port_invoke()
{
    // Arrange
    let secret_marker: &[u8; 32] = b"FRESH_REFUSAL_SECRET_PAYLOAD_088";
    let queue_port = QueueStoragePort::with_outcomes(Vec::new());
    let invocations = Arc::clone(&queue_port.invocations);
    let port: SharedStoragePort = Arc::new(queue_port);
    let jobs_schema = StorageTableSchemaForm::Jobs {
        schema_version: StorageSchemaVersion::V1,
    };
    let tx_form = StorageTransactionForm::AtomicWrite {
        table_schema: jobs_schema,
    };
    let prep_cp = StorageCheckpointForm::PrepareMigration {
        store_root: StorageRootIdentifier::JobStore,
        source_version: StorageSchemaVersion::V1,
        target_version: StorageSchemaVersion::V1,
    };
    let commit_cp = StorageCheckpointForm::CommitMigration {
        store_root: StorageRootIdentifier::JobStore,
        source_version: StorageSchemaVersion::V1,
        target_version: StorageSchemaVersion::V1,
    };
    let declaration = build_storage_declaration(StorageDeclarationConstructorParamsOverrides {
        scoped_store_roots: Some(BTreeSet::from([StorageRootIdentifier::JobStore])),
        accepted_table_schemas: Some(BTreeSet::from([jobs_schema])),
        accepted_transaction_forms: Some(BTreeSet::from([tx_form])),
        accepted_checkpoint_forms: Some(BTreeSet::from([prep_cp, commit_cp])),
        cross_slot_relations: Some(StorageCrossSlotRelation::ALL.into_iter().collect()),
        ..StorageDeclarationConstructorParamsOverrides::default()
    });
    let deps: StorageCallDeps =
        build_storage_call_deps(StorageCallDepsConstructorParamsOverrides {
            members: Some(vec![build_storage_registered_member(
                port,
                StorageRegisteredMemberOverrides {
                    declaration: Some(declaration),
                },
            )]),
        });

    let saga_run_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaRun),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    let tx_payload = build_storage_payload(StoragePayloadOverrides {
        idempotency_key: Some(saga_run_key),
        envelope: Some(StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
            build_storage_transaction_invocation_inputs(
                StorageTransactionInvocationInputsConstructorParamsOverrides {
                    request: Some(build_storage_transaction_request_product(
                        StorageTransactionRequestConstructorParamsOverrides {
                            form: Some(tx_form),
                            view: None,
                        },
                    )),
                    attached_single_use_inputs: Some(vec![build_secret_wrapper_single_use_input(
                        SecretWrapperConstructorParamsOverrides {
                            secret_bytes: Some(secret_marker.to_vec()),
                            ..SecretWrapperConstructorParamsOverrides::default()
                        },
                    )]),
                },
            ),
        ))),
        ..StoragePayloadOverrides::default()
    });
    let expected_tx_error =
        StorageError::from_pre_custody_refusal(PreCustodyRefusalStorageErrorParams {
            disposition: StoragePreCustodyDisposition::ValueRefusal,
            detail: StorageRecoverableRefusalDetail::ReceiptFormRefusal {
                expected_slot: StorageInputSlot::TransactionRequestSlot,
            },
            context: Some(StorageFailureContext::from_scope(
                ScopedStorageFailureContextParams {
                    scope: StorageFailureScope::Transaction(tx_form),
                    stage_idempotency_key: Some(saga_run_key),
                    fencing_token: tx_payload.fencing_token,
                },
            )),
            unconsumed_single_use_inputs: StorageUnconsumedInputs::from_single_input(
                crate::error::SingleStorageUnconsumedInputParams {
                    input: build_secret_wrapper_single_use_input(
                        SecretWrapperConstructorParamsOverrides {
                            secret_bytes: Some(secret_marker.to_vec()),
                            ..SecretWrapperConstructorParamsOverrides::default()
                        },
                    ),
                },
            ),
        });
    let expected_tx_recovered = vec![build_secret_wrapper_single_use_input(
        SecretWrapperConstructorParamsOverrides {
            secret_bytes: Some(secret_marker.to_vec()),
            ..SecretWrapperConstructorParamsOverrides::default()
        },
    )];

    let mismatched_ticket = build_single_use_storage_checkpoint_ticket(
        SingleUseStorageCheckpointTicketConstructorParamsOverrides {
            checkpoint_form: Some(commit_cp),
            view: Some(build_single_use_checkpoint_ticket_view(
                SingleUseCheckpointTicketViewOverrides {
                    presence_nonce: Some([0x54_u8; STORAGE_PRESENCE_NONCE_BYTES]),
                    ..SingleUseCheckpointTicketViewOverrides::default()
                },
            )),
        },
    );
    let expected_ticket = build_single_use_storage_checkpoint_ticket(
        SingleUseStorageCheckpointTicketConstructorParamsOverrides {
            checkpoint_form: Some(commit_cp),
            view: Some(build_single_use_checkpoint_ticket_view(
                SingleUseCheckpointTicketViewOverrides {
                    presence_nonce: Some([0x54_u8; STORAGE_PRESENCE_NONCE_BYTES]),
                    ..SingleUseCheckpointTicketViewOverrides::default()
                },
            )),
        },
    );
    let cp_payload = build_storage_payload(StoragePayloadOverrides {
        envelope: Some(StorageInvocationEnvelope::Fresh(StorageInput::Checkpoint(
            build_storage_checkpoint_invocation_inputs(
                StorageCheckpointInvocationInputsOverrides {
                    request: Some(build_storage_checkpoint_request_product(
                        StorageCheckpointRequestConstructorParamsOverrides {
                            form: Some(prep_cp),
                            view: None,
                        },
                    )),
                    migration_ticket: Some(Some(mismatched_ticket)),
                },
            ),
        ))),
        ..StoragePayloadOverrides::default()
    });
    let expected_cp_error =
        StorageError::from_pre_custody_refusal(PreCustodyRefusalStorageErrorParams {
            disposition: StoragePreCustodyDisposition::ValueRefusal,
            detail: StorageRecoverableRefusalDetail::ReceiptFormRefusal {
                expected_slot: StorageInputSlot::MigrationTicketSlot,
            },
            context: Some(StorageFailureContext::from_scope(
                ScopedStorageFailureContextParams {
                    scope: StorageFailureScope::Checkpoint(prep_cp),
                    stage_idempotency_key: Some(cp_payload.idempotency_key),
                    fencing_token: cp_payload.fencing_token,
                },
            )),
            unconsumed_single_use_inputs: StorageUnconsumedInputs::from_checkpoint_ticket(
                CheckpointTicketUnconsumedInputParams {
                    migration_ticket: Some(expected_ticket),
                },
            ),
        });
    let expected_cp_recovered = vec![build_checkpoint_ticket_single_use_input(
        SingleUseStorageCheckpointTicketConstructorParamsOverrides {
            checkpoint_form: Some(commit_cp),
            view: Some(build_single_use_checkpoint_ticket_view(
                SingleUseCheckpointTicketViewOverrides {
                    presence_nonce: Some([0x54_u8; STORAGE_PRESENCE_NONCE_BYTES]),
                    ..SingleUseCheckpointTicketViewOverrides::default()
                },
            )),
        },
    )];
    let cp_call_params = build_storage_call_params(StorageCallParamsOverrides {
        plan_params: Some(build_storage_plan_params(
            StoragePlanParamsConstructorParamsOverrides {
                operation_plan: Some(StorageStageOperationPlan::Checkpoint {
                    target_store_root: StorageRootIdentifier::JobStore,
                    operation_kind: prep_cp.operation_kind(),
                    source_or_active_version: StorageSchemaVersion::V1,
                    target_version: StorageSchemaVersion::V1,
                }),
            },
        )),
        ..StorageCallParamsOverrides::default()
    });

    let telemetry = CapturedTelemetry::default();
    let subscriber = RecordingSubscriber::new(telemetry.clone());

    // Act
    let (tx_result, cp_result) = tracing::subscriber::with_default(subscriber, || {
        let first = poll_ready(call_storage(
            &deps,
            build_storage_call_params(StorageCallParamsOverrides::default()),
            tx_payload,
        ));
        let second = poll_ready(call_storage(&deps, cp_call_params, cp_payload));
        (first, second)
    });

    // Assert
    assert!(
        invocations
            .lock()
            .expect("invocations mutex must not poison")
            .is_empty()
    );
    let tx_err = tx_result.expect_err("SagaRun Fresh transaction must be refused on receipt");
    assert_eq!(tx_err, expected_tx_error);
    assert_eq!(
        tx_err.into_unconsumed_single_use_inputs(),
        expected_tx_recovered
    );

    let cp_err = cp_result.expect_err("mismatched migration ticket must be refused on receipt");
    assert_eq!(cp_err, expected_cp_error);
    assert_eq!(
        cp_err.into_unconsumed_single_use_inputs(),
        expected_cp_recovered
    );

    let rendered_telemetry = telemetry.rendered_summary();
    assert!(!rendered_telemetry.contains("FRESH_REFUSAL_SECRET_PAYLOAD_088"));
    assert!(rendered_telemetry.contains("duration_micros="));
} // call_storage_refuses_fresh_transaction_and_checkpoint_descriptor_mismatches_before_port_invoke
