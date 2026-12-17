//! Unit tests proving dynamically dispatched [`IStoragePort`] `&dyn` and `Box<dyn>` invocations across `XA-03` and `SW-05`.

#![allow(clippy::expect_used)]

use std::future::Future;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, InputFingerprintConstructorParamsOverrides,
    StageIdempotencyKeyConstructorParamsOverrides, build_fencing_token, build_input_fingerprint,
    build_stage_idempotency_key,
};
use protocol_products::deployment_identity::SingleUseDeploymentIdConstructorParamsOverrides;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleRootConstructorParamsOverrides, build_merkle_root,
};
use protocol_products::swarm_locators::{
    BitTorrentV1LocatorViewOverrides, SwarmCodecKind, SwarmLocatorForm, SwarmLocatorKind,
    SwarmLocatorPayloadView, SwarmLocatorProductConstructorParamsOverrides, SwarmLocatorTargetView,
    SwarmLocatorViewOverrides, build_bit_torrent_v1_locator_view, build_swarm_locator_product,
    build_swarm_locator_view,
};

use crate::declaration::{
    CasIndexRecordViewOverrides, CiphertextHoldingRecordViewOverrides,
    DecodeStorageCheckpointResponseParamsOverrides,
    DecodeStorageTransactionResponseParamsOverrides, StorageBudgetDomain,
    StorageCheckpointResponseConstructorParamsOverrides, StorageHoldingKind, StorageInputSlot,
    StoragePlanParamsConstructorParamsOverrides, StorageSchemaVersion, StorageStageOperationPlan,
    StorageTableKeyView, StorageTableOperationView, StorageTableRecordView, StorageTableSchemaForm,
    StorageTransactionFencingView, StorageTransactionForm, StorageTransactionMode,
    StorageTransactionRequestConstructorParamsOverrides, StorageTransactionRequestViewOverrides,
    StorageTransactionResponseConstructorParamsOverrides, StorageTransactionResponseView,
    StorageTransactionResultForm, build_cas_index_record_view,
    build_ciphertext_holding_record_view, build_decode_storage_checkpoint_response_params,
    build_decode_storage_transaction_response_params, build_storage_checkpoint_response_product,
    build_storage_plan_params, build_storage_transaction_request_product,
    build_storage_transaction_request_view, build_storage_transaction_response_product,
};
use crate::error::{
    PreCustodyRefusalStorageErrorParamsOverrides, SingleStorageUnconsumedInputParamsOverrides,
    StorageError, StorageRecoverableRefusalDetail, StorageUnconsumedInputs,
    build_deployment_id_single_use_input, build_pre_custody_refusal_storage_error_params,
    build_single_storage_unconsumed_input_params,
};

use super::{
    IStoragePort, StorageCallFuture, StorageInput, StorageInvocationEnvelope, StorageOutput,
    StorageOutputOverrides, StoragePayload, StoragePayloadOverrides, StoragePortParams,
    StoragePortParamsOverrides, StoragePortReturn, StorageTransactionInvocationInputs,
    StorageTransactionInvocationInputsConstructorParamsOverrides,
    StorageTransactionInvocationInputsParts, StorageTransactionInvocationInputsPartsOverrides,
    build_storage_output, build_storage_payload, build_storage_port_params,
    build_storage_transaction_invocation_inputs, build_storage_transaction_invocation_inputs_parts,
};

struct RecordingStoragePort {
    recorded_calls: Arc<Mutex<Vec<(StoragePortParams, StoragePayload)>>>,
    canned_outcomes: Mutex<Vec<StoragePortReturn>>,
}

impl IStoragePort for RecordingStoragePort {
    fn invoke<'a>(
        &'a self,
        params: StoragePortParams,
        payload: StoragePayload,
    ) -> StorageCallFuture<'a> {
        Box::pin(async move {
            let mut outcomes_guard = self
                .canned_outcomes
                .lock()
                .expect("test canned_outcomes mutex must not poison");
            if outcomes_guard.is_empty() {
                drop(outcomes_guard);
                let unconsumed = payload.envelope.into_unconsumed_inputs();
                Err(StorageError::from_pre_custody_refusal(
                    build_pre_custody_refusal_storage_error_params(
                        PreCustodyRefusalStorageErrorParamsOverrides {
                            detail: Some(StorageRecoverableRefusalDetail::ReceiptFormRefusal {
                                expected_slot: StorageInputSlot::TransactionRequestSlot,
                            }),
                            unconsumed_single_use_inputs: Some(unconsumed),
                            ..PreCustodyRefusalStorageErrorParamsOverrides::default()
                        },
                    ),
                ))
            } else {
                let outcome = outcomes_guard.remove(0);
                drop(outcomes_guard);
                self.recorded_calls
                    .lock()
                    .expect("test recorded_calls mutex must not poison")
                    .push((params, payload));
                outcome
            }
        })
    }
}

fn poll_ready_port_ok(mut future: StorageCallFuture<'_>) -> StorageOutput {
    let mut cx = Context::from_waker(Waker::noop());
    match Future::poll(future.as_mut(), &mut cx) {
        Poll::Ready(Ok(output)) => output,
        Poll::Ready(Err(err)) => panic!("expected Ok(StorageOutput), got Err({err})"),
        Poll::Pending => panic!("in-memory test StorageCallFuture must resolve immediately"),
    }
}

fn poll_ready_port_err(mut future: StorageCallFuture<'_>) -> StorageError {
    let mut cx = Context::from_waker(Waker::noop());
    match Future::poll(future.as_mut(), &mut cx) {
        Poll::Ready(Err(err)) => err,
        Poll::Ready(Ok(output)) => panic!("expected Err(StorageError), got Ok({output:?})"),
        Poll::Pending => panic!("in-memory test StorageCallFuture must resolve immediately"),
    }
}

const fn assert_send_sync<T: Send + Sync + 'static>() {}
const fn assert_send<T: Send>() {}

/// Covers: XA-03, SW-05, BRANCH-TX-INVOCATION-INPUTS-FROM-PARTS, BRANCH-INVOCATION-ENVELOPE-AND-INPUT-INTO-UNCONSUMED-INPUTS
/// Contract: &dyn IStoragePort and Box<dyn IStoragePort> satisfy Send + Sync dynamic dispatch across SW-05 multi-homed CiphertextIndex writes, separately budgeted CtMerkle512_4kV1 CasIndex writes, payload-free ResumeByKey checkpoint resumptions, and pre-custody StorageInvocationEnvelope::into_unconsumed_inputs single-use recovery.
/// Arrange: RecordingStoragePort sharing recorded_calls across &dyn and Box<dyn> and loaded with a fenced CiphertextIndex CommittedWriteReceipt (Obligated), an unfenced CasIndex CommittedWriteReceipt, and a Checkpoint response product, plus SW-05 multi-homed SwarmLocatorProduct ciphertext, CAS, ResumeByKey, and single-use-bearing refusal payloads.
/// Act:     invoke &dyn IStoragePort for CiphertextIndex, promote to Box<dyn IStoragePort> and invoke for CasIndex, ResumeByKey, and an empty-queue pre-custody refusal recovering attached single-use inputs via payload.envelope.into_unconsumed_inputs(), and decode every returned StorageOutput product via decode_receipt.
/// Assert:  all port boundary types satisfy Send + Sync and StorageCallFuture satisfies Send, recorded_calls captures all 3 succeeded (params, payload) invocations in order, CiphertextIndex and CasIndex project isolated CiphertextStore vs PlaintextCas budget domains with CtMerkle512_4kV1 on CasIndex, decoded receipts match expected CiphertextIndex (Obligated holding kind and authoritative fencing token), unfenced CasIndex, and verified_table_count == 1 Checkpoint views, and empty_queue_refusal matches the expected whole StorageError and recovers the attached DeploymentId single-use input.
#[test]
fn dyn_storage_port_dispatches_sw05_ciphertext_and_cas_index_transactions_and_resume_by_key() {
    // Arrange
    assert_send_sync::<StoragePortParams>();
    assert_send_sync::<super::StorageTransactionInvocationInputsConstructorParams>();
    assert_send_sync::<StorageTransactionInvocationInputs>();
    assert_send_sync::<StorageTransactionInvocationInputsParts>();
    assert_send_sync::<super::StorageTransactionInvocationInputsError>();
    assert_send_sync::<StorageInput>();
    assert_send_sync::<StorageInvocationEnvelope>();
    assert_send_sync::<StoragePayload>();
    assert_send_sync::<StorageOutput>();
    assert_send_sync::<StoragePortReturn>();
    assert_send_sync::<Box<dyn IStoragePort>>();
    assert_send::<StorageCallFuture<'static>>();

    let ct_schema = StorageTableSchemaForm::CiphertextIndex {
        schema_version: StorageSchemaVersion::V1,
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        locator_kind: SwarmLocatorKind::BitTorrentV1,
    };
    let ct_req_form = StorageTransactionForm::LeaseFencedAtomicWrite {
        table_schema: ct_schema,
    };
    let ct_res_form = StorageTransactionResultForm::from_request_form(ct_req_form);
    let ct_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
        bytes: None,
    });
    let locator_form = SwarmLocatorForm::BitTorrentV1RootOnly {
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let first_locator =
        build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
            form: Some(locator_form),
            view: Some(build_swarm_locator_view(SwarmLocatorViewOverrides {
                target: Some(SwarmLocatorTargetView::RootOnly {
                    object_root: ct_root,
                }),
                addressing: Some(SwarmLocatorPayloadView::BitTorrentV1(
                    build_bit_torrent_v1_locator_view(BitTorrentV1LocatorViewOverrides {
                        btih: Some([0x41_u8; 20]),
                        magnet_uri: None,
                    }),
                )),
            })),
        });
    let second_locator =
        build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
            form: Some(locator_form),
            view: Some(build_swarm_locator_view(SwarmLocatorViewOverrides {
                target: Some(SwarmLocatorTargetView::RootOnly {
                    object_root: ct_root,
                }),
                addressing: Some(SwarmLocatorPayloadView::BitTorrentV1(
                    build_bit_torrent_v1_locator_view(BitTorrentV1LocatorViewOverrides {
                        btih: Some([0x42_u8; 20]),
                        magnet_uri: None,
                    }),
                )),
            })),
        });
    let fencing_token = build_fencing_token(FencingTokenConstructorParamsOverrides {
        sequence: Some(9_u64),
    });
    let ct_request = build_storage_transaction_request_product(
        StorageTransactionRequestConstructorParamsOverrides {
            form: Some(ct_req_form),
            view: Some(build_storage_transaction_request_view(
                StorageTransactionRequestViewOverrides {
                    fencing: Some(StorageTransactionFencingView::LeaseFenced {
                        idempotency_key: build_stage_idempotency_key(
                            StageIdempotencyKeyConstructorParamsOverrides::default(),
                        ),
                        fencing_token,
                        input_fingerprint: build_input_fingerprint(
                            InputFingerprintConstructorParamsOverrides::default(),
                        ),
                    }),
                    operations: Some(vec![StorageTableOperationView::UpsertRecord {
                        key: StorageTableKeyView::CiphertextRoot(ct_root),
                        record: StorageTableRecordView::CiphertextHolding(Box::new(
                            build_ciphertext_holding_record_view(
                                CiphertextHoldingRecordViewOverrides {
                                    holding_kind: Some(StorageHoldingKind::Obligated),
                                    locators: Some(vec![first_locator, second_locator]),
                                    held_sidecars: Some(Vec::new()),
                                    ..CiphertextHoldingRecordViewOverrides::default()
                                },
                            ),
                        )),
                    }]),
                },
            )),
        },
    );
    let ct_expected_view = StorageTransactionResponseView::CommittedWrite {
        applied_operation_count: 1,
        committed_at_unix_millis: 1_700_000_005_000,
        authoritative_fencing_token: Some(fencing_token),
        retained_holding_kind: Some(StorageHoldingKind::Obligated),
    };
    let ct_output = build_storage_output(StorageOutputOverrides {
        output: Some(StorageOutput::Transaction(
            build_storage_transaction_response_product(
                StorageTransactionResponseConstructorParamsOverrides {
                    form: Some(ct_res_form),
                    view: Some(ct_expected_view.clone()),
                },
            ),
        )),
    });
    let ct_port_params = build_storage_port_params(StoragePortParamsOverrides {
        plan_params: Some(build_storage_plan_params(
            StoragePlanParamsConstructorParamsOverrides {
                operation_plan: Some(StorageStageOperationPlan::Transaction {
                    expected_table_schema: ct_schema,
                    required_mode: StorageTransactionMode::ReadWriteAtomic,
                    requires_fencing_token: true,
                    max_batch_operations: 4,
                }),
            },
        )),
    });
    let ct_payload = build_storage_payload(StoragePayloadOverrides {
        fencing_token: Some(Some(fencing_token)),
        envelope: Some(StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
            StorageTransactionInvocationInputs::from_parts(
                build_storage_transaction_invocation_inputs_parts(
                    StorageTransactionInvocationInputsPartsOverrides {
                        request: Some(ct_request.clone()),
                        attached_single_use_inputs: None,
                    },
                ),
            ),
        ))),
        ..StoragePayloadOverrides::default()
    });
    let expected_ct_payload = build_storage_payload(StoragePayloadOverrides {
        fencing_token: Some(Some(fencing_token)),
        envelope: Some(StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
            StorageTransactionInvocationInputs::from_parts(
                build_storage_transaction_invocation_inputs_parts(
                    StorageTransactionInvocationInputsPartsOverrides {
                        request: Some(ct_request),
                        attached_single_use_inputs: None,
                    },
                ),
            ),
        ))),
        ..StoragePayloadOverrides::default()
    });

    let cas_schema = StorageTableSchemaForm::CasIndex {
        schema_version: StorageSchemaVersion::V1,
    };
    let cas_req_form = StorageTransactionForm::AtomicWrite {
        table_schema: cas_schema,
    };
    let cas_res_form = StorageTransactionResultForm::from_request_form(cas_req_form);
    let cas_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
        bytes: None,
    });
    let cas_request = build_storage_transaction_request_product(
        StorageTransactionRequestConstructorParamsOverrides {
            form: Some(cas_req_form),
            view: Some(build_storage_transaction_request_view(
                StorageTransactionRequestViewOverrides {
                    fencing: None,
                    operations: Some(vec![StorageTableOperationView::UpsertRecord {
                        key: StorageTableKeyView::CasAssetRoot(cas_root),
                        record: StorageTableRecordView::CasIndex(Box::new(
                            build_cas_index_record_view(CasIndexRecordViewOverrides {
                                pinned_by_live_project: Some(true),
                                ..CasIndexRecordViewOverrides::default()
                            }),
                        )),
                    }]),
                },
            )),
        },
    );
    let cas_expected_view = StorageTransactionResponseView::CommittedWrite {
        applied_operation_count: 1,
        committed_at_unix_millis: 1_700_000_006_000,
        authoritative_fencing_token: None,
        retained_holding_kind: None,
    };
    let cas_output = build_storage_output(StorageOutputOverrides {
        output: Some(StorageOutput::Transaction(
            build_storage_transaction_response_product(
                StorageTransactionResponseConstructorParamsOverrides {
                    form: Some(cas_res_form),
                    view: Some(cas_expected_view.clone()),
                },
            ),
        )),
    });
    let cas_port_params = build_storage_port_params(StoragePortParamsOverrides {
        plan_params: Some(build_storage_plan_params(
            StoragePlanParamsConstructorParamsOverrides {
                operation_plan: Some(StorageStageOperationPlan::Transaction {
                    expected_table_schema: cas_schema,
                    required_mode: StorageTransactionMode::ReadWriteAtomic,
                    requires_fencing_token: false,
                    max_batch_operations: 4,
                }),
            },
        )),
    });
    let cas_payload = build_storage_payload(StoragePayloadOverrides {
        fencing_token: Some(None),
        envelope: Some(StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
            StorageTransactionInvocationInputs::from_parts(
                build_storage_transaction_invocation_inputs_parts(
                    StorageTransactionInvocationInputsPartsOverrides {
                        request: Some(cas_request.clone()),
                        attached_single_use_inputs: None,
                    },
                ),
            ),
        ))),
        ..StoragePayloadOverrides::default()
    });
    let expected_cas_payload = build_storage_payload(StoragePayloadOverrides {
        fencing_token: Some(None),
        envelope: Some(StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
            StorageTransactionInvocationInputs::from_parts(
                build_storage_transaction_invocation_inputs_parts(
                    StorageTransactionInvocationInputsPartsOverrides {
                        request: Some(cas_request),
                        attached_single_use_inputs: None,
                    },
                ),
            ),
        ))),
        ..StoragePayloadOverrides::default()
    });

    let cp_output = build_storage_output(StorageOutputOverrides {
        output: Some(StorageOutput::Checkpoint(
            build_storage_checkpoint_response_product(
                StorageCheckpointResponseConstructorParamsOverrides::default(),
            ),
        )),
    });
    let resume_port_params = build_storage_port_params(StoragePortParamsOverrides::default());
    let resume_payload = build_storage_payload(StoragePayloadOverrides {
        fencing_token: Some(None),
        input_fingerprint: Some(None),
        envelope: Some(StorageInvocationEnvelope::ResumeByKey),
        ..StoragePayloadOverrides::default()
    });
    let expected_resume_payload = build_storage_payload(StoragePayloadOverrides {
        fencing_token: Some(None),
        input_fingerprint: Some(None),
        envelope: Some(StorageInvocationEnvelope::ResumeByKey),
        ..StoragePayloadOverrides::default()
    });
    let refusal_payload = build_storage_payload(StoragePayloadOverrides {
        envelope: Some(StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
            build_storage_transaction_invocation_inputs(
                StorageTransactionInvocationInputsConstructorParamsOverrides {
                    attached_single_use_inputs: Some(vec![build_deployment_id_single_use_input(
                        SingleUseDeploymentIdConstructorParamsOverrides::default(),
                    )]),
                    ..StorageTransactionInvocationInputsConstructorParamsOverrides::default()
                },
            ),
        ))),
        ..StoragePayloadOverrides::default()
    });
    let expected_empty_queue_refusal =
        StorageError::from_pre_custody_refusal(build_pre_custody_refusal_storage_error_params(
            PreCustodyRefusalStorageErrorParamsOverrides {
                detail: Some(StorageRecoverableRefusalDetail::ReceiptFormRefusal {
                    expected_slot: StorageInputSlot::TransactionRequestSlot,
                }),
                unconsumed_single_use_inputs: Some(StorageUnconsumedInputs::from_single_input(
                    build_single_storage_unconsumed_input_params(
                        SingleStorageUnconsumedInputParamsOverrides {
                            input: Some(build_deployment_id_single_use_input(
                                SingleUseDeploymentIdConstructorParamsOverrides::default(),
                            )),
                        },
                    ),
                )),
                ..PreCustodyRefusalStorageErrorParamsOverrides::default()
            },
        ));
    let expected_refusal_recovered = vec![build_deployment_id_single_use_input(
        SingleUseDeploymentIdConstructorParamsOverrides::default(),
    )];

    let recorded_calls = Arc::new(Mutex::new(Vec::new()));
    let recorder = RecordingStoragePort {
        recorded_calls: Arc::clone(&recorded_calls),
        canned_outcomes: Mutex::new(vec![Ok(ct_output), Ok(cas_output), Ok(cp_output)]),
    };

    // Act
    let borrowed_port: &dyn IStoragePort = &recorder;
    let ct_outcome = poll_ready_port_ok(borrowed_port.invoke(ct_port_params, ct_payload));

    let boxed_port: Box<dyn IStoragePort> = Box::new(recorder);
    let cas_outcome = poll_ready_port_ok(boxed_port.invoke(cas_port_params, cas_payload));
    let resume_outcome = poll_ready_port_ok(boxed_port.invoke(resume_port_params, resume_payload));
    let empty_queue_refusal =
        poll_ready_port_err(boxed_port.invoke(resume_port_params, refusal_payload));

    // Assert
    let recorded_guard = recorded_calls
        .lock()
        .expect("recorded_calls mutex must not poison");
    assert_eq!(recorded_guard.len(), 3);
    assert_eq!(recorded_guard[0], (ct_port_params, expected_ct_payload));
    assert_eq!(recorded_guard[1], (cas_port_params, expected_cas_payload));
    assert_eq!(
        recorded_guard[2],
        (resume_port_params, expected_resume_payload)
    );
    drop(recorded_guard);
    assert_eq!(
        ct_schema.budget_domain(),
        StorageBudgetDomain::CiphertextStore
    );
    assert_eq!(
        cas_schema.budget_domain(),
        StorageBudgetDomain::PlaintextCas
    );
    assert_eq!(
        cas_schema.commitment_scheme_id(),
        Some(CommitmentSchemeId::CtMerkle512_4kV1)
    );

    let StorageOutput::Transaction(ct_resp_product) = ct_outcome else {
        panic!("expected StorageOutput::Transaction for CiphertextIndex");
    };
    let ct_decoded = ct_resp_product
        .decode_receipt(build_decode_storage_transaction_response_params(
            DecodeStorageTransactionResponseParamsOverrides {
                accepted_form: Some(ct_res_form),
                expected_request_form: Some(Some(ct_req_form)),
            },
        ))
        .expect("CiphertextIndex response receipt must decode");
    assert_eq!(ct_decoded.view, ct_expected_view);

    let StorageOutput::Transaction(cas_resp_product) = cas_outcome else {
        panic!("expected StorageOutput::Transaction for CasIndex");
    };
    let cas_decoded = cas_resp_product
        .decode_receipt(build_decode_storage_transaction_response_params(
            DecodeStorageTransactionResponseParamsOverrides {
                accepted_form: Some(cas_res_form),
                expected_request_form: Some(Some(cas_req_form)),
            },
        ))
        .expect("CasIndex response receipt must decode");
    assert_eq!(cas_decoded.view, cas_expected_view);

    let StorageOutput::Checkpoint(cp_resp_product) = resume_outcome else {
        panic!("expected StorageOutput::Checkpoint for ResumeByKey");
    };
    let cp_decoded = cp_resp_product
        .decode_receipt(build_decode_storage_checkpoint_response_params(
            DecodeStorageCheckpointResponseParamsOverrides::default(),
        ))
        .expect("Checkpoint response receipt must decode");
    assert_eq!(cp_decoded.view.verified_table_count, 1);
    assert_eq!(empty_queue_refusal, expected_empty_queue_refusal);
    assert_eq!(
        empty_queue_refusal.into_unconsumed_single_use_inputs(),
        expected_refusal_recovered
    );
} // dyn_storage_port_dispatches_sw05_ciphertext_and_cas_index_transactions_and_resume_by_key
