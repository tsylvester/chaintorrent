//! Unit tests covering `SW-05` `StorageHoldingKind::merge_retention` on `CiphertextIndex` atomic commits and
//! `SettledFailureAfterCommit` post-commit notification loss with subsequent replay.

use boundary_wrappers::idempotency_primitives::{
    InputFingerprintConstructorParamsOverrides, StageIdempotencyKeyConstructorParamsOverrides,
    build_input_fingerprint, build_stage_idempotency_key,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleRootConstructorParamsOverrides, build_merkle_root,
};
use protocol_products::swarm_locators::{
    SwarmCodecKind, SwarmLocatorForm, SwarmLocatorKind,
    SwarmLocatorProductConstructorParamsOverrides, SwarmLocatorTargetView,
    SwarmLocatorViewOverrides, build_swarm_locator_product, build_swarm_locator_view,
};

use crate::declaration::{
    CiphertextHoldingRecordViewOverrides, DecodeStorageTransactionResponseParams,
    MAX_TRANSACTION_OPERATIONS_U16, StorageHoldingKind, StorageIdentifier,
    StoragePlanParamsConstructorParamsOverrides, StorageSchemaVersion, StorageStageOperationPlan,
    StorageTableKeyView, StorageTableOperationView, StorageTableRecordView, StorageTableSchemaForm,
    StorageTransactionFencingView, StorageTransactionForm, StorageTransactionMode,
    StorageTransactionRequestConstructorParamsOverrides, StorageTransactionRequestViewOverrides,
    StorageTransactionResponseView, StorageTransactionResultForm,
    build_ciphertext_holding_record_view, build_storage_plan_params,
    build_storage_transaction_request_product, build_storage_transaction_request_view,
};
use crate::error::{
    PostCustodyMemberStorageErrorParams, ScopedStorageFailureContextParams, StorageError,
    StorageFailedOperationForm, StorageFailureContext, StorageFailureScope,
    StoragePostCustodyDisposition,
};
use crate::port::{
    IStoragePort, StorageInput, StorageInvocationEnvelope, StorageOutput, StoragePayloadOverrides,
    StoragePortParamsOverrides, StorageTransactionInvocationInputsConstructorParamsOverrides,
    build_storage_payload, build_storage_port_params, build_storage_transaction_invocation_inputs,
};

use super::test::poll_ready;
use super::{
    InMemoryStoragePortConstructorParamsOverrides, StorageSubstituteMemberError,
    StorageSubstituteServiceState, build_in_memory_storage_port,
};

/// Covers: XA-03@v3, BRANCH-INVOKE-ATOMIC-TRANSACTION-COMMIT-AND-POST-COMMIT-OUTCOME@v3
/// Contract: CiphertextIndex AtomicWrite merges SW-05 StorageHoldingKind retention (Voluntary + Obligated -> Obligated) in CommittedWriteReceipt and SettledFailureAfterCommit commits state before returning SettledPostEffectFailure while subsequent replays observe committed output.
/// Arrange: SettledFailureAfterCommit(1) InMemoryStoragePort and a 2-op CtMerkle512_4kV1 BitTorrentV1 CiphertextIndex AtomicWrite batch pairing Voluntary and Obligated multi-homed records.
/// Act: poll port.invoke once (triggering SimulatedPostCommitNotificationDrop) and replay the identical StageIdempotencyKey via ResumeByKey.
/// Assert: first call returns SettledPostEffectFailure(SimulatedPostCommitNotificationDrop) with empty unconsumed inputs, and ResumeByKey replay returns CommittedWriteReceipt with applied_operation_count = 2 and retained_holding_kind = Some(Obligated).
#[test]
fn invoke_atomic_transaction_commit_retention_merge_and_post_commit_notification_drop() {
    // Arrange
    let port = build_in_memory_storage_port(InMemoryStoragePortConstructorParamsOverrides {
        initial_state: Some(StorageSubstituteServiceState::SettledFailureAfterCommit {
            remaining_failures: 1,
            initial_fencing_floor: None,
        }),
        ..InMemoryStoragePortConstructorParamsOverrides::default()
    });
    let ct_schema = StorageTableSchemaForm::CiphertextIndex {
        schema_version: StorageSchemaVersion::V1,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        locator_kind: SwarmLocatorKind::BitTorrentV1,
    };
    let write_form = StorageTransactionForm::AtomicWrite {
        table_schema: ct_schema,
    };
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let fp = build_input_fingerprint(InputFingerprintConstructorParamsOverrides::default());
    let root_a = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
        bytes: Some([0x21_u8; 64]),
    });
    let root_b = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
        bytes: Some([0x43_u8; 64]),
    });
    let loc_form = SwarmLocatorForm::BitTorrentV1RootOnly {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let loc_a = build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
        form: Some(loc_form),
        view: Some(build_swarm_locator_view(SwarmLocatorViewOverrides {
            target: Some(SwarmLocatorTargetView::RootOnly {
                object_root: root_a,
            }),
            ..SwarmLocatorViewOverrides::default()
        })),
    });
    let loc_b = build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
        form: Some(loc_form),
        view: Some(build_swarm_locator_view(SwarmLocatorViewOverrides {
            target: Some(SwarmLocatorTargetView::RootOnly {
                object_root: root_b,
            }),
            ..SwarmLocatorViewOverrides::default()
        })),
    });
    let rec_voluntary = StorageTableRecordView::CiphertextHolding(Box::new(
        build_ciphertext_holding_record_view(CiphertextHoldingRecordViewOverrides {
            holding_kind: Some(StorageHoldingKind::Voluntary),
            deployment_id: Some(None),
            locators: Some(vec![loc_a]),
            held_sidecars: Some(Vec::new()),
            ..CiphertextHoldingRecordViewOverrides::default()
        }),
    ));
    let rec_obligated = StorageTableRecordView::CiphertextHolding(Box::new(
        build_ciphertext_holding_record_view(CiphertextHoldingRecordViewOverrides {
            holding_kind: Some(StorageHoldingKind::Obligated),
            deployment_id: Some(None),
            locators: Some(vec![loc_b]),
            held_sidecars: Some(Vec::new()),
            ..CiphertextHoldingRecordViewOverrides::default()
        }),
    ));
    let ct_params = build_storage_port_params(StoragePortParamsOverrides {
        plan_params: Some(build_storage_plan_params(
            StoragePlanParamsConstructorParamsOverrides {
                operation_plan: Some(StorageStageOperationPlan::Transaction {
                    expected_table_schema: ct_schema,
                    required_mode: StorageTransactionMode::ReadWriteAtomic,
                    requires_fencing_token: false,
                    max_batch_operations: MAX_TRANSACTION_OPERATIONS_U16,
                }),
            },
        )),
    });
    let ct_req = build_storage_transaction_request_product(
        StorageTransactionRequestConstructorParamsOverrides {
            form: Some(write_form),
            view: Some(build_storage_transaction_request_view(
                StorageTransactionRequestViewOverrides {
                    fencing: Some(StorageTransactionFencingView::StageIdempotent {
                        idempotency_key: stage_key,
                        input_fingerprint: fp,
                    }),
                    operations: Some(vec![
                        StorageTableOperationView::UpsertRecord {
                            key: StorageTableKeyView::CiphertextRoot(root_a),
                            record: rec_voluntary,
                        },
                        StorageTableOperationView::UpsertRecord {
                            key: StorageTableKeyView::CiphertextRoot(root_b),
                            record: rec_obligated,
                        },
                    ]),
                },
            )),
        },
    );

    // Act
    let drop_err = poll_ready(port.invoke(
        ct_params,
        build_storage_payload(StoragePayloadOverrides {
            idempotency_key: Some(stage_key),
            fencing_token: Some(None),
            input_fingerprint: Some(Some(fp)),
            envelope: Some(StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
                build_storage_transaction_invocation_inputs(
                    StorageTransactionInvocationInputsConstructorParamsOverrides {
                        request: Some(ct_req),
                        attached_single_use_inputs: None,
                    },
                ),
            ))),
        }),
    ))
    .expect_err("first commit on SettledFailureAfterCommit(1) must drop notification");
    let settled_out = poll_ready(port.invoke(
        ct_params,
        build_storage_payload(StoragePayloadOverrides {
            idempotency_key: Some(stage_key),
            fencing_token: Some(None),
            input_fingerprint: Some(None),
            envelope: Some(StorageInvocationEnvelope::ResumeByKey),
        }),
    ))
    .expect("ResumeByKey after SettledFailureAfterCommit must return committed output");

    // Assert
    let expected_drop_member = StorageSubstituteMemberError::SimulatedPostCommitNotificationDrop {
        operation_form: StorageFailedOperationForm::Transaction(write_form),
    };
    let expected_drop_outer =
        StorageError::from_post_custody_member(PostCustodyMemberStorageErrorParams {
            disposition: StoragePostCustodyDisposition::SettledPostEffectFailure,
            member_id: StorageIdentifier::Redb,
            source: Box::new(expected_drop_member.clone()),
            context: Some(StorageFailureContext::from_scope(
                ScopedStorageFailureContextParams {
                    scope: StorageFailureScope::Transaction(write_form),
                    stage_idempotency_key: Some(stage_key),
                    fencing_token: None,
                },
            )),
        });
    assert_eq!(drop_err, expected_drop_outer);
    assert_eq!(
        drop_err.downcast_member_source::<StorageSubstituteMemberError>(),
        Some(&expected_drop_member)
    );
    assert!(drop_err.into_unconsumed_single_use_inputs().is_empty());
    let StorageOutput::Transaction(resp) = settled_out else {
        panic!("expected committed transaction output");
    };
    let decoded = resp
        .decode_receipt(DecodeStorageTransactionResponseParams {
            accepted_form: StorageTransactionResultForm::CommittedWriteReceipt {
                table_schema: ct_schema,
                fenced: false,
            },
            expected_request_form: Some(write_form),
        })
        .expect("CommittedWriteReceipt must pass decode_receipt");
    assert!(matches!(
        decoded.view,
        StorageTransactionResponseView::CommittedWrite {
            applied_operation_count: 2,
            authoritative_fencing_token: None,
            retained_holding_kind: Some(StorageHoldingKind::Obligated),
            ..
        }
    ));
} // invoke_atomic_transaction_commit_retention_merge_and_post_commit_notification_drop
