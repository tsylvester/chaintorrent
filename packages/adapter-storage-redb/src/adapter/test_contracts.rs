//! Contract-runner and `SW-05@v2` retention/budget unit tests executing `run_storage_producer_contract`,
//! `run_storage_consumer_contract`, and `run_storage_port_contract` over [`super::RedbStorageAdapter`]
//! backed by [`filesystem_port::port_substitute::FilesystemPortSubstitute`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    InputFingerprintConstructorParamsOverrides, StageIdempotencyKeyConstructorParamsOverrides,
    build_input_fingerprint, build_stage_idempotency_key,
};
use protocol_products::merkle_commitment::{CommitmentSchemeId, build_merkle_root};
use protocol_products::swarm_locators::{
    SwarmCodecKind, SwarmLocatorForm, SwarmLocatorKind,
    SwarmLocatorProductConstructorParamsOverrides, SwarmLocatorTargetView,
    SwarmLocatorViewOverrides, build_swarm_locator_product, build_swarm_locator_view,
};
use storage_port::call::{
    StorageCallParams, StorageConsumerContractDeps, StorageConsumerContractParams,
    StorageConsumerContractPayload, StorageProducerContractDeps, StorageProducerContractParams,
    StorageProducerContractPayload, call_storage, run_storage_consumer_contract,
    run_storage_producer_contract,
};
use storage_port::declaration::{
    CiphertextHoldingRecordViewOverrides, DecodeStorageTransactionResponseParams,
    StorageBudgetDomain, StorageHoldingKind, StorageIdentifier,
    StoragePlanParamsConstructorParamsOverrides, StorageSchemaVersion, StorageStageOperationPlan,
    StorageTableKeyView, StorageTableOperationView, StorageTableRecordView, StorageTableSchemaForm,
    StorageTransactionFencingView, StorageTransactionForm, StorageTransactionMode,
    StorageTransactionRequestProduct, StorageTransactionRequestView,
    StorageTransactionResponseView, StorageTransactionResultForm,
    build_ciphertext_holding_record_view, build_storage_plan_params,
    build_storage_transaction_request_constructor_params,
};
use storage_port::error::{EmptyStorageUnconsumedInputsParams, StorageUnconsumedInputs};
use storage_port::port::{
    StorageInput, StorageInvocationEnvelope, StorageOutput, StoragePayload,
    StorageTransactionInvocationInputs, StorageTransactionInvocationInputsParts,
};
use storage_port::port_substitute::{
    StoragePortContractDeps, StoragePortContractParams, StoragePortContractPayload,
    run_storage_port_contract,
};

use super::mock::{RedbStorageAdapterConstructorParamsOverrides, build_redb_storage_call_deps};

/// Covers: XA-03@v2, XA-04@v4, SW-05@v2, ST-02, BRANCH-INVOKE-READ-SNAPSHOT-ISOLATED-SUCCESS, BRANCH-INVOKE-VERIFY-CHECKPOINT, BRANCH-INVOKE-MUTATING-COMMIT-SUCCESS, BRANCH-INVOKE-SETTLED-REPLAY-OUTPUT-OR-FAILURE
/// Contract: RedbStorageAdapter passes run_storage_producer_contract across all 51 transaction forms, 30 checkpoint forms, and idempotent mutating replays.
/// Arrange: StorageCallDeps registering RedbStorageAdapter across all six ST-02 store roots and bounded producer contract params.
/// Act: await run_storage_producer_contract on a current-thread tokio runtime.
/// Assert: returns Ok with verified case count covering every accepted transaction and checkpoint form.
#[test]
fn redb_storage_adapter_passes_producer_contract() {
    // Arrange
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("current-thread tokio runtime builds");
    let call_deps =
        build_redb_storage_call_deps(RedbStorageAdapterConstructorParamsOverrides::default());
    let deps = StorageProducerContractDeps { call_deps };
    let params = StorageProducerContractParams {
        identifier: StorageIdentifier::Redb,
        seed: 0x5EED_0001_u64,
        cases_per_form: 1,
    };
    let payload = StorageProducerContractPayload {
        regression_cases: Vec::new(),
    };

    // Act
    let result = rt.block_on(run_storage_producer_contract(&deps, params, payload));

    // Assert
    let report = result.expect("RedbStorageAdapter must pass storage producer contract");
    assert!(report.cases_verified >= 81);
} // redb_storage_adapter_passes_producer_contract

/// Covers: XA-03@v2, XA-04@v4, SW-05@v2, ST-02, BRANCH-INVOKE-FRESH-RECEIPT-ACCEPTANCE-REFUSED, BRANCH-INVOKE-RESUME-BY-KEY-ACCEPTANCE-REFUSED, BRANCH-INVOKE-DECODE-OR-PRE-CUSTODY-VALIDATION-REFUSED, BRANCH-INVOKE-MUTATING-CONFLICT-ACID-ROLLBACK, BRANCH-INVOKE-MUTATING-COMMIT-SUCCESS
/// Contract: RedbStorageAdapter passes run_storage_consumer_contract across direct IStoragePort::invoke and call_storage, including unaccepted forms, declared bounds, malformed frames, and single-use recovery.
/// Arrange: StorageCallDeps registering RedbStorageAdapter across all six ST-02 store roots and bounded consumer contract params.
/// Act: await run_storage_consumer_contract on a current-thread tokio runtime.
/// Assert: returns Ok with verified case count covering all four StorageConsumerContractCheck invariants.
#[test]
fn redb_storage_adapter_passes_consumer_contract() {
    // Arrange
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("current-thread tokio runtime builds");
    let call_deps =
        build_redb_storage_call_deps(RedbStorageAdapterConstructorParamsOverrides::default());
    let deps = StorageConsumerContractDeps { call_deps };
    let params = StorageConsumerContractParams {
        identifier: StorageIdentifier::Redb,
        seed: 0x5EED_0002_u64,
        cases_per_form: 1,
    };
    let payload = StorageConsumerContractPayload {
        regression_cases: Vec::new(),
    };

    // Act
    let result = rt.block_on(run_storage_consumer_contract(&deps, params, payload));

    // Assert
    let report = result.expect("RedbStorageAdapter must pass storage consumer contract");
    assert!(report.cases_verified >= 100);
} // redb_storage_adapter_passes_consumer_contract

/// Covers: XA-03@v2, XA-04@v4, SW-05@v2, ST-02, BRANCH-INVOKE-READ-SNAPSHOT-ISOLATED-SUCCESS, BRANCH-INVOKE-VERIFY-CHECKPOINT, BRANCH-INVOKE-IDEMPOTENCY-KEY-PAYLOAD-MISMATCH, BRANCH-INVOKE-SETTLED-REPLAY-OUTPUT-OR-FAILURE, BRANCH-INVOKE-LIVE-LEASE-FENCING-OR-UNKNOWN-RESUME-REFUSED, BRANCH-INVOKE-MUTATING-CONFLICT-ACID-ROLLBACK, BRANCH-INVOKE-MUTATING-COMMIT-SUCCESS
/// Contract: RedbStorageAdapter passes run_storage_port_contract across snapshot ordering, ACID rollback, fencing monotonicity, checkpoint/migration lifecycle, and single-use custody refusals.
/// Arrange: StorageCallDeps registering RedbStorageAdapter across all six ST-02 store roots and bounded port contract params.
/// Act: await run_storage_port_contract on a current-thread tokio runtime.
/// Assert: returns Ok with verified case count covering all five StoragePortContractCheck invariants.
#[test]
fn redb_storage_adapter_passes_port_contract() {
    // Arrange
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("current-thread tokio runtime builds");
    let call_deps =
        build_redb_storage_call_deps(RedbStorageAdapterConstructorParamsOverrides::default());
    let deps = StoragePortContractDeps { call_deps };
    let params = StoragePortContractParams {
        identifier: StorageIdentifier::Redb,
        seed: 0x5EED_0003_u64,
        cases_per_form: 1,
    };
    let payload = StoragePortContractPayload {
        regression_cases: Vec::new(),
    };

    // Act
    let result = rt.block_on(run_storage_port_contract(&deps, params, payload));

    // Assert
    let report = result.expect("RedbStorageAdapter must pass storage port contract");
    assert!(report.cases_verified >= 5);
} // redb_storage_adapter_passes_port_contract

/// Covers: SW-05@v2, XA-03@v2, BRANCH-INVOKE-MUTATING-COMMIT-SUCCESS
/// Contract: CiphertextIndex atomic writes enforce StorageHoldingKind::merge_retention so combining Voluntary and Obligated holdings yields Obligated retention under CiphertextStore budget domain.
/// Arrange: RedbStorageAdapter registered in StorageCallDeps and an AtomicWrite batch writing one Voluntary and one Obligated CiphertextHoldingRecordView.
/// Act: invoke call_storage with the batch and decode the CommittedWriteReceipt.
/// Assert: committed write reports applied_operation_count == 2 and retained_holding_kind == Some(StorageHoldingKind::Obligated).
#[test]
fn ciphertext_index_merges_obligated_and_voluntary_holding_retention() {
    // Arrange
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("current-thread tokio runtime builds");
    let call_deps =
        build_redb_storage_call_deps(RedbStorageAdapterConstructorParamsOverrides::default());
    let ct_schema = StorageTableSchemaForm::CiphertextIndex {
        schema_version: StorageSchemaVersion::V1,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        locator_kind: SwarmLocatorKind::BitTorrentV1,
    };
    let tx_form = StorageTransactionForm::AtomicWrite {
        table_schema: ct_schema,
    };
    let res_form = StorageTransactionResultForm::from_request_form(tx_form);
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let fp = build_input_fingerprint(InputFingerprintConstructorParamsOverrides::default());
    let root_a = build_merkle_root(Default::default());
    let root_b = build_merkle_root(
        protocol_products::merkle_commitment::MerkleRootConstructorParamsOverrides {
            scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
            bytes: Some([0x22_u8; 64]),
        },
    );
    let locator_form = SwarmLocatorForm::BitTorrentV1RootOnly {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let loc_a = build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
        form: Some(locator_form),
        view: Some(build_swarm_locator_view(SwarmLocatorViewOverrides {
            target: Some(SwarmLocatorTargetView::RootOnly {
                object_root: root_a,
            }),
            ..Default::default()
        })),
    });
    let loc_b = build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
        form: Some(locator_form),
        view: Some(build_swarm_locator_view(SwarmLocatorViewOverrides {
            target: Some(SwarmLocatorTargetView::RootOnly {
                object_root: root_b,
            }),
            ..Default::default()
        })),
    });
    let rec_voluntary =
        build_ciphertext_holding_record_view(CiphertextHoldingRecordViewOverrides {
            holding_kind: Some(StorageHoldingKind::Voluntary),
            locators: Some(vec![loc_a]),
            ..Default::default()
        });
    let rec_obligated =
        build_ciphertext_holding_record_view(CiphertextHoldingRecordViewOverrides {
            holding_kind: Some(StorageHoldingKind::Obligated),
            locators: Some(vec![loc_b]),
            ..Default::default()
        });
    let request = StorageTransactionRequestProduct::try_new(
        build_storage_transaction_request_constructor_params(
            storage_port::declaration::StorageTransactionRequestConstructorParamsOverrides {
                form: Some(tx_form),
                view: Some(StorageTransactionRequestView {
                    fencing: StorageTransactionFencingView::StageIdempotent {
                        idempotency_key: key,
                        input_fingerprint: fp,
                    },
                    operations: vec![
                        StorageTableOperationView::UpsertRecord {
                            key: StorageTableKeyView::CiphertextRoot(root_a),
                            record: StorageTableRecordView::CiphertextHolding(Box::new(
                                rec_voluntary,
                            )),
                        },
                        StorageTableOperationView::UpsertRecord {
                            key: StorageTableKeyView::CiphertextRoot(root_b),
                            record: StorageTableRecordView::CiphertextHolding(Box::new(
                                rec_obligated,
                            )),
                        },
                    ],
                }),
            },
        ),
    )
    .expect("ciphertext batch request encodes");
    let plan_params = build_storage_plan_params(StoragePlanParamsConstructorParamsOverrides {
        operation_plan: Some(StorageStageOperationPlan::Transaction {
            expected_table_schema: ct_schema,
            required_mode: StorageTransactionMode::ReadWriteAtomic,
            requires_fencing_token: false,
            max_batch_operations: 4,
        }),
    });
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

    // Act
    let output = rt
        .block_on(call_storage(
            &call_deps,
            StorageCallParams {
                identifier: StorageIdentifier::Redb,
                plan_params,
            },
            payload,
        ))
        .expect("ciphertext atomic write succeeds");

    // Assert
    assert_eq!(
        ct_schema.budget_domain(),
        StorageBudgetDomain::CiphertextStore
    );
    let StorageOutput::Transaction(tx_resp) = output else {
        panic!("expected StorageOutput::Transaction");
    };
    let decoded = tx_resp
        .decode_receipt(DecodeStorageTransactionResponseParams {
            accepted_form: res_form,
            expected_request_form: Some(tx_form),
        })
        .expect("committed write receipt decodes");
    let StorageTransactionResponseView::CommittedWrite {
        applied_operation_count,
        retained_holding_kind,
        ..
    } = decoded.view
    else {
        panic!("expected CommittedWrite view");
    };
    assert_eq!(applied_operation_count, 2);
    assert_eq!(retained_holding_kind, Some(StorageHoldingKind::Obligated));
} // ciphertext_index_merges_obligated_and_voluntary_holding_retention
