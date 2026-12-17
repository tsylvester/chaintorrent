//! Unit tests for `StorageFailedOperationForm` and `StorageFailureContext`.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, StageIdempotencyKeyConstructorParamsOverrides,
    build_fencing_token, build_stage_idempotency_key,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleRootConstructorParamsOverrides, build_merkle_root,
};
use protocol_products::swarm_locators::SwarmLocatorKind;

use crate::declaration::{
    StorageCheckpointForm, StorageRootIdentifier, StorageSchemaVersion, StorageTableSchemaForm,
    StorageTransactionForm,
};

use super::interface::{
    StorageErrorConstructionReason, StorageFailedOperationForm, StorageFailureContext,
    StorageTransactionScopeKind,
};
use super::mock::{
    StorageFailureContextConstructorParamsOverrides, StorageFailureContextOverrides,
    build_storage_failure_context, build_storage_failure_context_constructor_params,
};

/// Covers: XA-03, BRANCH-FAILED-OPERATION-FORM-PROJECTIONS, BRANCH-FAILURE-CONTEXT-STORE-ROOT-TABLE-SCHEMA-MISMATCH, BRANCH-FAILURE-CONTEXT-OPERATION-FORM-MISMATCH, BRANCH-FAILURE-CONTEXT-SCHEME-OR-LOCATOR-MISMATCH, BRANCH-FAILURE-CONTEXT-VALID-AND-PROJECTIONS
/// Contract: StorageFailedOperationForm projects store_root and table_schema, and StorageFailureContext::try_new refuses contradictory store-root, table-schema, operation-form, commitment-scheme, and locator-kind combinations while admitting valid contexts and projecting coherent descriptors and secret-free Display text.
/// Arrange: Transaction and Checkpoint operation forms, eight contradictory StorageFailureContextConstructorParams fixtures spanning all six context construction error variants, an all-None context, a checkpoint-only context, and a full CiphertextIndex context.
/// Act: evaluate store_root() and table_schema() on operation forms, call StorageFailureContext::try_new on every invalid and valid parameter struct, and inspect accessors and Display output.
/// Assert: every invalid case returns its exact StorageErrorConstructionReason variant, and valid contexts expose exact optional accessors, effective_store_root, effective_table_schema, and canonical-spelling Display text omitting raw root or key bytes.
#[test]
fn storage_failed_operation_form_and_failure_context_refuse_contradictions_and_project_metadata() {
    // Arrange
    let jobs_schema = StorageTableSchemaForm::Jobs {
        schema_version: StorageSchemaVersion::V1,
    };
    let cas_schema = StorageTableSchemaForm::CasIndex {
        schema_version: StorageSchemaVersion::V1,
    };
    let ct_bt_schema = StorageTableSchemaForm::CiphertextIndex {
        schema_version: StorageSchemaVersion::V1,
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        locator_kind: SwarmLocatorKind::BitTorrentV1,
    };
    let tx_cas_op = StorageFailedOperationForm::Transaction(StorageTransactionForm::ReadSnapshot {
        table_schema: cas_schema,
    });
    let cp_cas_op =
        StorageFailedOperationForm::Checkpoint(StorageCheckpointForm::VerifyCheckpoint {
            store_root: StorageRootIdentifier::PlaintextCas,
            schema_version: StorageSchemaVersion::V1,
        });
    let ct512_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
        bytes: Some([0x41_u8; 64]),
    });
    let bao_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
        bytes: None,
    });
    let stage_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        correlation_id: Some([0x42_u8; 32]),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    let fence = build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(9) });

    let invalid_cases = [
        (
            "BRANCH-FAILURE-CONTEXT-STORE-ROOT-TABLE-SCHEMA-MISMATCH",
            build_storage_failure_context_constructor_params(
                StorageFailureContextConstructorParamsOverrides {
                    store_root: Some(Some(StorageRootIdentifier::PlaintextCas)),
                    table_schema: Some(Some(jobs_schema)),
                    operation_form: Some(None),
                    ..StorageFailureContextConstructorParamsOverrides::default()
                },
            ),
            StorageErrorConstructionReason::StoreRootDisagreesWithTableSchema {
                store_root: StorageRootIdentifier::PlaintextCas,
                schema_store_root: StorageRootIdentifier::JobStore,
            },
        ),
        (
            "BRANCH-FAILURE-CONTEXT-OPERATION-FORM-MISMATCH: table_schema",
            build_storage_failure_context_constructor_params(
                StorageFailureContextConstructorParamsOverrides {
                    store_root: Some(None),
                    table_schema: Some(Some(jobs_schema)),
                    operation_form: Some(Some(tx_cas_op)),
                    ..StorageFailureContextConstructorParamsOverrides::default()
                },
            ),
            StorageErrorConstructionReason::OperationFormDisagreesWithTableSchema {
                operation_table_schema: cas_schema,
                context_table_schema: jobs_schema,
            },
        ),
        (
            "BRANCH-FAILURE-CONTEXT-OPERATION-FORM-MISMATCH: explicit_store_root",
            build_storage_failure_context_constructor_params(
                StorageFailureContextConstructorParamsOverrides {
                    store_root: Some(Some(StorageRootIdentifier::JobStore)),
                    table_schema: Some(None),
                    operation_form: Some(Some(cp_cas_op)),
                    ..StorageFailureContextConstructorParamsOverrides::default()
                },
            ),
            StorageErrorConstructionReason::OperationFormDisagreesWithStoreRoot {
                operation_store_root: StorageRootIdentifier::PlaintextCas,
                context_store_root: StorageRootIdentifier::JobStore,
            },
        ),
        (
            "BRANCH-FAILURE-CONTEXT-OPERATION-FORM-MISMATCH: table_derived_store_root",
            build_storage_failure_context_constructor_params(
                StorageFailureContextConstructorParamsOverrides {
                    store_root: Some(None),
                    table_schema: Some(Some(jobs_schema)),
                    operation_form: Some(Some(cp_cas_op)),
                    ..StorageFailureContextConstructorParamsOverrides::default()
                },
            ),
            StorageErrorConstructionReason::OperationFormDisagreesWithStoreRoot {
                operation_store_root: StorageRootIdentifier::PlaintextCas,
                context_store_root: StorageRootIdentifier::JobStore,
            },
        ),
        (
            "BRANCH-FAILURE-CONTEXT-SCHEME-OR-LOCATOR-MISMATCH: root_vs_explicit_scheme",
            build_storage_failure_context_constructor_params(
                StorageFailureContextConstructorParamsOverrides {
                    store_root: Some(None),
                    table_schema: Some(None),
                    operation_form: Some(None),
                    target_object_root: Some(Some(bao_root)),
                    commitment_scheme_id: Some(Some(CommitmentSchemeId::CtMerkle512_4kV1)),
                    ..StorageFailureContextConstructorParamsOverrides::default()
                },
            ),
            StorageErrorConstructionReason::ObjectRootSchemeDisagreesWithContext {
                root_scheme_id: CommitmentSchemeId::Blake3Bao1k,
                expected_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            },
        ),
        (
            "BRANCH-FAILURE-CONTEXT-SCHEME-OR-LOCATOR-MISMATCH: root_vs_effective_table_schema",
            build_storage_failure_context_constructor_params(
                StorageFailureContextConstructorParamsOverrides {
                    store_root: Some(None),
                    table_schema: Some(None),
                    operation_form: Some(Some(tx_cas_op)),
                    target_object_root: Some(Some(bao_root)),
                    commitment_scheme_id: Some(None),
                    ..StorageFailureContextConstructorParamsOverrides::default()
                },
            ),
            StorageErrorConstructionReason::ObjectRootSchemeDisagreesWithContext {
                root_scheme_id: CommitmentSchemeId::Blake3Bao1k,
                expected_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            },
        ),
        (
            "BRANCH-FAILURE-CONTEXT-SCHEME-OR-LOCATOR-MISMATCH: scheme_vs_table_schema",
            build_storage_failure_context_constructor_params(
                StorageFailureContextConstructorParamsOverrides {
                    store_root: Some(None),
                    table_schema: Some(Some(cas_schema)),
                    operation_form: Some(None),
                    target_object_root: Some(None),
                    commitment_scheme_id: Some(Some(CommitmentSchemeId::Blake3Bao1k)),
                    ..StorageFailureContextConstructorParamsOverrides::default()
                },
            ),
            StorageErrorConstructionReason::CommitmentSchemeDisagreesWithTableSchema {
                context_scheme_id: CommitmentSchemeId::Blake3Bao1k,
                table_schema: cas_schema,
            },
        ),
        (
            "BRANCH-FAILURE-CONTEXT-SCHEME-OR-LOCATOR-MISMATCH: locator_vs_table_schema",
            build_storage_failure_context_constructor_params(
                StorageFailureContextConstructorParamsOverrides {
                    store_root: Some(None),
                    table_schema: Some(Some(ct_bt_schema)),
                    operation_form: Some(None),
                    target_object_root: Some(None),
                    commitment_scheme_id: Some(None),
                    locator_kind: Some(Some(SwarmLocatorKind::MerkleStreamNative)),
                    ..StorageFailureContextConstructorParamsOverrides::default()
                },
            ),
            StorageErrorConstructionReason::LocatorKindDisagreesWithTableSchema {
                context_locator_kind: SwarmLocatorKind::MerkleStreamNative,
                table_schema: ct_bt_schema,
            },
        ),
    ];

    let empty_ctx = build_storage_failure_context(StorageFailureContextOverrides {
        store_root: Some(None),
        table_schema: Some(None),
        operation_form: Some(None),
        stage_idempotency_key: Some(None),
        fencing_token: Some(None),
        target_object_root: Some(None),
        commitment_scheme_id: Some(None),
        locator_kind: Some(None),
    });
    let cp_ctx = build_storage_failure_context(StorageFailureContextOverrides {
        store_root: Some(None),
        table_schema: Some(None),
        operation_form: Some(Some(cp_cas_op)),
        ..StorageFailureContextOverrides::default()
    });
    let ct_op =
        StorageFailedOperationForm::Transaction(StorageTransactionForm::LeaseFencedAtomicWrite {
            table_schema: ct_bt_schema,
        });
    let full_ctx = build_storage_failure_context(StorageFailureContextOverrides {
        store_root: Some(Some(StorageRootIdentifier::OwnedCiphertext)),
        table_schema: Some(Some(ct_bt_schema)),
        operation_form: Some(Some(ct_op)),
        stage_idempotency_key: Some(Some(stage_key)),
        fencing_token: Some(Some(fence)),
        target_object_root: Some(Some(bao_root)),
        commitment_scheme_id: Some(Some(CommitmentSchemeId::Blake3Bao1k)),
        locator_kind: Some(Some(SwarmLocatorKind::BitTorrentV1)),
    });

    // Act
    let tx_scope_forms =
        StorageTransactionScopeKind::ALL.map(|kind| kind.into_transaction_form(cas_schema));
    let tx_projected = (tx_cas_op.store_root(), tx_cas_op.table_schema());
    let cp_projected = (cp_cas_op.store_root(), cp_cas_op.table_schema());
    let invalid_results: Vec<_> = invalid_cases
        .into_iter()
        .map(|(label, params, expected_err)| {
            (label, StorageFailureContext::try_new(params), expected_err)
        })
        .collect();
    let empty_display = empty_ctx.to_string();
    let cp_display = cp_ctx.to_string();
    let full_display = full_ctx.to_string();
    let ct512_entitlements_ctx =
        StorageFailureContext::try_new(build_storage_failure_context_constructor_params(
            StorageFailureContextConstructorParamsOverrides {
                store_root: Some(None),
                table_schema: Some(None),
                operation_form: Some(None),
                target_object_root: Some(Some(ct512_root)),
                commitment_scheme_id: Some(None),
                locator_kind: Some(None),
                ..StorageFailureContextConstructorParamsOverrides::default()
            },
        ))
        .expect("standalone target_object_root without conflicting scheme constructs cleanly");

    // Assert
    assert_eq!(
        tx_scope_forms,
        [
            StorageTransactionForm::ReadSnapshot {
                table_schema: cas_schema,
            },
            StorageTransactionForm::AtomicWrite {
                table_schema: cas_schema,
            },
            StorageTransactionForm::LeaseFencedAtomicWrite {
                table_schema: cas_schema,
            },
        ]
    );
    assert_eq!(
        tx_projected,
        (StorageRootIdentifier::PlaintextCas, Some(cas_schema))
    );
    assert_eq!(cp_projected, (StorageRootIdentifier::PlaintextCas, None));
    for (label, actual_res, expected_reason) in invalid_results {
        assert_eq!(actual_res, Err(expected_reason), "failed case {label}");
    }

    assert_eq!(empty_ctx.store_root(), None);
    assert_eq!(empty_ctx.effective_store_root(), None);
    assert_eq!(empty_ctx.effective_table_schema(), None);
    assert!(!empty_display.is_empty());

    assert_eq!(
        cp_ctx.effective_store_root(),
        Some(StorageRootIdentifier::PlaintextCas)
    );
    assert_eq!(cp_ctx.effective_table_schema(), None);
    assert!(
        cp_display.contains(
            StorageCheckpointForm::VerifyCheckpoint {
                store_root: StorageRootIdentifier::PlaintextCas,
                schema_version: StorageSchemaVersion::V1,
            }
            .name()
        )
    );

    assert_eq!(
        full_ctx.store_root(),
        Some(StorageRootIdentifier::OwnedCiphertext)
    );
    assert_eq!(full_ctx.table_schema(), Some(ct_bt_schema));
    assert_eq!(full_ctx.operation_form(), Some(ct_op));
    assert_eq!(full_ctx.stage_idempotency_key(), Some(stage_key));
    assert_eq!(full_ctx.fencing_token(), Some(fence));
    assert_eq!(full_ctx.target_object_root(), Some(bao_root));
    assert_eq!(
        full_ctx.commitment_scheme_id(),
        Some(CommitmentSchemeId::Blake3Bao1k)
    );
    assert_eq!(
        full_ctx.locator_kind(),
        Some(SwarmLocatorKind::BitTorrentV1)
    );
    assert_eq!(
        full_ctx.effective_store_root(),
        Some(StorageRootIdentifier::OwnedCiphertext)
    );
    assert_eq!(full_ctx.effective_table_schema(), Some(ct_bt_schema));
    assert_eq!(
        ct512_entitlements_ctx.target_object_root(),
        Some(ct512_root)
    );
    for expected_token in [
        "owned_ciphertext",
        ct_bt_schema.name(),
        "blake3_bao_1k",
        "bittorrent_v1",
        "FencingToken(9)",
    ] {
        assert!(
            full_display.contains(expected_token),
            "expected '{full_display}' to contain '{expected_token}'"
        );
    }
    assert!(!full_display.contains("BBBB"));
} // storage_failed_operation_form_and_failure_context_refuse_contradictions_and_project_metadata
