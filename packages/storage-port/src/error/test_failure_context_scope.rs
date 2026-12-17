//! Unit tests for infallible [`StorageFailureContext::from_scope`] across all [`StorageFailureScope`] arms.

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
    StorageFailedOperationForm, StorageFailureContext, StorageFailureScope,
    StorageTransactionScopeKind,
};
use super::mock::{
    ScopedStorageFailureContextParamsOverrides, StorageFailureContextOverrides,
    build_scoped_storage_failure_context_params, build_storage_failure_context,
};

/// Covers: XA-03, BRANCH-FAILURE-CONTEXT-INFALLIBLE-FROM-SCOPE
/// Contract: StorageFailureContext::from_scope infallibly constructs coherent StorageFailureContext instances across all nine StorageFailureScope arms with zero runtime checks.
/// Arrange: all nine StorageFailureScope arms paired with optional StageIdempotencyKey and FencingToken values alongside the exact expected StorageFailureContext instances from build_storage_failure_context.
/// Act: invoke StorageFailureContext::from_scope across every scope case.
/// Assert: every returned StorageFailureContext equals its whole expected StorageFailureContext with exact coherent store_root, table_schema, operation_form, target_object_root, commitment_scheme_id, and locator_kind fields.
#[test]
fn storage_failure_context_from_scope_constructs_coherent_contexts_across_all_scope_arms() {
    // Arrange
    let stage_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        correlation_id: Some([0x31_u8; 32]),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    let fence = build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(4) });
    let cas_schema = StorageTableSchemaForm::CasIndex {
        schema_version: StorageSchemaVersion::V1,
    };
    let ct_schema = StorageTableSchemaForm::CiphertextIndex {
        schema_version: StorageSchemaVersion::V1,
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        locator_kind: SwarmLocatorKind::MerkleStreamNative,
    };
    let cas_tx = StorageTransactionForm::AtomicWrite {
        table_schema: cas_schema,
    };
    let cp_form = StorageCheckpointForm::CreateCheckpoint {
        store_root: StorageRootIdentifier::JobStore,
        schema_version: StorageSchemaVersion::V1,
    };
    let ct512_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
        bytes: Some([0x52_u8; 64]),
    });
    let bao_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
        bytes: None,
    });

    let cases = [
        (
            "Unscoped",
            build_scoped_storage_failure_context_params(
                ScopedStorageFailureContextParamsOverrides {
                    scope: Some(StorageFailureScope::Unscoped),
                    stage_idempotency_key: Some(None),
                    fencing_token: Some(None),
                },
            ),
            build_storage_failure_context(StorageFailureContextOverrides {
                store_root: Some(None),
                table_schema: Some(None),
                operation_form: Some(None),
                stage_idempotency_key: Some(None),
                fencing_token: Some(None),
                target_object_root: Some(None),
                commitment_scheme_id: Some(None),
                locator_kind: Some(None),
            }),
        ),
        (
            "StoreRoot",
            build_scoped_storage_failure_context_params(
                ScopedStorageFailureContextParamsOverrides {
                    scope: Some(StorageFailureScope::StoreRoot(
                        StorageRootIdentifier::Configuration,
                    )),
                    stage_idempotency_key: Some(Some(stage_key)),
                    fencing_token: Some(None),
                },
            ),
            build_storage_failure_context(StorageFailureContextOverrides {
                store_root: Some(Some(StorageRootIdentifier::Configuration)),
                table_schema: Some(None),
                operation_form: Some(None),
                stage_idempotency_key: Some(Some(stage_key)),
                fencing_token: Some(None),
                target_object_root: Some(None),
                commitment_scheme_id: Some(None),
                locator_kind: Some(None),
            }),
        ),
        (
            "TableSchema",
            build_scoped_storage_failure_context_params(
                ScopedStorageFailureContextParamsOverrides {
                    scope: Some(StorageFailureScope::TableSchema(ct_schema)),
                    stage_idempotency_key: Some(None),
                    fencing_token: Some(Some(fence)),
                },
            ),
            build_storage_failure_context(StorageFailureContextOverrides {
                store_root: Some(Some(StorageRootIdentifier::OwnedCiphertext)),
                table_schema: Some(Some(ct_schema)),
                operation_form: Some(None),
                stage_idempotency_key: Some(None),
                fencing_token: Some(Some(fence)),
                target_object_root: Some(None),
                commitment_scheme_id: Some(Some(CommitmentSchemeId::Blake3Bao1k)),
                locator_kind: Some(Some(SwarmLocatorKind::MerkleStreamNative)),
            }),
        ),
        (
            "Transaction",
            build_scoped_storage_failure_context_params(
                ScopedStorageFailureContextParamsOverrides {
                    scope: Some(StorageFailureScope::Transaction(cas_tx)),
                    stage_idempotency_key: Some(Some(stage_key)),
                    fencing_token: Some(Some(fence)),
                },
            ),
            build_storage_failure_context(StorageFailureContextOverrides {
                store_root: Some(Some(StorageRootIdentifier::PlaintextCas)),
                table_schema: Some(Some(cas_schema)),
                operation_form: Some(Some(StorageFailedOperationForm::Transaction(cas_tx))),
                stage_idempotency_key: Some(Some(stage_key)),
                fencing_token: Some(Some(fence)),
                target_object_root: Some(None),
                commitment_scheme_id: Some(Some(CommitmentSchemeId::CtMerkle512_4kV1)),
                locator_kind: Some(None),
            }),
        ),
        (
            "Checkpoint",
            build_scoped_storage_failure_context_params(
                ScopedStorageFailureContextParamsOverrides {
                    scope: Some(StorageFailureScope::Checkpoint(cp_form)),
                    stage_idempotency_key: Some(None),
                    fencing_token: Some(None),
                },
            ),
            build_storage_failure_context(StorageFailureContextOverrides {
                store_root: Some(Some(StorageRootIdentifier::JobStore)),
                table_schema: Some(None),
                operation_form: Some(Some(StorageFailedOperationForm::Checkpoint(cp_form))),
                stage_idempotency_key: Some(None),
                fencing_token: Some(None),
                target_object_root: Some(None),
                commitment_scheme_id: Some(None),
                locator_kind: Some(None),
            }),
        ),
        (
            "ObjectRoot",
            build_scoped_storage_failure_context_params(
                ScopedStorageFailureContextParamsOverrides {
                    scope: Some(StorageFailureScope::ObjectRoot {
                        store_root: Some(StorageRootIdentifier::PlaintextCas),
                        target_object_root: ct512_root,
                        locator_kind: None,
                    }),
                    stage_idempotency_key: Some(None),
                    fencing_token: Some(None),
                },
            ),
            build_storage_failure_context(StorageFailureContextOverrides {
                store_root: Some(Some(StorageRootIdentifier::PlaintextCas)),
                table_schema: Some(None),
                operation_form: Some(None),
                stage_idempotency_key: Some(None),
                fencing_token: Some(None),
                target_object_root: Some(Some(ct512_root)),
                commitment_scheme_id: Some(Some(CommitmentSchemeId::CtMerkle512_4kV1)),
                locator_kind: Some(None),
            }),
        ),
        (
            "CheckpointObjectRoot",
            build_scoped_storage_failure_context_params(
                ScopedStorageFailureContextParamsOverrides {
                    scope: Some(StorageFailureScope::CheckpointObjectRoot {
                        checkpoint_form: cp_form,
                        target_object_root: bao_root,
                        locator_kind: Some(SwarmLocatorKind::BitTorrentV1),
                    }),
                    stage_idempotency_key: Some(None),
                    fencing_token: Some(None),
                },
            ),
            build_storage_failure_context(StorageFailureContextOverrides {
                store_root: Some(Some(StorageRootIdentifier::JobStore)),
                table_schema: Some(None),
                operation_form: Some(Some(StorageFailedOperationForm::Checkpoint(cp_form))),
                stage_idempotency_key: Some(None),
                fencing_token: Some(None),
                target_object_root: Some(Some(bao_root)),
                commitment_scheme_id: Some(Some(CommitmentSchemeId::Blake3Bao1k)),
                locator_kind: Some(Some(SwarmLocatorKind::BitTorrentV1)),
            }),
        ),
        (
            "CiphertextTableObject",
            build_scoped_storage_failure_context_params(
                ScopedStorageFailureContextParamsOverrides {
                    scope: Some(StorageFailureScope::CiphertextTableObject {
                        schema_version: StorageSchemaVersion::V1,
                        locator_kind: SwarmLocatorKind::MerkleStreamNative,
                        target_object_root: bao_root,
                    }),
                    stage_idempotency_key: Some(None),
                    fencing_token: Some(None),
                },
            ),
            build_storage_failure_context(StorageFailureContextOverrides {
                store_root: Some(Some(StorageRootIdentifier::OwnedCiphertext)),
                table_schema: Some(Some(ct_schema)),
                operation_form: Some(None),
                stage_idempotency_key: Some(None),
                fencing_token: Some(None),
                target_object_root: Some(Some(bao_root)),
                commitment_scheme_id: Some(Some(CommitmentSchemeId::Blake3Bao1k)),
                locator_kind: Some(Some(SwarmLocatorKind::MerkleStreamNative)),
            }),
        ),
        (
            "CiphertextTransactionObject",
            build_scoped_storage_failure_context_params(
                ScopedStorageFailureContextParamsOverrides {
                    scope: Some(StorageFailureScope::CiphertextTransactionObject {
                        schema_version: StorageSchemaVersion::V1,
                        locator_kind: SwarmLocatorKind::MerkleStreamNative,
                        transaction_kind: StorageTransactionScopeKind::LeaseFencedAtomicWrite,
                        target_object_root: bao_root,
                    }),
                    stage_idempotency_key: Some(Some(stage_key)),
                    fencing_token: Some(Some(fence)),
                },
            ),
            build_storage_failure_context(StorageFailureContextOverrides {
                store_root: Some(Some(StorageRootIdentifier::OwnedCiphertext)),
                table_schema: Some(Some(ct_schema)),
                operation_form: Some(Some(StorageFailedOperationForm::Transaction(
                    StorageTransactionForm::LeaseFencedAtomicWrite {
                        table_schema: ct_schema,
                    },
                ))),
                stage_idempotency_key: Some(Some(stage_key)),
                fencing_token: Some(Some(fence)),
                target_object_root: Some(Some(bao_root)),
                commitment_scheme_id: Some(Some(CommitmentSchemeId::Blake3Bao1k)),
                locator_kind: Some(Some(SwarmLocatorKind::MerkleStreamNative)),
            }),
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(label, params, expected)| {
            (label, StorageFailureContext::from_scope(params), expected)
        })
        .collect();

    // Assert
    for (label, actual, expected) in results {
        assert_eq!(actual, expected, "failed scope case {label}");
    }
} // storage_failure_context_from_scope_constructs_coherent_contexts_across_all_scope_arms
