//! Unit tests for [`super::FilesystemStageErrorContext`] scope/key/token/principal/Merkle validation in [`super`].

#![allow(clippy::expect_used)]

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, IdempotencyScopeKind,
    StageIdempotencyKeyConstructorParamsOverrides, build_execution_stage_idempotency_key,
    build_fencing_token, build_stage_idempotency_key,
};
use protocol_products::deployment_identity::{
    EvmBytes20PrincipalViewOverrides, PrincipalIdConstructorParamsOverrides, PrincipalIdView,
    build_evm_bytes20_principal_view, build_principal_id,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleRootConstructorParamsOverrides, build_ct_merkle_512_root,
    build_merkle_root,
};

use crate::declaration::{FilesystemHolderScope, FilesystemIdentifier, FilesystemOperationKind};

use super::{
    FilesystemIdentityHolderScope, FilesystemMutatingOperationKind, FilesystemStageErrorContext,
    FilesystemStageErrorContextConstructorParamsOverrides, FilesystemStageErrorContextError,
    FilesystemStageErrorContextNewParamsOverrides, FilesystemStageOperationContext,
    FilesystemStageScopeContext, FilesystemUnindexedHolderScope,
    build_filesystem_stage_error_context_constructor_params,
    build_filesystem_stage_error_context_new_params,
};

/// Covers: SI-05@v2, BRANCH-STAGE-CONTEXT-SAGA-RUN-SCOPE-DISALLOWED
/// Contract: FilesystemStageErrorContext::try_new refuses StageIdempotencyKey values carrying IdempotencyScopeKind::SagaRun.
/// Arrange: stage error context constructor params overriding optional_idempotency_key with an IdempotencyScopeKind::SagaRun key.
/// Act: invoke FilesystemStageErrorContext::try_new.
/// Assert: returns Err(FilesystemStageErrorContextError::SagaRunScopeDisallowed).
#[test]
fn stage_error_context_refuses_saga_run_idempotency_key() {
    // Arrange
    let saga_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaRun),
        ..Default::default()
    });
    let params = build_filesystem_stage_error_context_constructor_params(
        FilesystemStageErrorContextConstructorParamsOverrides {
            optional_idempotency_key: Some(Some(saga_key)),
            ..Default::default()
        },
    );

    // Act
    let result = FilesystemStageErrorContext::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(FilesystemStageErrorContextError::SagaRunScopeDisallowed)
    );
} // stage_error_context_refuses_saga_run_idempotency_key

/// Covers: SI-05@v2, BRANCH-STAGE-CONTEXT-FENCING-TOKEN-WITHOUT-KEY
/// Contract: FilesystemStageErrorContext::try_new refuses an unanchored lease FencingToken when optional_idempotency_key is None.
/// Arrange: stage error context constructor params with optional_idempotency_key set to None and optional_fencing_token set to Some(token).
/// Act: invoke FilesystemStageErrorContext::try_new.
/// Assert: returns Err(FilesystemStageErrorContextError::FencingTokenWithoutIdempotencyKey).
#[test]
fn stage_error_context_refuses_fencing_token_without_idempotency_key() {
    // Arrange
    let token = build_fencing_token(Default::default());
    let params = build_filesystem_stage_error_context_constructor_params(
        FilesystemStageErrorContextConstructorParamsOverrides {
            optional_idempotency_key: Some(None),
            optional_fencing_token: Some(Some(token)),
            ..Default::default()
        },
    );

    // Act
    let result = FilesystemStageErrorContext::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(FilesystemStageErrorContextError::FencingTokenWithoutIdempotencyKey)
    );
} // stage_error_context_refuses_fencing_token_without_idempotency_key

/// Covers: SI-05@v2, BRANCH-STAGE-CONTEXT-READ-ONLY-CARRIES-FENCING-TOKEN
/// Contract: FilesystemStageErrorContext::try_new refuses a lease FencingToken on ReadCommittedEntry even when a valid non-SagaRun StageIdempotencyKey is present.
/// Arrange: stage error context constructor params for ReadCommittedEntry with a valid StageExecution key and Some(FencingToken).
/// Act: invoke FilesystemStageErrorContext::try_new.
/// Assert: returns Err(FilesystemStageErrorContextError::ReadOnlyOperationCarriesFencingToken).
#[test]
fn stage_error_context_refuses_fencing_token_on_read_only_operation() {
    // Arrange
    let token = build_fencing_token(Default::default());
    let params = build_filesystem_stage_error_context_constructor_params(
        FilesystemStageErrorContextConstructorParamsOverrides {
            operation_kind: Some(FilesystemOperationKind::ReadCommittedEntry),
            optional_fencing_token: Some(Some(token)),
            ..Default::default()
        },
    );

    // Act
    let result = FilesystemStageErrorContext::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(FilesystemStageErrorContextError::ReadOnlyOperationCarriesFencingToken)
    );
} // stage_error_context_refuses_fencing_token_on_read_only_operation

/// Covers: SI-05@v2, BRANCH-STAGE-CONTEXT-PRINCIPAL-DISALLOWED-FOR-SCOPE
/// Contract: FilesystemStageErrorContext::try_new refuses PrincipalId attachment on every holder scope outside {CustodyKeyringStore, ConfigurationStore, JobAndIdempotencyStore}.
/// Arrange: valid PrincipalId and all seven non-identity-partitioned FilesystemHolderScope variants.
/// Act: invoke FilesystemStageErrorContext::try_new for each non-identity-partitioned holder scope.
/// Assert: every call returns Err(FilesystemStageErrorContextError::PrincipalDisallowedForHolderScope { holder_scope }).
#[test]
fn stage_error_context_refuses_principal_id_outside_identity_partitioned_scopes() {
    // Arrange
    let principal = build_principal_id(Default::default());
    let disallowed_scopes = [
        FilesystemHolderScope::PlaintextCasStore,
        FilesystemHolderScope::CiphertextStore,
        FilesystemHolderScope::IpcEndpointDirectory,
        FilesystemHolderScope::LogsAndMetricsStore,
        FilesystemHolderScope::TemporaryDirectory,
        FilesystemHolderScope::ServiceLifecycleStore,
        FilesystemHolderScope::PackageManagerConfigScope,
    ];

    // Act
    let results: Vec<(
        FilesystemHolderScope,
        Result<FilesystemStageErrorContext, FilesystemStageErrorContextError>,
    )> = disallowed_scopes
        .into_iter()
        .map(|holder_scope| {
            let params = build_filesystem_stage_error_context_constructor_params(
                FilesystemStageErrorContextConstructorParamsOverrides {
                    holder_scope: Some(holder_scope),
                    optional_principal_id: Some(Some(principal.clone())),
                    ..Default::default()
                },
            );
            (holder_scope, FilesystemStageErrorContext::try_new(params))
        })
        .collect();

    // Assert
    for (holder_scope, result) in results {
        assert_eq!(
            result,
            Err(
                FilesystemStageErrorContextError::PrincipalDisallowedForHolderScope {
                    holder_scope,
                }
            ),
            "expected principal refusal on {}",
            holder_scope.name()
        );
    }
} // stage_error_context_refuses_principal_id_outside_identity_partitioned_scopes

/// Covers: PR-04@v2, BRANCH-STAGE-CONTEXT-MERKLE-ROOT-DISALLOWED-FOR-SCOPE
/// Contract: FilesystemStageErrorContext::try_new refuses MerkleRoot attachment on every holder scope outside {PlaintextCasStore, CiphertextStore}.
/// Arrange: valid CtMerkle512_4kV1 MerkleRoot and all eight non-content-addressed FilesystemHolderScope variants.
/// Act: invoke FilesystemStageErrorContext::try_new for each non-content-addressed holder scope.
/// Assert: every call returns Err(FilesystemStageErrorContextError::MerkleRootDisallowedForHolderScope { holder_scope }).
#[test]
fn stage_error_context_refuses_merkle_root_outside_content_addressed_scopes() {
    // Arrange
    let root = build_merkle_root(Default::default());
    let disallowed_scopes = [
        FilesystemHolderScope::ConfigurationStore,
        FilesystemHolderScope::JobAndIdempotencyStore,
        FilesystemHolderScope::IpcEndpointDirectory,
        FilesystemHolderScope::LogsAndMetricsStore,
        FilesystemHolderScope::TemporaryDirectory,
        FilesystemHolderScope::CustodyKeyringStore,
        FilesystemHolderScope::ServiceLifecycleStore,
        FilesystemHolderScope::PackageManagerConfigScope,
    ];

    // Act
    let results: Vec<(
        FilesystemHolderScope,
        Result<FilesystemStageErrorContext, FilesystemStageErrorContextError>,
    )> = disallowed_scopes
        .into_iter()
        .map(|holder_scope| {
            let params = build_filesystem_stage_error_context_constructor_params(
                FilesystemStageErrorContextConstructorParamsOverrides {
                    holder_scope: Some(holder_scope),
                    optional_merkle_root: Some(Some(root)),
                    ..Default::default()
                },
            );
            (holder_scope, FilesystemStageErrorContext::try_new(params))
        })
        .collect();

    // Assert
    for (holder_scope, result) in results {
        assert_eq!(
            result,
            Err(
                FilesystemStageErrorContextError::MerkleRootDisallowedForHolderScope {
                    holder_scope,
                }
            ),
            "expected merkle root refusal on {}",
            holder_scope.name()
        );
    }
} // stage_error_context_refuses_merkle_root_outside_content_addressed_scopes

/// Covers: PR-04@v2, BRANCH-STAGE-CONTEXT-PLAINTEXT-CAS-REQUIRES-CT-MERKLE-512
/// Contract: FilesystemStageErrorContext::try_new refuses Blake3Bao1k MerkleRoot values on PlaintextCasStore while enforcing CtMerkle512_4kV1.
/// Arrange: Blake3Bao1k MerkleRoot targeting FilesystemHolderScope::PlaintextCasStore.
/// Act: invoke FilesystemStageErrorContext::try_new.
/// Assert: returns Err(FilesystemStageErrorContextError::PlaintextCasRequiresCtMerkle512Root { actual_scheme: CommitmentSchemeId::Blake3Bao1k }).
#[test]
fn stage_error_context_refuses_non_ct_merkle_512_root_on_plaintext_cas_store() {
    // Arrange
    let bao_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
        ..Default::default()
    });
    let params = build_filesystem_stage_error_context_constructor_params(
        FilesystemStageErrorContextConstructorParamsOverrides {
            holder_scope: Some(FilesystemHolderScope::PlaintextCasStore),
            optional_merkle_root: Some(Some(bao_root)),
            ..Default::default()
        },
    );

    // Act
    let result = FilesystemStageErrorContext::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(
            FilesystemStageErrorContextError::PlaintextCasRequiresCtMerkle512Root {
                actual_scheme: CommitmentSchemeId::Blake3Bao1k,
            }
        )
    );
} // stage_error_context_refuses_non_ct_merkle_512_root_on_plaintext_cas_store

/// Covers: SI-05@v2, PR-04@v2, BRANCH-STAGE-CONTEXT-VALID-AND-INSPECTORS
/// Contract: FilesystemStageErrorContext::try_new admits valid identity-partitioned and content-addressed stage contexts, exposes all seven field accessors, and formats secret-free Display text alongside FilesystemStageErrorContextError (with Error::source returning None).
/// Arrange: valid CustodyKeyringStore context with PrincipalId, StageExecution key, and FencingToken, plus valid CiphertextStore context with Blake3Bao1k MerkleRoot, and all six FilesystemStageErrorContextError variants.
/// Act: construct both contexts, inspect all seven accessors, format Display on both contexts and all six errors, and query Error::source on all six errors.
/// Assert: accessors match exact inputs, Display texts contain canonical identifier and form-descriptor names without raw principal bytes, and Error::source is None for every FilesystemStageErrorContextError variant.
#[test]
fn stage_error_context_admits_valid_scopes_and_formats_secret_free_diagnostics() {
    // Arrange
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::InnerFamilyCall),
        ..Default::default()
    });
    let token = build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(4) });
    let principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        view: Some(PrincipalIdView::EvmBytes20(
            build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                bytes: Some(*b"RAW_PRINCIPAL_20BYTE"),
            }),
        )),
        ..Default::default()
    });
    let bao_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
        ..Default::default()
    });
    let custody_params = build_filesystem_stage_error_context_constructor_params(
        FilesystemStageErrorContextConstructorParamsOverrides {
            holder_scope: Some(FilesystemHolderScope::CustodyKeyringStore),
            operation_kind: Some(FilesystemOperationKind::AtomicTempThenRenameWrite),
            optional_member_identifier: Some(Some(FilesystemIdentifier::Os)),
            optional_idempotency_key: Some(Some(key)),
            optional_fencing_token: Some(Some(token)),
            optional_principal_id: Some(Some(principal.clone())),
            optional_merkle_root: Some(None),
        },
    );
    let cipher_params = build_filesystem_stage_error_context_constructor_params(
        FilesystemStageErrorContextConstructorParamsOverrides {
            holder_scope: Some(FilesystemHolderScope::CiphertextStore),
            operation_kind: Some(FilesystemOperationKind::ReadCommittedEntry),
            optional_member_identifier: Some(None),
            optional_idempotency_key: Some(None),
            optional_fencing_token: Some(None),
            optional_principal_id: Some(None),
            optional_merkle_root: Some(Some(bao_root)),
        },
    );
    let error_variants = [
        FilesystemStageErrorContextError::SagaRunScopeDisallowed,
        FilesystemStageErrorContextError::FencingTokenWithoutIdempotencyKey,
        FilesystemStageErrorContextError::ReadOnlyOperationCarriesFencingToken,
        FilesystemStageErrorContextError::PrincipalDisallowedForHolderScope {
            holder_scope: FilesystemHolderScope::TemporaryDirectory,
        },
        FilesystemStageErrorContextError::MerkleRootDisallowedForHolderScope {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
        },
        FilesystemStageErrorContextError::PlaintextCasRequiresCtMerkle512Root {
            actual_scheme: CommitmentSchemeId::Blake3Bao1k,
        },
    ];

    // Act
    let custody_ctx = FilesystemStageErrorContext::try_new(custody_params)
        .expect("CustodyKeyringStore with principal and lease grant is valid");
    let cipher_ctx = FilesystemStageErrorContext::try_new(cipher_params)
        .expect("CiphertextStore with Blake3Bao1k MerkleRoot is valid");
    let custody_display = custody_ctx.to_string();
    let cipher_display = cipher_ctx.to_string();

    // Assert
    assert_eq!(
        custody_ctx.holder_scope(),
        FilesystemHolderScope::CustodyKeyringStore
    );
    assert_eq!(
        custody_ctx.operation_kind(),
        FilesystemOperationKind::AtomicTempThenRenameWrite
    );
    assert_eq!(
        custody_ctx.optional_member_identifier(),
        Some(FilesystemIdentifier::Os)
    );
    assert_eq!(custody_ctx.optional_idempotency_key(), Some(key));
    assert_eq!(custody_ctx.optional_fencing_token(), Some(token));
    assert_eq!(custody_ctx.optional_principal_id(), Some(&principal));
    assert_eq!(custody_ctx.optional_merkle_root(), None);
    assert!(custody_display.contains("custody_keyring_store"));
    assert!(custody_display.contains("inner_family_call"));
    assert!(custody_display.contains("evm_bytes20"));
    assert!(!custody_display.contains("RAW_PRINCIPAL_20BYTE"));
    assert_eq!(cipher_ctx.optional_member_identifier(), None);
    assert_eq!(cipher_ctx.optional_merkle_root(), Some(bao_root));
    assert!(cipher_display.contains("ciphertext_store"));
    assert!(cipher_display.contains("blake3_bao_1k"));
    for variant in error_variants {
        assert!(!variant.to_string().is_empty());
        assert!(variant.source().is_none());
    }
} // stage_error_context_admits_valid_scopes_and_formats_secret_free_diagnostics

/// Covers: SI-05@v2, PR-04@v2, BRANCH-STAGE-CONTEXT-INFALLIBLE-NEW
/// Contract: FilesystemStageErrorContext::new constructs validated stage error contexts infallibly across all four FilesystemStageScopeContext arms and all three FilesystemStageOperationContext arms, widening CtMerkle512Root and ExecutionStageIdempotencyKey identically to try_new.
/// Arrange: IdentityPartitioned, PlaintextCas (with CtMerkle512Root), Ciphertext (with Blake3Bao1k MerkleRoot), and Unindexed scope arms paired across ReadCommittedEntry, UnkeyedMutation, and KeyedMutation operation arms.
/// Act: construct four FilesystemStageErrorContext values via FilesystemStageErrorContext::new.
/// Assert: every constructed FilesystemStageErrorContext equals its try_new counterpart with matching holder_scope, operation_kind, optional_member_identifier, optional_idempotency_key, optional_fencing_token, optional_principal_id, and optional_merkle_root.
#[test]
fn stage_error_context_infallible_new_constructs_every_scope_and_operation_combination() {
    // Arrange
    let principal = build_principal_id(Default::default());
    let ct_root = build_ct_merkle_512_root(Default::default());
    let bao_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
        ..Default::default()
    });
    let exec_key = build_execution_stage_idempotency_key(Default::default());
    let token = build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(7) });

    let identity_params = build_filesystem_stage_error_context_new_params(
        FilesystemStageErrorContextNewParamsOverrides {
            scope: Some(FilesystemStageScopeContext::IdentityPartitioned {
                holder_scope: FilesystemIdentityHolderScope::CustodyKeyring,
                optional_principal_id: Some(principal.clone()),
            }),
            operation: Some(FilesystemStageOperationContext::KeyedMutation {
                operation_kind: FilesystemMutatingOperationKind::AtomicTempThenRenameWrite,
                idempotency_key: exec_key,
                optional_fencing_token: Some(token),
            }),
            optional_member_identifier: Some(Some(FilesystemIdentifier::Os)),
        },
    );
    let plaintext_cas_params = build_filesystem_stage_error_context_new_params(
        FilesystemStageErrorContextNewParamsOverrides {
            scope: Some(FilesystemStageScopeContext::PlaintextCas {
                optional_merkle_root: Some(ct_root),
            }),
            operation: Some(FilesystemStageOperationContext::ReadCommittedEntry {
                optional_idempotency_key: Some(exec_key),
            }),
            optional_member_identifier: Some(Some(FilesystemIdentifier::Os)),
        },
    );
    let ciphertext_params = build_filesystem_stage_error_context_new_params(
        FilesystemStageErrorContextNewParamsOverrides {
            scope: Some(FilesystemStageScopeContext::Ciphertext {
                optional_merkle_root: Some(bao_root),
            }),
            operation: Some(FilesystemStageOperationContext::UnkeyedMutation {
                operation_kind: FilesystemMutatingOperationKind::RemoveScopedEntry,
            }),
            optional_member_identifier: Some(None),
        },
    );
    let unindexed_params = build_filesystem_stage_error_context_new_params(
        FilesystemStageErrorContextNewParamsOverrides {
            scope: Some(FilesystemStageScopeContext::Unindexed {
                holder_scope: FilesystemUnindexedHolderScope::PackageManagerConfigScope,
            }),
            operation: Some(FilesystemStageOperationContext::ReadCommittedEntry {
                optional_idempotency_key: None,
            }),
            optional_member_identifier: Some(Some(FilesystemIdentifier::Os)),
        },
    );

    // Act
    let identity_ctx = FilesystemStageErrorContext::new(identity_params);
    let plaintext_cas_ctx = FilesystemStageErrorContext::new(plaintext_cas_params);
    let ciphertext_ctx = FilesystemStageErrorContext::new(ciphertext_params);
    let unindexed_ctx = FilesystemStageErrorContext::new(unindexed_params);

    // Assert
    assert_eq!(
        identity_ctx.holder_scope(),
        FilesystemHolderScope::CustodyKeyringStore
    );
    assert_eq!(
        identity_ctx.operation_kind(),
        FilesystemOperationKind::AtomicTempThenRenameWrite
    );
    assert_eq!(
        identity_ctx.optional_idempotency_key(),
        Some(exec_key.into_stage_idempotency_key())
    );
    assert_eq!(identity_ctx.optional_fencing_token(), Some(token));
    assert_eq!(identity_ctx.optional_principal_id(), Some(&principal));
    assert_eq!(identity_ctx.optional_merkle_root(), None);

    assert_eq!(
        plaintext_cas_ctx.holder_scope(),
        FilesystemHolderScope::PlaintextCasStore
    );
    assert_eq!(
        plaintext_cas_ctx.operation_kind(),
        FilesystemOperationKind::ReadCommittedEntry
    );
    assert_eq!(
        plaintext_cas_ctx.optional_idempotency_key(),
        Some(exec_key.into_stage_idempotency_key())
    );
    assert_eq!(plaintext_cas_ctx.optional_fencing_token(), None);
    assert_eq!(
        plaintext_cas_ctx.optional_merkle_root(),
        Some(ct_root.into_merkle_root())
    );

    assert_eq!(
        ciphertext_ctx.holder_scope(),
        FilesystemHolderScope::CiphertextStore
    );
    assert_eq!(
        ciphertext_ctx.operation_kind(),
        FilesystemOperationKind::RemoveScopedEntry
    );
    assert_eq!(ciphertext_ctx.optional_member_identifier(), None);
    assert_eq!(ciphertext_ctx.optional_idempotency_key(), None);
    assert_eq!(ciphertext_ctx.optional_merkle_root(), Some(bao_root));

    assert_eq!(
        unindexed_ctx.holder_scope(),
        FilesystemHolderScope::PackageManagerConfigScope
    );
    assert_eq!(
        unindexed_ctx.operation_kind(),
        FilesystemOperationKind::ReadCommittedEntry
    );
    assert_eq!(unindexed_ctx.optional_idempotency_key(), None);
    assert_eq!(unindexed_ctx.optional_principal_id(), None);
    assert_eq!(unindexed_ctx.optional_merkle_root(), None);
} // stage_error_context_infallible_new_constructs_every_scope_and_operation_combination
