//! Unit tests for narrowed closed-set subsets, canonical spellings, total widenings, and parameterized closed-set ordering in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    FencingTokenConstructorParamsOverrides, build_execution_stage_idempotency_key,
    build_fencing_token, build_observed_settlement_outcome,
};
use protocol_products::deployment_identity::{
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, build_principal_id,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, CtMerkle512RootConstructorParamsOverrides, MERKLE_ROOT_BYTE_LENGTH,
    MerkleRootConstructorParamsOverrides, build_ct_merkle_512_root, build_merkle_root,
};

use crate::declaration::{FilesystemHolderScope, FilesystemIdentifier, FilesystemOperationKind};

use super::{
    FilesystemDisposition, FilesystemIdentityHolderScope, FilesystemMutatingOperationKind,
    FilesystemNonAmbiguousDisposition, FilesystemPostCustodyDisposition,
    FilesystemPreCustodyDisposition, FilesystemPreCustodyRefusalDetail, FilesystemRefusalDetail,
    FilesystemRefusalKind, FilesystemSettledRefusalDetail,
    FilesystemStageErrorContextNewParamsOverrides, FilesystemStageOperationContext,
    FilesystemStageScopeContext, FilesystemUnindexedHolderScope,
    build_filesystem_stage_error_context_new_params,
};

fn assert_narrowed_subset_all_and_widening<N, W>(
    label: &str,
    all: &[N],
    name_fn: fn(N) -> &'static str,
    widen_fn: fn(N) -> W,
    widened_name_fn: fn(W) -> &'static str,
) where
    N: Copy + Ord + std::fmt::Debug,
    W: Copy + Ord + std::fmt::Debug,
{
    assert!(!all.is_empty(), "{label}: ALL must be non-empty");
    let mut seen_names = BTreeSet::new();
    for pair in all.windows(2) {
        assert!(
            pair[0] < pair[1],
            "{label}: ALL must ascend strictly under Ord: {:?} vs {:?}",
            pair[0],
            pair[1]
        );
        assert!(
            widen_fn(pair[0]) < widen_fn(pair[1]),
            "{label}: widened values must ascend strictly under Ord: {:?} vs {:?}",
            widen_fn(pair[0]),
            widen_fn(pair[1])
        );
    }
    for &member in all {
        let spelling = name_fn(member);
        assert!(
            seen_names.insert(spelling),
            "{label}: duplicate canonical spelling {spelling}"
        );
        assert_eq!(
            spelling,
            widened_name_fn(widen_fn(member)),
            "{label}: narrowed name() must equal widened name()"
        );
    }
    let collected: BTreeSet<N> = all.iter().copied().rev().collect();
    let iterated: Vec<N> = collected.into_iter().collect();
    assert_eq!(iterated, all, "{label}: BTreeSet traversal must equal ALL");
}

/// Covers: SI-05@v2, PR-04@v2, BRANCH-NARROWED-SUBSET-SPELLING-AND-WIDENING, BRANCH-CLOSED-SET-ORDER@v2
/// Contract: every narrowed closed-set subset orders strictly in ascending ALL and widened Ord order, preserves canonical snake-case spellings across widening, and projects exact FilesystemRefusalKind and widened FilesystemRefusalDetail on narrowed refusal details.
/// Arrange: ALL slices of all six narrowed closed-set subsets alongside all three FilesystemPreCustodyRefusalDetail variants and both FilesystemSettledRefusalDetail variants.
/// Act: evaluate ALL ordering, reverse BTreeSet traversal, name(), and into_* widenings across all six subsets plus kind() and into_refusal_detail() across narrowed refusal details.
/// Assert: every ALL slice and BTreeSet traversal ascends strictly, every narrowed name() equals its widened name(), and narrowed refusal details preserve kind() and widened payload equality.
#[test]
fn narrowed_closed_subsets_order_strictly_with_all_and_widen_preserving_spellings() {
    // Arrange
    let outcome = build_observed_settlement_outcome(Default::default());
    let pre_custody_details = [
        (
            FilesystemPreCustodyRefusalDetail::UnselectedIdentifier {
                identifier: FilesystemIdentifier::Os,
            },
            FilesystemRefusalKind::UnselectedIdentifier,
            FilesystemRefusalDetail::UnselectedIdentifier {
                identifier: FilesystemIdentifier::Os,
            },
        ),
        (
            FilesystemPreCustodyRefusalDetail::LiveLeaseConflict,
            FilesystemRefusalKind::LiveLeaseConflict,
            FilesystemRefusalDetail::LiveLeaseConflict,
        ),
        (
            FilesystemPreCustodyRefusalDetail::KeyPayloadMismatch,
            FilesystemRefusalKind::KeyPayloadMismatch,
            FilesystemRefusalDetail::KeyPayloadMismatch,
        ),
    ];
    let settled_details = [
        (
            FilesystemSettledRefusalDetail::ReplayedFailure {
                outcome: outcome.clone(),
            },
            FilesystemRefusalKind::ReplayedFailure,
            FilesystemRefusalDetail::ReplayedFailure { outcome },
        ),
        (
            FilesystemSettledRefusalDetail::AlreadyClaimedSingleUseOutput,
            FilesystemRefusalKind::AlreadyClaimedSingleUseOutput,
            FilesystemRefusalDetail::AlreadyClaimedSingleUseOutput,
        ),
    ];

    // Act
    let pre_custody_results: Vec<(
        FilesystemRefusalKind,
        FilesystemRefusalKind,
        FilesystemRefusalDetail,
        FilesystemRefusalDetail,
    )> = pre_custody_details
        .into_iter()
        .map(|(narrowed, expected_kind, expected_widened)| {
            (
                narrowed.kind(),
                expected_kind,
                narrowed.into_refusal_detail(),
                expected_widened,
            )
        })
        .collect();
    let settled_results: Vec<(
        FilesystemRefusalKind,
        FilesystemRefusalKind,
        FilesystemRefusalDetail,
        FilesystemRefusalDetail,
    )> = settled_details
        .into_iter()
        .map(|(narrowed, expected_kind, expected_widened)| {
            (
                narrowed.kind(),
                expected_kind,
                narrowed.into_refusal_detail(),
                expected_widened,
            )
        })
        .collect();

    // Assert
    assert_narrowed_subset_all_and_widening(
        "FilesystemIdentityHolderScope",
        &FilesystemIdentityHolderScope::ALL,
        FilesystemIdentityHolderScope::name,
        FilesystemIdentityHolderScope::into_holder_scope,
        FilesystemHolderScope::name,
    );
    assert_narrowed_subset_all_and_widening(
        "FilesystemUnindexedHolderScope",
        &FilesystemUnindexedHolderScope::ALL,
        FilesystemUnindexedHolderScope::name,
        FilesystemUnindexedHolderScope::into_holder_scope,
        FilesystemHolderScope::name,
    );
    assert_narrowed_subset_all_and_widening(
        "FilesystemMutatingOperationKind",
        &FilesystemMutatingOperationKind::ALL,
        FilesystemMutatingOperationKind::name,
        FilesystemMutatingOperationKind::into_operation_kind,
        FilesystemOperationKind::name,
    );
    assert_narrowed_subset_all_and_widening(
        "FilesystemPreCustodyDisposition",
        &FilesystemPreCustodyDisposition::ALL,
        FilesystemPreCustodyDisposition::name,
        FilesystemPreCustodyDisposition::into_disposition,
        FilesystemDisposition::name,
    );
    assert_narrowed_subset_all_and_widening(
        "FilesystemPostCustodyDisposition",
        &FilesystemPostCustodyDisposition::ALL,
        FilesystemPostCustodyDisposition::name,
        FilesystemPostCustodyDisposition::into_disposition,
        FilesystemDisposition::name,
    );
    assert_narrowed_subset_all_and_widening(
        "FilesystemNonAmbiguousDisposition",
        &FilesystemNonAmbiguousDisposition::ALL,
        FilesystemNonAmbiguousDisposition::name,
        FilesystemNonAmbiguousDisposition::into_disposition,
        FilesystemDisposition::name,
    );
    for (actual_kind, expected_kind, actual_widened, expected_widened) in pre_custody_results {
        assert_eq!(actual_kind, expected_kind);
        assert_eq!(actual_widened, expected_widened);
    }
    for (actual_kind, expected_kind, actual_widened, expected_widened) in settled_results {
        assert_eq!(actual_kind, expected_kind);
        assert_eq!(actual_widened, expected_widened);
    }
} // narrowed_closed_subsets_order_strictly_with_all_and_widen_preserving_spellings

fn assert_strictly_ascending_and_btreeset_equal<T: Clone + Ord + std::fmt::Debug>(
    label: &str,
    sequence: &[T],
) {
    for pair in sequence.windows(2) {
        assert!(
            pair[0] < pair[1],
            "{label}: sequence must ascend strictly under Ord: {:?} vs {:?}",
            pair[0],
            pair[1]
        );
    }
    let collected: BTreeSet<T> = sequence.iter().rev().cloned().collect();
    let iterated: Vec<T> = collected.into_iter().collect();
    assert_eq!(
        iterated, sequence,
        "{label}: BTreeSet traversal must match ascending sequence"
    );
}

/// Covers: SI-05@v2, PR-04@v2, BRANCH-CLOSED-SET-ORDER@v2
/// Contract: parameterized closed-set enums FilesystemPreCustodyRefusalDetail, FilesystemStageScopeContext, and FilesystemStageOperationContext (and FilesystemStageErrorContextNewParams) order strictly by declared variant order and then by carried fields in declared order across Ord and BTreeSet.
/// Arrange: variant representative sequences and single-field delta sequences across FilesystemPreCustodyRefusalDetail, FilesystemStageScopeContext, FilesystemStageOperationContext, and FilesystemStageErrorContextNewParams.
/// Act: compare adjacent pairs under Ord and collect reverse-inserted elements into BTreeSet.
/// Assert: every variant sequence, single-field delta sequence, and BTreeSet traversal is strictly ascending.
#[test]
fn parameterized_closed_sets_order_by_variant_sequence_and_single_field_deltas() {
    // Arrange
    let evm_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        ..Default::default()
    });
    let pq_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        ..Default::default()
    });
    let ct_root_low = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
        bytes: Some([0x10_u8; MERKLE_ROOT_BYTE_LENGTH]),
    });
    let ct_root_high = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
        bytes: Some([0x20_u8; MERKLE_ROOT_BYTE_LENGTH]),
    });
    let merkle_ct = ct_root_low.into_merkle_root();
    let merkle_bao = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
        ..Default::default()
    });
    let key_stage = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::StageExecution),
            ..Default::default()
        },
    );
    let key_inner = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::InnerFamilyCall),
            ..Default::default()
        },
    );
    let token_low =
        build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(1) });
    let token_high =
        build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(2) });

    let pre_custody_variants = [
        FilesystemPreCustodyRefusalDetail::UnselectedIdentifier {
            identifier: FilesystemIdentifier::Os,
        },
        FilesystemPreCustodyRefusalDetail::LiveLeaseConflict,
        FilesystemPreCustodyRefusalDetail::KeyPayloadMismatch,
    ];
    let scope_variants = [
        FilesystemStageScopeContext::IdentityPartitioned {
            holder_scope: FilesystemIdentityHolderScope::Configuration,
            optional_principal_id: None,
        },
        FilesystemStageScopeContext::PlaintextCas {
            optional_merkle_root: None,
        },
        FilesystemStageScopeContext::Ciphertext {
            optional_merkle_root: None,
        },
        FilesystemStageScopeContext::Unindexed {
            holder_scope: FilesystemUnindexedHolderScope::IpcEndpointDirectory,
        },
    ];
    let scope_field_deltas = [
        FilesystemStageScopeContext::IdentityPartitioned {
            holder_scope: FilesystemIdentityHolderScope::Configuration,
            optional_principal_id: None,
        },
        FilesystemStageScopeContext::IdentityPartitioned {
            holder_scope: FilesystemIdentityHolderScope::Configuration,
            optional_principal_id: Some(evm_principal),
        },
        FilesystemStageScopeContext::IdentityPartitioned {
            holder_scope: FilesystemIdentityHolderScope::Configuration,
            optional_principal_id: Some(pq_principal),
        },
        FilesystemStageScopeContext::IdentityPartitioned {
            holder_scope: FilesystemIdentityHolderScope::JobAndIdempotency,
            optional_principal_id: None,
        },
        FilesystemStageScopeContext::PlaintextCas {
            optional_merkle_root: None,
        },
        FilesystemStageScopeContext::PlaintextCas {
            optional_merkle_root: Some(ct_root_low),
        },
        FilesystemStageScopeContext::PlaintextCas {
            optional_merkle_root: Some(ct_root_high),
        },
        FilesystemStageScopeContext::Ciphertext {
            optional_merkle_root: None,
        },
        FilesystemStageScopeContext::Ciphertext {
            optional_merkle_root: Some(merkle_ct),
        },
        FilesystemStageScopeContext::Ciphertext {
            optional_merkle_root: Some(merkle_bao),
        },
        FilesystemStageScopeContext::Unindexed {
            holder_scope: FilesystemUnindexedHolderScope::IpcEndpointDirectory,
        },
        FilesystemStageScopeContext::Unindexed {
            holder_scope: FilesystemUnindexedHolderScope::LogsAndMetricsStore,
        },
    ];
    let operation_variants = [
        FilesystemStageOperationContext::ReadCommittedEntry {
            optional_idempotency_key: None,
        },
        FilesystemStageOperationContext::UnkeyedMutation {
            operation_kind: FilesystemMutatingOperationKind::EnsureScopedDirectory,
        },
        FilesystemStageOperationContext::KeyedMutation {
            operation_kind: FilesystemMutatingOperationKind::EnsureScopedDirectory,
            idempotency_key: key_stage,
            optional_fencing_token: None,
        },
    ];
    let operation_field_deltas = [
        FilesystemStageOperationContext::ReadCommittedEntry {
            optional_idempotency_key: None,
        },
        FilesystemStageOperationContext::ReadCommittedEntry {
            optional_idempotency_key: Some(key_stage),
        },
        FilesystemStageOperationContext::ReadCommittedEntry {
            optional_idempotency_key: Some(key_inner),
        },
        FilesystemStageOperationContext::UnkeyedMutation {
            operation_kind: FilesystemMutatingOperationKind::EnsureScopedDirectory,
        },
        FilesystemStageOperationContext::UnkeyedMutation {
            operation_kind: FilesystemMutatingOperationKind::AtomicTempThenRenameWrite,
        },
        FilesystemStageOperationContext::KeyedMutation {
            operation_kind: FilesystemMutatingOperationKind::EnsureScopedDirectory,
            idempotency_key: key_stage,
            optional_fencing_token: None,
        },
        FilesystemStageOperationContext::KeyedMutation {
            operation_kind: FilesystemMutatingOperationKind::EnsureScopedDirectory,
            idempotency_key: key_stage,
            optional_fencing_token: Some(token_low),
        },
        FilesystemStageOperationContext::KeyedMutation {
            operation_kind: FilesystemMutatingOperationKind::EnsureScopedDirectory,
            idempotency_key: key_stage,
            optional_fencing_token: Some(token_high),
        },
        FilesystemStageOperationContext::KeyedMutation {
            operation_kind: FilesystemMutatingOperationKind::EnsureScopedDirectory,
            idempotency_key: key_inner,
            optional_fencing_token: None,
        },
        FilesystemStageOperationContext::KeyedMutation {
            operation_kind: FilesystemMutatingOperationKind::AtomicTempThenRenameWrite,
            idempotency_key: key_stage,
            optional_fencing_token: None,
        },
    ];
    let new_params_deltas = [
        build_filesystem_stage_error_context_new_params(
            FilesystemStageErrorContextNewParamsOverrides {
                operation: Some(operation_variants[0]),
                optional_member_identifier: Some(None),
                ..Default::default()
            },
        ),
        build_filesystem_stage_error_context_new_params(
            FilesystemStageErrorContextNewParamsOverrides {
                operation: Some(operation_variants[0]),
                optional_member_identifier: Some(Some(FilesystemIdentifier::Os)),
                ..Default::default()
            },
        ),
        build_filesystem_stage_error_context_new_params(
            FilesystemStageErrorContextNewParamsOverrides {
                operation: Some(operation_variants[1]),
                optional_member_identifier: Some(None),
                ..Default::default()
            },
        ),
        build_filesystem_stage_error_context_new_params(
            FilesystemStageErrorContextNewParamsOverrides {
                scope: Some(scope_variants[1].clone()),
                operation: Some(operation_variants[0]),
                optional_member_identifier: Some(None),
            },
        ),
    ];

    // Act
    let same_unselected_cmp = pre_custody_variants[0].cmp(&pre_custody_variants[0]);

    // Assert
    assert_eq!(same_unselected_cmp, std::cmp::Ordering::Equal);
    assert_strictly_ascending_and_btreeset_equal(
        "FilesystemPreCustodyRefusalDetail variants",
        &pre_custody_variants,
    );
    assert_strictly_ascending_and_btreeset_equal(
        "FilesystemStageScopeContext variants",
        &scope_variants,
    );
    assert_strictly_ascending_and_btreeset_equal(
        "FilesystemStageScopeContext single-field deltas",
        &scope_field_deltas,
    );
    assert_strictly_ascending_and_btreeset_equal(
        "FilesystemStageOperationContext variants",
        &operation_variants,
    );
    assert_strictly_ascending_and_btreeset_equal(
        "FilesystemStageOperationContext single-field deltas",
        &operation_field_deltas,
    );
    assert_strictly_ascending_and_btreeset_equal(
        "FilesystemStageErrorContextNewParams single-field deltas",
        &new_params_deltas,
    );
} // parameterized_closed_sets_order_by_variant_sequence_and_single_field_deltas
