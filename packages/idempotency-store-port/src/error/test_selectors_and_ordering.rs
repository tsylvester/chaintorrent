//! Unit tests proving `IdempotencyStoreSlotKind::admits_operation`, compile-time selector projections, and canonical closed-set ordering in [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::OutputSlotCustodyMode;
use boundary_wrappers::single_use_wrapper::SingleUseScope;
use protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor;

use crate::declaration::{
    IdempotencyNamespaceOverrides, IdempotencyRecordTableKind, IdempotencyStoreOperationKind,
    NamespacedRecordKeyOverrides, NamespacedStageKeyOverrides, ServiceDeduplicationForm,
    SingleUseCustodySlotForm, build_idempotency_namespace, build_namespaced_record_key,
    build_namespaced_stage_key,
};

use super::interface::{
    AlreadyClaimedOutputFromSlotParams, DeduplicationConflictProjection,
    DeduplicationDescriptorSummary, IdempotencyStoreCauseKind, IdempotencyStoreDisposition,
    IdempotencyStoreErrorDomain, IdempotencyStorePostCustodyDisposition,
    IdempotencyStorePreCustodyDisposition, IdempotencyStoreRefusalKind, IdempotencyStoreSlotKind,
    IdempotencyStoreStageOperationKind, IdempotencyStoreStageSlotKind,
    IdempotencyStoreUniversalSlotKind, OperationScopedReceiptSlot, RecordNotFoundFromKeyParams,
    RecoveredSingleUseSlotSummary, SingleUseOutputCustodyMode,
};
use super::mock::{
    AlreadyClaimedOutputFromSlotParamsOverrides, DeduplicationConflictProjectionOverrides,
    DeduplicationDescriptorSummaryOverrides, RecordNotFoundFromKeyParamsOverrides,
    RecoveredSingleUseSlotSummaryOverrides, build_already_claimed_output_from_slot_params,
    build_deduplication_conflict_projection, build_deduplication_descriptor_summary,
    build_record_not_found_from_key_params, build_recovered_single_use_slot_summary,
};

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct SlotOperationPair {
    operation_kind: IdempotencyStoreOperationKind,
    rejected_slot: IdempotencyStoreSlotKind,
}

/// Covers: XA-03, BRANCH-SLOT-KIND-ADMITS-OPERATION, BRANCH-SLOT-KIND-REFUSES-INAPPLICABLE-OPERATION, BRANCH-NARROWED-DISPOSITION-AND-SCOPED-SLOT-PROJECTIONS
/// Contract: IdempotencyStoreSlotKind::admits_operation admits exactly the 61 valid (operation_kind, rejected_slot) pairs projected bijectively by OperationScopedReceiptSlot, and narrowed disposition and single-use output custody selectors project their canonical counterparts.
/// Arrange: all 80 (IdempotencyStoreOperationKind, IdempotencyStoreSlotKind) pairs and all narrowed disposition, custody-mode, and scoped-slot selector variants.
/// Act: evaluate admits_operation across all 80 pairs and project every narrowed selector onto its canonical enum and spelling.
/// Assert: admits_operation admits 61 pairs and refuses 19 inapplicable pairs matching OperationScopedReceiptSlot bijectively, PreCustodyDisposition maps to recovery-permitting dispositions, PostCustodyDisposition maps to recovery-forbidding dispositions, and SingleUseOutputCustodyMode maps to single-use OutputSlotCustodyMode variants.
#[test]
fn slot_kind_operation_matrix_and_narrowed_compile_time_selectors_project_bijectively() {
    // Arrange
    let mut all_scoped_targets = Vec::new();
    for operation_kind in IdempotencyStoreOperationKind::ALL {
        for rejected_slot in IdempotencyStoreUniversalSlotKind::ALL {
            all_scoped_targets.push(OperationScopedReceiptSlot::Universal {
                operation_kind,
                rejected_slot,
            });
        }
    }
    for stage_operation in IdempotencyStoreStageOperationKind::ALL {
        for rejected_slot in IdempotencyStoreStageSlotKind::ALL {
            all_scoped_targets.push(OperationScopedReceiptSlot::StageTable {
                stage_operation,
                rejected_slot,
            });
        }
    }
    all_scoped_targets.push(OperationScopedReceiptSlot::SagaProgressCheckpoint);

    // Act
    let mut projected_admitted = BTreeSet::new();
    for target in &all_scoped_targets {
        let inserted = projected_admitted.insert(SlotOperationPair {
            operation_kind: target.operation_kind(),
            rejected_slot: target.rejected_slot(),
        });
        assert!(
            inserted,
            "BRANCH-NARROWED-DISPOSITION-AND-SCOPED-SLOT-PROJECTIONS: duplicate pair from {target:?}"
        );
    }

    let mut matrix_admitted = BTreeSet::new();
    let mut refused_count = 0_usize;
    for operation_kind in IdempotencyStoreOperationKind::ALL {
        for rejected_slot in IdempotencyStoreSlotKind::ALL {
            if rejected_slot.admits_operation(operation_kind) {
                matrix_admitted.insert(SlotOperationPair {
                    operation_kind,
                    rejected_slot,
                });
            } else {
                refused_count = refused_count.saturating_add(1);
            }
        }
    }

    let pre_dispositions =
        IdempotencyStorePreCustodyDisposition::ALL.map(|d| (d.to_disposition(), d.name()));
    let post_dispositions =
        IdempotencyStorePostCustodyDisposition::ALL.map(|d| (d.to_disposition(), d.name()));
    let custody_modes = SingleUseOutputCustodyMode::ALL.map(|m| (m.to_custody_mode(), m.name()));

    // Assert
    assert_eq!(
        all_scoped_targets.len(),
        61,
        "BRANCH-NARROWED-DISPOSITION-AND-SCOPED-SLOT-PROJECTIONS: 61 total scoped targets"
    );
    assert_eq!(
        matrix_admitted.len(),
        61,
        "BRANCH-SLOT-KIND-ADMITS-OPERATION: 61 admitted pairs"
    );
    assert_eq!(
        refused_count, 19,
        "BRANCH-SLOT-KIND-REFUSES-INAPPLICABLE-OPERATION: 19 refused pairs"
    );
    assert!(
        matrix_admitted == projected_admitted,
        "BRANCH-SLOT-KIND-ADMITS-OPERATION: matrix matches OperationScopedReceiptSlot bijectively"
    );
    assert_eq!(
        pre_dispositions,
        [
            (IdempotencyStoreDisposition::ValueRefusal, "value_refusal"),
            (
                IdempotencyStoreDisposition::PreEffectFailure,
                "pre_effect_failure"
            ),
        ],
        "BRANCH-NARROWED-DISPOSITION-AND-SCOPED-SLOT-PROJECTIONS: PreCustodyDisposition projections"
    );
    assert!(
        pre_dispositions
            .iter()
            .all(|(disp, _)| disp.permits_single_use_recovery())
    );
    assert_eq!(
        post_dispositions,
        [
            (
                IdempotencyStoreDisposition::SettledPostEffectFailure,
                "settled_post_effect_failure"
            ),
            (
                IdempotencyStoreDisposition::AmbiguousInFlightFailure,
                "ambiguous_in_flight_failure"
            ),
        ],
        "BRANCH-NARROWED-DISPOSITION-AND-SCOPED-SLOT-PROJECTIONS: PostCustodyDisposition projections"
    );
    assert!(
        post_dispositions
            .iter()
            .all(|(disp, _)| !disp.permits_single_use_recovery())
    );
    assert_eq!(
        custody_modes,
        [
            (
                OutputSlotCustodyMode::PublicSingleUseClaimOnce,
                "public_claim_once"
            ),
            (
                OutputSlotCustodyMode::EncryptedSingleUseClaimOnce,
                "encrypted_claim_once"
            ),
        ],
        "BRANCH-NARROWED-DISPOSITION-AND-SCOPED-SLOT-PROJECTIONS: SingleUseOutputCustodyMode projections"
    );
    assert!(custody_modes.iter().all(|(mode, _)| mode.is_single_use()));
} // slot_kind_operation_matrix_and_narrowed_compile_time_selectors_project_bijectively

fn assert_strictly_ascending_closed_set<T: Copy + Ord + std::fmt::Debug>(
    case_name: &str,
    all: &[T],
) {
    for window in all.windows(2) {
        if let [lhs, rhs] = window {
            assert!(lhs < rhs, "{case_name}: expected {lhs:?} < {rhs:?}");
        }
    }
    let collected: BTreeSet<T> = all.iter().rev().copied().collect();
    let ordered: Vec<T> = collected.into_iter().collect();
    assert_eq!(ordered.as_slice(), all, "{case_name}");
}

fn assert_strictly_ascending_wire_codes<T: Copy + Ord + std::fmt::Debug>(
    case_name: &str,
    all: &[T],
    wire_of: fn(T) -> u8,
) {
    assert_strictly_ascending_closed_set(case_name, all);
    for window in all.windows(2) {
        if let [lhs, rhs] = window {
            assert!(
                wire_of(*lhs) < wire_of(*rhs),
                "{case_name}: expected wire_code({lhs:?}) < wire_code({rhs:?})"
            );
        }
    }
}

/// Covers: XA-03, BRANCH-CLOSED-SET-ORDER
/// Contract: every closed set in error orders strictly in declaration order matching ALL (and strictly ascending wire_code where wire-coded), and OperationScopedReceiptSlot and all five ordered records order by variant then declared fields.
/// Arrange: ALL slices across all eleven unit-variant closed sets, parameterized OperationScopedReceiptSlot variants and field variations, and single-field variations of DeduplicationDescriptorSummary, DeduplicationConflictProjection, RecoveredSingleUseSlotSummary, RecordNotFoundFromKeyParams, and AlreadyClaimedOutputFromSlotParams.
/// Act: compare adjacent items under Ord and round-trip reversed sequences through BTreeSet.
/// Assert: every ALL slice, wire_code progression, variant progression, and single-field record progression is strictly ascending and BTreeSet reproduces canonical order.
#[test]
fn closed_sets_and_ordered_records_preserve_canonical_total_ordering() {
    // Arrange
    let scoped_variants = [
        OperationScopedReceiptSlot::Universal {
            operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
            rejected_slot: IdempotencyStoreUniversalSlotKind::HolderNamespace,
        },
        OperationScopedReceiptSlot::Universal {
            operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
            rejected_slot: IdempotencyStoreUniversalSlotKind::TargetTable,
        },
        OperationScopedReceiptSlot::Universal {
            operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
            rejected_slot: IdempotencyStoreUniversalSlotKind::HolderNamespace,
        },
        OperationScopedReceiptSlot::StageTable {
            stage_operation: IdempotencyStoreStageOperationKind::AcquireStageLease,
            rejected_slot: IdempotencyStoreStageSlotKind::InputFingerprintRecord,
        },
        OperationScopedReceiptSlot::StageTable {
            stage_operation: IdempotencyStoreStageOperationKind::AcquireStageLease,
            rejected_slot: IdempotencyStoreStageSlotKind::SingleUseCustodyBatch,
        },
        OperationScopedReceiptSlot::StageTable {
            stage_operation: IdempotencyStoreStageOperationKind::RenewStageLease,
            rejected_slot: IdempotencyStoreStageSlotKind::InputFingerprintRecord,
        },
        OperationScopedReceiptSlot::SagaProgressCheckpoint,
    ];

    let dedup_a = build_deduplication_descriptor_summary(DeduplicationDescriptorSummaryOverrides {
        deduplication_form: Some(ServiceDeduplicationForm::ClaimVoucherIdentifier),
        ..Default::default()
    });
    let dedup_b = build_deduplication_descriptor_summary(DeduplicationDescriptorSummaryOverrides {
        deduplication_form: Some(ServiceDeduplicationForm::HostScopedLabel),
        ..Default::default()
    });
    let conflict_a =
        build_deduplication_conflict_projection(DeduplicationConflictProjectionOverrides {
            recorded: Some(None),
            presented: Some(Some(dedup_a)),
        });
    let conflict_b =
        build_deduplication_conflict_projection(DeduplicationConflictProjectionOverrides {
            recorded: Some(Some(dedup_a)),
            presented: Some(None),
        });
    let slot_sum_a =
        build_recovered_single_use_slot_summary(RecoveredSingleUseSlotSummaryOverrides {
            slot_index: Some(0),
            slot_form: Some(SingleUseCustodySlotForm::SignedIntent(
                SignedIntentFormDescriptor::EvmEip712,
            )),
            single_use_scope: Some(SingleUseScope::Unscoped),
            ..Default::default()
        });
    let slot_sum_b =
        build_recovered_single_use_slot_summary(RecoveredSingleUseSlotSummaryOverrides {
            slot_index: Some(1),
            slot_form: Some(SingleUseCustodySlotForm::SignedIntent(
                SignedIntentFormDescriptor::EvmEip712,
            )),
            single_use_scope: Some(SingleUseScope::Unscoped),
            ..Default::default()
        });
    let ns_alpha = build_idempotency_namespace(IdempotencyNamespaceOverrides {
        namespace: Some("alpha.holder".to_owned()),
    });
    let ns_zeta = build_idempotency_namespace(IdempotencyNamespaceOverrides {
        namespace: Some("zeta.holder".to_owned()),
    });
    let nf_a = build_record_not_found_from_key_params(RecordNotFoundFromKeyParamsOverrides {
        record_key: Some(build_namespaced_record_key(NamespacedRecordKeyOverrides {
            namespace: Some(ns_alpha.clone()),
            table_kind: Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
            key: None,
        })),
    });
    let nf_b = build_record_not_found_from_key_params(RecordNotFoundFromKeyParamsOverrides {
        record_key: Some(build_namespaced_record_key(NamespacedRecordKeyOverrides {
            namespace: Some(ns_zeta),
            table_kind: Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
            key: None,
        })),
    });
    let stage_key = build_namespaced_stage_key(NamespacedStageKeyOverrides {
        namespace: Some(ns_alpha),
        stage_key: None,
    });
    let cl_a = build_already_claimed_output_from_slot_params(
        AlreadyClaimedOutputFromSlotParamsOverrides {
            stage_key: Some(stage_key.clone()),
            slot_index: Some(1),
            custody_mode: Some(SingleUseOutputCustodyMode::PublicClaimOnce),
        },
    );
    let cl_b = build_already_claimed_output_from_slot_params(
        AlreadyClaimedOutputFromSlotParamsOverrides {
            stage_key: Some(stage_key),
            slot_index: Some(1),
            custody_mode: Some(SingleUseOutputCustodyMode::EncryptedClaimOnce),
        },
    );

    // Act
    let dedup_set: BTreeSet<DeduplicationDescriptorSummary> = [dedup_b, dedup_a].into();
    let conflict_set: BTreeSet<DeduplicationConflictProjection> = [conflict_b, conflict_a].into();
    let slot_set: BTreeSet<RecoveredSingleUseSlotSummary> = [slot_sum_b, slot_sum_a].into();
    let nf_set: BTreeSet<RecordNotFoundFromKeyParams> = [nf_b.clone(), nf_a.clone()].into();
    let cl_set: BTreeSet<AlreadyClaimedOutputFromSlotParams> = [cl_b.clone(), cl_a.clone()].into();

    // Assert
    assert_strictly_ascending_wire_codes(
        "BRANCH-CLOSED-SET-ORDER: IdempotencyStoreErrorDomain",
        &IdempotencyStoreErrorDomain::ALL,
        IdempotencyStoreErrorDomain::wire_code,
    );
    assert_strictly_ascending_wire_codes(
        "BRANCH-CLOSED-SET-ORDER: IdempotencyStoreDisposition",
        &IdempotencyStoreDisposition::ALL,
        IdempotencyStoreDisposition::wire_code,
    );
    assert_strictly_ascending_wire_codes(
        "BRANCH-CLOSED-SET-ORDER: IdempotencyStoreSlotKind",
        &IdempotencyStoreSlotKind::ALL,
        IdempotencyStoreSlotKind::wire_code,
    );
    assert_strictly_ascending_wire_codes(
        "BRANCH-CLOSED-SET-ORDER: IdempotencyStoreCauseKind",
        &IdempotencyStoreCauseKind::ALL,
        IdempotencyStoreCauseKind::wire_code,
    );
    assert_strictly_ascending_wire_codes(
        "BRANCH-CLOSED-SET-ORDER: IdempotencyStoreRefusalKind",
        &IdempotencyStoreRefusalKind::ALL,
        IdempotencyStoreRefusalKind::wire_code,
    );
    assert_strictly_ascending_closed_set(
        "BRANCH-CLOSED-SET-ORDER: IdempotencyStorePreCustodyDisposition",
        &IdempotencyStorePreCustodyDisposition::ALL,
    );
    assert_strictly_ascending_closed_set(
        "BRANCH-CLOSED-SET-ORDER: IdempotencyStorePostCustodyDisposition",
        &IdempotencyStorePostCustodyDisposition::ALL,
    );
    assert_strictly_ascending_closed_set(
        "BRANCH-CLOSED-SET-ORDER: SingleUseOutputCustodyMode",
        &SingleUseOutputCustodyMode::ALL,
    );
    assert_strictly_ascending_closed_set(
        "BRANCH-CLOSED-SET-ORDER: IdempotencyStoreUniversalSlotKind",
        &IdempotencyStoreUniversalSlotKind::ALL,
    );
    assert_strictly_ascending_closed_set(
        "BRANCH-CLOSED-SET-ORDER: IdempotencyStoreStageOperationKind",
        &IdempotencyStoreStageOperationKind::ALL,
    );
    assert_strictly_ascending_closed_set(
        "BRANCH-CLOSED-SET-ORDER: IdempotencyStoreStageSlotKind",
        &IdempotencyStoreStageSlotKind::ALL,
    );
    assert_strictly_ascending_closed_set(
        "BRANCH-CLOSED-SET-ORDER: OperationScopedReceiptSlot",
        &scoped_variants,
    );
    assert_eq!(
        dedup_set.into_iter().collect::<Vec<_>>(),
        vec![dedup_a, dedup_b]
    );
    assert_eq!(
        conflict_set.into_iter().collect::<Vec<_>>(),
        vec![conflict_a, conflict_b]
    );
    assert_eq!(
        slot_set.into_iter().collect::<Vec<_>>(),
        vec![slot_sum_a, slot_sum_b]
    );
    assert_eq!(nf_set.into_iter().collect::<Vec<_>>(), vec![nf_a, nf_b]);
    assert_eq!(cl_set.into_iter().collect::<Vec<_>>(), vec![cl_a, cl_b]);
} // closed_sets_and_ordered_records_preserve_canonical_total_ordering
