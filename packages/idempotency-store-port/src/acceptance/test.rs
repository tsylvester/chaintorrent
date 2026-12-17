//! Unit tests proving operation-slot projections, canonical closed-set ordering, member capability/timing bounds, payload alignment, holder least authority, and table-scope checks in [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, SettlementOutcomeRecordVersion,
};

use crate::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreDeclarationOverrides, IdempotencyStoreIdentifier,
    IdempotencyStoreInputForm, IdempotencyStoreInputFormOverrides, IdempotencyStoreOperationKind,
    IdempotencyStorePlanParamsOverrides, InputFingerprintSlotForm, LeaseDurationBoundsOverrides,
    RetentionAndLeasePolicyOverrides, RetentionBoundsOverrides, build_idempotency_namespace,
    build_idempotency_outcome_record_form, build_idempotency_store_declaration,
    build_idempotency_store_input_form, build_idempotency_store_plan_params,
    build_lease_duration_bounds, build_retention_and_lease_policy, build_retention_bounds,
};

use super::accept_idempotency_store_forms;
use super::interface::{IdempotencyStoreCompositionRefusal, IdempotencyStoreOperationSlotForms};
use super::mock::{
    IdempotencyStoreAcceptanceParamsOverrides, IdempotencyStoreAcceptancePayloadOverrides,
    IdempotencyStoreOperationSlotFormsOverrides, build_idempotency_store_acceptance_deps,
    build_idempotency_store_acceptance_params, build_idempotency_store_acceptance_payload,
    build_idempotency_store_operation_slot_forms,
};

/// Covers: XA-03, BRANCH-OPERATION-SLOTS-PROJECTIONS
/// Contract: IdempotencyStoreOperationSlotForms projects operation_kind, target_table_kind, and to_input_form across all eight operation variants.
/// Arrange: built IdempotencyStoreOperationSlotForms instances covering every variant in IdempotencyStoreOperationKind::ALL plus SagaRuns table-parameterized scan and purge variants.
/// Act: evaluate operation_kind(), target_table_kind(), and to_input_form() on each slot-form variant.
/// Assert: every variant maps to its exact operation_kind, target_table_kind, and aligned IdempotencyStoreInputForm.
#[test]
fn operation_slot_forms_project_operation_table_and_input_form_across_all_variants() {
    // Arrange
    let cases = [
        (
            build_idempotency_store_operation_slot_forms(
                IdempotencyStoreOperationSlotFormsOverrides {
                    operation_kind: Some(IdempotencyStoreOperationKind::AcquireStageLease),
                    ..Default::default()
                },
            ),
            IdempotencyStoreOperationKind::AcquireStageLease,
            IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        ),
        (
            build_idempotency_store_operation_slot_forms(
                IdempotencyStoreOperationSlotFormsOverrides {
                    operation_kind: Some(IdempotencyStoreOperationKind::ResumeStageByKey),
                    ..Default::default()
                },
            ),
            IdempotencyStoreOperationKind::ResumeStageByKey,
            IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        ),
        (
            build_idempotency_store_operation_slot_forms(
                IdempotencyStoreOperationSlotFormsOverrides {
                    operation_kind: Some(IdempotencyStoreOperationKind::RenewStageLease),
                    ..Default::default()
                },
            ),
            IdempotencyStoreOperationKind::RenewStageLease,
            IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        ),
        (
            build_idempotency_store_operation_slot_forms(
                IdempotencyStoreOperationSlotFormsOverrides {
                    operation_kind: Some(IdempotencyStoreOperationKind::SettleStageOutcome),
                    ..Default::default()
                },
            ),
            IdempotencyStoreOperationKind::SettleStageOutcome,
            IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        ),
        (
            build_idempotency_store_operation_slot_forms(
                IdempotencyStoreOperationSlotFormsOverrides {
                    operation_kind: Some(IdempotencyStoreOperationKind::ClaimSingleUseOutputs),
                    ..Default::default()
                },
            ),
            IdempotencyStoreOperationKind::ClaimSingleUseOutputs,
            IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        ),
        (
            build_idempotency_store_operation_slot_forms(
                IdempotencyStoreOperationSlotFormsOverrides {
                    operation_kind: Some(IdempotencyStoreOperationKind::CheckpointSagaRun),
                    ..Default::default()
                },
            ),
            IdempotencyStoreOperationKind::CheckpointSagaRun,
            IdempotencyRecordTableKind::SagaRuns,
        ),
        (
            build_idempotency_store_operation_slot_forms(
                IdempotencyStoreOperationSlotFormsOverrides {
                    operation_kind: Some(IdempotencyStoreOperationKind::ListLapsedRecords),
                    table_kind: Some(IdempotencyRecordTableKind::SagaRuns),
                    slot_forms: None,
                },
            ),
            IdempotencyStoreOperationKind::ListLapsedRecords,
            IdempotencyRecordTableKind::SagaRuns,
        ),
        (
            build_idempotency_store_operation_slot_forms(
                IdempotencyStoreOperationSlotFormsOverrides {
                    operation_kind: Some(IdempotencyStoreOperationKind::PurgeExpiredRecords),
                    table_kind: Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
                    slot_forms: None,
                },
            ),
            IdempotencyStoreOperationKind::PurgeExpiredRecords,
            IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        ),
    ];

    // Act & Assert
    for (slots, expected_operation, expected_table) in cases {
        // Act
        let projected_operation = slots.operation_kind();
        let projected_table = slots.target_table_kind();
        let projected_input = slots.to_input_form();

        // Assert
        assert_eq!(projected_operation, expected_operation);
        assert_eq!(projected_table, expected_table);
        assert_eq!(projected_input.operation_kind(), expected_operation);
        assert_eq!(projected_input.target_table_kind(), expected_table);
    }
} // operation_slot_forms_project_operation_table_and_input_form_across_all_variants

/// Covers: XA-03, BRANCH-CLOSED-SET-ORDER
/// Contract: derived Ord orders IdempotencyStoreOperationSlotForms strictly by variant declaration order and carried slot-form fields in BTreeSet.
/// Arrange: one sample of each of the eight declared variants in declaration order, plus two ListLapsedRecords values differing only in max_records.
/// Act: compare adjacent variants, compare same-variant field differences, and collect reversed variants into a BTreeSet.
/// Assert: declaration-ordered variants compare strictly ascending, field difference orders 16 before 64, and BTreeSet iteration matches declaration order.
#[test]
fn operation_slot_forms_order_strictly_by_variant_declaration_and_carried_fields() {
    // Arrange
    let declared_order: Vec<IdempotencyStoreOperationSlotForms> =
        IdempotencyStoreOperationKind::ALL
            .into_iter()
            .map(|kind| {
                build_idempotency_store_operation_slot_forms(
                    IdempotencyStoreOperationSlotFormsOverrides {
                        operation_kind: Some(kind),
                        ..Default::default()
                    },
                )
            })
            .collect();
    let smaller_batch = IdempotencyStoreOperationSlotForms::ListLapsedRecords {
        table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        max_records: 16_u16,
    };
    let larger_batch = IdempotencyStoreOperationSlotForms::ListLapsedRecords {
        table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        max_records: 64_u16,
    };

    // Act
    let reversed_into_set: BTreeSet<IdempotencyStoreOperationSlotForms> =
        declared_order.iter().rev().cloned().collect();
    let collected: Vec<IdempotencyStoreOperationSlotForms> =
        reversed_into_set.into_iter().collect();

    // Assert
    for pair in declared_order.windows(2) {
        if let [earlier, later] = pair {
            assert!(earlier < later);
        }
    }
    assert!(smaller_batch < larger_batch);
    assert_eq!(collected, declared_order);
} // operation_slot_forms_order_strictly_by_variant_declaration_and_carried_fields

/// Covers: XA-03, BRANCH-HOLDER-TABLE-UNSUPPORTED-BY-MEMBER
/// Contract: accept_idempotency_store_forms refuses holder plan parameters claiming a durable table unsupported by the selected store member declaration.
/// Arrange: store declaration supporting only StageLeasesAndOutcomes paired with holder plan_params claiming both StageLeasesAndOutcomes and SagaRuns.
/// Act: invoke accept_idempotency_store_forms.
/// Assert: returns Err(UnsupportedTableForHolder { member: Redb, table_kind: SagaRuns }).
#[test]
fn accept_forms_refuses_holder_admitted_table_unsupported_by_member_declaration() {
    // Arrange
    let deps = build_idempotency_store_acceptance_deps(Default::default());
    let declaration = build_idempotency_store_declaration(IdempotencyStoreDeclarationOverrides {
        supported_tables: Some(BTreeSet::from([
            IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        ])),
        supported_operations: Some(BTreeSet::from([
            IdempotencyStoreOperationKind::AcquireStageLease,
        ])),
        ..Default::default()
    });
    let params =
        build_idempotency_store_acceptance_params(IdempotencyStoreAcceptanceParamsOverrides {
            declaration: Some(declaration),
            plan_params: None,
        });
    let payload = build_idempotency_store_acceptance_payload(Default::default());

    // Act
    let result = accept_idempotency_store_forms(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(
            IdempotencyStoreCompositionRefusal::UnsupportedTableForHolder {
                member: IdempotencyStoreIdentifier::Redb,
                table_kind: IdempotencyRecordTableKind::SagaRuns,
            }
        )
    );
} // accept_forms_refuses_holder_admitted_table_unsupported_by_member_declaration

/// Covers: XA-03, BRANCH-HOLDER-OPERATION-UNSUPPORTED-BY-MEMBER
/// Contract: accept_idempotency_store_forms refuses holder plan parameters claiming an operation unsupported by the selected store member declaration.
/// Arrange: store declaration supporting both tables but omitting PurgeExpiredRecords, paired with holder plan_params admitting all operations.
/// Act: invoke accept_idempotency_store_forms.
/// Assert: returns Err(UnsupportedOperationForHolder { member: Redb, operation_kind: PurgeExpiredRecords }).
#[test]
fn accept_forms_refuses_holder_admitted_operation_unsupported_by_member_declaration() {
    // Arrange
    let deps = build_idempotency_store_acceptance_deps(Default::default());
    let mut supported_operations = BTreeSet::from(IdempotencyStoreOperationKind::ALL);
    supported_operations.remove(&IdempotencyStoreOperationKind::PurgeExpiredRecords);
    let declaration = build_idempotency_store_declaration(IdempotencyStoreDeclarationOverrides {
        supported_operations: Some(supported_operations),
        ..Default::default()
    });
    let params =
        build_idempotency_store_acceptance_params(IdempotencyStoreAcceptanceParamsOverrides {
            declaration: Some(declaration),
            plan_params: None,
        });
    let payload = build_idempotency_store_acceptance_payload(Default::default());

    // Act
    let result = accept_idempotency_store_forms(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(
            IdempotencyStoreCompositionRefusal::UnsupportedOperationForHolder {
                member: IdempotencyStoreIdentifier::Redb,
                operation_kind: IdempotencyStoreOperationKind::PurgeExpiredRecords,
            }
        )
    );
} // accept_forms_refuses_holder_admitted_operation_unsupported_by_member_declaration

/// Covers: XA-03, BRANCH-LEASE-DURATION-OUTSIDE-MEMBER-BOUNDS
/// Contract: accept_idempotency_store_forms refuses holder lease durations lying below or above the store member's declared LeaseDurationBounds.
/// Arrange: member declaration with LeaseDurationBounds [2_000, 10_000] ms paired with holder lease durations 1_500 ms and 12_000 ms.
/// Act: invoke accept_idempotency_store_forms for both holder timing policies.
/// Assert: both calls return Err(LeaseDurationOutsideMemberBounds) naming the member, declared bounds, and requested_millis.
#[test]
fn accept_forms_refuses_holder_lease_duration_outside_member_bounds() {
    // Arrange
    let deps = build_idempotency_store_acceptance_deps(Default::default());
    let bounds = build_lease_duration_bounds(LeaseDurationBoundsOverrides {
        min_millis: Some(2_000),
        max_millis: Some(10_000),
    });
    let declaration = build_idempotency_store_declaration(IdempotencyStoreDeclarationOverrides {
        lease_duration_bounds: Some(bounds),
        ..Default::default()
    });
    for requested_millis in [1_500_u64, 12_000_u64] {
        let plan_params =
            build_idempotency_store_plan_params(IdempotencyStorePlanParamsOverrides {
                timing_policy: Some(build_retention_and_lease_policy(
                    RetentionAndLeasePolicyOverrides {
                        lease_duration_millis: Some(requested_millis),
                        retention_duration_millis: Some(60_000),
                    },
                )),
                ..Default::default()
            });
        let params =
            build_idempotency_store_acceptance_params(IdempotencyStoreAcceptanceParamsOverrides {
                declaration: Some(declaration.clone()),
                plan_params: Some(plan_params),
            });
        let payload = build_idempotency_store_acceptance_payload(Default::default());

        // Act
        let result = accept_idempotency_store_forms(&deps, params, payload);

        // Assert
        assert_eq!(
            result,
            Err(
                IdempotencyStoreCompositionRefusal::LeaseDurationOutsideMemberBounds {
                    member: IdempotencyStoreIdentifier::Redb,
                    bounds,
                    requested_millis,
                }
            )
        );
    }
} // accept_forms_refuses_holder_lease_duration_outside_member_bounds

/// Covers: XA-03, BRANCH-RETENTION-DURATION-OUTSIDE-MEMBER-BOUNDS
/// Contract: accept_idempotency_store_forms refuses holder retention durations lying below or above the store member's declared RetentionBounds.
/// Arrange: member declaration with RetentionBounds [10_000, 120_000] ms paired with holder retention durations 8_000 ms and 180_000 ms (under admitted 5_000 ms lease).
/// Act: invoke accept_idempotency_store_forms for both holder timing policies.
/// Assert: both calls return Err(RetentionDurationOutsideMemberBounds) naming the member, declared bounds, and requested_millis.
#[test]
fn accept_forms_refuses_holder_retention_duration_outside_member_bounds() {
    // Arrange
    let deps = build_idempotency_store_acceptance_deps(Default::default());
    let bounds = build_retention_bounds(RetentionBoundsOverrides {
        min_millis: Some(10_000),
        max_millis: Some(120_000),
    });
    let declaration = build_idempotency_store_declaration(IdempotencyStoreDeclarationOverrides {
        retention_bounds: Some(bounds),
        ..Default::default()
    });
    for requested_millis in [8_000_u64, 180_000_u64] {
        let plan_params =
            build_idempotency_store_plan_params(IdempotencyStorePlanParamsOverrides {
                timing_policy: Some(build_retention_and_lease_policy(
                    RetentionAndLeasePolicyOverrides {
                        lease_duration_millis: Some(5_000),
                        retention_duration_millis: Some(requested_millis),
                    },
                )),
                ..Default::default()
            });
        let params =
            build_idempotency_store_acceptance_params(IdempotencyStoreAcceptanceParamsOverrides {
                declaration: Some(declaration.clone()),
                plan_params: Some(plan_params),
            });
        let payload = build_idempotency_store_acceptance_payload(Default::default());

        // Act
        let result = accept_idempotency_store_forms(&deps, params, payload);

        // Assert
        assert_eq!(
            result,
            Err(
                IdempotencyStoreCompositionRefusal::RetentionDurationOutsideMemberBounds {
                    member: IdempotencyStoreIdentifier::Redb,
                    bounds,
                    requested_millis,
                }
            )
        );
    }
} // accept_forms_refuses_holder_retention_duration_outside_member_bounds

/// Covers: XA-03, BRANCH-OPERATION-FORM-SLOT-MISMATCH
/// Contract: accept_idempotency_store_forms refuses payloads whose IdempotencyStoreInputForm operation_kind disagrees with IdempotencyStoreOperationSlotForms::operation_kind.
/// Arrange: input_form for RenewStageLease paired with operation_slots for AcquireStageLease.
/// Act: invoke accept_idempotency_store_forms.
/// Assert: returns Err(OperationFormSlotMismatch { input_operation: RenewStageLease, slot_operation: AcquireStageLease }).
#[test]
fn accept_forms_refuses_operation_form_and_slot_operation_mismatch() {
    // Arrange
    let deps = build_idempotency_store_acceptance_deps(Default::default());
    let params = build_idempotency_store_acceptance_params(Default::default());
    let payload =
        build_idempotency_store_acceptance_payload(IdempotencyStoreAcceptancePayloadOverrides {
            input_form: Some(build_idempotency_store_input_form(
                IdempotencyStoreInputFormOverrides {
                    operation_kind: Some(IdempotencyStoreOperationKind::RenewStageLease),
                    ..Default::default()
                },
            )),
            operation_slots: Some(build_idempotency_store_operation_slot_forms(
                IdempotencyStoreOperationSlotFormsOverrides {
                    operation_kind: Some(IdempotencyStoreOperationKind::AcquireStageLease),
                    ..Default::default()
                },
            )),
        });

    // Act
    let result = accept_idempotency_store_forms(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(
            IdempotencyStoreCompositionRefusal::OperationFormSlotMismatch {
                input_operation: IdempotencyStoreOperationKind::RenewStageLease,
                slot_operation: IdempotencyStoreOperationKind::AcquireStageLease,
            }
        )
    );
} // accept_forms_refuses_operation_form_and_slot_operation_mismatch

/// Covers: XA-03, BRANCH-TARGET-TABLE-SLOT-MISMATCH
/// Contract: accept_idempotency_store_forms refuses payloads sharing operation_kind whose target_table_kind disagrees between input_form and operation_slots.
/// Arrange: ListLapsedRecords input_form targeting StageLeasesAndOutcomes paired with ListLapsedRecords operation_slots targeting SagaRuns.
/// Act: invoke accept_idempotency_store_forms.
/// Assert: returns Err(TargetTableSlotMismatch { input_table: StageLeasesAndOutcomes, slot_table: SagaRuns }).
#[test]
fn accept_forms_refuses_target_table_slot_mismatch_on_matching_operation() {
    // Arrange
    let deps = build_idempotency_store_acceptance_deps(Default::default());
    let params = build_idempotency_store_acceptance_params(Default::default());
    let payload =
        build_idempotency_store_acceptance_payload(IdempotencyStoreAcceptancePayloadOverrides {
            input_form: Some(IdempotencyStoreInputForm::ListLapsedRecords {
                table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                max_records: 32,
            }),
            operation_slots: Some(IdempotencyStoreOperationSlotForms::ListLapsedRecords {
                table_kind: IdempotencyRecordTableKind::SagaRuns,
                max_records: 32,
            }),
        });

    // Act
    let result = accept_idempotency_store_forms(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(
            IdempotencyStoreCompositionRefusal::TargetTableSlotMismatch {
                input_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                slot_table: IdempotencyRecordTableKind::SagaRuns,
            }
        )
    );
} // accept_forms_refuses_target_table_slot_mismatch_on_matching_operation

/// Covers: XA-03, BRANCH-INPUT-FORM-SLOT-DESCRIPTOR-MISMATCH
/// Contract: accept_idempotency_store_forms refuses payloads sharing operation_kind and target_table_kind whose carried slot descriptors diverge from operation_slots.to_input_form().
/// Arrange: AcquireStageLease input_form with 512-byte public fingerprint ceiling paired with AcquireStageLease operation_slots carrying 1_024-byte ceiling.
/// Act: invoke accept_idempotency_store_forms.
/// Assert: returns Err(InputFormSlotDescriptorMismatch) carrying the boxed input_form and projected slot_input_form.
#[test]
fn accept_forms_refuses_input_form_slot_descriptor_mismatch() {
    // Arrange
    let deps = build_idempotency_store_acceptance_deps(Default::default());
    let params = build_idempotency_store_acceptance_params(Default::default());
    let outcome_form = build_idempotency_outcome_record_form(Default::default());
    let input_form = IdempotencyStoreInputForm::AcquireStageLease {
        scope_kind: IdempotencyScopeKind::StageExecution,
        fingerprint_slots: vec![InputFingerprintSlotForm::PublicProductEncoding {
            declared_max_encoded_bytes: 512,
        }],
        custody_slots: Vec::new(),
        deduplication_form: None,
        expected_outcome_form: outcome_form.clone(),
    };
    let operation_slots = IdempotencyStoreOperationSlotForms::AcquireStageLease {
        scope_kind: IdempotencyScopeKind::StageExecution,
        fingerprint_slots: vec![InputFingerprintSlotForm::PublicProductEncoding {
            declared_max_encoded_bytes: 1_024,
        }],
        custody_slots: Vec::new(),
        deduplication_form: None,
        expected_outcome_form: outcome_form,
        expected_issuance_scope: None,
        expected_artifact_commitment_scheme: None,
        expected_replay_keying_mode: None,
        required_minimum_settlement_tier: None,
    };
    let expected_slot_input = operation_slots.to_input_form();
    let payload =
        build_idempotency_store_acceptance_payload(IdempotencyStoreAcceptancePayloadOverrides {
            input_form: Some(input_form.clone()),
            operation_slots: Some(operation_slots),
        });

    // Act
    let result = accept_idempotency_store_forms(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(
            IdempotencyStoreCompositionRefusal::InputFormSlotDescriptorMismatch {
                input_form: Box::new(input_form),
                slot_input_form: Box::new(expected_slot_input),
            }
        )
    );
} // accept_forms_refuses_input_form_slot_descriptor_mismatch

/// Covers: XA-03, BRANCH-OPERATION-NOT-ADMITTED-FOR-HOLDER, BRANCH-TABLE-NOT-ADMITTED-FOR-HOLDER, BRANCH-SCOPE-KIND-NOT-ADMITTED-BY-TABLE
/// Contract: accept_idempotency_store_forms enforces holder operation least authority, holder table least authority, and table scope-kind isolation.
/// Arrange: holder plan_params admitting only StageLeasesAndOutcomes + AcquireStageLease + ListLapsedRecords, tested against RenewStageLease, ListLapsedRecords on SagaRuns, SagaRun on AcquireStageLease, and StageExecution on CheckpointSagaRun.
/// Act: invoke accept_idempotency_store_forms across all four least-authority and scope-isolation cases.
/// Assert: returns OperationNotAdmittedForHolder, TableNotAdmittedForHolder, and ScopeKindNotAdmittedByTable on both tables.
#[test]
fn accept_forms_enforces_holder_least_authority_and_table_scope_isolation() {
    // Arrange
    let deps = build_idempotency_store_acceptance_deps(Default::default());
    let namespace = build_idempotency_namespace(Default::default());
    let restricted_plan =
        build_idempotency_store_plan_params(IdempotencyStorePlanParamsOverrides {
            namespace: Some(namespace.clone()),
            admitted_tables: Some(BTreeSet::from([
                IdempotencyRecordTableKind::StageLeasesAndOutcomes,
            ])),
            admitted_operations: Some(BTreeSet::from([
                IdempotencyStoreOperationKind::AcquireStageLease,
                IdempotencyStoreOperationKind::ListLapsedRecords,
            ])),
            ..Default::default()
        });
    let restricted_params =
        build_idempotency_store_acceptance_params(IdempotencyStoreAcceptanceParamsOverrides {
            declaration: None,
            plan_params: Some(restricted_plan),
        });
    let full_params = build_idempotency_store_acceptance_params(Default::default());

    let unadmitted_op_payload =
        build_idempotency_store_acceptance_payload(IdempotencyStoreAcceptancePayloadOverrides {
            input_form: None,
            operation_slots: Some(IdempotencyStoreOperationSlotForms::RenewStageLease {
                scope_kind: IdempotencyScopeKind::StageExecution,
            }),
        });
    let unadmitted_table_payload =
        build_idempotency_store_acceptance_payload(IdempotencyStoreAcceptancePayloadOverrides {
            input_form: None,
            operation_slots: Some(IdempotencyStoreOperationSlotForms::ListLapsedRecords {
                table_kind: IdempotencyRecordTableKind::SagaRuns,
                max_records: 16,
            }),
        });
    let saga_on_stage_table_payload =
        build_idempotency_store_acceptance_payload(IdempotencyStoreAcceptancePayloadOverrides {
            input_form: None,
            operation_slots: Some(IdempotencyStoreOperationSlotForms::AcquireStageLease {
                scope_kind: IdempotencyScopeKind::SagaRun,
                fingerprint_slots: vec![InputFingerprintSlotForm::PublicProductEncoding {
                    declared_max_encoded_bytes: 256,
                }],
                custody_slots: Vec::new(),
                deduplication_form: None,
                expected_outcome_form: build_idempotency_outcome_record_form(Default::default()),
                expected_issuance_scope: None,
                expected_artifact_commitment_scheme: None,
                expected_replay_keying_mode: None,
                required_minimum_settlement_tier: None,
            }),
        });
    let stage_on_saga_table_payload =
        build_idempotency_store_acceptance_payload(IdempotencyStoreAcceptancePayloadOverrides {
            input_form: None,
            operation_slots: Some(IdempotencyStoreOperationSlotForms::CheckpointSagaRun {
                scope_kind: IdempotencyScopeKind::StageExecution,
                record_version: SettlementOutcomeRecordVersion::V1,
                compensable_stage_count: 1,
            }),
        });

    // Act
    let op_refusal =
        accept_idempotency_store_forms(&deps, restricted_params.clone(), unadmitted_op_payload);
    let table_refusal =
        accept_idempotency_store_forms(&deps, restricted_params, unadmitted_table_payload);
    let stage_scope_refusal =
        accept_idempotency_store_forms(&deps, full_params.clone(), saga_on_stage_table_payload);
    let saga_scope_refusal =
        accept_idempotency_store_forms(&deps, full_params, stage_on_saga_table_payload);

    // Assert
    assert_eq!(
        op_refusal,
        Err(
            IdempotencyStoreCompositionRefusal::OperationNotAdmittedForHolder {
                namespace: namespace.clone(),
                operation_kind: IdempotencyStoreOperationKind::RenewStageLease,
            }
        )
    );
    assert_eq!(
        table_refusal,
        Err(
            IdempotencyStoreCompositionRefusal::TableNotAdmittedForHolder {
                namespace,
                table_kind: IdempotencyRecordTableKind::SagaRuns,
            }
        )
    );
    assert_eq!(
        stage_scope_refusal,
        Err(
            IdempotencyStoreCompositionRefusal::ScopeKindNotAdmittedByTable {
                table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                scope_kind: IdempotencyScopeKind::SagaRun,
            }
        )
    );
    assert_eq!(
        saga_scope_refusal,
        Err(
            IdempotencyStoreCompositionRefusal::ScopeKindNotAdmittedByTable {
                table_kind: IdempotencyRecordTableKind::SagaRuns,
                scope_kind: IdempotencyScopeKind::StageExecution,
            }
        )
    );
} // accept_forms_enforces_holder_least_authority_and_table_scope_isolation
