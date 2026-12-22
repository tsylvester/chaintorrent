//! Unit tests for operation admission, inner-family and cross-slot relation requirements, and policy ceilings in [`super`].

use std::collections::BTreeSet;

use crate::declaration::{
    ConsumptionCrossSlotRelation, ConsumptionInnerFamilyKind, ConsumptionOperationKind,
    ConsumptionStageMemberDeclarationConstructorParamsOverrides,
    ConsumptionStagePlanParamsConstructorParamsOverrides, PendingSettlementBackoffParamsOverrides,
    QuorumViewPolicyConstructorParamsOverrides, build_consumption_stage_member_declaration,
    build_consumption_stage_plan_params, build_pending_settlement_backoff_bounds,
    build_quorum_view_policy,
};

use super::{
    AuthorizeAttemptInputFormsOverrides, ConsumptionFreshnessWindowKind,
    ConsumptionStageCompositionRefusal, ConsumptionStageInputForms,
    EvaluateIntervalZeroizationInputFormsOverrides, UnwrapAndDecryptGroupInputFormsOverrides,
    admit_consumption_stage_composition, build_authorize_attempt_input_forms,
    build_evaluate_interval_zeroization_input_forms, build_unwrap_and_decrypt_group_input_forms,
};

/// Covers: IC-05, EC-03, BRANCH-ACCEPT-OPERATION-NOT-ACCEPTED
/// Contract: admit_consumption_stage_composition refuses an operation absent from declaration.accepted_operations() before evaluating input mismatch or policy bounds.
/// Arrange: declaration accepting only AuthorizeAttempt, plan params for EvaluateIntervalZeroization, and mismatched AuthorizeAttempt input forms.
/// Act: invoke admit_consumption_stage_composition.
/// Assert: returns Err(OperationNotAccepted { operation: EvaluateIntervalZeroization }).
#[test]
fn admit_refuses_unaccepted_operation_before_input_mismatch() {
    // Arrange
    let declaration = build_consumption_stage_member_declaration(
        ConsumptionStageMemberDeclarationConstructorParamsOverrides {
            accepted_operations: Some(BTreeSet::from([ConsumptionOperationKind::AuthorizeAttempt])),
            ..Default::default()
        },
    );
    let plan_params =
        build_consumption_stage_plan_params(ConsumptionStagePlanParamsConstructorParamsOverrides {
            operation: Some(ConsumptionOperationKind::EvaluateIntervalZeroization),
            ..Default::default()
        });
    let mismatched_inputs = ConsumptionStageInputForms::AuthorizeAttempt(
        build_authorize_attempt_input_forms(AuthorizeAttemptInputFormsOverrides::default()),
    );

    // Act
    let result =
        admit_consumption_stage_composition(&declaration, &plan_params, &mismatched_inputs);

    // Assert
    assert_eq!(
        result,
        Err(ConsumptionStageCompositionRefusal::OperationNotAccepted {
            operation: ConsumptionOperationKind::EvaluateIntervalZeroization,
        })
    );
} // admit_refuses_unaccepted_operation_before_input_mismatch

/// Covers: IC-05, EC-03, BRANCH-ACCEPT-OPERATION-INPUT-MISMATCH
/// Contract: when plan_params.operation() is accepted by declaration but input_forms.operation() disagrees, admit_consumption_stage_composition returns OperationInputFormMismatch.
/// Arrange: default declaration and table of mismatched (plan operation, input forms) pairs across all three operations.
/// Act: invoke admit_consumption_stage_composition for each row.
/// Assert: every row returns Err(OperationInputFormMismatch { expected_operation, actual_operation }).
#[test]
fn admit_refuses_mismatched_operation_and_input_forms() {
    // Arrange
    let declaration = build_consumption_stage_member_declaration(
        ConsumptionStageMemberDeclarationConstructorParamsOverrides::default(),
    );
    let authorize_inputs = ConsumptionStageInputForms::AuthorizeAttempt(
        build_authorize_attempt_input_forms(AuthorizeAttemptInputFormsOverrides::default()),
    );
    let unwrap_inputs = ConsumptionStageInputForms::UnwrapCredentialAndDecryptGroup(
        build_unwrap_and_decrypt_group_input_forms(
            UnwrapAndDecryptGroupInputFormsOverrides::default(),
        ),
    );
    let zeroize_inputs = ConsumptionStageInputForms::EvaluateIntervalZeroization(
        build_evaluate_interval_zeroization_input_forms(
            EvaluateIntervalZeroizationInputFormsOverrides::default(),
        ),
    );
    let cases = [
        (
            "BRANCH-ACCEPT-OPERATION-INPUT-MISMATCH: authorize plan with unwrap inputs",
            build_consumption_stage_plan_params(
                ConsumptionStagePlanParamsConstructorParamsOverrides {
                    operation: Some(ConsumptionOperationKind::AuthorizeAttempt),
                    ..Default::default()
                },
            ),
            &unwrap_inputs,
            ConsumptionStageCompositionRefusal::OperationInputFormMismatch {
                expected_operation: ConsumptionOperationKind::AuthorizeAttempt,
                actual_operation: ConsumptionOperationKind::UnwrapCredentialAndDecryptGroup,
            },
        ),
        (
            "BRANCH-ACCEPT-OPERATION-INPUT-MISMATCH: unwrap plan with zeroize inputs",
            build_consumption_stage_plan_params(
                ConsumptionStagePlanParamsConstructorParamsOverrides {
                    operation: Some(ConsumptionOperationKind::UnwrapCredentialAndDecryptGroup),
                    ..Default::default()
                },
            ),
            &zeroize_inputs,
            ConsumptionStageCompositionRefusal::OperationInputFormMismatch {
                expected_operation: ConsumptionOperationKind::UnwrapCredentialAndDecryptGroup,
                actual_operation: ConsumptionOperationKind::EvaluateIntervalZeroization,
            },
        ),
        (
            "BRANCH-ACCEPT-OPERATION-INPUT-MISMATCH: zeroize plan with authorize inputs",
            build_consumption_stage_plan_params(
                ConsumptionStagePlanParamsConstructorParamsOverrides {
                    operation: Some(ConsumptionOperationKind::EvaluateIntervalZeroization),
                    ..Default::default()
                },
            ),
            &authorize_inputs,
            ConsumptionStageCompositionRefusal::OperationInputFormMismatch {
                expected_operation: ConsumptionOperationKind::EvaluateIntervalZeroization,
                actual_operation: ConsumptionOperationKind::AuthorizeAttempt,
            },
        ),
    ];

    // Act & Assert
    for (label, plan, inputs, expected) in cases {
        let result = admit_consumption_stage_composition(&declaration, &plan, inputs);
        assert_eq!(result, Err(expected), "case failed: {label}");
    }
} // admit_refuses_mismatched_operation_and_input_forms

/// Covers: IC-05, EC-01, EC-02, EC-03, EC-04, EC-06, EC-07, EC-08, XA-06, BRANCH-ACCEPT-REQUIRED-INNER-FAMILY-MISSING
/// Contract: admit_consumption_stage_composition fails closed reporting the lowest missing required ConsumptionInnerFamilyKind in ascending Ord order, including PlaintextCasCommit solely when emitted_plaintext_output_form().is_cas_committable() is true.
/// Arrange: table of declarations omitting required inner families on UnwrapCredentialAndDecryptGroup (including PlaintextCasCommit on Public) and EvaluateIntervalZeroization.
/// Act: invoke admit_consumption_stage_composition for each row.
/// Assert: every row returns Err(RequiredInnerFamilyMissing { operation, inner_family }) naming the lowest missing inner family in Ord order.
#[test]
fn admit_refuses_missing_required_inner_family_in_ascending_ord_order() {
    // Arrange
    let unwrap_plan =
        build_consumption_stage_plan_params(ConsumptionStagePlanParamsConstructorParamsOverrides {
            operation: Some(ConsumptionOperationKind::UnwrapCredentialAndDecryptGroup),
            ..Default::default()
        });
    let unwrap_inputs = ConsumptionStageInputForms::UnwrapCredentialAndDecryptGroup(
        build_unwrap_and_decrypt_group_input_forms(
            UnwrapAndDecryptGroupInputFormsOverrides::default(),
        ),
    );
    let zeroize_plan =
        build_consumption_stage_plan_params(ConsumptionStagePlanParamsConstructorParamsOverrides {
            operation: Some(ConsumptionOperationKind::EvaluateIntervalZeroization),
            ..Default::default()
        });
    let zeroize_inputs = ConsumptionStageInputForms::EvaluateIntervalZeroization(
        build_evaluate_interval_zeroization_input_forms(
            EvaluateIntervalZeroizationInputFormsOverrides::default(),
        ),
    );

    let mut missing_sidecar_and_merkle: BTreeSet<ConsumptionInnerFamilyKind> =
        ConsumptionInnerFamilyKind::ALL.into_iter().collect();
    missing_sidecar_and_merkle.remove(&ConsumptionInnerFamilyKind::SidecarPreDecapsulation);
    missing_sidecar_and_merkle.remove(&ConsumptionInnerFamilyKind::MerkleHashing);

    let mut missing_cas: BTreeSet<ConsumptionInnerFamilyKind> =
        ConsumptionInnerFamilyKind::ALL.into_iter().collect();
    missing_cas.remove(&ConsumptionInnerFamilyKind::PlaintextCasCommit);

    let mut missing_quorum_and_custody: BTreeSet<ConsumptionInnerFamilyKind> =
        ConsumptionInnerFamilyKind::ALL.into_iter().collect();
    missing_quorum_and_custody.remove(&ConsumptionInnerFamilyKind::ChainQuorumRead);
    missing_quorum_and_custody.remove(&ConsumptionInnerFamilyKind::CustodyRead);

    let mut missing_clock: BTreeSet<ConsumptionInnerFamilyKind> =
        ConsumptionInnerFamilyKind::ALL.into_iter().collect();
    missing_clock.remove(&ConsumptionInnerFamilyKind::ClockFreshness);

    let cases = [
        (
            "BRANCH-ACCEPT-REQUIRED-INNER-FAMILY-MISSING: unwrap lowest missing SidecarPreDecapsulation",
            build_consumption_stage_member_declaration(
                ConsumptionStageMemberDeclarationConstructorParamsOverrides {
                    fixed_inner_families: Some(missing_sidecar_and_merkle),
                    ..Default::default()
                },
            ),
            &unwrap_plan,
            &unwrap_inputs,
            ConsumptionStageCompositionRefusal::RequiredInnerFamilyMissing {
                operation: ConsumptionOperationKind::UnwrapCredentialAndDecryptGroup,
                inner_family: ConsumptionInnerFamilyKind::SidecarPreDecapsulation,
            },
        ),
        (
            "BRANCH-ACCEPT-REQUIRED-INNER-FAMILY-MISSING: unwrap Public requires PlaintextCasCommit",
            build_consumption_stage_member_declaration(
                ConsumptionStageMemberDeclarationConstructorParamsOverrides {
                    fixed_inner_families: Some(missing_cas),
                    ..Default::default()
                },
            ),
            &unwrap_plan,
            &unwrap_inputs,
            ConsumptionStageCompositionRefusal::RequiredInnerFamilyMissing {
                operation: ConsumptionOperationKind::UnwrapCredentialAndDecryptGroup,
                inner_family: ConsumptionInnerFamilyKind::PlaintextCasCommit,
            },
        ),
        (
            "BRANCH-ACCEPT-REQUIRED-INNER-FAMILY-MISSING: zeroize lowest missing ChainQuorumRead",
            build_consumption_stage_member_declaration(
                ConsumptionStageMemberDeclarationConstructorParamsOverrides {
                    accepted_operations: Some(BTreeSet::from([
                        ConsumptionOperationKind::EvaluateIntervalZeroization,
                    ])),
                    fixed_inner_families: Some(missing_quorum_and_custody),
                    ..Default::default()
                },
            ),
            &zeroize_plan,
            &zeroize_inputs,
            ConsumptionStageCompositionRefusal::RequiredInnerFamilyMissing {
                operation: ConsumptionOperationKind::EvaluateIntervalZeroization,
                inner_family: ConsumptionInnerFamilyKind::ChainQuorumRead,
            },
        ),
        (
            "BRANCH-ACCEPT-REQUIRED-INNER-FAMILY-MISSING: zeroize missing ClockFreshness",
            build_consumption_stage_member_declaration(
                ConsumptionStageMemberDeclarationConstructorParamsOverrides {
                    accepted_operations: Some(BTreeSet::from([
                        ConsumptionOperationKind::EvaluateIntervalZeroization,
                    ])),
                    fixed_inner_families: Some(missing_clock),
                    ..Default::default()
                },
            ),
            &zeroize_plan,
            &zeroize_inputs,
            ConsumptionStageCompositionRefusal::RequiredInnerFamilyMissing {
                operation: ConsumptionOperationKind::EvaluateIntervalZeroization,
                inner_family: ConsumptionInnerFamilyKind::ClockFreshness,
            },
        ),
    ];

    // Act & Assert
    for (label, decl, plan, inputs, expected) in cases {
        let result = admit_consumption_stage_composition(&decl, plan, inputs);
        assert_eq!(result, Err(expected), "case failed: {label}");
    }
} // admit_refuses_missing_required_inner_family_in_ascending_ord_order

/// Covers: IC-05, EC-01, EC-02, EC-03, EC-04, EC-05, EC-06, EC-07, EC-08, CR-01, CR-04, CR-08, XA-06, BRANCH-ACCEPT-REQUIRED-CROSS-SLOT-RELATION-MISSING, BRANCH-ACCEPT-UNWRAP-AND-DECRYPT-ADMITTED
/// Contract: admit_consumption_stage_composition reports the lowest missing required ConsumptionCrossSlotRelation in ascending Ord order for each operation while admitting UnwrapCredentialAndDecryptGroup without QuorumViewFreshWithinTauSoftAndDeviceWithinTauWallet.
/// Arrange: declarations omitting required relations per operation plus a declaration omitting solely QuorumViewFreshWithinTauSoftAndDeviceWithinTauWallet for unwrap.
/// Act: invoke admit_consumption_stage_composition for each refusal case and the unwrap exclusion case.
/// Assert: each refusal row returns the lowest missing required relation in Ord order and unwrap succeeds without the quorum-freshness relation.
#[test]
fn admit_refuses_missing_required_cross_slot_relation_in_ascending_ord_order() {
    // Arrange
    let auth_plan =
        build_consumption_stage_plan_params(ConsumptionStagePlanParamsConstructorParamsOverrides {
            operation: Some(ConsumptionOperationKind::AuthorizeAttempt),
            ..Default::default()
        });
    let auth_inputs = ConsumptionStageInputForms::AuthorizeAttempt(
        build_authorize_attempt_input_forms(AuthorizeAttemptInputFormsOverrides::default()),
    );
    let unwrap_plan =
        build_consumption_stage_plan_params(ConsumptionStagePlanParamsConstructorParamsOverrides {
            operation: Some(ConsumptionOperationKind::UnwrapCredentialAndDecryptGroup),
            ..Default::default()
        });
    let unwrap_inputs = ConsumptionStageInputForms::UnwrapCredentialAndDecryptGroup(
        build_unwrap_and_decrypt_group_input_forms(
            UnwrapAndDecryptGroupInputFormsOverrides::default(),
        ),
    );
    let zeroize_plan =
        build_consumption_stage_plan_params(ConsumptionStagePlanParamsConstructorParamsOverrides {
            operation: Some(ConsumptionOperationKind::EvaluateIntervalZeroization),
            ..Default::default()
        });
    let zeroize_inputs = ConsumptionStageInputForms::EvaluateIntervalZeroization(
        build_evaluate_interval_zeroization_input_forms(
            EvaluateIntervalZeroizationInputFormsOverrides::default(),
        ),
    );

    let mut unwrap_only_relations: BTreeSet<ConsumptionCrossSlotRelation> =
        ConsumptionCrossSlotRelation::ALL.into_iter().collect();
    unwrap_only_relations.remove(
        &ConsumptionCrossSlotRelation::QuorumViewFreshWithinTauSoftAndDeviceWithinTauWallet,
    );
    let decl_without_quorum_relation = build_consumption_stage_member_declaration(
        ConsumptionStageMemberDeclarationConstructorParamsOverrides {
            required_cross_slot_relations: Some(unwrap_only_relations),
            ..Default::default()
        },
    );

    let cases = [
        (
            "BRANCH-ACCEPT-REQUIRED-CROSS-SLOT-RELATION-MISSING: authorize lowest missing relation",
            build_consumption_stage_member_declaration(
                ConsumptionStageMemberDeclarationConstructorParamsOverrides {
                    required_cross_slot_relations: Some(BTreeSet::from([
                        ConsumptionCrossSlotRelation::HashCardMatchesSuiteAndReleaseSet,
                    ])),
                    ..Default::default()
                },
            ),
            &auth_plan,
            &auth_inputs,
            ConsumptionStageCompositionRefusal::RequiredCrossSlotRelationMissing {
                operation: ConsumptionOperationKind::AuthorizeAttempt,
                relation: ConsumptionCrossSlotRelation::AttemptContextMatchesCredentialIntervalAndHandshakeKey,
            },
        ),
        (
            "BRANCH-ACCEPT-REQUIRED-CROSS-SLOT-RELATION-MISSING: unwrap lowest missing relation",
            build_consumption_stage_member_declaration(
                ConsumptionStageMemberDeclarationConstructorParamsOverrides {
                    required_cross_slot_relations: Some(BTreeSet::from([
                        ConsumptionCrossSlotRelation::HashCardMatchesSuiteAndReleaseSet,
                        ConsumptionCrossSlotRelation::DecryptMaterialMemoryOnlyAndZeroizedAtHardTier,
                    ])),
                    ..Default::default()
                },
            ),
            &unwrap_plan,
            &unwrap_inputs,
            ConsumptionStageCompositionRefusal::RequiredCrossSlotRelationMissing {
                operation: ConsumptionOperationKind::UnwrapCredentialAndDecryptGroup,
                relation: ConsumptionCrossSlotRelation::SidecarRootMatchesHashCardAndParameterSet,
            },
        ),
        (
            "BRANCH-ACCEPT-REQUIRED-CROSS-SLOT-RELATION-MISSING: zeroize missing HARD-tier relation",
            build_consumption_stage_member_declaration(
                ConsumptionStageMemberDeclarationConstructorParamsOverrides {
                    required_cross_slot_relations: Some(BTreeSet::from([
                        ConsumptionCrossSlotRelation::AttemptContextMatchesCredentialIntervalAndHandshakeKey,
                        ConsumptionCrossSlotRelation::QuorumViewFreshWithinTauSoftAndDeviceWithinTauWallet,
                    ])),
                    ..Default::default()
                },
            ),
            &zeroize_plan,
            &zeroize_inputs,
            ConsumptionStageCompositionRefusal::RequiredCrossSlotRelationMissing {
                operation: ConsumptionOperationKind::EvaluateIntervalZeroization,
                relation: ConsumptionCrossSlotRelation::DecryptMaterialMemoryOnlyAndZeroizedAtHardTier,
            },
        ),
    ];

    // Act & Assert
    for (label, decl, plan, inputs, expected) in cases {
        let result = admit_consumption_stage_composition(&decl, plan, inputs);
        assert_eq!(result, Err(expected), "case failed: {label}");
    }
    let unwrap_admitted = admit_consumption_stage_composition(
        &decl_without_quorum_relation,
        &unwrap_plan,
        &unwrap_inputs,
    );
    assert!(unwrap_admitted.is_ok());
} // admit_refuses_missing_required_cross_slot_relation_in_ascending_ord_order

/// Covers: EC-04, EC-05, XA-06, BRANCH-ACCEPT-QUORUM-CONFIGURED-NODES-BELOW-MIN, BRANCH-ACCEPT-QUORUM-AGREEMENTS-BELOW-MIN, BRANCH-ACCEPT-FRESHNESS-WINDOW-EXCEEDS-MAX, BRANCH-ACCEPT-PENDING-SETTLEMENT-ATTEMPTS-EXCEED-MAX, BRANCH-ACCEPT-BATCH-SIZE-EXCEEDS-MAX
/// Contract: admit_consumption_stage_composition refuses quorum node floor, quorum agreement floor, τ_soft before τ_wallet freshness ceiling, pending-settlement retry ceiling, and batch-size ceiling violations in deterministic precedence order.
/// Arrange: table of policy-ceiling violation pairs over AuthorizeAttempt fixtures.
/// Act: invoke admit_consumption_stage_composition for each row.
/// Assert: every row returns its exact policy-ceiling ConsumptionStageCompositionRefusal variant and numeric fields.
#[test]
fn admit_refuses_policy_ceiling_violations_in_precedence_order() {
    // Arrange
    let auth_inputs = ConsumptionStageInputForms::AuthorizeAttempt(
        build_authorize_attempt_input_forms(AuthorizeAttemptInputFormsOverrides::default()),
    );
    let cases = [
        (
            "BRANCH-ACCEPT-QUORUM-CONFIGURED-NODES-BELOW-MIN: 3 < 5",
            build_consumption_stage_member_declaration(
                ConsumptionStageMemberDeclarationConstructorParamsOverrides {
                    min_quorum_configured_nodes: Some(5),
                    min_quorum_required_agreements: Some(3),
                    ..Default::default()
                },
            ),
            build_consumption_stage_plan_params(
                ConsumptionStagePlanParamsConstructorParamsOverrides {
                    operation: Some(ConsumptionOperationKind::AuthorizeAttempt),
                    quorum_policy: Some(build_quorum_view_policy(
                        QuorumViewPolicyConstructorParamsOverrides {
                            configured_node_count: Some(3),
                            required_agreement_count: Some(2),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            ),
            ConsumptionStageCompositionRefusal::QuorumConfiguredNodesBelowDeclarationMinimum {
                configured_nodes: 3,
                declaration_min_nodes: 5,
            },
        ),
        (
            "BRANCH-ACCEPT-QUORUM-AGREEMENTS-BELOW-MIN: 2 < 3",
            build_consumption_stage_member_declaration(
                ConsumptionStageMemberDeclarationConstructorParamsOverrides {
                    min_quorum_configured_nodes: Some(5),
                    min_quorum_required_agreements: Some(3),
                    ..Default::default()
                },
            ),
            build_consumption_stage_plan_params(
                ConsumptionStagePlanParamsConstructorParamsOverrides {
                    operation: Some(ConsumptionOperationKind::AuthorizeAttempt),
                    quorum_policy: Some(build_quorum_view_policy(
                        QuorumViewPolicyConstructorParamsOverrides {
                            configured_node_count: Some(5),
                            required_agreement_count: Some(2),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            ),
            ConsumptionStageCompositionRefusal::QuorumRequiredAgreementsBelowDeclarationMinimum {
                required_agreements: 2,
                declaration_min_agreements: 3,
            },
        ),
        (
            "BRANCH-ACCEPT-FRESHNESS-WINDOW-EXCEEDS-MAX: tau_soft evaluated before tau_wallet",
            build_consumption_stage_member_declaration(
                ConsumptionStageMemberDeclarationConstructorParamsOverrides {
                    max_freshness_window_seconds: Some(60),
                    ..Default::default()
                },
            ),
            build_consumption_stage_plan_params(
                ConsumptionStagePlanParamsConstructorParamsOverrides {
                    operation: Some(ConsumptionOperationKind::AuthorizeAttempt),
                    quorum_policy: Some(build_quorum_view_policy(
                        QuorumViewPolicyConstructorParamsOverrides {
                            tau_soft_seconds: Some(120),
                            tau_wallet_seconds: Some(300),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            ),
            ConsumptionStageCompositionRefusal::FreshnessWindowExceedsDeclarationMaximum {
                window_kind: ConsumptionFreshnessWindowKind::StateViewTauSoft,
                actual_seconds: 120,
                declaration_max_seconds: 60,
            },
        ),
        (
            "BRANCH-ACCEPT-FRESHNESS-WINDOW-EXCEEDS-MAX: tau_wallet exceeds ceiling",
            build_consumption_stage_member_declaration(
                ConsumptionStageMemberDeclarationConstructorParamsOverrides {
                    max_freshness_window_seconds: Some(150),
                    ..Default::default()
                },
            ),
            build_consumption_stage_plan_params(
                ConsumptionStagePlanParamsConstructorParamsOverrides {
                    operation: Some(ConsumptionOperationKind::AuthorizeAttempt),
                    quorum_policy: Some(build_quorum_view_policy(
                        QuorumViewPolicyConstructorParamsOverrides {
                            tau_soft_seconds: Some(120),
                            tau_wallet_seconds: Some(300),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            ),
            ConsumptionStageCompositionRefusal::FreshnessWindowExceedsDeclarationMaximum {
                window_kind: ConsumptionFreshnessWindowKind::WalletAssertionTauWallet,
                actual_seconds: 300,
                declaration_max_seconds: 150,
            },
        ),
        (
            "BRANCH-ACCEPT-PENDING-SETTLEMENT-ATTEMPTS-EXCEED-MAX: 8 > 4",
            build_consumption_stage_member_declaration(
                ConsumptionStageMemberDeclarationConstructorParamsOverrides {
                    max_pending_settlement_attempts: Some(4),
                    ..Default::default()
                },
            ),
            build_consumption_stage_plan_params(
                ConsumptionStagePlanParamsConstructorParamsOverrides {
                    operation: Some(ConsumptionOperationKind::AuthorizeAttempt),
                    pending_settlement_backoff: Some(build_pending_settlement_backoff_bounds(
                        PendingSettlementBackoffParamsOverrides {
                            max_attempts: Some(8),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            ),
            ConsumptionStageCompositionRefusal::PendingSettlementAttemptsExceedDeclarationMaximum {
                actual_attempts: 8,
                declaration_max_attempts: 4,
            },
        ),
        (
            "BRANCH-ACCEPT-BATCH-SIZE-EXCEEDS-MAX: 32 > 16",
            build_consumption_stage_member_declaration(
                ConsumptionStageMemberDeclarationConstructorParamsOverrides {
                    max_batch_size: Some(16),
                    ..Default::default()
                },
            ),
            build_consumption_stage_plan_params(
                ConsumptionStagePlanParamsConstructorParamsOverrides {
                    operation: Some(ConsumptionOperationKind::AuthorizeAttempt),
                    max_batch_size: Some(32),
                    ..Default::default()
                },
            ),
            ConsumptionStageCompositionRefusal::BatchSizeExceedsDeclarationMaximum {
                actual_batch_size: 32,
                declaration_max_batch_size: 16,
            },
        ),
    ];

    // Act & Assert
    for (label, decl, plan, expected) in cases {
        let result = admit_consumption_stage_composition(&decl, &plan, &auth_inputs);
        assert_eq!(result, Err(expected), "case failed: {label}");
    }
} // admit_refuses_policy_ceiling_violations_in_precedence_order
