//! Unit tests for finality-ordering, saga wiring, execution-scope, `LC-11` ownership-guard, and input-slot structural refusals in [`super`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::SingleUseScope;
use protocol_products::credential_forms::IssuanceSecretFormDescriptor;
use protocol_products::deployment_identity::IntervalIndexFormDescriptor;

use crate::declaration::{
    DeliveryStageCrashRepetitionBehavior,
    DeliveryStageFinalityDeclarationConstructorParamsOverrides, DeliveryStageFinalityMode,
    DeliveryStageFormDescriptor, DeliveryStageInputSlot,
    DeliveryStageMemberDeclarationConstructorParamsOverrides, DeliveryStageOperationKind,
    DeliveryStageRefusalCapability, build_asset_scope_grant_form,
    build_delivery_stage_finality_declaration, build_delivery_stage_member_declaration,
    build_resale_transfer_form,
};

use super::admit_delivery_stage_composition;
use super::interface::DeliveryStageInputSlotForm;
use super::interface_error::DeliveryStageCompositionRefusal;
use super::mock::{
    DeliveryStageFinalityOrderingContextOverrides, DeliveryStageInputFormsOverrides,
    DeliveryStagePlanParamsOverrides, build_delivery_stage_finality_ordering_context,
    build_delivery_stage_input_forms, build_delivery_stage_plan_params,
};

/// Covers: LC-11, BRANCH-ADMIT-DELIVERY-ONLY-OWNERSHIP-REQUIRED
/// Contract: admit_delivery_stage_composition refuses ownership-mutating operations when enforces_delivery_only_ownership_guard is false.
/// Arrange: default Mint declaration and inputs with enforces_delivery_only_ownership_guard = false.
/// Act: call admit_delivery_stage_composition.
/// Assert: returns Err(DeliveryStageCompositionRefusal::DeliveryOnlyOwnershipGuardRequired { operation_kind: Mint }).
#[test]
fn admit_refuses_missing_delivery_only_ownership_guard() {
    // Arrange
    let declaration = build_delivery_stage_member_declaration(Default::default());
    let params = build_delivery_stage_plan_params(DeliveryStagePlanParamsOverrides {
        finality_ordering: Some(build_delivery_stage_finality_ordering_context(
            DeliveryStageFinalityOrderingContextOverrides {
                enforces_delivery_only_ownership_guard: Some(false),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let inputs = build_delivery_stage_input_forms(Default::default());

    // Act
    let result = admit_delivery_stage_composition(&declaration, params, inputs);

    // Assert
    assert_eq!(
        result,
        Err(
            DeliveryStageCompositionRefusal::DeliveryOnlyOwnershipGuardRequired {
                operation_kind: DeliveryStageOperationKind::Mint,
            }
        )
    );
} // admit_refuses_missing_delivery_only_ownership_guard

/// Covers: LC-11, IC-05, BRANCH-ADMIT-NON-COMPENSABLE-BEFORE-REFUSAL
/// Contract: admit_delivery_stage_composition refuses Terminal/Resumable stages upstream of or concurrent with a refusal-capable stage.
/// Arrange: default Terminal Mint declaration and inputs with has_downstream_or_concurrent_refusal_capable_stage = true.
/// Act: call admit_delivery_stage_composition.
/// Assert: returns Err(DeliveryStageCompositionRefusal::NonCompensableStageBeforeRefusalCapableStage { operation_kind: Mint, finality_mode: Terminal }).
#[test]
fn admit_refuses_non_compensable_stage_before_refusal_capable_stage() {
    // Arrange
    let declaration = build_delivery_stage_member_declaration(Default::default());
    let params = build_delivery_stage_plan_params(DeliveryStagePlanParamsOverrides {
        finality_ordering: Some(build_delivery_stage_finality_ordering_context(
            DeliveryStageFinalityOrderingContextOverrides {
                has_downstream_or_concurrent_refusal_capable_stage: Some(true),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let inputs = build_delivery_stage_input_forms(Default::default());

    // Act
    let result = admit_delivery_stage_composition(&declaration, params, inputs);

    // Assert
    assert_eq!(
        result,
        Err(
            DeliveryStageCompositionRefusal::NonCompensableStageBeforeRefusalCapableStage {
                operation_kind: DeliveryStageOperationKind::Mint,
                finality_mode: DeliveryStageFinalityMode::Terminal,
            }
        )
    );
} // admit_refuses_non_compensable_stage_before_refusal_capable_stage

/// Covers: LC-11, IC-05, BRANCH-ADMIT-REFUSAL-AFTER-NON-COMPENSABLE
/// Contract: admit_delivery_stage_composition refuses a post-admission refusal-capable stage downstream of or concurrent with a non-compensable stage.
/// Arrange: default PreEffectOnly Mint declaration and inputs with has_non_compensable_upstream_or_concurrent_irreversible_stage = true.
/// Act: call admit_delivery_stage_composition.
/// Assert: returns Err(DeliveryStageCompositionRefusal::RefusalCapableStageAfterNonCompensableStage { operation_kind: Mint, refusal_capability: PreEffectOnly }).
#[test]
fn admit_refuses_refusal_capable_stage_after_non_compensable_stage() {
    // Arrange
    let declaration = build_delivery_stage_member_declaration(Default::default());
    let params = build_delivery_stage_plan_params(DeliveryStagePlanParamsOverrides {
        finality_ordering: Some(build_delivery_stage_finality_ordering_context(
            DeliveryStageFinalityOrderingContextOverrides {
                has_non_compensable_upstream_or_concurrent_irreversible_stage: Some(true),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let inputs = build_delivery_stage_input_forms(Default::default());

    // Act
    let result = admit_delivery_stage_composition(&declaration, params, inputs);

    // Assert
    assert_eq!(
        result,
        Err(
            DeliveryStageCompositionRefusal::RefusalCapableStageAfterNonCompensableStage {
                operation_kind: DeliveryStageOperationKind::Mint,
                refusal_capability: DeliveryStageRefusalCapability::PreEffectOnly,
            }
        )
    );
} // admit_refuses_refusal_capable_stage_after_non_compensable_stage

/// Covers: LC-11, IC-05, BRANCH-ADMIT-COMPENSABLE-WIRING-MISSING
/// Contract: admit_delivery_stage_composition refuses a Compensable delivery stage when finalizer or compensation wiring is missing from the plan.
/// Arrange: member declaration with Compensable Mint finality and plan params setting finalizer_wired_in_plan = true and compensation_wired_in_plan = false.
/// Act: call admit_delivery_stage_composition.
/// Assert: returns Err(DeliveryStageCompositionRefusal::CompensableWiringMissingInPlan { operation_kind: Mint, finalizer_wired: true, compensation_wired: false }).
#[test]
fn admit_refuses_compensable_stage_missing_saga_wiring() {
    // Arrange
    let declaration = build_delivery_stage_member_declaration(
        DeliveryStageMemberDeclarationConstructorParamsOverrides {
            finality_by_operation: Some(BTreeMap::from([
                (
                    DeliveryStageOperationKind::Mint,
                    build_delivery_stage_finality_declaration(
                        DeliveryStageFinalityDeclarationConstructorParamsOverrides {
                            finality_mode: Some(DeliveryStageFinalityMode::Compensable),
                            crash_repetition: Some(
                                DeliveryStageCrashRepetitionBehavior::IdempotentUnderStageKey,
                            ),
                            refusal_capability: Some(
                                DeliveryStageRefusalCapability::MayFollowOwnEffect,
                            ),
                            declares_idempotent_finalizer: Some(true),
                            declares_idempotent_compensation: Some(true),
                            ..Default::default()
                        },
                    ),
                ),
                (
                    DeliveryStageOperationKind::ResaleTransfer,
                    build_delivery_stage_finality_declaration(Default::default()),
                ),
                (
                    DeliveryStageOperationKind::AssetScopeGrant,
                    build_delivery_stage_finality_declaration(Default::default()),
                ),
                (
                    DeliveryStageOperationKind::ArchiveEnvelopePickup,
                    build_delivery_stage_finality_declaration(
                        DeliveryStageFinalityDeclarationConstructorParamsOverrides {
                            finality_mode: Some(DeliveryStageFinalityMode::Resumable),
                            crash_repetition: Some(
                                DeliveryStageCrashRepetitionBehavior::ReconcileLapsedLease,
                            ),
                            ..Default::default()
                        },
                    ),
                ),
                (
                    DeliveryStageOperationKind::ClaimLineage,
                    build_delivery_stage_finality_declaration(Default::default()),
                ),
            ])),
            ..Default::default()
        },
    );
    let params = build_delivery_stage_plan_params(DeliveryStagePlanParamsOverrides {
        finality_ordering: Some(build_delivery_stage_finality_ordering_context(
            DeliveryStageFinalityOrderingContextOverrides {
                finalizer_wired_in_plan: Some(true),
                compensation_wired_in_plan: Some(false),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let inputs = build_delivery_stage_input_forms(Default::default());

    // Act
    let result = admit_delivery_stage_composition(&declaration, params, inputs);

    // Assert
    assert_eq!(
        result,
        Err(
            DeliveryStageCompositionRefusal::CompensableWiringMissingInPlan {
                operation_kind: DeliveryStageOperationKind::Mint,
                finalizer_wired: true,
                compensation_wired: false,
            }
        )
    );
} // admit_refuses_compensable_stage_missing_saga_wiring

/// Covers: LC-11, IC-05, BRANCH-ADMIT-UNEXPECTED-SAGA-WIRING
/// Contract: admit_delivery_stage_composition refuses finalizer or compensation wiring attached to a non-compensable Terminal or Resumable stage.
/// Arrange: default Terminal Mint declaration and inputs with finalizer_wired_in_plan = true.
/// Act: call admit_delivery_stage_composition.
/// Assert: returns Err(DeliveryStageCompositionRefusal::UnexpectedSagaWiringForNonCompensableStage { operation_kind: Mint, finality_mode: Terminal }).
#[test]
fn admit_refuses_unexpected_saga_wiring_on_non_compensable_stage() {
    // Arrange
    let declaration = build_delivery_stage_member_declaration(Default::default());
    let params = build_delivery_stage_plan_params(DeliveryStagePlanParamsOverrides {
        finality_ordering: Some(build_delivery_stage_finality_ordering_context(
            DeliveryStageFinalityOrderingContextOverrides {
                finalizer_wired_in_plan: Some(true),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let inputs = build_delivery_stage_input_forms(Default::default());

    // Act
    let result = admit_delivery_stage_composition(&declaration, params, inputs);

    // Assert
    assert_eq!(
        result,
        Err(
            DeliveryStageCompositionRefusal::UnexpectedSagaWiringForNonCompensableStage {
                operation_kind: DeliveryStageOperationKind::Mint,
                finality_mode: DeliveryStageFinalityMode::Terminal,
            }
        )
    );
} // admit_refuses_unexpected_saga_wiring_on_non_compensable_stage

/// Covers: IC-05, BRANCH-ADMIT-EXECUTION-SCOPE-MISMATCH
/// Contract: admit_delivery_stage_composition refuses plans whose execution_scope_kind disagrees with declared_finality.execution_scope_kind().
/// Arrange: default StageExecution Mint declaration and inputs requesting SagaCompensation execution_scope_kind.
/// Act: call admit_delivery_stage_composition.
/// Assert: returns Err(DeliveryStageCompositionRefusal::ExecutionScopeMismatch { operation_kind: Mint, declared_scope: StageExecution, requested_scope: SagaCompensation }).
#[test]
fn admit_refuses_execution_scope_mismatch() {
    // Arrange
    let declaration = build_delivery_stage_member_declaration(Default::default());
    let params = build_delivery_stage_plan_params(DeliveryStagePlanParamsOverrides {
        finality_ordering: Some(build_delivery_stage_finality_ordering_context(
            DeliveryStageFinalityOrderingContextOverrides {
                execution_scope_kind: Some(ExecutionIdempotencyScopeKind::SagaCompensation),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let inputs = build_delivery_stage_input_forms(Default::default());

    // Act
    let result = admit_delivery_stage_composition(&declaration, params, inputs);

    // Assert
    assert_eq!(
        result,
        Err(DeliveryStageCompositionRefusal::ExecutionScopeMismatch {
            operation_kind: DeliveryStageOperationKind::Mint,
            declared_scope: ExecutionIdempotencyScopeKind::StageExecution,
            requested_scope: ExecutionIdempotencyScopeKind::SagaCompensation,
        })
    );
} // admit_refuses_execution_scope_mismatch

/// Covers: IC-05, BRANCH-ADMIT-INPUT-SLOT-KEY-MISMATCH
/// Contract: admit_delivery_stage_composition refuses an input_forms.slots entry whose key disagrees with slot_form.input_slot().
/// Arrange: default Mint inputs with ParameterSet key mapped to TargetInterval(GenesisZero).
/// Act: call admit_delivery_stage_composition.
/// Assert: returns Err(DeliveryStageCompositionRefusal::InputSlotKeyMismatch { map_slot: ParameterSet, descriptor_slot: TargetInterval }).
#[test]
fn admit_refuses_input_slot_key_mismatch() {
    // Arrange
    let declaration = build_delivery_stage_member_declaration(Default::default());
    let params = build_delivery_stage_plan_params(Default::default());
    let mut inputs = build_delivery_stage_input_forms(Default::default());
    inputs.slots.insert(
        DeliveryStageInputSlot::ParameterSet,
        DeliveryStageInputSlotForm::TargetInterval(IntervalIndexFormDescriptor::GenesisZero),
    );

    // Act
    let result = admit_delivery_stage_composition(&declaration, params, inputs);

    // Assert
    assert_eq!(
        result,
        Err(DeliveryStageCompositionRefusal::InputSlotKeyMismatch {
            map_slot: DeliveryStageInputSlot::ParameterSet,
            descriptor_slot: DeliveryStageInputSlot::TargetInterval,
        })
    );
} // admit_refuses_input_slot_key_mismatch

/// Covers: CD-02, CD-05, BRANCH-ADMIT-FORBIDDEN-ISSUANCE-SECRET
/// Contract: admit_delivery_stage_composition refuses IssuanceSecret on ResaleTransfer and AssetScopeGrant ahead of missing/unexpected slot scans.
/// Arrange: table of ResaleTransfer and AssetScopeGrant cases built directly via build_* builders carrying an IssuanceSecret slot while omitting other required slots.
/// Act: call admit_delivery_stage_composition once per table row.
/// Assert: each row returns ForbiddenIssuanceSecretForReissueOperation with its operation_kind.
#[test]
fn admit_refuses_issuance_secret_on_resale_and_grant_reissue_operations() {
    // Arrange
    let declaration = build_delivery_stage_member_declaration(Default::default());
    let secret_slot = DeliveryStageInputSlotForm::IssuanceSecret {
        form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
        single_use_scope: SingleUseScope::AssetScope,
        custody_class: SecretCustodyClass::CustodyProtected,
        material_kind: SecretMaterialKind::IssuanceSecret,
    };
    let cases = [
        (
            "resale_transfer_with_issuance_secret",
            "BRANCH-ADMIT-FORBIDDEN-ISSUANCE-SECRET",
            build_delivery_stage_plan_params(DeliveryStagePlanParamsOverrides {
                selected_form: Some(DeliveryStageFormDescriptor::ResaleTransfer(
                    build_resale_transfer_form(Default::default()),
                )),
                ..Default::default()
            }),
            build_delivery_stage_input_forms(DeliveryStageInputFormsOverrides {
                slots: Some(BTreeMap::from([(
                    DeliveryStageInputSlot::IssuanceSecret,
                    secret_slot,
                )])),
            }),
            DeliveryStageCompositionRefusal::ForbiddenIssuanceSecretForReissueOperation {
                operation_kind: DeliveryStageOperationKind::ResaleTransfer,
            },
        ),
        (
            "asset_scope_grant_with_issuance_secret",
            "BRANCH-ADMIT-FORBIDDEN-ISSUANCE-SECRET",
            build_delivery_stage_plan_params(DeliveryStagePlanParamsOverrides {
                selected_form: Some(DeliveryStageFormDescriptor::AssetScopeGrant(
                    build_asset_scope_grant_form(Default::default()),
                )),
                ..Default::default()
            }),
            build_delivery_stage_input_forms(DeliveryStageInputFormsOverrides {
                slots: Some(BTreeMap::from([(
                    DeliveryStageInputSlot::IssuanceSecret,
                    secret_slot,
                )])),
            }),
            DeliveryStageCompositionRefusal::ForbiddenIssuanceSecretForReissueOperation {
                operation_kind: DeliveryStageOperationKind::AssetScopeGrant,
            },
        ),
    ];

    // Act
    let outcomes: Vec<_> = cases
        .into_iter()
        .map(|(case_name, branch_tag, params, inputs, expected)| {
            (
                case_name,
                branch_tag,
                admit_delivery_stage_composition(&declaration, params, inputs),
                expected,
            )
        })
        .collect();

    // Assert
    for (case_name, branch_tag, actual, expected) in outcomes {
        assert_eq!(actual, Err(expected), "{case_name} ({branch_tag})");
    }
} // admit_refuses_issuance_secret_on_resale_and_grant_reissue_operations

/// Covers: IC-05, CD-01, CD-02, CD-04, CD-05, CD-06, BRANCH-ADMIT-MISSING-INPUT-SLOT
/// Contract: admit_delivery_stage_composition refuses missing required input slots in canonical ascending order.
/// Arrange: default priced Mint declaration, plan params, and default Mint inputs with PaymentAsset removed.
/// Act: call admit_delivery_stage_composition.
/// Assert: returns Err(DeliveryStageCompositionRefusal::MissingRequiredInputSlot { operation_kind: Mint, slot: PaymentAsset }).
#[test]
fn admit_refuses_missing_required_input_slot() {
    // Arrange
    let declaration = build_delivery_stage_member_declaration(Default::default());
    let params = build_delivery_stage_plan_params(Default::default());
    let mut inputs = build_delivery_stage_input_forms(Default::default());
    inputs.slots.remove(&DeliveryStageInputSlot::PaymentAsset);

    // Act
    let result = admit_delivery_stage_composition(&declaration, params, inputs);

    // Assert
    assert_eq!(
        result,
        Err(DeliveryStageCompositionRefusal::MissingRequiredInputSlot {
            operation_kind: DeliveryStageOperationKind::Mint,
            slot: DeliveryStageInputSlot::PaymentAsset,
        })
    );
} // admit_refuses_missing_required_input_slot

/// Covers: IC-05, CD-02, CD-04, CD-06, BRANCH-ADMIT-UNEXPECTED-INPUT-SLOT
/// Contract: admit_delivery_stage_composition refuses extraneous cross-mode input slots when all required slots are present.
/// Arrange: default priced Mint declaration, plan params, and default Mint inputs with extraneous TargetInterval inserted.
/// Act: call admit_delivery_stage_composition.
/// Assert: returns Err(DeliveryStageCompositionRefusal::UnexpectedInputSlot { operation_kind: Mint, slot: TargetInterval }).
#[test]
fn admit_refuses_unexpected_extraneous_input_slot() {
    // Arrange
    let declaration = build_delivery_stage_member_declaration(Default::default());
    let params = build_delivery_stage_plan_params(Default::default());
    let mut inputs = build_delivery_stage_input_forms(Default::default());
    inputs.slots.insert(
        DeliveryStageInputSlot::TargetInterval,
        DeliveryStageInputSlotForm::TargetInterval(IntervalIndexFormDescriptor::GenesisZero),
    );

    // Act
    let result = admit_delivery_stage_composition(&declaration, params, inputs);

    // Assert
    assert_eq!(
        result,
        Err(DeliveryStageCompositionRefusal::UnexpectedInputSlot {
            operation_kind: DeliveryStageOperationKind::Mint,
            slot: DeliveryStageInputSlot::TargetInterval,
        })
    );
} // admit_refuses_unexpected_extraneous_input_slot
