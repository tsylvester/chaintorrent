//! Unit tests for `CredentialStoreStagePlanParams` constructors, validation, and projections in [`super`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;

use super::{
    CredentialStoreDeclarationError, CredentialStoreOperationKind, CredentialStoreOperationPlan,
    CredentialStoreOperationPlanInput, CredentialStoreStagePlanParams,
    CredentialStoreStagePlanParamsConstructorParamsOverrides,
    DistinctWrappingKeySlotPairParamsOverrides, SingleSlotOperationPlan,
    SingleSlotStagePlanParamsOverrides, SlotTransitionOperationPlan,
    SlotTransitionStagePlanParamsOverrides, WRAPPING_KEY_SLOT_ID_BYTE_LENGTH,
    WrappingKeySlotIdConstructorParamsOverrides, WrappingKeyWidthClass,
    build_credential_store_stage_plan_params_constructor_params,
    build_distinct_wrapping_key_slot_pair, build_single_slot_stage_plan_params,
    build_slot_transition_stage_plan_params, build_wrapping_key_slot_id,
};

/// Covers: IW-04, BRANCH-STAGE-PLAN-NEW-SINGLE-SLOT, BRANCH-STAGE-PLAN-TRY-NEW-SINGLE-SLOT
/// Contract: new_single_slot and try_new construct single-slot stage plans for all four single-slot operations (including both saga_wiring_present values on StoreWrappingKey) and project all eight accessors accurately.
/// Arrange: all four SingleSlotOperationPlan and matching CredentialStoreOperationPlanInput variants, with StoreWrappingKey arranged for both saga_wiring_present=true and saga_wiring_present=false.
/// Act: construct CredentialStoreStagePlanParams via new_single_slot and try_new for each arm.
/// Assert: both constructors produce equal values whose operation_kind, expected_width, primary_target_slot_id, execution_scope, saga_wiring_present, and admits_crash_repetition match.
#[test]
fn stage_plan_single_slot_constructors_and_projections_match_contract() {
    // Arrange
    let slot_id = build_wrapping_key_slot_id(WrappingKeySlotIdConstructorParamsOverrides {
        bytes: Some([0x31_u8; WRAPPING_KEY_SLOT_ID_BYTE_LENGTH]),
    });
    let cases = [
        (
            SingleSlotOperationPlan::StoreWrappingKey {
                target_slot_id: slot_id,
                expected_width: WrappingKeyWidthClass::Bits256,
                saga_wiring_present: true,
            },
            CredentialStoreOperationPlanInput::StoreWrappingKey {
                target_slot_id: slot_id,
                expected_width: WrappingKeyWidthClass::Bits256,
                saga_wiring_present: true,
            },
            CredentialStoreOperationKind::StoreWrappingKey,
            WrappingKeyWidthClass::Bits256,
            true,
            true,
        ),
        (
            SingleSlotOperationPlan::StoreWrappingKey {
                target_slot_id: slot_id,
                expected_width: WrappingKeyWidthClass::Bits512,
                saga_wiring_present: false,
            },
            CredentialStoreOperationPlanInput::StoreWrappingKey {
                target_slot_id: slot_id,
                expected_width: WrappingKeyWidthClass::Bits512,
                saga_wiring_present: false,
            },
            CredentialStoreOperationKind::StoreWrappingKey,
            WrappingKeyWidthClass::Bits512,
            false,
            false,
        ),
        (
            SingleSlotOperationPlan::LoadWrappingKey {
                target_slot_id: slot_id,
                expected_width: WrappingKeyWidthClass::Bits512,
            },
            CredentialStoreOperationPlanInput::LoadWrappingKey {
                target_slot_id: slot_id,
                expected_width: WrappingKeyWidthClass::Bits512,
            },
            CredentialStoreOperationKind::LoadWrappingKey,
            WrappingKeyWidthClass::Bits512,
            false,
            true,
        ),
        (
            SingleSlotOperationPlan::FinalizeWrappingKey {
                target_slot_id: slot_id,
                expected_width: WrappingKeyWidthClass::Bits256,
            },
            CredentialStoreOperationPlanInput::FinalizeWrappingKey {
                target_slot_id: slot_id,
                expected_width: WrappingKeyWidthClass::Bits256,
            },
            CredentialStoreOperationKind::FinalizeWrappingKey,
            WrappingKeyWidthClass::Bits256,
            false,
            true,
        ),
        (
            SingleSlotOperationPlan::CompensateWrappingKey {
                target_slot_id: slot_id,
                expected_width: WrappingKeyWidthClass::Bits512,
            },
            CredentialStoreOperationPlanInput::CompensateWrappingKey {
                target_slot_id: slot_id,
                expected_width: WrappingKeyWidthClass::Bits512,
            },
            CredentialStoreOperationKind::CompensateWrappingKey,
            WrappingKeyWidthClass::Bits512,
            false,
            true,
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(
            |(op_plan, op_input, expected_kind, expected_width, expected_saga, expected_repeat)| {
                let direct_params =
                    build_single_slot_stage_plan_params(SingleSlotStagePlanParamsOverrides {
                        execution_scope: Some(ExecutionIdempotencyScopeKind::InnerFamilyCall),
                        operation: Some(op_plan),
                        admits_crash_repetition: Some(expected_repeat),
                        ..Default::default()
                    });
                let expected_principal = direct_params.holder_principal.clone();
                let via_direct = CredentialStoreStagePlanParams::new_single_slot(direct_params);
                let via_try_new = CredentialStoreStagePlanParams::try_new(
                    build_credential_store_stage_plan_params_constructor_params(
                        CredentialStoreStagePlanParamsConstructorParamsOverrides {
                            holder_principal: Some(expected_principal.clone()),
                            execution_scope: Some(ExecutionIdempotencyScopeKind::InnerFamilyCall),
                            operation_input: Some(op_input),
                            admits_crash_repetition: Some(expected_repeat),
                        },
                    ),
                )
                .expect("single-slot try_new must succeed");
                (
                    via_direct,
                    via_try_new,
                    expected_principal,
                    op_plan,
                    expected_kind,
                    expected_width,
                    expected_saga,
                    expected_repeat,
                )
            },
        )
        .collect();

    // Assert
    for (
        via_direct,
        via_try_new,
        expected_principal,
        op_plan,
        expected_kind,
        expected_width,
        expected_saga,
        expected_repeat,
    ) in results
    {
        assert_eq!(via_direct, via_try_new);
        assert_eq!(via_direct.holder_principal(), &expected_principal);
        assert_eq!(
            via_direct.execution_scope(),
            ExecutionIdempotencyScopeKind::InnerFamilyCall
        );
        assert_eq!(
            via_direct.operation_plan(),
            CredentialStoreOperationPlan::SingleSlot(op_plan)
        );
        assert_eq!(via_direct.operation_kind(), expected_kind);
        assert_eq!(via_direct.expected_width(), expected_width);
        assert_eq!(via_direct.primary_target_slot_id(), slot_id);
        assert_eq!(via_direct.saga_wiring_present(), expected_saga);
        assert_eq!(via_direct.admits_crash_repetition(), expected_repeat);
    }
} // stage_plan_single_slot_constructors_and_projections_match_contract

/// Covers: IW-04, BRANCH-STAGE-PLAN-NEW-SLOT-TRANSITION, BRANCH-STAGE-PLAN-TRY-NEW-TRANSITION-VALID
/// Contract: new_slot_transition and try_new construct distinct-slot RotateWrappingKey (with both saga_wiring_present values) and RetireWrappingKey plans projecting target_slot_id for Rotate and origin_slot_id for Retire.
/// Arrange: distinct origin and target WrappingKeySlotId values wrapped in RotateWrappingKey (saga_wiring_present true and false) and RetireWrappingKey plans.
/// Act: construct stage plan params through new_slot_transition and try_new.
/// Assert: both constructors agree, Rotate projects target_slot_id and exact saga_wiring_present, Retire projects origin_slot_id and false saga_wiring_present, and admits_crash_repetition matches.
#[test]
fn stage_plan_slot_transition_constructors_project_expected_primary_slots() {
    // Arrange
    let origin = build_wrapping_key_slot_id(WrappingKeySlotIdConstructorParamsOverrides {
        bytes: Some([0x41_u8; WRAPPING_KEY_SLOT_ID_BYTE_LENGTH]),
    });
    let target = build_wrapping_key_slot_id(WrappingKeySlotIdConstructorParamsOverrides {
        bytes: Some([0x42_u8; WRAPPING_KEY_SLOT_ID_BYTE_LENGTH]),
    });
    let pair = build_distinct_wrapping_key_slot_pair(DistinctWrappingKeySlotPairParamsOverrides {
        origin_slot_id: Some(origin),
        target_slot_id: Some(target),
    });

    // Act
    let rotate_direct = CredentialStoreStagePlanParams::new_slot_transition(
        build_slot_transition_stage_plan_params(SlotTransitionStagePlanParamsOverrides {
            operation: Some(SlotTransitionOperationPlan::RotateWrappingKey {
                slot_pair: pair,
                expected_width: WrappingKeyWidthClass::Bits512,
                saga_wiring_present: true,
            }),
            ..Default::default()
        }),
    );
    let rotate_try = CredentialStoreStagePlanParams::try_new(
        build_credential_store_stage_plan_params_constructor_params(
            CredentialStoreStagePlanParamsConstructorParamsOverrides {
                operation_input: Some(CredentialStoreOperationPlanInput::RotateWrappingKey {
                    prior_active_slot_id: origin,
                    target_slot_id: target,
                    expected_width: WrappingKeyWidthClass::Bits512,
                    saga_wiring_present: true,
                }),
                ..Default::default()
            },
        ),
    )
    .expect("distinct rotate must succeed");

    let rotate_unwired = CredentialStoreStagePlanParams::new_slot_transition(
        build_slot_transition_stage_plan_params(SlotTransitionStagePlanParamsOverrides {
            operation: Some(SlotTransitionOperationPlan::RotateWrappingKey {
                slot_pair: pair,
                expected_width: WrappingKeyWidthClass::Bits256,
                saga_wiring_present: false,
            }),
            admits_crash_repetition: Some(true),
            ..Default::default()
        }),
    );

    let retire_direct = CredentialStoreStagePlanParams::new_slot_transition(
        build_slot_transition_stage_plan_params(SlotTransitionStagePlanParamsOverrides {
            execution_scope: Some(ExecutionIdempotencyScopeKind::SagaFinalizer),
            operation: Some(SlotTransitionOperationPlan::RetireWrappingKey {
                slot_pair: pair,
                expected_width: WrappingKeyWidthClass::Bits256,
            }),
            ..Default::default()
        }),
    );
    let retire_try = CredentialStoreStagePlanParams::try_new(
        build_credential_store_stage_plan_params_constructor_params(
            CredentialStoreStagePlanParamsConstructorParamsOverrides {
                execution_scope: Some(ExecutionIdempotencyScopeKind::SagaFinalizer),
                operation_input: Some(CredentialStoreOperationPlanInput::RetireWrappingKey {
                    retired_slot_id: origin,
                    active_replacement_slot_id: target,
                    expected_width: WrappingKeyWidthClass::Bits256,
                }),
                ..Default::default()
            },
        ),
    )
    .expect("distinct retire must succeed");

    // Assert
    assert_eq!(rotate_direct, rotate_try);
    assert_eq!(
        rotate_direct.operation_kind(),
        CredentialStoreOperationKind::RotateWrappingKey
    );
    assert_eq!(
        rotate_direct.expected_width(),
        WrappingKeyWidthClass::Bits512
    );
    assert_eq!(rotate_direct.primary_target_slot_id(), target);
    assert!(rotate_direct.saga_wiring_present());
    assert!(!rotate_direct.admits_crash_repetition());

    assert!(!rotate_unwired.saga_wiring_present());
    assert!(rotate_unwired.admits_crash_repetition());

    assert_eq!(retire_direct, retire_try);
    assert_eq!(
        retire_direct.operation_kind(),
        CredentialStoreOperationKind::RetireWrappingKey
    );
    assert_eq!(
        retire_direct.expected_width(),
        WrappingKeyWidthClass::Bits256
    );
    assert_eq!(retire_direct.primary_target_slot_id(), origin);
    assert!(!retire_direct.saga_wiring_present());
    assert!(!retire_direct.admits_crash_repetition());
} // stage_plan_slot_transition_constructors_project_expected_primary_slots

/// Covers: IW-04, BRANCH-STAGE-PLAN-TRY-NEW-TRANSITION-COINCIDENT-SLOTS
/// Contract: CredentialStoreStagePlanParams::try_new rejects RotateWrappingKey and RetireWrappingKey with coincident slots returning CoincidentTransitionSlotIds.
/// Arrange: a single WrappingKeySlotId passed as both origin and target on RotateWrappingKey and RetireWrappingKey inputs.
/// Act: invoke CredentialStoreStagePlanParams::try_new on both coincident inputs.
/// Assert: both return Err(CoincidentTransitionSlotIds { slot_id }).
#[test]
fn stage_plan_try_new_refuses_coincident_rotate_and_retire_slots() {
    // Arrange
    let same_slot = build_wrapping_key_slot_id(WrappingKeySlotIdConstructorParamsOverrides {
        bytes: Some([0x55_u8; WRAPPING_KEY_SLOT_ID_BYTE_LENGTH]),
    });
    let rotate_params = build_credential_store_stage_plan_params_constructor_params(
        CredentialStoreStagePlanParamsConstructorParamsOverrides {
            operation_input: Some(CredentialStoreOperationPlanInput::RotateWrappingKey {
                prior_active_slot_id: same_slot,
                target_slot_id: same_slot,
                expected_width: WrappingKeyWidthClass::Bits256,
                saga_wiring_present: true,
            }),
            ..Default::default()
        },
    );
    let retire_params = build_credential_store_stage_plan_params_constructor_params(
        CredentialStoreStagePlanParamsConstructorParamsOverrides {
            operation_input: Some(CredentialStoreOperationPlanInput::RetireWrappingKey {
                retired_slot_id: same_slot,
                active_replacement_slot_id: same_slot,
                expected_width: WrappingKeyWidthClass::Bits256,
            }),
            ..Default::default()
        },
    );

    // Act
    let rotate_err = CredentialStoreStagePlanParams::try_new(rotate_params);
    let retire_err = CredentialStoreStagePlanParams::try_new(retire_params);

    // Assert
    assert_eq!(
        rotate_err,
        Err(CredentialStoreDeclarationError::CoincidentTransitionSlotIds { slot_id: same_slot })
    );
    assert_eq!(
        retire_err,
        Err(CredentialStoreDeclarationError::CoincidentTransitionSlotIds { slot_id: same_slot })
    );
} // stage_plan_try_new_refuses_coincident_rotate_and_retire_slots
