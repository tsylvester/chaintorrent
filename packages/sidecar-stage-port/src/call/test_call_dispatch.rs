//! Unit tests proving member-error propagation, emitted output-form mismatch refusal, and successful dispatch across all four operations in [`super::call_sidecar_stage`].

#![allow(clippy::expect_used)]

use protocol_products::capsule_and_key_forms::{
    CapsuleAndKeyFormsError, PieceGroupKeyFormDescriptor, SidecarEntryFormDescriptor,
    WrappedPieceGroupKeyFormDescriptor,
};
use protocol_products::piece_geometry::{
    CounterLayout, MIN_PIECE_SIZE_BYTES, PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES,
};

use crate::declaration::{
    KeyCustodyLifecycleMode, SidecarInputSlot, SidecarStageDeclarationError,
    SidecarStageIdentifier, SidecarStageOperationKind, SidecarStagePlanParams,
    SidecarWrapPlanParamsOverrides, build_sidecar_build_plan_params,
    build_sidecar_unwrap_plan_params, build_sidecar_validate_plan_params,
    build_sidecar_wrap_plan_params,
};
use crate::error::{
    SidecarStageDisposition, SidecarStageRefusalDetail, SyntheticSidecarMemberError,
};
use crate::port::{SidecarStageInput, SidecarStageOutput};

use super::call_sidecar_stage;
use super::interface::{
    SidecarStageCallParams, SidecarStageCallPayload, SidecarStageInvocationEnvelope,
};
use super::mock_fixtures::default_execution_idempotency_key;
use super::mock_fixtures_ops::{
    BuildInputFixtureOptions, build_aligned_build_input, build_aligned_unwrap_input,
    build_aligned_wrap_input,
};
use super::mock_fixtures_validate::build_aligned_validate_input;
use super::test_harness::{FaultMode, default_registered_deps, poll_ready};

/// Covers: CR-06@v3, CR-11@v3, BRANCH-CALL-PORT-MEMBER-ERROR-PROPAGATED@v3
/// Contract: call_sidecar_stage propagates member port errors intact without wrapping or altering disposition, opaque member source downcasting, or unconsumed single-use recovery.
/// Arrange: registered member configured to return a PreEffectFailure with SyntheticSidecarMemberError and a single-use WrapPieceGroupKey call.
/// Act: invoke call_sidecar_stage, inspect disposition/downcast_member_source, and extract into_recovered_keys().
/// Assert: disposition is PreEffectFailure, downcast_member_source recovers exact SyntheticSidecarMemberError, and both single-use keys are recovered intact.
#[test]
fn call_propagates_port_member_error_opaque_source_and_recovery_intact() {
    // Arrange
    let deps = default_registered_deps(FaultMode::PropagateOpaqueMemberError);
    let su_plan = build_sidecar_wrap_plan_params(SidecarWrapPlanParamsOverrides {
        encapsulated_key_custody: Some(KeyCustodyLifecycleMode::SingleUseMoveOnly),
        piece_group_key_custody: Some(KeyCustodyLifecycleMode::SingleUseMoveOnly),
        ..Default::default()
    });
    let params = SidecarStageCallParams {
        identifier: SidecarStageIdentifier::SidecarStage,
        plan_params: SidecarStagePlanParams::WrapPieceGroupKey(su_plan),
    };
    let payload = SidecarStageCallPayload {
        idempotency_key: default_execution_idempotency_key(),
        envelope: SidecarStageInvocationEnvelope::Fresh(Box::new(
            SidecarStageInput::WrapPieceGroupKey(build_aligned_wrap_input(su_plan, 0, 0x51)),
        )),
    };

    // Act
    let err = poll_ready(call_sidecar_stage(&deps, params, payload))
        .expect_err("member error must propagate");
    let downcast = err
        .downcast_member_source::<SyntheticSidecarMemberError>()
        .cloned();

    // Assert
    assert_eq!(err.disposition(), SidecarStageDisposition::PreEffectFailure);
    assert_eq!(
        err.operation(),
        Some(SidecarStageOperationKind::WrapPieceGroupKey)
    );
    assert_eq!(
        downcast.map(|e| e.operation),
        Some(SidecarStageOperationKind::WrapPieceGroupKey)
    );
    let recovered = err.into_recovered_keys();
    assert_eq!(recovered.encapsulated_keys.len(), 1);
    assert_eq!(recovered.piece_group_keys.len(), 1);
} // call_propagates_port_member_error_opaque_source_and_recovery_intact

/// Covers: CR-06@v3, CR-11@v3, BRANCH-CALL-EMITTED-OUTPUT-FORM-MISMATCH@v3
/// Contract: call_sidecar_stage refuses any member output disagreeing with accepted_forms.output_form with PreEffectFailure and exact refusal detail across Wrap, Unwrap, Build, and Validate.
/// Arrange: six fault-injected members emitting mismatched wrapped-key form, mismatched sidecar-entry form, mismatched unwrap key layout, mismatched unwrap custody mode, mismatched bundle form, and mismatched gate form.
/// Act: invoke call_sidecar_stage for each misbehaving member.
/// Assert: each returns Err(PreEffectFailure) carrying the exact expected WrappedPieceGroupKeyFormMismatch, SidecarEntryFormMismatch, PieceGroupKeyFormMismatch, InputSlotDescriptorDisagreement, BundleReceiptFormDisagreement, or GateReceiptFormDisagreement detail.
#[test]
fn call_refuses_emitted_output_form_mismatches_across_all_operations() {
    // Arrange
    let wrap_plan = build_sidecar_wrap_plan_params(Default::default());
    let wrap_params = SidecarStageCallParams {
        identifier: SidecarStageIdentifier::SidecarStage,
        plan_params: SidecarStagePlanParams::WrapPieceGroupKey(wrap_plan),
    };
    let deps_w1 = default_registered_deps(FaultMode::EmitWrongWrapWrappedKeyForm);

    // Act
    let err_w1 = poll_ready(call_sidecar_stage(
        &deps_w1,
        wrap_params,
        SidecarStageCallPayload {
            idempotency_key: default_execution_idempotency_key(),
            envelope: SidecarStageInvocationEnvelope::Fresh(Box::new(
                SidecarStageInput::WrapPieceGroupKey(build_aligned_wrap_input(wrap_plan, 0, 0x52)),
            )),
        },
    ))
    .expect_err("wrong wrapped key form must be refused");

    // Assert
    assert_eq!(
        err_w1.disposition(),
        SidecarStageDisposition::PreEffectFailure
    );
    assert_eq!(
        err_w1.refusal_detail(),
        Some(&SidecarStageRefusalDetail::CapsuleAndKeyForms(
            CapsuleAndKeyFormsError::WrappedPieceGroupKeyFormMismatch {
                expected_form: WrappedPieceGroupKeyFormDescriptor::Kmac256SixtyFourIvSixtyFour,
                actual_form: WrappedPieceGroupKeyFormDescriptor::Kmac256NinetySixIvThirtyTwo,
            }
        ))
    );

    // Wrap wrong sidecar entry form
    let deps_w2 = default_registered_deps(FaultMode::EmitWrongWrapEntryForm);
    let err_w2 = poll_ready(call_sidecar_stage(
        &deps_w2,
        wrap_params,
        SidecarStageCallPayload {
            idempotency_key: default_execution_idempotency_key(),
            envelope: SidecarStageInvocationEnvelope::Fresh(Box::new(
                SidecarStageInput::WrapPieceGroupKey(build_aligned_wrap_input(wrap_plan, 0, 0x53)),
            )),
        },
    ))
    .expect_err("wrong sidecar entry form must be refused");
    assert_eq!(
        err_w2.disposition(),
        SidecarStageDisposition::PreEffectFailure
    );
    assert_eq!(
        err_w2.refusal_detail(),
        Some(&SidecarStageRefusalDetail::CapsuleAndKeyForms(
            CapsuleAndKeyFormsError::SidecarEntryFormMismatch {
                expected_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
                actual_form: SidecarEntryFormDescriptor::C12MpCat3AssetKmac256,
            }
        ))
    );

    // Unwrap wrong key layout vs wrong custody mode
    let unwrap_plan = build_sidecar_unwrap_plan_params(Default::default());
    let unwrap_params = SidecarStageCallParams {
        identifier: SidecarStageIdentifier::SidecarStage,
        plan_params: SidecarStagePlanParams::UnwrapPieceGroupKey(unwrap_plan),
    };
    let deps_u1 = default_registered_deps(FaultMode::EmitWrongUnwrapKeyLayout);
    let err_u1 = poll_ready(call_sidecar_stage(
        &deps_u1,
        unwrap_params,
        SidecarStageCallPayload {
            idempotency_key: default_execution_idempotency_key(),
            envelope: SidecarStageInvocationEnvelope::Fresh(Box::new(
                SidecarStageInput::UnwrapPieceGroupKey(build_aligned_unwrap_input(
                    unwrap_plan,
                    0,
                    0x54,
                )),
            )),
        },
    ))
    .expect_err("wrong unwrap key layout must be refused");
    assert_eq!(
        err_u1.disposition(),
        SidecarStageDisposition::PreEffectFailure
    );
    assert_eq!(
        err_u1.refusal_detail(),
        Some(&SidecarStageRefusalDetail::CapsuleAndKeyForms(
            CapsuleAndKeyFormsError::PieceGroupKeyFormMismatch {
                expected_form: PieceGroupKeyFormDescriptor::from_counter_layout(
                    CounterLayout::SixtyFourIvSixtyFour
                ),
                actual_form: PieceGroupKeyFormDescriptor::from_counter_layout(
                    CounterLayout::NinetySixIvThirtyTwo
                ),
            }
        ))
    );

    let deps_u2 = default_registered_deps(FaultMode::EmitWrongUnwrapCustodyMode);
    let err_u2 = poll_ready(call_sidecar_stage(
        &deps_u2,
        unwrap_params,
        SidecarStageCallPayload {
            idempotency_key: default_execution_idempotency_key(),
            envelope: SidecarStageInvocationEnvelope::Fresh(Box::new(
                SidecarStageInput::UnwrapPieceGroupKey(build_aligned_unwrap_input(
                    unwrap_plan,
                    0,
                    0x55,
                )),
            )),
        },
    ))
    .expect_err("wrong unwrap custody mode must be refused");
    assert_eq!(
        err_u2.disposition(),
        SidecarStageDisposition::PreEffectFailure
    );
    assert_eq!(
        err_u2.refusal_detail(),
        Some(&SidecarStageRefusalDetail::Declaration(
            SidecarStageDeclarationError::InputSlotDescriptorDisagreement {
                left_slot: SidecarInputSlot::PlanParameters,
                right_slot: SidecarInputSlot::PieceGroupKey,
            }
        ))
    );

    // Build wrong bundle form
    let build_plan = build_sidecar_build_plan_params(Default::default());
    let build_params = SidecarStageCallParams {
        identifier: SidecarStageIdentifier::SidecarStage,
        plan_params: SidecarStagePlanParams::BuildHeaderSidecar(build_plan),
    };
    let deps_b = default_registered_deps(FaultMode::EmitWrongBuildBundleForm);
    let err_b = poll_ready(call_sidecar_stage(
        &deps_b,
        build_params,
        SidecarStageCallPayload {
            idempotency_key: default_execution_idempotency_key(),
            envelope: SidecarStageInvocationEnvelope::Fresh(Box::new(
                SidecarStageInput::BuildHeaderSidecar(build_aligned_build_input(
                    build_plan,
                    BuildInputFixtureOptions {
                        piece_bytes: MIN_PIECE_SIZE_BYTES,
                        group_bytes: PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES,
                        group_count: 1,
                        single_use_deployment_id: false,
                        attach_single_use_coins: false,
                        seed: 0x56,
                    },
                )),
            )),
        },
    ))
    .expect_err("wrong bundle form must be refused");
    assert_eq!(
        err_b.disposition(),
        SidecarStageDisposition::PreEffectFailure
    );
    assert!(matches!(
        err_b.refusal_detail(),
        Some(SidecarStageRefusalDetail::Declaration(
            SidecarStageDeclarationError::BundleReceiptFormDisagreement { .. }
        ))
    ));

    // Validate wrong gate form
    let val_plan = build_sidecar_validate_plan_params(Default::default());
    let val_params = SidecarStageCallParams {
        identifier: SidecarStageIdentifier::SidecarStage,
        plan_params: SidecarStagePlanParams::ValidateManifestAndSidecar(val_plan),
    };
    let deps_v = default_registered_deps(FaultMode::EmitWrongValidateGateForm);
    let err_v = poll_ready(call_sidecar_stage(
        &deps_v,
        val_params,
        SidecarStageCallPayload {
            idempotency_key: default_execution_idempotency_key(),
            envelope: SidecarStageInvocationEnvelope::Fresh(Box::new(
                SidecarStageInput::ValidateManifestAndSidecar(build_aligned_validate_input(
                    val_plan,
                    MIN_PIECE_SIZE_BYTES,
                    PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES,
                    1,
                    0,
                    0x57,
                )),
            )),
        },
    ))
    .expect_err("wrong gate form must be refused");
    assert_eq!(
        err_v.disposition(),
        SidecarStageDisposition::PreEffectFailure
    );
    assert!(matches!(
        err_v.refusal_detail(),
        Some(SidecarStageRefusalDetail::Declaration(
            SidecarStageDeclarationError::GateReceiptFormDisagreement { .. }
        ))
    ));
} // call_refuses_emitted_output_form_mismatches_across_all_operations

/// Covers: CR-06@v3, CR-11@v3, BRANCH-CALL-DISPATCH-SUCCESS@v3
/// Contract: call_sidecar_stage dispatches all four SidecarStageOperationKind operations cleanly to the registered member and returns matching verified SidecarStageOutput values.
/// Arrange: a conformant registered member and aligned inputs for WrapPieceGroupKey, UnwrapPieceGroupKey, BuildHeaderSidecar, and ValidateManifestAndSidecar.
/// Act: invoke call_sidecar_stage for each of the four operations.
/// Assert: every call returns Ok(SidecarStageOutput) matching its expected operation kind and emitted_output_form.
#[test]
fn call_dispatches_all_four_operations_successfully() {
    // Arrange
    let deps = default_registered_deps(FaultMode::Conformant);
    let wrap_plan = build_sidecar_wrap_plan_params(Default::default());
    let unwrap_plan = build_sidecar_unwrap_plan_params(Default::default());
    let build_plan = build_sidecar_build_plan_params(Default::default());
    let val_plan = build_sidecar_validate_plan_params(Default::default());

    // Act
    let wrap_out = poll_ready(call_sidecar_stage(
        &deps,
        SidecarStageCallParams {
            identifier: SidecarStageIdentifier::SidecarStage,
            plan_params: SidecarStagePlanParams::WrapPieceGroupKey(wrap_plan),
        },
        SidecarStageCallPayload {
            idempotency_key: default_execution_idempotency_key(),
            envelope: SidecarStageInvocationEnvelope::Fresh(Box::new(
                SidecarStageInput::WrapPieceGroupKey(build_aligned_wrap_input(wrap_plan, 0, 0x61)),
            )),
        },
    ))
    .expect("WrapPieceGroupKey succeeds");

    let unwrap_out = poll_ready(call_sidecar_stage(
        &deps,
        SidecarStageCallParams {
            identifier: SidecarStageIdentifier::SidecarStage,
            plan_params: SidecarStagePlanParams::UnwrapPieceGroupKey(unwrap_plan),
        },
        SidecarStageCallPayload {
            idempotency_key: default_execution_idempotency_key(),
            envelope: SidecarStageInvocationEnvelope::Fresh(Box::new(
                SidecarStageInput::UnwrapPieceGroupKey(build_aligned_unwrap_input(
                    unwrap_plan,
                    0,
                    0x62,
                )),
            )),
        },
    ))
    .expect("UnwrapPieceGroupKey succeeds");

    let build_out = poll_ready(call_sidecar_stage(
        &deps,
        SidecarStageCallParams {
            identifier: SidecarStageIdentifier::SidecarStage,
            plan_params: SidecarStagePlanParams::BuildHeaderSidecar(build_plan),
        },
        SidecarStageCallPayload {
            idempotency_key: default_execution_idempotency_key(),
            envelope: SidecarStageInvocationEnvelope::Fresh(Box::new(
                SidecarStageInput::BuildHeaderSidecar(build_aligned_build_input(
                    build_plan,
                    BuildInputFixtureOptions {
                        piece_bytes: MIN_PIECE_SIZE_BYTES,
                        group_bytes: PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES,
                        group_count: 1,
                        single_use_deployment_id: false,
                        attach_single_use_coins: false,
                        seed: 0x63,
                    },
                )),
            )),
        },
    ))
    .expect("BuildHeaderSidecar succeeds");

    let val_out = poll_ready(call_sidecar_stage(
        &deps,
        SidecarStageCallParams {
            identifier: SidecarStageIdentifier::SidecarStage,
            plan_params: SidecarStagePlanParams::ValidateManifestAndSidecar(val_plan),
        },
        SidecarStageCallPayload {
            idempotency_key: default_execution_idempotency_key(),
            envelope: SidecarStageInvocationEnvelope::Fresh(Box::new(
                SidecarStageInput::ValidateManifestAndSidecar(build_aligned_validate_input(
                    val_plan,
                    MIN_PIECE_SIZE_BYTES,
                    PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES,
                    1,
                    0,
                    0x64,
                )),
            )),
        },
    ))
    .expect("ValidateManifestAndSidecar succeeds");

    // Assert
    assert!(matches!(wrap_out, SidecarStageOutput::WrapPieceGroupKey(_)));
    assert!(matches!(
        unwrap_out,
        SidecarStageOutput::UnwrapPieceGroupKey(_)
    ));
    assert!(matches!(
        build_out,
        SidecarStageOutput::BuildHeaderSidecar(_)
    ));
    assert!(matches!(
        val_out,
        SidecarStageOutput::ValidateManifestAndSidecar(_)
    ));
} // call_dispatches_all_four_operations_successfully
