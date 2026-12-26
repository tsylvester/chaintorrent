//! Unit tests proving pre-dispatch fail-closed refusals in [`super::call_sidecar_stage`] with ordered single-use move recovery.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, PieceGroupKeyFormDescriptor,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::piece_geometry::{
    CounterLayout, MIN_PIECE_SIZE_BYTES, PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES,
};

use crate::declaration::{
    KeyCustodyLifecycleMode, SidecarInputSlot, SidecarStageIdentifier,
    SidecarStageMemberDeclaration, SidecarStageMemberDeclarationConstructorParamsOverrides,
    SidecarStageOperationKind, SidecarStagePlanParams, SidecarWrapPlanParamsOverrides,
    build_sidecar_stage_member_declaration_constructor_params, build_sidecar_unwrap_plan_params,
    build_sidecar_validate_plan_params, build_sidecar_wrap_plan_params,
};
use crate::error::{
    SidecarStageDisposition, SidecarStageRefusalDetail, SidecarUnconsumedItemDescriptor,
};
use crate::port::SidecarStageInput;

use super::call_sidecar_stage;
use super::interface::{
    SidecarStageCallDeps, SidecarStageCallParams, SidecarStageCallPayload,
    SidecarStageInvocationEnvelope,
};
use super::mock::{SidecarStageCallDepsOverrides, build_sidecar_stage_call_deps};
use super::mock_fixtures::{build_capsule_for_form, default_execution_idempotency_key};
use super::mock_fixtures_ops::build_aligned_wrap_input;
use super::mock_fixtures_validate::build_aligned_validate_input;
use super::test_harness::{
    FaultMode, default_registered_deps, poll_ready, registered_deps_with_decl,
};

/// Covers: CR-06@v3, CR-11@v3, BRANCH-CALL-UNSELECTED-OR-MISMATCHED-MEMBER@v3
/// Contract: call_sidecar_stage refuses unregistered SidecarStageIdentifier fail-closed with ValueRefusal + UnselectedIdentifier and returns all unconsumed single-use inputs by move without invoking any port.
/// Arrange: empty SidecarStageCallDeps and a single-use WrapPieceGroupKey payload carrying both encapsulated_key and piece_group_key as SingleUseMoveOnly.
/// Act: invoke call_sidecar_stage and recover keys via into_recovered_keys().
/// Assert: returns Err with ValueRefusal, UnselectedIdentifier { SidecarStage }, matching ordered descriptors, and both single-use keys recovered intact.
#[test]
fn call_refuses_unselected_member_and_recovers_single_use_keys() {
    // Arrange
    let deps: SidecarStageCallDeps =
        build_sidecar_stage_call_deps(SidecarStageCallDepsOverrides { members: None });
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
            SidecarStageInput::WrapPieceGroupKey(build_aligned_wrap_input(su_plan, 0, 0x41)),
        )),
    };

    // Act
    let err = poll_ready(call_sidecar_stage(&deps, params, payload))
        .expect_err("unregistered member must be refused");

    // Assert
    assert_eq!(err.disposition(), SidecarStageDisposition::ValueRefusal);
    assert_eq!(
        err.operation(),
        Some(SidecarStageOperationKind::WrapPieceGroupKey)
    );
    assert_eq!(
        err.member_identifier(),
        Some(SidecarStageIdentifier::SidecarStage)
    );
    assert_eq!(
        err.refusal_detail(),
        Some(&SidecarStageRefusalDetail::UnselectedIdentifier {
            identifier: SidecarStageIdentifier::SidecarStage,
        })
    );
    assert_eq!(
        err.unconsumed_single_use_descriptors(),
        vec![
            SidecarUnconsumedItemDescriptor::EncapsulatedKey(
                protocol_products::capsule_and_key_forms::EncapsulatedKeyFormDescriptor::C12MpCat5Asset
            ),
            SidecarUnconsumedItemDescriptor::PieceGroupKey(
                PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour
            ),
        ]
    );
    let recovered = err.into_recovered_keys();
    assert_eq!(recovered.encapsulated_keys.len(), 1);
    assert_eq!(recovered.piece_group_keys.len(), 1);
} // call_refuses_unselected_member_and_recovers_single_use_keys

/// Covers: CR-06@v3, CR-11@v3, BRANCH-CALL-IDEMPOTENCY-SCOPE-OR-RESUME-REFUSAL@v3
/// Contract: call_sidecar_stage refuses SagaRun idempotency keys and ResumeByKey envelopes fail-closed with ValueRefusal + KeyPayloadMismatch while preserving any unconsumed single-use wrappers by move.
/// Arrange: registered conformant member, a Fresh single-use WrapPieceGroupKey payload carrying a SagaRun key, and a ResumeByKey payload carrying an execution key.
/// Act: invoke call_sidecar_stage for both payloads.
/// Assert: both return Err with ValueRefusal and KeyPayloadMismatch, and the SagaRun refusal returns both single-use keys by move while ResumeByKey returns empty recovery.
#[test]
fn call_refuses_saga_run_key_and_resume_by_key_fail_closed() {
    // Arrange
    let deps = default_registered_deps(FaultMode::Conformant);
    let su_plan = build_sidecar_wrap_plan_params(SidecarWrapPlanParamsOverrides {
        encapsulated_key_custody: Some(KeyCustodyLifecycleMode::SingleUseMoveOnly),
        piece_group_key_custody: Some(KeyCustodyLifecycleMode::SingleUseMoveOnly),
        ..Default::default()
    });
    let params = SidecarStageCallParams {
        identifier: SidecarStageIdentifier::SidecarStage,
        plan_params: SidecarStagePlanParams::WrapPieceGroupKey(su_plan),
    };
    let saga_payload = SidecarStageCallPayload {
        idempotency_key: build_stage_idempotency_key(
            StageIdempotencyKeyConstructorParamsOverrides {
                scope_kind: Some(IdempotencyScopeKind::SagaRun),
                ..Default::default()
            },
        ),
        envelope: SidecarStageInvocationEnvelope::Fresh(Box::new(
            SidecarStageInput::WrapPieceGroupKey(build_aligned_wrap_input(su_plan, 0, 0x42)),
        )),
    };
    let resume_payload = SidecarStageCallPayload {
        idempotency_key: default_execution_idempotency_key(),
        envelope: SidecarStageInvocationEnvelope::ResumeByKey,
    };

    // Act
    let saga_err = poll_ready(call_sidecar_stage(&deps, params, saga_payload))
        .expect_err("SagaRun key must be refused");
    let resume_err = poll_ready(call_sidecar_stage(&deps, params, resume_payload))
        .expect_err("ResumeByKey must be refused");

    // Assert
    assert_eq!(
        saga_err.disposition(),
        SidecarStageDisposition::ValueRefusal
    );
    assert_eq!(
        saga_err.refusal_detail(),
        Some(&SidecarStageRefusalDetail::KeyPayloadMismatch)
    );
    let recovered = saga_err.into_recovered_keys();
    assert_eq!(recovered.encapsulated_keys.len(), 1);
    assert_eq!(recovered.piece_group_keys.len(), 1);

    assert_eq!(
        resume_err.disposition(),
        SidecarStageDisposition::ValueRefusal
    );
    assert_eq!(
        resume_err.refusal_detail(),
        Some(&SidecarStageRefusalDetail::KeyPayloadMismatch)
    );
    assert!(resume_err.into_recovered_keys().is_empty());
} // call_refuses_saga_run_key_and_resume_by_key_fail_closed

/// Covers: CR-06@v3, CR-11@v3, BRANCH-CALL-OPERATION-OR-SLOT-FORM-REFUSAL@v3
/// Contract: call_sidecar_stage refuses operation-kind mismatches (attributing PlanParameters) and validate_slot_forms failures (attributing the offending slot) before touching the port while returning unconsumed single-use inputs by move.
/// Arrange: registered member, a payload pairing UnwrapPieceGroupKey plan_params with a single-use WrapPieceGroupKey input, and a ValidateManifestAndSidecar input with empty sidecar_locators.
/// Act: invoke call_sidecar_stage on both inputs.
/// Assert: operation mismatch returns ReceiptFormRefusal { PlanParameters } with single-use keys recovered, and empty locators returns ReceiptFormRefusal { SidecarLocator }.
#[test]
fn call_refuses_operation_mismatch_and_invalid_slot_forms_ahead_of_dispatch() {
    // Arrange
    let deps = default_registered_deps(FaultMode::Conformant);
    let su_wrap_plan = build_sidecar_wrap_plan_params(SidecarWrapPlanParamsOverrides {
        encapsulated_key_custody: Some(KeyCustodyLifecycleMode::SingleUseMoveOnly),
        piece_group_key_custody: Some(KeyCustodyLifecycleMode::SingleUseMoveOnly),
        ..Default::default()
    });
    let op_mismatch_params = SidecarStageCallParams {
        identifier: SidecarStageIdentifier::SidecarStage,
        plan_params: SidecarStagePlanParams::UnwrapPieceGroupKey(build_sidecar_unwrap_plan_params(
            Default::default(),
        )),
    };
    let op_mismatch_payload = SidecarStageCallPayload {
        idempotency_key: default_execution_idempotency_key(),
        envelope: SidecarStageInvocationEnvelope::Fresh(Box::new(
            SidecarStageInput::WrapPieceGroupKey(build_aligned_wrap_input(su_wrap_plan, 0, 0x43)),
        )),
    };

    let val_plan = build_sidecar_validate_plan_params(Default::default());
    let mut bad_val_input = build_aligned_validate_input(
        val_plan,
        MIN_PIECE_SIZE_BYTES,
        PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES,
        1,
        0,
        0x44,
    );
    bad_val_input.sidecar_locators.clear();
    let slot_params = SidecarStageCallParams {
        identifier: SidecarStageIdentifier::SidecarStage,
        plan_params: SidecarStagePlanParams::ValidateManifestAndSidecar(val_plan),
    };
    let slot_payload = SidecarStageCallPayload {
        idempotency_key: default_execution_idempotency_key(),
        envelope: SidecarStageInvocationEnvelope::Fresh(Box::new(
            SidecarStageInput::ValidateManifestAndSidecar(bad_val_input),
        )),
    };

    // Act
    let op_err = poll_ready(call_sidecar_stage(
        &deps,
        op_mismatch_params,
        op_mismatch_payload,
    ))
    .expect_err("operation mismatch must be refused");
    let slot_err = poll_ready(call_sidecar_stage(&deps, slot_params, slot_payload))
        .expect_err("empty sidecar_locators must be refused");

    // Assert
    assert_eq!(op_err.disposition(), SidecarStageDisposition::ValueRefusal);
    assert_eq!(
        op_err.refusal_detail(),
        Some(&SidecarStageRefusalDetail::ReceiptFormRefusal {
            expected_slot: SidecarInputSlot::PlanParameters,
        })
    );
    assert_eq!(op_err.into_recovered_keys().total_count(), 2);

    assert_eq!(
        slot_err.disposition(),
        SidecarStageDisposition::ValueRefusal
    );
    assert_eq!(
        slot_err.refusal_detail(),
        Some(&SidecarStageRefusalDetail::ReceiptFormRefusal {
            expected_slot: SidecarInputSlot::SidecarLocator,
        })
    );
} // call_refuses_operation_mismatch_and_invalid_slot_forms_ahead_of_dispatch

/// Covers: CR-06@v3, CR-11@v3, BRANCH-CALL-PRE-DISPATCH-ACCEPTANCE-REFUSAL@v3
/// Contract: call_sidecar_stage maps accept_sidecar_stage_forms refusals onto their owning SidecarInputSlot (right_slot on InputSlotDescriptorDisagreement) via ReceiptFormRefusal and preserves unconsumed single-use wrappers without calling the port.
/// Arrange: (1) a single-use WrapPieceGroupKey input whose CapsuleFormDescriptor disagrees with EncapsulatedKey (yielding InputSlotDescriptorDisagreement { Capsule, EncapsulatedKey }), and (2) a member declaration omitting CounterLayout::NinetySixIvThirtyTwo paired with a valid NinetySixIvThirtyTwo WrapPieceGroupKey call.
/// Act: invoke call_sidecar_stage on both cases.
/// Assert: capsule-vs-encapsulated-key disagreement attributes right_slot (SidecarInputSlot::EncapsulatedKey) and recovers both single-use keys, and omitted CounterLayout attributes SidecarInputSlot::PieceGroupKey and recovers both single-use keys.
#[test]
fn call_maps_pre_dispatch_acceptance_refusals_to_owning_input_slot() {
    // Arrange
    let deps = default_registered_deps(FaultMode::Conformant);
    let su_plan = build_sidecar_wrap_plan_params(SidecarWrapPlanParamsOverrides {
        encapsulated_key_custody: Some(KeyCustodyLifecycleMode::SingleUseMoveOnly),
        piece_group_key_custody: Some(KeyCustodyLifecycleMode::SingleUseMoveOnly),
        ..Default::default()
    });
    let mut wrong_cap_input = build_aligned_wrap_input(su_plan, 0, 0x45);
    wrong_cap_input.capsule = build_capsule_for_form(
        CredentialForm::C12MpCat3Asset,
        wrong_cap_input.parameter_set_digest.clone(),
        0x45,
    );
    assert_eq!(
        wrong_cap_input.capsule.form_descriptor(),
        CapsuleFormDescriptor::C12MpCat3Asset
    );
    let cap_params = SidecarStageCallParams {
        identifier: SidecarStageIdentifier::SidecarStage,
        plan_params: SidecarStagePlanParams::WrapPieceGroupKey(su_plan),
    };
    let cap_payload = SidecarStageCallPayload {
        idempotency_key: default_execution_idempotency_key(),
        envelope: SidecarStageInvocationEnvelope::Fresh(Box::new(
            SidecarStageInput::WrapPieceGroupKey(wrong_cap_input),
        )),
    };

    let narrow_decl = SidecarStageMemberDeclaration::try_new(
        build_sidecar_stage_member_declaration_constructor_params(
            SidecarStageMemberDeclarationConstructorParamsOverrides {
                accepted_counter_layouts: Some(BTreeSet::from([
                    CounterLayout::SixtyFourIvSixtyFour,
                ])),
                ..Default::default()
            },
        ),
    )
    .expect("narrow member declaration constructs");
    let narrow_deps = registered_deps_with_decl(narrow_decl, FaultMode::Conformant);
    let layout96_plan = build_sidecar_wrap_plan_params(SidecarWrapPlanParamsOverrides {
        counter_layout: Some(CounterLayout::NinetySixIvThirtyTwo),
        encapsulated_key_custody: Some(KeyCustodyLifecycleMode::SingleUseMoveOnly),
        piece_group_key_custody: Some(KeyCustodyLifecycleMode::SingleUseMoveOnly),
        ..Default::default()
    });
    let layout96_params = SidecarStageCallParams {
        identifier: SidecarStageIdentifier::SidecarStage,
        plan_params: SidecarStagePlanParams::WrapPieceGroupKey(layout96_plan),
    };
    let layout96_payload = SidecarStageCallPayload {
        idempotency_key: default_execution_idempotency_key(),
        envelope: SidecarStageInvocationEnvelope::Fresh(Box::new(
            SidecarStageInput::WrapPieceGroupKey(build_aligned_wrap_input(layout96_plan, 0, 0x46)),
        )),
    };

    // Act
    let cap_err = poll_ready(call_sidecar_stage(&deps, cap_params, cap_payload))
        .expect_err("capsule form mismatch must be refused pre-dispatch");
    let layout_err = poll_ready(call_sidecar_stage(
        &narrow_deps,
        layout96_params,
        layout96_payload,
    ))
    .expect_err("unaccepted CounterLayout must be refused pre-dispatch");

    // Assert
    assert_eq!(cap_err.disposition(), SidecarStageDisposition::ValueRefusal);
    assert_eq!(
        cap_err.refusal_detail(),
        Some(&SidecarStageRefusalDetail::ReceiptFormRefusal {
            expected_slot: SidecarInputSlot::EncapsulatedKey,
        })
    );
    assert_eq!(cap_err.into_recovered_keys().total_count(), 2);

    assert_eq!(
        layout_err.disposition(),
        SidecarStageDisposition::ValueRefusal
    );
    assert_eq!(
        layout_err.refusal_detail(),
        Some(&SidecarStageRefusalDetail::ReceiptFormRefusal {
            expected_slot: SidecarInputSlot::PieceGroupKey,
        })
    );
    assert_eq!(layout_err.into_recovered_keys().total_count(), 2);
} // call_maps_pre_dispatch_acceptance_refusals_to_owning_input_slot
