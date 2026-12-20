//! Thread-isolated `tracing` `"sidecar_stage_port.call"` refusal and member-error `WARN` outcome-event unit tests for [`super::call_sidecar_stage`].

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKeyConstructorParamsOverrides, build_execution_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::capsule_and_key_forms::{
    AES_256_PIECE_GROUP_KEY_BYTES, CapsuleAndKeyFormsError, CapsuleFormDescriptor,
    CapsuleProductConstructorParamsOverrides, EncapsulatedKeyFormDescriptor,
    PieceGroupKeyViewOverrides, SingleUseEncapsulatedKeyProductConstructorParamsOverrides,
    SingleUsePieceGroupKeyProductConstructorParamsOverrides, WrappedPieceGroupKeyFormDescriptor,
    build_capsule_product, build_piece_group_key_view, build_single_use_encapsulated_key_product,
    build_single_use_piece_group_key_product,
};
use tracing::Level;

use crate::declaration::{
    KeyCustodyLifecycleMode, SidecarEncapsulatedKeyInput, SidecarInputSlot,
    SidecarPieceGroupKeyInput, SidecarStageIdentifier, SidecarStageOperationKind,
    SidecarStagePlanParams, SidecarUnconsumedSingleUseItem, SidecarWrapPlanParamsOverrides,
    build_sidecar_unwrap_plan_params, build_sidecar_wrap_plan_params,
};
use crate::error::{
    PreEffectMemberSourceErrorParamsOverrides, PreEffectRefusalErrorParamsOverrides,
    PreEffectSidecarRefusalDetail, RefusalWithoutRecoveryErrorParamsOverrides,
    SidecarRecoveredSingleUseInputs, SidecarRecoveredSingleUseInputsOverrides,
    SidecarStageDisposition, SidecarStageError, SidecarStageRefusalDetail,
    SyntheticSidecarMemberError, build_pre_effect_member_source_error_params,
    build_pre_effect_refusal_error_params, build_refusal_without_recovery_error_params,
    build_sidecar_recovered_single_use_inputs, build_synthetic_sidecar_member_error,
};
use crate::port::{
    SidecarStageInput, WrapPieceGroupKeyInputOverrides, build_wrap_piece_group_key_input,
};

use super::call_sidecar_stage;
use super::interface::{
    SidecarStageCallDeps, SidecarStageCallParams, SidecarStageCallPayload,
    SidecarStageInvocationEnvelope,
};
use super::mock::{
    SidecarStageCallDepsOverrides, SidecarStageCallParamsOverrides,
    SidecarStageCallPayloadOverrides, build_sidecar_stage_call_deps,
    build_sidecar_stage_call_params, build_sidecar_stage_call_payload,
    build_sidecar_stage_registered_member,
};
use super::test_harness::{FaultMode, ReferenceSidecarStagePort};
use super::test_telemetry_harness::{
    CallTelemetrySubscriber, SENTINEL_SECRET_KEY_BYTES, TELEMETRY_TEST_CORRELATION_ID,
    TELEMETRY_TEST_ISSUED_AT_MILLIS, TELEMETRY_TEST_STAGE_DIGEST,
    assert_common_span_and_event_identity,
};

/// Covers: CR-06, CR-11, BRANCH-CALL-UNSELECTED-OR-MISMATCHED-MEMBER, BRANCH-CALL-IDEMPOTENCY-SCOPE-OR-RESUME-REFUSAL, BRANCH-CALL-OPERATION-OR-SLOT-FORM-REFUSAL, BRANCH-CALL-PRE-DISPATCH-ACCEPTANCE-REFUSAL, BRANCH-CALL-PORT-MEMBER-ERROR-PROPAGATED, BRANCH-CALL-EMITTED-OUTPUT-FORM-MISMATCH
/// Contract: call_sidecar_stage executes every refusal and error path inside "sidecar_stage_port.call" and emits one secret-free WARN outcome event carrying duration_micros, disposition, and refusal_detail (omitting opaque member-source payloads) while returning intact outer errors, opaque member sources, and unconsumed single-use wrappers.
/// Arrange: six-row failure table covering unselected member with sentinel single-use key, ResumeByKey, operation mismatch, pre-dispatch acceptance slot mismatch, propagated opaque member error with sentinel single-use key, and emitted output-form mismatch.
/// Act: invoke call_sidecar_stage per failure row under CallTelemetrySubscriber, assert telemetry fields, assert whole SidecarStageError equality, downcast any opaque member source, and extract recovered single-use wrappers.
/// Assert: each row emits one child WARN event inside "sidecar_stage_port.call" carrying run_key, stage_id, member_id, duration_micros, exact disposition, cause_kind, refusal_detail (None on MemberSource), validation_phase, has_unconsumed_single_use, and unconsumed_single_use_count with zero Debug fields and zero leaked sentinel secret bytes, and resolves to the exact expected SidecarStageError, SyntheticSidecarMemberError downcast, and whole constant-time SidecarRecoveredSingleUseInputs.
#[test]
fn call_emits_span_and_secret_free_refusal_and_member_error_events() {
    struct ErrTelemetryCase<'a> {
        name: &'static str,
        branch: &'static str,
        deps: &'a SidecarStageCallDeps,
        params: SidecarStageCallParams,
        payload: SidecarStageCallPayload,
        expected_op_name: &'static str,
        expected_envelope_op_name: Option<&'static str>,
        expected_disposition: &'static str,
        expected_cause_kind: &'static str,
        expected_refusal_detail: Option<&'static str>,
        expected_validation_phase: Option<&'static str>,
        expected_has_unconsumed: bool,
        expected_unconsumed_count: u64,
        expected_error: SidecarStageError,
        expected_member_source: Option<SyntheticSidecarMemberError>,
        expected_recovered: SidecarRecoveredSingleUseInputs,
    }

    // Arrange
    let empty_deps = build_sidecar_stage_call_deps(SidecarStageCallDepsOverrides::default());
    let conformant_deps = build_sidecar_stage_call_deps(SidecarStageCallDepsOverrides {
        members: Some(BTreeMap::from([(
            SidecarStageIdentifier::SidecarStage,
            build_sidecar_stage_registered_member(
                ReferenceSidecarStagePort::shared(FaultMode::Conformant),
                Default::default(),
            ),
        )])),
    });
    let member_err_deps = build_sidecar_stage_call_deps(SidecarStageCallDepsOverrides {
        members: Some(BTreeMap::from([(
            SidecarStageIdentifier::SidecarStage,
            build_sidecar_stage_registered_member(
                ReferenceSidecarStagePort::shared(FaultMode::PropagateOpaqueMemberError),
                Default::default(),
            ),
        )])),
    });
    let wrong_out_deps = build_sidecar_stage_call_deps(SidecarStageCallDepsOverrides {
        members: Some(BTreeMap::from([(
            SidecarStageIdentifier::SidecarStage,
            build_sidecar_stage_registered_member(
                ReferenceSidecarStagePort::shared(FaultMode::EmitWrongWrapWrappedKeyForm),
                Default::default(),
            ),
        )])),
    });
    let telemetry_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            correlation_id: Some(TELEMETRY_TEST_CORRELATION_ID),
            stage_identity_digest: Some(TELEMETRY_TEST_STAGE_DIGEST),
            issued_at_unix_millis: Some(TELEMETRY_TEST_ISSUED_AT_MILLIS),
            ..Default::default()
        },
    )
    .into_stage_idempotency_key();
    let su_wrap_plan = build_sidecar_wrap_plan_params(SidecarWrapPlanParamsOverrides {
        encapsulated_key_custody: Some(KeyCustodyLifecycleMode::SingleUseMoveOnly),
        piece_group_key_custody: Some(KeyCustodyLifecycleMode::SingleUseMoveOnly),
        ..Default::default()
    });
    let wrap_params = build_sidecar_stage_call_params(SidecarStageCallParamsOverrides {
        plan_params: Some(SidecarStagePlanParams::WrapPieceGroupKey(su_wrap_plan)),
        ..Default::default()
    });
    let cat5_encap_overrides = SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
        form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
        ..Default::default()
    };
    let sentinel_pgk_overrides = SingleUsePieceGroupKeyProductConstructorParamsOverrides {
        view: Some(build_piece_group_key_view(PieceGroupKeyViewOverrides {
            key_material: Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::PieceGroupKey {
                        declared_byte_length: AES_256_PIECE_GROUP_KEY_BYTES,
                    }),
                    secret_bytes: Some(SENTINEL_SECRET_KEY_BYTES.to_vec()),
                },
            )),
            ..Default::default()
        })),
        ..Default::default()
    };

    let cases = [
        ErrTelemetryCase {
            name: "unselected_member_refusal",
            branch: "BRANCH-CALL-UNSELECTED-OR-MISMATCHED-MEMBER",
            deps: &empty_deps,
            params: wrap_params,
            payload: build_sidecar_stage_call_payload(SidecarStageCallPayloadOverrides {
                idempotency_key: Some(telemetry_key),
                envelope: Some(SidecarStageInvocationEnvelope::Fresh(Box::new(
                    SidecarStageInput::WrapPieceGroupKey(build_wrap_piece_group_key_input(
                        WrapPieceGroupKeyInputOverrides {
                            encapsulated_key: Some(SidecarEncapsulatedKeyInput::SingleUseMoveOnly(
                                build_single_use_encapsulated_key_product(
                                    cat5_encap_overrides.clone(),
                                ),
                            )),
                            piece_group_key: Some(SidecarPieceGroupKeyInput::SingleUseMoveOnly(
                                build_single_use_piece_group_key_product(
                                    sentinel_pgk_overrides.clone(),
                                ),
                            )),
                            ..Default::default()
                        },
                    )),
                ))),
            }),
            expected_op_name: "wrap_piece_group_key",
            expected_envelope_op_name: Some("wrap_piece_group_key"),
            expected_disposition: "value_refusal",
            expected_cause_kind: "refusal_detail",
            expected_refusal_detail: Some("unselected_identifier(identifier=sidecar_stage)"),
            expected_validation_phase: None,
            expected_has_unconsumed: true,
            expected_unconsumed_count: 2,
            expected_error: SidecarStageError::from_pre_effect_refusal(
                build_pre_effect_refusal_error_params(PreEffectRefusalErrorParamsOverrides {
                    operation: Some(Some(SidecarStageOperationKind::WrapPieceGroupKey)),
                    detail: Some(PreEffectSidecarRefusalDetail::UnselectedIdentifier {
                        identifier: SidecarStageIdentifier::SidecarStage,
                    }),
                    unconsumed_single_use_inputs: Some(vec![
                        SidecarUnconsumedSingleUseItem::EncapsulatedKey(
                            build_single_use_encapsulated_key_product(cat5_encap_overrides.clone()),
                        ),
                        SidecarUnconsumedSingleUseItem::PieceGroupKey(
                            build_single_use_piece_group_key_product(
                                sentinel_pgk_overrides.clone(),
                            ),
                        ),
                    ]),
                    ..Default::default()
                }),
            ),
            expected_member_source: None,
            expected_recovered: build_sidecar_recovered_single_use_inputs(
                SidecarRecoveredSingleUseInputsOverrides {
                    encapsulated_keys: Some(vec![build_single_use_encapsulated_key_product(
                        cat5_encap_overrides.clone(),
                    )]),
                    piece_group_keys: Some(vec![build_single_use_piece_group_key_product(
                        sentinel_pgk_overrides.clone(),
                    )]),
                    ..Default::default()
                },
            ),
        },
        ErrTelemetryCase {
            name: "resume_by_key_refusal",
            branch: "BRANCH-CALL-IDEMPOTENCY-SCOPE-OR-RESUME-REFUSAL",
            deps: &conformant_deps,
            params: wrap_params,
            payload: build_sidecar_stage_call_payload(SidecarStageCallPayloadOverrides {
                idempotency_key: Some(telemetry_key),
                envelope: Some(SidecarStageInvocationEnvelope::ResumeByKey),
            }),
            expected_op_name: "wrap_piece_group_key",
            expected_envelope_op_name: None,
            expected_disposition: "value_refusal",
            expected_cause_kind: "refusal_detail",
            expected_refusal_detail: Some("key_payload_mismatch"),
            expected_validation_phase: None,
            expected_has_unconsumed: false,
            expected_unconsumed_count: 0,
            expected_error: SidecarStageError::from_pre_effect_refusal(
                build_pre_effect_refusal_error_params(PreEffectRefusalErrorParamsOverrides {
                    operation: Some(Some(SidecarStageOperationKind::WrapPieceGroupKey)),
                    detail: Some(PreEffectSidecarRefusalDetail::KeyPayloadMismatch),
                    ..Default::default()
                }),
            ),
            expected_member_source: None,
            expected_recovered: build_sidecar_recovered_single_use_inputs(Default::default()),
        },
        ErrTelemetryCase {
            name: "operation_mismatch_refusal",
            branch: "BRANCH-CALL-OPERATION-OR-SLOT-FORM-REFUSAL",
            deps: &conformant_deps,
            params: build_sidecar_stage_call_params(SidecarStageCallParamsOverrides {
                plan_params: Some(SidecarStagePlanParams::UnwrapPieceGroupKey(
                    build_sidecar_unwrap_plan_params(Default::default()),
                )),
                ..Default::default()
            }),
            payload: build_sidecar_stage_call_payload(SidecarStageCallPayloadOverrides {
                idempotency_key: Some(telemetry_key),
                envelope: Some(SidecarStageInvocationEnvelope::Fresh(Box::new(
                    SidecarStageInput::WrapPieceGroupKey(build_wrap_piece_group_key_input(
                        WrapPieceGroupKeyInputOverrides {
                            encapsulated_key: Some(SidecarEncapsulatedKeyInput::SingleUseMoveOnly(
                                build_single_use_encapsulated_key_product(
                                    cat5_encap_overrides.clone(),
                                ),
                            )),
                            piece_group_key: Some(SidecarPieceGroupKeyInput::SingleUseMoveOnly(
                                build_single_use_piece_group_key_product(Default::default()),
                            )),
                            ..Default::default()
                        },
                    )),
                ))),
            }),
            expected_op_name: "unwrap_piece_group_key",
            expected_envelope_op_name: Some("wrap_piece_group_key"),
            expected_disposition: "value_refusal",
            expected_cause_kind: "refusal_detail",
            expected_refusal_detail: Some("receipt_form_refusal(expected_slot=plan_parameters)"),
            expected_validation_phase: None,
            expected_has_unconsumed: true,
            expected_unconsumed_count: 2,
            expected_error: SidecarStageError::from_pre_effect_refusal(
                build_pre_effect_refusal_error_params(PreEffectRefusalErrorParamsOverrides {
                    operation: Some(Some(SidecarStageOperationKind::WrapPieceGroupKey)),
                    detail: Some(PreEffectSidecarRefusalDetail::ReceiptFormRefusal {
                        expected_slot: SidecarInputSlot::PlanParameters,
                    }),
                    unconsumed_single_use_inputs: Some(vec![
                        SidecarUnconsumedSingleUseItem::EncapsulatedKey(
                            build_single_use_encapsulated_key_product(cat5_encap_overrides.clone()),
                        ),
                        SidecarUnconsumedSingleUseItem::PieceGroupKey(
                            build_single_use_piece_group_key_product(Default::default()),
                        ),
                    ]),
                    ..Default::default()
                }),
            ),
            expected_member_source: None,
            expected_recovered: build_sidecar_recovered_single_use_inputs(
                SidecarRecoveredSingleUseInputsOverrides {
                    encapsulated_keys: Some(vec![build_single_use_encapsulated_key_product(
                        cat5_encap_overrides.clone(),
                    )]),
                    piece_group_keys: Some(vec![build_single_use_piece_group_key_product(
                        Default::default(),
                    )]),
                    ..Default::default()
                },
            ),
        },
        ErrTelemetryCase {
            name: "pre_dispatch_acceptance_refusal",
            branch: "BRANCH-CALL-PRE-DISPATCH-ACCEPTANCE-REFUSAL",
            deps: &conformant_deps,
            params: wrap_params,
            payload: build_sidecar_stage_call_payload(SidecarStageCallPayloadOverrides {
                idempotency_key: Some(telemetry_key),
                envelope: Some(SidecarStageInvocationEnvelope::Fresh(Box::new(
                    SidecarStageInput::WrapPieceGroupKey(build_wrap_piece_group_key_input(
                        WrapPieceGroupKeyInputOverrides {
                            encapsulated_key: Some(SidecarEncapsulatedKeyInput::SingleUseMoveOnly(
                                build_single_use_encapsulated_key_product(
                                    cat5_encap_overrides.clone(),
                                ),
                            )),
                            piece_group_key: Some(SidecarPieceGroupKeyInput::SingleUseMoveOnly(
                                build_single_use_piece_group_key_product(Default::default()),
                            )),
                            capsule: Some(build_capsule_product(
                                CapsuleProductConstructorParamsOverrides {
                                    form_descriptor: Some(CapsuleFormDescriptor::C12MpCat3Asset),
                                    ..Default::default()
                                },
                            )),
                            ..Default::default()
                        },
                    )),
                ))),
            }),
            expected_op_name: "wrap_piece_group_key",
            expected_envelope_op_name: Some("wrap_piece_group_key"),
            expected_disposition: "value_refusal",
            expected_cause_kind: "refusal_detail",
            expected_refusal_detail: Some("receipt_form_refusal(expected_slot=encapsulated_key)"),
            expected_validation_phase: None,
            expected_has_unconsumed: true,
            expected_unconsumed_count: 2,
            expected_error: SidecarStageError::from_pre_effect_refusal(
                build_pre_effect_refusal_error_params(PreEffectRefusalErrorParamsOverrides {
                    operation: Some(Some(SidecarStageOperationKind::WrapPieceGroupKey)),
                    detail: Some(PreEffectSidecarRefusalDetail::ReceiptFormRefusal {
                        expected_slot: SidecarInputSlot::EncapsulatedKey,
                    }),
                    unconsumed_single_use_inputs: Some(vec![
                        SidecarUnconsumedSingleUseItem::EncapsulatedKey(
                            build_single_use_encapsulated_key_product(cat5_encap_overrides.clone()),
                        ),
                        SidecarUnconsumedSingleUseItem::PieceGroupKey(
                            build_single_use_piece_group_key_product(Default::default()),
                        ),
                    ]),
                    ..Default::default()
                }),
            ),
            expected_member_source: None,
            expected_recovered: build_sidecar_recovered_single_use_inputs(
                SidecarRecoveredSingleUseInputsOverrides {
                    encapsulated_keys: Some(vec![build_single_use_encapsulated_key_product(
                        cat5_encap_overrides.clone(),
                    )]),
                    piece_group_keys: Some(vec![build_single_use_piece_group_key_product(
                        Default::default(),
                    )]),
                    ..Default::default()
                },
            ),
        },
        ErrTelemetryCase {
            name: "propagated_opaque_member_error",
            branch: "BRANCH-CALL-PORT-MEMBER-ERROR-PROPAGATED",
            deps: &member_err_deps,
            params: wrap_params,
            payload: build_sidecar_stage_call_payload(SidecarStageCallPayloadOverrides {
                idempotency_key: Some(telemetry_key),
                envelope: Some(SidecarStageInvocationEnvelope::Fresh(Box::new(
                    SidecarStageInput::WrapPieceGroupKey(build_wrap_piece_group_key_input(
                        WrapPieceGroupKeyInputOverrides {
                            encapsulated_key: Some(SidecarEncapsulatedKeyInput::SingleUseMoveOnly(
                                build_single_use_encapsulated_key_product(
                                    cat5_encap_overrides.clone(),
                                ),
                            )),
                            piece_group_key: Some(SidecarPieceGroupKeyInput::SingleUseMoveOnly(
                                build_single_use_piece_group_key_product(
                                    sentinel_pgk_overrides.clone(),
                                ),
                            )),
                            ..Default::default()
                        },
                    )),
                ))),
            }),
            expected_op_name: "wrap_piece_group_key",
            expected_envelope_op_name: Some("wrap_piece_group_key"),
            expected_disposition: "pre_effect_failure",
            expected_cause_kind: "member_source",
            expected_refusal_detail: None,
            expected_validation_phase: None,
            expected_has_unconsumed: true,
            expected_unconsumed_count: 2,
            expected_error: SidecarStageError::from_pre_effect_member_source(
                build_pre_effect_member_source_error_params(
                    PreEffectMemberSourceErrorParamsOverrides {
                        unconsumed_single_use_inputs: Some(vec![
                            SidecarUnconsumedSingleUseItem::EncapsulatedKey(
                                build_single_use_encapsulated_key_product(
                                    cat5_encap_overrides.clone(),
                                ),
                            ),
                            SidecarUnconsumedSingleUseItem::PieceGroupKey(
                                build_single_use_piece_group_key_product(
                                    sentinel_pgk_overrides.clone(),
                                ),
                            ),
                        ]),
                        ..Default::default()
                    },
                ),
            ),
            expected_member_source: Some(build_synthetic_sidecar_member_error(Default::default())),
            expected_recovered: build_sidecar_recovered_single_use_inputs(
                SidecarRecoveredSingleUseInputsOverrides {
                    encapsulated_keys: Some(vec![build_single_use_encapsulated_key_product(
                        cat5_encap_overrides,
                    )]),
                    piece_group_keys: Some(vec![build_single_use_piece_group_key_product(
                        sentinel_pgk_overrides,
                    )]),
                    ..Default::default()
                },
            ),
        },
        ErrTelemetryCase {
            name: "emitted_output_form_mismatch",
            branch: "BRANCH-CALL-EMITTED-OUTPUT-FORM-MISMATCH",
            deps: &wrong_out_deps,
            params: build_sidecar_stage_call_params(Default::default()),
            payload: build_sidecar_stage_call_payload(SidecarStageCallPayloadOverrides {
                idempotency_key: Some(telemetry_key),
                ..Default::default()
            }),
            expected_op_name: "wrap_piece_group_key",
            expected_envelope_op_name: Some("wrap_piece_group_key"),
            expected_disposition: "pre_effect_failure",
            expected_cause_kind: "refusal_detail",
            expected_refusal_detail: Some(
                "capsule_and_key_forms_refusal(wrapped piece-group key form mismatch (expected wrapped_piece_group_key_kmac256_aes256_ctr_64_iv_64_block, actual wrapped_piece_group_key_kmac256_aes256_ctr_96_iv_32_block))",
            ),
            expected_validation_phase: Some("entry_and_capsule_well_formedness"),
            expected_has_unconsumed: false,
            expected_unconsumed_count: 0,
            expected_error: SidecarStageError::from_refusal_without_recovery(
                build_refusal_without_recovery_error_params(
                    RefusalWithoutRecoveryErrorParamsOverrides {
                        disposition: Some(SidecarStageDisposition::PreEffectFailure),
                        operation: Some(Some(SidecarStageOperationKind::WrapPieceGroupKey)),
                        detail: Some(SidecarStageRefusalDetail::CapsuleAndKeyForms(
                            CapsuleAndKeyFormsError::WrappedPieceGroupKeyFormMismatch {
                                expected_form:
                                    WrappedPieceGroupKeyFormDescriptor::Kmac256SixtyFourIvSixtyFour,
                                actual_form:
                                    WrappedPieceGroupKeyFormDescriptor::Kmac256NinetySixIvThirtyTwo,
                            },
                        )),
                        ..Default::default()
                    },
                ),
            ),
            expected_member_source: None,
            expected_recovered: build_sidecar_recovered_single_use_inputs(Default::default()),
        },
    ];

    for case in cases {
        // Act
        let captured = CallTelemetrySubscriber::capture_err(|| {
            call_sidecar_stage(case.deps, case.params, case.payload)
        });

        // Assert
        assert_common_span_and_event_identity(
            &captured.span,
            &captured.event,
            case.expected_op_name,
            case.expected_envelope_op_name,
        );
        assert_eq!(
            captured.event.level,
            Level::WARN,
            "{} ({}): expected WARN level",
            case.name,
            case.branch
        );
        assert_eq!(
            captured.event.fields.str_field("outcome"),
            Some("err"),
            "{} ({}): expected outcome=\"err\"",
            case.name,
            case.branch
        );
        assert_eq!(
            captured.event.fields.str_field("disposition"),
            Some(case.expected_disposition),
            "{} ({}): disposition mismatch",
            case.name,
            case.branch
        );
        assert_eq!(
            captured.event.fields.str_field("cause_kind"),
            Some(case.expected_cause_kind),
            "{} ({}): cause_kind mismatch",
            case.name,
            case.branch
        );
        assert_eq!(
            captured.event.fields.str_field("refusal_detail"),
            case.expected_refusal_detail,
            "{} ({}): refusal_detail mismatch",
            case.name,
            case.branch
        );
        assert_eq!(
            captured.event.fields.str_field("validation_phase"),
            case.expected_validation_phase,
            "{} ({}): validation_phase mismatch",
            case.name,
            case.branch
        );
        assert_eq!(
            captured
                .event
                .fields
                .bool_field("has_unconsumed_single_use"),
            Some(case.expected_has_unconsumed),
            "{} ({}): has_unconsumed_single_use mismatch",
            case.name,
            case.branch
        );
        assert_eq!(
            captured
                .event
                .fields
                .u64_field("unconsumed_single_use_count"),
            Some(case.expected_unconsumed_count),
            "{} ({}): unconsumed_single_use_count mismatch",
            case.name,
            case.branch
        );
        assert_eq!(
            captured.outcome, case.expected_error,
            "{} ({}): whole SidecarStageError mismatch",
            case.name, case.branch
        );
        assert_eq!(
            captured
                .outcome
                .downcast_member_source::<SyntheticSidecarMemberError>()
                .cloned(),
            case.expected_member_source,
            "{} ({}): opaque member source downcast mismatch",
            case.name,
            case.branch
        );
        let recovered = captured.outcome.into_recovered_keys();
        assert_eq!(
            u64::try_from(recovered.total_count()).unwrap_or(u64::MAX),
            case.expected_unconsumed_count,
            "{} ({}): recovered single-use count mismatch",
            case.name,
            case.branch
        );
        assert_eq!(
            recovered, case.expected_recovered,
            "{} ({}): whole SidecarRecoveredSingleUseInputs mismatch",
            case.name, case.branch
        );
    }
} // call_emits_span_and_secret_free_refusal_and_member_error_events
