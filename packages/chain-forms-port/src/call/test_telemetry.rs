//! Unit tests proving [`super::call_chain_forms`] `tracing` span fields, enter/exit counts, `duration_us` outcome events, secret-free refusal details, and opaque member-source failure events through `telemetry_capture::capture::arm`.

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};
use protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor;
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, IntentActionKind,
    SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor, build_caip2_chain_id,
    build_signed_intent_product,
};
use telemetry_capture::capture::{
    ArmCaptureParamsOverrides, RecordedEvent, RecordedSpan, arm, build_arm_capture_params,
};
use tracing::Level;

use crate::declaration::{
    ChainFormsIdentifier, ChainFormsOperationKind, ChainFormsPlanParamsOverrides,
    ChainIdentityFormDescriptor, ChainIntentTranscriptFormDescriptor,
    ChainUnsignedIntentInputFormsOverrides, ChainWordLayout, DeploymentAllocationSlotExpectation,
    build_chain_forms_plan_params, build_chain_unsigned_intent_input_forms,
};
use crate::error::{
    ChainFormsDisposition, ChainFormsErrorContextOverrides, ChainFormsErrorParamsOverrides,
    ChainFormsFailureClassification, ChainFormsInputSlot, ChainFormsMemberContext,
    ChainFormsPreEffectCause, ChainFormsPreEffectDisposition, ChainFormsRefusalDetail,
    ChainFormsSingleUseInput, ChainFormsStageKeyContext, SampleChainFormsMemberError,
    SampleChainFormsMemberErrorOverrides, build_chain_forms_error, build_chain_forms_error_context,
    build_sample_chain_forms_member_error,
};
use crate::port::{
    ChainFormsInput, ChainFormsInvocationEnvelope, ChainFormsOperationParams, ChainFormsOutput,
    EncodeUnsignedIntentTranscriptInputOverrides, EncodeUnsignedIntentTranscriptParamsOverrides,
    ExtractSignedIntentTranscriptInputOverrides, ExtractSignedIntentTranscriptParamsOverrides,
    IChainFormsPort, IntentClaimVoucherAttachment, IntentDeploymentAllocationAttachment,
    IntentSingleUseAttachmentsOverrides, build_encode_unsigned_intent_transcript_input,
    build_encode_unsigned_intent_transcript_params, build_extract_signed_intent_transcript_input,
    build_extract_signed_intent_transcript_params, build_intent_single_use_attachments,
};

use super::call_chain_forms;
use super::mock::{
    ChainFormsCallDepsOverrides, ChainFormsCallParamsOverrides, ChainFormsCallPayloadOverrides,
    build_chain_forms_call_deps, build_chain_forms_call_params, build_chain_forms_call_payload,
};
use super::test_fixture::{ReferenceTestChainFormsPort, TestPortFaultMode};

fn assert_call_span(
    spans: &[RecordedSpan],
    stage_key: StageIdempotencyKey,
    member: ChainFormsIdentifier,
    operation: ChainFormsOperationKind,
) -> &RecordedSpan {
    let expected_run_key = format!("{:?}", stage_key.correlation_id());
    let expected_stage_id = format!("{:?}", stage_key.stage_identity_digest());
    assert_eq!(spans.len(), 1);
    let span = &spans[0];
    assert_eq!(span.name, "call_chain_forms");
    assert_eq!(span.target, "chain_forms_port::call::dispatch");
    assert_eq!(span.level, Level::INFO);
    assert_eq!(span.enter_count, 1);
    assert_eq!(span.exit_count, 1);
    assert_eq!(span.field("run_key"), Some(expected_run_key.as_str()));
    assert_eq!(
        span.field("stage_identifier"),
        Some(expected_stage_id.as_str())
    );
    assert_eq!(span.field("member_identifier"), Some(member.name()));
    assert_eq!(span.field("operation"), Some(operation.name()));
    span
}

/// Covers: CR-09@v2, LC-13@v2, BRANCH-CALL-DISPATCH-DERIVE-PRINCIPAL-SUCCESS
/// Contract: when call_chain_forms succeeds on a conformant Evm DerivePrincipal call, it enters and exits one "call_chain_forms" INFO span carrying run_key, stage_identifier, member_identifier, and operation, and emits one "chain_forms_call_succeeded" INFO event inside that span carrying duration_us and output_form.
/// Arrange: ArmCaptureParams scoped to "chain_forms_port::call" with max_records == 8, ChainFormsCallDeps registering compliant Evm member, default Evm DerivePrincipal params, and a Fresh EvmAccount payload bound to a StageIdempotencyKey.
/// Act: arm telemetry_capture::capture::arm, invoke call_chain_forms on the arming thread, and finish the capture guard.
/// Assert: call_chain_forms returns Ok(ChainFormsOutput::DerivePrincipal(_)) with identity_form == ChainIdentityFormDescriptor::EvmBytes20; captured telemetry holds one INFO "call_chain_forms" span on target "chain_forms_port::call::dispatch" with enter_count == 1, exit_count == 1, run_key, stage_identifier, member_identifier == "evm", and operation == "derive_principal"; and captured telemetry holds one INFO event parent-linked to that span with message == "chain_forms_call_succeeded", parseable u64 duration_us, and output_form == "chain_identity_evm_bytes20_account".
#[test]
fn call_chain_forms_records_span_and_succeeded_event_on_ok() {
    // Arrange
    let evm_member: Arc<dyn IChainFormsPort> = Arc::new(ReferenceTestChainFormsPort::compliant(
        ChainFormsIdentifier::Evm,
    ));
    let deps = build_chain_forms_call_deps(
        BTreeMap::from([(ChainFormsIdentifier::Evm, evm_member)]),
        ChainFormsCallDepsOverrides::default(),
    );
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let params = build_chain_forms_call_params(ChainFormsCallParamsOverrides::default());
    let payload = build_chain_forms_call_payload(ChainFormsCallPayloadOverrides {
        idempotency_key: Some(stage_key),
        ..ChainFormsCallPayloadOverrides::default()
    });
    let capture_params = build_arm_capture_params(ArmCaptureParamsOverrides {
        targets: Some(vec!["chain_forms_port::call".to_owned()]),
        max_records: Some(8),
    });

    // Act
    let capture_guard = arm(capture_params);
    let result = call_chain_forms(&deps, params, payload);
    let telemetry = capture_guard.finish();

    // Assert
    let output = result.expect("compliant Evm DerivePrincipal call must succeed");
    assert!(matches!(
        output,
        ChainFormsOutput::DerivePrincipal(ref derived)
            if derived.identity_form == ChainIdentityFormDescriptor::EvmBytes20
    ));
    let span = assert_call_span(
        &telemetry.spans,
        stage_key,
        ChainFormsIdentifier::Evm,
        ChainFormsOperationKind::DerivePrincipal,
    );
    assert_eq!(telemetry.events.len(), 1);
    let event: &RecordedEvent = &telemetry.events[0];
    assert_eq!(event.level, Level::INFO);
    assert_eq!(event.parent_span_id, Some(span.id));
    assert_eq!(event.field("message"), Some("chain_forms_call_succeeded"));
    assert!(
        event
            .field("duration_us")
            .and_then(|value| value.parse::<u64>().ok())
            .is_some()
    );
    assert_eq!(
        event.field("output_form"),
        Some(ChainIdentityFormDescriptor::EvmBytes20.name())
    );
} // call_chain_forms_records_span_and_succeeded_event_on_ok

/// Covers: CR-09@v2, LC-13@v2, BRANCH-CALL-PRE-DECODE-ACCEPTANCE-REFUSED
/// Contract: when call_chain_forms refuses a Pq RegisterDeployment unsigned-intent payload carrying a secret-backed SingleUseWrapper, it enters and exits one "call_chain_forms" INFO span, recovers the single-use wrapper intact, and emits one "chain_forms_call_refused" WARN event inside that span carrying duration_us, disposition == "value_refusal", and form-descriptor refusal_detail with zero raw secret marker bytes in any recorded span or event field.
/// Arrange: ArmCaptureParams scoped to "chain_forms_port::call" with max_records == 8, ChainFormsCallDeps registering compliant Pq member, Pq RegisterDeployment EncodeUnsignedIntentTranscript params, a Fresh payload carrying a secret-backed SingleUseWrapper built with a 65-byte secret marker, and the expected whole ChainFormsError.
/// Act: arm telemetry_capture::capture::arm, invoke call_chain_forms on the arming thread, and finish the capture guard.
/// Assert: returned ChainFormsError equals expected_error and yields the single expected secret-backed SingleUseWrapper via into_unconsumed_single_use_inputs(); captured telemetry holds one INFO "call_chain_forms" span on target "chain_forms_port::call::dispatch" with enter_count == 1, exit_count == 1, run_key, stage_identifier, member_identifier == "pq", and operation == "encode_unsigned_intent_transcript"; captured telemetry holds one WARN event parent-linked to that span with message == "chain_forms_call_refused", parseable u64 duration_us, disposition == "value_refusal", and refusal_detail equal to ChainFormsRefusalDetail::ReceiptFormRefusal { expected_slot: ChainFormsInputSlot::DeploymentAllocation }.to_string(); and no recorded span or event field value contains the secret marker text.
#[test]
fn call_chain_forms_records_secret_free_refused_event_on_acceptance_refusal() {
    // Arrange
    let pq_member: Arc<dyn IChainFormsPort> = Arc::new(ReferenceTestChainFormsPort::compliant(
        ChainFormsIdentifier::Pq,
    ));
    let deps = build_chain_forms_call_deps(
        BTreeMap::from([(ChainFormsIdentifier::Pq, pq_member)]),
        ChainFormsCallDepsOverrides::default(),
    );
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let secret_marker_str = "SECRET_TELEMETRY_WITNESS_65B_NEVER_LOGGED_ON_CHAIN_FORMS_REFUSAL!";
    let secret_marker = secret_marker_str.as_bytes();
    let secret_form = SecretFormDescriptor::ProtocolWitness {
        declared_byte_length: secret_marker.len(),
    };
    let secret_su_in = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::Unscoped { secret_form }),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(secret_marker.to_vec()),
            },
        ))),
    });
    let secret_su_expected_err =
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::Unscoped { secret_form }),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(secret_form),
                    secret_bytes: Some(secret_marker.to_vec()),
                },
            ))),
        });
    let secret_su_expected_recovered =
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::Unscoped { secret_form }),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(secret_form),
                    secret_bytes: Some(secret_marker.to_vec()),
                },
            ))),
        });
    let pq_plan = build_chain_forms_plan_params(ChainFormsPlanParamsOverrides {
        expected_chain_forms: Some(ChainFormsIdentifier::Pq),
        release_compatibility_form: Some(ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly),
        ..ChainFormsPlanParamsOverrides::default()
    });
    let params = build_chain_forms_call_params(ChainFormsCallParamsOverrides {
        identifier: Some(ChainFormsIdentifier::Pq),
        operation_params: Some(ChainFormsOperationParams::EncodeUnsignedIntentTranscript(
            build_encode_unsigned_intent_transcript_params(
                EncodeUnsignedIntentTranscriptParamsOverrides {
                    plan_params: Some(pq_plan),
                    input_forms: Some(build_chain_unsigned_intent_input_forms(
                        ChainUnsignedIntentInputFormsOverrides {
                            word_layout: Some(ChainWordLayout::PqWords512),
                            action_kind: Some(IntentActionKind::RegisterDeployment),
                            allocation_slot: Some(
                                DeploymentAllocationSlotExpectation::SingleUseAllocation(
                                    DeploymentIdFormDescriptor::CanonicalBytes64,
                                ),
                            ),
                            ..ChainUnsignedIntentInputFormsOverrides::default()
                        },
                    )),
                    expected_intent_transcript_form: Some(
                        ChainIntentTranscriptFormDescriptor::PqMlDsa87,
                    ),
                },
            ),
        )),
    });
    let payload = build_chain_forms_call_payload(ChainFormsCallPayloadOverrides {
        idempotency_key: Some(stage_key),
        envelope: Some(ChainFormsInvocationEnvelope::Fresh(
            ChainFormsInput::EncodeUnsignedIntentTranscript(Box::new(
                build_encode_unsigned_intent_transcript_input(
                    EncodeUnsignedIntentTranscriptInputOverrides {
                        caip2_chain_id: Some(build_caip2_chain_id(
                            Caip2ChainIdConstructorParamsOverrides {
                                namespace: Some(Caip2ChainNamespace::ChainPq),
                                chain_id: Some(512_001),
                            },
                        )),
                        action_kind: Some(IntentActionKind::RegisterDeployment),
                        single_use_attachments: Some(build_intent_single_use_attachments(
                            IntentSingleUseAttachmentsOverrides {
                                deployment_allocation: Some(
                                    IntentDeploymentAllocationAttachment::SingleUseAllocation(
                                        secret_su_in,
                                    ),
                                ),
                                claim_voucher: Some(IntentClaimVoucherAttachment::Absent),
                            },
                        )),
                        ..EncodeUnsignedIntentTranscriptInputOverrides::default()
                    },
                ),
            )),
        )),
    });
    let expected_error = build_chain_forms_error(ChainFormsErrorParamsOverrides {
        context: Some(build_chain_forms_error_context(
            ChainFormsErrorContextOverrides {
                member: Some(ChainFormsMemberContext::Selected(ChainFormsIdentifier::Pq)),
                operation: Some(ChainFormsOperationKind::EncodeUnsignedIntentTranscript),
                stage_key: Some(ChainFormsStageKeyContext::Bound(stage_key)),
            },
        )),
        classification: Some(ChainFormsFailureClassification::PreEffectRecovered {
            disposition: ChainFormsPreEffectDisposition::ValueRefusal,
            cause: ChainFormsPreEffectCause::ReceiptFormRefusal {
                expected_slot: ChainFormsInputSlot::DeploymentAllocation,
            },
            unconsumed_inputs: vec![ChainFormsSingleUseInput::BoundaryWrapper(
                secret_su_expected_err,
            )],
        }),
    });
    let expected_refusal_detail = ChainFormsRefusalDetail::ReceiptFormRefusal {
        expected_slot: ChainFormsInputSlot::DeploymentAllocation,
    }
    .to_string();
    let capture_params = build_arm_capture_params(ArmCaptureParamsOverrides {
        targets: Some(vec!["chain_forms_port::call".to_owned()]),
        max_records: Some(8),
    });

    // Act
    let capture_guard = arm(capture_params);
    let result = call_chain_forms(&deps, params, payload);
    let telemetry = capture_guard.finish();

    // Assert
    let actual_error = result.expect_err("secret-backed deployment allocation must be refused");
    assert_eq!(actual_error, expected_error);
    assert_eq!(
        actual_error.into_unconsumed_single_use_inputs(),
        vec![ChainFormsSingleUseInput::BoundaryWrapper(
            secret_su_expected_recovered
        )]
    );
    let span = assert_call_span(
        &telemetry.spans,
        stage_key,
        ChainFormsIdentifier::Pq,
        ChainFormsOperationKind::EncodeUnsignedIntentTranscript,
    );
    assert_eq!(telemetry.events.len(), 1);
    let event: &RecordedEvent = &telemetry.events[0];
    assert_eq!(event.level, Level::WARN);
    assert_eq!(event.parent_span_id, Some(span.id));
    assert_eq!(event.field("message"), Some("chain_forms_call_refused"));
    assert!(
        event
            .field("duration_us")
            .and_then(|value| value.parse::<u64>().ok())
            .is_some()
    );
    assert_eq!(
        event.field("disposition"),
        Some(ChainFormsDisposition::ValueRefusal.name())
    );
    assert_eq!(
        event.field("refusal_detail"),
        Some(expected_refusal_detail.as_str())
    );
    for recorded_span in &telemetry.spans {
        for field_value in recorded_span.fields.values() {
            assert!(!field_value.contains(secret_marker_str));
        }
    }
    for recorded_event in &telemetry.events {
        for field_value in recorded_event.fields.values() {
            assert!(!field_value.contains(secret_marker_str));
        }
    }
} // call_chain_forms_records_secret_free_refused_event_on_acceptance_refusal

/// Covers: CR-09@v2, LC-13@v2, BRANCH-CALL-UNSELECTED-MEMBER-IDENTIFIER
/// Contract: when call_chain_forms refuses an unselected ChainFormsIdentifier::Pq against Evm-only deps, it enters and exits one "call_chain_forms" INFO span carrying run_key, stage_identifier, member_identifier == "pq", and operation, and emits one "chain_forms_call_refused" WARN event inside that span carrying duration_us, disposition == "pre_effect_failure", and identifier-based refusal_detail.
/// Arrange: ArmCaptureParams scoped to "chain_forms_port::call" with max_records == 8, ChainFormsCallDeps registering only compliant Evm member, Pq DerivePrincipal params, a Fresh payload bound to a StageIdempotencyKey, and the expected whole ChainFormsError.
/// Act: arm telemetry_capture::capture::arm, invoke call_chain_forms for ChainFormsIdentifier::Pq on the arming thread, and finish the capture guard.
/// Assert: returned ChainFormsError equals expected_error and yields an empty Vec from into_unconsumed_single_use_inputs(); captured telemetry holds one INFO "call_chain_forms" span on target "chain_forms_port::call::dispatch" with enter_count == 1, exit_count == 1, run_key, stage_identifier, member_identifier == "pq", and operation == "derive_principal"; and captured telemetry holds one WARN event parent-linked to that span with message == "chain_forms_call_refused", parseable u64 duration_us, disposition == "pre_effect_failure", and refusal_detail equal to ChainFormsRefusalDetail::UnselectedIdentifier { identifier: ChainFormsIdentifier::Pq }.to_string().
#[test]
fn call_chain_forms_records_refused_event_on_unselected_member_refusal() {
    // Arrange
    let evm_member: Arc<dyn IChainFormsPort> = Arc::new(ReferenceTestChainFormsPort::compliant(
        ChainFormsIdentifier::Evm,
    ));
    let deps = build_chain_forms_call_deps(
        BTreeMap::from([(ChainFormsIdentifier::Evm, evm_member)]),
        ChainFormsCallDepsOverrides::default(),
    );
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let params = build_chain_forms_call_params(ChainFormsCallParamsOverrides {
        identifier: Some(ChainFormsIdentifier::Pq),
        ..ChainFormsCallParamsOverrides::default()
    });
    let payload = build_chain_forms_call_payload(ChainFormsCallPayloadOverrides {
        idempotency_key: Some(stage_key),
        ..ChainFormsCallPayloadOverrides::default()
    });
    let expected_error = build_chain_forms_error(ChainFormsErrorParamsOverrides {
        context: Some(build_chain_forms_error_context(
            ChainFormsErrorContextOverrides {
                member: Some(ChainFormsMemberContext::Unbound),
                operation: Some(ChainFormsOperationKind::DerivePrincipal),
                stage_key: Some(ChainFormsStageKeyContext::Bound(stage_key)),
            },
        )),
        classification: Some(ChainFormsFailureClassification::PreEffectRecovered {
            disposition: ChainFormsPreEffectDisposition::PreEffectFailure,
            cause: ChainFormsPreEffectCause::UnselectedIdentifier {
                identifier: ChainFormsIdentifier::Pq,
            },
            unconsumed_inputs: Vec::new(),
        }),
    });
    let expected_refusal_detail = ChainFormsRefusalDetail::UnselectedIdentifier {
        identifier: ChainFormsIdentifier::Pq,
    }
    .to_string();
    let capture_params = build_arm_capture_params(ArmCaptureParamsOverrides {
        targets: Some(vec!["chain_forms_port::call".to_owned()]),
        max_records: Some(8),
    });

    // Act
    let capture_guard = arm(capture_params);
    let result = call_chain_forms(&deps, params, payload);
    let telemetry = capture_guard.finish();

    // Assert
    let actual_error = result.expect_err("unselected Pq member must be refused");
    assert_eq!(actual_error, expected_error);
    assert!(actual_error.into_unconsumed_single_use_inputs().is_empty());
    let span = assert_call_span(
        &telemetry.spans,
        stage_key,
        ChainFormsIdentifier::Pq,
        ChainFormsOperationKind::DerivePrincipal,
    );
    assert_eq!(telemetry.events.len(), 1);
    let event: &RecordedEvent = &telemetry.events[0];
    assert_eq!(event.level, Level::WARN);
    assert_eq!(event.parent_span_id, Some(span.id));
    assert_eq!(event.field("message"), Some("chain_forms_call_refused"));
    assert!(
        event
            .field("duration_us")
            .and_then(|value| value.parse::<u64>().ok())
            .is_some()
    );
    assert_eq!(
        event.field("disposition"),
        Some(ChainFormsDisposition::PreEffectFailure.name())
    );
    assert_eq!(
        event.field("refusal_detail"),
        Some(expected_refusal_detail.as_str())
    );
} // call_chain_forms_records_refused_event_on_unselected_member_refusal

/// Covers: CR-09@v2, LC-13@v2, BRANCH-CALL-MEMBER-ERROR-SURFACED-INTACT
/// Contract: when the selected dyn IChainFormsPort member returns an opaque MemberSource ChainFormsError, call_chain_forms enters and exits one "call_chain_forms" INFO span, propagates the error and recovered SignedIntentProduct intact, and emits one "chain_forms_call_member_failed" WARN event inside that span carrying duration_us, disposition, and refusal_detail == "member_source".
/// Arrange: ArmCaptureParams scoped to "chain_forms_port::call" with max_records == 8, ReferenceTestChainFormsPort for Pq configured with TestPortFaultMode::MemberFailure carrying a SampleChainFormsMemberError, Pq ExtractSignedIntentTranscript params, a Fresh payload carrying a PqNativeMlDsa87 SignedIntentProduct, and the expected whole ChainFormsError.
/// Act: arm telemetry_capture::capture::arm, invoke call_chain_forms on the arming thread, and finish the capture guard.
/// Assert: returned ChainFormsError equals expected_error, downcast_member_source::<SampleChainFormsMemberError>() equals Some(&expected_member_err), and into_unconsumed_single_use_inputs() yields the single expected SignedIntentProduct; captured telemetry holds one INFO "call_chain_forms" span on target "chain_forms_port::call::dispatch" with enter_count == 1, exit_count == 1, run_key, stage_identifier, member_identifier == "pq", and operation == "extract_signed_intent_transcript"; and captured telemetry holds one WARN event parent-linked to that span with message == "chain_forms_call_member_failed", parseable u64 duration_us, disposition == "value_refusal", and refusal_detail == "member_source".
#[test]
fn call_chain_forms_records_member_failed_event_on_member_source_error() {
    // Arrange
    let expected_member_err =
        build_sample_chain_forms_member_error(SampleChainFormsMemberErrorOverrides {
            code: Some(4_919),
            detail: Some("opaque member decode failure"),
        });
    let pq_member: Arc<dyn IChainFormsPort> = Arc::new(ReferenceTestChainFormsPort::with_fault(
        ChainFormsIdentifier::Pq,
        TestPortFaultMode::MemberFailure(expected_member_err.clone()),
    ));
    let deps = build_chain_forms_call_deps(
        BTreeMap::from([(ChainFormsIdentifier::Pq, pq_member)]),
        ChainFormsCallDepsOverrides::default(),
    );
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let signed_in = build_signed_intent_product(SignedIntentConstructorParamsOverrides {
        form_descriptor: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
        view: None,
    });
    let signed_expected_err = build_signed_intent_product(SignedIntentConstructorParamsOverrides {
        form_descriptor: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
        view: None,
    });
    let signed_expected_recovered =
        build_signed_intent_product(SignedIntentConstructorParamsOverrides {
            form_descriptor: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
            view: None,
        });
    let params = build_chain_forms_call_params(ChainFormsCallParamsOverrides {
        identifier: Some(ChainFormsIdentifier::Pq),
        operation_params: Some(ChainFormsOperationParams::ExtractSignedIntentTranscript(
            build_extract_signed_intent_transcript_params(
                ExtractSignedIntentTranscriptParamsOverrides {
                    accepted_signed_intent_form: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
                    ..ExtractSignedIntentTranscriptParamsOverrides::default()
                },
            ),
        )),
    });
    let payload = build_chain_forms_call_payload(ChainFormsCallPayloadOverrides {
        idempotency_key: Some(stage_key),
        envelope: Some(ChainFormsInvocationEnvelope::Fresh(
            ChainFormsInput::ExtractSignedIntentTranscript(
                build_extract_signed_intent_transcript_input(
                    ExtractSignedIntentTranscriptInputOverrides {
                        signed_intent: Some(signed_in),
                    },
                ),
            ),
        )),
    });
    let expected_error = build_chain_forms_error(ChainFormsErrorParamsOverrides {
        context: Some(build_chain_forms_error_context(
            ChainFormsErrorContextOverrides {
                member: Some(ChainFormsMemberContext::Selected(ChainFormsIdentifier::Pq)),
                operation: Some(ChainFormsOperationKind::ExtractSignedIntentTranscript),
                stage_key: Some(ChainFormsStageKeyContext::Bound(stage_key)),
            },
        )),
        classification: Some(ChainFormsFailureClassification::PreEffectRecovered {
            disposition: ChainFormsPreEffectDisposition::ValueRefusal,
            cause: ChainFormsPreEffectCause::from_member_error(expected_member_err.clone()),
            unconsumed_inputs: vec![ChainFormsSingleUseInput::SignedIntent(signed_expected_err)],
        }),
    });
    let capture_params = build_arm_capture_params(ArmCaptureParamsOverrides {
        targets: Some(vec!["chain_forms_port::call".to_owned()]),
        max_records: Some(8),
    });

    // Act
    let capture_guard = arm(capture_params);
    let result = call_chain_forms(&deps, params, payload);
    let telemetry = capture_guard.finish();

    // Assert
    let actual_error = result.expect_err("fault-configured member must fail");
    assert_eq!(actual_error, expected_error);
    assert_eq!(
        actual_error.downcast_member_source::<SampleChainFormsMemberError>(),
        Some(&expected_member_err)
    );
    assert_eq!(
        actual_error.into_unconsumed_single_use_inputs(),
        vec![ChainFormsSingleUseInput::SignedIntent(
            signed_expected_recovered
        )]
    );
    let span = assert_call_span(
        &telemetry.spans,
        stage_key,
        ChainFormsIdentifier::Pq,
        ChainFormsOperationKind::ExtractSignedIntentTranscript,
    );
    assert_eq!(telemetry.events.len(), 1);
    let event: &RecordedEvent = &telemetry.events[0];
    assert_eq!(event.level, Level::WARN);
    assert_eq!(event.parent_span_id, Some(span.id));
    assert_eq!(
        event.field("message"),
        Some("chain_forms_call_member_failed")
    );
    assert!(
        event
            .field("duration_us")
            .and_then(|value| value.parse::<u64>().ok())
            .is_some()
    );
    assert_eq!(
        event.field("disposition"),
        Some(ChainFormsDisposition::ValueRefusal.name())
    );
    assert_eq!(event.field("refusal_detail"), Some("member_source"));
} // call_chain_forms_records_member_failed_event_on_member_source_error
