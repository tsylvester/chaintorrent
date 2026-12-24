//! Contract runner (`run_chain_forms_producer_contract`, `run_chain_forms_consumer_contract`, `call_chain_forms`) and `telemetry-capture` direct `tracing` span/event verification tests for [`super::EvmChainFormsConcrete`] (`CR-09`, `LC-13`, `BS33`, `S32`, `X33`).

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParams,
};
use chain_forms_port::call::{
    ChainFormsCallDeps, ChainFormsCallParams, ChainFormsCallPayload,
    ChainFormsConsumerContractCheck, ChainFormsConsumerContractDeps,
    ChainFormsConsumerContractParams, ChainFormsConsumerContractPayload,
    ChainFormsConsumerRegressionCase, ChainFormsProducerContractCheck,
    ChainFormsProducerContractDeps, ChainFormsProducerContractParams,
    ChainFormsProducerContractPayload, ChainFormsProducerRegressionCase, call_chain_forms,
    run_chain_forms_consumer_contract, run_chain_forms_producer_contract,
};
use chain_forms_port::declaration::{
    ChainFormsIdentifier, ChainFormsOperationKind, ChainFormsPlanParamsOverrides,
    ChainIntentTranscriptFormDescriptor, ChainUnsignedIntentInputFormsOverrides,
    DeploymentAllocationSlotExpectation, build_chain_forms_plan_params,
    build_chain_unsigned_intent_input_forms,
};
use chain_forms_port::error::ChainFormsDisposition;
use chain_forms_port::port::{
    ChainFormsInput, ChainFormsInvocationEnvelope, ChainFormsOperationParams, ChainFormsOutput,
    DerivePrincipalInput, DerivePrincipalInvocationEnvelope, DerivePrincipalParamsOverrides,
    DerivePrincipalPayload, EncodeUnsignedIntentTranscriptInputOverrides,
    EncodeUnsignedIntentTranscriptInvocationEnvelope,
    EncodeUnsignedIntentTranscriptParamsOverrides, EncodeUnsignedIntentTranscriptPayload,
    EvmPrincipalBindingInputOverrides, IChainFormsPort, IntentClaimVoucherAttachment,
    IntentDeploymentAllocationAttachment, IntentSingleUseAttachmentsOverrides,
    build_derive_principal_params, build_encode_unsigned_intent_transcript_input,
    build_encode_unsigned_intent_transcript_params, build_evm_principal_binding_input,
    build_intent_single_use_attachments,
};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES,
};
use protocol_products::intent_and_voucher_forms::IntentActionKind;
use telemetry_capture::capture::{ArmCaptureParamsOverrides, arm, build_arm_capture_params};

use crate::declaration::EVM_CHAIN_FORMS_MEMBER_DECLARATION;

use super::{EvmChainFormsConcreteConstructorParamsOverrides, build_evm_chain_forms_concrete};

const CONCRETE_TELEMETRY_TARGET: &str = "concrete_chain_forms_evm::concrete";

/// Covers: CR-09, LC-13, BS33, S32, X33, BRANCH-DERIVE-PRINCIPAL-EVM-BYTES20-SUCCESS, BRANCH-ENCODE-STATEMENT-DELIVERY-CHAINED-SCHNORR-SUCCESS, BRANCH-ENCODE-STATEMENT-DELIVERY-UNCHAINED-LNP22-SUCCESS, BRANCH-ENCODE-STATEMENT-DELIVERY-ALTERNATIVE-D-CONJUNCTIVE-SUCCESS, BRANCH-ENCODE-STATEMENT-RECIPIENT-POP-SUCCESS, BRANCH-ENCODE-UNSIGNED-INTENT-EIP712-SUCCESS, BRANCH-ASSEMBLE-SIGNED-INTENT-EVM-EIP712-SUCCESS, BRANCH-EXTRACT-SIGNED-INTENT-EVM-EIP712-SUCCESS
/// Contract: EvmChainFormsConcrete satisfies the full chain-forms-port producer contract runner (with persisted regression replay and multi-sample seeded proptest cases) and dispatches cleanly through call_chain_forms.
/// Arrange: Arc<dyn IChainFormsPort> backed by EvmChainFormsConcrete, EVM_CHAIN_FORMS_MEMBER_DECLARATION, one persisted DerivePrincipal regression case, and deterministic ChaCha seed.
/// Act: execute call_chain_forms and run_chain_forms_producer_contract.
/// Assert: call_chain_forms returns ChainFormsOutput::DerivePrincipal and run_chain_forms_producer_contract passes every persisted and seeded producer check with cases_verified > 0.
#[test]
fn concrete_passes_call_chain_forms_and_producer_contract_runner()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let member: Arc<dyn IChainFormsPort> = Arc::new(build_evm_chain_forms_concrete(
        EvmChainFormsConcreteConstructorParamsOverrides::default(),
    ));
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let derive_params = build_derive_principal_params(DerivePrincipalParamsOverrides::default());
    let derive_input = DerivePrincipalInput::EvmAccount(build_evm_principal_binding_input(
        EvmPrincipalBindingInputOverrides::default(),
    ));
    let call_deps = ChainFormsCallDeps {
        members: BTreeMap::from([(ChainFormsIdentifier::Evm, Arc::clone(&member))]),
    };

    // Act
    let dispatched = call_chain_forms(
        &call_deps,
        ChainFormsCallParams {
            identifier: ChainFormsIdentifier::Evm,
            operation_params: ChainFormsOperationParams::DerivePrincipal(derive_params),
        },
        ChainFormsCallPayload {
            idempotency_key: stage_key,
            envelope: ChainFormsInvocationEnvelope::Fresh(ChainFormsInput::DerivePrincipal(
                derive_input.clone(),
            )),
        },
    )?;
    let producer_outcome = run_chain_forms_producer_contract(
        &ChainFormsProducerContractDeps { member },
        ChainFormsProducerContractParams {
            declaration: EVM_CHAIN_FORMS_MEMBER_DECLARATION,
            proptest_cases: 4,
            seed: [0x2A_u8; 32],
        },
        ChainFormsProducerContractPayload {
            regression_cases: vec![ChainFormsProducerRegressionCase {
                check: ChainFormsProducerContractCheck::PrincipalDerivation,
                operation_params: ChainFormsOperationParams::DerivePrincipal(derive_params),
                idempotency_key: stage_key,
                input: ChainFormsInput::DerivePrincipal(derive_input),
            }],
        },
    )?;

    // Assert
    assert!(matches!(dispatched, ChainFormsOutput::DerivePrincipal(_)));
    assert_eq!(producer_outcome.identifier, ChainFormsIdentifier::Evm);
    assert!(producer_outcome.cases_verified >= 21);
    Ok(())
} // concrete_passes_call_chain_forms_and_producer_contract_runner

/// Covers: CR-09, LC-13, BS33, S32, X33, BRANCH-DERIVE-PRINCIPAL-RESUME-BY-KEY-REFUSED, BRANCH-DERIVE-PRINCIPAL-SLOT-OR-ACCEPTANCE-REFUSED, BRANCH-DERIVE-PRINCIPAL-DECODE-OR-SUITE-REFUSED, BRANCH-ENCODE-STATEMENT-RESUME-BY-KEY-REFUSED, BRANCH-ENCODE-STATEMENT-SLOT-OR-ACCEPTANCE-REFUSED, BRANCH-ENCODE-STATEMENT-DECODE-OR-BINDING-REFUSED, BRANCH-ENCODE-UNSIGNED-INTENT-RESUME-BY-KEY-REFUSED, BRANCH-ENCODE-UNSIGNED-INTENT-SLOT-OR-ACCEPTANCE-REFUSED, BRANCH-ENCODE-UNSIGNED-INTENT-DECODE-OR-INVARIANT-REFUSED, BRANCH-ASSEMBLE-SIGNED-INTENT-RESUME-BY-KEY-REFUSED, BRANCH-ASSEMBLE-SIGNED-INTENT-SLOT-OR-ACCEPTANCE-REFUSED, BRANCH-ASSEMBLE-SIGNED-INTENT-DECODE-AUTHORITY-OR-SIGNATURE-REFUSED, BRANCH-EXTRACT-SIGNED-INTENT-RESUME-BY-KEY-REFUSED, BRANCH-EXTRACT-SIGNED-INTENT-SLOT-OR-ACCEPTANCE-REFUSED, BRANCH-EXTRACT-SIGNED-INTENT-DECODE-OR-AUTHORITY-REFUSED
/// Contract: EvmChainFormsConcrete satisfies the full chain-forms-port consumer contract runner across accepted exact bounds, all unaccepted closed descriptors, outside-declared-limit values, shrinking arb_malformed_* encodings, and stateless ResumeByKey refusals.
/// Arrange: Arc<dyn IChainFormsPort> backed by EvmChainFormsConcrete, EVM_CHAIN_FORMS_MEMBER_DECLARATION, one persisted stateless ResumeByKey regression case, and deterministic ChaCha seed.
/// Act: execute run_chain_forms_consumer_contract.
/// Assert: consumer contract passes every boundary, unaccepted, malformed, and recovery check with identifier Evm and cases_verified > 0.
#[test]
fn concrete_passes_consumer_contract_runner() -> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let member: Arc<dyn IChainFormsPort> = Arc::new(build_evm_chain_forms_concrete(
        EvmChainFormsConcreteConstructorParamsOverrides::default(),
    ));
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let derive_params = build_derive_principal_params(DerivePrincipalParamsOverrides::default());

    // Act
    let consumer_outcome = run_chain_forms_consumer_contract(
        &ChainFormsConsumerContractDeps { member },
        ChainFormsConsumerContractParams {
            declaration: EVM_CHAIN_FORMS_MEMBER_DECLARATION,
            proptest_cases: 2,
            seed: [0x7C_u8; 32],
        },
        ChainFormsConsumerContractPayload {
            regression_cases: vec![ChainFormsConsumerRegressionCase {
                check: ChainFormsConsumerContractCheck::StatelessResumeKeyMismatch,
                operation_params: ChainFormsOperationParams::DerivePrincipal(derive_params),
                idempotency_key: stage_key,
                envelope: ChainFormsInvocationEnvelope::ResumeByKey,
                expected_single_use_count: 0,
            }],
        },
    )?;

    // Assert
    assert_eq!(consumer_outcome.identifier, ChainFormsIdentifier::Evm);
    assert!(consumer_outcome.cases_verified > 0);
    Ok(())
} // concrete_passes_consumer_contract_runner

/// Covers: CR-09, LC-13, BS33, X33, BRANCH-DERIVE-PRINCIPAL-EVM-BYTES20-SUCCESS, BRANCH-DERIVE-PRINCIPAL-RESUME-BY-KEY-REFUSED, BRANCH-ENCODE-UNSIGNED-INTENT-DECODE-OR-INVARIANT-REFUSED
/// Contract: EvmChainFormsConcrete emits direct secret-free tracing spans carrying run_key, stage, and member plus structured outcome events carrying duration_ns and disposition/error_kind or refusal_detail, verified exclusively via telemetry-capture without logging raw single-use payload bytes.
/// Arrange: armed telemetry-capture targeting concrete_chain_forms_evm::concrete, one successful DerivePrincipal call, one ResumeByKey refusal, and one EncodeUnsignedIntentTranscript refusal carrying an ASCII marker inside a single-use allocation wrapper.
/// Act: execute all three operations under armed telemetry capture and collect captured spans and events.
/// Assert: each operation records one entered/exited span carrying run_key, stage, and member = "evm", one parent-linked event carrying duration_ns (and disposition + refusal_detail or error_kind on refusal), and zero occurrences of the raw marker bytes in any span or event field.
#[test]
fn concrete_emits_secret_free_direct_tracing_spans_and_events()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let concrete =
        build_evm_chain_forms_concrete(EvmChainFormsConcreteConstructorParamsOverrides::default());
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let derive_params = build_derive_principal_params(DerivePrincipalParamsOverrides::default());

    let marker_str = "SECRET_ALLOC_MARKER_BYTES_NEVER_LOG_IN_TELEMETRY_FIELDS_01234567";
    let mut marker_raw = Vec::with_capacity(VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES);
    marker_raw.push(1_u8);
    marker_raw.extend_from_slice(marker_str.as_bytes());
    let marker_alloc = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::DeploymentId,
            declared_byte_length: marker_raw.len(),
        },
        material: SingleUseMaterial::Public(marker_raw),
    })?;
    let plan_params = build_chain_forms_plan_params(ChainFormsPlanParamsOverrides {
        expected_chain_forms: Some(ChainFormsIdentifier::Evm),
        ..ChainFormsPlanParamsOverrides::default()
    });
    let reg_params = build_encode_unsigned_intent_transcript_params(
        EncodeUnsignedIntentTranscriptParamsOverrides {
            plan_params: Some(plan_params),
            input_forms: Some(build_chain_unsigned_intent_input_forms(
                ChainUnsignedIntentInputFormsOverrides {
                    action_kind: Some(IntentActionKind::RegisterDeployment),
                    allocation_slot: Some(
                        DeploymentAllocationSlotExpectation::SingleUseAllocation(
                            DeploymentIdFormDescriptor::CanonicalBytes64,
                        ),
                    ),
                    ..ChainUnsignedIntentInputFormsOverrides::default()
                },
            )),
            expected_intent_transcript_form: Some(ChainIntentTranscriptFormDescriptor::EvmEip712),
        },
    );

    // Act
    let guard = arm(build_arm_capture_params(ArmCaptureParamsOverrides {
        targets: Some(vec![CONCRETE_TELEMETRY_TARGET.to_owned()]),
        max_records: Some(16),
    }));
    let ok_derive = concrete.derive_principal(
        derive_params,
        DerivePrincipalPayload {
            idempotency_key: stage_key,
            envelope: DerivePrincipalInvocationEnvelope::Fresh(DerivePrincipalInput::EvmAccount(
                build_evm_principal_binding_input(EvmPrincipalBindingInputOverrides::default()),
            )),
        },
    );
    let err_resume = concrete.derive_principal(
        derive_params,
        DerivePrincipalPayload {
            idempotency_key: stage_key,
            envelope: DerivePrincipalInvocationEnvelope::ResumeByKey,
        },
    );
    let err_intent = concrete.encode_unsigned_intent_transcript(
        reg_params,
        EncodeUnsignedIntentTranscriptPayload {
            idempotency_key: stage_key,
            envelope: EncodeUnsignedIntentTranscriptInvocationEnvelope::Fresh(Box::new(
                build_encode_unsigned_intent_transcript_input(
                    EncodeUnsignedIntentTranscriptInputOverrides {
                        action_kind: Some(IntentActionKind::RegisterDeployment),
                        expires_at_unix_seconds: Some(0),
                        single_use_attachments: Some(build_intent_single_use_attachments(
                            IntentSingleUseAttachmentsOverrides {
                                deployment_allocation: Some(
                                    IntentDeploymentAllocationAttachment::SingleUseAllocation(
                                        marker_alloc,
                                    ),
                                ),
                                claim_voucher: Some(IntentClaimVoucherAttachment::Absent),
                            },
                        )),
                        ..EncodeUnsignedIntentTranscriptInputOverrides::default()
                    },
                ),
            )),
        },
    );
    let captured = guard.finish();

    // Assert
    assert!(ok_derive.is_ok());
    assert!(err_resume.is_err());
    assert!(err_intent.is_err());
    assert_eq!(captured.spans.len(), 3);
    assert_eq!(captured.events.len(), 3);

    for span in &captured.spans {
        assert_eq!(span.target, CONCRETE_TELEMETRY_TARGET);
        assert_eq!(
            span.member_field_check(),
            Some(ChainFormsIdentifier::Evm.name())
        );
        assert!(span.field("run_key").is_some());
        assert!(span.field("stage").is_some());
        assert_eq!(span.enter_count, 1);
        assert_eq!(span.exit_count, 1);
        for value in span.fields.values() {
            assert!(!value.contains("SECRET_ALLOC_MARKER"));
        }
    }
    assert_eq!(
        captured.spans[0].field("stage"),
        Some(ChainFormsOperationKind::DerivePrincipal.name()),
    );
    assert_eq!(
        captured.spans[2].field("stage"),
        Some(ChainFormsOperationKind::EncodeUnsignedIntentTranscript.name()),
    );

    // Event 0: DerivePrincipal Ok
    assert_eq!(
        captured.events[0].parent_span_id,
        Some(captured.spans[0].id)
    );
    assert!(captured.events[0].field("duration_ns").is_some());

    // Event 1: ResumeByKey PreEffectFailure
    assert_eq!(
        captured.events[1].parent_span_id,
        Some(captured.spans[1].id)
    );
    assert_eq!(
        captured.events[1].field("disposition"),
        Some(ChainFormsDisposition::PreEffectFailure.name()),
    );
    assert_eq!(
        captured.events[1].field("refusal_detail"),
        Some("key_payload_mismatch"),
    );
    assert!(captured.events[1].field("duration_ns").is_some());

    // Event 2: EncodeUnsignedIntentTranscript ValueRefusal
    assert_eq!(
        captured.events[2].parent_span_id,
        Some(captured.spans[2].id)
    );
    assert_eq!(
        captured.events[2].field("disposition"),
        Some(ChainFormsDisposition::ValueRefusal.name()),
    );
    assert!(captured.events[2].field("error_kind").is_some());
    assert!(captured.events[2].field("duration_ns").is_some());
    for event in &captured.events {
        for value in event.fields.values() {
            assert!(!value.contains("SECRET_ALLOC_MARKER"));
        }
    }
    Ok(())
} // concrete_emits_secret_free_direct_tracing_spans_and_events

trait SpanFieldExt {
    fn member_field_check(&self) -> Option<&str>;
}

impl SpanFieldExt for telemetry_capture::capture::RecordedSpan {
    fn member_field_check(&self) -> Option<&str> {
        self.field("member")
    }
}
