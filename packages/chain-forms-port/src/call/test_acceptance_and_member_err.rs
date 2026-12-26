//! Unit tests for [`super::call_chain_forms`] pre-decode `accept_chain_forms` composition refusals and intact `member_error` opaque-source and single-use propagation.

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParams,
};
use protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor;
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, IntentActionKind,
    SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor, build_caip2_chain_id,
    build_signed_intent_product,
};
use protocol_products::key_commitment::{
    PqKeyCommitmentConstructorParamsOverrides, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
    build_pq_key_commitment,
};

use crate::declaration::{
    ChainAssembleIntentInputFormsOverrides, ChainFormsIdentifier, ChainFormsOperationKind,
    ChainFormsPlanParamsOverrides, ChainIntentSignerCommitmentForm,
    ChainIntentTranscriptConstructorParamsOverrides, ChainIntentTranscriptFormDescriptor,
    ChainUnsignedIntentInputFormsOverrides, ChainWordLayout, DeploymentAllocationSlotExpectation,
    build_chain_assemble_intent_input_forms, build_chain_forms_plan_params,
    build_chain_intent_transcript_product, build_chain_unsigned_intent_input_forms,
};
use crate::error::{
    ChainFormsDisposition, ChainFormsError, ChainFormsErrorCause, ChainFormsErrorContext,
    ChainFormsErrorParams, ChainFormsFailureClassification, ChainFormsInputSlot,
    ChainFormsMemberContext, ChainFormsPreEffectCause, ChainFormsPreEffectDisposition,
    ChainFormsRefusalDetail, ChainFormsSingleUseInput, ChainFormsStageKeyContext,
    SampleChainFormsMemberError, SampleChainFormsMemberErrorOverrides,
    build_sample_chain_forms_member_error,
};
use crate::port::{
    AssembleSignedIntentInputOverrides, AssembleSignedIntentParamsOverrides, ChainFormsInput,
    ChainFormsInvocationEnvelope, ChainFormsOperationParams,
    EncodeUnsignedIntentTranscriptInputOverrides, EncodeUnsignedIntentTranscriptParamsOverrides,
    ExtractSignedIntentTranscriptInputOverrides, ExtractSignedIntentTranscriptParamsOverrides,
    IChainFormsPort, IntentClaimVoucherAttachment, IntentDeploymentAllocationAttachment,
    IntentSignerKeyCommitmentInput, IntentSingleUseAttachmentsOverrides,
    build_assemble_signed_intent_input, build_assemble_signed_intent_params,
    build_encode_unsigned_intent_transcript_input, build_encode_unsigned_intent_transcript_params,
    build_extract_signed_intent_transcript_input, build_extract_signed_intent_transcript_params,
    build_intent_single_use_attachments,
};

use super::call_chain_forms;
use super::mock::{
    ChainFormsCallDepsOverrides, ChainFormsCallParamsOverrides, ChainFormsCallPayloadOverrides,
    build_chain_forms_call_deps, build_chain_forms_call_params, build_chain_forms_call_payload,
};
use super::test_fixture::{ReferenceTestChainFormsPort, TestPortFaultMode};

/// Covers: CR-09@v4, LC-13@v4, BRANCH-CALL-PRE-DECODE-ACCEPTANCE-REFUSED@v3
/// Contract: when slot descriptors match operation_params and accept_chain_forms rejects a secret-backed SingleUseWrapper on RegisterDeployment or rejects unauthorized Secp256k1 on RotatePqKeyCommitment, call_chain_forms maps the refusal onto ChainFormsInputSlot and recovers unconsumed single-use inputs by move.
/// Arrange: registered Evm and Pq members, (1) Pq RegisterDeployment unsigned intent carrying a secret-backed SingleUseWrapper, and (2) Evm RotatePqKeyCommitment AssembleSignedIntent carrying Secp256k1.
/// Act: invoke call_chain_forms on both payloads.
/// Assert: case (1) fails with ValueRefusal on DeploymentAllocation and recovers the secret-backed SingleUseWrapper intact without exposing raw bytes; case (2) fails with ValueRefusal on IntentSignature.
#[test]
fn call_chain_forms_maps_pre_decode_acceptance_refusals_and_recovers_single_use_wrappers() {
    // Arrange
    let evm_member: Arc<dyn IChainFormsPort> = Arc::new(ReferenceTestChainFormsPort::compliant(
        ChainFormsIdentifier::Evm,
    ));
    let pq_member: Arc<dyn IChainFormsPort> = Arc::new(ReferenceTestChainFormsPort::compliant(
        ChainFormsIdentifier::Pq,
    ));
    let deps = build_chain_forms_call_deps(
        BTreeMap::from([
            (ChainFormsIdentifier::Evm, evm_member),
            (ChainFormsIdentifier::Pq, pq_member),
        ]),
        ChainFormsCallDepsOverrides::default(),
    );
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());

    let secret_marker = b"SECRET_WITNESS_65_BYTES_NEVER_LEAKED_ON_PUBLIC_REGISTER_DEPLOY!!!";
    let secret_form = SecretFormDescriptor::ProtocolWitness {
        declared_byte_length: secret_marker.len(),
    };
    let secret_su_in = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: SingleUseFormDescriptor::Unscoped { secret_form },
        material: SingleUseMaterial::Secret(
            SecretWrapper::try_new(SecretWrapperConstructorParams {
                form_descriptor: secret_form,
                secret_bytes: secret_marker.to_vec(),
            })
            .expect("valid secret wrapper"),
        ),
    })
    .expect("valid secret-backed single-use wrapper");
    let secret_su_expected = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: SingleUseFormDescriptor::Unscoped { secret_form },
        material: SingleUseMaterial::Secret(
            SecretWrapper::try_new(SecretWrapperConstructorParams {
                form_descriptor: secret_form,
                secret_bytes: secret_marker.to_vec(),
            })
            .expect("valid expected secret wrapper"),
        ),
    })
    .expect("valid expected secret-backed single-use wrapper");
    let pq_plan = build_chain_forms_plan_params(ChainFormsPlanParamsOverrides {
        expected_chain_forms: Some(ChainFormsIdentifier::Pq),
        release_compatibility_form: Some(ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly),
        ..ChainFormsPlanParamsOverrides::default()
    });
    let reg_params = build_chain_forms_call_params(ChainFormsCallParamsOverrides {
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
    let reg_payload = build_chain_forms_call_payload(ChainFormsCallPayloadOverrides {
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
    let expected_reg_err = ChainFormsError::new(ChainFormsErrorParams {
        context: ChainFormsErrorContext {
            member: ChainFormsMemberContext::Selected(ChainFormsIdentifier::Pq),
            operation: ChainFormsOperationKind::EncodeUnsignedIntentTranscript,
            stage_key: ChainFormsStageKeyContext::Bound(stage_key),
        },
        classification: ChainFormsFailureClassification::PreEffectRecovered {
            disposition: ChainFormsPreEffectDisposition::ValueRefusal,
            cause: ChainFormsPreEffectCause::ReceiptFormRefusal {
                expected_slot: ChainFormsInputSlot::DeploymentAllocation,
            },
            unconsumed_inputs: vec![ChainFormsSingleUseInput::BoundaryWrapper(
                secret_su_expected,
            )],
        },
    });

    let bad_rot_assemble_params = build_chain_forms_call_params(ChainFormsCallParamsOverrides {
        identifier: Some(ChainFormsIdentifier::Evm),
        operation_params: Some(ChainFormsOperationParams::AssembleSignedIntent(
            build_assemble_signed_intent_params(AssembleSignedIntentParamsOverrides {
                input_forms: Some(build_chain_assemble_intent_input_forms(
                    ChainAssembleIntentInputFormsOverrides {
                        intent_transcript_form: Some(
                            ChainIntentTranscriptFormDescriptor::EvmEip712,
                        ),
                        action_kind: Some(IntentActionKind::RotatePqKeyCommitment),
                        signer_scheme: Some(SignatureSchemeId::Secp256k1),
                        signer_commitment_form: Some(ChainIntentSignerCommitmentForm::PqAnchor(
                            PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                        )),
                        ..ChainAssembleIntentInputFormsOverrides::default()
                    },
                )),
                ..AssembleSignedIntentParamsOverrides::default()
            }),
        )),
    });
    let bad_rot_assemble_payload = build_chain_forms_call_payload(ChainFormsCallPayloadOverrides {
        idempotency_key: Some(stage_key),
        envelope: Some(ChainFormsInvocationEnvelope::Fresh(
            ChainFormsInput::AssembleSignedIntent(build_assemble_signed_intent_input(
                AssembleSignedIntentInputOverrides {
                    intent_transcript: Some(build_chain_intent_transcript_product(
                        ChainIntentTranscriptConstructorParamsOverrides {
                            form_descriptor: Some(ChainIntentTranscriptFormDescriptor::EvmEip712),
                            view: None,
                        },
                    )),
                    signer_key_commitment: Some(IntentSignerKeyCommitmentInput::PqAnchor(
                        build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides {
                            form_descriptor: Some(
                                PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                            ),
                            view: None,
                        }),
                    )),
                    signer_scheme: Some(SignatureSchemeId::Secp256k1),
                    signature_bytes: Some(vec![0x55; 65]),
                },
            )),
        )),
    });
    let expected_rot_assemble_err = ChainFormsError::new(ChainFormsErrorParams {
        context: ChainFormsErrorContext {
            member: ChainFormsMemberContext::Selected(ChainFormsIdentifier::Evm),
            operation: ChainFormsOperationKind::AssembleSignedIntent,
            stage_key: ChainFormsStageKeyContext::Bound(stage_key),
        },
        classification: ChainFormsFailureClassification::WithoutInputRecovery {
            disposition: ChainFormsDisposition::ValueRefusal,
            cause: ChainFormsErrorCause::RefusalDetail(
                ChainFormsRefusalDetail::ReceiptFormRefusal {
                    expected_slot: ChainFormsInputSlot::IntentSignature,
                },
            ),
        },
    });

    // Act
    let actual_reg_err = call_chain_forms(&deps, reg_params, reg_payload).unwrap_err();
    let reg_display = format!("{actual_reg_err}");
    let actual_rot_assemble_err =
        call_chain_forms(&deps, bad_rot_assemble_params, bad_rot_assemble_payload).unwrap_err();

    // Assert
    assert_eq!(actual_reg_err, expected_reg_err);
    assert!(!reg_display.contains("SECRET_WITNESS_65_BYTES"));
    assert_eq!(actual_rot_assemble_err, expected_rot_assemble_err);
} // call_chain_forms_maps_pre_decode_acceptance_refusals_and_recovers_single_use_wrappers

/// Covers: CR-09@v4, LC-13@v4, BRANCH-CALL-MEMBER-ERROR-SURFACED-INTACT@v3
/// Contract: when pre-decode checks and accept_chain_forms succeed and the dispatched dyn IChainFormsPort member returns Err(member_error), call_chain_forms propagates member_error unchanged including its opaque boxed MemberSource and moved unconsumed_single_use_inputs.
/// Arrange: ReferenceTestChainFormsPort configured with TestPortFaultMode::MemberFailure(SampleChainFormsMemberError { code: 4_919, detail: "member decode failure" }) for Pq ExtractSignedIntentTranscript carrying a PqNativeMlDsa87 SignedIntentProduct.
/// Act: invoke call_chain_forms and downcast the returned error's opaque member_source.
/// Assert: outer ChainFormsError equals expected_error, downcast_member_source::<SampleChainFormsMemberError>() equals &expected_member_err, and the unconsumed SignedIntentProduct is recovered intact.
#[test]
fn call_chain_forms_surfaces_member_error_opaque_source_and_single_use_inputs_intact() {
    // Arrange
    let expected_member_err =
        build_sample_chain_forms_member_error(SampleChainFormsMemberErrorOverrides {
            code: Some(4_919),
            detail: Some("member decode failure"),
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
    let signed_expected = build_signed_intent_product(SignedIntentConstructorParamsOverrides {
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
    let expected_outer = ChainFormsError::new(ChainFormsErrorParams {
        context: ChainFormsErrorContext {
            member: ChainFormsMemberContext::Selected(ChainFormsIdentifier::Pq),
            operation: ChainFormsOperationKind::ExtractSignedIntentTranscript,
            stage_key: ChainFormsStageKeyContext::Bound(stage_key),
        },
        classification: ChainFormsFailureClassification::PreEffectRecovered {
            disposition: ChainFormsPreEffectDisposition::ValueRefusal,
            cause: ChainFormsPreEffectCause::from_member_error(expected_member_err.clone()),
            unconsumed_inputs: vec![ChainFormsSingleUseInput::SignedIntent(signed_expected)],
        },
    });

    // Act
    let actual_error = call_chain_forms(&deps, params, payload).unwrap_err();

    // Assert
    assert_eq!(actual_error, expected_outer);
    assert_eq!(
        actual_error.downcast_member_source::<SampleChainFormsMemberError>(),
        Some(&expected_member_err)
    );
} // call_chain_forms_surfaces_member_error_opaque_source_and_single_use_inputs_intact
