//! Unit tests for [`super::call_chain_forms`] covering member selection, stateless `ResumeByKey` refusal, pre-decode slot-descriptor inspection, `accept_chain_forms` composition refusals, intact member-error propagation, and five-operation dispatch across `Evm` and `Pq`.

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParams,
};
use protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdFormDescriptor, PrincipalIdConstructorParamsOverrides,
    PrincipalIdFormDescriptor, PrincipalIdView, ProtocolBytes64PrincipalView,
    VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES, build_principal_id,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace,
    ClaimVoucherConstructorParamsOverrides, ClaimVoucherFormDescriptor, IntentActionKind,
    SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor, build_caip2_chain_id,
    build_claim_voucher_product, build_signed_intent_product,
};
use protocol_products::key_commitment::{
    PqKeyCommitmentConstructorParamsOverrides, PqKeyCommitmentFormDescriptor,
    build_pq_key_commitment,
};

use crate::declaration::{
    ChainFormsIdentifier, ChainFormsOperationKind, ChainFormsPlanParamsOverrides,
    ChainIntentTranscriptFormDescriptor, ChainPopTranscriptFormDescriptor,
    ChainStatementTranscriptFormDescriptor, ChainUnsignedIntentInputFormsOverrides,
    ChainWordLayout, build_chain_forms_plan_params, build_chain_unsigned_intent_input_forms,
};
use crate::error::{
    ChainFormsDisposition, ChainFormsError, ChainFormsErrorCause, ChainFormsErrorContext,
    ChainFormsErrorParams, ChainFormsFailureClassification, ChainFormsInputSlot,
    ChainFormsMemberContext, ChainFormsPreEffectCause, ChainFormsPreEffectDisposition,
    ChainFormsRefusalDetail, ChainFormsSingleUseInput, ChainFormsStageKeyContext,
};
use crate::port::{
    ChainFormsInput, ChainFormsInvocationEnvelope, ChainFormsOperationParams,
    EncodeStatementTranscriptInput, EncodeStatementTranscriptParamsOverrides,
    EncodeUnsignedIntentTranscriptInputOverrides, EncodeUnsignedIntentTranscriptParamsOverrides,
    ExtractSignedIntentTranscriptInputOverrides, ExtractSignedIntentTranscriptParamsOverrides,
    IChainFormsPort, IntentClaimVoucherAttachment, IntentDeploymentAllocationAttachment,
    IntentPqCommitmentAttachment, IntentProtocolAttachmentsOverrides,
    IntentSingleUseAttachmentsOverrides, RecipientPopTranscriptInputOverrides,
    build_encode_statement_transcript_params, build_encode_unsigned_intent_transcript_input,
    build_encode_unsigned_intent_transcript_params, build_extract_signed_intent_transcript_input,
    build_extract_signed_intent_transcript_params, build_intent_protocol_attachments,
    build_intent_single_use_attachments, build_recipient_pop_transcript_input,
};

use super::call_chain_forms;
use super::mock::{
    ChainFormsCallDepsOverrides, ChainFormsCallParamsOverrides, ChainFormsCallPayloadOverrides,
    build_chain_forms_call_deps, build_chain_forms_call_params, build_chain_forms_call_payload,
};
use super::test_fixture::{ReferenceTestChainFormsPort, TestPortFaultMode};

/// Covers: CR-09@v4, LC-13@v4, BRANCH-CALL-UNSELECTED-MEMBER-IDENTIFIER@v3
/// Contract: when deps.members holds only Evm and call_chain_forms targets Pq, it refuses with PreEffectFailure, Unbound member context, UnselectedIdentifier { identifier: Pq }, and recovers both unconsumed move-only single-use attachments by move.
/// Arrange: ChainFormsCallDeps registering only Evm, Pq EncodeUnsignedIntentTranscript params, and a Fresh payload carrying both a DeploymentId SingleUseWrapper and a PqPureMlDsa87 ClaimVoucherProduct.
/// Act: invoke call_chain_forms for ChainFormsIdentifier::Pq.
/// Assert: returned error equals the whole expected ChainFormsError including both recovered single-use inputs under constant-time equality.
#[test]
fn call_chain_forms_refuses_unselected_member_and_recovers_single_use_inputs() {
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
    let mut alloc_bytes = vec![1_u8; VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES];
    alloc_bytes[1..].fill(0xA7);
    let alloc_form = DeploymentIdFormDescriptor::CanonicalBytes64.single_use_form_descriptor();
    let alloc_input = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: alloc_form,
        material: SingleUseMaterial::Public(alloc_bytes.clone()),
    })
    .expect("valid deployment allocation wrapper");
    let alloc_expected = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: alloc_form,
        material: SingleUseMaterial::Public(alloc_bytes),
    })
    .expect("expected deployment allocation wrapper");
    let voucher_input = build_claim_voucher_product(ClaimVoucherConstructorParamsOverrides {
        form_descriptor: Some(ClaimVoucherFormDescriptor::PqPureMlDsa87),
        view: None,
    });
    let voucher_expected = build_claim_voucher_product(ClaimVoucherConstructorParamsOverrides {
        form_descriptor: Some(ClaimVoucherFormDescriptor::PqPureMlDsa87),
        view: None,
    });
    let params = build_chain_forms_call_params(ChainFormsCallParamsOverrides {
        identifier: Some(ChainFormsIdentifier::Pq),
        operation_params: Some(ChainFormsOperationParams::EncodeUnsignedIntentTranscript(
            build_encode_unsigned_intent_transcript_params(
                EncodeUnsignedIntentTranscriptParamsOverrides {
                    expected_intent_transcript_form: Some(
                        ChainIntentTranscriptFormDescriptor::PqMlDsa87,
                    ),
                    ..EncodeUnsignedIntentTranscriptParamsOverrides::default()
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
                        single_use_attachments: Some(build_intent_single_use_attachments(
                            IntentSingleUseAttachmentsOverrides {
                                deployment_allocation: Some(
                                    IntentDeploymentAllocationAttachment::SingleUseAllocation(
                                        alloc_input,
                                    ),
                                ),
                                claim_voucher: Some(IntentClaimVoucherAttachment::ClaimVoucher(
                                    voucher_input,
                                )),
                            },
                        )),
                        ..EncodeUnsignedIntentTranscriptInputOverrides::default()
                    },
                ),
            )),
        )),
    });
    let expected_error = ChainFormsError::new(ChainFormsErrorParams {
        context: ChainFormsErrorContext {
            member: ChainFormsMemberContext::Unbound,
            operation: ChainFormsOperationKind::EncodeUnsignedIntentTranscript,
            stage_key: ChainFormsStageKeyContext::Bound(stage_key),
        },
        classification: ChainFormsFailureClassification::PreEffectRecovered {
            disposition: ChainFormsPreEffectDisposition::PreEffectFailure,
            cause: ChainFormsPreEffectCause::UnselectedIdentifier {
                identifier: ChainFormsIdentifier::Pq,
            },
            unconsumed_inputs: vec![
                ChainFormsSingleUseInput::BoundaryWrapper(alloc_expected),
                ChainFormsSingleUseInput::ClaimVoucher(voucher_expected),
            ],
        },
    });

    // Act
    let actual_error = call_chain_forms(&deps, params, payload).unwrap_err();

    // Assert
    assert_eq!(actual_error, expected_error);
    let recovered = actual_error.into_unconsumed_single_use_inputs();
    assert_eq!(recovered.len(), 2);
} // call_chain_forms_refuses_unselected_member_and_recovers_single_use_inputs

/// Covers: CR-09@v4, LC-13@v4, BRANCH-CALL-STATELESS-RESUME-BY-KEY-REFUSED@v3
/// Contract: when a registered PureStatelessTransform member receives ChainFormsInvocationEnvelope::ResumeByKey, call_chain_forms refuses fail-closed with PreEffectFailure, Selected(identifier), Bound(stage_key), KeyPayloadMismatch, and zero unconsumed single-use inputs.
/// Arrange: ChainFormsCallDeps registering a Pq member configured with TestPortFaultMode::WrongErrorDisposition (which returns SettledPostEffectFailure if reached), Pq DerivePrincipal params, and a ResumeByKey payload.
/// Act: invoke call_chain_forms with ResumeByKey.
/// Assert: returned error equals the whole expected PreEffectFailure KeyPayloadMismatch ChainFormsError without dispatching to the member.
#[test]
fn call_chain_forms_refuses_stateless_resume_by_key_before_member_dispatch() {
    // Arrange
    let pq_member: Arc<dyn IChainFormsPort> = Arc::new(ReferenceTestChainFormsPort::with_fault(
        ChainFormsIdentifier::Pq,
        TestPortFaultMode::WrongErrorDisposition,
    ));
    let deps = build_chain_forms_call_deps(
        BTreeMap::from([(ChainFormsIdentifier::Pq, pq_member)]),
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
        envelope: Some(ChainFormsInvocationEnvelope::ResumeByKey),
    });
    let expected_error = ChainFormsError::new(ChainFormsErrorParams {
        context: ChainFormsErrorContext {
            member: ChainFormsMemberContext::Selected(ChainFormsIdentifier::Pq),
            operation: ChainFormsOperationKind::DerivePrincipal,
            stage_key: ChainFormsStageKeyContext::Bound(stage_key),
        },
        classification: ChainFormsFailureClassification::WithoutInputRecovery {
            disposition: ChainFormsDisposition::PreEffectFailure,
            cause: ChainFormsErrorCause::RefusalDetail(ChainFormsRefusalDetail::KeyPayloadMismatch),
        },
    });

    // Act
    let actual_error = call_chain_forms(&deps, params, payload).unwrap_err();

    // Assert
    assert_eq!(actual_error, expected_error);
} // call_chain_forms_refuses_stateless_resume_by_key_before_member_dispatch

/// Covers: CR-09@v4, LC-13@v4, BRANCH-CALL-OPERATION-OR-SLOT-DESCRIPTOR-MISMATCH@v4
/// Contract: when Fresh(input) disagrees with operation_params in outer variant, missing RotationGuardedMlDsa87 attachment on RotatePqKeyCommitment, mismatched SignedIntentFormDescriptor on ExtractSignedIntentTranscript, or mismatched registry_contract / registrant_pq_key_commitment on RecipientPopRegistration, call_chain_forms fails with ValueRefusal, ReceiptFormRefusal naming the leading mismatched ChainFormsInputSlot, and recovers all single-use inputs by move.
/// Arrange: registered Evm compliant member and Pq member configured with TestPortFaultMode::WrongErrorDisposition (which returns SettledPostEffectFailure if reached), (1) Pq ExtractSignedIntentTranscript params paired with an EvmEip712 SignedIntentProduct, (2) Pq RotatePqKeyCommitment unsigned-intent params paired with an Unattached PqKeyCommitment slot and an unexpected ClaimVoucherProduct, (3) Evm RecipientPopRegistration params paired with a 64-byte ProtocolBytes64 registry_contract, and (4) Evm RecipientPopRegistration params paired with a RotationGuardedMlDsa87 registrant_pq_key_commitment.
/// Act: invoke call_chain_forms on all four mismatched Fresh payloads.
/// Assert: case (1) refuses pre-dispatch on SignedIntent and recovers the EvmEip712 SignedIntentProduct intact; case (2) refuses pre-dispatch on PqKeyCommitment (leading mismatched attachment ahead of ClaimVoucher) and recovers the ClaimVoucherProduct intact; case (3) refuses pre-dispatch on TargetContract; and case (4) refuses pre-dispatch on PqKeyCommitment.
#[test]
fn call_chain_forms_refuses_slot_descriptor_mismatches_in_declared_order_with_recovery() {
    // Arrange
    let evm_member: Arc<dyn IChainFormsPort> = Arc::new(ReferenceTestChainFormsPort::compliant(
        ChainFormsIdentifier::Evm,
    ));
    let pq_member: Arc<dyn IChainFormsPort> = Arc::new(ReferenceTestChainFormsPort::with_fault(
        ChainFormsIdentifier::Pq,
        TestPortFaultMode::WrongErrorDisposition,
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

    let mismatched_signed_in =
        build_signed_intent_product(SignedIntentConstructorParamsOverrides {
            form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
            view: None,
        });
    let mismatched_signed_expected =
        build_signed_intent_product(SignedIntentConstructorParamsOverrides {
            form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
            view: None,
        });
    let extract_params = build_chain_forms_call_params(ChainFormsCallParamsOverrides {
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
    let extract_payload = build_chain_forms_call_payload(ChainFormsCallPayloadOverrides {
        idempotency_key: Some(stage_key),
        envelope: Some(ChainFormsInvocationEnvelope::Fresh(
            ChainFormsInput::ExtractSignedIntentTranscript(
                build_extract_signed_intent_transcript_input(
                    ExtractSignedIntentTranscriptInputOverrides {
                        signed_intent: Some(mismatched_signed_in),
                    },
                ),
            ),
        )),
    });
    let expected_extract_err = ChainFormsError::new(ChainFormsErrorParams {
        context: ChainFormsErrorContext {
            member: ChainFormsMemberContext::Selected(ChainFormsIdentifier::Pq),
            operation: ChainFormsOperationKind::ExtractSignedIntentTranscript,
            stage_key: ChainFormsStageKeyContext::Bound(stage_key),
        },
        classification: ChainFormsFailureClassification::PreEffectRecovered {
            disposition: ChainFormsPreEffectDisposition::ValueRefusal,
            cause: ChainFormsPreEffectCause::ReceiptFormRefusal {
                expected_slot: ChainFormsInputSlot::SignedIntent,
            },
            unconsumed_inputs: vec![ChainFormsSingleUseInput::SignedIntent(
                mismatched_signed_expected,
            )],
        },
    });

    let pq_plan = build_chain_forms_plan_params(ChainFormsPlanParamsOverrides {
        expected_chain_forms: Some(ChainFormsIdentifier::Pq),
        release_compatibility_form: Some(ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly),
        ..ChainFormsPlanParamsOverrides::default()
    });
    let rotate_params = build_chain_forms_call_params(ChainFormsCallParamsOverrides {
        identifier: Some(ChainFormsIdentifier::Pq),
        operation_params: Some(ChainFormsOperationParams::EncodeUnsignedIntentTranscript(
            build_encode_unsigned_intent_transcript_params(
                EncodeUnsignedIntentTranscriptParamsOverrides {
                    plan_params: Some(pq_plan),
                    input_forms: Some(build_chain_unsigned_intent_input_forms(
                        ChainUnsignedIntentInputFormsOverrides {
                            word_layout: Some(ChainWordLayout::PqWords512),
                            action_kind: Some(IntentActionKind::RotatePqKeyCommitment),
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
    let voucher_in = build_claim_voucher_product(ClaimVoucherConstructorParamsOverrides {
        form_descriptor: Some(ClaimVoucherFormDescriptor::PqPureMlDsa87),
        view: None,
    });
    let voucher_expected = build_claim_voucher_product(ClaimVoucherConstructorParamsOverrides {
        form_descriptor: Some(ClaimVoucherFormDescriptor::PqPureMlDsa87),
        view: None,
    });
    let rotate_payload = build_chain_forms_call_payload(ChainFormsCallPayloadOverrides {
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
                        action_kind: Some(IntentActionKind::RotatePqKeyCommitment),
                        protocol_attachments: Some(build_intent_protocol_attachments(
                            IntentProtocolAttachmentsOverrides {
                                pq_key_commitment: Some(IntentPqCommitmentAttachment::Unattached),
                                ..IntentProtocolAttachmentsOverrides::default()
                            },
                        )),
                        single_use_attachments: Some(build_intent_single_use_attachments(
                            IntentSingleUseAttachmentsOverrides {
                                deployment_allocation: Some(
                                    IntentDeploymentAllocationAttachment::Absent,
                                ),
                                claim_voucher: Some(IntentClaimVoucherAttachment::ClaimVoucher(
                                    voucher_in,
                                )),
                            },
                        )),
                        ..EncodeUnsignedIntentTranscriptInputOverrides::default()
                    },
                ),
            )),
        )),
    });
    let expected_rotate_err = ChainFormsError::new(ChainFormsErrorParams {
        context: ChainFormsErrorContext {
            member: ChainFormsMemberContext::Selected(ChainFormsIdentifier::Pq),
            operation: ChainFormsOperationKind::EncodeUnsignedIntentTranscript,
            stage_key: ChainFormsStageKeyContext::Bound(stage_key),
        },
        classification: ChainFormsFailureClassification::PreEffectRecovered {
            disposition: ChainFormsPreEffectDisposition::ValueRefusal,
            cause: ChainFormsPreEffectCause::ReceiptFormRefusal {
                expected_slot: ChainFormsInputSlot::PqKeyCommitment,
            },
            unconsumed_inputs: vec![ChainFormsSingleUseInput::ClaimVoucher(voucher_expected)],
        },
    });

    let pop_params = build_chain_forms_call_params(ChainFormsCallParamsOverrides {
        identifier: Some(ChainFormsIdentifier::Evm),
        operation_params: Some(ChainFormsOperationParams::EncodeStatementTranscript(
            build_encode_statement_transcript_params(EncodeStatementTranscriptParamsOverrides {
                expected_transcript_form: Some(
                    ChainStatementTranscriptFormDescriptor::RecipientPop(
                        ChainPopTranscriptFormDescriptor::EvmClassicalSchnorr,
                    ),
                ),
                ..EncodeStatementTranscriptParamsOverrides::default()
            }),
        )),
    });
    let pop_bad_registry_payload = build_chain_forms_call_payload(ChainFormsCallPayloadOverrides {
        idempotency_key: Some(stage_key),
        envelope: Some(ChainFormsInvocationEnvelope::Fresh(
            ChainFormsInput::EncodeStatementTranscript(
                EncodeStatementTranscriptInput::RecipientPopRegistration(
                    build_recipient_pop_transcript_input(RecipientPopTranscriptInputOverrides {
                        registry_contract: Some(build_principal_id(
                            PrincipalIdConstructorParamsOverrides {
                                form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                                view: Some(PrincipalIdView::ProtocolBytes64(
                                    ProtocolBytes64PrincipalView {
                                        bytes: [0x66; BYTES64_IDENTIFIER_BYTES],
                                    },
                                )),
                            },
                        )),
                        ..RecipientPopTranscriptInputOverrides::default()
                    }),
                ),
            ),
        )),
    });
    let pop_bad_pq_payload = build_chain_forms_call_payload(ChainFormsCallPayloadOverrides {
        idempotency_key: Some(stage_key),
        envelope: Some(ChainFormsInvocationEnvelope::Fresh(
            ChainFormsInput::EncodeStatementTranscript(
                EncodeStatementTranscriptInput::RecipientPopRegistration(
                    build_recipient_pop_transcript_input(RecipientPopTranscriptInputOverrides {
                        registrant_pq_key_commitment: Some(build_pq_key_commitment(
                            PqKeyCommitmentConstructorParamsOverrides {
                                form_descriptor: Some(
                                    PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
                                ),
                                view: None,
                            },
                        )),
                        ..RecipientPopTranscriptInputOverrides::default()
                    }),
                ),
            ),
        )),
    });
    let expected_pop_registry_err = ChainFormsError::new(ChainFormsErrorParams {
        context: ChainFormsErrorContext {
            member: ChainFormsMemberContext::Selected(ChainFormsIdentifier::Evm),
            operation: ChainFormsOperationKind::EncodeStatementTranscript,
            stage_key: ChainFormsStageKeyContext::Bound(stage_key),
        },
        classification: ChainFormsFailureClassification::WithoutInputRecovery {
            disposition: ChainFormsDisposition::ValueRefusal,
            cause: ChainFormsErrorCause::RefusalDetail(
                ChainFormsRefusalDetail::ReceiptFormRefusal {
                    expected_slot: ChainFormsInputSlot::TargetContract,
                },
            ),
        },
    });
    let expected_pop_pq_err = ChainFormsError::new(ChainFormsErrorParams {
        context: ChainFormsErrorContext {
            member: ChainFormsMemberContext::Selected(ChainFormsIdentifier::Evm),
            operation: ChainFormsOperationKind::EncodeStatementTranscript,
            stage_key: ChainFormsStageKeyContext::Bound(stage_key),
        },
        classification: ChainFormsFailureClassification::WithoutInputRecovery {
            disposition: ChainFormsDisposition::ValueRefusal,
            cause: ChainFormsErrorCause::RefusalDetail(
                ChainFormsRefusalDetail::ReceiptFormRefusal {
                    expected_slot: ChainFormsInputSlot::PqKeyCommitment,
                },
            ),
        },
    });

    // Act
    let actual_extract_err = call_chain_forms(&deps, extract_params, extract_payload).unwrap_err();
    let actual_rotate_err = call_chain_forms(&deps, rotate_params, rotate_payload).unwrap_err();
    let actual_pop_registry_err =
        call_chain_forms(&deps, pop_params, pop_bad_registry_payload).unwrap_err();
    let actual_pop_pq_err = call_chain_forms(&deps, pop_params, pop_bad_pq_payload).unwrap_err();

    // Assert
    assert_eq!(actual_extract_err, expected_extract_err);
    assert_eq!(actual_rotate_err, expected_rotate_err);
    assert_eq!(actual_pop_registry_err, expected_pop_registry_err);
    assert_eq!(actual_pop_pq_err, expected_pop_pq_err);
} // call_chain_forms_refuses_slot_descriptor_mismatches_in_declared_order_with_recovery
