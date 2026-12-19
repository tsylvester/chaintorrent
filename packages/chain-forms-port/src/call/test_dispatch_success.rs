//! Unit tests for [`super::call_chain_forms`] positive five-operation dispatch across registered `Evm` and `Pq` `dyn IChainFormsPort` collaborators.

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::single_use_wrapper::{
    SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParams,
};
use protocol_products::compatibility_suite::CompatibilityStatementFormDescriptor;
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, PrincipalIdFormDescriptor, VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, IntentActionKind,
    SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor, SignedIntentReceiptParams,
    build_caip2_chain_id, build_signed_intent_product,
};
use protocol_products::key_commitment::{
    PqKeyCommitmentConstructorParamsOverrides, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
    build_pq_key_commitment,
};

use crate::declaration::{
    ChainAssembleIntentInputFormsOverrides, ChainDeliveryTranscriptFormDescriptor,
    ChainFormsIdentifier, ChainIdentityFormDescriptor, ChainIntentSignerCommitmentForm,
    ChainIntentTranscriptConstructorParamsOverrides, ChainIntentTranscriptFormDescriptor,
    ChainIntentTranscriptReceiptParams, ChainStatementTranscriptFormDescriptor,
    ChainStatementTranscriptReceiptParams, ChainUnsignedIntentInputFormsOverrides, ChainWordLayout,
    DeploymentAllocationSlotExpectation, build_chain_assemble_intent_input_forms,
    build_chain_intent_transcript_product, build_chain_unsigned_intent_input_forms,
};
use crate::port::{
    AssembleSignedIntentInputOverrides, AssembleSignedIntentParamsOverrides, ChainFormsInput,
    ChainFormsInvocationEnvelope, ChainFormsOperationParams, ChainFormsOutput,
    DeliveryStatementTranscriptInputOverrides, DerivePrincipalInput,
    DerivePrincipalParamsOverrides, EncodeStatementTranscriptInput,
    EncodeStatementTranscriptParamsOverrides, EncodeUnsignedIntentTranscriptInputOverrides,
    EncodeUnsignedIntentTranscriptParamsOverrides, ExtractSignedIntentTranscriptInputOverrides,
    ExtractSignedIntentTranscriptParamsOverrides, IChainFormsPort, IntentClaimVoucherAttachment,
    IntentDeploymentAllocationAttachment, IntentSignerKeyCommitmentInput,
    IntentSingleUseAttachmentsOverrides, PqPrincipalBindingInputOverrides,
    StatementTranscriptBindingSummary, build_assemble_signed_intent_input,
    build_assemble_signed_intent_params, build_delivery_statement_transcript_input,
    build_derive_principal_params, build_encode_statement_transcript_params,
    build_encode_unsigned_intent_transcript_input, build_encode_unsigned_intent_transcript_params,
    build_extract_signed_intent_transcript_input, build_extract_signed_intent_transcript_params,
    build_intent_single_use_attachments, build_pq_principal_binding_input,
};

use super::call_chain_forms;
use super::mock::{
    ChainFormsCallDepsOverrides, ChainFormsCallParamsOverrides, ChainFormsCallPayloadOverrides,
    build_chain_forms_call_deps, build_chain_forms_call_params, build_chain_forms_call_payload,
};
use super::test_fixture::ReferenceTestChainFormsPort;

/// Covers: CR-09, LC-13, BRANCH-CALL-DISPATCH-DERIVE-PRINCIPAL-SUCCESS
/// Contract: when pre-decode slot-form acceptance succeeds for DerivePrincipal, call_chain_forms dispatches exclusively to the selected Pq member in a multi-member table and returns ChainFormsOutput::DerivePrincipal carrying a 64-byte ProtocolBytes64 principal and 512-bit PqWords512 layout.
/// Arrange: ChainFormsCallDeps registering both Evm and Pq compliant members, Pq DerivePrincipal params, and a Fresh PqNativePrincipal payload.
/// Act: invoke call_chain_forms for ChainFormsIdentifier::Pq.
/// Assert: output is ChainFormsOutput::DerivePrincipal with PqBytes64Native identity_form, PqWords512 word_layout, and ProtocolBytes64 derived_principal.
#[test]
fn call_chain_forms_dispatches_derive_principal_to_selected_pq_member() {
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
    let params = build_chain_forms_call_params(ChainFormsCallParamsOverrides {
        identifier: Some(ChainFormsIdentifier::Pq),
        operation_params: Some(ChainFormsOperationParams::DerivePrincipal(
            build_derive_principal_params(DerivePrincipalParamsOverrides {
                expected_identity_form: Some(ChainIdentityFormDescriptor::PqBytes64Native),
                expected_compatibility_form: Some(
                    CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                ),
                ..DerivePrincipalParamsOverrides::default()
            }),
        )),
    });
    let payload = build_chain_forms_call_payload(ChainFormsCallPayloadOverrides {
        envelope: Some(ChainFormsInvocationEnvelope::Fresh(
            ChainFormsInput::DerivePrincipal(DerivePrincipalInput::PqNativePrincipal(
                build_pq_principal_binding_input(PqPrincipalBindingInputOverrides::default()),
            )),
        )),
        ..ChainFormsCallPayloadOverrides::default()
    });

    // Act
    let output = call_chain_forms(&deps, params, payload).expect("Pq DerivePrincipal succeeds");

    // Assert
    assert!(matches!(output, ChainFormsOutput::DerivePrincipal(_)));
    if let ChainFormsOutput::DerivePrincipal(derived) = output {
        assert_eq!(
            derived.identity_form,
            ChainIdentityFormDescriptor::PqBytes64Native
        );
        assert_eq!(derived.word_layout, ChainWordLayout::PqWords512);
        assert_eq!(
            derived.derived_principal.form_descriptor(),
            PrincipalIdFormDescriptor::ProtocolBytes64
        );
    }
} // call_chain_forms_dispatches_derive_principal_to_selected_pq_member

/// Covers: CR-09, LC-13, BRANCH-CALL-DISPATCH-STATEMENT-TRANSCRIPT-SUCCESS
/// Contract: when pre-decode slot-form acceptance succeeds for EncodeStatementTranscript, call_chain_forms dispatches to the selected Evm member and wraps EncodeStatementTranscriptOutput carrying a receipt-valid ChainStatementTranscriptProduct and DeliverySettlement summary.
/// Arrange: ChainFormsCallDeps registering Evm and Pq, Evm ChainedSchnorr EncodeStatementTranscript params, and a Fresh DeliverySettlement payload.
/// Act: invoke call_chain_forms for ChainFormsIdentifier::Evm.
/// Assert: output is ChainFormsOutput::EncodeStatementTranscript with Delivery(EvmChainedSchnorr), EvmWords256, receipt-decodable transcript, and DeliverySettlement summary.
#[test]
fn call_chain_forms_dispatches_encode_statement_transcript_and_returns_verified_product() {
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
    let expected_form = ChainStatementTranscriptFormDescriptor::Delivery(
        ChainDeliveryTranscriptFormDescriptor::EvmChainedSchnorr,
    );
    let params = build_chain_forms_call_params(ChainFormsCallParamsOverrides {
        identifier: Some(ChainFormsIdentifier::Evm),
        operation_params: Some(ChainFormsOperationParams::EncodeStatementTranscript(
            build_encode_statement_transcript_params(EncodeStatementTranscriptParamsOverrides {
                expected_transcript_form: Some(expected_form),
                ..EncodeStatementTranscriptParamsOverrides::default()
            }),
        )),
    });
    let payload = build_chain_forms_call_payload(ChainFormsCallPayloadOverrides {
        envelope: Some(ChainFormsInvocationEnvelope::Fresh(
            ChainFormsInput::EncodeStatementTranscript(
                EncodeStatementTranscriptInput::DeliverySettlement(
                    build_delivery_statement_transcript_input(
                        DeliveryStatementTranscriptInputOverrides::default(),
                    ),
                ),
            ),
        )),
        ..ChainFormsCallPayloadOverrides::default()
    });

    // Act
    let output =
        call_chain_forms(&deps, params, payload).expect("Evm EncodeStatementTranscript succeeds");

    // Assert
    assert!(matches!(
        output,
        ChainFormsOutput::EncodeStatementTranscript(_)
    ));
    if let ChainFormsOutput::EncodeStatementTranscript(encoded) = output {
        assert_eq!(encoded.transcript_form, expected_form);
        assert_eq!(encoded.word_layout, ChainWordLayout::EvmWords256);
        assert!(
            encoded
                .transcript
                .decode_receipt(ChainStatementTranscriptReceiptParams {
                    accepted_form: expected_form,
                })
                .is_ok()
        );
        assert!(matches!(
            encoded.summary,
            StatementTranscriptBindingSummary::DeliverySettlement(_)
        ));
    }
} // call_chain_forms_dispatches_encode_statement_transcript_and_returns_verified_product

/// Covers: LC-13, BRANCH-CALL-DISPATCH-UNSIGNED-INTENT-SUCCESS
/// Contract: when pre-decode slot-form and borrow-only SingleUseWrapper checks succeed for EncodeUnsignedIntentTranscript, call_chain_forms dispatches to the selected Pq member and returns ChainFormsOutput::EncodeUnsignedIntentTranscript preserving the signature-free ChainIntentTranscriptProduct and unconsumed SingleUseWrapper by move.
/// Arrange: ChainFormsCallDeps registering Pq, Pq RegisterDeployment unsigned-intent params, and a Fresh payload carrying a canonical 65-byte DeploymentId SingleUseWrapper.
/// Act: invoke call_chain_forms for Pq RegisterDeployment.
/// Assert: output is ChainFormsOutput::EncodeUnsignedIntentTranscript with PqMlDsa87, PqWords512, ChainPq namespace, receipt-valid intent_transcript, and returned_single_use_attachments equal under constant-time PartialEq.
#[test]
fn call_chain_forms_dispatches_unsigned_intent_and_returns_unconsumed_single_use_attachment() {
    // Arrange
    let pq_member: Arc<dyn IChainFormsPort> = Arc::new(ReferenceTestChainFormsPort::compliant(
        ChainFormsIdentifier::Pq,
    ));
    let deps = build_chain_forms_call_deps(
        BTreeMap::from([(ChainFormsIdentifier::Pq, pq_member)]),
        ChainFormsCallDepsOverrides::default(),
    );
    let mut alloc_bytes = vec![1_u8; VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES];
    alloc_bytes[1..].fill(0xC4);
    let alloc_form = DeploymentIdFormDescriptor::CanonicalBytes64.single_use_form_descriptor();
    let alloc_in = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: alloc_form,
        material: SingleUseMaterial::Public(alloc_bytes.clone()),
    })
    .expect("valid deployment allocation wrapper");
    let alloc_expected = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: alloc_form,
        material: SingleUseMaterial::Public(alloc_bytes),
    })
    .expect("expected deployment allocation wrapper");
    let params = build_chain_forms_call_params(ChainFormsCallParamsOverrides {
        identifier: Some(ChainFormsIdentifier::Pq),
        operation_params: Some(ChainFormsOperationParams::EncodeUnsignedIntentTranscript(
            build_encode_unsigned_intent_transcript_params(
                EncodeUnsignedIntentTranscriptParamsOverrides {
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
                    ..EncodeUnsignedIntentTranscriptParamsOverrides::default()
                },
            ),
        )),
    });
    let payload = build_chain_forms_call_payload(ChainFormsCallPayloadOverrides {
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
                                        alloc_in,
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
        ..ChainFormsCallPayloadOverrides::default()
    });
    let expected_attachments =
        build_intent_single_use_attachments(IntentSingleUseAttachmentsOverrides {
            deployment_allocation: Some(IntentDeploymentAllocationAttachment::SingleUseAllocation(
                alloc_expected,
            )),
            claim_voucher: Some(IntentClaimVoucherAttachment::Absent),
        });

    // Act
    let output = call_chain_forms(&deps, params, payload)
        .expect("Pq EncodeUnsignedIntentTranscript succeeds");

    // Assert
    assert!(matches!(
        output,
        ChainFormsOutput::EncodeUnsignedIntentTranscript(_)
    ));
    if let ChainFormsOutput::EncodeUnsignedIntentTranscript(unsigned) = output {
        assert_eq!(
            unsigned.intent_transcript_form,
            ChainIntentTranscriptFormDescriptor::PqMlDsa87
        );
        assert_eq!(unsigned.word_layout, ChainWordLayout::PqWords512);
        assert_eq!(unsigned.caip2_namespace, Caip2ChainNamespace::ChainPq);
        assert!(
            unsigned
                .intent_transcript
                .decode_receipt(ChainIntentTranscriptReceiptParams {
                    accepted_form: ChainIntentTranscriptFormDescriptor::PqMlDsa87,
                })
                .is_ok()
        );
        assert_eq!(
            unsigned.returned_single_use_attachments,
            expected_attachments
        );
    }
} // call_chain_forms_dispatches_unsigned_intent_and_returns_unconsumed_single_use_attachment

/// Covers: LC-13, BRANCH-CALL-DISPATCH-ASSEMBLE-SIGNED-INTENT-SUCCESS
/// Contract: when pre-decode slot-form acceptance succeeds for AssembleSignedIntent, call_chain_forms dispatches to the selected Pq member and returns ChainFormsOutput::AssembleSignedIntent carrying a receipt-valid move-only PqNativeMlDsa87 SignedIntentProduct.
/// Arrange: ChainFormsCallDeps registering Pq, Pq MlDsa87 Lock AssembleSignedIntent params, and a Fresh payload carrying a PqMlDsa87 ChainIntentTranscriptProduct, InitialMlDsa87Anchor PqKeyCommitment, and MlDsa87 signature bytes.
/// Act: invoke call_chain_forms for Pq AssembleSignedIntent.
/// Assert: output is ChainFormsOutput::AssembleSignedIntent with PqNativeMlDsa87, MlDsa87 signer_scheme, and receipt-valid signed_intent.
#[test]
fn call_chain_forms_dispatches_assemble_signed_intent_and_returns_move_only_product() {
    // Arrange
    let pq_member: Arc<dyn IChainFormsPort> = Arc::new(ReferenceTestChainFormsPort::compliant(
        ChainFormsIdentifier::Pq,
    ));
    let deps = build_chain_forms_call_deps(
        BTreeMap::from([(ChainFormsIdentifier::Pq, pq_member)]),
        ChainFormsCallDepsOverrides::default(),
    );
    let params = build_chain_forms_call_params(ChainFormsCallParamsOverrides {
        identifier: Some(ChainFormsIdentifier::Pq),
        operation_params: Some(ChainFormsOperationParams::AssembleSignedIntent(
            build_assemble_signed_intent_params(AssembleSignedIntentParamsOverrides {
                input_forms: Some(build_chain_assemble_intent_input_forms(
                    ChainAssembleIntentInputFormsOverrides {
                        intent_transcript_form: Some(
                            ChainIntentTranscriptFormDescriptor::PqMlDsa87,
                        ),
                        action_kind: Some(IntentActionKind::Lock),
                        signer_scheme: Some(SignatureSchemeId::MlDsa87),
                        signer_commitment_form: Some(ChainIntentSignerCommitmentForm::PqAnchor(
                            PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                        )),
                        ..ChainAssembleIntentInputFormsOverrides::default()
                    },
                )),
                expected_signed_intent_form: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
                ..AssembleSignedIntentParamsOverrides::default()
            }),
        )),
    });
    let payload = build_chain_forms_call_payload(ChainFormsCallPayloadOverrides {
        envelope: Some(ChainFormsInvocationEnvelope::Fresh(
            ChainFormsInput::AssembleSignedIntent(build_assemble_signed_intent_input(
                AssembleSignedIntentInputOverrides {
                    intent_transcript: Some(build_chain_intent_transcript_product(
                        ChainIntentTranscriptConstructorParamsOverrides {
                            form_descriptor: Some(ChainIntentTranscriptFormDescriptor::PqMlDsa87),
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
                    signer_scheme: Some(SignatureSchemeId::MlDsa87),
                    ..AssembleSignedIntentInputOverrides::default()
                },
            )),
        )),
        ..ChainFormsCallPayloadOverrides::default()
    });

    // Act
    let output =
        call_chain_forms(&deps, params, payload).expect("Pq AssembleSignedIntent succeeds");

    // Assert
    assert!(matches!(output, ChainFormsOutput::AssembleSignedIntent(_)));
    if let ChainFormsOutput::AssembleSignedIntent(assembled) = output {
        assert_eq!(
            assembled.signed_intent_form,
            SignedIntentFormDescriptor::PqNativeMlDsa87
        );
        assert_eq!(assembled.signer_scheme, SignatureSchemeId::MlDsa87);
        assert!(
            assembled
                .signed_intent
                .decode_receipt(SignedIntentReceiptParams {
                    accepted_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
                })
                .is_ok()
        );
    }
} // call_chain_forms_dispatches_assemble_signed_intent_and_returns_move_only_product

/// Covers: LC-13, BRANCH-CALL-DISPATCH-EXTRACT-SIGNED-INTENT-SUCCESS
/// Contract: when pre-decode slot-form acceptance succeeds for ExtractSignedIntentTranscript, call_chain_forms dispatches to the selected Evm member and returns ChainFormsOutput::ExtractSignedIntentTranscript preserving the extracted unsigned ChainIntentTranscriptProduct and unconsumed move-only SignedIntentProduct.
/// Arrange: ChainFormsCallDeps registering Evm, Evm ExtractSignedIntentTranscript params, and a Fresh payload carrying an EvmEip712 SignedIntentProduct.
/// Act: invoke call_chain_forms for Evm ExtractSignedIntentTranscript.
/// Assert: output is ChainFormsOutput::ExtractSignedIntentTranscript with EvmEip712, EvmWords256, receipt-valid intent_transcript, and returned signed_intent equal to the input twin under constant-time PartialEq.
#[test]
fn call_chain_forms_dispatches_extract_signed_intent_and_preserves_signed_intent_custody() {
    // Arrange
    let evm_member: Arc<dyn IChainFormsPort> = Arc::new(ReferenceTestChainFormsPort::compliant(
        ChainFormsIdentifier::Evm,
    ));
    let deps = build_chain_forms_call_deps(
        BTreeMap::from([(ChainFormsIdentifier::Evm, evm_member)]),
        ChainFormsCallDepsOverrides::default(),
    );
    let signed_in = build_signed_intent_product(SignedIntentConstructorParamsOverrides {
        form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
        view: None,
    });
    let signed_expected = build_signed_intent_product(SignedIntentConstructorParamsOverrides {
        form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
        view: None,
    });
    let params = build_chain_forms_call_params(ChainFormsCallParamsOverrides {
        identifier: Some(ChainFormsIdentifier::Evm),
        operation_params: Some(ChainFormsOperationParams::ExtractSignedIntentTranscript(
            build_extract_signed_intent_transcript_params(
                ExtractSignedIntentTranscriptParamsOverrides::default(),
            ),
        )),
    });
    let payload = build_chain_forms_call_payload(ChainFormsCallPayloadOverrides {
        envelope: Some(ChainFormsInvocationEnvelope::Fresh(
            ChainFormsInput::ExtractSignedIntentTranscript(
                build_extract_signed_intent_transcript_input(
                    ExtractSignedIntentTranscriptInputOverrides {
                        signed_intent: Some(signed_in),
                    },
                ),
            ),
        )),
        ..ChainFormsCallPayloadOverrides::default()
    });

    // Act
    let output = call_chain_forms(&deps, params, payload)
        .expect("Evm ExtractSignedIntentTranscript succeeds");

    // Assert
    assert!(matches!(
        output,
        ChainFormsOutput::ExtractSignedIntentTranscript(_)
    ));
    if let ChainFormsOutput::ExtractSignedIntentTranscript(extracted) = output {
        assert_eq!(
            extracted.intent_transcript_form,
            ChainIntentTranscriptFormDescriptor::EvmEip712
        );
        assert_eq!(extracted.word_layout, ChainWordLayout::EvmWords256);
        assert!(
            extracted
                .intent_transcript
                .decode_receipt(ChainIntentTranscriptReceiptParams {
                    accepted_form: ChainIntentTranscriptFormDescriptor::EvmEip712,
                })
                .is_ok()
        );
        assert_eq!(extracted.signed_intent, signed_expected);
    }
} // call_chain_forms_dispatches_extract_signed_intent_and_preserves_signed_intent_custody
