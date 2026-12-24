//! Unit tests for [`super`] explicit-`IntentNonce` unsigned/signed intent boundary types, move-only single-use attachment custody and pre-effect recovery, and form-descriptor-only `Debug` rendering.

use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseCommitMode, SingleUseCommitParams,
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_public_single_use_wrapper,
};
use protocol_products::compatibility_suite::{
    DeploymentHashCardConstructorParamsOverrides,
    ReleaseCompatibilitySetConstructorParamsOverrides, build_deployment_hash_card_product,
    build_release_compatibility_set_product,
};
use protocol_products::deployment_identity::{
    ContentTermsProductConstructorParamsOverrides, PaymentAssetIdConstructorParamsOverrides,
    build_content_terms_product, build_payment_asset_id,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace,
    ClaimVoucherConstructorParamsOverrides, ClaimVoucherFormDescriptor, IntentActionKind,
    SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor, build_caip2_chain_id,
    build_claim_voucher_product, build_signed_intent_product,
};
use protocol_products::key_commitment::{
    PqKeyCommitmentConstructorParamsOverrides, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
    build_pq_key_commitment,
};

use crate::declaration::{
    ChainFormsIdentifier, ChainFormsOperationKind, ChainIntentTranscriptFormDescriptor,
    ChainStatementTranscriptConstructorParamsOverrides, ChainWordLayout,
    build_chain_statement_transcript_product,
};
use crate::error::{
    ChainFormsError, ChainFormsErrorContext, ChainFormsErrorParams,
    ChainFormsFailureClassification, ChainFormsInputSlot, ChainFormsMemberContext,
    ChainFormsPreEffectCause, ChainFormsPreEffectDisposition, ChainFormsSingleUseInput,
    ChainFormsStageKeyContext,
};

use super::test::DeterministicTestChainFormsPort;
use super::{
    AssembleSignedIntentInputOverrides, EncodeUnsignedIntentTranscriptInputOverrides,
    EncodeUnsignedIntentTranscriptInvocationEnvelope,
    EncodeUnsignedIntentTranscriptParamsOverrides, EncodeUnsignedIntentTranscriptPayloadOverrides,
    ExtractSignedIntentTranscriptInputOverrides, ExtractSignedIntentTranscriptInvocationEnvelope,
    ExtractSignedIntentTranscriptParamsOverrides, ExtractSignedIntentTranscriptPayloadOverrides,
    IChainFormsPort, IntentClaimVoucherAttachment, IntentContentTermsAttachment,
    IntentDeploymentAllocationAttachment, IntentHashCardAttachment, IntentPaymentAssetAttachment,
    IntentPqCommitmentAttachment, IntentProtocolAttachmentsOverrides, IntentReleaseSetAttachment,
    IntentSignerKeyCommitmentInput, IntentSingleUseAttachmentsOverrides,
    IntentStatementTranscriptAttachment, build_assemble_signed_intent_input,
    build_encode_unsigned_intent_transcript_input, build_encode_unsigned_intent_transcript_params,
    build_encode_unsigned_intent_transcript_payload, build_extract_signed_intent_transcript_input,
    build_extract_signed_intent_transcript_params, build_extract_signed_intent_transcript_payload,
    build_intent_protocol_attachments, build_intent_single_use_attachments,
};

/// Covers: LC-13, BS32, BS33@v2
/// Contract: EncodeUnsignedIntentTranscriptPayload and IntentSingleUseAttachments render form-descriptor-only Debug diagnostics without raw marker bytes, return unconsumed move-only attachments on Ok for single-commit settlement custody, and recover all unconsumed attachments inside ChainFormsError on pre-effect ValueRefusal.
/// Arrange: a Chain_PQ DeterministicTestChainFormsPort, one matching chainpq:512001 Fresh payload carrying both a DeploymentId SingleUseWrapper (with 64-byte ASCII marker payload) and a PqPureMlDsa87 ClaimVoucherProduct plus populated IntentProtocolAttachments, and one mismatched eip155:8453 Fresh payload carrying identical single-use attachments.
/// Act: format Debug on the matching payload, invoke encode_unsigned_intent_transcript for the matching Chain_PQ payload (committing both returned attachments under OutputEmission), and invoke encode_unsigned_intent_transcript for the mismatched eip155 payload.
/// Assert: Debug text contains "DeploymentId" and "PqPureMlDsa87" while omitting the raw ASCII marker, the Chain_PQ call returns PqWords512 / ChainPq with both single-use attachments committable once, and the mismatched call returns the whole expected ValueRefusal ChainFormsError carrying both unconsumed ChainFormsSingleUseInput items equal under constant-time PartialEq.
#[test]
fn unsigned_intent_single_use_attachments_preserve_move_custody_and_descriptor_only_debug() {
    // Arrange
    let pq_port: &dyn IChainFormsPort = &DeterministicTestChainFormsPort {
        member: ChainFormsIdentifier::Pq,
    };
    let marker_bytes = b"DEPLOYMENT_ALLOCATION_PROBE_64_BYTES_NEVER_RENDERED_IN_DEBUG_LOG";
    let allocation_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::DeploymentId,
        declared_byte_length: marker_bytes.len(),
    };
    let protocol_attachments =
        build_intent_protocol_attachments(IntentProtocolAttachmentsOverrides {
            release_compatibility_set: Some(IntentReleaseSetAttachment::AdmittedSet(
                build_release_compatibility_set_product(
                    ReleaseCompatibilitySetConstructorParamsOverrides::default(),
                ),
            )),
            hash_card: Some(IntentHashCardAttachment::HashCard(
                build_deployment_hash_card_product(
                    DeploymentHashCardConstructorParamsOverrides::default(),
                ),
            )),
            content_terms: Some(IntentContentTermsAttachment::Terms(
                build_content_terms_product(
                    ContentTermsProductConstructorParamsOverrides::default(),
                ),
            )),
            payment_asset: Some(IntentPaymentAssetAttachment::PaymentAsset(
                build_payment_asset_id(PaymentAssetIdConstructorParamsOverrides::default()),
            )),
            statement_transcript: Some(IntentStatementTranscriptAttachment::Transcript(
                build_chain_statement_transcript_product(
                    ChainStatementTranscriptConstructorParamsOverrides::default(),
                ),
            )),
            pq_key_commitment: Some(IntentPqCommitmentAttachment::PqCommitment(
                build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides {
                    form_descriptor: Some(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87),
                    ..PqKeyCommitmentConstructorParamsOverrides::default()
                }),
            )),
        });
    let pq_params = build_encode_unsigned_intent_transcript_params(
        EncodeUnsignedIntentTranscriptParamsOverrides {
            expected_intent_transcript_form: Some(ChainIntentTranscriptFormDescriptor::PqMlDsa87),
            ..EncodeUnsignedIntentTranscriptParamsOverrides::default()
        },
    );
    let matching_payload = build_encode_unsigned_intent_transcript_payload(
        EncodeUnsignedIntentTranscriptPayloadOverrides {
            envelope: Some(EncodeUnsignedIntentTranscriptInvocationEnvelope::Fresh(
                Box::new(build_encode_unsigned_intent_transcript_input(
                    EncodeUnsignedIntentTranscriptInputOverrides {
                        caip2_chain_id: Some(build_caip2_chain_id(
                            Caip2ChainIdConstructorParamsOverrides {
                                namespace: Some(Caip2ChainNamespace::ChainPq),
                                chain_id: Some(512_001),
                            },
                        )),
                        action_kind: Some(IntentActionKind::RegisterDeployment),
                        protocol_attachments: Some(protocol_attachments),
                        single_use_attachments: Some(build_intent_single_use_attachments(
                            IntentSingleUseAttachmentsOverrides {
                                deployment_allocation: Some(
                                    IntentDeploymentAllocationAttachment::SingleUseAllocation(
                                        build_public_single_use_wrapper(
                                            SingleUseWrapperConstructorParamsOverrides {
                                                form_descriptor: Some(allocation_form),
                                                material: Some(SingleUseMaterial::Public(
                                                    marker_bytes.to_vec(),
                                                )),
                                            },
                                        ),
                                    ),
                                ),
                                claim_voucher: Some(IntentClaimVoucherAttachment::ClaimVoucher(
                                    build_claim_voucher_product(
                                        ClaimVoucherConstructorParamsOverrides {
                                            form_descriptor: Some(
                                                ClaimVoucherFormDescriptor::PqPureMlDsa87,
                                            ),
                                            ..ClaimVoucherConstructorParamsOverrides::default()
                                        },
                                    ),
                                )),
                            },
                        )),
                        ..EncodeUnsignedIntentTranscriptInputOverrides::default()
                    },
                )),
            )),
            ..EncodeUnsignedIntentTranscriptPayloadOverrides::default()
        },
    );
    let mismatched_payload = build_encode_unsigned_intent_transcript_payload(
        EncodeUnsignedIntentTranscriptPayloadOverrides {
            envelope: Some(EncodeUnsignedIntentTranscriptInvocationEnvelope::Fresh(
                Box::new(build_encode_unsigned_intent_transcript_input(
                    EncodeUnsignedIntentTranscriptInputOverrides {
                        caip2_chain_id: Some(build_caip2_chain_id(
                            Caip2ChainIdConstructorParamsOverrides {
                                namespace: Some(Caip2ChainNamespace::Eip155),
                                chain_id: Some(8_453),
                            },
                        )),
                        single_use_attachments: Some(build_intent_single_use_attachments(
                            IntentSingleUseAttachmentsOverrides {
                                deployment_allocation: Some(
                                    IntentDeploymentAllocationAttachment::SingleUseAllocation(
                                        build_public_single_use_wrapper(
                                            SingleUseWrapperConstructorParamsOverrides {
                                                form_descriptor: Some(allocation_form),
                                                material: Some(SingleUseMaterial::Public(
                                                    marker_bytes.to_vec(),
                                                )),
                                            },
                                        ),
                                    ),
                                ),
                                claim_voucher: Some(IntentClaimVoucherAttachment::ClaimVoucher(
                                    build_claim_voucher_product(
                                        ClaimVoucherConstructorParamsOverrides {
                                            form_descriptor: Some(
                                                ClaimVoucherFormDescriptor::PqPureMlDsa87,
                                            ),
                                            ..ClaimVoucherConstructorParamsOverrides::default()
                                        },
                                    ),
                                )),
                            },
                        )),
                        ..EncodeUnsignedIntentTranscriptInputOverrides::default()
                    },
                )),
            )),
            ..EncodeUnsignedIntentTranscriptPayloadOverrides::default()
        },
    );
    let mismatched_stage_key = mismatched_payload.idempotency_key;

    // Act
    let payload_debug = format!("{matching_payload:?}");
    let ok_output = pq_port
        .encode_unsigned_intent_transcript(pq_params, matching_payload)
        .expect("matching Chain_PQ unsigned intent succeeds");
    let refusal_error = pq_port
        .encode_unsigned_intent_transcript(pq_params, mismatched_payload)
        .expect_err("eip155 CAIP-2 namespace on Chain_PQ member fails closed");

    // Assert
    assert!(payload_debug.contains("DeploymentId"));
    assert!(payload_debug.contains("PqPureMlDsa87"));
    assert!(!payload_debug.contains("DEPLOYMENT_ALLOCATION_PROBE_64_BYTES"));
    assert_eq!(ok_output.word_layout, ChainWordLayout::PqWords512);
    assert_eq!(ok_output.caip2_namespace, Caip2ChainNamespace::ChainPq);
    let IntentDeploymentAllocationAttachment::SingleUseAllocation(returned_alloc) = ok_output
        .returned_single_use_attachments
        .deployment_allocation
    else {
        panic!("expected SingleUseAllocation on Ok output");
    };
    let IntentClaimVoucherAttachment::ClaimVoucher(returned_voucher) =
        ok_output.returned_single_use_attachments.claim_voucher
    else {
        panic!("expected ClaimVoucher on Ok output");
    };
    let alloc_receipt = returned_alloc
        .commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::OutputEmission,
        })
        .expect("unconsumed allocation commits cleanly");
    let voucher_receipt = returned_voucher
        .commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::OutputEmission,
        })
        .expect("unconsumed claim voucher commits cleanly");
    assert_eq!(
        alloc_receipt.commit_mode,
        SingleUseCommitMode::OutputEmission
    );
    assert_eq!(
        voucher_receipt.commit_mode,
        SingleUseCommitMode::OutputEmission
    );

    let expected_error = ChainFormsError::new(ChainFormsErrorParams {
        context: ChainFormsErrorContext {
            member: ChainFormsMemberContext::Selected(ChainFormsIdentifier::Pq),
            operation: ChainFormsOperationKind::EncodeUnsignedIntentTranscript,
            stage_key: ChainFormsStageKeyContext::Bound(mismatched_stage_key),
        },
        classification: ChainFormsFailureClassification::PreEffectRecovered {
            disposition: ChainFormsPreEffectDisposition::ValueRefusal,
            cause: ChainFormsPreEffectCause::ReceiptFormRefusal {
                expected_slot: ChainFormsInputSlot::Caip2ChainId,
            },
            unconsumed_inputs: vec![
                ChainFormsSingleUseInput::BoundaryWrapper(build_public_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(allocation_form),
                        material: Some(SingleUseMaterial::Public(marker_bytes.to_vec())),
                    },
                )),
                ChainFormsSingleUseInput::ClaimVoucher(build_claim_voucher_product(
                    ClaimVoucherConstructorParamsOverrides {
                        form_descriptor: Some(ClaimVoucherFormDescriptor::PqPureMlDsa87),
                        ..ClaimVoucherConstructorParamsOverrides::default()
                    },
                )),
            ],
        },
    });
    assert_eq!(refusal_error, expected_error);
    let recovered = refusal_error.into_unconsumed_single_use_inputs();
    assert_eq!(
        recovered,
        vec![
            ChainFormsSingleUseInput::BoundaryWrapper(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(allocation_form),
                    material: Some(SingleUseMaterial::Public(marker_bytes.to_vec())),
                },
            )),
            ChainFormsSingleUseInput::ClaimVoucher(build_claim_voucher_product(
                ClaimVoucherConstructorParamsOverrides {
                    form_descriptor: Some(ClaimVoucherFormDescriptor::PqPureMlDsa87),
                    ..ClaimVoucherConstructorParamsOverrides::default()
                },
            )),
        ]
    );
} // unsigned_intent_single_use_attachments_preserve_move_custody_and_descriptor_only_debug

/// Covers: LC-13, BS32
/// Contract: AssembleSignedIntent and ExtractSignedIntentTranscript boundary types preserve CAIP-2 chainpq vs eip155 binding, pure ML-DSA-87 vs handshake signer commitments, and move-only single-use SignedIntentProduct custody across Ok extraction and pre-effect ReceiptFormRefusal recovery.
/// Arrange: an Evm AssembleSignedIntentInput with Handshake commitment, a Chain_PQ AssembleSignedIntentInput with PqAnchor commitment, a Chain_PQ DeterministicTestChainFormsPort, one matching PqNativeMlDsa87 ExtractSignedIntentTranscriptPayload, and one mismatched EvmEip712 ExtractSignedIntentTranscriptPayload.
/// Act: inspect the built Evm and Chain_PQ assembly inputs, invoke extract_signed_intent_transcript on the matching PqNativeMlDsa87 payload (then commit the returned SignedIntentProduct), and invoke extract_signed_intent_transcript on the mismatched EvmEip712 payload (then recover and commit the unconsumed SignedIntentProduct from ChainFormsError).
/// Assert: Evm assembly input carries Handshake while Chain_PQ carries PqAnchor MlDsa87, matching extraction returns PqMlDsa87 transcript + ChainPq summary + committable SignedIntentProduct, and mismatched extraction returns the whole expected ValueRefusal ChainFormsError recovering the unconsumed EvmEip712 SignedIntentProduct intact.
#[test]
fn signed_intent_assembly_and_extraction_preserve_single_nonce_custody_across_ok_and_refusal() {
    // Arrange
    let pq_port: &dyn IChainFormsPort = &DeterministicTestChainFormsPort {
        member: ChainFormsIdentifier::Pq,
    };
    let evm_assemble_input =
        build_assemble_signed_intent_input(AssembleSignedIntentInputOverrides::default());
    let pq_assemble_input =
        build_assemble_signed_intent_input(AssembleSignedIntentInputOverrides {
            intent_transcript: Some(crate::declaration::build_chain_intent_transcript_product(
                crate::declaration::ChainIntentTranscriptConstructorParamsOverrides {
                    form_descriptor: Some(ChainIntentTranscriptFormDescriptor::PqMlDsa87),
                    view: None,
                },
            )),
            ..AssembleSignedIntentInputOverrides::default()
        });
    let extract_pq_params = build_extract_signed_intent_transcript_params(
        ExtractSignedIntentTranscriptParamsOverrides {
            accepted_signed_intent_form: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
            ..ExtractSignedIntentTranscriptParamsOverrides::default()
        },
    );
    let matching_extract_payload = build_extract_signed_intent_transcript_payload(
        ExtractSignedIntentTranscriptPayloadOverrides {
            envelope: Some(ExtractSignedIntentTranscriptInvocationEnvelope::Fresh(
                build_extract_signed_intent_transcript_input(
                    ExtractSignedIntentTranscriptInputOverrides {
                        signed_intent: Some(build_signed_intent_product(
                            SignedIntentConstructorParamsOverrides {
                                form_descriptor: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
                                ..SignedIntentConstructorParamsOverrides::default()
                            },
                        )),
                    },
                ),
            )),
            ..ExtractSignedIntentTranscriptPayloadOverrides::default()
        },
    );
    let mismatched_extract_payload = build_extract_signed_intent_transcript_payload(
        ExtractSignedIntentTranscriptPayloadOverrides::default(),
    );
    let mismatched_stage_key = mismatched_extract_payload.idempotency_key;

    // Act
    let extracted_ok = pq_port
        .extract_signed_intent_transcript(extract_pq_params, matching_extract_payload)
        .expect("matching PqNativeMlDsa87 extraction succeeds");
    let ok_commit_receipt = extracted_ok
        .signed_intent
        .commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::OutputEmission,
        })
        .expect("returned SignedIntentProduct on Ok commits once");
    let extract_err = pq_port
        .extract_signed_intent_transcript(extract_pq_params, mismatched_extract_payload)
        .expect_err("EvmEip712 SignedIntentProduct on Pq member fails closed");

    // Assert
    assert!(matches!(
        evm_assemble_input.signer_key_commitment,
        IntentSignerKeyCommitmentInput::Handshake(_)
    ));
    assert!(matches!(
        pq_assemble_input.signer_key_commitment,
        IntentSignerKeyCommitmentInput::PqAnchor(_)
    ));
    assert_eq!(pq_assemble_input.signer_scheme, SignatureSchemeId::MlDsa87);
    assert_eq!(
        extracted_ok.intent_transcript_form,
        ChainIntentTranscriptFormDescriptor::PqMlDsa87
    );
    assert_eq!(
        extracted_ok.signer_summary.caip2_chain_id.namespace(),
        Caip2ChainNamespace::ChainPq
    );
    assert_eq!(
        extracted_ok.signer_summary.signer_scheme,
        SignatureSchemeId::MlDsa87
    );
    assert_eq!(
        ok_commit_receipt.commit_mode,
        SingleUseCommitMode::OutputEmission
    );

    let expected_err = ChainFormsError::new(ChainFormsErrorParams {
        context: ChainFormsErrorContext {
            member: ChainFormsMemberContext::Selected(ChainFormsIdentifier::Pq),
            operation: ChainFormsOperationKind::ExtractSignedIntentTranscript,
            stage_key: ChainFormsStageKeyContext::Bound(mismatched_stage_key),
        },
        classification: ChainFormsFailureClassification::PreEffectRecovered {
            disposition: ChainFormsPreEffectDisposition::ValueRefusal,
            cause: ChainFormsPreEffectCause::ReceiptFormRefusal {
                expected_slot: ChainFormsInputSlot::SignedIntent,
            },
            unconsumed_inputs: vec![ChainFormsSingleUseInput::SignedIntent(
                build_signed_intent_product(SignedIntentConstructorParamsOverrides::default()),
            )],
        },
    });
    assert_eq!(extract_err, expected_err);
    let mut recovered_inputs = extract_err.into_unconsumed_single_use_inputs();
    assert_eq!(recovered_inputs.len(), 1);
    let ChainFormsSingleUseInput::SignedIntent(recovered_intent) = recovered_inputs.remove(0)
    else {
        panic!("expected recovered SignedIntent single-use input");
    };
    assert_eq!(
        recovered_intent,
        build_signed_intent_product(SignedIntentConstructorParamsOverrides::default())
    );
    let recovered_commit = recovered_intent
        .commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::OutputEmission,
        })
        .expect("recovered SignedIntentProduct commits cleanly");
    assert_eq!(
        recovered_commit.commit_mode,
        SingleUseCommitMode::OutputEmission
    );
} // signed_intent_assembly_and_extraction_preserve_single_nonce_custody_across_ok_and_refusal
