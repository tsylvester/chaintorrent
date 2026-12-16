//! Unit tests proving `AssembleSignedIntent` and `ExtractSignedIntentTranscript` acceptance and refusals (`BRANCH-ACCEPT-ASSEMBLE-INTENT-*`, `BRANCH-ACCEPT-EXTRACT-INTENT-*`).

use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
};
use boundary_wrappers::single_use_wrapper::{
    MIN_SINGLE_USE_BYTE_LENGTH, PublicSingleUseMaterialKind, SingleUseFormDescriptor,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, IntentActionKind, MAX_EVM_SIGNED_INTENT_ENCODED_BYTES,
    MAX_PQ_SIGNED_INTENT_ENCODED_BYTES, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
};

use crate::declaration::{
    ChainAssembleIntentInputFormsOverrides, ChainExtractIntentInputFormsOverrides,
    ChainFormsIdentifier, ChainFormsOperationInputForms, ChainFormsOperationOutputForms,
    ChainIntentSignerCommitmentForm, ChainIntentTranscriptFormDescriptor, ChainWordLayout,
    PQ_CHAIN_FORMS_DECLARATION, build_chain_assemble_intent_input_forms,
    build_chain_extract_intent_input_forms,
};

use super::{
    ChainFormsAcceptanceDepsOverrides, ChainFormsAcceptanceParamsOverrides,
    ChainFormsAcceptancePayloadOverrides, ChainFormsAcceptanceSlot, ChainFormsCompositionRefusal,
    ChainFormsSingleUseInspection, accept_chain_forms, build_chain_forms_acceptance_deps,
    build_chain_forms_acceptance_params, build_chain_forms_acceptance_payload,
};

/// Covers: IC-05, LC04, BS33, BRANCH-ACCEPT-ASSEMBLE-INTENT-TRANSCRIPT-OR-SIGNER-REFUSAL, BRANCH-ACCEPT-ASSEMBLE-INTENT-SINGLE-USE-REFUSAL, BRANCH-ACCEPT-ASSEMBLE-INTENT-VALID
/// Contract: AssembleSignedIntent enforces unsigned transcript agreement, word layout, CAIP-2 namespace, principal widths, ML-DSA-87-only rotation and Chain_PQ signer authority, signer key-commitment compatibility, and SignedIntent single-use wrapper bounds across Evm and Pq.
/// Arrange: Evm and Pq params paired with ChainAssembleIntentInputForms varying transcript form, layout, namespace, principal width, signer_scheme, signer_commitment_form, and single_use_inspection.
/// Act: invoke accept_chain_forms across each refusal and valid case.
/// Assert: refuses transcript, layout, namespace, width, signer-authority, commitment-form, secret-wrapper, and out-of-range public-wrapper inputs, and returns Ok(AssembledSignedIntent(EvmEip712 | PqNativeMlDsa87)) on valid inputs.
#[test]
fn accept_chain_forms_validates_and_refuses_assemble_signed_intent_slots_and_wrappers() {
    // Arrange
    let deps = build_chain_forms_acceptance_deps(ChainFormsAcceptanceDepsOverrides);
    let evm_params =
        build_chain_forms_acceptance_params(ChainFormsAcceptanceParamsOverrides::default());
    let pq_params = build_chain_forms_acceptance_params(ChainFormsAcceptanceParamsOverrides {
        declaration: Some(PQ_CHAIN_FORMS_DECLARATION),
        ..ChainFormsAcceptanceParamsOverrides::default()
    });
    let bad_pq_intent_wrapper = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: MAX_PQ_SIGNED_INTENT_ENCODED_BYTES + 1,
    };

    // Act
    let transcript_err = accept_chain_forms(
        &deps,
        evm_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(ChainFormsOperationInputForms::AssembleSignedIntent(
                build_chain_assemble_intent_input_forms(ChainAssembleIntentInputFormsOverrides {
                    intent_transcript_form: Some(ChainIntentTranscriptFormDescriptor::PqMlDsa87),
                    ..ChainAssembleIntentInputFormsOverrides::default()
                }),
            )),
            ..ChainFormsAcceptancePayloadOverrides::default()
        }),
    );
    let layout_err = accept_chain_forms(
        &deps,
        evm_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(ChainFormsOperationInputForms::AssembleSignedIntent(
                build_chain_assemble_intent_input_forms(ChainAssembleIntentInputFormsOverrides {
                    word_layout: Some(ChainWordLayout::PqWords512),
                    ..ChainAssembleIntentInputFormsOverrides::default()
                }),
            )),
            ..ChainFormsAcceptancePayloadOverrides::default()
        }),
    );
    let namespace_err = accept_chain_forms(
        &deps,
        evm_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(ChainFormsOperationInputForms::AssembleSignedIntent(
                build_chain_assemble_intent_input_forms(ChainAssembleIntentInputFormsOverrides {
                    caip2_namespace: Some(Caip2ChainNamespace::ChainPq),
                    ..ChainAssembleIntentInputFormsOverrides::default()
                }),
            )),
            ..ChainFormsAcceptancePayloadOverrides::default()
        }),
    );
    let principal_err = accept_chain_forms(
        &deps,
        evm_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(ChainFormsOperationInputForms::AssembleSignedIntent(
                build_chain_assemble_intent_input_forms(ChainAssembleIntentInputFormsOverrides {
                    acting_identity_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                    ..ChainAssembleIntentInputFormsOverrides::default()
                }),
            )),
            ..ChainFormsAcceptancePayloadOverrides::default()
        }),
    );
    let pq_secp_err = accept_chain_forms(
        &deps,
        pq_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(ChainFormsOperationInputForms::AssembleSignedIntent(
                build_chain_assemble_intent_input_forms(ChainAssembleIntentInputFormsOverrides {
                    intent_transcript_form: Some(ChainIntentTranscriptFormDescriptor::PqMlDsa87),
                    signer_scheme: Some(SignatureSchemeId::Secp256k1),
                    ..ChainAssembleIntentInputFormsOverrides::default()
                }),
            )),
            ..ChainFormsAcceptancePayloadOverrides::default()
        }),
    );
    let evm_rot_secp_err = accept_chain_forms(
        &deps,
        evm_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(ChainFormsOperationInputForms::AssembleSignedIntent(
                build_chain_assemble_intent_input_forms(ChainAssembleIntentInputFormsOverrides {
                    action_kind: Some(IntentActionKind::RotatePqKeyCommitment),
                    signer_scheme: Some(SignatureSchemeId::Secp256k1),
                    ..ChainAssembleIntentInputFormsOverrides::default()
                }),
            )),
            ..ChainFormsAcceptancePayloadOverrides::default()
        }),
    );
    let pq_handshake_commit_err = accept_chain_forms(
        &deps,
        pq_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(ChainFormsOperationInputForms::AssembleSignedIntent(
                build_chain_assemble_intent_input_forms(ChainAssembleIntentInputFormsOverrides {
                    intent_transcript_form: Some(ChainIntentTranscriptFormDescriptor::PqMlDsa87),
                    signer_commitment_form: Some(ChainIntentSignerCommitmentForm::Handshake(
                        HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                    )),
                    ..ChainAssembleIntentInputFormsOverrides::default()
                }),
            )),
            ..ChainFormsAcceptancePayloadOverrides::default()
        }),
    );
    let evm_pq_anchor_secp_err = accept_chain_forms(
        &deps,
        evm_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(ChainFormsOperationInputForms::AssembleSignedIntent(
                build_chain_assemble_intent_input_forms(ChainAssembleIntentInputFormsOverrides {
                    signer_scheme: Some(SignatureSchemeId::Secp256k1),
                    signer_commitment_form: Some(ChainIntentSignerCommitmentForm::PqAnchor(
                        PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                    )),
                    ..ChainAssembleIntentInputFormsOverrides::default()
                }),
            )),
            ..ChainFormsAcceptancePayloadOverrides::default()
        }),
    );
    let secret_wrapper_err = accept_chain_forms(
        &deps,
        evm_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(ChainFormsOperationInputForms::AssembleSignedIntent(
                build_chain_assemble_intent_input_forms(
                    ChainAssembleIntentInputFormsOverrides::default(),
                ),
            )),
            single_use_inspection: Some(ChainFormsSingleUseInspection::ReceiptWrapper(
                SingleUseFormDescriptor::AssetScoped {
                    secret_form: SecretFormDescriptor::DecryptedCredential {
                        declared_byte_length: 64,
                    },
                },
            )),
        }),
    );
    let bounds_wrapper_err = accept_chain_forms(
        &deps,
        pq_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(ChainFormsOperationInputForms::AssembleSignedIntent(
                build_chain_assemble_intent_input_forms(ChainAssembleIntentInputFormsOverrides {
                    intent_transcript_form: Some(ChainIntentTranscriptFormDescriptor::PqMlDsa87),
                    ..ChainAssembleIntentInputFormsOverrides::default()
                }),
            )),
            single_use_inspection: Some(ChainFormsSingleUseInspection::ReceiptWrapper(
                bad_pq_intent_wrapper,
            )),
        }),
    );
    let valid_evm = accept_chain_forms(
        &deps,
        evm_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(ChainFormsOperationInputForms::AssembleSignedIntent(
                build_chain_assemble_intent_input_forms(ChainAssembleIntentInputFormsOverrides {
                    signer_scheme: Some(SignatureSchemeId::Secp256k1),
                    signer_commitment_form: Some(ChainIntentSignerCommitmentForm::Handshake(
                        HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
                    )),
                    ..ChainAssembleIntentInputFormsOverrides::default()
                }),
            )),
            single_use_inspection: Some(ChainFormsSingleUseInspection::ReceiptWrapper(
                SingleUseFormDescriptor::PublicUnscoped {
                    material_kind: PublicSingleUseMaterialKind::SignedIntent,
                    declared_byte_length: MAX_EVM_SIGNED_INTENT_ENCODED_BYTES,
                },
            )),
        }),
    );
    let valid_pq = accept_chain_forms(
        &deps,
        pq_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(ChainFormsOperationInputForms::AssembleSignedIntent(
                build_chain_assemble_intent_input_forms(ChainAssembleIntentInputFormsOverrides {
                    intent_transcript_form: Some(ChainIntentTranscriptFormDescriptor::PqMlDsa87),
                    action_kind: Some(IntentActionKind::RotatePqKeyCommitment),
                    ..ChainAssembleIntentInputFormsOverrides::default()
                }),
            )),
            single_use_inspection: Some(ChainFormsSingleUseInspection::ReceiptWrapper(
                SingleUseFormDescriptor::PublicUnscoped {
                    material_kind: PublicSingleUseMaterialKind::SignedIntent,
                    declared_byte_length: MAX_PQ_SIGNED_INTENT_ENCODED_BYTES,
                },
            )),
        }),
    );

    // Assert
    assert_eq!(
        transcript_err,
        Err(
            ChainFormsCompositionRefusal::IntentTranscriptFormDisagreement {
                expected_form: ChainIntentTranscriptFormDescriptor::EvmEip712,
                actual_form: ChainIntentTranscriptFormDescriptor::PqMlDsa87,
            }
        )
    );
    assert_eq!(
        layout_err,
        Err(ChainFormsCompositionRefusal::WordLayoutConflict {
            slot: ChainFormsAcceptanceSlot::WordLayout,
            expected_layout: ChainWordLayout::EvmWords256,
            actual_layout: ChainWordLayout::PqWords512,
        })
    );
    assert_eq!(
        namespace_err,
        Err(ChainFormsCompositionRefusal::Caip2NamespaceConflict {
            expected_namespace: Caip2ChainNamespace::Eip155,
            actual_namespace: Caip2ChainNamespace::ChainPq,
        })
    );
    assert_eq!(
        principal_err,
        Err(ChainFormsCompositionRefusal::PrincipalWidthConflict {
            slot: ChainFormsAcceptanceSlot::PrincipalAddress,
            expected_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            actual_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        })
    );
    assert_eq!(
        pq_secp_err,
        Err(
            ChainFormsCompositionRefusal::UnauthorizedIntentSignerScheme {
                chain_forms: ChainFormsIdentifier::Pq,
                action_kind: IntentActionKind::Lock,
                signer_scheme: SignatureSchemeId::Secp256k1,
            }
        )
    );
    assert_eq!(
        evm_rot_secp_err,
        Err(
            ChainFormsCompositionRefusal::UnauthorizedIntentSignerScheme {
                chain_forms: ChainFormsIdentifier::Evm,
                action_kind: IntentActionKind::RotatePqKeyCommitment,
                signer_scheme: SignatureSchemeId::Secp256k1,
            }
        )
    );
    assert_eq!(
        pq_handshake_commit_err,
        Err(
            ChainFormsCompositionRefusal::IncompatibleSignerCommitmentForm {
                chain_forms: ChainFormsIdentifier::Pq,
                action_kind: IntentActionKind::Lock,
                signer_scheme: SignatureSchemeId::MlDsa87,
                commitment_form: ChainIntentSignerCommitmentForm::Handshake(
                    HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                ),
            }
        )
    );
    assert_eq!(
        evm_pq_anchor_secp_err,
        Err(
            ChainFormsCompositionRefusal::IncompatibleSignerCommitmentForm {
                chain_forms: ChainFormsIdentifier::Evm,
                action_kind: IntentActionKind::Lock,
                signer_scheme: SignatureSchemeId::Secp256k1,
                commitment_form: ChainIntentSignerCommitmentForm::PqAnchor(
                    PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                ),
            }
        )
    );
    assert_eq!(
        secret_wrapper_err,
        Err(
            ChainFormsCompositionRefusal::SecretMaterialOnPublicChainSlot {
                slot: ChainFormsAcceptanceSlot::SignedIntent,
                material_kind: SecretMaterialKind::DecryptedCredential,
                custody_class: SecretCustodyClass::MemoryOnly,
            }
        )
    );
    assert_eq!(
        bounds_wrapper_err,
        Err(
            ChainFormsCompositionRefusal::InadmissibleSingleUsePublicForm {
                slot: ChainFormsAcceptanceSlot::SignedIntent,
                expected_material: PublicSingleUseMaterialKind::SignedIntent,
                actual_form: bad_pq_intent_wrapper,
                min_bytes: MIN_SINGLE_USE_BYTE_LENGTH,
                max_bytes: MAX_PQ_SIGNED_INTENT_ENCODED_BYTES,
            }
        )
    );
    assert_eq!(
        valid_evm,
        Ok(ChainFormsOperationOutputForms::AssembledSignedIntent(
            SignedIntentFormDescriptor::EvmEip712,
        ))
    );
    assert_eq!(
        valid_pq,
        Ok(ChainFormsOperationOutputForms::AssembledSignedIntent(
            SignedIntentFormDescriptor::PqNativeMlDsa87,
        ))
    );
} // accept_chain_forms_validates_and_refuses_assemble_signed_intent_slots_and_wrappers

/// Covers: IC-05, LC04, BS33, BRANCH-ACCEPT-EXTRACT-INTENT-FORM-OR-SINGLE-USE-REFUSAL, BRANCH-ACCEPT-EXTRACT-INTENT-VALID
/// Contract: ExtractSignedIntentTranscript refuses mismatched SignedIntentFormDescriptor values, word-layout, CAIP-2 namespace, and principal-width conflicts, secret-backed wrappers, and malformed SignedIntent single-use wrappers, while admitting valid Evm and Pq FoldDeclarationOnly and ReceiptWrapper inputs.
/// Arrange: Evm and Pq params paired with ChainExtractIntentInputForms varying signed_intent_form, word_layout, caip2_namespace, principal_form, and single_use_inspection.
/// Act: invoke accept_chain_forms across every refusal and valid ExtractSignedIntentTranscript case.
/// Assert: refuses mismatched signed-intent, layout, namespace, width, secret, and wrong-material/out-of-bounds public wrappers, and returns Ok(ExtractedIntentTranscript(EvmEip712 | PqMlDsa87)) on valid inputs.
#[test]
fn accept_chain_forms_validates_and_refuses_extract_signed_intent_transcript_slots_and_wrappers() {
    // Arrange
    let deps = build_chain_forms_acceptance_deps(ChainFormsAcceptanceDepsOverrides);
    let evm_params =
        build_chain_forms_acceptance_params(ChainFormsAcceptanceParamsOverrides::default());
    let pq_params = build_chain_forms_acceptance_params(ChainFormsAcceptanceParamsOverrides {
        declaration: Some(PQ_CHAIN_FORMS_DECLARATION),
        ..ChainFormsAcceptanceParamsOverrides::default()
    });
    let wrong_material_wrapper = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::ClaimVoucher,
        declared_byte_length: 256,
    };

    // Act
    let form_err = accept_chain_forms(
        &deps,
        evm_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(
                ChainFormsOperationInputForms::ExtractSignedIntentTranscript(
                    build_chain_extract_intent_input_forms(ChainExtractIntentInputFormsOverrides {
                        signed_intent_form: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
                        ..ChainExtractIntentInputFormsOverrides::default()
                    }),
                ),
            ),
            ..ChainFormsAcceptancePayloadOverrides::default()
        }),
    );
    let layout_err = accept_chain_forms(
        &deps,
        evm_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(
                ChainFormsOperationInputForms::ExtractSignedIntentTranscript(
                    build_chain_extract_intent_input_forms(ChainExtractIntentInputFormsOverrides {
                        word_layout: Some(ChainWordLayout::PqWords512),
                        ..ChainExtractIntentInputFormsOverrides::default()
                    }),
                ),
            ),
            ..ChainFormsAcceptancePayloadOverrides::default()
        }),
    );
    let namespace_err = accept_chain_forms(
        &deps,
        evm_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(
                ChainFormsOperationInputForms::ExtractSignedIntentTranscript(
                    build_chain_extract_intent_input_forms(ChainExtractIntentInputFormsOverrides {
                        caip2_namespace: Some(Caip2ChainNamespace::ChainPq),
                        ..ChainExtractIntentInputFormsOverrides::default()
                    }),
                ),
            ),
            ..ChainFormsAcceptancePayloadOverrides::default()
        }),
    );
    let principal_err = accept_chain_forms(
        &deps,
        evm_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(
                ChainFormsOperationInputForms::ExtractSignedIntentTranscript(
                    build_chain_extract_intent_input_forms(ChainExtractIntentInputFormsOverrides {
                        principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                        ..ChainExtractIntentInputFormsOverrides::default()
                    }),
                ),
            ),
            ..ChainFormsAcceptancePayloadOverrides::default()
        }),
    );
    let secret_err = accept_chain_forms(
        &deps,
        evm_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(
                ChainFormsOperationInputForms::ExtractSignedIntentTranscript(
                    build_chain_extract_intent_input_forms(
                        ChainExtractIntentInputFormsOverrides::default(),
                    ),
                ),
            ),
            single_use_inspection: Some(ChainFormsSingleUseInspection::ReceiptWrapper(
                SingleUseFormDescriptor::EntitlementScoped {
                    secret_form: SecretFormDescriptor::PostQuantumAnchorKey {
                        declared_byte_length: 64,
                    },
                },
            )),
        }),
    );
    let public_err = accept_chain_forms(
        &deps,
        evm_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(
                ChainFormsOperationInputForms::ExtractSignedIntentTranscript(
                    build_chain_extract_intent_input_forms(
                        ChainExtractIntentInputFormsOverrides::default(),
                    ),
                ),
            ),
            single_use_inspection: Some(ChainFormsSingleUseInspection::ReceiptWrapper(
                wrong_material_wrapper,
            )),
        }),
    );
    let valid_evm_fold = accept_chain_forms(
        &deps,
        evm_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(
                ChainFormsOperationInputForms::ExtractSignedIntentTranscript(
                    build_chain_extract_intent_input_forms(
                        ChainExtractIntentInputFormsOverrides::default(),
                    ),
                ),
            ),
            ..ChainFormsAcceptancePayloadOverrides::default()
        }),
    );
    let valid_pq_receipt = accept_chain_forms(
        &deps,
        pq_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(
                ChainFormsOperationInputForms::ExtractSignedIntentTranscript(
                    build_chain_extract_intent_input_forms(ChainExtractIntentInputFormsOverrides {
                        signed_intent_form: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
                        ..ChainExtractIntentInputFormsOverrides::default()
                    }),
                ),
            ),
            single_use_inspection: Some(ChainFormsSingleUseInspection::ReceiptWrapper(
                SingleUseFormDescriptor::PublicUnscoped {
                    material_kind: PublicSingleUseMaterialKind::SignedIntent,
                    declared_byte_length: MIN_SINGLE_USE_BYTE_LENGTH,
                },
            )),
        }),
    );

    // Assert
    assert_eq!(
        form_err,
        Err(ChainFormsCompositionRefusal::SignedIntentFormDisagreement {
            expected_form: SignedIntentFormDescriptor::EvmEip712,
            actual_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
        })
    );
    assert_eq!(
        layout_err,
        Err(ChainFormsCompositionRefusal::WordLayoutConflict {
            slot: ChainFormsAcceptanceSlot::WordLayout,
            expected_layout: ChainWordLayout::EvmWords256,
            actual_layout: ChainWordLayout::PqWords512,
        })
    );
    assert_eq!(
        namespace_err,
        Err(ChainFormsCompositionRefusal::Caip2NamespaceConflict {
            expected_namespace: Caip2ChainNamespace::Eip155,
            actual_namespace: Caip2ChainNamespace::ChainPq,
        })
    );
    assert_eq!(
        principal_err,
        Err(ChainFormsCompositionRefusal::PrincipalWidthConflict {
            slot: ChainFormsAcceptanceSlot::PrincipalAddress,
            expected_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            actual_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        })
    );
    assert_eq!(
        secret_err,
        Err(
            ChainFormsCompositionRefusal::SecretMaterialOnPublicChainSlot {
                slot: ChainFormsAcceptanceSlot::SignedIntent,
                material_kind: SecretMaterialKind::PostQuantumAnchorKey,
                custody_class: SecretCustodyClass::CustodyProtected,
            }
        )
    );
    assert_eq!(
        public_err,
        Err(
            ChainFormsCompositionRefusal::InadmissibleSingleUsePublicForm {
                slot: ChainFormsAcceptanceSlot::SignedIntent,
                expected_material: PublicSingleUseMaterialKind::SignedIntent,
                actual_form: wrong_material_wrapper,
                min_bytes: MIN_SINGLE_USE_BYTE_LENGTH,
                max_bytes: MAX_EVM_SIGNED_INTENT_ENCODED_BYTES,
            }
        )
    );
    assert_eq!(
        valid_evm_fold,
        Ok(ChainFormsOperationOutputForms::ExtractedIntentTranscript(
            ChainIntentTranscriptFormDescriptor::EvmEip712,
        ))
    );
    assert_eq!(
        valid_pq_receipt,
        Ok(ChainFormsOperationOutputForms::ExtractedIntentTranscript(
            ChainIntentTranscriptFormDescriptor::PqMlDsa87,
        ))
    );
} // accept_chain_forms_validates_and_refuses_extract_signed_intent_transcript_slots_and_wrappers
