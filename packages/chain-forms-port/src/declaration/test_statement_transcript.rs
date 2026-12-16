//! Unit tests for [`ChainStatementTranscriptProduct`] form encoding, form inspection, and receipt-decoder conformance (`CR-09`, `LC04`, `BS33`, `S32`).

use protocol_products::credential_forms::CredentialForm;
use protocol_products::delivery_statements::{DeliveryPurpose, DeliveryStatementFormDescriptor};
use protocol_products::deployment_identity::{
    DeploymentIdentityError, PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor,
    build_principal_id,
};
use protocol_products::envelope_and_pop_forms::PopStatementFormDescriptor;
use protocol_products::key_commitment::{
    PqKeyCommitmentConstructorParamsOverrides, PqKeyCommitmentFormDescriptor,
    build_pq_key_commitment,
};

use super::mock_malformed::wrap_raw_statement_transcript_encoding;
use super::{
    CHAIN_STATEMENT_TRANSCRIPT_DOMAIN_TAG, ChainDeliveryTranscriptFormDescriptor,
    ChainFormsDeclarationError, ChainFormsEncodingVersion, ChainFormsIdentifier,
    ChainPopTranscriptFormDescriptor, ChainStatementTranscriptConstructorParamsOverrides,
    ChainStatementTranscriptFormDescriptor, ChainStatementTranscriptProduct,
    ChainStatementTranscriptReceiptParamsOverrides, ChainStatementTranscriptView, ChainWordLayout,
    DeliveryTranscriptMetadataViewOverrides, EVM_TRANSCRIPT_DIGEST_BYTES, EVM_WORD_BYTES,
    EvmConjunctiveDeliveryTranscriptViewOverrides, EvmRecipientPopTranscriptViewOverrides,
    EvmStandardDeliveryTranscriptViewOverrides, MAX_CHAIN_STATEMENT_TRANSCRIPT_ENCODED_BYTES,
    MAX_STATEMENT_TRANSCRIPT_WIRE_BYTES, MIN_STATEMENT_TRANSCRIPT_WIRE_BYTES, PQ_QRVM_WORD_BYTES,
    PQ_TRANSCRIPT_DIGEST_BYTES, PqConjunctiveDeliveryTranscriptViewOverrides,
    PqRecipientPopTranscriptViewOverrides, build_chain_statement_transcript_constructor_params,
    build_chain_statement_transcript_product, build_chain_statement_transcript_receipt_params,
    build_delivery_transcript_metadata_view, build_evm_conjunctive_delivery_transcript_view,
    build_evm_recipient_pop_transcript_view, build_evm_standard_delivery_transcript_view,
    build_pq_conjunctive_delivery_transcript_view, build_pq_recipient_pop_transcript_view,
};

/// Covers: CR-09, S32, BRANCH-STATEMENT-TRANSCRIPT-ENCODE-FORM-OR-SOURCE-MISMATCH
/// Contract: ChainStatementTranscriptProduct::try_new refuses mismatched outer/view form descriptors, disallowed delivery statement forms or purposes (including Grant under EntitlementScope), pairwise PoPs, and classical PoPs on Chain_PQ.
/// Arrange: mismatched outer/view params, EntitlementScope Grant metadata, incompatible statement_form on EvmAlternativeDConjunctive, pairwise PoP view, and classical Schnorr PoP under PqMlweT1ShortKey.
/// Act: invoke ChainStatementTranscriptProduct::try_new on each invalid constructor parameter object.
/// Assert: each call returns the exact typed StatementTranscriptFormMismatch, UnsupportedStatementFormForChain, PurposeDisallowedForStatementForm, PairwisePopDisallowedOnChain, or UnsupportedPopFormForChain error.
#[test]
fn statement_transcript_try_new_refuses_form_source_and_purpose_mismatches() {
    // Arrange
    let expected_form = ChainStatementTranscriptFormDescriptor::Delivery(
        ChainDeliveryTranscriptFormDescriptor::EvmUnchainedLnp22,
    );
    let actual_view = ChainStatementTranscriptView::EvmChainedSchnorr(
        build_evm_standard_delivery_transcript_view(
            EvmStandardDeliveryTranscriptViewOverrides::default(),
        ),
    );
    let mismatch_params = build_chain_statement_transcript_constructor_params(
        ChainStatementTranscriptConstructorParamsOverrides {
            form_descriptor: Some(expected_form),
            view: Some(actual_view),
        },
    );

    let grant_entitlement_meta =
        build_delivery_transcript_metadata_view(DeliveryTranscriptMetadataViewOverrides {
            statement_form: Some(
                DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBTransfer,
            ),
            purpose: Some(DeliveryPurpose::Grant),
            ..DeliveryTranscriptMetadataViewOverrides::default()
        });
    let grant_params = build_chain_statement_transcript_constructor_params(
        ChainStatementTranscriptConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(ChainStatementTranscriptView::EvmAlternativeDConjunctive(
                build_evm_conjunctive_delivery_transcript_view(
                    EvmConjunctiveDeliveryTranscriptViewOverrides {
                        metadata: Some(grant_entitlement_meta),
                        ..EvmConjunctiveDeliveryTranscriptViewOverrides::default()
                    },
                ),
            )),
        },
    );

    let wrong_stmt_meta =
        build_delivery_transcript_metadata_view(DeliveryTranscriptMetadataViewOverrides {
            statement_form: Some(DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint),
            ..DeliveryTranscriptMetadataViewOverrides::default()
        });
    let wrong_stmt_params = build_chain_statement_transcript_constructor_params(
        ChainStatementTranscriptConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(ChainStatementTranscriptView::EvmAlternativeDConjunctive(
                build_evm_conjunctive_delivery_transcript_view(
                    EvmConjunctiveDeliveryTranscriptViewOverrides {
                        metadata: Some(wrong_stmt_meta),
                        ..EvmConjunctiveDeliveryTranscriptViewOverrides::default()
                    },
                ),
            )),
        },
    );

    let pairwise_pop_view =
        build_evm_recipient_pop_transcript_view(EvmRecipientPopTranscriptViewOverrides {
            pop_form: Some(ChainPopTranscriptFormDescriptor::EvmMlweT1ShortKey),
            source_pop_form: Some(PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding),
            ..EvmRecipientPopTranscriptViewOverrides::default()
        });
    let pairwise_view = ChainStatementTranscriptView::EvmRecipientPop(pairwise_pop_view);
    let pairwise_pop_params = build_chain_statement_transcript_constructor_params(
        ChainStatementTranscriptConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(pairwise_view),
        },
    );

    let incompatible_pop_view =
        build_pq_recipient_pop_transcript_view(PqRecipientPopTranscriptViewOverrides {
            pop_form: Some(ChainPopTranscriptFormDescriptor::PqMlweT1ShortKey),
            source_pop_form: Some(PopStatementFormDescriptor::SchnorrBls12_381Pop),
            ..PqRecipientPopTranscriptViewOverrides::default()
        });
    let incompatible_view = ChainStatementTranscriptView::PqRecipientPop(incompatible_pop_view);
    let incompatible_pop_params = build_chain_statement_transcript_constructor_params(
        ChainStatementTranscriptConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(incompatible_view),
        },
    );

    let wrong_collab_meta =
        build_delivery_transcript_metadata_view(DeliveryTranscriptMetadataViewOverrides {
            statement_form: Some(DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint),
            credential_form: Some(CredentialForm::C12MpCat5Asset),
            ..DeliveryTranscriptMetadataViewOverrides::default()
        });
    let wrong_collab_params = build_chain_statement_transcript_constructor_params(
        ChainStatementTranscriptConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(ChainStatementTranscriptView::EvmChainedSchnorr(
                build_evm_standard_delivery_transcript_view(
                    EvmStandardDeliveryTranscriptViewOverrides {
                        metadata: Some(wrong_collab_meta),
                        ..EvmStandardDeliveryTranscriptViewOverrides::default()
                    },
                ),
            )),
        },
    );

    // Act
    let mismatch_result = ChainStatementTranscriptProduct::try_new(mismatch_params);
    let grant_result = ChainStatementTranscriptProduct::try_new(grant_params);
    let wrong_stmt_result = ChainStatementTranscriptProduct::try_new(wrong_stmt_params);
    let pairwise_pop_result = ChainStatementTranscriptProduct::try_new(pairwise_pop_params);
    let incompatible_pop_result = ChainStatementTranscriptProduct::try_new(incompatible_pop_params);
    let wrong_collab_result = ChainStatementTranscriptProduct::try_new(wrong_collab_params);

    // Assert
    assert_eq!(
        mismatch_result,
        Err(
            ChainFormsDeclarationError::StatementTranscriptFormMismatch {
                expected_form,
                actual_form: ChainStatementTranscriptFormDescriptor::Delivery(
                    ChainDeliveryTranscriptFormDescriptor::EvmChainedSchnorr,
                ),
            }
        )
    );
    assert_eq!(
        grant_result,
        Err(
            ChainFormsDeclarationError::PurposeDisallowedForStatementForm {
                statement_form:
                    DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBTransfer,
                purpose: DeliveryPurpose::Grant,
            }
        )
    );
    assert_eq!(
        wrong_stmt_result,
        Err(
            ChainFormsDeclarationError::UnsupportedStatementFormForChain {
                chain_forms: ChainFormsIdentifier::Evm,
                statement_form: DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
            }
        )
    );
    assert_eq!(
        pairwise_pop_result,
        Err(ChainFormsDeclarationError::PairwisePopDisallowedOnChain {
            pop_form: PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding,
        })
    );
    assert_eq!(
        incompatible_pop_result,
        Err(ChainFormsDeclarationError::UnsupportedPopFormForChain {
            chain_forms: ChainFormsIdentifier::Pq,
            pop_form: PopStatementFormDescriptor::SchnorrBls12_381Pop,
        })
    );
    assert_eq!(
        wrong_collab_result,
        Err(ChainFormsDeclarationError::DeliveryCollaboratorMismatch {
            statement_form: DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
            verifier_form: DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint
                .verifier_form(),
            credential_form: CredentialForm::C12MpCat5Asset,
            identity_scope: DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint
                .identity_scope(),
        })
    );
} // statement_transcript_try_new_refuses_form_source_and_purpose_mismatches

/// Covers: LC04, BS33, S32, BRANCH-STATEMENT-TRANSCRIPT-ENCODE-FIELD-OR-ALIGNMENT-REFUSAL
/// Contract: ChainStatementTranscriptProduct::try_new refuses zero chain_id, zero expiry, wrong principal/entitlement widths, rotated PQ anchors, invalid purpose transitions, zero transcript or shared_t3 digests, out-of-bounds wire lengths, and unaligned transcript slices.
/// Arrange: delivery and PoP views violating each individual field, transition, digest, length, and 32B/64B word-alignment invariant.
/// Act: invoke ChainStatementTranscriptProduct::try_new on each invalid parameter set.
/// Assert: each call returns the exact typed ChainFormsDeclarationError variant.
#[test]
fn statement_transcript_try_new_refuses_invalid_fields_transitions_digests_and_unaligned_slices() {
    // Arrange
    let zero_chain_params = build_chain_statement_transcript_constructor_params(
        ChainStatementTranscriptConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(ChainStatementTranscriptView::EvmChainedSchnorr(
                build_evm_standard_delivery_transcript_view(
                    EvmStandardDeliveryTranscriptViewOverrides {
                        metadata: Some(build_delivery_transcript_metadata_view(
                            DeliveryTranscriptMetadataViewOverrides {
                                chain_id: Some(0),
                                ..DeliveryTranscriptMetadataViewOverrides::default()
                            },
                        )),
                        ..EvmStandardDeliveryTranscriptViewOverrides::default()
                    },
                ),
            )),
        },
    );
    let zero_expiry_params = build_chain_statement_transcript_constructor_params(
        ChainStatementTranscriptConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(ChainStatementTranscriptView::EvmChainedSchnorr(
                build_evm_standard_delivery_transcript_view(
                    EvmStandardDeliveryTranscriptViewOverrides {
                        metadata: Some(build_delivery_transcript_metadata_view(
                            DeliveryTranscriptMetadataViewOverrides {
                                expiry_unix_seconds: Some(0),
                                ..DeliveryTranscriptMetadataViewOverrides::default()
                            },
                        )),
                        ..EvmStandardDeliveryTranscriptViewOverrides::default()
                    },
                ),
            )),
        },
    );
    let wrong_principal_params = build_chain_statement_transcript_constructor_params(
        ChainStatementTranscriptConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(ChainStatementTranscriptView::EvmChainedSchnorr(
                build_evm_standard_delivery_transcript_view(
                    EvmStandardDeliveryTranscriptViewOverrides {
                        metadata: Some(build_delivery_transcript_metadata_view(
                            DeliveryTranscriptMetadataViewOverrides {
                                author_principal: Some(build_principal_id(
                                    PrincipalIdConstructorParamsOverrides {
                                        form_descriptor: Some(
                                            PrincipalIdFormDescriptor::ProtocolBytes64,
                                        ),
                                        view: None,
                                    },
                                )),
                                ..DeliveryTranscriptMetadataViewOverrides::default()
                            },
                        )),
                        ..EvmStandardDeliveryTranscriptViewOverrides::default()
                    },
                ),
            )),
        },
    );
    let rotated_anchor_params = build_chain_statement_transcript_constructor_params(
        ChainStatementTranscriptConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(ChainStatementTranscriptView::EvmChainedSchnorr(
                build_evm_standard_delivery_transcript_view(
                    EvmStandardDeliveryTranscriptViewOverrides {
                        metadata: Some(build_delivery_transcript_metadata_view(
                            DeliveryTranscriptMetadataViewOverrides {
                                recipient_pq_key_commitment: Some(build_pq_key_commitment(
                                    PqKeyCommitmentConstructorParamsOverrides {
                                        form_descriptor: Some(
                                            PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
                                        ),
                                        view: None,
                                    },
                                )),
                                ..DeliveryTranscriptMetadataViewOverrides::default()
                            },
                        )),
                        ..EvmStandardDeliveryTranscriptViewOverrides::default()
                    },
                ),
            )),
        },
    );
    let resale_bad_interval_meta =
        build_delivery_transcript_metadata_view(DeliveryTranscriptMetadataViewOverrides {
            statement_form: Some(
                DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetTransfer,
            ),
            purpose: Some(DeliveryPurpose::Resale),
            ..DeliveryTranscriptMetadataViewOverrides::default()
        });
    let resale_bad_interval_params = build_chain_statement_transcript_constructor_params(
        ChainStatementTranscriptConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(ChainStatementTranscriptView::EvmChainedSchnorr(
                build_evm_standard_delivery_transcript_view(
                    EvmStandardDeliveryTranscriptViewOverrides {
                        metadata: Some(resale_bad_interval_meta),
                        ..EvmStandardDeliveryTranscriptViewOverrides::default()
                    },
                ),
            )),
        },
    );
    let zero_shared_t3_params = build_chain_statement_transcript_constructor_params(
        ChainStatementTranscriptConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(ChainStatementTranscriptView::EvmAlternativeDConjunctive(
                build_evm_conjunctive_delivery_transcript_view(
                    EvmConjunctiveDeliveryTranscriptViewOverrides {
                        shared_t3_context_digest: Some([0_u8; PQ_TRANSCRIPT_DIGEST_BYTES]),
                        ..EvmConjunctiveDeliveryTranscriptViewOverrides::default()
                    },
                ),
            )),
        },
    );
    let zero_digest_params = build_chain_statement_transcript_constructor_params(
        ChainStatementTranscriptConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(ChainStatementTranscriptView::EvmChainedSchnorr(
                build_evm_standard_delivery_transcript_view(
                    EvmStandardDeliveryTranscriptViewOverrides {
                        transcript_digest: Some([0_u8; EVM_TRANSCRIPT_DIGEST_BYTES]),
                        ..EvmStandardDeliveryTranscriptViewOverrides::default()
                    },
                ),
            )),
        },
    );
    let short_wire_params = build_chain_statement_transcript_constructor_params(
        ChainStatementTranscriptConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(ChainStatementTranscriptView::EvmChainedSchnorr(
                build_evm_standard_delivery_transcript_view(
                    EvmStandardDeliveryTranscriptViewOverrides {
                        canonical_transcript_bytes: Some(vec![0xAB_u8; EVM_WORD_BYTES]),
                        ..EvmStandardDeliveryTranscriptViewOverrides::default()
                    },
                ),
            )),
        },
    );
    let unaligned_evm_params = build_chain_statement_transcript_constructor_params(
        ChainStatementTranscriptConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(ChainStatementTranscriptView::EvmChainedSchnorr(
                build_evm_standard_delivery_transcript_view(
                    EvmStandardDeliveryTranscriptViewOverrides {
                        canonical_transcript_bytes: Some(vec![0xAB_u8; 65]),
                        ..EvmStandardDeliveryTranscriptViewOverrides::default()
                    },
                ),
            )),
        },
    );
    let pq_96 = build_chain_statement_transcript_constructor_params(
        ChainStatementTranscriptConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(ChainStatementTranscriptView::PqAlternativeDConjunctive(
                build_pq_conjunctive_delivery_transcript_view(
                    PqConjunctiveDeliveryTranscriptViewOverrides {
                        canonical_transcript_bytes: Some(vec![0xCD_u8; 96]),
                        ..PqConjunctiveDeliveryTranscriptViewOverrides::default()
                    },
                ),
            )),
        },
    );

    // Act
    let zero_chain_result = ChainStatementTranscriptProduct::try_new(zero_chain_params);
    let wrong_principal_result = ChainStatementTranscriptProduct::try_new(wrong_principal_params);

    // Assert
    assert_eq!(
        zero_chain_result,
        Err(ChainFormsDeclarationError::ZeroChainId)
    );
    assert_eq!(
        ChainStatementTranscriptProduct::try_new(zero_expiry_params),
        Err(ChainFormsDeclarationError::ZeroSettlementExpiry)
    );
    assert_eq!(
        wrong_principal_result,
        Err(ChainFormsDeclarationError::DeploymentIdentity(
            DeploymentIdentityError::PrincipalIdFormMismatch {
                expected_form: PrincipalIdFormDescriptor::EvmBytes20,
                actual_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            }
        ))
    );
    assert_eq!(
        ChainStatementTranscriptProduct::try_new(rotated_anchor_params),
        Err(ChainFormsDeclarationError::NonInitialPqAnchorForm {
            actual_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
        })
    );
    assert_eq!(
        ChainStatementTranscriptProduct::try_new(resale_bad_interval_params),
        Err(ChainFormsDeclarationError::IntervalTransitionViolation {
            purpose: DeliveryPurpose::Resale,
            old_interval: 0,
            new_interval: 0,
        })
    );
    assert_eq!(
        ChainStatementTranscriptProduct::try_new(zero_shared_t3_params),
        Err(ChainFormsDeclarationError::ZeroSharedT3ContextDigest)
    );
    assert_eq!(
        ChainStatementTranscriptProduct::try_new(zero_digest_params),
        Err(ChainFormsDeclarationError::ZeroTranscriptDigest)
    );
    assert_eq!(
        ChainStatementTranscriptProduct::try_new(short_wire_params),
        Err(
            ChainFormsDeclarationError::StatementTranscriptWireLengthOutOfBounds {
                min_bytes: MIN_STATEMENT_TRANSCRIPT_WIRE_BYTES,
                max_bytes: MAX_STATEMENT_TRANSCRIPT_WIRE_BYTES,
                actual_bytes: EVM_WORD_BYTES,
            }
        )
    );
    assert_eq!(
        ChainStatementTranscriptProduct::try_new(unaligned_evm_params),
        Err(ChainFormsDeclarationError::TranscriptNotWordAligned {
            word_layout: ChainWordLayout::EvmWords256,
            word_bytes: EVM_WORD_BYTES,
            actual_bytes: 65,
        })
    );
    assert_eq!(
        ChainStatementTranscriptProduct::try_new(pq_96),
        Err(ChainFormsDeclarationError::TranscriptNotWordAligned {
            word_layout: ChainWordLayout::PqWords512,
            word_bytes: PQ_QRVM_WORD_BYTES,
            actual_bytes: 96,
        })
    );
} // statement_transcript_try_new_refuses_invalid_fields_transitions_digests_and_unaligned_slices

/// Covers: LC04, BS33, S32, BRANCH-STATEMENT-TRANSCRIPT-ENCODE-VALID, BRANCH-STATEMENT-TRANSCRIPT-INSPECT-FORM, BRANCH-STATEMENT-TRANSCRIPT-DECODE-VALID, BRANCH-STATEMENT-TRANSCRIPT-DECODE-FORM-OR-VERSION-REFUSAL, BRANCH-STATEMENT-TRANSCRIPT-DECODE-WIRE-OR-INVARIANT-REFUSAL
/// Contract: ChainStatementTranscriptProduct round-trips all 10 closed form descriptors via V1-prefixed canonical encoding, exposes form_descriptor without decoding, and refuses mismatched forms, empty/bad-version buffers, corrupted domain tags, truncated/trailing bytes, and oversized buffers on decode_receipt.
/// Arrange: built valid products across all 10 ChainStatementTranscriptFormDescriptor variants plus raw malformed encodings wrapped under a valid form descriptor.
/// Act: inspect form_descriptor(), round-trip valid products via decode_receipt, and invoke decode_receipt on each malformed wrapper.
/// Assert: all 10 valid forms round-trip to their exact view, and every malformed wrapper returns its exact typed refusal.
#[test]
fn statement_transcript_round_trips_all_ten_forms_and_refuses_malformed_wire_frames() {
    // Arrange
    let form_a = ChainStatementTranscriptFormDescriptor::ALL[0];
    let form_b = ChainStatementTranscriptFormDescriptor::ALL[1];
    let valid_a = build_chain_statement_transcript_product(
        ChainStatementTranscriptConstructorParamsOverrides {
            form_descriptor: Some(form_a),
            view: None,
        },
    );
    let receipt_a = build_chain_statement_transcript_receipt_params(
        ChainStatementTranscriptReceiptParamsOverrides {
            accepted_form: Some(form_a),
        },
    );
    let receipt_b = build_chain_statement_transcript_receipt_params(
        ChainStatementTranscriptReceiptParamsOverrides {
            accepted_form: Some(form_b),
        },
    );
    let mut bad_tag = valid_a.encoding.clone();
    bad_tag[1] ^= 0xFF;
    let mut trailing = valid_a.encoding.clone();
    trailing.push(0_u8);
    let truncated = valid_a.encoding[..1 + CHAIN_STATEMENT_TRANSCRIPT_DOMAIN_TAG.len()].to_vec();
    let mut oversized = vec![0_u8; MAX_CHAIN_STATEMENT_TRANSCRIPT_ENCODED_BYTES + 1];
    oversized[0] = ChainFormsEncodingVersion::V1.wire_code();

    // Act
    let mismatch_result = valid_a.decode_receipt(receipt_b);

    // Assert
    for form in ChainStatementTranscriptFormDescriptor::ALL {
        let params = build_chain_statement_transcript_constructor_params(
            ChainStatementTranscriptConstructorParamsOverrides {
                form_descriptor: Some(form),
                view: None,
            },
        );
        let expected_view = params.view.clone();
        let product = ChainStatementTranscriptProduct::try_new(params)
            .expect("valid statement transcript encodes");
        assert_eq!(product.form_descriptor(), form);
        let decoded = product
            .decode_receipt(build_chain_statement_transcript_receipt_params(
                ChainStatementTranscriptReceiptParamsOverrides {
                    accepted_form: Some(form),
                },
            ))
            .expect("valid statement transcript decodes");
        assert_eq!(decoded, expected_view);
    }
    assert_eq!(
        mismatch_result,
        Err(
            ChainFormsDeclarationError::StatementTranscriptFormMismatch {
                expected_form: form_b,
                actual_form: form_a,
            }
        )
    );
    assert_eq!(
        wrap_raw_statement_transcript_encoding(form_a, Vec::new()).decode_receipt(receipt_a),
        Err(ChainFormsDeclarationError::EmptyProductEncoding)
    );
    assert_eq!(
        wrap_raw_statement_transcript_encoding(form_a, vec![0_u8]).decode_receipt(receipt_a),
        Err(ChainFormsDeclarationError::UnsupportedEncodingVersion { wire_code: 0_u8 })
    );
    assert_eq!(
        wrap_raw_statement_transcript_encoding(form_a, vec![2_u8]).decode_receipt(receipt_a),
        Err(ChainFormsDeclarationError::UnsupportedEncodingVersion { wire_code: 2_u8 })
    );
    assert_eq!(
        wrap_raw_statement_transcript_encoding(form_a, bad_tag).decode_receipt(receipt_a),
        Err(ChainFormsDeclarationError::InvalidDomainTagPrefix)
    );
    assert_eq!(
        wrap_raw_statement_transcript_encoding(form_a, trailing).decode_receipt(receipt_a),
        Err(ChainFormsDeclarationError::TrailingBytesAfterFrame { trailing_bytes: 1 })
    );
    assert_eq!(
        wrap_raw_statement_transcript_encoding(form_a, truncated).decode_receipt(receipt_a),
        Err(ChainFormsDeclarationError::TruncatedProductFrame {
            required_bytes: 1,
            remaining_bytes: 0,
        })
    );
    assert_eq!(
        wrap_raw_statement_transcript_encoding(form_a, oversized).decode_receipt(receipt_a),
        Err(ChainFormsDeclarationError::EncodedLengthExceedsCeiling {
            actual_bytes: MAX_CHAIN_STATEMENT_TRANSCRIPT_ENCODED_BYTES + 1,
            max_bytes: MAX_CHAIN_STATEMENT_TRANSCRIPT_ENCODED_BYTES,
        })
    );
} // statement_transcript_round_trips_all_ten_forms_and_refuses_malformed_wire_frames
