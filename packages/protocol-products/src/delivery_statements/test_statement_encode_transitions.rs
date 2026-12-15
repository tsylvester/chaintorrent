//! Unit tests for [`DeliveryStatementProduct::try_new`] purpose-transition rules, embedded public-key and envelope sub-frame bindings, `form_descriptor()`, and valid `ProtocolBytes64` statement encoding.

#![allow(clippy::expect_used, clippy::panic)]

use crate::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteIdConstructorParamsOverrides,
    CompatibilitySuiteIdViewOverrides, EntitlementIdConstructorParamsOverrides,
    IntervalIndexConstructorParamsOverrides, IntervalIndexViewOverrides,
    ParameterSetDigestConstructorParamsOverrides, ParameterSetDigestViewOverrides,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, build_compatibility_suite_id,
    build_compatibility_suite_id_view, build_entitlement_id, build_interval_index,
    build_interval_index_view, build_parameter_set_digest, build_parameter_set_digest_view,
    build_principal_id,
};
use crate::envelope_and_pop_forms::{
    ElGamalBls12_381EnvelopeViewOverrides, ElGamalBls12_381PublicKeyViewOverrides,
    EnvelopeFormsError, EnvelopeProductConstructorParamsOverrides, EnvelopeProductFormDescriptor,
    EnvelopePublicKeyFormDescriptor, EnvelopePublicKeyProductConstructorParamsOverrides,
    EnvelopePublicKeyView, EnvelopeView, build_elgamal_bls12_381_envelope_view,
    build_elgamal_bls12_381_public_key_view, build_envelope_product,
    build_envelope_public_key_product,
};

use super::{
    AlternativeDConjunctiveMintStatementViewOverrides, ChainedSchnorrMintStatementViewOverrides,
    ChainedSchnorrTransferStatementViewOverrides, DeliveryPurpose,
    DeliveryStatementCommonContextOverrides, DeliveryStatementConstructorParamsOverrides,
    DeliveryStatementFormDescriptor, DeliveryStatementProduct,
    DeliveryStatementReceiptParamsOverrides, DeliveryStatementView, DeliveryStatementsError,
    UnchainedLnp22StatementViewOverrides, VerifierForm,
    build_alternative_d_conjunctive_mint_statement_view, build_chained_schnorr_mint_statement_view,
    build_chained_schnorr_transfer_statement_view, build_delivery_statement_common_context,
    build_delivery_statement_constructor_params, build_delivery_statement_receipt_params,
    build_unchained_lnp22_statement_view,
};

/// Covers: CD-01@v2, CD-02@v2, CR-09@v2, S32@v2, XA-01@v2, BRANCH-STATEMENT-ENCODE-PURPOSE-TRANSITION-REFUSAL, BRANCH-STATEMENT-ENCODE-EMBEDDED-KEY-OR-ENVELOPE-REFUSAL@v2, BRANCH-STATEMENT-ENCODE-VALID@v2, BRANCH-PRODUCT-INSPECT-FORM-DESCRIPTOR@v2
/// Contract: DeliveryStatementProduct::try_new refuses violated entitlement/interval/principal purpose transitions, mismatched embedded public-key or envelope forms/categories/suites/digests, and unchanged chained envelopes, while V1+ABI-encoding valid ProtocolBytes64 Category 3 Grant and Alternative D Replacement statements that expose form_descriptor() and round-trip decode_receipt.
/// Arrange: nine negative DeliveryStatementConstructorParams fixtures (Grant equal-entitlement EntitlementRelationViolation, Mint non-zero IntervalTransitionViolation, Resale non-consecutive IntervalTransitionViolation, Resale SelfTransferPrincipalRefused, wrong-curve EnvelopeForms refusal, cross-category Cat3 public key in Cat5 statement EnvelopeForms refusal, PublicKeySuiteMismatch, EnvelopeParameterSetDigestMismatch, and UnchangedChainedEnvelope) plus valid ProtocolBytes64 UnchainedLnp22Cat3RegimeAAsset Grant and AlternativeDConjunctiveRegimeAMint Replacement statement fixtures.
/// Act: invoke DeliveryStatementProduct::try_new on every negative and valid fixture and inspect form_descriptor(), leading V1 version byte, and decode_receipt() on both valid products.
/// Assert: every negative fixture returns its exact whole DeliveryStatementsError variant, and both valid ProtocolBytes64 statements encode cleanly with DeliveryStatementsEncodingVersion::V1 wire prefix, report exact form_descriptor(), and round-trip decode_receipt to their input views.
#[test]
fn statement_try_new_enforces_purpose_transitions_and_subframe_bindings_and_encodes_protocol_bytes64_views()
 {
    // Arrange
    let proto_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        view: None,
    });
    let evm_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: None,
    });
    let same_ent = build_entitlement_id(EntitlementIdConstructorParamsOverrides::default());

    let grant_equal_entitlements =
        build_delivery_statement_constructor_params(DeliveryStatementConstructorParamsOverrides {
            form_descriptor: Some(
                DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetTransfer,
            ),
            view: Some(DeliveryStatementView::ChainedSchnorrBls12_381AssetTransfer(
                build_chained_schnorr_transfer_statement_view(
                    ChainedSchnorrTransferStatementViewOverrides {
                        common: Some(build_delivery_statement_common_context(
                            DeliveryStatementCommonContextOverrides {
                                purpose: Some(DeliveryPurpose::Grant),
                                source_entitlement: Some(same_ent.clone()),
                                target_entitlement: Some(same_ent),
                                ..DeliveryStatementCommonContextOverrides::default()
                            },
                        )),
                        ..ChainedSchnorrTransferStatementViewOverrides::default()
                    },
                ),
            )),
        });
    let non_zero_interval = build_interval_index(IntervalIndexConstructorParamsOverrides {
        form_descriptor: None,
        view: Some(build_interval_index_view(IntervalIndexViewOverrides {
            interval: Some(2),
        })),
    });
    let mint_bad_interval =
        build_delivery_statement_constructor_params(DeliveryStatementConstructorParamsOverrides {
            form_descriptor: Some(
                DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
            ),
            view: Some(DeliveryStatementView::ChainedSchnorrBls12_381AssetMint(
                build_chained_schnorr_mint_statement_view(
                    ChainedSchnorrMintStatementViewOverrides {
                        common: Some(build_delivery_statement_common_context(
                            DeliveryStatementCommonContextOverrides {
                                purpose: Some(DeliveryPurpose::Mint),
                                old_interval: Some(non_zero_interval.clone()),
                                ..DeliveryStatementCommonContextOverrides::default()
                            },
                        )),
                        ..ChainedSchnorrMintStatementViewOverrides::default()
                    },
                ),
            )),
        });
    let interval_five = build_interval_index(IntervalIndexConstructorParamsOverrides {
        form_descriptor: None,
        view: Some(build_interval_index_view(IntervalIndexViewOverrides {
            interval: Some(5),
        })),
    });
    let resale_bad_interval =
        build_delivery_statement_constructor_params(DeliveryStatementConstructorParamsOverrides {
            form_descriptor: Some(
                DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetTransfer,
            ),
            view: Some(DeliveryStatementView::ChainedSchnorrBls12_381AssetTransfer(
                build_chained_schnorr_transfer_statement_view(
                    ChainedSchnorrTransferStatementViewOverrides {
                        common: Some(build_delivery_statement_common_context(
                            DeliveryStatementCommonContextOverrides {
                                purpose: Some(DeliveryPurpose::Resale),
                                old_interval: Some(non_zero_interval),
                                new_interval: Some(interval_five),
                                ..DeliveryStatementCommonContextOverrides::default()
                            },
                        )),
                        ..ChainedSchnorrTransferStatementViewOverrides::default()
                    },
                ),
            )),
        });
    let self_transfer =
        build_delivery_statement_constructor_params(DeliveryStatementConstructorParamsOverrides {
            form_descriptor: Some(
                DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetTransfer,
            ),
            view: Some(DeliveryStatementView::ChainedSchnorrBls12_381AssetTransfer(
                build_chained_schnorr_transfer_statement_view(
                    ChainedSchnorrTransferStatementViewOverrides {
                        common: Some(build_delivery_statement_common_context(
                            DeliveryStatementCommonContextOverrides {
                                purpose: Some(DeliveryPurpose::Resale),
                                author_principal: Some(evm_principal.clone()),
                                recipient_principal: Some(evm_principal),
                                ..DeliveryStatementCommonContextOverrides::default()
                            },
                        )),
                        ..ChainedSchnorrTransferStatementViewOverrides::default()
                    },
                ),
            )),
        });

    let bn254_pk =
        build_envelope_public_key_product(EnvelopePublicKeyProductConstructorParamsOverrides {
            form_descriptor: Some(EnvelopePublicKeyFormDescriptor::ElGamalBn254Recipient),
            view: None,
        });
    let wrong_pk_form_params =
        build_delivery_statement_constructor_params(DeliveryStatementConstructorParamsOverrides {
            form_descriptor: Some(
                DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
            ),
            view: Some(DeliveryStatementView::ChainedSchnorrBls12_381AssetMint(
                build_chained_schnorr_mint_statement_view(
                    ChainedSchnorrMintStatementViewOverrides {
                        recipient_envelope_public_key: Some(bn254_pk),
                        ..ChainedSchnorrMintStatementViewOverrides::default()
                    },
                ),
            )),
        });

    let wrong_suite_pk =
        build_envelope_public_key_product(EnvelopePublicKeyProductConstructorParamsOverrides {
            form_descriptor: Some(EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient),
            view: Some(EnvelopePublicKeyView::ElGamalBls12_381Recipient(
                build_elgamal_bls12_381_public_key_view(ElGamalBls12_381PublicKeyViewOverrides {
                    suite_id: Some(build_compatibility_suite_id(
                        CompatibilitySuiteIdConstructorParamsOverrides {
                            form_descriptor: None,
                            view: Some(build_compatibility_suite_id_view(
                                CompatibilitySuiteIdViewOverrides {
                                    bytes: Some([0xEE_u8; BYTES64_IDENTIFIER_BYTES]),
                                },
                            )),
                        },
                    )),
                    ..ElGamalBls12_381PublicKeyViewOverrides::default()
                }),
            )),
        });
    let pk_suite_mismatch_params =
        build_delivery_statement_constructor_params(DeliveryStatementConstructorParamsOverrides {
            form_descriptor: Some(
                DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
            ),
            view: Some(DeliveryStatementView::ChainedSchnorrBls12_381AssetMint(
                build_chained_schnorr_mint_statement_view(
                    ChainedSchnorrMintStatementViewOverrides {
                        recipient_envelope_public_key: Some(wrong_suite_pk),
                        ..ChainedSchnorrMintStatementViewOverrides::default()
                    },
                ),
            )),
        });

    let wrong_digest_env = build_envelope_product(EnvelopeProductConstructorParamsOverrides {
        form_descriptor: Some(EnvelopeProductFormDescriptor::BonehBoyenBls12_381AssetElGamal),
        view: Some(EnvelopeView::BonehBoyenBls12_381AssetElGamal(
            build_elgamal_bls12_381_envelope_view(ElGamalBls12_381EnvelopeViewOverrides {
                parameter_set_digest: Some(build_parameter_set_digest(
                    ParameterSetDigestConstructorParamsOverrides {
                        form_descriptor: None,
                        view: Some(build_parameter_set_digest_view(
                            ParameterSetDigestViewOverrides {
                                bytes: Some([0xEF_u8; BYTES64_IDENTIFIER_BYTES]),
                            },
                        )),
                    },
                )),
                ..ElGamalBls12_381EnvelopeViewOverrides::default()
            }),
        )),
    });
    let env_digest_mismatch_params =
        build_delivery_statement_constructor_params(DeliveryStatementConstructorParamsOverrides {
            form_descriptor: Some(
                DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
            ),
            view: Some(DeliveryStatementView::ChainedSchnorrBls12_381AssetMint(
                build_chained_schnorr_mint_statement_view(
                    ChainedSchnorrMintStatementViewOverrides {
                        new_envelope: Some(wrong_digest_env),
                        ..ChainedSchnorrMintStatementViewOverrides::default()
                    },
                ),
            )),
        });

    let base_transfer = build_chained_schnorr_transfer_statement_view(
        ChainedSchnorrTransferStatementViewOverrides::default(),
    );
    let unchanged_env_params =
        build_delivery_statement_constructor_params(DeliveryStatementConstructorParamsOverrides {
            form_descriptor: Some(
                DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetTransfer,
            ),
            view: Some(DeliveryStatementView::ChainedSchnorrBls12_381AssetTransfer(
                build_chained_schnorr_transfer_statement_view(
                    ChainedSchnorrTransferStatementViewOverrides {
                        previous_envelope: Some(base_transfer.new_envelope.clone()),
                        new_envelope: Some(base_transfer.new_envelope),
                        ..ChainedSchnorrTransferStatementViewOverrides::default()
                    },
                ),
            )),
        });

    let cat3_pk =
        build_envelope_public_key_product(EnvelopePublicKeyProductConstructorParamsOverrides {
            form_descriptor: Some(EnvelopePublicKeyFormDescriptor::ModuleLweCat3Recipient),
            view: None,
        });
    let cross_cat_pk_params =
        build_delivery_statement_constructor_params(DeliveryStatementConstructorParamsOverrides {
            form_descriptor: Some(DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset),
            view: Some(DeliveryStatementView::UnchainedLnp22Cat5RegimeBAsset(
                build_unchained_lnp22_statement_view(UnchainedLnp22StatementViewOverrides {
                    verifier_form: Some(VerifierForm::Lnp22VeCat5RegimeB),
                    recipient_envelope_public_key: Some(cat3_pk),
                    ..UnchainedLnp22StatementViewOverrides::default()
                }),
            )),
        });

    let valid_proto_grant_view = DeliveryStatementView::UnchainedLnp22Cat3RegimeAAsset(
        build_unchained_lnp22_statement_view(UnchainedLnp22StatementViewOverrides {
            verifier_form: Some(VerifierForm::Lnp22VeCat3RegimeA),
            common: Some(build_delivery_statement_common_context(
                DeliveryStatementCommonContextOverrides {
                    purpose: Some(DeliveryPurpose::Grant),
                    entitlement_contract: Some(proto_principal.clone()),
                    ..DeliveryStatementCommonContextOverrides::default()
                },
            )),
            ..UnchainedLnp22StatementViewOverrides::default()
        }),
    );
    let valid_proto_grant_params =
        build_delivery_statement_constructor_params(DeliveryStatementConstructorParamsOverrides {
            form_descriptor: Some(DeliveryStatementFormDescriptor::UnchainedLnp22Cat3RegimeAAsset),
            view: Some(valid_proto_grant_view.clone()),
        });

    let valid_replacement_view = DeliveryStatementView::AlternativeDConjunctiveRegimeAMint(
        build_alternative_d_conjunctive_mint_statement_view(
            AlternativeDConjunctiveMintStatementViewOverrides {
                verifier_form: Some(VerifierForm::AlternativeDConjunctiveRegimeA),
                common: Some(build_delivery_statement_common_context(
                    DeliveryStatementCommonContextOverrides {
                        purpose: Some(DeliveryPurpose::Replacement),
                        entitlement_contract: Some(proto_principal.clone()),
                        author_principal: Some(proto_principal.clone()),
                        recipient_principal: Some(proto_principal),
                        ..DeliveryStatementCommonContextOverrides::default()
                    },
                )),
                ..AlternativeDConjunctiveMintStatementViewOverrides::default()
            },
        ),
    );
    let valid_replacement_params =
        build_delivery_statement_constructor_params(DeliveryStatementConstructorParamsOverrides {
            form_descriptor: Some(
                DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeAMint,
            ),
            view: Some(valid_replacement_view.clone()),
        });

    // Act
    let r_ent_rel = DeliveryStatementProduct::try_new(grant_equal_entitlements);
    let r_mint_int = DeliveryStatementProduct::try_new(mint_bad_interval);
    let r_resale_int = DeliveryStatementProduct::try_new(resale_bad_interval);
    let r_self_tx = DeliveryStatementProduct::try_new(self_transfer);
    let r_pk_form = DeliveryStatementProduct::try_new(wrong_pk_form_params);
    let r_cross_cat_pk = DeliveryStatementProduct::try_new(cross_cat_pk_params);
    let r_pk_suite = DeliveryStatementProduct::try_new(pk_suite_mismatch_params);
    let r_env_digest = DeliveryStatementProduct::try_new(env_digest_mismatch_params);
    let r_unchanged = DeliveryStatementProduct::try_new(unchanged_env_params);

    let grant_product = DeliveryStatementProduct::try_new(valid_proto_grant_params)
        .expect("valid ProtocolBytes64 Grant statement encodes");
    let grant_decoded = grant_product
        .decode_receipt(build_delivery_statement_receipt_params(
            DeliveryStatementReceiptParamsOverrides {
                accepted_form: Some(
                    DeliveryStatementFormDescriptor::UnchainedLnp22Cat3RegimeAAsset,
                ),
            },
        ))
        .expect("valid ProtocolBytes64 Grant statement decodes");

    let replacement_product = DeliveryStatementProduct::try_new(valid_replacement_params)
        .expect("valid ProtocolBytes64 Replacement statement encodes");
    let replacement_decoded = replacement_product
        .decode_receipt(build_delivery_statement_receipt_params(
            DeliveryStatementReceiptParamsOverrides {
                accepted_form: Some(
                    DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeAMint,
                ),
            },
        ))
        .expect("valid ProtocolBytes64 Replacement statement decodes");

    // Assert
    assert_eq!(
        r_ent_rel,
        Err(DeliveryStatementsError::EntitlementRelationViolation {
            purpose: DeliveryPurpose::Grant,
        })
    );
    assert_eq!(
        r_mint_int,
        Err(DeliveryStatementsError::IntervalTransitionViolation {
            purpose: DeliveryPurpose::Mint,
            old_interval: 2,
            new_interval: 0,
        })
    );
    assert_eq!(
        r_resale_int,
        Err(DeliveryStatementsError::IntervalTransitionViolation {
            purpose: DeliveryPurpose::Resale,
            old_interval: 2,
            new_interval: 5,
        })
    );
    assert_eq!(
        r_self_tx,
        Err(DeliveryStatementsError::SelfTransferPrincipalRefused {
            purpose: DeliveryPurpose::Resale,
        })
    );
    assert_eq!(
        r_pk_form,
        Err(DeliveryStatementsError::EnvelopeForms(
            EnvelopeFormsError::EnvelopePublicKeyFormMismatch {
                expected_form: EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient,
                actual_form: EnvelopePublicKeyFormDescriptor::ElGamalBn254Recipient,
            }
        ))
    );
    assert_eq!(
        r_cross_cat_pk,
        Err(DeliveryStatementsError::EnvelopeForms(
            EnvelopeFormsError::EnvelopePublicKeyFormMismatch {
                expected_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
                actual_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat3Recipient,
            }
        ))
    );
    assert_eq!(
        r_pk_suite,
        Err(DeliveryStatementsError::PublicKeySuiteMismatch)
    );
    assert_eq!(
        r_env_digest,
        Err(DeliveryStatementsError::EnvelopeParameterSetDigestMismatch)
    );
    assert_eq!(
        r_unchanged,
        Err(DeliveryStatementsError::UnchangedChainedEnvelope)
    );

    assert_eq!(
        grant_product.encoding.first().copied(),
        Some(super::DeliveryStatementsEncodingVersion::V1.wire_code())
    );
    assert_eq!(
        replacement_product.encoding.first().copied(),
        Some(super::DeliveryStatementsEncodingVersion::V1.wire_code())
    );
    assert_eq!(
        grant_product.form_descriptor(),
        DeliveryStatementFormDescriptor::UnchainedLnp22Cat3RegimeAAsset
    );
    assert_eq!(grant_decoded, valid_proto_grant_view);
    assert_eq!(
        replacement_product.form_descriptor(),
        DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeAMint
    );
    assert_eq!(replacement_decoded, valid_replacement_view);
} // statement_try_new_enforces_purpose_transitions_and_subframe_bindings_and_encodes_protocol_bytes64_views
