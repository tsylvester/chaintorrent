//! Unit tests proving form-descriptor-only `Debug` and `Display` rendering and `test-support` constant-time `PartialEq`/`Eq` across delivery-proof inputs, payloads, and invocation envelopes.

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::credential_forms::{
    BonehBoyenMintWitnessMaterialViewOverrides, C12MpMintWitnessMaterialViewOverrides,
    MIN_C12_MP_CREDENTIAL_E_REST_BYTES, PAIRING_SCALAR_BYTES, ReissueWitnessFormDescriptor,
    ReissueWitnessProductConstructorParamsOverrides, ReissueWitnessView,
    build_boneh_boyen_mint_witness_material_view, build_c12_mp_mint_witness_material_view,
    build_reissue_witness_product,
};
use protocol_products::envelope_and_pop_forms::{
    ELGAMAL_SECRET_KEY_ENCODED_BYTES, ElGamalRecipientSecretKeyViewOverrides,
    ElGamalWrapCoinsViewOverrides, EnvelopeSecretKeyFormDescriptor,
    EnvelopeSecretKeyProductConstructorParamsOverrides, EnvelopeSecretKeyView,
    WrapCoinsFormDescriptor, WrapCoinsProductConstructorParamsOverrides, WrapCoinsView,
    build_elgamal_recipient_secret_key_view, build_elgamal_wrap_coins_view,
    build_envelope_secret_key_product, build_wrap_coins_product,
};

use super::{
    DeliveryProofAddressingFormsOverrides, DeliveryProofExecutionContextOverrides,
    DeliveryProofInvocationEnvelope, ProveMintInputOverrides, ProveMintPayloadOverrides,
    ProveTransferInputOverrides, ProveTransferPayloadOverrides, VerifyDeliveryInputOverrides,
    VerifyDeliveryPayloadOverrides, build_delivery_proof_addressing_forms,
    build_delivery_proof_execution_context, build_prove_mint_input, build_prove_mint_payload,
    build_prove_transfer_input, build_prove_transfer_payload, build_verify_delivery_input,
    build_verify_delivery_payload,
};

/// Covers: CR-09, BRANCH-DIAGNOSTIC-FORM-DESCRIPTOR-ONLY-RENDERING
/// Contract: Debug and Display across ProveMintInput, ProveTransferInput, VerifyDeliveryInput, ProveMintPayload, ProveTransferPayload, VerifyDeliveryPayload, and DeliveryProofInvocationEnvelope render closed operation and form-descriptor summaries alone without emitting wrapped secret bytes or variable-length canonical product encodings.
/// Arrange: secret-bearing mint and transfer inputs/payloads/envelopes populated with ASCII sentinel secret bytes ("SECRET-WITNESS-ALPHA-BYTES-0001!", "SECRET-AUTHOR-X-SCALAR-BYTES-01!") alongside VerifyDeliveryInput, VerifyDeliveryPayload, and Verify envelope.
/// Act: format every input, payload, and envelope arm through std::fmt::Debug and std::fmt::Display.
/// Assert: every rendered string contains the canonical operation name and closed form-descriptor spellings while containing zero sentinel secret strings and zero "encoding:" raw canonical product dumps.
#[test]
fn debug_and_display_render_closed_form_descriptors_without_secret_or_product_encoding_bytes() {
    // Arrange
    let sentinel_alpha = *b"SECRET-WITNESS-ALPHA-BYTES-0001!";
    let sentinel_rho = *b"SECRET-WRAP-COIN-RHO-BYTES-0001!";
    let sentinel_author_x = *b"SECRET-AUTHOR-X-SCALAR-BYTES-01!";

    let mint_input = build_prove_mint_input(ProveMintInputOverrides {
        witness: Some(build_reissue_witness_product(
            ReissueWitnessProductConstructorParamsOverrides {
                form_descriptor: Some(ReissueWitnessFormDescriptor::BonehBoyenBls12_381AssetMint),
                view: Some(ReissueWitnessView::BonehBoyenBls12_381AssetMint(
                    build_boneh_boyen_mint_witness_material_view(
                        BonehBoyenMintWitnessMaterialViewOverrides {
                            master_scalar_alpha: Some(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(SecretFormDescriptor::ProtocolWitness {
                                        declared_byte_length: PAIRING_SCALAR_BYTES,
                                    }),
                                    secret_bytes: Some(sentinel_alpha.to_vec()),
                                },
                            )),
                            ..BonehBoyenMintWitnessMaterialViewOverrides::default()
                        },
                    ),
                )),
            },
        )),
        wrap_coins: Some(build_wrap_coins_product(
            WrapCoinsProductConstructorParamsOverrides {
                form_descriptor: Some(WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal),
                view: Some(WrapCoinsView::BonehBoyenBls12_381AssetElGamal(
                    build_elgamal_wrap_coins_view(ElGamalWrapCoinsViewOverrides {
                        coin_rho: Some(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(SecretFormDescriptor::ProtocolWitness {
                                    declared_byte_length: PAIRING_SCALAR_BYTES,
                                }),
                                secret_bytes: Some(sentinel_rho.to_vec()),
                            },
                        )),
                        ..ElGamalWrapCoinsViewOverrides::default()
                    }),
                )),
            },
        )),
        ..ProveMintInputOverrides::default()
    });
    let mint_payload = build_prove_mint_payload(ProveMintPayloadOverrides {
        input: Some(build_prove_mint_input(ProveMintInputOverrides {
            witness: Some(build_reissue_witness_product(
                ReissueWitnessProductConstructorParamsOverrides {
                    form_descriptor: Some(
                        ReissueWitnessFormDescriptor::BonehBoyenBls12_381AssetMint,
                    ),
                    view: Some(ReissueWitnessView::BonehBoyenBls12_381AssetMint(
                        build_boneh_boyen_mint_witness_material_view(
                            BonehBoyenMintWitnessMaterialViewOverrides {
                                master_scalar_alpha: Some(build_secret_wrapper(
                                    SecretWrapperConstructorParamsOverrides {
                                        form_descriptor: Some(
                                            SecretFormDescriptor::ProtocolWitness {
                                                declared_byte_length: PAIRING_SCALAR_BYTES,
                                            },
                                        ),
                                        secret_bytes: Some(sentinel_alpha.to_vec()),
                                    },
                                )),
                                ..BonehBoyenMintWitnessMaterialViewOverrides::default()
                            },
                        ),
                    )),
                },
            )),
            ..ProveMintInputOverrides::default()
        })),
        ..ProveMintPayloadOverrides::default()
    });
    let mint_envelope = DeliveryProofInvocationEnvelope::ProveMint(build_prove_mint_input(
        ProveMintInputOverrides {
            wrap_coins: Some(build_wrap_coins_product(
                WrapCoinsProductConstructorParamsOverrides {
                    form_descriptor: Some(WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal),
                    view: Some(WrapCoinsView::BonehBoyenBls12_381AssetElGamal(
                        build_elgamal_wrap_coins_view(ElGamalWrapCoinsViewOverrides {
                            coin_rho: Some(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(SecretFormDescriptor::ProtocolWitness {
                                        declared_byte_length: PAIRING_SCALAR_BYTES,
                                    }),
                                    secret_bytes: Some(sentinel_rho.to_vec()),
                                },
                            )),
                            ..ElGamalWrapCoinsViewOverrides::default()
                        }),
                    )),
                },
            )),
            ..ProveMintInputOverrides::default()
        },
    ));

    let transfer_input = build_prove_transfer_input(ProveTransferInputOverrides {
        author_envelope_secret_key: Some(Some(build_envelope_secret_key_product(
            EnvelopeSecretKeyProductConstructorParamsOverrides {
                form_descriptor: Some(EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient),
                view: Some(EnvelopeSecretKeyView::ElGamalBls12_381Recipient(
                    build_elgamal_recipient_secret_key_view(
                        ElGamalRecipientSecretKeyViewOverrides {
                            scalar_x: Some(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(
                                        SecretFormDescriptor::RecipientEnvelopeSecret {
                                            declared_byte_length: PAIRING_SCALAR_BYTES,
                                        },
                                    ),
                                    secret_bytes: Some(sentinel_author_x.to_vec()),
                                },
                            )),
                            ..ElGamalRecipientSecretKeyViewOverrides::default()
                        },
                    ),
                )),
            },
        ))),
        author_secret_descriptor: Some(Some(SecretFormDescriptor::RecipientEnvelopeSecret {
            declared_byte_length: ELGAMAL_SECRET_KEY_ENCODED_BYTES,
        })),
        ..ProveTransferInputOverrides::default()
    });
    let transfer_payload = build_prove_transfer_payload(ProveTransferPayloadOverrides::default());
    let transfer_envelope = DeliveryProofInvocationEnvelope::ProveTransfer(
        build_prove_transfer_input(ProveTransferInputOverrides {
            author_envelope_secret_key: Some(Some(build_envelope_secret_key_product(
                EnvelopeSecretKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(
                        EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient,
                    ),
                    view: Some(EnvelopeSecretKeyView::ElGamalBls12_381Recipient(
                        build_elgamal_recipient_secret_key_view(
                            ElGamalRecipientSecretKeyViewOverrides {
                                scalar_x: Some(build_secret_wrapper(
                                    SecretWrapperConstructorParamsOverrides {
                                        form_descriptor: Some(
                                            SecretFormDescriptor::RecipientEnvelopeSecret {
                                                declared_byte_length: PAIRING_SCALAR_BYTES,
                                            },
                                        ),
                                        secret_bytes: Some(sentinel_author_x.to_vec()),
                                    },
                                )),
                                ..ElGamalRecipientSecretKeyViewOverrides::default()
                            },
                        ),
                    )),
                },
            ))),
            author_secret_descriptor: Some(Some(SecretFormDescriptor::RecipientEnvelopeSecret {
                declared_byte_length: ELGAMAL_SECRET_KEY_ENCODED_BYTES,
            })),
            ..ProveTransferInputOverrides::default()
        }),
    );

    let verify_input = build_verify_delivery_input(VerifyDeliveryInputOverrides::default());
    let verify_payload = build_verify_delivery_payload(VerifyDeliveryPayloadOverrides::default());
    let verify_envelope = DeliveryProofInvocationEnvelope::Verify(verify_input.clone());

    // Act
    let mint_outputs = [
        format!("{mint_input:?}"),
        format!("{mint_input}"),
        format!("{mint_payload:?}"),
        format!("{mint_payload}"),
        format!("{mint_envelope:?}"),
        format!("{mint_envelope}"),
    ];
    let transfer_outputs = [
        format!("{transfer_input:?}"),
        format!("{transfer_input}"),
        format!("{transfer_payload:?}"),
        format!("{transfer_payload}"),
        format!("{transfer_envelope:?}"),
        format!("{transfer_envelope}"),
    ];
    let verify_outputs = [
        format!("{verify_input:?}"),
        format!("{verify_input}"),
        format!("{verify_payload:?}"),
        format!("{verify_payload}"),
        format!("{verify_envelope:?}"),
        format!("{verify_envelope}"),
    ];

    // Assert
    for rendered in &mint_outputs {
        assert!(rendered.contains("prove_mint"));
        assert!(!rendered.contains("SECRET-WITNESS"));
        assert!(!rendered.contains("SECRET-WRAP-COIN"));
        assert!(!rendered.contains("encoding"));
    }
    assert!(mint_outputs[1].contains("parameter_set_c12_mp_cat5_asset"));
    assert!(mint_outputs[1].contains("reissue_witness_boneh_boyen_bls12_381_asset_mint"));
    assert!(mint_outputs[1].contains("wrap_coins_boneh_boyen_bls12_381_asset_elgamal"));

    for rendered in &transfer_outputs {
        assert!(rendered.contains("prove_transfer"));
        assert!(!rendered.contains("SECRET-AUTHOR"));
        assert!(!rendered.contains("encoding"));
    }
    assert!(transfer_outputs[1].contains("envelope_secret_key_elgamal_bls12_381_recipient"));
    assert!(transfer_outputs[1].contains("recipient_envelope_secret:custody_protected:161B"));
    assert!(transfer_outputs[3].contains("author_secret_key=none"));

    for rendered in &verify_outputs {
        assert!(rendered.contains("verify"));
        assert!(!rendered.contains("encoding"));
    }
    assert!(verify_outputs[1].contains("delivery_proof_lnp22_ve_cat5_regime_b"));
    assert!(verify_outputs[1].contains("witness=none"));
} // debug_and_display_render_closed_form_descriptors_without_secret_or_product_encoding_bytes

/// Covers: CR-09, BRANCH-SECRET-BEARING-ENVELOPE-TEST-EQUALITY
/// Contract: under #[cfg(any(test, feature = "test-support"))], ProveMintInput, ProveTransferInput, ProveMintPayload, ProveTransferPayload, and DeliveryProofInvocationEnvelope return true from PartialEq::eq strictly when every variant, descriptor, context, public product, and secret or single-use product matches in form and content.
/// Arrange: matching pairs of ProveMintInput, ProveTransferInput, ProveMintPayload, ProveTransferPayload, and DeliveryProofInvocationEnvelope alongside counterfactual instances differing in secret bytes, wrapper descriptor, execution context, addressing forms, or envelope variant.
/// Act: evaluate == and != across matching and single-field-differing pairs.
/// Assert: matching pairs compare equal; differing secret bytes, wrapper descriptors, addressing forms, execution contexts, author secret presence, and envelope variants compare unequal.
#[test]
fn secret_bearing_inputs_payloads_and_envelopes_compare_form_and_secret_content_under_test_cfg() {
    // Arrange
    let mint_a = build_prove_mint_input(ProveMintInputOverrides::default());
    let mint_b = build_prove_mint_input(ProveMintInputOverrides::default());
    let mint_diff_witness_bytes = build_prove_mint_input(ProveMintInputOverrides {
        witness: Some(build_reissue_witness_product(
            ReissueWitnessProductConstructorParamsOverrides {
                form_descriptor: Some(ReissueWitnessFormDescriptor::C12MpCat5AssetMint),
                view: Some(ReissueWitnessView::C12MpCat5AssetMint(
                    build_c12_mp_mint_witness_material_view(
                        C12MpMintWitnessMaterialViewOverrides {
                            credential_e_rest: Some(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(SecretFormDescriptor::ProtocolWitness {
                                        declared_byte_length: MIN_C12_MP_CREDENTIAL_E_REST_BYTES,
                                    }),
                                    secret_bytes: Some(vec![
                                        0x7E_u8;
                                        MIN_C12_MP_CREDENTIAL_E_REST_BYTES
                                    ]),
                                },
                            )),
                            ..C12MpMintWitnessMaterialViewOverrides::default()
                        },
                    ),
                )),
            },
        )),
        ..ProveMintInputOverrides::default()
    });
    let mint_diff_descriptor = build_prove_mint_input(ProveMintInputOverrides {
        witness_single_use_descriptor: Some(None),
        ..ProveMintInputOverrides::default()
    });

    let mint_payload_a = build_prove_mint_payload(ProveMintPayloadOverrides::default());
    let mint_payload_b = build_prove_mint_payload(ProveMintPayloadOverrides::default());
    let mint_payload_diff_ctx = build_prove_mint_payload(ProveMintPayloadOverrides {
        context: Some(build_delivery_proof_execution_context(
            DeliveryProofExecutionContextOverrides {
                idempotency_key: Some(build_stage_idempotency_key(
                    StageIdempotencyKeyConstructorParamsOverrides {
                        correlation_id: Some([0x99_u8; CORRELATION_ID_BYTE_LENGTH]),
                        ..StageIdempotencyKeyConstructorParamsOverrides::default()
                    },
                )),
                ..DeliveryProofExecutionContextOverrides::default()
            },
        )),
        ..ProveMintPayloadOverrides::default()
    });

    let transfer_with_sk_a = build_prove_transfer_input(ProveTransferInputOverrides {
        author_envelope_secret_key: Some(Some(build_envelope_secret_key_product(
            EnvelopeSecretKeyProductConstructorParamsOverrides::default(),
        ))),
        ..ProveTransferInputOverrides::default()
    });
    let transfer_with_sk_b = build_prove_transfer_input(ProveTransferInputOverrides {
        author_envelope_secret_key: Some(Some(build_envelope_secret_key_product(
            EnvelopeSecretKeyProductConstructorParamsOverrides::default(),
        ))),
        ..ProveTransferInputOverrides::default()
    });
    let transfer_with_diff_sk_bytes = build_prove_transfer_input(ProveTransferInputOverrides {
        author_envelope_secret_key: Some(Some(build_envelope_secret_key_product(
            EnvelopeSecretKeyProductConstructorParamsOverrides {
                form_descriptor: Some(EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient),
                view: Some(EnvelopeSecretKeyView::ElGamalBls12_381Recipient(
                    build_elgamal_recipient_secret_key_view(
                        ElGamalRecipientSecretKeyViewOverrides {
                            scalar_x: Some(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(
                                        SecretFormDescriptor::RecipientEnvelopeSecret {
                                            declared_byte_length: PAIRING_SCALAR_BYTES,
                                        },
                                    ),
                                    secret_bytes: Some([0x19_u8; PAIRING_SCALAR_BYTES].to_vec()),
                                },
                            )),
                            ..ElGamalRecipientSecretKeyViewOverrides::default()
                        },
                    ),
                )),
            },
        ))),
        ..ProveTransferInputOverrides::default()
    });
    let transfer_without_sk = build_prove_transfer_input(ProveTransferInputOverrides::default());

    let transfer_payload_a = build_prove_transfer_payload(ProveTransferPayloadOverrides::default());
    let transfer_payload_b = build_prove_transfer_payload(ProveTransferPayloadOverrides::default());
    let transfer_payload_diff_addr = build_prove_transfer_payload(ProveTransferPayloadOverrides {
        input: Some(build_prove_transfer_input(ProveTransferInputOverrides {
            addressing_forms: Some(build_delivery_proof_addressing_forms(
                DeliveryProofAddressingFormsOverrides::default(),
            )),
            ..ProveTransferInputOverrides::default()
        })),
        ..ProveTransferPayloadOverrides::default()
    });

    let env_mint_a = DeliveryProofInvocationEnvelope::ProveMint(build_prove_mint_input(
        ProveMintInputOverrides::default(),
    ));
    let env_mint_b = DeliveryProofInvocationEnvelope::ProveMint(build_prove_mint_input(
        ProveMintInputOverrides::default(),
    ));
    let env_transfer = DeliveryProofInvocationEnvelope::ProveTransfer(build_prove_transfer_input(
        ProveTransferInputOverrides::default(),
    ));
    let env_verify_a = DeliveryProofInvocationEnvelope::Verify(build_verify_delivery_input(
        VerifyDeliveryInputOverrides::default(),
    ));
    let env_verify_b = DeliveryProofInvocationEnvelope::Verify(build_verify_delivery_input(
        VerifyDeliveryInputOverrides::default(),
    ));

    // Act
    let equal_outcomes = [
        mint_a == mint_b,
        mint_payload_a == mint_payload_b,
        transfer_with_sk_a == transfer_with_sk_b,
        transfer_payload_a == transfer_payload_b,
        env_mint_a == env_mint_b,
        env_verify_a == env_verify_b,
    ];
    let unequal_outcomes = [
        mint_a != mint_diff_witness_bytes,
        mint_a != mint_diff_descriptor,
        mint_payload_a != mint_payload_diff_ctx,
        transfer_with_sk_a != transfer_with_diff_sk_bytes,
        transfer_with_sk_a != transfer_without_sk,
        transfer_payload_a != transfer_payload_diff_addr,
        env_mint_a != env_transfer,
        env_transfer != env_verify_a,
        env_mint_a != env_verify_a,
    ];

    // Assert
    assert_eq!(equal_outcomes, [true; 6]);
    assert_eq!(unequal_outcomes, [true; 9]);
} // secret_bearing_inputs_payloads_and_envelopes_compare_form_and_secret_content_under_test_cfg
