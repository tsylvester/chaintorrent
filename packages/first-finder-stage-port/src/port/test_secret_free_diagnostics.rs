//! Unit tests covering secret-free form-descriptor-only `Debug` and `Display` rendering on all secret- and single-use-bearing port inputs, envelopes, payloads, constructor params, and parts in [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
};
use protocol_products::capsule_and_key_forms::{
    AES_256_PIECE_GROUP_KEY_BYTES, EncapsulatedKeyFormDescriptor, EncapsulatedKeyViewOverrides,
    PieceGroupKeyFormDescriptor, PieceGroupKeyViewOverrides,
    SingleUseEncapsulatedKeyProductConstructorParamsOverrides,
    SingleUsePieceGroupKeyProductConstructorParamsOverrides, build_encapsulated_key_view,
    build_piece_group_key_view, build_single_use_encapsulated_key_product,
    build_single_use_piece_group_key_product,
};
use protocol_products::compatibility_suite::AES_CTR_64_IV_BYTES;
use protocol_products::credential_forms::{
    C12MpIssuanceSecretMaterialViewOverrides, C12MpMintWitnessMaterialViewOverrides,
    IssuanceSecretFormDescriptor, IssuanceSecretProductConstructorParamsOverrides,
    IssuanceSecretView, MIN_C12_MP_CREDENTIAL_E_REST_BYTES, MIN_C12_MP_TRAPDOOR_T0_BYTES,
    ReissueWitnessFormDescriptor, ReissueWitnessProductConstructorParamsOverrides,
    ReissueWitnessView, build_c12_mp_issuance_secret_material_view,
    build_c12_mp_mint_witness_material_view, build_issuance_secret_product,
    build_reissue_witness_product,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdViewOverrides,
    SingleUseDeploymentIdConstructorParamsOverrides, build_deployment_id_view,
    build_single_use_deployment_id,
};
use protocol_products::envelope_and_pop_forms::{
    MIN_MLWE_WRAP_COINS_BYTES, MlweWrapCoinsViewOverrides, WrapCoinsFormDescriptor,
    WrapCoinsProductConstructorParamsOverrides, WrapCoinsView, build_mlwe_wrap_coins_view,
    build_wrap_coins_product,
};
use protocol_products::intent_and_voucher_forms::{
    PqSignedIntentViewOverrides, SignedIntentConstructorParamsOverrides,
    SignedIntentFormDescriptor, SignedIntentView, build_pq_signed_intent_view,
    build_signed_intent_product,
};
use protocol_products::key_commitment::ML_DSA_87_SIGNATURE_BYTES;
use protocol_products::piece_geometry::CounterLayout;

use super::{
    DeploymentBootstrapInput, DeploymentBootstrapInputConstructorParamsOverrides,
    EscrowKemAndDeliveryInput, EscrowKemAndDeliveryInputConstructorParamsOverrides,
    FirstFinderDurableBootstrapInput, FirstFinderDurableBootstrapInputConstructorParamsOverrides,
    FirstFinderStageFreshInput, FirstFinderStageInvocationEnvelope, FirstFinderStagePortPayload,
    FirstFinderStagePortPayloadOverrides, FirstFinderStagePortPayloadParamsOverrides,
    FirstFinderStagePortPayloadPartsOverrides, RegistrationAndSeedingInput,
    RegistrationAndSeedingInputConstructorParamsOverrides,
    build_deployment_bootstrap_input_constructor_params,
    build_escrow_kem_and_delivery_input_constructor_params,
    build_first_finder_durable_bootstrap_input_constructor_params,
    build_first_finder_stage_port_payload, build_first_finder_stage_port_payload_params,
    build_first_finder_stage_port_payload_parts, build_first_finder_stage_resume_by_key_input,
    build_foreground_ingest_input, build_registration_and_seeding_input_constructor_params,
};

/// Covers: CR-05, FF-04, FF-06, BRANCH-PORT-SECRET-BEARING-DEBUG-DISPLAY-SECRET-FREE
/// Contract: Debug and Display on every secret- and single-use-bearing port input, envelope, payload, constructor params, and parts render solely form descriptors, spellings, and counts with zero raw secret sentinel bytes.
/// Arrange: distinct ASCII sentinels injected into all 11 secret/single-use fields of DeploymentBootstrapInput, EscrowKemAndDeliveryInput, and RegistrationAndSeedingInput, flowed through ConstructorParams -> Validated -> DurableBootstrap -> FreshInput -> InvocationEnvelope -> PortPayloadParams -> PortPayload -> PortPayloadParts -> DurableParts -> SlotParts plus ForegroundIngest and ResumeByKey variants.
/// Act: format every one of the 17 types via both Debug (`{:?}`) and Display (`{}`).
/// Assert: every formatted output is non-empty and contains none of the 11 raw sentinel ASCII markers or their decimal byte sequences.
#[test]
fn secret_bearing_port_types_format_secret_free_debug_and_display() {
    // Arrange
    let sentinels: [&str; 11] = [
        "DEP_ID_SENTINEL",
        "IV_LEAK!",
        "ENTROPY_SENTINEL",
        "CIPHER_STATE_SENTINEL",
        "TRAPDOOR_SENTINEL",
        "PIECE_KEY_SENTINEL",
        "ISSUANCE_SENTINEL",
        "WITNESS_SENTINEL",
        "ENCAP_KEY_SENTINEL",
        "WRAP_COINS_SENTINEL",
        "INTENT_SIG_SENTINEL",
    ];
    let dep_id_bytes: [u8; BYTES64_IDENTIFIER_BYTES] =
        *b"DEP_ID_SENTINEL_0123456789ABCDEFDEP_ID_SENTINEL_0123456789ABCDEF";
    let dep_params = build_deployment_bootstrap_input_constructor_params(
        DeploymentBootstrapInputConstructorParamsOverrides {
            deployment_id_allocation: Some(build_single_use_deployment_id(
                SingleUseDeploymentIdConstructorParamsOverrides {
                    view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                        bytes: Some(dep_id_bytes),
                    })),
                    ..Default::default()
                },
            )),
            payload_cipher_iv: Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                        material_kind: PublicSingleUseMaterialKind::PayloadCipherIv,
                        declared_byte_length: AES_CTR_64_IV_BYTES,
                    }),
                    material: Some(SingleUseMaterial::Public(b"IV_LEAK!".to_vec())),
                },
            )),
            entropy_draw: Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
                        declared_byte_length: 32,
                    }),
                    secret_bytes: Some(b"ENTROPY_SENTINEL_DO_NOT_LEAK_001".to_vec()),
                },
            )),
            cipher_state: Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::CipherState {
                        declared_byte_length: 48,
                    }),
                    secret_bytes: Some(
                        b"CIPHER_STATE_SENTINEL_DO_NOT_LEAK_00000000000002".to_vec(),
                    ),
                },
            )),
            trapdoor_intermediate: Some(Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::TrapdoorSetupIntermediate {
                        declared_byte_length: MIN_C12_MP_TRAPDOOR_T0_BYTES,
                    }),
                    secret_bytes: Some(
                        b"TRAPDOOR_SENTINEL_"
                            .iter()
                            .copied()
                            .cycle()
                            .take(MIN_C12_MP_TRAPDOOR_T0_BYTES)
                            .collect(),
                    ),
                },
            ))),
            piece_group_keys: Some(vec![build_single_use_piece_group_key_product(
                SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour),
                    view: Some(build_piece_group_key_view(PieceGroupKeyViewOverrides {
                        counter_layout: Some(CounterLayout::SixtyFourIvSixtyFour),
                        key_material: Some(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(SecretFormDescriptor::PieceGroupKey {
                                    declared_byte_length: AES_256_PIECE_GROUP_KEY_BYTES,
                                }),
                                secret_bytes: Some(b"PIECE_KEY_SENTINEL_DO_NOT_LEAK_3".to_vec()),
                            },
                        )),
                        ..Default::default()
                    })),
                },
            )]),
            ..Default::default()
        },
    );
    let enc_key_len = EncapsulatedKeyFormDescriptor::C12MpCat5Asset.key_byte_length();
    let escrow_params = build_escrow_kem_and_delivery_input_constructor_params(
        EscrowKemAndDeliveryInputConstructorParamsOverrides {
            issuance_secret: Some(build_issuance_secret_product(
                IssuanceSecretProductConstructorParamsOverrides {
                    form_descriptor: Some(IssuanceSecretFormDescriptor::C12MpCat5Asset),
                    view: Some(IssuanceSecretView::C12MpCat5Asset(
                        build_c12_mp_issuance_secret_material_view(
                            C12MpIssuanceSecretMaterialViewOverrides {
                                trapdoor_t0: Some(build_secret_wrapper(
                                    SecretWrapperConstructorParamsOverrides {
                                        form_descriptor: Some(
                                            SecretFormDescriptor::IssuanceSecret {
                                                declared_byte_length: MIN_C12_MP_TRAPDOOR_T0_BYTES,
                                            },
                                        ),
                                        secret_bytes: Some(
                                            b"ISSUANCE_SENTINEL_"
                                                .iter()
                                                .copied()
                                                .cycle()
                                                .take(MIN_C12_MP_TRAPDOOR_T0_BYTES)
                                                .collect(),
                                        ),
                                    },
                                )),
                                ..Default::default()
                            },
                        ),
                    )),
                },
            )),
            mint_reissue_witness: Some(build_reissue_witness_product(
                ReissueWitnessProductConstructorParamsOverrides {
                    form_descriptor: Some(ReissueWitnessFormDescriptor::C12MpCat5AssetMint),
                    view: Some(ReissueWitnessView::C12MpCat5AssetMint(
                        build_c12_mp_mint_witness_material_view(
                            C12MpMintWitnessMaterialViewOverrides {
                                credential_e_rest: Some(build_secret_wrapper(
                                    SecretWrapperConstructorParamsOverrides {
                                        form_descriptor: Some(
                                            SecretFormDescriptor::ProtocolWitness {
                                                declared_byte_length:
                                                    MIN_C12_MP_CREDENTIAL_E_REST_BYTES,
                                            },
                                        ),
                                        secret_bytes: Some(
                                            b"WITNESS_SENTINEL_"
                                                .iter()
                                                .copied()
                                                .cycle()
                                                .take(MIN_C12_MP_CREDENTIAL_E_REST_BYTES)
                                                .collect(),
                                        ),
                                    },
                                )),
                                ..Default::default()
                            },
                        ),
                    )),
                },
            )),
            encapsulated_keys: Some(vec![build_single_use_encapsulated_key_product(
                SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
                    view: Some(build_encapsulated_key_view(EncapsulatedKeyViewOverrides {
                        form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
                        key_material: Some(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
                                    declared_byte_length: enc_key_len,
                                }),
                                secret_bytes: Some(
                                    b"ENCAP_KEY_SENTINEL_"
                                        .iter()
                                        .copied()
                                        .cycle()
                                        .take(enc_key_len)
                                        .collect(),
                                ),
                            },
                        )),
                        ..Default::default()
                    })),
                },
            )]),
            self_grant_wrap_coins: Some(build_wrap_coins_product(
                WrapCoinsProductConstructorParamsOverrides {
                    form_descriptor: Some(WrapCoinsFormDescriptor::C12MpCat5AssetMlwe),
                    view: Some(WrapCoinsView::C12MpCat5AssetMlwe(
                        build_mlwe_wrap_coins_view(MlweWrapCoinsViewOverrides {
                            lattice_wrap_coins: Some(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(SecretFormDescriptor::ProtocolWitness {
                                        declared_byte_length: MIN_MLWE_WRAP_COINS_BYTES,
                                    }),
                                    secret_bytes: Some(
                                        b"WRAP_COINS_SENTINEL_"
                                            .iter()
                                            .copied()
                                            .cycle()
                                            .take(MIN_MLWE_WRAP_COINS_BYTES)
                                            .collect(),
                                    ),
                                },
                            )),
                            ..Default::default()
                        }),
                    )),
                },
            )),
            ..Default::default()
        },
    );
    let reg_params = build_registration_and_seeding_input_constructor_params(
        RegistrationAndSeedingInputConstructorParamsOverrides {
            signed_intents: Some(vec![build_signed_intent_product(
                SignedIntentConstructorParamsOverrides {
                    form_descriptor: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
                    view: Some(SignedIntentView::PqNativeMlDsa87(
                        build_pq_signed_intent_view(PqSignedIntentViewOverrides {
                            chain_id: Some(512_001),
                            signature_bytes: Some(
                                b"INTENT_SIG_SENTINEL_"
                                    .iter()
                                    .copied()
                                    .cycle()
                                    .take(ML_DSA_87_SIGNATURE_BYTES)
                                    .collect(),
                            ),
                            ..Default::default()
                        }),
                    )),
                },
            )]),
            ..Default::default()
        },
    );

    // Act
    let mut rendered = vec![
        format!("{dep_params:?}"),
        format!("{dep_params}"),
        format!("{escrow_params:?}"),
        format!("{escrow_params}"),
        format!("{reg_params:?}"),
        format!("{reg_params}"),
    ];
    let dep = DeploymentBootstrapInput::try_new(dep_params)
        .expect("sentinel deployment bootstrap params are valid");
    let escrow = EscrowKemAndDeliveryInput::try_new(escrow_params)
        .expect("sentinel escrow KEM params are valid");
    let reg = RegistrationAndSeedingInput::try_new(reg_params)
        .expect("sentinel registration and seeding params are valid");
    rendered.extend([
        format!("{dep:?}"),
        format!("{dep}"),
        format!("{escrow:?}"),
        format!("{escrow}"),
        format!("{reg:?}"),
        format!("{reg}"),
    ]);
    let durable_params = build_first_finder_durable_bootstrap_input_constructor_params(
        FirstFinderDurableBootstrapInputConstructorParamsOverrides {
            deployment_bootstrap: Some(dep),
            escrow_kem_and_delivery: Some(escrow),
            registration_and_seeding: Some(reg),
            ..Default::default()
        },
    );
    rendered.extend([format!("{durable_params:?}"), format!("{durable_params}")]);
    let durable = FirstFinderDurableBootstrapInput::try_new(durable_params)
        .expect("sentinel durable bootstrap params are valid");
    rendered.extend([format!("{durable:?}"), format!("{durable}")]);
    let fresh_durable = FirstFinderStageFreshInput::DurableBootstrap(Box::new(durable));
    rendered.extend([format!("{fresh_durable:?}"), format!("{fresh_durable}")]);
    let envelope_fresh = FirstFinderStageInvocationEnvelope::Fresh(fresh_durable);
    rendered.extend([format!("{envelope_fresh:?}"), format!("{envelope_fresh}")]);
    let payload_params =
        build_first_finder_stage_port_payload_params(FirstFinderStagePortPayloadParamsOverrides {
            envelope: Some(envelope_fresh),
            ..Default::default()
        });
    rendered.extend([format!("{payload_params:?}"), format!("{payload_params}")]);
    let payload = FirstFinderStagePortPayload::from_validated(payload_params);
    rendered.extend([format!("{payload:?}"), format!("{payload}")]);
    let payload_parts = payload.into_parts();
    rendered.extend([format!("{payload_parts:?}"), format!("{payload_parts}")]);
    let recovered_durable = match payload_parts.envelope {
        FirstFinderStageInvocationEnvelope::Fresh(
            FirstFinderStageFreshInput::DurableBootstrap(durable),
        ) => Some(durable),
        FirstFinderStageInvocationEnvelope::Fresh(
            FirstFinderStageFreshInput::ForegroundIngest(_),
        )
        | FirstFinderStageInvocationEnvelope::ResumeByKey(_) => None,
    }
    .expect("expected DurableBootstrap envelope");
    let durable_parts = recovered_durable.into_parts();
    rendered.extend([format!("{durable_parts:?}"), format!("{durable_parts}")]);
    let dep_parts = durable_parts.deployment_bootstrap.into_parts();
    let escrow_parts = durable_parts.escrow_kem_and_delivery.into_parts();
    let reg_parts = durable_parts.registration_and_seeding.into_parts();
    rendered.extend([
        format!("{dep_parts:?}"),
        format!("{dep_parts}"),
        format!("{escrow_parts:?}"),
        format!("{escrow_parts}"),
        format!("{reg_parts:?}"),
        format!("{reg_parts}"),
    ]);
    let fresh_fg = FirstFinderStageFreshInput::ForegroundIngest(Box::new(
        build_foreground_ingest_input(Default::default()),
    ));
    let fg_payload =
        build_first_finder_stage_port_payload(FirstFinderStagePortPayloadOverrides::default());
    let resume_envelope = FirstFinderStageInvocationEnvelope::ResumeByKey(
        build_first_finder_stage_resume_by_key_input(Default::default()),
    );
    rendered.extend([
        format!("{fresh_fg:?}"),
        format!("{fresh_fg}"),
        format!("{fg_payload:?}"),
        format!("{fg_payload}"),
        format!("{resume_envelope:?}"),
        format!("{resume_envelope}"),
    ]);
    let resume_parts =
        build_first_finder_stage_port_payload_parts(FirstFinderStagePortPayloadPartsOverrides {
            envelope: Some(resume_envelope),
            ..Default::default()
        });
    rendered.extend([format!("{resume_parts:?}"), format!("{resume_parts}")]);

    // Assert
    for text in &rendered {
        assert!(!text.is_empty());
        for sentinel in sentinels {
            assert!(
                !text.contains(sentinel),
                "sentinel {sentinel} leaked in diagnostic output"
            );
            let decimal_prefix: String = sentinel
                .as_bytes()
                .iter()
                .take(6)
                .map(u8::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            assert!(
                !text.contains(&decimal_prefix),
                "decimal bytes for {sentinel} leaked in diagnostic output"
            );
        }
    }
} // secret_bearing_port_types_format_secret_free_debug_and_display
