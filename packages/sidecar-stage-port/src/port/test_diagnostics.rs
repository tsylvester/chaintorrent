//! Unit tests proving secret-free `Debug` and `Display` diagnostics across all twelve secret- and single-use-bearing boundary carriers.

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};
use protocol_products::capsule_and_key_forms::{
    EncapsulatedKeyFormDescriptor, EncapsulatedKeyProductConstructorParamsOverrides,
    EncapsulatedKeyViewOverrides, PieceGroupKeyProductConstructorParamsOverrides,
    PieceGroupKeyViewOverrides, SidecarEntryFormDescriptor, SidecarWrapSuiteIdentifier,
    SingleUseEncapsulatedKeyProductConstructorParamsOverrides,
    SingleUsePieceGroupKeyProductConstructorParamsOverrides, build_encapsulated_key_product,
    build_encapsulated_key_view, build_piece_group_key_product, build_piece_group_key_view,
    build_single_use_encapsulated_key_product, build_single_use_piece_group_key_product,
};
use protocol_products::compatibility_suite::DeploymentAuthorityPosture;
use protocol_products::credential_forms::CredentialForm;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleVerificationSecretProductConstructorParamsOverrides,
    MerkleVerificationSecretViewOverrides, PlaintextRootDisclosureMode,
    VERIFICATION_SECRET_BYTE_LENGTH, build_merkle_verification_secret_product,
    build_merkle_verification_secret_view,
};
use protocol_products::piece_geometry::{CounterLayout, GroupIndexForm};

use crate::declaration::{
    KeyCustodyLifecycleMode, SidecarCapsuleCoinInput, SidecarEncapsulatedKeyInput,
    SidecarPieceGroupKeyInput, SidecarPieceGroupKeyOutput, SidecarPieceGroupKeySlotForm,
};
use crate::derivation_context::{DerivationContextForm, DerivationRole};

use super::{
    BuildHeaderSidecarInputOverrides, BuildHeaderSidecarPayloadOverrides, SidecarBuildSourceInput,
    SidecarEncapsulateGroupBuildInputOverrides, SidecarKeyedVerificationBuildInputOverrides,
    SidecarStageInput, SidecarStageOutput, UnwrapPieceGroupKeyInputOverrides,
    UnwrapPieceGroupKeyOutputOverrides, UnwrapPieceGroupKeyPayloadOverrides,
    WrapPieceGroupKeyInputOverrides, WrapPieceGroupKeyPayloadOverrides,
    build_build_header_sidecar_input, build_build_header_sidecar_payload,
    build_sidecar_encapsulate_group_build_input, build_sidecar_keyed_verification_build_input,
    build_unwrap_piece_group_key_input, build_unwrap_piece_group_key_output,
    build_unwrap_piece_group_key_payload, build_wrap_piece_group_key_input,
    build_wrap_piece_group_key_payload,
};

const WRAP_CTX_FORM: DerivationContextForm = DerivationContextForm::ParameterSetGroup {
    role: DerivationRole::SidecarKeyWrap,
    authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
    credential_form: CredentialForm::C12MpCat5Asset,
    wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
    counter_layout: CounterLayout::SixtyFourIvSixtyFour,
    deployment_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
    plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
};

const KEM_CTX_FORM: DerivationContextForm = DerivationContextForm::ParameterSetGroup {
    role: DerivationRole::KemEncapsulation,
    authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
    credential_form: CredentialForm::C12MpCat5Asset,
    wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
    counter_layout: CounterLayout::SixtyFourIvSixtyFour,
    deployment_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
    plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
};

/// Covers: CR-06, CR-11, EC-01, BRANCH-SECRET-FREE-DIAGNOSTICS-AND-CONSTANT-TIME-TEST-EQUALITY
/// Contract: Debug and Display across all twelve secret- and single-use-bearing boundary carriers render closed descriptors and counts without exposing raw secret bytes.
/// Arrange: matching-form boundary carriers carrying embedded ASCII secret markers across all twelve secret-bearing types including PreWrappedEntries.
/// Act: format each carrier via Debug and Display.
/// Assert: zero Debug or Display strings contain any embedded ASCII secret marker.
#[test]
fn diagnostics_omit_secret_bytes_across_all_secret_bearing_carriers() {
    // Arrange
    let encap_form = SecretFormDescriptor::DerivedKeyMaterial {
        declared_byte_length: 64,
    };
    let pgk_form = SecretFormDescriptor::PieceGroupKey {
        declared_byte_length: 32,
    };
    let coin_entropy_form = SecretFormDescriptor::EntropyDraw {
        declared_byte_length: 20,
    };
    let coin_seed_form = SecretFormDescriptor::DerivedKeyMaterial {
        declared_byte_length: 20,
    };
    let verif_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: VERIFICATION_SECRET_BYTE_LENGTH,
    };
    let encap_a = *b"SECRET_ENCAP_MARKER_ALPHA_000001SECRET_ENCAP_MARKER_ALPHA_000001";
    let pgk_a = *b"SECRET_PGK_MARKER_ALPHA_00000001";
    let coin_a = b"SECRET_COIN_ALPHA_16";
    let verif_a = *b"SECRET_VERIF_ALPHA_0000000000001";
    let markers: &[&str] = &[
        "SECRET_ENCAP_MARKER_ALPHA",
        "SECRET_PGK_MARKER_ALPHA",
        "SECRET_COIN_ALPHA",
        "SECRET_VERIF_ALPHA",
    ];

    let wrap_1 = build_wrap_piece_group_key_payload(WrapPieceGroupKeyPayloadOverrides {
        input: Some(build_wrap_piece_group_key_input(
            WrapPieceGroupKeyInputOverrides {
                encapsulated_key: Some(SidecarEncapsulatedKeyInput::MultiUseInMemory(
                    build_encapsulated_key_product(
                        EncapsulatedKeyProductConstructorParamsOverrides {
                            form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
                            view: Some(build_encapsulated_key_view(EncapsulatedKeyViewOverrides {
                                form_descriptor: Some(
                                    EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
                                ),
                                key_material: Some(build_secret_wrapper(
                                    SecretWrapperConstructorParamsOverrides {
                                        form_descriptor: Some(encap_form),
                                        secret_bytes: Some(encap_a.to_vec()),
                                    },
                                )),
                                ..Default::default()
                            })),
                        },
                    ),
                )),
                piece_group_key: Some(SidecarPieceGroupKeyInput::SingleUseMoveOnly(
                    build_single_use_piece_group_key_product(
                        SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                            view: Some(build_piece_group_key_view(PieceGroupKeyViewOverrides {
                                key_material: Some(build_secret_wrapper(
                                    SecretWrapperConstructorParamsOverrides {
                                        form_descriptor: Some(pgk_form),
                                        secret_bytes: Some(pgk_a.to_vec()),
                                    },
                                )),
                                ..Default::default()
                            })),
                            ..Default::default()
                        },
                    ),
                )),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let unwrap_1 = build_unwrap_piece_group_key_payload(UnwrapPieceGroupKeyPayloadOverrides {
        input: Some(build_unwrap_piece_group_key_input(
            UnwrapPieceGroupKeyInputOverrides {
                encapsulated_key: Some(SidecarEncapsulatedKeyInput::SingleUseMoveOnly(
                    build_single_use_encapsulated_key_product(
                        SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                            form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
                            view: Some(build_encapsulated_key_view(EncapsulatedKeyViewOverrides {
                                form_descriptor: Some(
                                    EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
                                ),
                                key_material: Some(build_secret_wrapper(
                                    SecretWrapperConstructorParamsOverrides {
                                        form_descriptor: Some(encap_form),
                                        secret_bytes: Some(encap_a.to_vec()),
                                    },
                                )),
                                ..Default::default()
                            })),
                        },
                    ),
                )),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let out_1 = build_unwrap_piece_group_key_output(UnwrapPieceGroupKeyOutputOverrides {
        piece_group_key: Some(SidecarPieceGroupKeyOutput::MultiUseInMemory(
            build_piece_group_key_product(PieceGroupKeyProductConstructorParamsOverrides {
                view: Some(build_piece_group_key_view(PieceGroupKeyViewOverrides {
                    key_material: Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(pgk_form),
                            secret_bytes: Some(pgk_a.to_vec()),
                        },
                    )),
                    ..Default::default()
                })),
                ..Default::default()
            }),
        )),
    });
    let group_1 =
        build_sidecar_encapsulate_group_build_input(SidecarEncapsulateGroupBuildInputOverrides {
            piece_group_key: Some(SidecarPieceGroupKeyInput::SingleUseMoveOnly(
                build_single_use_piece_group_key_product(
                    SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                        view: Some(build_piece_group_key_view(PieceGroupKeyViewOverrides {
                            key_material: Some(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(pgk_form),
                                    secret_bytes: Some(pgk_a.to_vec()),
                                },
                            )),
                            ..Default::default()
                        })),
                        ..Default::default()
                    },
                ),
            )),
            capsule_coins: Some(Some(SidecarCapsuleCoinInput::SingleUseEntropy(
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
                        secret_form: coin_entropy_form,
                    }),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(coin_entropy_form),
                            secret_bytes: Some(coin_a.to_vec()),
                        },
                    ))),
                }),
            ))),
            ..Default::default()
        });
    let kv_1 =
        build_sidecar_keyed_verification_build_input(SidecarKeyedVerificationBuildInputOverrides {
            verification_secret: Some(build_merkle_verification_secret_product(
                MerkleVerificationSecretProductConstructorParamsOverrides {
                    view: Some(build_merkle_verification_secret_view(
                        MerkleVerificationSecretViewOverrides {
                            verification_secret: Some(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(verif_form),
                                    secret_bytes: Some(verif_a.to_vec()),
                                },
                            )),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            )),
            capsule_coins: Some(Some(SidecarCapsuleCoinInput::ConfidentialSeed(
                build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(coin_seed_form),
                    secret_bytes: Some(coin_a.to_vec()),
                }),
            ))),
        });
    let prewrapped_1 = SidecarBuildSourceInput::PreWrappedEntries {
        wrap_context_form: WRAP_CTX_FORM,
        kem_encapsulation_context_form: None,
        group_index_form: GroupIndexForm::EvmAbi,
        entry_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
        entries: Vec::new(),
        keyed_verification_entry: None,
        keyed_verification_secret: Some(build_merkle_verification_secret_product(
            MerkleVerificationSecretProductConstructorParamsOverrides {
                view: Some(build_merkle_verification_secret_view(
                    MerkleVerificationSecretViewOverrides {
                        verification_secret: Some(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(verif_form),
                                secret_bytes: Some(verif_a.to_vec()),
                            },
                        )),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            },
        )),
    };
    let build_1 = build_build_header_sidecar_payload(BuildHeaderSidecarPayloadOverrides {
        input: Some(build_build_header_sidecar_input(
            BuildHeaderSidecarInputOverrides {
                build_source: Some(SidecarBuildSourceInput::EncapsulateAndWrap {
                    wrap_context_form: WRAP_CTX_FORM,
                    kem_encapsulation_context_form: KEM_CTX_FORM,
                    group_index_form: GroupIndexForm::EvmAbi,
                    piece_group_key_slot: SidecarPieceGroupKeySlotForm {
                        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                        custody_mode: KeyCustodyLifecycleMode::SingleUseMoveOnly,
                    },
                    groups: vec![build_sidecar_encapsulate_group_build_input(
                        SidecarEncapsulateGroupBuildInputOverrides {
                            piece_group_key: Some(SidecarPieceGroupKeyInput::SingleUseMoveOnly(
                                build_single_use_piece_group_key_product(
                                    SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                                        view: Some(build_piece_group_key_view(
                                            PieceGroupKeyViewOverrides {
                                                key_material: Some(build_secret_wrapper(
                                                    SecretWrapperConstructorParamsOverrides {
                                                        form_descriptor: Some(pgk_form),
                                                        secret_bytes: Some(pgk_a.to_vec()),
                                                    },
                                                )),
                                                ..Default::default()
                                            },
                                        )),
                                        ..Default::default()
                                    },
                                ),
                            )),
                            capsule_coins: Some(Some(SidecarCapsuleCoinInput::SingleUseEntropy(
                                build_single_use_wrapper(
                                    SingleUseWrapperConstructorParamsOverrides {
                                        form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
                                            secret_form: coin_entropy_form,
                                        }),
                                        material: Some(SingleUseMaterial::Secret(
                                            build_secret_wrapper(
                                                SecretWrapperConstructorParamsOverrides {
                                                    form_descriptor: Some(coin_entropy_form),
                                                    secret_bytes: Some(coin_a.to_vec()),
                                                },
                                            ),
                                        )),
                                    },
                                ),
                            ))),
                            ..Default::default()
                        },
                    )],
                    keyed_verification: Some(build_sidecar_keyed_verification_build_input(
                        SidecarKeyedVerificationBuildInputOverrides {
                            verification_secret: Some(build_merkle_verification_secret_product(
                                MerkleVerificationSecretProductConstructorParamsOverrides {
                                    view: Some(build_merkle_verification_secret_view(
                                        MerkleVerificationSecretViewOverrides {
                                            verification_secret: Some(build_secret_wrapper(
                                                SecretWrapperConstructorParamsOverrides {
                                                    form_descriptor: Some(verif_form),
                                                    secret_bytes: Some(verif_a.to_vec()),
                                                },
                                            )),
                                            ..Default::default()
                                        },
                                    )),
                                    ..Default::default()
                                },
                            )),
                            capsule_coins: Some(Some(SidecarCapsuleCoinInput::ConfidentialSeed(
                                build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(coin_seed_form),
                                    secret_bytes: Some(coin_a.to_vec()),
                                }),
                            ))),
                        },
                    )),
                }),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let stage_in_1 = SidecarStageInput::WrapPieceGroupKey(build_wrap_piece_group_key_input(
        WrapPieceGroupKeyInputOverrides {
            piece_group_key: Some(SidecarPieceGroupKeyInput::SingleUseMoveOnly(
                build_single_use_piece_group_key_product(
                    SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                        view: Some(build_piece_group_key_view(PieceGroupKeyViewOverrides {
                            key_material: Some(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(pgk_form),
                                    secret_bytes: Some(pgk_a.to_vec()),
                                },
                            )),
                            ..Default::default()
                        })),
                        ..Default::default()
                    },
                ),
            )),
            ..Default::default()
        },
    ));
    let stage_out_1 = SidecarStageOutput::UnwrapPieceGroupKey(build_unwrap_piece_group_key_output(
        UnwrapPieceGroupKeyOutputOverrides {
            piece_group_key: Some(SidecarPieceGroupKeyOutput::MultiUseInMemory(
                build_piece_group_key_product(PieceGroupKeyProductConstructorParamsOverrides {
                    view: Some(build_piece_group_key_view(PieceGroupKeyViewOverrides {
                        key_material: Some(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(pgk_form),
                                secret_bytes: Some(pgk_a.to_vec()),
                            },
                        )),
                        ..Default::default()
                    })),
                    ..Default::default()
                }),
            )),
        },
    ));

    // Act
    let rendered = vec![
        format!("{wrap_1:?}"),
        format!("{wrap_1}"),
        format!("{:?}", wrap_1.input),
        format!("{}", wrap_1.input),
        format!("{unwrap_1:?}"),
        format!("{unwrap_1}"),
        format!("{:?}", unwrap_1.input),
        format!("{}", unwrap_1.input),
        format!("{out_1:?}"),
        format!("{out_1}"),
        format!("{group_1:?}"),
        format!("{group_1}"),
        format!("{kv_1:?}"),
        format!("{kv_1}"),
        format!("{prewrapped_1:?}"),
        format!("{prewrapped_1}"),
        format!("{build_1:?}"),
        format!("{build_1}"),
        format!("{:?}", build_1.input),
        format!("{}", build_1.input),
        format!("{:?}", build_1.input.build_source),
        format!("{}", build_1.input.build_source),
        format!("{stage_in_1:?}"),
        format!("{stage_in_1}"),
        format!("{stage_out_1:?}"),
        format!("{stage_out_1}"),
    ];

    // Assert
    for text in &rendered {
        for marker in markers {
            assert!(
                !text.contains(marker),
                "secret marker leaked in diagnostic output: {text}"
            );
        }
    }
} // diagnostics_omit_secret_bytes_across_all_secret_bearing_carriers
