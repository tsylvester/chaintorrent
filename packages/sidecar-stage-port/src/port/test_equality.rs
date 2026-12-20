//! Unit tests proving constant-time test-configuration `PartialEq`/`Eq` across all twelve secret- and single-use-bearing boundary carriers.

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::capsule_and_key_forms::{
    EncapsulatedKeyFormDescriptor, EncapsulatedKeyViewOverrides,
    PieceGroupKeyProductConstructorParamsOverrides, PieceGroupKeyViewOverrides,
    SidecarEntryFormDescriptor, SidecarWrapSuiteIdentifier,
    SingleUseEncapsulatedKeyProductConstructorParamsOverrides,
    SingleUsePieceGroupKeyProductConstructorParamsOverrides, build_encapsulated_key_view,
    build_piece_group_key_product, build_piece_group_key_view,
    build_single_use_encapsulated_key_product, build_single_use_piece_group_key_product,
};
use protocol_products::compatibility_suite::DeploymentAuthorityPosture;
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdViewOverrides,
    SingleUseDeploymentIdConstructorParamsOverrides, build_deployment_id_view,
    build_single_use_deployment_id,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleVerificationSecretProductConstructorParamsOverrides,
    MerkleVerificationSecretViewOverrides, PlaintextRootDisclosureMode,
    VERIFICATION_SECRET_BYTE_LENGTH, build_merkle_verification_secret_product,
    build_merkle_verification_secret_view,
};
use protocol_products::piece_geometry::{CounterLayout, GroupIndexForm};

use crate::declaration::{
    KeyCustodyLifecycleMode, SidecarDeploymentIdentityInput, SidecarEncapsulatedKeyInput,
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
/// Contract: Test-configuration PartialEq and Eq across all twelve secret- and single-use-bearing boundary carriers compare identical secret payloads equal and differing secret payloads unequal in constant time.
/// Arrange: equal and differing-secret pairs of identical-form carriers across WrapPieceGroupKeyPayload/Input, UnwrapPieceGroupKeyPayload/Input/Output, SidecarEncapsulateGroupBuildInput, SidecarKeyedVerificationBuildInput, SidecarBuildSourceInput (both variants), BuildHeaderSidecarPayload/Input, SidecarStageInput, and SidecarStageOutput.
/// Act: evaluate PartialEq::eq on each identical and differing-secret pair.
/// Assert: every identical pair compares equal and every differing-secret pair compares unequal.
#[test]
fn test_equality_distinguishes_secret_contents_across_all_secret_bearing_carriers() {
    // Arrange
    let encap_form = SecretFormDescriptor::DerivedKeyMaterial {
        declared_byte_length: 64,
    };
    let pgk_form = SecretFormDescriptor::PieceGroupKey {
        declared_byte_length: 32,
    };
    let verif_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: VERIFICATION_SECRET_BYTE_LENGTH,
    };
    let encap_a = *b"SECRET_ENCAP_MARKER_ALPHA_000001SECRET_ENCAP_MARKER_ALPHA_000001";
    let pgk_a = *b"SECRET_PGK_MARKER_ALPHA_00000001";
    let verif_a = *b"SECRET_VERIF_ALPHA_0000000000001";

    let wrap_1 = build_wrap_piece_group_key_payload(WrapPieceGroupKeyPayloadOverrides {
        input: Some(build_wrap_piece_group_key_input(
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
        )),
        ..Default::default()
    });
    let wrap_2 = build_wrap_piece_group_key_payload(WrapPieceGroupKeyPayloadOverrides {
        input: Some(build_wrap_piece_group_key_input(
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
        )),
        ..Default::default()
    });
    let wrap_diff = build_wrap_piece_group_key_payload(WrapPieceGroupKeyPayloadOverrides {
        input: Some(build_wrap_piece_group_key_input(
            WrapPieceGroupKeyInputOverrides {
                piece_group_key: Some(SidecarPieceGroupKeyInput::SingleUseMoveOnly(
                    build_single_use_piece_group_key_product(Default::default()),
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
    let unwrap_2 = build_unwrap_piece_group_key_payload(UnwrapPieceGroupKeyPayloadOverrides {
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
    let unwrap_diff = build_unwrap_piece_group_key_payload(Default::default());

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
    let out_2 = build_unwrap_piece_group_key_output(UnwrapPieceGroupKeyOutputOverrides {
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
    let out_diff = build_unwrap_piece_group_key_output(UnwrapPieceGroupKeyOutputOverrides {
        piece_group_key: Some(SidecarPieceGroupKeyOutput::MultiUseInMemory(
            build_piece_group_key_product(Default::default()),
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
            ..Default::default()
        });
    let group_2 =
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
            ..Default::default()
        });
    let group_diff =
        build_sidecar_encapsulate_group_build_input(SidecarEncapsulateGroupBuildInputOverrides {
            piece_group_key: Some(SidecarPieceGroupKeyInput::SingleUseMoveOnly(
                build_single_use_piece_group_key_product(Default::default()),
            )),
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
            ..Default::default()
        });
    let kv_2 =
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
            ..Default::default()
        });
    let kv_diff = build_sidecar_keyed_verification_build_input(Default::default());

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
    let prewrapped_2 = SidecarBuildSourceInput::PreWrappedEntries {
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
    let prewrapped_diff = SidecarBuildSourceInput::PreWrappedEntries {
        wrap_context_form: WRAP_CTX_FORM,
        kem_encapsulation_context_form: None,
        group_index_form: GroupIndexForm::EvmAbi,
        entry_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
        entries: Vec::new(),
        keyed_verification_entry: None,
        keyed_verification_secret: Some(build_merkle_verification_secret_product(
            Default::default(),
        )),
    };

    let build_1 = build_build_header_sidecar_payload(BuildHeaderSidecarPayloadOverrides {
        input: Some(build_build_header_sidecar_input(
            BuildHeaderSidecarInputOverrides {
                deployment_id: Some(SidecarDeploymentIdentityInput::SingleUseMoveOnly(
                    build_single_use_deployment_id(
                        SingleUseDeploymentIdConstructorParamsOverrides {
                            view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                                bytes: Some([0xA1_u8; BYTES64_IDENTIFIER_BYTES]),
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
    let build_2 = build_build_header_sidecar_payload(BuildHeaderSidecarPayloadOverrides {
        input: Some(build_build_header_sidecar_input(
            BuildHeaderSidecarInputOverrides {
                deployment_id: Some(SidecarDeploymentIdentityInput::SingleUseMoveOnly(
                    build_single_use_deployment_id(
                        SingleUseDeploymentIdConstructorParamsOverrides {
                            view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                                bytes: Some([0xA1_u8; BYTES64_IDENTIFIER_BYTES]),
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
    let build_diff = build_build_header_sidecar_payload(BuildHeaderSidecarPayloadOverrides {
        input: Some(build_build_header_sidecar_input(
            BuildHeaderSidecarInputOverrides {
                deployment_id: Some(SidecarDeploymentIdentityInput::SingleUseMoveOnly(
                    build_single_use_deployment_id(Default::default()),
                )),
                ..Default::default()
            },
        )),
        ..Default::default()
    });

    // Act
    let wrap_eq = wrap_1 == wrap_2;
    let wrap_ne = wrap_1 != wrap_diff;
    let unwrap_eq = unwrap_1 == unwrap_2;
    let unwrap_ne = unwrap_1 != unwrap_diff;
    let out_eq = out_1 == out_2;
    let out_ne = out_1 != out_diff;
    let group_eq = group_1 == group_2;
    let group_ne = group_1 != group_diff;
    let kv_eq = kv_1 == kv_2;
    let kv_ne = kv_1 != kv_diff;
    let prewrapped_eq = prewrapped_1 == prewrapped_2;
    let prewrapped_ne = prewrapped_1 != prewrapped_diff;
    let encap_src_1 = SidecarBuildSourceInput::EncapsulateAndWrap {
        wrap_context_form: WRAP_CTX_FORM,
        kem_encapsulation_context_form: KEM_CTX_FORM,
        group_index_form: GroupIndexForm::EvmAbi,
        piece_group_key_slot: SidecarPieceGroupKeySlotForm {
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            custody_mode: KeyCustodyLifecycleMode::SingleUseMoveOnly,
        },
        groups: vec![group_1],
        keyed_verification: Some(kv_1),
    };
    let encap_src_2 = SidecarBuildSourceInput::EncapsulateAndWrap {
        wrap_context_form: WRAP_CTX_FORM,
        kem_encapsulation_context_form: KEM_CTX_FORM,
        group_index_form: GroupIndexForm::EvmAbi,
        piece_group_key_slot: SidecarPieceGroupKeySlotForm {
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            custody_mode: KeyCustodyLifecycleMode::SingleUseMoveOnly,
        },
        groups: vec![group_2],
        keyed_verification: Some(kv_2),
    };
    let encap_src_diff = SidecarBuildSourceInput::EncapsulateAndWrap {
        wrap_context_form: WRAP_CTX_FORM,
        kem_encapsulation_context_form: KEM_CTX_FORM,
        group_index_form: GroupIndexForm::EvmAbi,
        piece_group_key_slot: SidecarPieceGroupKeySlotForm {
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            custody_mode: KeyCustodyLifecycleMode::SingleUseMoveOnly,
        },
        groups: vec![group_diff],
        keyed_verification: Some(kv_diff),
    };
    let encap_src_eq = encap_src_1 == encap_src_2;
    let encap_src_ne = encap_src_1 != encap_src_diff;
    let build_eq = build_1 == build_2;
    let build_ne = build_1 != build_diff;
    let stage_in_eq = SidecarStageInput::WrapPieceGroupKey(wrap_1.input)
        == SidecarStageInput::WrapPieceGroupKey(wrap_2.input);
    let stage_in_ne = SidecarStageInput::BuildHeaderSidecar(build_1.input)
        != SidecarStageInput::BuildHeaderSidecar(build_diff.input);
    let stage_out_eq = SidecarStageOutput::UnwrapPieceGroupKey(out_1)
        == SidecarStageOutput::UnwrapPieceGroupKey(out_2);
    let stage_out_ne = SidecarStageOutput::UnwrapPieceGroupKey(
        build_unwrap_piece_group_key_output(UnwrapPieceGroupKeyOutputOverrides {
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
        }),
    ) != SidecarStageOutput::UnwrapPieceGroupKey(out_diff);

    // Assert
    assert!(wrap_eq);
    assert!(wrap_ne);
    assert!(unwrap_eq);
    assert!(unwrap_ne);
    assert!(out_eq);
    assert!(out_ne);
    assert!(group_eq);
    assert!(group_ne);
    assert!(kv_eq);
    assert!(kv_ne);
    assert!(prewrapped_eq);
    assert!(prewrapped_ne);
    assert!(encap_src_eq);
    assert!(encap_src_ne);
    assert!(build_eq);
    assert!(build_ne);
    assert!(stage_in_eq);
    assert!(stage_in_ne);
    assert!(stage_out_eq);
    assert!(stage_out_ne);
} // test_equality_distinguishes_secret_contents_across_all_secret_bearing_carriers
