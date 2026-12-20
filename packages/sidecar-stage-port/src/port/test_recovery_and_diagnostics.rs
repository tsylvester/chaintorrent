//! Unit tests proving ordered pre-effect single-use move recovery across all boundary inputs and payloads.

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};
use protocol_products::capsule_and_key_forms::{
    EncapsulatedKeyFormDescriptor, EncapsulatedKeyViewOverrides, PieceGroupKeyViewOverrides,
    SidecarEntryFormDescriptor, SidecarWrapSuiteIdentifier,
    SingleUseEncapsulatedKeyProductConstructorParamsOverrides,
    SingleUsePieceGroupKeyProductConstructorParamsOverrides, build_encapsulated_key_view,
    build_piece_group_key_view, build_single_use_encapsulated_key_product,
    build_single_use_piece_group_key_product,
};
use protocol_products::compatibility_suite::DeploymentAuthorityPosture;
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdViewOverrides,
    SingleUseDeploymentIdConstructorParamsOverrides, build_deployment_id_view,
    build_single_use_deployment_id,
};
use protocol_products::merkle_commitment::{CommitmentSchemeId, PlaintextRootDisclosureMode};
use protocol_products::piece_geometry::{CounterLayout, GroupIndexForm};

use crate::declaration::{
    KeyCustodyLifecycleMode, SidecarCapsuleCoinInput, SidecarDeploymentIdentityInput,
    SidecarEncapsulatedKeyInput, SidecarPieceGroupKeyInput, SidecarPieceGroupKeySlotForm,
    SidecarUnconsumedSingleUseItem,
};
use crate::derivation_context::{DerivationContextForm, DerivationRole};

use super::{
    BuildHeaderSidecarInputOverrides, BuildHeaderSidecarPayloadOverrides, SidecarBuildSourceInput,
    SidecarEncapsulateGroupBuildInputOverrides, SidecarKeyedVerificationBuildInputOverrides,
    SidecarStageInput, WrapPieceGroupKeyInputOverrides, WrapPieceGroupKeyPayloadOverrides,
    build_build_header_sidecar_input, build_build_header_sidecar_payload,
    build_sidecar_encapsulate_group_build_input, build_sidecar_keyed_verification_build_input,
    build_unwrap_piece_group_key_input, build_unwrap_piece_group_key_payload,
    build_validate_manifest_and_sidecar_input, build_validate_manifest_and_sidecar_payload,
    build_wrap_piece_group_key_input, build_wrap_piece_group_key_payload,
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

/// Covers: CR-06, EC-01, BRANCH-PRE-EFFECT-SINGLE-USE-RECOVERY-ORDERED
/// Contract: into_unconsumed_single_use_items extracts every move-only single-use wrapper in deterministic caller slot-submission order across Wrap, Unwrap, BuildHeaderSidecar (deployment_id -> group keys & coins -> keyed_verification coins), ValidateManifestAndSidecar (empty), and all four SidecarStageInput variants.
/// Arrange: single-use-bearing inputs across Wrap, Unwrap, multi-group BuildHeaderSidecar with distinct markers, PreWrappedEntries with multi-use deployment_id, ValidateManifestAndSidecar, and all four SidecarStageInput variants.
/// Act: consume each input, payload, and unified SidecarStageInput via into_unconsumed_single_use_items.
/// Assert: extracted vectors preserve exact submission order and distinct wrapper identities under constant-time equality across per-operation and unified SidecarStageInput calls, while multi-use and ValidateManifestAndSidecar return empty Vec.
#[test]
fn pre_effect_single_use_recovery_preserves_submission_order_across_all_inputs() {
    // Arrange
    let encap_form = SecretFormDescriptor::DerivedKeyMaterial {
        declared_byte_length: 64,
    };
    let pgk_form = SecretFormDescriptor::PieceGroupKey {
        declared_byte_length: 32,
    };
    let coin_form = SecretFormDescriptor::EntropyDraw {
        declared_byte_length: 22,
    };
    let encap_marker = *b"ENCAP_KEY_MARKER_ORDER_000000001ENCAP_KEY_MARKER_ORDER_000000001";
    let pgk_0_marker = *b"PGK_SLOT_MARKER_ORDER_0000000002";
    let pgk_1_marker = *b"PGK_SLOT_MARKER_ORDER_0000000003";
    let coin_0_marker = b"COIN_MARKER_GROUP_0_16";
    let coin_1_marker = b"COIN_MARKER_GROUP_1_16";
    let coin_kv_marker = b"COIN_MARKER_KEYED_V_16";

    let wrap_single = build_wrap_piece_group_key_payload(WrapPieceGroupKeyPayloadOverrides {
        input: Some(build_wrap_piece_group_key_input(
            WrapPieceGroupKeyInputOverrides {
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
                                        secret_bytes: Some(encap_marker.to_vec()),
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
                                        secret_bytes: Some(pgk_0_marker.to_vec()),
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
    let wrap_multi = build_wrap_piece_group_key_input(Default::default());
    let unwrap_single = build_unwrap_piece_group_key_payload(Default::default());
    let build_full = build_build_header_sidecar_payload(BuildHeaderSidecarPayloadOverrides {
        input: Some(build_build_header_sidecar_input(
            BuildHeaderSidecarInputOverrides {
                deployment_id: Some(SidecarDeploymentIdentityInput::SingleUseMoveOnly(
                    build_single_use_deployment_id(
                        SingleUseDeploymentIdConstructorParamsOverrides {
                            view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                                bytes: Some([0x7A_u8; BYTES64_IDENTIFIER_BYTES]),
                            })),
                            ..Default::default()
                        },
                    ),
                )),
                build_source: Some(SidecarBuildSourceInput::EncapsulateAndWrap {
                    wrap_context_form: WRAP_CTX_FORM,
                    kem_encapsulation_context_form: KEM_CTX_FORM,
                    group_index_form: GroupIndexForm::EvmAbi,
                    piece_group_key_slot: SidecarPieceGroupKeySlotForm {
                        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                        custody_mode: KeyCustodyLifecycleMode::SingleUseMoveOnly,
                    },
                    groups: vec![
                        build_sidecar_encapsulate_group_build_input(
                            SidecarEncapsulateGroupBuildInputOverrides {
                                piece_group_key: Some(
                                    SidecarPieceGroupKeyInput::SingleUseMoveOnly(
                                        build_single_use_piece_group_key_product(
                                            SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                                                view: Some(build_piece_group_key_view(
                                                    PieceGroupKeyViewOverrides {
                                                        key_material: Some(build_secret_wrapper(
                                                            SecretWrapperConstructorParamsOverrides {
                                                                form_descriptor: Some(pgk_form),
                                                                secret_bytes: Some(
                                                                    pgk_0_marker.to_vec(),
                                                                ),
                                                            },
                                                        )),
                                                        ..Default::default()
                                                    },
                                                )),
                                                ..Default::default()
                                            },
                                        ),
                                    ),
                                ),
                                capsule_coins: Some(Some(
                                    SidecarCapsuleCoinInput::SingleUseEntropy(
                                        build_single_use_wrapper(
                                            SingleUseWrapperConstructorParamsOverrides {
                                                form_descriptor: Some(
                                                    SingleUseFormDescriptor::Unscoped {
                                                        secret_form: coin_form,
                                                    },
                                                ),
                                                material: Some(SingleUseMaterial::Secret(
                                                    build_secret_wrapper(
                                                        SecretWrapperConstructorParamsOverrides {
                                                            form_descriptor: Some(coin_form),
                                                            secret_bytes: Some(
                                                                coin_0_marker.to_vec(),
                                                            ),
                                                        },
                                                    ),
                                                )),
                                            },
                                        ),
                                    ),
                                )),
                                ..Default::default()
                            },
                        ),
                        build_sidecar_encapsulate_group_build_input(
                            SidecarEncapsulateGroupBuildInputOverrides {
                                piece_group_key: Some(
                                    SidecarPieceGroupKeyInput::SingleUseMoveOnly(
                                        build_single_use_piece_group_key_product(
                                            SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                                                view: Some(build_piece_group_key_view(
                                                    PieceGroupKeyViewOverrides {
                                                        key_material: Some(build_secret_wrapper(
                                                            SecretWrapperConstructorParamsOverrides {
                                                                form_descriptor: Some(pgk_form),
                                                                secret_bytes: Some(
                                                                    pgk_1_marker.to_vec(),
                                                                ),
                                                            },
                                                        )),
                                                        ..Default::default()
                                                    },
                                                )),
                                                ..Default::default()
                                            },
                                        ),
                                    ),
                                ),
                                capsule_coins: Some(Some(
                                    SidecarCapsuleCoinInput::SingleUseEntropy(
                                        build_single_use_wrapper(
                                            SingleUseWrapperConstructorParamsOverrides {
                                                form_descriptor: Some(
                                                    SingleUseFormDescriptor::Unscoped {
                                                        secret_form: coin_form,
                                                    },
                                                ),
                                                material: Some(SingleUseMaterial::Secret(
                                                    build_secret_wrapper(
                                                        SecretWrapperConstructorParamsOverrides {
                                                            form_descriptor: Some(coin_form),
                                                            secret_bytes: Some(
                                                                coin_1_marker.to_vec(),
                                                            ),
                                                        },
                                                    ),
                                                )),
                                            },
                                        ),
                                    ),
                                )),
                                ..Default::default()
                            },
                        ),
                    ],
                    keyed_verification: Some(build_sidecar_keyed_verification_build_input(
                        SidecarKeyedVerificationBuildInputOverrides {
                            capsule_coins: Some(Some(SidecarCapsuleCoinInput::SingleUseEntropy(
                                build_single_use_wrapper(
                                    SingleUseWrapperConstructorParamsOverrides {
                                        form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
                                            secret_form: coin_form,
                                        }),
                                        material: Some(SingleUseMaterial::Secret(
                                            build_secret_wrapper(
                                                SecretWrapperConstructorParamsOverrides {
                                                    form_descriptor: Some(coin_form),
                                                    secret_bytes: Some(coin_kv_marker.to_vec()),
                                                },
                                            ),
                                        )),
                                    },
                                ),
                            ))),
                            ..Default::default()
                        },
                    )),
                }),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let build_prewrapped_multi =
        build_build_header_sidecar_input(BuildHeaderSidecarInputOverrides {
            build_source: Some(SidecarBuildSourceInput::PreWrappedEntries {
                wrap_context_form: WRAP_CTX_FORM,
                kem_encapsulation_context_form: None,
                group_index_form: GroupIndexForm::EvmAbi,
                entry_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
                entries: Vec::new(),
                keyed_verification_entry: None,
                keyed_verification_secret: None,
            }),
            ..Default::default()
        });
    let validate_payload = build_validate_manifest_and_sidecar_payload(Default::default());
    let stage_wrap = SidecarStageInput::WrapPieceGroupKey(build_wrap_piece_group_key_input(
        WrapPieceGroupKeyInputOverrides {
            piece_group_key: Some(SidecarPieceGroupKeyInput::SingleUseMoveOnly(
                build_single_use_piece_group_key_product(Default::default()),
            )),
            ..Default::default()
        },
    ));
    let stage_unwrap = SidecarStageInput::UnwrapPieceGroupKey(build_unwrap_piece_group_key_input(
        Default::default(),
    ));
    let stage_build = SidecarStageInput::BuildHeaderSidecar(build_build_header_sidecar_input(
        BuildHeaderSidecarInputOverrides {
            deployment_id: Some(SidecarDeploymentIdentityInput::SingleUseMoveOnly(
                build_single_use_deployment_id(Default::default()),
            )),
            ..Default::default()
        },
    ));
    let stage_validate = SidecarStageInput::ValidateManifestAndSidecar(
        build_validate_manifest_and_sidecar_input(Default::default()),
    );

    // Act
    let wrap_items = wrap_single.into_unconsumed_single_use_items();
    let wrap_multi_items = wrap_multi.into_unconsumed_single_use_items();
    let unwrap_items = unwrap_single.into_unconsumed_single_use_items();
    let build_items = build_full.into_unconsumed_single_use_items();
    let build_prewrapped_items = build_prewrapped_multi.into_unconsumed_single_use_items();
    let validate_items = validate_payload.into_unconsumed_single_use_items();
    let stage_wrap_items = stage_wrap.into_unconsumed_single_use_items();
    let stage_unwrap_items = stage_unwrap.into_unconsumed_single_use_items();
    let stage_build_items = stage_build.into_unconsumed_single_use_items();
    let stage_validate_items = stage_validate.into_unconsumed_single_use_items();

    // Assert
    assert_eq!(
        wrap_items,
        vec![
            SidecarUnconsumedSingleUseItem::EncapsulatedKey(
                build_single_use_encapsulated_key_product(
                    SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                        form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
                        view: Some(build_encapsulated_key_view(EncapsulatedKeyViewOverrides {
                            form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
                            key_material: Some(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(encap_form),
                                    secret_bytes: Some(encap_marker.to_vec()),
                                },
                            )),
                            ..Default::default()
                        })),
                    },
                )
            ),
            SidecarUnconsumedSingleUseItem::PieceGroupKey(
                build_single_use_piece_group_key_product(
                    SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                        view: Some(build_piece_group_key_view(PieceGroupKeyViewOverrides {
                            key_material: Some(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(pgk_form),
                                    secret_bytes: Some(pgk_0_marker.to_vec()),
                                },
                            )),
                            ..Default::default()
                        })),
                        ..Default::default()
                    },
                )
            ),
        ]
    );
    assert!(wrap_multi_items.is_empty());
    assert_eq!(
        unwrap_items,
        vec![SidecarUnconsumedSingleUseItem::EncapsulatedKey(
            build_single_use_encapsulated_key_product(
                SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
                    view: None,
                },
            )
        )]
    );
    assert_eq!(
        build_items,
        vec![
            SidecarUnconsumedSingleUseItem::DeploymentIdentity(build_single_use_deployment_id(
                SingleUseDeploymentIdConstructorParamsOverrides {
                    view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                        bytes: Some([0x7A_u8; BYTES64_IDENTIFIER_BYTES]),
                    })),
                    ..Default::default()
                },
            )),
            SidecarUnconsumedSingleUseItem::PieceGroupKey(
                build_single_use_piece_group_key_product(
                    SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                        view: Some(build_piece_group_key_view(PieceGroupKeyViewOverrides {
                            key_material: Some(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(pgk_form),
                                    secret_bytes: Some(pgk_0_marker.to_vec()),
                                },
                            )),
                            ..Default::default()
                        })),
                        ..Default::default()
                    },
                )
            ),
            SidecarUnconsumedSingleUseItem::CapsuleCoins(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
                        secret_form: coin_form,
                    }),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(coin_form),
                            secret_bytes: Some(coin_0_marker.to_vec()),
                        },
                    ))),
                },
            )),
            SidecarUnconsumedSingleUseItem::PieceGroupKey(
                build_single_use_piece_group_key_product(
                    SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                        view: Some(build_piece_group_key_view(PieceGroupKeyViewOverrides {
                            key_material: Some(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(pgk_form),
                                    secret_bytes: Some(pgk_1_marker.to_vec()),
                                },
                            )),
                            ..Default::default()
                        })),
                        ..Default::default()
                    },
                )
            ),
            SidecarUnconsumedSingleUseItem::CapsuleCoins(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
                        secret_form: coin_form,
                    }),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(coin_form),
                            secret_bytes: Some(coin_1_marker.to_vec()),
                        },
                    ))),
                },
            )),
            SidecarUnconsumedSingleUseItem::CapsuleCoins(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
                        secret_form: coin_form,
                    }),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(coin_form),
                            secret_bytes: Some(coin_kv_marker.to_vec()),
                        },
                    ))),
                },
            )),
        ]
    );
    assert!(build_prewrapped_items.is_empty());
    assert!(validate_items.is_empty());
    assert_eq!(
        stage_wrap_items,
        vec![SidecarUnconsumedSingleUseItem::PieceGroupKey(
            build_single_use_piece_group_key_product(Default::default())
        )]
    );
    assert_eq!(
        stage_unwrap_items,
        vec![SidecarUnconsumedSingleUseItem::EncapsulatedKey(
            build_single_use_encapsulated_key_product(
                SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
                    view: None,
                },
            )
        )]
    );
    assert_eq!(
        stage_build_items,
        vec![SidecarUnconsumedSingleUseItem::DeploymentIdentity(
            build_single_use_deployment_id(Default::default())
        )]
    );
    assert!(stage_validate_items.is_empty());
} // pre_effect_single_use_recovery_preserves_submission_order_across_all_inputs
