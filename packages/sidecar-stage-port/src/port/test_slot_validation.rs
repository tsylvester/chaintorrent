//! Unit tests proving `validate_slot_forms` pre-decode collection element and locator checks across `BuildHeaderSidecar`, `ValidateManifestAndSidecar`, and `SidecarStageInput`.

use protocol_products::capsule_and_key_forms::{
    PieceGroupKeyFormDescriptor, PieceGroupKeyProductConstructorParamsOverrides,
    SidecarEntryFormDescriptor, SidecarEntryProductConstructorParamsOverrides,
    SidecarWrapSuiteIdentifier, SingleUsePieceGroupKeyProductConstructorParamsOverrides,
    build_piece_group_key_product, build_sidecar_entry_product,
    build_single_use_piece_group_key_product,
};
use protocol_products::compatibility_suite::{
    DeploymentAuthorityPosture, MAX_LOCATORS_PER_SWARM_OBJECT,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleVerifiedSliceForm,
    MerkleVerifiedSliceProductConstructorParamsOverrides, PlaintextRootDisclosureMode,
    build_merkle_verified_slice_product,
};
use protocol_products::piece_geometry::{
    CounterLayout, GroupIndexForm, GroupIndexProductOverrides, build_group_index_product,
};
use protocol_products::swarm_locators::{
    SwarmCodecKind, SwarmLocatorForm, SwarmLocatorProductConstructorParamsOverrides,
    build_swarm_locator_product,
};

use crate::declaration::{
    KeyCustodyLifecycleMode, KeyedVerificationSidecarEntryOverrides, SidecarInputSlot,
    SidecarLocatorSetKind, SidecarPieceGroupKeyInput, SidecarPieceGroupKeySlotForm,
    SidecarStageInputForm, build_keyed_verification_sidecar_entry,
};
use crate::derivation_context::{
    DerivationContextForm, DerivationContextOverrides, DerivationRole, build_derivation_context,
};

use super::{
    BuildHeaderSidecarInputOverrides, BuildHeaderSidecarPayloadOverrides, SidecarBuildSourceInput,
    SidecarEncapsulateGroupBuildInputOverrides, SidecarStageInput, SidecarVerificationCarrierInput,
    ValidateManifestAndSidecarInputOverrides, ValidateManifestAndSidecarPayloadOverrides,
    build_build_header_sidecar_input, build_build_header_sidecar_payload,
    build_sidecar_encapsulate_group_build_input, build_unwrap_piece_group_key_input,
    build_validate_manifest_and_sidecar_input, build_validate_manifest_and_sidecar_payload,
    build_wrap_piece_group_key_input,
};

const DEFAULT_WRAP_FORM: DerivationContextForm = DerivationContextForm::ParameterSetGroup {
    role: DerivationRole::SidecarKeyWrap,
    authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
    credential_form: CredentialForm::C12MpCat5Asset,
    wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
    counter_layout: CounterLayout::SixtyFourIvSixtyFour,
    deployment_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
    plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
};

const DEFAULT_KEM_FORM: DerivationContextForm = DerivationContextForm::ParameterSetGroup {
    role: DerivationRole::KemEncapsulation,
    authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
    credential_form: CredentialForm::C12MpCat5Asset,
    wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
    counter_layout: CounterLayout::SixtyFourIvSixtyFour,
    deployment_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
    plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
};

/// Covers: CR-06, CR-11, EC-01, BRANCH-VALIDATE-SLOT-FORMS-BUILD-ELEMENT-MISMATCH
/// Contract: validate_slot_forms on BuildHeaderSidecarInput, BuildHeaderSidecarPayload, and SidecarStageInput::BuildHeaderSidecar scans groups and PreWrappedEntries in order and returns Err naming the first disagreeing SidecarInputSlot while leaving single-use wrappers unconsumed.
/// Arrange: six mismatched build inputs covering GroupIndex, WrapContext, KemEncapsulationContext, PieceGroupKey (layout and custody), PreWrappedEntries Capsule, and PreWrappedEntries KeyedVerificationSecret mismatches.
/// Act: invoke validate_slot_forms on each input, payload, and unified SidecarStageInput, then inspect single-use preservation on the single-use mismatch case.
/// Assert: each mismatch fails closed with the exact expected SidecarInputSlot and zero single-use wrappers are consumed.
#[test]
fn build_validate_slot_forms_rejects_each_element_mismatch_preserving_single_use_inputs() {
    // Arrange
    let alt_wrap_form = DerivationContextForm::ParameterSetGroup {
        role: DerivationRole::SidecarKeyWrap,
        authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
        credential_form: CredentialForm::C12MpCat3Asset,
        wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
        deployment_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
    };
    let alt_kem_form = DerivationContextForm::ParameterSetGroup {
        role: DerivationRole::KemEncapsulation,
        authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
        credential_form: CredentialForm::C12MpCat3Asset,
        wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
        deployment_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
    };
    let bad_group_index = build_build_header_sidecar_input(BuildHeaderSidecarInputOverrides {
        build_source: Some(SidecarBuildSourceInput::EncapsulateAndWrap {
            wrap_context_form: DEFAULT_WRAP_FORM,
            kem_encapsulation_context_form: DEFAULT_KEM_FORM,
            group_index_form: GroupIndexForm::EvmAbi,
            piece_group_key_slot: SidecarPieceGroupKeySlotForm {
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                custody_mode: KeyCustodyLifecycleMode::MultiUseInMemory,
            },
            groups: vec![
                build_sidecar_encapsulate_group_build_input(Default::default()),
                build_sidecar_encapsulate_group_build_input(
                    SidecarEncapsulateGroupBuildInputOverrides {
                        group_index: Some(build_group_index_product(GroupIndexProductOverrides {
                            form: Some(GroupIndexForm::FieldFrame),
                            view: None,
                        })),
                        wrap_context: Some(build_derivation_context(DerivationContextOverrides {
                            form: Some(alt_wrap_form),
                            scope: None,
                        })),
                        ..Default::default()
                    },
                ),
            ],
            keyed_verification: None,
        }),
        ..Default::default()
    });
    let bad_wrap_ctx = build_build_header_sidecar_payload(BuildHeaderSidecarPayloadOverrides {
        input: Some(build_build_header_sidecar_input(
            BuildHeaderSidecarInputOverrides {
                build_source: Some(SidecarBuildSourceInput::EncapsulateAndWrap {
                    wrap_context_form: DEFAULT_WRAP_FORM,
                    kem_encapsulation_context_form: DEFAULT_KEM_FORM,
                    group_index_form: GroupIndexForm::EvmAbi,
                    piece_group_key_slot: SidecarPieceGroupKeySlotForm {
                        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                        custody_mode: KeyCustodyLifecycleMode::MultiUseInMemory,
                    },
                    groups: vec![build_sidecar_encapsulate_group_build_input(
                        SidecarEncapsulateGroupBuildInputOverrides {
                            wrap_context: Some(build_derivation_context(
                                DerivationContextOverrides {
                                    form: Some(alt_wrap_form),
                                    scope: None,
                                },
                            )),
                            ..Default::default()
                        },
                    )],
                    keyed_verification: None,
                }),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let bad_kem_ctx = SidecarStageInput::BuildHeaderSidecar(build_build_header_sidecar_input(
        BuildHeaderSidecarInputOverrides {
            build_source: Some(SidecarBuildSourceInput::EncapsulateAndWrap {
                wrap_context_form: DEFAULT_WRAP_FORM,
                kem_encapsulation_context_form: DEFAULT_KEM_FORM,
                group_index_form: GroupIndexForm::EvmAbi,
                piece_group_key_slot: SidecarPieceGroupKeySlotForm {
                    counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                    custody_mode: KeyCustodyLifecycleMode::MultiUseInMemory,
                },
                groups: vec![build_sidecar_encapsulate_group_build_input(
                    SidecarEncapsulateGroupBuildInputOverrides {
                        kem_encapsulation_context: Some(build_derivation_context(
                            DerivationContextOverrides {
                                form: Some(alt_kem_form),
                                scope: None,
                            },
                        )),
                        ..Default::default()
                    },
                )],
                keyed_verification: None,
            }),
            ..Default::default()
        },
    ));
    let bad_key_custody = build_build_header_sidecar_input(BuildHeaderSidecarInputOverrides {
        build_source: Some(SidecarBuildSourceInput::EncapsulateAndWrap {
            wrap_context_form: DEFAULT_WRAP_FORM,
            kem_encapsulation_context_form: DEFAULT_KEM_FORM,
            group_index_form: GroupIndexForm::EvmAbi,
            piece_group_key_slot: SidecarPieceGroupKeySlotForm {
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                custody_mode: KeyCustodyLifecycleMode::MultiUseInMemory,
            },
            groups: vec![build_sidecar_encapsulate_group_build_input(
                SidecarEncapsulateGroupBuildInputOverrides {
                    piece_group_key: Some(SidecarPieceGroupKeyInput::SingleUseMoveOnly(
                        build_single_use_piece_group_key_product(
                            SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                                form_descriptor: Some(
                                    PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
                                ),
                                view: None,
                            },
                        ),
                    )),
                    ..Default::default()
                },
            )],
            keyed_verification: None,
        }),
        ..Default::default()
    });
    let bad_key_layout = build_build_header_sidecar_input(BuildHeaderSidecarInputOverrides {
        build_source: Some(SidecarBuildSourceInput::EncapsulateAndWrap {
            wrap_context_form: DEFAULT_WRAP_FORM,
            kem_encapsulation_context_form: DEFAULT_KEM_FORM,
            group_index_form: GroupIndexForm::EvmAbi,
            piece_group_key_slot: SidecarPieceGroupKeySlotForm {
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                custody_mode: KeyCustodyLifecycleMode::MultiUseInMemory,
            },
            groups: vec![build_sidecar_encapsulate_group_build_input(
                SidecarEncapsulateGroupBuildInputOverrides {
                    piece_group_key: Some(SidecarPieceGroupKeyInput::MultiUseInMemory(
                        build_piece_group_key_product(
                            PieceGroupKeyProductConstructorParamsOverrides {
                                form_descriptor: Some(
                                    PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo,
                                ),
                                view: None,
                            },
                        ),
                    )),
                    ..Default::default()
                },
            )],
            keyed_verification: None,
        }),
        ..Default::default()
    });
    let bad_prewrapped_entry = build_build_header_sidecar_input(BuildHeaderSidecarInputOverrides {
        build_source: Some(SidecarBuildSourceInput::PreWrappedEntries {
            wrap_context_form: DEFAULT_WRAP_FORM,
            kem_encapsulation_context_form: None,
            group_index_form: GroupIndexForm::EvmAbi,
            entry_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
            entries: vec![build_sidecar_entry_product(
                SidecarEntryProductConstructorParamsOverrides {
                    form_descriptor: Some(SidecarEntryFormDescriptor::C12MpCat3AssetKmac256),
                    view: None,
                },
            )],
            keyed_verification_entry: None,
            keyed_verification_secret: None,
        }),
        ..Default::default()
    });
    let bad_prewrapped_keyed = SidecarStageInput::BuildHeaderSidecar(
        build_build_header_sidecar_input(BuildHeaderSidecarInputOverrides {
            build_source: Some(SidecarBuildSourceInput::PreWrappedEntries {
                wrap_context_form: DEFAULT_WRAP_FORM,
                kem_encapsulation_context_form: None,
                group_index_form: GroupIndexForm::EvmAbi,
                entry_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
                entries: vec![build_sidecar_entry_product(
                    SidecarEntryProductConstructorParamsOverrides {
                        form_descriptor: Some(SidecarEntryFormDescriptor::C12MpCat5AssetKmac256),
                        view: None,
                    },
                )],
                keyed_verification_entry: Some(build_keyed_verification_sidecar_entry(
                    KeyedVerificationSidecarEntryOverrides {
                        form: Some(SidecarEntryFormDescriptor::C12MpCat3AssetKmac256),
                        view: None,
                    },
                )),
                keyed_verification_secret: None,
            }),
            ..Default::default()
        }),
    );

    // Act
    let r_group = bad_group_index.validate_slot_forms();
    let r_wrap = bad_wrap_ctx.validate_slot_forms();
    let r_kem = bad_kem_ctx.validate_slot_forms();
    let r_custody = bad_key_custody.validate_slot_forms();
    let recovered_after_refusal = bad_key_custody.into_unconsumed_single_use_items();
    let r_layout = bad_key_layout.validate_slot_forms();
    let r_entry = bad_prewrapped_entry.validate_slot_forms();
    let r_keyed = bad_prewrapped_keyed.validate_slot_forms();

    // Assert
    assert_eq!(r_group, Err(SidecarInputSlot::GroupIndex));
    assert_eq!(r_wrap, Err(SidecarInputSlot::WrapContext));
    assert_eq!(r_kem, Err(SidecarInputSlot::KemEncapsulationContext));
    assert_eq!(r_custody, Err(SidecarInputSlot::PieceGroupKey));
    assert_eq!(recovered_after_refusal.len(), 1);
    assert_eq!(r_layout, Err(SidecarInputSlot::PieceGroupKey));
    assert_eq!(r_entry, Err(SidecarInputSlot::Capsule));
    assert_eq!(r_keyed, Err(SidecarInputSlot::KeyedVerificationSecret));
} // build_validate_slot_forms_rejects_each_element_mismatch_preserving_single_use_inputs

/// Covers: CR-06, CR-11, EC-01, BRANCH-VALIDATE-SLOT-FORMS-ADMITTED
/// Contract: validate_slot_forms admits WrapPieceGroupKey, UnwrapPieceGroupKey, 0-group and multi-group EncapsulateAndWrap / PreWrappedEntries BuildHeaderSidecar, and FullBundle / VerifiedGroupSlice ValidateManifestAndSidecar at 1..=MAX_LOCATORS_PER_SWARM_OBJECT locators.
/// Arrange: valid Wrap, Unwrap, 0-group and 2-group BuildHeaderSidecar (both modes, including matching KeyedVerificationSidecarEntry), and ValidateManifestAndSidecar with 8 multi-homed locators and VerifiedGroupSlice with matching Keyed entry.
/// Act: invoke validate_slot_forms across per-operation inputs, payloads, and unified SidecarStageInput.
/// Assert: every call returns Ok matching received_input_form() identically.
#[test]
fn validate_slot_forms_admits_all_aligned_operation_and_boundary_collections() {
    // Arrange
    let wrap_stage =
        SidecarStageInput::WrapPieceGroupKey(build_wrap_piece_group_key_input(Default::default()));
    let expected_wrap = wrap_stage.received_input_form();
    let unwrap_stage = SidecarStageInput::UnwrapPieceGroupKey(build_unwrap_piece_group_key_input(
        Default::default(),
    ));
    let expected_unwrap = unwrap_stage.received_input_form();

    let build_zero_encap = build_build_header_sidecar_input(BuildHeaderSidecarInputOverrides {
        build_source: Some(SidecarBuildSourceInput::EncapsulateAndWrap {
            wrap_context_form: DEFAULT_WRAP_FORM,
            kem_encapsulation_context_form: DEFAULT_KEM_FORM,
            group_index_form: GroupIndexForm::EvmAbi,
            piece_group_key_slot: SidecarPieceGroupKeySlotForm {
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                custody_mode: KeyCustodyLifecycleMode::MultiUseInMemory,
            },
            groups: Vec::new(),
            keyed_verification: None,
        }),
        ..Default::default()
    });
    let expected_zero_encap = build_zero_encap.received_input_form();

    let build_prewrapped = build_build_header_sidecar_payload(BuildHeaderSidecarPayloadOverrides {
        input: Some(build_build_header_sidecar_input(
            BuildHeaderSidecarInputOverrides {
                build_source: Some(SidecarBuildSourceInput::PreWrappedEntries {
                    wrap_context_form: DEFAULT_WRAP_FORM,
                    kem_encapsulation_context_form: None,
                    group_index_form: GroupIndexForm::EvmAbi,
                    entry_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
                    entries: vec![build_sidecar_entry_product(
                        SidecarEntryProductConstructorParamsOverrides {
                            form_descriptor: Some(
                                SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
                            ),
                            view: None,
                        },
                    )],
                    keyed_verification_entry: Some(build_keyed_verification_sidecar_entry(
                        KeyedVerificationSidecarEntryOverrides {
                            form: Some(SidecarEntryFormDescriptor::C12MpCat5AssetKmac256),
                            view: None,
                        },
                    )),
                    keyed_verification_secret: None,
                }),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let expected_prewrapped = build_prewrapped.received_input_form();

    let build_stage = SidecarStageInput::BuildHeaderSidecar(build_build_header_sidecar_input(
        BuildHeaderSidecarInputOverrides {
            build_source: Some(SidecarBuildSourceInput::EncapsulateAndWrap {
                wrap_context_form: DEFAULT_WRAP_FORM,
                kem_encapsulation_context_form: DEFAULT_KEM_FORM,
                group_index_form: GroupIndexForm::EvmAbi,
                piece_group_key_slot: SidecarPieceGroupKeySlotForm {
                    counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                    custody_mode: KeyCustodyLifecycleMode::MultiUseInMemory,
                },
                groups: vec![
                    build_sidecar_encapsulate_group_build_input(Default::default()),
                    build_sidecar_encapsulate_group_build_input(Default::default()),
                ],
                keyed_verification: None,
            }),
            ..Default::default()
        },
    ));
    let expected_build_stage = build_stage.received_input_form();

    let merkle_loc = build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
        form: Some(SwarmLocatorForm::MerkleStreamDeploymentSidecar {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::EvmAbi,
        }),
        view: None,
    });
    let bt_loc = build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
        form: Some(SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::EvmAbi,
        }),
        view: None,
    });
    let mut eight_locators = vec![merkle_loc; 4];
    eight_locators.extend(vec![bt_loc; 4]);
    assert_eq!(eight_locators.len(), MAX_LOCATORS_PER_SWARM_OBJECT);

    let validate_max_loc =
        build_validate_manifest_and_sidecar_payload(ValidateManifestAndSidecarPayloadOverrides {
            input: Some(build_validate_manifest_and_sidecar_input(
                ValidateManifestAndSidecarInputOverrides {
                    locator_set_kind: Some(
                        SidecarLocatorSetKind::MultiHomedBitTorrentAndMerkleStream,
                    ),
                    sidecar_locators: Some(eight_locators),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let expected_validate_max = validate_max_loc.received_input_form();

    let validate_slice_stage = SidecarStageInput::ValidateManifestAndSidecar(
        build_validate_manifest_and_sidecar_input(ValidateManifestAndSidecarInputOverrides {
            verification_carrier: Some(SidecarVerificationCarrierInput::VerifiedGroupSlice {
                verified_slice: build_merkle_verified_slice_product(
                    MerkleVerifiedSliceProductConstructorParamsOverrides {
                        form: Some(MerkleVerifiedSliceForm::Sidecar {
                            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                            codec_kind: MerkleCodecKind::EvmAbi,
                        }),
                        view: None,
                    },
                ),
                candidate_entry: build_sidecar_entry_product(
                    SidecarEntryProductConstructorParamsOverrides {
                        form_descriptor: Some(SidecarEntryFormDescriptor::C12MpCat5AssetKmac256),
                        view: None,
                    },
                ),
                candidate_keyed_verification_entry: Some(build_keyed_verification_sidecar_entry(
                    KeyedVerificationSidecarEntryOverrides {
                        form: Some(SidecarEntryFormDescriptor::C12MpCat5AssetKmac256),
                        view: None,
                    },
                )),
            }),
            ..Default::default()
        }),
    );
    let expected_validate_slice = validate_slice_stage.received_input_form();

    // Act
    let r_wrap = wrap_stage.validate_slot_forms();
    let r_unwrap = unwrap_stage.validate_slot_forms();
    let r_zero_encap = build_zero_encap.validate_slot_forms();
    let r_prewrapped = build_prewrapped.validate_slot_forms();
    let r_build_stage = build_stage.validate_slot_forms();
    let r_validate_max = validate_max_loc.validate_slot_forms();
    let r_validate_slice = validate_slice_stage.validate_slot_forms();

    // Assert
    assert_eq!(r_wrap, Ok(expected_wrap));
    assert_eq!(r_unwrap, Ok(expected_unwrap));
    assert_eq!(r_zero_encap, Ok(expected_zero_encap));
    assert_eq!(r_prewrapped, Ok(expected_prewrapped));
    assert_eq!(r_build_stage, Ok(expected_build_stage));
    assert_eq!(r_validate_max, Ok(expected_validate_max));
    assert_eq!(r_validate_slice, Ok(expected_validate_slice));
    assert!(matches!(
        expected_wrap,
        SidecarStageInputForm::WrapPieceGroupKey(_)
    ));
} // validate_slot_forms_admits_all_aligned_operation_and_boundary_collections
