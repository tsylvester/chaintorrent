//! Unit tests proving custody-slot and source/carrier descriptor projections across all custody modes and source/carrier variants.

use protocol_products::capsule_and_key_forms::{
    EncapsulatedKeyFormDescriptor, EncapsulatedKeyProductConstructorParamsOverrides,
    PieceGroupKeyFormDescriptor, PieceGroupKeyProductConstructorParamsOverrides,
    SidecarEntryFormDescriptor, SidecarEntryProductConstructorParamsOverrides,
    SidecarWrapSuiteIdentifier, SingleUseEncapsulatedKeyProductConstructorParamsOverrides,
    SingleUsePieceGroupKeyProductConstructorParamsOverrides, WrappedPieceGroupKeyFormDescriptor,
    WrappedPieceGroupKeyProductConstructorParamsOverrides, build_encapsulated_key_product,
    build_piece_group_key_product, build_sidecar_entry_product,
    build_single_use_encapsulated_key_product, build_single_use_piece_group_key_product,
    build_wrapped_piece_group_key_product,
};
use protocol_products::compatibility_suite::DeploymentAuthorityPosture;
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, build_deployment_id, build_single_use_deployment_id,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleVerificationSecretForm, MerkleVerifiedSliceForm,
    MerkleVerifiedSliceProductConstructorParamsOverrides, PlaintextRootDisclosureMode,
    build_merkle_verification_secret_product, build_merkle_verified_slice_product,
};
use protocol_products::piece_geometry::{
    CounterLayout, ExtentWireWidth, GroupIndexForm, PieceGeometryForm,
};

use crate::declaration::{
    HeaderSidecarBundleForm, KeyCustodyLifecycleMode, SidecarBuildSourceMode,
    SidecarBuildSourceSlotForm, SidecarDeploymentIdentityInput, SidecarEncapsulatedKeyInput,
    SidecarKeySlotForm, SidecarPieceGroupKeyInput, SidecarPieceGroupKeyOutput,
    SidecarPieceGroupKeySlotForm, SidecarUnwrapSourceKind, SidecarUnwrapSourceSlotForm,
    SidecarValidationTargetScope, SidecarVerificationCarrierForm, build_header_sidecar_bundle,
    build_keyed_verification_sidecar_entry,
};
use crate::derivation_context::{DerivationContextForm, DerivationRole};

use super::{
    BuildHeaderSidecarInputOverrides, SidecarBuildSourceInput,
    SidecarEncapsulateGroupBuildInputOverrides, SidecarUnwrapSourceInput,
    SidecarVerificationCarrierInput, UnwrapPieceGroupKeyInputOverrides,
    UnwrapPieceGroupKeyOutputOverrides, WrapPieceGroupKeyInputOverrides,
    build_build_header_sidecar_input, build_sidecar_encapsulate_group_build_input,
    build_sidecar_keyed_verification_build_input, build_unwrap_piece_group_key_input,
    build_unwrap_piece_group_key_output, build_wrap_piece_group_key_input,
};

/// Covers: CR-06, CR-11, EC-01, BRANCH-SLOT-AND-CARRIER-DESCRIPTOR-PROJECTIONS
/// Contract: Custody-slot and source/carrier descriptor projections read closed form descriptors and KeyCustodyLifecycleMode without consuming single-use wrappers across both MultiUseInMemory and SingleUseMoveOnly carriers and all source/carrier variants.
/// Arrange: MultiUseInMemory and SingleUseMoveOnly inputs/outputs for Wrap, Unwrap, EncapsulateGroupBuild, BuildHeaderSidecar, SidecarUnwrapSourceInput, SidecarBuildSourceInput, and SidecarVerificationCarrierInput.
/// Act: invoke every slot and carrier descriptor projection method while borrowing each carrier.
/// Assert: every projection matches its exact closed descriptor and custody mode and single-use wrappers remain unconsumed afterward.
#[test]
fn slot_and_carrier_descriptor_projections_cover_all_custody_modes_and_variants() {
    // Arrange
    let wrap_multi = build_wrap_piece_group_key_input(Default::default());
    let wrap_single = build_wrap_piece_group_key_input(WrapPieceGroupKeyInputOverrides {
        encapsulated_key: Some(SidecarEncapsulatedKeyInput::SingleUseMoveOnly(
            build_single_use_encapsulated_key_product(
                SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat3Asset),
                    view: None,
                },
            ),
        )),
        piece_group_key: Some(SidecarPieceGroupKeyInput::SingleUseMoveOnly(
            build_single_use_piece_group_key_product(
                SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo),
                    view: None,
                },
            ),
        )),
        ..Default::default()
    });
    let unwrap_multi_in = build_unwrap_piece_group_key_input(UnwrapPieceGroupKeyInputOverrides {
        encapsulated_key: Some(SidecarEncapsulatedKeyInput::MultiUseInMemory(
            build_encapsulated_key_product(EncapsulatedKeyProductConstructorParamsOverrides {
                form_descriptor: Some(EncapsulatedKeyFormDescriptor::AlternativeDDualEntitlement),
                view: None,
            }),
        )),
        ..Default::default()
    });
    let unwrap_single_in = build_unwrap_piece_group_key_input(Default::default());
    let unwrap_multi_out =
        build_unwrap_piece_group_key_output(UnwrapPieceGroupKeyOutputOverrides {
            piece_group_key: Some(SidecarPieceGroupKeyOutput::MultiUseInMemory(
                build_piece_group_key_product(PieceGroupKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo),
                    view: None,
                }),
            )),
        });
    let unwrap_single_out = build_unwrap_piece_group_key_output(Default::default());
    let group_single =
        build_sidecar_encapsulate_group_build_input(SidecarEncapsulateGroupBuildInputOverrides {
            piece_group_key: Some(SidecarPieceGroupKeyInput::SingleUseMoveOnly(
                build_single_use_piece_group_key_product(
                    SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                        form_descriptor: Some(PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo),
                        view: None,
                    },
                ),
            )),
            ..Default::default()
        });
    let build_multi_dep = build_build_header_sidecar_input(BuildHeaderSidecarInputOverrides {
        deployment_id: Some(SidecarDeploymentIdentityInput::MultiUseInMemory(
            build_deployment_id(Default::default()),
        )),
        ..Default::default()
    });
    let build_single_dep = build_build_header_sidecar_input(BuildHeaderSidecarInputOverrides {
        deployment_id: Some(SidecarDeploymentIdentityInput::SingleUseMoveOnly(
            build_single_use_deployment_id(Default::default()),
        )),
        ..Default::default()
    });
    let unwrap_entry_src = SidecarUnwrapSourceInput::SidecarEntry(build_sidecar_entry_product(
        SidecarEntryProductConstructorParamsOverrides {
            form_descriptor: Some(SidecarEntryFormDescriptor::C12MpCat5AssetKmac256),
            view: None,
        },
    ));
    let unwrap_standalone_src = SidecarUnwrapSourceInput::StandaloneWrappedKey {
        wrapped_key: build_wrapped_piece_group_key_product(
            WrappedPieceGroupKeyProductConstructorParamsOverrides {
                form_descriptor: Some(
                    WrappedPieceGroupKeyFormDescriptor::Kmac256NinetySixIvThirtyTwo,
                ),
                view: None,
            },
        ),
        credential_form: CredentialForm::C12MpCat3Asset,
    };
    let wrap_ctx_form = DerivationContextForm::ParameterSetGroup {
        role: DerivationRole::SidecarKeyWrap,
        authority_posture: DeploymentAuthorityPosture::ExplicitPublisher,
        credential_form: CredentialForm::C12MpCat5Asset,
        wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
        deployment_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        plaintext_disclosure_mode: PlaintextRootDisclosureMode::Keyed,
    };
    let kem_ctx_form = DerivationContextForm::ParameterSetGroup {
        role: DerivationRole::PublisherCapsuleCoins,
        authority_posture: DeploymentAuthorityPosture::ExplicitPublisher,
        credential_form: CredentialForm::C12MpCat5Asset,
        wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
        deployment_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        plaintext_disclosure_mode: PlaintextRootDisclosureMode::Keyed,
    };
    let keyed_input = build_sidecar_keyed_verification_build_input(Default::default());
    let expected_secret_form = MerkleVerificationSecretForm {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: MerkleCodecKind::EvmAbi,
    };
    let src_encapsulate = SidecarBuildSourceInput::EncapsulateAndWrap {
        wrap_context_form: wrap_ctx_form,
        kem_encapsulation_context_form: kem_ctx_form,
        group_index_form: GroupIndexForm::EvmAbi,
        piece_group_key_slot: SidecarPieceGroupKeySlotForm {
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            custody_mode: KeyCustodyLifecycleMode::MultiUseInMemory,
        },
        groups: Vec::new(),
        keyed_verification: Some(keyed_input),
    };
    let src_prewrapped = SidecarBuildSourceInput::PreWrappedEntries {
        wrap_context_form: wrap_ctx_form,
        kem_encapsulation_context_form: None,
        group_index_form: GroupIndexForm::FieldFrame,
        entry_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
        entries: Vec::new(),
        keyed_verification_entry: None,
        keyed_verification_secret: None,
    };
    let src_prewrapped_keyed = SidecarBuildSourceInput::PreWrappedEntries {
        wrap_context_form: wrap_ctx_form,
        kem_encapsulation_context_form: Some(kem_ctx_form),
        group_index_form: GroupIndexForm::EvmAbi,
        entry_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
        entries: Vec::new(),
        keyed_verification_entry: None,
        keyed_verification_secret: Some(build_merkle_verification_secret_product(
            Default::default(),
        )),
    };
    let full_bundle = build_header_sidecar_bundle(Default::default());
    let expected_bundle_form = HeaderSidecarBundleForm {
        authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
        entry_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
        piece_geometry_form: PieceGeometryForm::EvmAbi {
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            extent_width: ExtentWireWidth::SixtyFour,
        },
        deployment_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        merkle_codec_kind: MerkleCodecKind::EvmAbi,
        plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
    };
    let carrier_full = SidecarVerificationCarrierInput::FullBundle(full_bundle);
    let slice_form = MerkleVerifiedSliceForm::Sidecar {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: MerkleCodecKind::EvmAbi,
    };
    let verified_slice =
        build_merkle_verified_slice_product(MerkleVerifiedSliceProductConstructorParamsOverrides {
            form: Some(slice_form),
            view: None,
        });
    let candidate_entry =
        build_sidecar_entry_product(SidecarEntryProductConstructorParamsOverrides {
            form_descriptor: Some(SidecarEntryFormDescriptor::C12MpCat5AssetKmac256),
            view: None,
        });
    let carrier_slice = SidecarVerificationCarrierInput::VerifiedGroupSlice {
        verified_slice,
        candidate_entry,
        candidate_keyed_verification_entry: Some(build_keyed_verification_sidecar_entry(
            Default::default(),
        )),
    };

    // Act
    let wrap_multi_encap = wrap_multi.encapsulated_key_slot_form();
    let wrap_multi_pgk = wrap_multi.piece_group_key_slot_form();
    let wrap_single_encap = wrap_single.encapsulated_key_slot_form();
    let wrap_single_pgk = wrap_single.piece_group_key_slot_form();
    let wrap_single_recovered = wrap_single.into_unconsumed_single_use_items();
    let unwrap_multi_encap = unwrap_multi_in.encapsulated_key_slot_form();
    let unwrap_single_encap = unwrap_single_in.encapsulated_key_slot_form();
    let unwrap_multi_out_slot = unwrap_multi_out.piece_group_key_slot_form();
    let unwrap_single_out_slot = unwrap_single_out.piece_group_key_slot_form();
    let group_single_slot = group_single.piece_group_key_slot_form();
    let build_multi_dep_form = build_multi_dep.deployment_identity_form_descriptor();
    let build_single_dep_form = build_single_dep.deployment_identity_form_descriptor();
    let unwrap_entry_kind = unwrap_entry_src.source_kind();
    let unwrap_entry_slot = unwrap_entry_src.slot_form();
    let unwrap_standalone_kind = unwrap_standalone_src.source_kind();
    let unwrap_standalone_slot = unwrap_standalone_src.slot_form();
    let encap_meta = (
        src_encapsulate.source_mode(),
        src_encapsulate.build_source_slot_form(),
        src_encapsulate.wrap_context_form(),
        src_encapsulate.kem_encapsulation_context_form(),
        src_encapsulate.group_index_form(),
        src_encapsulate.keyed_verification_secret_form(),
    );
    let prewrapped_meta = (
        src_prewrapped.source_mode(),
        src_prewrapped.build_source_slot_form(),
        src_prewrapped.wrap_context_form(),
        src_prewrapped.kem_encapsulation_context_form(),
        src_prewrapped.group_index_form(),
        src_prewrapped.keyed_verification_secret_form(),
    );
    let prewrapped_keyed_meta = (
        src_prewrapped_keyed.kem_encapsulation_context_form(),
        src_prewrapped_keyed.keyed_verification_secret_form(),
    );
    let full_scope = carrier_full.target_scope();
    let full_form = carrier_full.carrier_form();
    let slice_scope = carrier_slice.target_scope();
    let slice_carrier_form = carrier_slice.carrier_form();

    // Assert
    assert_eq!(
        wrap_multi_encap,
        SidecarKeySlotForm {
            credential_form: CredentialForm::C12MpCat5Asset,
            custody_mode: KeyCustodyLifecycleMode::MultiUseInMemory,
        }
    );
    assert_eq!(
        wrap_multi_pgk,
        SidecarPieceGroupKeySlotForm {
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            custody_mode: KeyCustodyLifecycleMode::MultiUseInMemory,
        }
    );
    assert_eq!(
        wrap_single_encap,
        SidecarKeySlotForm {
            credential_form: CredentialForm::C12MpCat3Asset,
            custody_mode: KeyCustodyLifecycleMode::SingleUseMoveOnly,
        }
    );
    assert_eq!(
        wrap_single_pgk,
        SidecarPieceGroupKeySlotForm {
            counter_layout: CounterLayout::NinetySixIvThirtyTwo,
            custody_mode: KeyCustodyLifecycleMode::SingleUseMoveOnly,
        }
    );
    assert_eq!(wrap_single_recovered.len(), 2);
    assert_eq!(
        unwrap_multi_encap,
        SidecarKeySlotForm {
            credential_form: CredentialForm::AlternativeDDualEntitlement,
            custody_mode: KeyCustodyLifecycleMode::MultiUseInMemory,
        }
    );
    assert_eq!(
        unwrap_single_encap,
        SidecarKeySlotForm {
            credential_form: CredentialForm::C12MpCat5Asset,
            custody_mode: KeyCustodyLifecycleMode::SingleUseMoveOnly,
        }
    );
    assert_eq!(
        unwrap_multi_out_slot,
        SidecarPieceGroupKeySlotForm {
            counter_layout: CounterLayout::NinetySixIvThirtyTwo,
            custody_mode: KeyCustodyLifecycleMode::MultiUseInMemory,
        }
    );
    assert_eq!(
        unwrap_single_out_slot,
        SidecarPieceGroupKeySlotForm {
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            custody_mode: KeyCustodyLifecycleMode::SingleUseMoveOnly,
        }
    );
    assert_eq!(
        group_single_slot,
        SidecarPieceGroupKeySlotForm {
            counter_layout: CounterLayout::NinetySixIvThirtyTwo,
            custody_mode: KeyCustodyLifecycleMode::SingleUseMoveOnly,
        }
    );
    assert_eq!(
        build_multi_dep_form,
        DeploymentIdFormDescriptor::CanonicalBytes64
    );
    assert_eq!(
        build_single_dep_form,
        DeploymentIdFormDescriptor::CanonicalBytes64
    );
    assert_eq!(unwrap_entry_kind, SidecarUnwrapSourceKind::SidecarEntry);
    assert_eq!(
        unwrap_entry_slot,
        SidecarUnwrapSourceSlotForm::SidecarEntry(
            SidecarEntryFormDescriptor::C12MpCat5AssetKmac256
        )
    );
    assert_eq!(
        unwrap_standalone_kind,
        SidecarUnwrapSourceKind::StandaloneWrappedKey
    );
    assert_eq!(
        unwrap_standalone_slot,
        SidecarUnwrapSourceSlotForm::StandaloneWrappedKey {
            wrapped_key_form: WrappedPieceGroupKeyFormDescriptor::Kmac256NinetySixIvThirtyTwo,
            credential_form: CredentialForm::C12MpCat3Asset,
        }
    );
    assert_eq!(
        encap_meta,
        (
            SidecarBuildSourceMode::EncapsulateAndWrap,
            SidecarBuildSourceSlotForm::EncapsulateAndWrap {
                piece_group_key_slot: SidecarPieceGroupKeySlotForm {
                    counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                    custody_mode: KeyCustodyLifecycleMode::MultiUseInMemory,
                },
            },
            wrap_ctx_form,
            Some(kem_ctx_form),
            GroupIndexForm::EvmAbi,
            Some(expected_secret_form),
        )
    );
    assert_eq!(
        prewrapped_meta,
        (
            SidecarBuildSourceMode::PreWrappedEntries,
            SidecarBuildSourceSlotForm::PreWrappedEntries {
                entry_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
            },
            wrap_ctx_form,
            None,
            GroupIndexForm::FieldFrame,
            None,
        )
    );
    assert_eq!(
        prewrapped_keyed_meta,
        (
            Some(kem_ctx_form),
            Some(MerkleVerificationSecretForm {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: MerkleCodecKind::FieldFrame,
            }),
        )
    );
    assert_eq!(full_scope, SidecarValidationTargetScope::FullSidecarBundle);
    assert_eq!(
        full_form,
        SidecarVerificationCarrierForm::FullBundle(expected_bundle_form)
    );
    assert_eq!(
        slice_scope,
        SidecarValidationTargetScope::SingleGroupVerifiedSlice
    );
    assert_eq!(
        slice_carrier_form,
        SidecarVerificationCarrierForm::VerifiedGroupSlice {
            slice_form,
            entry_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
        }
    );
} // slot_and_carrier_descriptor_projections_cover_all_custody_modes_and_variants
