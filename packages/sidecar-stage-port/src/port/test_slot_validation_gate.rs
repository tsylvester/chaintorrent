//! Unit tests proving `validate_slot_forms` pre-decode sidecar-locator and `VerifiedGroupSlice` `Keyed` entry mismatch refusals.

use protocol_products::capsule_and_key_forms::{
    SidecarEntryFormDescriptor, SidecarEntryProductConstructorParamsOverrides,
    build_sidecar_entry_product,
};
use protocol_products::compatibility_suite::MAX_LOCATORS_PER_SWARM_OBJECT;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleVerifiedSliceForm,
    MerkleVerifiedSliceProductConstructorParamsOverrides, build_merkle_verified_slice_product,
};
use protocol_products::swarm_locators::{
    SwarmCodecKind, SwarmLocatorForm, SwarmLocatorProductConstructorParamsOverrides,
    build_swarm_locator_product,
};

use crate::declaration::{
    KeyedVerificationSidecarEntryOverrides, SidecarInputSlot, SidecarLocatorSetKind,
    build_keyed_verification_sidecar_entry,
};

use super::{
    SidecarStageInput, SidecarVerificationCarrierInput, ValidateManifestAndSidecarInputOverrides,
    ValidateManifestAndSidecarPayloadOverrides, build_validate_manifest_and_sidecar_input,
    build_validate_manifest_and_sidecar_payload,
};

/// Covers: CR-06, EC-01, BRANCH-VALIDATE-SLOT-FORMS-GATE-LOCATOR-OR-KEYED-ENTRY-MISMATCH
/// Contract: validate_slot_forms on ValidateManifestAndSidecarInput, ValidateManifestAndSidecarPayload, and SidecarStageInput::ValidateManifestAndSidecar refuses empty or > MAX_LOCATORS_PER_SWARM_OBJECT sidecar_locators, wrong scope/codec/locator_kind/scheme_id, and VerifiedGroupSlice keyed_entry form mismatch.
/// Arrange: seven mismatched pre-decapsulation validation inputs covering empty locators, 9 locators, non-DeploymentSidecar scope, wrong SwarmCodecKind, disallowed locator kind, wrong CommitmentSchemeId, and VerifiedGroupSlice keyed_entry form mismatch.
/// Act: call validate_slot_forms across input, payload, and unified SidecarStageInput.
/// Assert: all six locator defects return Err(SidecarInputSlot::SidecarLocator) and the keyed-entry mismatch returns Err(SidecarInputSlot::KeyedVerificationSecret).
#[test]
fn gate_validate_slot_forms_rejects_locator_and_keyed_entry_mismatches() {
    // Arrange
    let valid_locator =
        build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
            form: Some(SwarmLocatorForm::MerkleStreamDeploymentSidecar {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: SwarmCodecKind::EvmAbi,
            }),
            view: None,
        });
    let empty_locators =
        build_validate_manifest_and_sidecar_input(ValidateManifestAndSidecarInputOverrides {
            sidecar_locators: Some(Vec::new()),
            ..Default::default()
        });
    let too_many_locators =
        build_validate_manifest_and_sidecar_payload(ValidateManifestAndSidecarPayloadOverrides {
            input: Some(build_validate_manifest_and_sidecar_input(
                ValidateManifestAndSidecarInputOverrides {
                    sidecar_locators: Some(vec![
                        valid_locator.clone();
                        MAX_LOCATORS_PER_SWARM_OBJECT.saturating_add(1)
                    ]),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let wrong_scope =
        build_validate_manifest_and_sidecar_input(ValidateManifestAndSidecarInputOverrides {
            sidecar_locators: Some(vec![build_swarm_locator_product(
                SwarmLocatorProductConstructorParamsOverrides {
                    form: Some(SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: SwarmCodecKind::EvmAbi,
                    }),
                    view: None,
                },
            )]),
            ..Default::default()
        });
    let wrong_codec =
        build_validate_manifest_and_sidecar_input(ValidateManifestAndSidecarInputOverrides {
            sidecar_locators: Some(vec![build_swarm_locator_product(
                SwarmLocatorProductConstructorParamsOverrides {
                    form: Some(SwarmLocatorForm::MerkleStreamDeploymentSidecar {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: SwarmCodecKind::FieldFrame,
                    }),
                    view: None,
                },
            )]),
            ..Default::default()
        });
    let wrong_kind = SidecarStageInput::ValidateManifestAndSidecar(
        build_validate_manifest_and_sidecar_input(ValidateManifestAndSidecarInputOverrides {
            locator_set_kind: Some(SidecarLocatorSetKind::MerkleStreamNativeOnly),
            sidecar_locators: Some(vec![build_swarm_locator_product(
                SwarmLocatorProductConstructorParamsOverrides {
                    form: Some(SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: SwarmCodecKind::EvmAbi,
                    }),
                    view: None,
                },
            )]),
            ..Default::default()
        }),
    );
    let wrong_scheme =
        build_validate_manifest_and_sidecar_input(ValidateManifestAndSidecarInputOverrides {
            sidecar_locators: Some(vec![build_swarm_locator_product(
                SwarmLocatorProductConstructorParamsOverrides {
                    form: Some(SwarmLocatorForm::MerkleStreamDeploymentSidecar {
                        scheme_id: CommitmentSchemeId::Blake3Bao1k,
                        codec_kind: SwarmCodecKind::EvmAbi,
                    }),
                    view: None,
                },
            )]),
            ..Default::default()
        });
    let bad_slice_keyed = SidecarStageInput::ValidateManifestAndSidecar(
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
                        form: Some(SidecarEntryFormDescriptor::C12MpCat3AssetKmac256),
                        view: None,
                    },
                )),
            }),
            ..Default::default()
        }),
    );

    // Act
    let r_empty = empty_locators.validate_slot_forms();
    let r_too_many = too_many_locators.validate_slot_forms();
    let r_scope = wrong_scope.validate_slot_forms();
    let r_codec = wrong_codec.validate_slot_forms();
    let r_kind = wrong_kind.validate_slot_forms();
    let r_scheme = wrong_scheme.validate_slot_forms();
    let r_slice_keyed = bad_slice_keyed.validate_slot_forms();

    // Assert
    assert_eq!(r_empty, Err(SidecarInputSlot::SidecarLocator));
    assert_eq!(r_too_many, Err(SidecarInputSlot::SidecarLocator));
    assert_eq!(r_scope, Err(SidecarInputSlot::SidecarLocator));
    assert_eq!(r_codec, Err(SidecarInputSlot::SidecarLocator));
    assert_eq!(r_kind, Err(SidecarInputSlot::SidecarLocator));
    assert_eq!(r_scheme, Err(SidecarInputSlot::SidecarLocator));
    assert_eq!(
        r_slice_keyed,
        Err(SidecarInputSlot::KeyedVerificationSecret)
    );
} // gate_validate_slot_forms_rejects_locator_and_keyed_entry_mismatches
