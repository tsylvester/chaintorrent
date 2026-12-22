//! Unit tests for `PreDecapsulationReceiptFormDescriptor`, `PieceAcquisitionReceiptFormDescriptor`, and `DecryptedPlaintextOutputForm` in [`super`].

#![allow(clippy::expect_used)]

use protocol_products::capsule_and_key_forms::SidecarEntryFormDescriptor;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentHashCardFormDescriptor,
    ReleaseCompatibilitySetFormDescriptor, SuiteChainFormsIdentifier,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleOutboardForm, MerkleRootForm,
    MerkleVerificationSecretForm, MerkleVerifiedSliceForm, PlaintextRootDisclosureMode,
};
use protocol_products::piece_geometry::GroupIndexForm;
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorForm};

use super::interface::{
    ConsumptionDeclarationError, DecryptedPlaintextOutputForm,
    PieceAcquisitionReceiptFormDescriptor, PreDecapsulationReceiptFormDescriptor,
};
use super::mock::{
    PieceAcquisitionReceiptFormParamsOverrides, PreDecapsulationReceiptFormParamsOverrides,
    build_piece_acquisition_receipt_form_descriptor, build_piece_acquisition_receipt_form_params,
    build_pre_decapsulation_receipt_form_descriptor, build_pre_decapsulation_receipt_form_params,
};

/// Covers: EC-01, CR-01, CR-08, BRANCH-PRE-DECAP-FORM-INCONSISTENT, BRANCH-PRE-DECAP-FORM-VALID
/// Contract: PreDecapsulationReceiptFormDescriptor::try_new refuses misaligned release-set, statement, chain-form, sidecar-root, and wire-encoding combinations and admits coherent descriptors.
/// Arrange: five distinct inconsistent PreDecapsulationReceiptFormParams mutations and one valid descriptor.
/// Act: call PreDecapsulationReceiptFormDescriptor::try_new on every mutation and build the valid descriptor.
/// Assert: every inconsistent mutation returns PreDecapsulationFormInconsistent and the valid descriptor exposes exact getters.
#[test]
fn pre_decapsulation_receipt_form_descriptor_enforces_cross_descriptor_alignment() {
    // Arrange
    let invalid_cases = [
        (
            "release_set_rejects_classical",
            "BRANCH-PRE-DECAP-FORM-INCONSISTENT",
            build_pre_decapsulation_receipt_form_params(
                PreDecapsulationReceiptFormParamsOverrides {
                    release_set_form: Some(ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly),
                    statement_form: Some(
                        CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
                    ),
                    sidecar_entry_form: Some(
                        SidecarEntryFormDescriptor::BonehBoyenBls12_381AssetBlake3Keyed,
                    ),
                    chain_forms: Some(SuiteChainFormsIdentifier::Evm),
                    ..Default::default()
                },
            ),
        ),
        (
            "statement_mismatches_sidecar_entry",
            "BRANCH-PRE-DECAP-FORM-INCONSISTENT",
            build_pre_decapsulation_receipt_form_params(
                PreDecapsulationReceiptFormParamsOverrides {
                    statement_form: Some(CompatibilityStatementFormDescriptor::HybridDualCombiner),
                    ..Default::default()
                },
            ),
        ),
        (
            "chain_pq_rejects_classical_entry",
            "BRANCH-PRE-DECAP-FORM-INCONSISTENT",
            build_pre_decapsulation_receipt_form_params(
                PreDecapsulationReceiptFormParamsOverrides {
                    release_set_form: Some(ReleaseCompatibilitySetFormDescriptor::DualStage),
                    statement_form: Some(
                        CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
                    ),
                    sidecar_entry_form: Some(
                        SidecarEntryFormDescriptor::BonehBoyenBls12_381AssetKmac256,
                    ),
                    chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
                    ..Default::default()
                },
            ),
        ),
        (
            "non_sidecar_root_form",
            "BRANCH-PRE-DECAP-FORM-INCONSISTENT",
            build_pre_decapsulation_receipt_form_params(
                PreDecapsulationReceiptFormParamsOverrides {
                    sidecar_root_form: Some(MerkleRootForm::Ciphertext {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: MerkleCodecKind::EvmAbi,
                    }),
                    ..Default::default()
                },
            ),
        ),
        (
            "wire_encoding_mismatch",
            "BRANCH-PRE-DECAP-FORM-INCONSISTENT",
            build_pre_decapsulation_receipt_form_params(
                PreDecapsulationReceiptFormParamsOverrides {
                    group_index_form: Some(GroupIndexForm::FieldFrame),
                    ..Default::default()
                },
            ),
        ),
    ];

    // Act
    let results: Vec<(
        &str,
        &str,
        Result<PreDecapsulationReceiptFormDescriptor, ConsumptionDeclarationError>,
    )> = invalid_cases
        .iter()
        .map(|(case_name, branch, params)| {
            (
                *case_name,
                *branch,
                PreDecapsulationReceiptFormDescriptor::try_new(*params),
            )
        })
        .collect();
    let valid = build_pre_decapsulation_receipt_form_descriptor(
        PreDecapsulationReceiptFormParamsOverrides::default(),
    );

    // Assert
    for (case_name, branch, res) in results {
        assert_eq!(
            res,
            Err(ConsumptionDeclarationError::PreDecapsulationFormInconsistent),
            "case {case_name} ({branch})"
        );
    }
    assert_eq!(
        valid.hash_card_form(),
        DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder
    );
    assert_eq!(
        valid.statement_form(),
        CompatibilityStatementFormDescriptor::PurePostQuantumLattice
    );
    assert_eq!(
        valid.release_set_form(),
        ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly
    );
    assert_eq!(
        valid.sidecar_entry_form(),
        SidecarEntryFormDescriptor::C12MpCat5AssetKmac256
    );
    assert_eq!(valid.group_index_form(), GroupIndexForm::EvmAbi);
    assert_eq!(
        valid.sidecar_root_form(),
        MerkleRootForm::Sidecar {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::EvmAbi,
        }
    );
    assert_eq!(valid.chain_forms(), SuiteChainFormsIdentifier::ChainPq);
} // pre_decapsulation_receipt_form_descriptor_enforces_cross_descriptor_alignment

/// Covers: EC-02, EC-07, BRANCH-ACQUISITION-FORM-INCONSISTENT, BRANCH-ACQUISITION-FORM-VALID, BRANCH-PLAINTEXT-OUTPUT-FORM-PUBLIC, BRANCH-PLAINTEXT-OUTPUT-FORM-KEYED, BRANCH-PLAINTEXT-OUTPUT-FORM-ABSENT
/// Contract: PieceAcquisitionReceiptFormDescriptor enforces Option C1 root/outboard/secret alignment and slice/locator scheme parity and projects closed DecryptedPlaintextOutputForm across Public, Keyed, and Absent modes.
/// Arrange: valid Public, Keyed, and Absent descriptors plus inconsistent mutations across slices, locators, roots, outboards, and verification secrets.
/// Act: construct valid descriptors, call emitted_plaintext_output_form() and its five projection methods, and test every invalid mutation.
/// Assert: every invalid mutation returns AcquisitionFormInconsistent; Public/Keyed/Absent output forms match exact disclosure_mode, is_merkle_verified, is_cas_committable, plaintext_root_form, and plaintext_slice_form.
#[test]
fn piece_acquisition_receipt_form_descriptor_enforces_option_c1_and_projects_output_form() {
    // Arrange
    let invalid_cases = [
        (
            "ciphertext_slice_wrong_role",
            "BRANCH-ACQUISITION-FORM-INCONSISTENT",
            build_piece_acquisition_receipt_form_params(
                PieceAcquisitionReceiptFormParamsOverrides {
                    ciphertext_slice_form: Some(MerkleVerifiedSliceForm::Sidecar {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: MerkleCodecKind::EvmAbi,
                    }),
                    ..Default::default()
                },
            ),
        ),
        (
            "sidecar_slice_wrong_scheme",
            "BRANCH-ACQUISITION-FORM-INCONSISTENT",
            build_piece_acquisition_receipt_form_params(
                PieceAcquisitionReceiptFormParamsOverrides {
                    sidecar_slice_form: Some(MerkleVerifiedSliceForm::Sidecar {
                        scheme_id: CommitmentSchemeId::Blake3Bao1k,
                        codec_kind: MerkleCodecKind::EvmAbi,
                    }),
                    ..Default::default()
                },
            ),
        ),
        (
            "ciphertext_locator_wrong_scope",
            "BRANCH-ACQUISITION-FORM-INCONSISTENT",
            build_piece_acquisition_receipt_form_params(
                PieceAcquisitionReceiptFormParamsOverrides {
                    ciphertext_locator_form: Some(SwarmLocatorForm::MerkleStreamRootOnly {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: SwarmCodecKind::EvmAbi,
                    }),
                    ..Default::default()
                },
            ),
        ),
        (
            "sidecar_locator_wrong_scheme",
            "BRANCH-ACQUISITION-FORM-INCONSISTENT",
            build_piece_acquisition_receipt_form_params(
                PieceAcquisitionReceiptFormParamsOverrides {
                    sidecar_locator_form: Some(SwarmLocatorForm::MerkleStreamDeploymentSidecar {
                        scheme_id: CommitmentSchemeId::Blake3Bao1k,
                        codec_kind: SwarmCodecKind::EvmAbi,
                    }),
                    ..Default::default()
                },
            ),
        ),
        (
            "public_outboard_codec_mismatch",
            "BRANCH-ACQUISITION-FORM-INCONSISTENT",
            build_piece_acquisition_receipt_form_params(
                PieceAcquisitionReceiptFormParamsOverrides {
                    plaintext_disclosure_mode: Some(PlaintextRootDisclosureMode::Public),
                    plaintext_outboard_form: Some(Some(MerkleOutboardForm::PlaintextPublic {
                        codec_kind: MerkleCodecKind::FieldFrame,
                    })),
                    ..Default::default()
                },
            ),
        ),
        (
            "public_forbids_verification_secret",
            "BRANCH-ACQUISITION-FORM-INCONSISTENT",
            build_piece_acquisition_receipt_form_params(
                PieceAcquisitionReceiptFormParamsOverrides {
                    plaintext_disclosure_mode: Some(PlaintextRootDisclosureMode::Public),
                    verification_secret_form: Some(Some(MerkleVerificationSecretForm {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: MerkleCodecKind::EvmAbi,
                    })),
                    ..Default::default()
                },
            ),
        ),
        (
            "keyed_requires_verification_secret",
            "BRANCH-ACQUISITION-FORM-INCONSISTENT",
            build_piece_acquisition_receipt_form_params(
                PieceAcquisitionReceiptFormParamsOverrides {
                    plaintext_disclosure_mode: Some(PlaintextRootDisclosureMode::Keyed),
                    verification_secret_form: Some(None),
                    ..Default::default()
                },
            ),
        ),
        (
            "absent_forbids_plaintext_outboard",
            "BRANCH-ACQUISITION-FORM-INCONSISTENT",
            build_piece_acquisition_receipt_form_params(
                PieceAcquisitionReceiptFormParamsOverrides {
                    plaintext_disclosure_mode: Some(PlaintextRootDisclosureMode::Absent),
                    plaintext_outboard_form: Some(Some(MerkleOutboardForm::PlaintextPublic {
                        codec_kind: MerkleCodecKind::EvmAbi,
                    })),
                    ..Default::default()
                },
            ),
        ),
    ];

    // Act
    let invalid_results: Vec<(
        &str,
        &str,
        Result<PieceAcquisitionReceiptFormDescriptor, ConsumptionDeclarationError>,
    )> = invalid_cases
        .iter()
        .map(|(case_name, branch, params)| {
            (
                *case_name,
                *branch,
                PieceAcquisitionReceiptFormDescriptor::try_new(*params),
            )
        })
        .collect();
    let public_desc = build_piece_acquisition_receipt_form_descriptor(
        PieceAcquisitionReceiptFormParamsOverrides {
            plaintext_disclosure_mode: Some(PlaintextRootDisclosureMode::Public),
            ..Default::default()
        },
    );
    let keyed_desc = build_piece_acquisition_receipt_form_descriptor(
        PieceAcquisitionReceiptFormParamsOverrides {
            commitment_scheme: Some(CommitmentSchemeId::Blake3Bao1k),
            plaintext_disclosure_mode: Some(PlaintextRootDisclosureMode::Keyed),
            ..Default::default()
        },
    );
    let absent_desc = build_piece_acquisition_receipt_form_descriptor(
        PieceAcquisitionReceiptFormParamsOverrides {
            plaintext_disclosure_mode: Some(PlaintextRootDisclosureMode::Absent),
            ..Default::default()
        },
    );
    let public_out = public_desc.emitted_plaintext_output_form();
    let keyed_out = keyed_desc.emitted_plaintext_output_form();
    let absent_out = absent_desc.emitted_plaintext_output_form();

    // Assert
    for (case_name, branch, res) in invalid_results {
        assert_eq!(
            res,
            Err(ConsumptionDeclarationError::AcquisitionFormInconsistent),
            "case {case_name} ({branch})"
        );
    }
    assert_eq!(
        public_out,
        DecryptedPlaintextOutputForm::VerifiedPublic {
            codec_kind: MerkleCodecKind::EvmAbi,
        }
    );
    assert_eq!(
        public_out.disclosure_mode(),
        PlaintextRootDisclosureMode::Public
    );
    assert!(public_out.is_merkle_verified());
    assert!(public_out.is_cas_committable());
    assert_eq!(
        public_out.plaintext_root_form(),
        Some(MerkleRootForm::PlaintextPublic {
            codec_kind: MerkleCodecKind::EvmAbi,
        })
    );
    assert_eq!(
        public_out.plaintext_slice_form(),
        Some(MerkleVerifiedSliceForm::PlaintextPublic {
            codec_kind: MerkleCodecKind::EvmAbi,
        })
    );
    assert_eq!(
        keyed_out,
        DecryptedPlaintextOutputForm::VerifiedKeyed {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: MerkleCodecKind::EvmAbi,
        }
    );
    assert_eq!(
        keyed_out.disclosure_mode(),
        PlaintextRootDisclosureMode::Keyed
    );
    assert!(keyed_out.is_merkle_verified());
    assert!(!keyed_out.is_cas_committable());
    assert_eq!(
        keyed_out.plaintext_root_form(),
        Some(MerkleRootForm::PlaintextKeyed {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: MerkleCodecKind::EvmAbi,
        })
    );
    assert_eq!(
        keyed_out.plaintext_slice_form(),
        Some(MerkleVerifiedSliceForm::PlaintextKeyed {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: MerkleCodecKind::EvmAbi,
        })
    );
    assert_eq!(absent_out, DecryptedPlaintextOutputForm::UnverifiedAbsent);
    assert_eq!(
        absent_out.disclosure_mode(),
        PlaintextRootDisclosureMode::Absent
    );
    assert!(!absent_out.is_merkle_verified());
    assert!(!absent_out.is_cas_committable());
    assert_eq!(absent_out.plaintext_root_form(), None);
    assert_eq!(absent_out.plaintext_slice_form(), None);
} // piece_acquisition_receipt_form_descriptor_enforces_option_c1_and_projects_output_form
