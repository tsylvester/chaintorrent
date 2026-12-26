//! Unit tests for `ML-DSA-87` domain-context bounds, layer and message-form admission, signing-key wrapper descriptors, single-use commit modes, commitment preimage framing, and intent/voucher projections (`CR-03`).

use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseFormDescriptor};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::{KeyCommitmentError, SignatureSchemeId};
use signature_port::declaration::{
    MlDsa87SigningKeyForm, SignatureContextPolicy, SignatureLayerRole,
    SignatureMessageFormDescriptor,
};

use crate::declaration::{
    MlDsa87DeclarationFromSettingsParamsOverrides, build_ml_dsa_87_declaration,
};

/// Covers: CR-03@v2, BRANCH-CONTEXT-BOUNDS-REQUIRED-NON-EMPTY, BRANCH-CONTEXT-BOUNDS-EMPTY-EXTERNAL-STANDARD
/// Contract: context_byte_bounds projects 1..=255 for RequiredNonEmpty (admitting b"chaintorrent.claim-voucher.v1" and rejecting 0 and 256) and 0..=0 for EmptyExternalStandard (admitting 0 and rejecting 1).
/// Arrange: built MlDsa87Declaration with SignatureContextPolicy::RequiredNonEmpty and SignatureContextPolicy::EmptyExternalStandard.
/// Act: query context_byte_bounds for both closed SignatureContextPolicy variants.
/// Assert: RequiredNonEmpty returns 1..=255 containing 1, 29, and 255 while rejecting 0 and 256, and EmptyExternalStandard returns 0..=0 containing 0 while rejecting 1.
#[test]
fn context_byte_bounds_projects_non_empty_1_to_255_and_empty_0_to_0_ranges() {
    // Arrange
    let declaration =
        build_ml_dsa_87_declaration(MlDsa87DeclarationFromSettingsParamsOverrides::default());

    // Act
    let non_empty_bounds =
        declaration.context_byte_bounds(SignatureContextPolicy::RequiredNonEmpty);
    let empty_bounds =
        declaration.context_byte_bounds(SignatureContextPolicy::EmptyExternalStandard);

    // Assert
    assert_eq!(non_empty_bounds.min_bytes(), 1);
    assert_eq!(non_empty_bounds.max_bytes(), 255);
    assert!(!non_empty_bounds.contains(0));
    assert!(non_empty_bounds.contains(1));
    assert!(non_empty_bounds.contains(29));
    assert!(non_empty_bounds.contains(255));
    assert!(!non_empty_bounds.contains(256));
    assert_eq!(empty_bounds.min_bytes(), 0);
    assert_eq!(empty_bounds.max_bytes(), 0);
    assert!(empty_bounds.contains(0));
    assert!(!empty_bounds.contains(1));
} // context_byte_bounds_projects_non_empty_1_to_255_and_empty_0_to_0_ranges

/// Covers: CR-03@v2, BRANCH-LAYER-AND-MESSAGE-FORM-ADMITTED, BRANCH-LAYER-AND-MESSAGE-FORM-REFUSED
/// Contract: admits_layer_role admits the seven ML-DSA-87 layer roles and refuses UpstreamIngestAttestation, while admits_message_form admits the seven MlDsa87AcceptedMessageForm descriptors and refuses BaseChainEip712DigestIntent, UpstreamIngestEmptyContext, and UpstreamIngestNonEmptyContext.
/// Arrange: built MlDsa87Declaration alongside exhaustive 8-row SignatureLayerRole and 10-row SignatureMessageFormDescriptor expectation tables.
/// Act: evaluate admits_layer_role and admits_message_form across every closed layer role and message form.
/// Assert: every row equals its expected boolean admission outcome, and the tables cover SignatureLayerRole::ALL and SignatureMessageFormDescriptor::ALL exhaustively.
#[test]
fn admits_layer_role_and_message_form_partition_all_closed_variants_for_ml_dsa_87() {
    // Arrange
    let declaration =
        build_ml_dsa_87_declaration(MlDsa87DeclarationFromSettingsParamsOverrides::default());
    let layer_cases = [
        (
            "handshake_and_content_BRANCH-LAYER-AND-MESSAGE-FORM-ADMITTED",
            SignatureLayerRole::HandshakeAndContent,
            true,
        ),
        (
            "did_rfc9964_profile_BRANCH-LAYER-AND-MESSAGE-FORM-ADMITTED",
            SignatureLayerRole::DidRfc9964Profile,
            true,
        ),
        (
            "claim_voucher_attestation_BRANCH-LAYER-AND-MESSAGE-FORM-ADMITTED",
            SignatureLayerRole::ClaimVoucherAttestation,
            true,
        ),
        (
            "base_chain_account_and_intent_BRANCH-LAYER-AND-MESSAGE-FORM-ADMITTED",
            SignatureLayerRole::BaseChainAccountAndIntent,
            true,
        ),
        (
            "chain_pq_native_intent_BRANCH-LAYER-AND-MESSAGE-FORM-ADMITTED",
            SignatureLayerRole::ChainPqNativeIntent,
            true,
        ),
        (
            "chain_pq_contract_signer_BRANCH-LAYER-AND-MESSAGE-FORM-ADMITTED",
            SignatureLayerRole::ChainPqContractSigner,
            true,
        ),
        (
            "pq_anchor_rotation_and_migration_BRANCH-LAYER-AND-MESSAGE-FORM-ADMITTED",
            SignatureLayerRole::PqAnchorRotationAndMigration,
            true,
        ),
        (
            "upstream_ingest_attestation_BRANCH-LAYER-AND-MESSAGE-FORM-REFUSED",
            SignatureLayerRole::UpstreamIngestAttestation,
            false,
        ),
    ];
    let message_cases = [
        (
            "handshake_non_empty_BRANCH-LAYER-AND-MESSAGE-FORM-ADMITTED",
            SignatureMessageFormDescriptor::HandshakeAndContentNonEmptyContext,
            true,
        ),
        (
            "did_rfc9964_empty_BRANCH-LAYER-AND-MESSAGE-FORM-ADMITTED",
            SignatureMessageFormDescriptor::DidRfc9964EmptyContext,
            true,
        ),
        (
            "claim_voucher_non_empty_BRANCH-LAYER-AND-MESSAGE-FORM-ADMITTED",
            SignatureMessageFormDescriptor::ClaimVoucherNonEmptyContext,
            true,
        ),
        (
            "base_explicit_context_intent_BRANCH-LAYER-AND-MESSAGE-FORM-ADMITTED",
            SignatureMessageFormDescriptor::BaseChainExplicitContextIntent,
            true,
        ),
        (
            "base_eip712_digest_intent_BRANCH-LAYER-AND-MESSAGE-FORM-REFUSED",
            SignatureMessageFormDescriptor::BaseChainEip712DigestIntent,
            false,
        ),
        (
            "chain_pq_native_intent_BRANCH-LAYER-AND-MESSAGE-FORM-ADMITTED",
            SignatureMessageFormDescriptor::ChainPqNativeIntentNonEmptyContext,
            true,
        ),
        (
            "chain_pq_contract_intent_BRANCH-LAYER-AND-MESSAGE-FORM-ADMITTED",
            SignatureMessageFormDescriptor::ChainPqContractIntentNonEmptyContext,
            true,
        ),
        (
            "pq_anchor_rotation_BRANCH-LAYER-AND-MESSAGE-FORM-ADMITTED",
            SignatureMessageFormDescriptor::PqAnchorRotationNonEmptyContext,
            true,
        ),
        (
            "upstream_ingest_empty_BRANCH-LAYER-AND-MESSAGE-FORM-REFUSED",
            SignatureMessageFormDescriptor::UpstreamIngestEmptyContext,
            false,
        ),
        (
            "upstream_ingest_non_empty_BRANCH-LAYER-AND-MESSAGE-FORM-REFUSED",
            SignatureMessageFormDescriptor::UpstreamIngestNonEmptyContext,
            false,
        ),
    ];

    assert_eq!(
        layer_cases.map(|(_, role, _)| role),
        SignatureLayerRole::ALL,
    );
    assert_eq!(
        message_cases.map(|(_, form, _)| form),
        SignatureMessageFormDescriptor::ALL,
    );

    for (case_name, layer_role, expected) in layer_cases {
        // Act
        let actual = declaration.admits_layer_role(layer_role);

        // Assert
        assert_eq!(actual, expected, "{case_name}");
    }

    for (case_name, message_form, expected) in message_cases {
        // Act
        let actual = declaration.admits_message_form(message_form);

        // Assert
        assert_eq!(actual, expected, "{case_name}");
    }
} // admits_layer_role_and_message_form_partition_all_closed_variants_for_ml_dsa_87

/// Covers: CR-03@v2, BRANCH-SIGNING-KEY-WRAPPER-DESCRIPTORS
/// Contract: signing_key_raw_secret_form and signing_key_single_use_form project CustodyProtected IdentitySigningKey or PostQuantumAnchorKey descriptors across all four MlDsa87SigningKeyForm variants (32 or 4,896 raw bytes; 105 or 4,969 encoded product bytes under SingleUseFormDescriptor::Unscoped).
/// Arrange: built MlDsa87Declaration and four-row table spanning MlDsa87SigningKeyForm::ALL.
/// Act: evaluate signing_key_raw_secret_form and signing_key_single_use_form for each closed MlDsa87SigningKeyForm variant.
/// Assert: each variant yields its exact CustodyProtected raw SecretFormDescriptor and Unscoped SingleUseFormDescriptor, covering MlDsa87SigningKeyForm::ALL exhaustively.
#[test]
fn signing_key_wrapper_descriptors_project_raw_secret_and_unscoped_single_use_forms() {
    // Arrange
    let declaration =
        build_ml_dsa_87_declaration(MlDsa87DeclarationFromSettingsParamsOverrides::default());
    let cases = [
        (
            "identity_seed_BRANCH-SIGNING-KEY-WRAPPER-DESCRIPTORS",
            MlDsa87SigningKeyForm::IdentitySeed,
            SecretMaterialKind::IdentitySigningKey,
            SecretFormDescriptor::IdentitySigningKey {
                declared_byte_length: 32,
            },
            SingleUseFormDescriptor::Unscoped {
                secret_form: SecretFormDescriptor::IdentitySigningKey {
                    declared_byte_length: 105,
                },
            },
        ),
        (
            "identity_expanded_BRANCH-SIGNING-KEY-WRAPPER-DESCRIPTORS",
            MlDsa87SigningKeyForm::IdentityExpanded,
            SecretMaterialKind::IdentitySigningKey,
            SecretFormDescriptor::IdentitySigningKey {
                declared_byte_length: 4_896,
            },
            SingleUseFormDescriptor::Unscoped {
                secret_form: SecretFormDescriptor::IdentitySigningKey {
                    declared_byte_length: 4_969,
                },
            },
        ),
        (
            "pq_anchor_seed_BRANCH-SIGNING-KEY-WRAPPER-DESCRIPTORS",
            MlDsa87SigningKeyForm::PqAnchorSeed,
            SecretMaterialKind::PostQuantumAnchorKey,
            SecretFormDescriptor::PostQuantumAnchorKey {
                declared_byte_length: 32,
            },
            SingleUseFormDescriptor::Unscoped {
                secret_form: SecretFormDescriptor::PostQuantumAnchorKey {
                    declared_byte_length: 105,
                },
            },
        ),
        (
            "pq_anchor_expanded_BRANCH-SIGNING-KEY-WRAPPER-DESCRIPTORS",
            MlDsa87SigningKeyForm::PqAnchorExpanded,
            SecretMaterialKind::PostQuantumAnchorKey,
            SecretFormDescriptor::PostQuantumAnchorKey {
                declared_byte_length: 4_896,
            },
            SingleUseFormDescriptor::Unscoped {
                secret_form: SecretFormDescriptor::PostQuantumAnchorKey {
                    declared_byte_length: 4_969,
                },
            },
        ),
    ];

    assert_eq!(
        cases.map(|(_, key_form, _, _, _)| key_form),
        MlDsa87SigningKeyForm::ALL,
    );

    for (case_name, key_form, expected_kind, expected_raw_secret, expected_single_use) in cases {
        // Act
        let raw_secret = declaration.signing_key_raw_secret_form(key_form);
        let single_use = declaration.signing_key_single_use_form(key_form);

        // Assert
        assert_eq!(
            expected_kind.custody_class(),
            SecretCustodyClass::CustodyProtected,
            "{case_name}",
        );
        assert_eq!(raw_secret, expected_raw_secret, "{case_name}");
        assert_eq!(single_use, expected_single_use, "{case_name}");
    }
} // signing_key_wrapper_descriptors_project_raw_secret_and_unscoped_single_use_forms

/// Covers: CR-03@v2, BRANCH-SINGLE-USE-COMMIT-MODE-OUTPUT-EMISSION, BRANCH-SINGLE-USE-COMMIT-MODE-REFUSED
/// Contract: admits_single_use_commit_mode admits SingleUseCommitMode::OutputEmission alone and refuses DurableStoreCustody and HolderAssistedGrantEmission.
/// Arrange: built MlDsa87Declaration and all three closed SingleUseCommitMode variants.
/// Act: evaluate admits_single_use_commit_mode on OutputEmission, DurableStoreCustody, and HolderAssistedGrantEmission.
/// Assert: OutputEmission returns true while DurableStoreCustody and HolderAssistedGrantEmission both return false.
#[test]
fn admits_single_use_commit_mode_admits_output_emission_alone_and_refuses_custody_and_grant_modes()
{
    // Arrange
    let declaration =
        build_ml_dsa_87_declaration(MlDsa87DeclarationFromSettingsParamsOverrides::default());
    let cases = [
        (
            "output_emission_BRANCH-SINGLE-USE-COMMIT-MODE-OUTPUT-EMISSION",
            SingleUseCommitMode::OutputEmission,
            true,
        ),
        (
            "durable_store_custody_BRANCH-SINGLE-USE-COMMIT-MODE-REFUSED",
            SingleUseCommitMode::DurableStoreCustody,
            false,
        ),
        (
            "holder_assisted_grant_emission_BRANCH-SINGLE-USE-COMMIT-MODE-REFUSED",
            SingleUseCommitMode::HolderAssistedGrantEmission,
            false,
        ),
    ];

    for (case_name, mode, expected) in cases {
        // Act
        let actual = declaration.admits_single_use_commit_mode(mode);

        // Assert
        assert_eq!(actual, expected, "{case_name}");
    }
} // admits_single_use_commit_mode_admits_output_emission_alone_and_refuses_custody_and_grant_modes

/// Covers: CR-03@v2, BRANCH-COMMITMENT-PREIMAGE-VALID, BRANCH-COMMITMENT-PREIMAGE-LENGTH-REFUSED@v2
/// Contract: frame_verifying_key_commitment_preimage frames an exact 2,592-byte ML-DSA-87 public key into the 2,614-byte b"CT-KEY-COMMIT-V1" || 0x0001 || u32be(2592) || pk preimage and refuses any other byte length with PublicKeyLengthOutOfBounds.
/// Arrange: built MlDsa87Declaration, a 2,592-byte public-key buffer filled with 0xA5, and out-of-bounds byte slices of lengths 0, 2,591, and 2,593.
/// Act: evaluate frame_verifying_key_commitment_preimage over the 2,592-byte buffer and over each out-of-bounds slice.
/// Assert: the 2,592-byte buffer returns Ok(2,614-byte preimage) with exact domain tag, 0x0001 scheme bytes, 0x0000_0A20 length bytes, and public-key suffix, while 0, 2,591, and 2,593 return Err(KeyCommitmentError::PublicKeyLengthOutOfBounds { scheme_id: MlDsa87, min_bytes: 2_592, max_bytes: 2_592, actual_bytes }).
#[test]
fn frame_verifying_key_commitment_preimage_frames_2592_byte_key_and_refuses_out_of_bounds_lengths()
{
    // Arrange
    let declaration =
        build_ml_dsa_87_declaration(MlDsa87DeclarationFromSettingsParamsOverrides::default());
    let valid_pk = vec![0xA5_u8; 2_592];
    let mut expected_preimage = Vec::with_capacity(2_614);
    expected_preimage.extend_from_slice(b"CT-KEY-COMMIT-V1");
    expected_preimage.extend_from_slice(&[0x00, 0x01]);
    expected_preimage.extend_from_slice(&[0x00, 0x00, 0x0A, 0x20]);
    expected_preimage.extend_from_slice(&valid_pk);
    let refusal_lengths = [
        (
            "empty_pk_BRANCH-COMMITMENT-PREIMAGE-LENGTH-REFUSED",
            0_usize,
        ),
        (
            "one_byte_short_2591_BRANCH-COMMITMENT-PREIMAGE-LENGTH-REFUSED",
            2_591_usize,
        ),
        (
            "one_byte_over_2593_BRANCH-COMMITMENT-PREIMAGE-LENGTH-REFUSED",
            2_593_usize,
        ),
    ];

    // Act
    let valid_outcome = declaration.frame_verifying_key_commitment_preimage(&valid_pk);

    // Assert
    assert_eq!(expected_preimage.len(), 2_614);
    assert_eq!(valid_outcome, Ok(expected_preimage));

    for (case_name, actual_bytes) in refusal_lengths {
        let invalid_pk = vec![0x3C_u8; actual_bytes];

        // Act
        let refusal_outcome = declaration.frame_verifying_key_commitment_preimage(&invalid_pk);

        // Assert
        let expected_error = KeyCommitmentError::PublicKeyLengthOutOfBounds {
            scheme_id: SignatureSchemeId::MlDsa87,
            min_bytes: 2_592,
            max_bytes: 2_592,
            actual_bytes,
        };
        assert_eq!(refusal_outcome, Err(expected_error), "{case_name}");
    }
} // frame_verifying_key_commitment_preimage_frames_2592_byte_key_and_refuses_out_of_bounds_lengths

/// Covers: CR-03@v2, BRANCH-INTENT-AND-VOUCHER-FORM-MAPPING
/// Contract: intent_message_form maps EvmEip712 to BaseChainExplicitContextIntent and PqNativeMlDsa87 to ChainPqNativeIntentNonEmptyContext, while intent_principal_form and voucher_principal_form project EvmBytes20 vs ProtocolBytes64 target-chain principal widths without exposing address derivation.
/// Arrange: built MlDsa87Declaration alongside SignedIntentFormDescriptor::ALL and ClaimVoucherFormDescriptor::ALL.
/// Act: evaluate intent_message_form, intent_principal_form, and voucher_principal_form across all closed intent and voucher form variants.
/// Assert: EvmEip712 maps to (BaseChainExplicitContextIntent, EvmBytes20), PqNativeMlDsa87 maps to (ChainPqNativeIntentNonEmptyContext, ProtocolBytes64), BaseDualSigned maps to EvmBytes20, and PqPureMlDsa87 maps to ProtocolBytes64.
#[test]
fn intent_and_voucher_form_projections_map_explicit_context_messages_and_chain_principals() {
    // Arrange
    let declaration =
        build_ml_dsa_87_declaration(MlDsa87DeclarationFromSettingsParamsOverrides::default());
    let intent_cases = [
        (
            "evm_eip712_BRANCH-INTENT-AND-VOUCHER-FORM-MAPPING",
            SignedIntentFormDescriptor::EvmEip712,
            SignatureMessageFormDescriptor::BaseChainExplicitContextIntent,
            PrincipalIdFormDescriptor::EvmBytes20,
        ),
        (
            "pq_native_ml_dsa_87_BRANCH-INTENT-AND-VOUCHER-FORM-MAPPING",
            SignedIntentFormDescriptor::PqNativeMlDsa87,
            SignatureMessageFormDescriptor::ChainPqNativeIntentNonEmptyContext,
            PrincipalIdFormDescriptor::ProtocolBytes64,
        ),
    ];
    let voucher_cases = [
        (
            "base_dual_signed_BRANCH-INTENT-AND-VOUCHER-FORM-MAPPING",
            ClaimVoucherFormDescriptor::BaseDualSigned,
            PrincipalIdFormDescriptor::EvmBytes20,
        ),
        (
            "pq_pure_ml_dsa_87_BRANCH-INTENT-AND-VOUCHER-FORM-MAPPING",
            ClaimVoucherFormDescriptor::PqPureMlDsa87,
            PrincipalIdFormDescriptor::ProtocolBytes64,
        ),
    ];

    assert_eq!(
        intent_cases.map(|(_, form, _, _)| form),
        SignedIntentFormDescriptor::ALL,
    );
    assert_eq!(
        voucher_cases.map(|(_, form, _)| form),
        ClaimVoucherFormDescriptor::ALL,
    );

    for (case_name, intent_form, expected_message_form, expected_principal_form) in intent_cases {
        // Act
        let actual_message_form = declaration.intent_message_form(intent_form);
        let actual_principal_form = declaration.intent_principal_form(intent_form);

        // Assert
        assert_eq!(actual_message_form, expected_message_form, "{case_name}");
        assert_eq!(
            actual_principal_form, expected_principal_form,
            "{case_name}",
        );
    }

    for (case_name, voucher_form, expected_principal_form) in voucher_cases {
        // Act
        let actual_principal_form = declaration.voucher_principal_form(voucher_form);

        // Assert
        assert_eq!(
            actual_principal_form, expected_principal_form,
            "{case_name}",
        );
    }
} // intent_and_voucher_form_projections_map_explicit_context_messages_and_chain_principals
