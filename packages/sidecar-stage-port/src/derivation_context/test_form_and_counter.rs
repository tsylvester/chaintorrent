//! Unit tests for [`super::DerivationContextForm::validate`] and [`super::AesCtrCounterBlock128`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
use protocol_products::compatibility_suite::{
    AES_CTR_64_IV_BYTES, AES_CTR_96_IV_BYTES, DeploymentAuthorityPosture, PayloadCipherIvOverrides,
    SuiteKdfIdentifier, build_payload_cipher_iv,
};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, IdentityScope,
};
use protocol_products::merkle_commitment::{CommitmentSchemeId, PlaintextRootDisclosureMode};
use protocol_products::piece_geometry::CounterLayout;

use super::{
    AES_CTR_COUNTER_BLOCK_BYTES, AesCtrCounterBlock128,
    AesCtrCounterBlock128ConstructorParamsOverrides, AesCtrCounterBlock128Overrides,
    DerivationContextError, DerivationContextForm, DerivationRole, DerivationScopeTier,
    build_aes_ctr_counter_block_128, build_aes_ctr_counter_block_128_constructor_params,
};

/// Covers: CR-05, CR-11, FF-04, BRANCH-FORM-VALIDATE-ROLE-TIER-MISMATCH, BRANCH-FORM-VALIDATE-ESCROW-LINEAGE-SCOPE-OR-DISCLOSURE-REFUSAL, BRANCH-FORM-VALIDATE-CONFIDENTIAL-OR-OPTION-H1-CAPABILITY-REFUSAL, BRANCH-FORM-VALIDATE-DUAL-KEM-CREDENTIAL-FORM-REFUSAL, BRANCH-FORM-VALIDATE-ADMITTED
/// Contract: DerivationContextForm::validate enforces role-tier alignment, FirstFinderEscrow lineage/scope/public-disclosure rules, Option H1 lattice/KDF/wrap/commitment bounds, and Alternative D dual-KEM form matching.
/// Arrange: table of nine invalid DerivationContextForm descriptors covering every refusal reason and four valid descriptors across all scope tiers.
/// Act: evaluate DerivationContextForm::validate across every invalid and valid form descriptor.
/// Assert: each invalid form returns its exact typed DerivationContextError and every valid form returns Ok(form).
#[test]
fn derivation_context_form_validate_enforces_tier_escrow_option_h1_and_dual_kem_rules() {
    // Arrange
    let refusal_cases = [
        (
            "asset_setup_wrong_role",
            DerivationContextForm::AssetSetup {
                role: DerivationRole::PublisherRoot,
                credential_form: CredentialForm::C12MpCat5Asset,
                suite_kdf: SuiteKdfIdentifier::Kmac256,
            },
            DerivationContextError::InvalidRoleForScopeTier {
                role: DerivationRole::PublisherRoot,
                tier: DerivationScopeTier::AssetSetup,
            },
        ),
        (
            "escrow_publisher_capsule_coins",
            DerivationContextForm::ParameterSetGroup {
                role: DerivationRole::PublisherCapsuleCoins,
                authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
                credential_form: CredentialForm::C12MpCat5Asset,
                wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                deployment_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
            },
            DerivationContextError::PublisherLineageForbiddenUnderEscrow {
                role: DerivationRole::PublisherCapsuleCoins,
                posture: DeploymentAuthorityPosture::FirstFinderEscrow,
            },
        ),
        (
            "escrow_entitlement_scope",
            DerivationContextForm::ParameterSetGroup {
                role: DerivationRole::SidecarKeyWrap,
                authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
                credential_form: CredentialForm::AlternativeDDualEntitlement,
                wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                deployment_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
            },
            DerivationContextError::FirstFinderEscrowRequiresAssetScope {
                actual_scope: IdentityScope::Entitlement,
            },
        ),
        (
            "escrow_keyed_disclosure",
            DerivationContextForm::ParameterSetGroup {
                role: DerivationRole::SidecarKeyWrap,
                authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
                credential_form: CredentialForm::C12MpCat5Asset,
                wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                deployment_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                plaintext_disclosure_mode: PlaintextRootDisclosureMode::Keyed,
            },
            DerivationContextError::FirstFinderEscrowRequiresPublicDisclosure {
                actual_mode: PlaintextRootDisclosureMode::Keyed,
            },
        ),
        (
            "confidential_classical_pairing",
            DerivationContextForm::DeploymentGroupKey {
                credential_form: CredentialForm::BonehBoyenBls12_381Asset,
                suite_kdf: SuiteKdfIdentifier::Kmac256,
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                deployment_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                plaintext_disclosure_mode: PlaintextRootDisclosureMode::Absent,
            },
            DerivationContextError::ConfidentialDisclosureRequiresLatticeCapability {
                disclosure_mode: PlaintextRootDisclosureMode::Absent,
                capability_choice: AlgebraicCapabilityChoice::Bls12_381,
            },
        ),
        (
            "lattice_with_blake3_kdf",
            DerivationContextForm::PublisherHierarchyRoot {
                credential_form: CredentialForm::C12MpCat5Asset,
                suite_kdf: SuiteKdfIdentifier::Blake3Keyed,
            },
            DerivationContextError::DisallowedSuiteKdfForCapability {
                suite_kdf: SuiteKdfIdentifier::Blake3Keyed,
                capability_choice: AlgebraicCapabilityChoice::ModuleLweCat5,
            },
        ),
        (
            "lattice_with_blake3_wrap_suite",
            DerivationContextForm::ParameterSetGroup {
                role: DerivationRole::KemEncapsulation,
                authority_posture: DeploymentAuthorityPosture::ExplicitPublisher,
                credential_form: CredentialForm::C12MpCat5Asset,
                wrap_suite: SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                deployment_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
            },
            DerivationContextError::DisallowedWrapSuiteForCredentialForm {
                wrap_suite: SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
                credential_form: CredentialForm::C12MpCat5Asset,
            },
        ),
        (
            "lattice_with_blake3_bao_scheme",
            DerivationContextForm::DeploymentGroupKey {
                credential_form: CredentialForm::C12MpCat3Asset,
                suite_kdf: SuiteKdfIdentifier::Kmac256,
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                deployment_commitment_scheme: CommitmentSchemeId::Blake3Bao1k,
                plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
            },
            DerivationContextError::DisallowedCommitmentSchemeForCapability {
                scheme_id: CommitmentSchemeId::Blake3Bao1k,
                capability_choice: AlgebraicCapabilityChoice::ModuleLweCat3,
            },
        ),
        (
            "dual_kem_non_alternative_d",
            DerivationContextForm::ParameterSetGroup {
                role: DerivationRole::DualKemCombine,
                authority_posture: DeploymentAuthorityPosture::ExplicitPublisher,
                credential_form: CredentialForm::C12MpCat5Asset,
                wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                deployment_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
            },
            DerivationContextError::DualKemRoleRequiresAlternativeDForm {
                actual_form: CredentialForm::C12MpCat5Asset,
            },
        ),
    ];
    let admitted_forms = [
        DerivationContextForm::PublisherHierarchyRoot {
            credential_form: CredentialForm::C12MpCat5Asset,
            suite_kdf: SuiteKdfIdentifier::Kmac256,
        },
        DerivationContextForm::AssetSetup {
            role: DerivationRole::IssuanceSecretSeed,
            credential_form: CredentialForm::AlternativeDDualEntitlement,
            suite_kdf: SuiteKdfIdentifier::Kmac256,
        },
        DerivationContextForm::DeploymentGroupKey {
            credential_form: CredentialForm::C12MpCat5Asset,
            suite_kdf: SuiteKdfIdentifier::Kmac256,
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            deployment_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            plaintext_disclosure_mode: PlaintextRootDisclosureMode::Keyed,
        },
        DerivationContextForm::ParameterSetGroup {
            role: DerivationRole::DualKemCombine,
            authority_posture: DeploymentAuthorityPosture::ExplicitPublisher,
            credential_form: CredentialForm::AlternativeDDualEntitlement,
            wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
            counter_layout: CounterLayout::NinetySixIvThirtyTwo,
            deployment_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            plaintext_disclosure_mode: PlaintextRootDisclosureMode::Absent,
        },
    ];

    // Act
    let refusal_results: Vec<(&str, Result<DerivationContextForm, DerivationContextError>)> =
        refusal_cases
            .iter()
            .map(|(label, form, _)| (*label, form.validate()))
            .collect();
    let admitted_results: Vec<Result<DerivationContextForm, DerivationContextError>> =
        admitted_forms.iter().map(|form| form.validate()).collect();

    // Assert
    for ((label, _, expected_err), (_, actual)) in refusal_cases.iter().zip(refusal_results.iter())
    {
        assert_eq!(actual, &Err(expected_err.clone()), "case {label}");
    }
    for (form, actual) in admitted_forms.iter().zip(admitted_results.iter()) {
        assert_eq!(actual, &Ok(*form));
    }
} // derivation_context_form_validate_enforces_tier_escrow_option_h1_and_dual_kem_rules

/// Covers: CR-05, FF-04, BRANCH-COUNTER-BLOCK-THIRTY-TWO-BIT-OVERFLOW, BRANCH-COUNTER-BLOCK-VALID-AND-PROJECTIONS
/// Contract: AesCtrCounterBlock128::try_new forms disjoint 64/64 and 96/32 (IV || big-endian counter) blocks without carry into the IV field and refuses 96/32 block indices exceeding u32::MAX.
/// Arrange: an 8-byte 64/64 IV at u64::MAX, a 12-byte 96/32 IV at u32::MAX, and a 12-byte 96/32 IV at u64::from(u32::MAX) + 1.
/// Act: construct counter blocks via build_aes_ctr_counter_block_128 and AesCtrCounterBlock128::try_new.
/// Assert: 64/64 preserves 8-byte IV prefix with 8-byte 0xFF counter tail, 96/32 preserves 12-byte IV prefix with 4-byte 0xFF counter tail, and u64::from(u32::MAX) + 1 returns CounterBlockExceedsThirtyTwoBitLayout.
#[test]
fn aes_ctr_counter_block_128_enforces_disjoint_bit_fields_and_32_bit_counter_bounds() {
    // Arrange
    let iv_64 = build_payload_cipher_iv(PayloadCipherIvOverrides {
        counter_layout: Some(CounterLayout::SixtyFourIvSixtyFour),
        bytes: Some(vec![0xA1_u8; AES_CTR_64_IV_BYTES]),
    });
    let iv_96 = build_payload_cipher_iv(PayloadCipherIvOverrides {
        counter_layout: Some(CounterLayout::NinetySixIvThirtyTwo),
        bytes: Some(vec![0xB2_u8; AES_CTR_96_IV_BYTES]),
    });
    let overflow_index = u64::from(u32::MAX) + 1_u64;

    // Act
    let block_64 = build_aes_ctr_counter_block_128(AesCtrCounterBlock128Overrides {
        initialization_vector: Some(iv_64),
        block_index: Some(u64::MAX),
    });
    let block_96 = build_aes_ctr_counter_block_128(AesCtrCounterBlock128Overrides {
        initialization_vector: Some(iv_96),
        block_index: Some(u64::from(u32::MAX)),
    });
    let overflow_96 =
        AesCtrCounterBlock128::try_new(build_aes_ctr_counter_block_128_constructor_params(
            AesCtrCounterBlock128ConstructorParamsOverrides {
                initialization_vector: Some(iv_96),
                block_index: Some(overflow_index),
            },
        ));

    // Assert
    let mut expected_64 = [0xFF_u8; AES_CTR_COUNTER_BLOCK_BYTES];
    expected_64[..8].copy_from_slice(&[0xA1_u8; 8]);
    assert_eq!(
        block_64.counter_layout(),
        CounterLayout::SixtyFourIvSixtyFour
    );
    assert_eq!(block_64.block_index(), u64::MAX);
    assert_eq!(block_64.as_bytes(), &expected_64);

    let mut expected_96 = [0xFF_u8; AES_CTR_COUNTER_BLOCK_BYTES];
    expected_96[..12].copy_from_slice(&[0xB2_u8; 12]);
    assert_eq!(
        block_96.counter_layout(),
        CounterLayout::NinetySixIvThirtyTwo
    );
    assert_eq!(block_96.block_index(), u64::from(u32::MAX));
    assert_eq!(block_96.as_bytes(), &expected_96);

    assert_eq!(
        overflow_96,
        Err(
            DerivationContextError::CounterBlockExceedsThirtyTwoBitLayout {
                block_index: overflow_index,
            }
        )
    );
} // aes_ctr_counter_block_128_enforces_disjoint_bit_fields_and_32_bit_counter_bounds
