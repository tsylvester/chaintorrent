//! Unit tests for `EnvelopeMemberDeclaration::try_new` projection, custody, `HolderSeed`, and seed/pairwise byte-bound refusal branches.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteEnvelopeConstructionIdentifier,
};
use protocol_products::credential_forms::AlgebraicCapabilityChoice;
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopePublicKeyFormDescriptor, EnvelopeSecretKeyFormDescriptor,
    PopStatementFormDescriptor,
};
use protocol_products::key_commitment::DidKeyAgreementSuiteIdentifier;

use super::{
    EnvelopeChannelRole, EnvelopeDeclarationError, EnvelopeIdentifier, EnvelopeMemberDeclaration,
    EnvelopeMemberDeclarationConstructorParamsOverrides, PairwiseHpkeKemId,
    build_envelope_member_declaration_constructor_params,
};

/// Covers: CR-04, IW-05, S32, BRANCH-DECLARATION-ALGEBRA-OR-ROLE-MISMATCH
/// Contract: EnvelopeMemberDeclaration::try_new refuses constructor parameters whose algebra, channel role, capability choice, suite construction, compatibility-statement form, HPKE KEM ID, or DID key-agreement suite diverges from identifier.
/// Arrange: seven single-field override cases built via build_envelope_member_declaration_constructor_params over MlweCat5, MlKem1024, and ElgamalBn254Arkworks.
/// Act: evaluate EnvelopeMemberDeclaration::try_new on each mismatched parameter set.
/// Assert: each case returns exact whole-error equality for AlgebraMismatch, ChannelRoleMismatch, CapabilityChoiceMismatch, SuiteConstructionMismatch, CompatibilityStatementFormMismatch, HpkeKemIdMismatch, and DidKeyAgreementSuiteMismatch.
#[test]
fn try_new_refuses_algebra_role_capability_suite_kem_and_did_projection_mismatches() {
    // Arrange
    let bad_algebra = build_envelope_member_declaration_constructor_params(
        EnvelopeMemberDeclarationConstructorParamsOverrides {
            identifier: Some(EnvelopeIdentifier::MlweCat5),
            envelope_algebra: Some(EnvelopeAlgebraIdentifier::ElGamalBn254),
            ..Default::default()
        },
    );
    let bad_role = build_envelope_member_declaration_constructor_params(
        EnvelopeMemberDeclarationConstructorParamsOverrides {
            identifier: Some(EnvelopeIdentifier::MlweCat5),
            channel_role: Some(EnvelopeChannelRole::PairwiseDevicePairing),
            ..Default::default()
        },
    );
    let bad_capability = build_envelope_member_declaration_constructor_params(
        EnvelopeMemberDeclarationConstructorParamsOverrides {
            identifier: Some(EnvelopeIdentifier::MlweCat5),
            capability_choice: Some(Some(AlgebraicCapabilityChoice::ModuleLweCat3)),
            ..Default::default()
        },
    );
    let bad_construction = build_envelope_member_declaration_constructor_params(
        EnvelopeMemberDeclarationConstructorParamsOverrides {
            identifier: Some(EnvelopeIdentifier::MlweCat5),
            suite_envelope_construction: Some(Some(
                SuiteEnvelopeConstructionIdentifier::PairingElGamal,
            )),
            ..Default::default()
        },
    );
    let bad_statement_form = build_envelope_member_declaration_constructor_params(
        EnvelopeMemberDeclarationConstructorParamsOverrides {
            identifier: Some(EnvelopeIdentifier::MlweCat5),
            compatibility_statement_form: Some(Some(
                CompatibilityStatementFormDescriptor::HybridDualCombiner,
            )),
            ..Default::default()
        },
    );
    let bad_kem_id = build_envelope_member_declaration_constructor_params(
        EnvelopeMemberDeclarationConstructorParamsOverrides {
            identifier: Some(EnvelopeIdentifier::MlKem1024),
            pairwise_hpke_kem_id: Some(Some(PairwiseHpkeKemId::HybridMlKem1024P384)),
            ..Default::default()
        },
    );
    let bad_did_suite = build_envelope_member_declaration_constructor_params(
        EnvelopeMemberDeclarationConstructorParamsOverrides {
            identifier: Some(EnvelopeIdentifier::ElgamalBn254Arkworks),
            did_key_agreement_suite: Some(Some(DidKeyAgreementSuiteIdentifier::MultikeyMlKem1024)),
            ..Default::default()
        },
    );

    // Act
    let r_alg = EnvelopeMemberDeclaration::try_new(bad_algebra);
    let r_role = EnvelopeMemberDeclaration::try_new(bad_role);
    let r_cap = EnvelopeMemberDeclaration::try_new(bad_capability);
    let r_con = EnvelopeMemberDeclaration::try_new(bad_construction);
    let r_stmt = EnvelopeMemberDeclaration::try_new(bad_statement_form);
    let r_kem = EnvelopeMemberDeclaration::try_new(bad_kem_id);
    let r_did = EnvelopeMemberDeclaration::try_new(bad_did_suite);

    // Assert
    assert_eq!(
        r_alg,
        Err(EnvelopeDeclarationError::AlgebraMismatch {
            identifier: EnvelopeIdentifier::MlweCat5,
            expected_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
            actual_algebra: EnvelopeAlgebraIdentifier::ElGamalBn254,
        })
    );
    assert_eq!(
        r_role,
        Err(EnvelopeDeclarationError::ChannelRoleMismatch {
            identifier: EnvelopeIdentifier::MlweCat5,
            expected_role: EnvelopeChannelRole::RecipientDelivery,
            actual_role: EnvelopeChannelRole::PairwiseDevicePairing,
        })
    );
    assert_eq!(
        r_cap,
        Err(EnvelopeDeclarationError::CapabilityChoiceMismatch {
            identifier: EnvelopeIdentifier::MlweCat5,
            expected_choice: Some(AlgebraicCapabilityChoice::ModuleLweCat5),
            actual_choice: Some(AlgebraicCapabilityChoice::ModuleLweCat3),
        })
    );
    assert_eq!(
        r_con,
        Err(EnvelopeDeclarationError::SuiteConstructionMismatch {
            identifier: EnvelopeIdentifier::MlweCat5,
            expected_construction: Some(SuiteEnvelopeConstructionIdentifier::MlweEnvelope),
            actual_construction: Some(SuiteEnvelopeConstructionIdentifier::PairingElGamal),
        })
    );
    assert_eq!(
        r_stmt,
        Err(
            EnvelopeDeclarationError::CompatibilityStatementFormMismatch {
                identifier: EnvelopeIdentifier::MlweCat5,
                expected_form: Some(CompatibilityStatementFormDescriptor::PurePostQuantumLattice),
                actual_form: Some(CompatibilityStatementFormDescriptor::HybridDualCombiner),
            }
        )
    );
    assert_eq!(
        r_kem,
        Err(EnvelopeDeclarationError::HpkeKemIdMismatch {
            identifier: EnvelopeIdentifier::MlKem1024,
            expected_kem_id: Some(PairwiseHpkeKemId::PureMlKem1024),
            actual_kem_id: Some(PairwiseHpkeKemId::HybridMlKem1024P384),
        })
    );
    assert_eq!(
        r_did,
        Err(EnvelopeDeclarationError::DidKeyAgreementSuiteMismatch {
            identifier: EnvelopeIdentifier::ElgamalBn254Arkworks,
            expected_suite: None,
            actual_suite: Some(DidKeyAgreementSuiteIdentifier::MultikeyMlKem1024),
        })
    );
} // try_new_refuses_algebra_role_capability_suite_kem_and_did_projection_mismatches

/// Covers: CR-04, LC-08, IW-05, BRANCH-DECLARATION-KEY-POP-OR-CUSTODY-MISMATCH
/// Contract: EnvelopeMemberDeclaration::try_new refuses mismatched public-key, secret-key, or PoP form descriptors and enforces CustodyProtected RecipientEnvelopeSecret vs MemoryOnly EphemeralPairingSecret dk_pair custody.
/// Arrange: five single-field overrides altering public_key_form, secret_key_form, pop_statement_form, secret_key_material_kind, and secret_key_custody_class (including CustodyProtected on MlKem1024).
/// Act: evaluate EnvelopeMemberDeclaration::try_new on each mismatched parameter set.
/// Assert: key/PoP mismatches return Err(KeyOrPopFormMismatch) and material/custody mismatches return Err(SecretKeyCustodyMismatch).
#[test]
fn try_new_refuses_key_pop_and_secret_key_custody_mismatches() {
    // Arrange
    let bad_pk = build_envelope_member_declaration_constructor_params(
        EnvelopeMemberDeclarationConstructorParamsOverrides {
            identifier: Some(EnvelopeIdentifier::MlweCat5),
            public_key_form: Some(EnvelopePublicKeyFormDescriptor::ModuleLweCat3Recipient),
            ..Default::default()
        },
    );
    let bad_sk = build_envelope_member_declaration_constructor_params(
        EnvelopeMemberDeclarationConstructorParamsOverrides {
            identifier: Some(EnvelopeIdentifier::MlweCat5),
            secret_key_form: Some(EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral),
            ..Default::default()
        },
    );
    let bad_pop = build_envelope_member_declaration_constructor_params(
        EnvelopeMemberDeclarationConstructorParamsOverrides {
            identifier: Some(EnvelopeIdentifier::MlweCat5),
            pop_statement_form: Some(PopStatementFormDescriptor::SchnorrBn254Pop),
            ..Default::default()
        },
    );
    let bad_material = build_envelope_member_declaration_constructor_params(
        EnvelopeMemberDeclarationConstructorParamsOverrides {
            identifier: Some(EnvelopeIdentifier::MlweCat5),
            secret_key_material_kind: Some(SecretMaterialKind::EphemeralPairingSecret),
            ..Default::default()
        },
    );
    let bad_pairwise_custody = build_envelope_member_declaration_constructor_params(
        EnvelopeMemberDeclarationConstructorParamsOverrides {
            identifier: Some(EnvelopeIdentifier::MlKem1024),
            secret_key_custody_class: Some(SecretCustodyClass::CustodyProtected),
            ..Default::default()
        },
    );

    // Act
    let r_pk = EnvelopeMemberDeclaration::try_new(bad_pk);
    let r_sk = EnvelopeMemberDeclaration::try_new(bad_sk);
    let r_pop = EnvelopeMemberDeclaration::try_new(bad_pop);
    let r_mat = EnvelopeMemberDeclaration::try_new(bad_material);
    let r_cust = EnvelopeMemberDeclaration::try_new(bad_pairwise_custody);

    // Assert
    let expected_key_err = Err(EnvelopeDeclarationError::KeyOrPopFormMismatch {
        identifier: EnvelopeIdentifier::MlweCat5,
    });
    assert_eq!(r_pk, expected_key_err);
    assert_eq!(r_sk, expected_key_err);
    assert_eq!(r_pop, expected_key_err);
    assert_eq!(
        r_mat,
        Err(EnvelopeDeclarationError::SecretKeyCustodyMismatch {
            identifier: EnvelopeIdentifier::MlweCat5,
            expected_material_kind: SecretMaterialKind::RecipientEnvelopeSecret,
            actual_material_kind: SecretMaterialKind::EphemeralPairingSecret,
            expected_custody_class: SecretCustodyClass::CustodyProtected,
            actual_custody_class: SecretCustodyClass::CustodyProtected,
        })
    );
    assert_eq!(
        r_cust,
        Err(EnvelopeDeclarationError::SecretKeyCustodyMismatch {
            identifier: EnvelopeIdentifier::MlKem1024,
            expected_material_kind: SecretMaterialKind::EphemeralPairingSecret,
            actual_material_kind: SecretMaterialKind::EphemeralPairingSecret,
            expected_custody_class: SecretCustodyClass::MemoryOnly,
            actual_custody_class: SecretCustodyClass::CustodyProtected,
        })
    );
} // try_new_refuses_key_pop_and_secret_key_custody_mismatches

/// Covers: IW-05, BRANCH-DECLARATION-HOLDER-SEED-DISALLOWED
/// Contract: EnvelopeMemberDeclaration::try_new refuses SecretMaterialKind::HolderSeed in accepted_seed_material_kinds or pairwise_synced_secret_material_kind to enforce root-device holder_seed confinement.
/// Arrange: one recipient parameter set including HolderSeed in accepted_seed_material_kinds and one pairwise parameter set carrying Some(HolderSeed) in pairwise_synced_secret_material_kind.
/// Act: evaluate EnvelopeMemberDeclaration::try_new on both parameter sets.
/// Assert: both return Err(EnvelopeDeclarationError::HolderSeedDisallowedOnEnvelopeChannel { identifier }).
#[test]
fn try_new_refuses_holder_seed_in_key_generation_seeds_or_pairwise_synced_secrets() {
    // Arrange
    let holder_seed_in_keygen = build_envelope_member_declaration_constructor_params(
        EnvelopeMemberDeclarationConstructorParamsOverrides {
            identifier: Some(EnvelopeIdentifier::MlweCat5),
            accepted_seed_material_kinds: Some(BTreeSet::from([
                SecretMaterialKind::DerivedKeyMaterial,
                SecretMaterialKind::EntropyDraw,
                SecretMaterialKind::HolderSeed,
            ])),
            ..Default::default()
        },
    );
    let holder_seed_in_pairwise_sync = build_envelope_member_declaration_constructor_params(
        EnvelopeMemberDeclarationConstructorParamsOverrides {
            identifier: Some(EnvelopeIdentifier::MlKem1024),
            pairwise_synced_secret_material_kind: Some(Some(SecretMaterialKind::HolderSeed)),
            ..Default::default()
        },
    );

    // Act
    let r_keygen = EnvelopeMemberDeclaration::try_new(holder_seed_in_keygen);
    let r_sync = EnvelopeMemberDeclaration::try_new(holder_seed_in_pairwise_sync);

    // Assert
    assert_eq!(
        r_keygen,
        Err(
            EnvelopeDeclarationError::HolderSeedDisallowedOnEnvelopeChannel {
                identifier: EnvelopeIdentifier::MlweCat5,
            }
        )
    );
    assert_eq!(
        r_sync,
        Err(
            EnvelopeDeclarationError::HolderSeedDisallowedOnEnvelopeChannel {
                identifier: EnvelopeIdentifier::MlKem1024,
            }
        )
    );
} // try_new_refuses_holder_seed_in_key_generation_seeds_or_pairwise_synced_secrets

/// Covers: CR-04, IW-05, BRANCH-DECLARATION-SEED-OR-PAIRWISE-BOUNDS-MISMATCH@v2
/// Contract: EnvelopeMemberDeclaration::try_new enforces [DerivedKeyMaterial, EntropyDraw] seed kinds with [32, 64] byte bounds and role-governed checked AES-256-GCM pairwise plaintext bounds.
/// Arrange: ten single-field override cases built via build_envelope_member_declaration_constructor_params covering accepted_seed_material_kinds, min_seed_bytes, and max_seed_bytes individually on MlweCat5; pairwise_synced_secret_material_kind, min_pairwise_plaintext_secrets_bytes, and max_pairwise_plaintext_secrets_bytes individually on MlweCat5 (RecipientDelivery); and pairwise_synced_secret_material_kind, min_pairwise_plaintext_secrets_bytes, non-overflow max_pairwise_plaintext_secrets_bytes, and usize::MAX-overflow max_pairwise_plaintext_secrets_bytes individually on MlKem1024 (PairwiseDevicePairing).
/// Act: evaluate EnvelopeMemberDeclaration::try_new on each single-field out-of-bounds parameter set.
/// Assert: each seed case returns exact whole-error equality for SeedByteBoundsMismatch and each pairwise case returns exact whole-error equality for PairwiseSecretsBoundsMismatch.
#[test]
fn try_new_refuses_invalid_seed_bounds_and_pairwise_plaintext_secret_bounds() {
    // Arrange
    let cases = [
        (
            "BRANCH-DECLARATION-SEED-OR-PAIRWISE-BOUNDS-MISMATCH: MlweCat5 accepted_seed_material_kinds",
            build_envelope_member_declaration_constructor_params(
                EnvelopeMemberDeclarationConstructorParamsOverrides {
                    identifier: Some(EnvelopeIdentifier::MlweCat5),
                    accepted_seed_material_kinds: Some(BTreeSet::from([
                        SecretMaterialKind::DerivedKeyMaterial,
                    ])),
                    ..Default::default()
                },
            ),
            EnvelopeDeclarationError::SeedByteBoundsMismatch {
                expected_min_bytes: 32,
                expected_max_bytes: 64,
                actual_min_bytes: 32,
                actual_max_bytes: 64,
            },
        ),
        (
            "BRANCH-DECLARATION-SEED-OR-PAIRWISE-BOUNDS-MISMATCH: MlweCat5 min_seed_bytes",
            build_envelope_member_declaration_constructor_params(
                EnvelopeMemberDeclarationConstructorParamsOverrides {
                    identifier: Some(EnvelopeIdentifier::MlweCat5),
                    min_seed_bytes: Some(16),
                    ..Default::default()
                },
            ),
            EnvelopeDeclarationError::SeedByteBoundsMismatch {
                expected_min_bytes: 32,
                expected_max_bytes: 64,
                actual_min_bytes: 16,
                actual_max_bytes: 64,
            },
        ),
        (
            "BRANCH-DECLARATION-SEED-OR-PAIRWISE-BOUNDS-MISMATCH: MlweCat5 max_seed_bytes",
            build_envelope_member_declaration_constructor_params(
                EnvelopeMemberDeclarationConstructorParamsOverrides {
                    identifier: Some(EnvelopeIdentifier::MlweCat5),
                    max_seed_bytes: Some(128),
                    ..Default::default()
                },
            ),
            EnvelopeDeclarationError::SeedByteBoundsMismatch {
                expected_min_bytes: 32,
                expected_max_bytes: 64,
                actual_min_bytes: 32,
                actual_max_bytes: 128,
            },
        ),
        (
            "BRANCH-DECLARATION-SEED-OR-PAIRWISE-BOUNDS-MISMATCH: MlweCat5 pairwise_synced_secret_material_kind",
            build_envelope_member_declaration_constructor_params(
                EnvelopeMemberDeclarationConstructorParamsOverrides {
                    identifier: Some(EnvelopeIdentifier::MlweCat5),
                    pairwise_synced_secret_material_kind: Some(Some(
                        SecretMaterialKind::RecipientEnvelopeSecret,
                    )),
                    ..Default::default()
                },
            ),
            EnvelopeDeclarationError::PairwiseSecretsBoundsMismatch {
                identifier: EnvelopeIdentifier::MlweCat5,
                actual_material_kind: Some(SecretMaterialKind::RecipientEnvelopeSecret),
                actual_min_bytes: 0,
                actual_max_bytes: 0,
            },
        ),
        (
            "BRANCH-DECLARATION-SEED-OR-PAIRWISE-BOUNDS-MISMATCH: MlweCat5 min_pairwise_plaintext_secrets_bytes",
            build_envelope_member_declaration_constructor_params(
                EnvelopeMemberDeclarationConstructorParamsOverrides {
                    identifier: Some(EnvelopeIdentifier::MlweCat5),
                    min_pairwise_plaintext_secrets_bytes: Some(16),
                    ..Default::default()
                },
            ),
            EnvelopeDeclarationError::PairwiseSecretsBoundsMismatch {
                identifier: EnvelopeIdentifier::MlweCat5,
                actual_material_kind: None,
                actual_min_bytes: 16,
                actual_max_bytes: 0,
            },
        ),
        (
            "BRANCH-DECLARATION-SEED-OR-PAIRWISE-BOUNDS-MISMATCH: MlweCat5 max_pairwise_plaintext_secrets_bytes",
            build_envelope_member_declaration_constructor_params(
                EnvelopeMemberDeclarationConstructorParamsOverrides {
                    identifier: Some(EnvelopeIdentifier::MlweCat5),
                    max_pairwise_plaintext_secrets_bytes: Some(262_128),
                    ..Default::default()
                },
            ),
            EnvelopeDeclarationError::PairwiseSecretsBoundsMismatch {
                identifier: EnvelopeIdentifier::MlweCat5,
                actual_material_kind: None,
                actual_min_bytes: 0,
                actual_max_bytes: 262_128,
            },
        ),
        (
            "BRANCH-DECLARATION-SEED-OR-PAIRWISE-BOUNDS-MISMATCH: MlKem1024 pairwise_synced_secret_material_kind",
            build_envelope_member_declaration_constructor_params(
                EnvelopeMemberDeclarationConstructorParamsOverrides {
                    identifier: Some(EnvelopeIdentifier::MlKem1024),
                    pairwise_synced_secret_material_kind: Some(Some(
                        SecretMaterialKind::EphemeralPairingSecret,
                    )),
                    ..Default::default()
                },
            ),
            EnvelopeDeclarationError::PairwiseSecretsBoundsMismatch {
                identifier: EnvelopeIdentifier::MlKem1024,
                actual_material_kind: Some(SecretMaterialKind::EphemeralPairingSecret),
                actual_min_bytes: 16,
                actual_max_bytes: 262_128,
            },
        ),
        (
            "BRANCH-DECLARATION-SEED-OR-PAIRWISE-BOUNDS-MISMATCH: MlKem1024 min_pairwise_plaintext_secrets_bytes",
            build_envelope_member_declaration_constructor_params(
                EnvelopeMemberDeclarationConstructorParamsOverrides {
                    identifier: Some(EnvelopeIdentifier::MlKem1024),
                    min_pairwise_plaintext_secrets_bytes: Some(15),
                    ..Default::default()
                },
            ),
            EnvelopeDeclarationError::PairwiseSecretsBoundsMismatch {
                identifier: EnvelopeIdentifier::MlKem1024,
                actual_material_kind: Some(SecretMaterialKind::RecipientEnvelopeSecret),
                actual_min_bytes: 15,
                actual_max_bytes: 262_128,
            },
        ),
        (
            "BRANCH-DECLARATION-SEED-OR-PAIRWISE-BOUNDS-MISMATCH: MlKem1024 non-overflow max_pairwise_plaintext_secrets_bytes",
            build_envelope_member_declaration_constructor_params(
                EnvelopeMemberDeclarationConstructorParamsOverrides {
                    identifier: Some(EnvelopeIdentifier::MlKem1024),
                    max_pairwise_plaintext_secrets_bytes: Some(262_129),
                    ..Default::default()
                },
            ),
            EnvelopeDeclarationError::PairwiseSecretsBoundsMismatch {
                identifier: EnvelopeIdentifier::MlKem1024,
                actual_material_kind: Some(SecretMaterialKind::RecipientEnvelopeSecret),
                actual_min_bytes: 16,
                actual_max_bytes: 262_129,
            },
        ),
        (
            "BRANCH-DECLARATION-SEED-OR-PAIRWISE-BOUNDS-MISMATCH: MlKem1024 usize::MAX-overflow max_pairwise_plaintext_secrets_bytes",
            build_envelope_member_declaration_constructor_params(
                EnvelopeMemberDeclarationConstructorParamsOverrides {
                    identifier: Some(EnvelopeIdentifier::MlKem1024),
                    max_pairwise_plaintext_secrets_bytes: Some(usize::MAX),
                    ..Default::default()
                },
            ),
            EnvelopeDeclarationError::PairwiseSecretsBoundsMismatch {
                identifier: EnvelopeIdentifier::MlKem1024,
                actual_material_kind: Some(SecretMaterialKind::RecipientEnvelopeSecret),
                actual_min_bytes: 16,
                actual_max_bytes: usize::MAX,
            },
        ),
    ];

    for (case_name, params, expected_error) in cases {
        // Act
        let actual = EnvelopeMemberDeclaration::try_new(params);

        // Assert
        assert_eq!(actual, Err(expected_error), "{case_name}");
    }
} // try_new_refuses_invalid_seed_bounds_and_pairwise_plaintext_secret_bounds
