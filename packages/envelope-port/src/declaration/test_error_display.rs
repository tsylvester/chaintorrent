//! Unit tests for `EnvelopeDeclarationError` secret-free `std::fmt::Display`, `std::error::Error::source`, and `Send + Sync + 'static` thread-safety guarantees.

#![allow(clippy::expect_used)]

use std::error::Error;

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteEnvelopeConstructionIdentifier,
};
use protocol_products::credential_forms::AlgebraicCapabilityChoice;
use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;
use protocol_products::key_commitment::DidKeyAgreementSuiteIdentifier;

use super::{
    EnvelopeChannelRole, EnvelopeCrashRepetitionPolicy, EnvelopeDeclarationDomain,
    EnvelopeDeclarationError, EnvelopeFinalityMode, EnvelopeIdentifier, EnvelopeOperation,
    PairwiseHpkeKemId,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: CR-04, LC-08, IW-05, S32, BRANCH-DECLARATION-ERROR-DISPLAY-AND-SOURCE
/// Contract: every EnvelopeDeclarationError variant formats a secret-free diagnostic rendering closed identifiers through canonical name() spellings (never Debug text) and returns None from std::error::Error::source while satisfying Send + Sync + 'static.
/// Arrange: all 23 EnvelopeDeclarationError variants paired with independent expected canonical substring tokens.
/// Act: format each variant via std::fmt::Display, inspect std::error::Error::source, and verify Send + Sync + 'static.
/// Assert: every formatted message contains its expected canonical name() / numeric tokens, omits PascalCase Debug enum identifiers, and returns None from source().
#[test]
fn declaration_error_formats_secret_free_diagnostics_via_canonical_names_and_has_no_source() {
    // Arrange
    assert_send_sync_static::<EnvelopeDeclarationError>();
    let cases: [(EnvelopeDeclarationError, &[&str]); 23] = [
        (
            EnvelopeDeclarationError::UnknownIdentifierName {
                domain: EnvelopeDeclarationDomain::MemberIdentifier,
                unrecognized_name: "mlwe_unknown".to_owned(),
            },
            &["member_identifier", "mlwe_unknown"],
        ),
        (
            EnvelopeDeclarationError::UnknownWireCode {
                domain: EnvelopeDeclarationDomain::InputSlot,
                wire_code: 0,
            },
            &["input_slot", "0"],
        ),
        (
            EnvelopeDeclarationError::UnknownHpkeKemId {
                iana_kem_id: 0x0020,
            },
            &["0x0020"],
        ),
        (
            EnvelopeDeclarationError::AlgebraMismatch {
                identifier: EnvelopeIdentifier::MlweCat5,
                expected_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
                actual_algebra: EnvelopeAlgebraIdentifier::ElGamalBn254,
            },
            &["mlwe_cat5", "module_lwe_cat5", "elgamal_bn254"],
        ),
        (
            EnvelopeDeclarationError::ChannelRoleMismatch {
                identifier: EnvelopeIdentifier::MlKem1024,
                expected_role: EnvelopeChannelRole::PairwiseDevicePairing,
                actual_role: EnvelopeChannelRole::RecipientDelivery,
            },
            &[
                "ml_kem_1024",
                "pairwise_device_pairing",
                "recipient_delivery",
            ],
        ),
        (
            EnvelopeDeclarationError::CapabilityChoiceMismatch {
                identifier: EnvelopeIdentifier::MlKem1024,
                expected_choice: None,
                actual_choice: Some(AlgebraicCapabilityChoice::ModuleLweCat5),
            },
            &["ml_kem_1024", "none", "module_lwe_cat5"],
        ),
        (
            EnvelopeDeclarationError::SuiteConstructionMismatch {
                identifier: EnvelopeIdentifier::MlweCat3,
                expected_construction: Some(SuiteEnvelopeConstructionIdentifier::MlweEnvelope),
                actual_construction: None,
            },
            &["mlwe_cat3", "mlwe_envelope", "none"],
        ),
        (
            EnvelopeDeclarationError::CompatibilityStatementFormMismatch {
                identifier: EnvelopeIdentifier::DualMlweElgamalBls12_381,
                expected_form: Some(CompatibilityStatementFormDescriptor::HybridDualCombiner),
                actual_form: None,
            },
            &[
                "dual_mlwe_elgamal_bls12_381",
                "compatibility_statement_hybrid_dual_combiner",
                "none",
            ],
        ),
        (
            EnvelopeDeclarationError::HpkeKemIdMismatch {
                identifier: EnvelopeIdentifier::MlweCat5,
                expected_kem_id: None,
                actual_kem_id: Some(PairwiseHpkeKemId::PureMlKem1024),
            },
            &["mlwe_cat5", "none", "ml_kem_1024"],
        ),
        (
            EnvelopeDeclarationError::DidKeyAgreementSuiteMismatch {
                identifier: EnvelopeIdentifier::ElgamalBls12_381Arkworks,
                expected_suite: None,
                actual_suite: Some(DidKeyAgreementSuiteIdentifier::MultikeyMlKem1024),
            },
            &["elgamal_bls12_381_arkworks", "none", "multikey_mlkem_1024"],
        ),
        (
            EnvelopeDeclarationError::KeyOrPopFormMismatch {
                identifier: EnvelopeIdentifier::MlweCat5,
            },
            &["mlwe_cat5"],
        ),
        (
            EnvelopeDeclarationError::SecretKeyCustodyMismatch {
                identifier: EnvelopeIdentifier::MlKem1024,
                expected_material_kind: SecretMaterialKind::EphemeralPairingSecret,
                actual_material_kind: SecretMaterialKind::RecipientEnvelopeSecret,
                expected_custody_class: SecretCustodyClass::MemoryOnly,
                actual_custody_class: SecretCustodyClass::CustodyProtected,
            },
            &[
                "ml_kem_1024",
                "ephemeral_pairing_secret",
                "recipient_envelope_secret",
                "memory_only",
                "custody_protected",
            ],
        ),
        (
            EnvelopeDeclarationError::HolderSeedDisallowedOnEnvelopeChannel {
                identifier: EnvelopeIdentifier::MlKem1024,
            },
            &["ml_kem_1024", "holder_seed"],
        ),
        (
            EnvelopeDeclarationError::SeedByteBoundsMismatch {
                expected_min_bytes: 32,
                expected_max_bytes: 64,
                actual_min_bytes: 16,
                actual_max_bytes: 128,
            },
            &["32", "64", "16", "128"],
        ),
        (
            EnvelopeDeclarationError::PairwiseSecretsBoundsMismatch {
                identifier: EnvelopeIdentifier::MlKem1024,
                actual_material_kind: Some(SecretMaterialKind::EphemeralPairingSecret),
                actual_min_bytes: 8,
                actual_max_bytes: 99,
            },
            &["ml_kem_1024", "ephemeral_pairing_secret", "8", "99"],
        ),
        (
            EnvelopeDeclarationError::AcceptedFormsMismatch {
                identifier: EnvelopeIdentifier::ElgamalBn254Halo2curves,
            },
            &["elgamal_bn254_halo2curves"],
        ),
        (
            EnvelopeDeclarationError::AdmittedChainFormsMismatch {
                identifier: EnvelopeIdentifier::ElgamalBn254Arkworks,
            },
            &["elgamal_bn254_arkworks"],
        ),
        (
            EnvelopeDeclarationError::AdmittedSuiteKdfMismatch {
                identifier: EnvelopeIdentifier::MlweCat3,
            },
            &["mlwe_cat3"],
        ),
        (
            EnvelopeDeclarationError::AdmittedHashToScalarMismatch {
                identifier: EnvelopeIdentifier::ElgamalBls12_381Halo2curves,
            },
            &["elgamal_bls12_381_halo2curves"],
        ),
        (
            EnvelopeDeclarationError::OperationSlotOrRelationMismatch {
                identifier: EnvelopeIdentifier::MlweCat5,
                operation: EnvelopeOperation::VerifyPop,
            },
            &["mlwe_cat5", "verify_pop"],
        ),
        (
            EnvelopeDeclarationError::IrreversibleEffectDisallowedForEnvelopeFamily {
                identifier: EnvelopeIdentifier::MlweCat5,
                finality_mode: EnvelopeFinalityMode::Terminal,
            },
            &["mlwe_cat5", "terminal"],
        ),
        (
            EnvelopeDeclarationError::CrashRepetitionPolicyMismatch {
                identifier: EnvelopeIdentifier::MlweCat5,
                expected_policy: EnvelopeCrashRepetitionPolicy::SingleUseWrapCoinsGuarded,
                actual_policy: EnvelopeCrashRepetitionPolicy::DeterministicReplaySafe,
            },
            &[
                "mlwe_cat5",
                "single_use_wrap_coins_guarded",
                "deterministic_replay_safe",
            ],
        ),
        (
            EnvelopeDeclarationError::PostAdmissionRefusalMustBeDeclared {
                identifier: EnvelopeIdentifier::MlweCat5,
            },
            &["mlwe_cat5"],
        ),
    ];

    for (err, expected_tokens) in cases {
        // Act
        let rendered = err.to_string();
        let err_source = err.source();

        // Assert
        assert!(err_source.is_none(), "expected no source for {rendered}");
        assert!(
            !rendered.contains("MlweCat5") && !rendered.contains("MlKem1024"),
            "Display must not emit Debug PascalCase variant text: {rendered}"
        );
        for &token in expected_tokens {
            assert!(
                rendered.contains(token),
                "expected token `{token}` in Display message `{rendered}`"
            );
        }
    }
} // declaration_error_formats_secret_free_diagnostics_via_canonical_names_and_has_no_source
