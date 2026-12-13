//! Unit tests for [`EnvelopeFormsDomain`] and [`EnvelopeAlgebraIdentifier`] spellings, wire codes, boundary admissions, custody classifications, code points, and `CredentialForm` compatibility (`CR-04`, `IW-05`, `LC-08`, `S32`, `XA-01`).

#![allow(clippy::expect_used, clippy::panic)]

use std::collections::HashSet;

use boundary_wrappers::secret_wrapper::SecretMaterialKind;

use crate::credential_forms::{AlgebraicCapabilityChoice, CredentialForm};
use crate::key_commitment::DidKeyAgreementSuiteIdentifier;

use super::{
    EnvelopeAlgebraIdentifier, EnvelopeFormsDomain, EnvelopeFormsError, HPKE_KEM_ID_ML_KEM_1024,
    HPKE_KEM_ID_MLKEM1024_P384,
};

/// Covers: CR-04, IW-05, LC-08, S32, XA-01, BRANCH-DOMAIN-IDENTIFIER-SPELLING, BRANCH-DOMAIN-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-DOMAIN-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-DOMAIN-IDENTIFIER-WIRE-CODE, BRANCH-DOMAIN-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-DOMAIN-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: EnvelopeFormsDomain and EnvelopeAlgebraIdentifier expose complete ALL arrays with distinct lowercase snake-case spellings and distinct nonzero u8 wire codes, round-trip through try_from_name/TryFrom<&str> and try_from_wire_code/TryFrom<u8>, and fail closed on unknown spellings and wire codes (including 0 and out-of-range codes).
/// Arrange: EnvelopeFormsDomain::ALL (7 variants), EnvelopeAlgebraIdentifier::ALL (6 variants), unknown names ("", "unknown_domain", "DOMAIN", "MODULE_LWE", "rsa_oaep"), and unknown wire codes (0, 7, 8, 255).
/// Act: query name() and wire_code() on every variant, invoke try_from_name/TryFrom<&str> and try_from_wire_code/TryFrom<u8> on every valid spelling/code and every invalid spelling/code.
/// Assert: all 7 domain spellings/codes (1..=7) and all 6 algebra spellings/codes (1..=6) are mutually distinct and round-trip identically, and unknown spellings/codes return exact UnknownIdentifierName and UnknownWireCode errors.
#[test]
fn domain_and_algebra_identifiers_round_trip_spellings_and_wire_codes_and_refuse_unknowns() {
    // Arrange
    let domains = EnvelopeFormsDomain::ALL;
    let algebras = EnvelopeAlgebraIdentifier::ALL;

    // Act
    let domain_names: HashSet<&'static str> =
        domains.into_iter().map(EnvelopeFormsDomain::name).collect();
    let domain_codes: HashSet<u8> = domains
        .into_iter()
        .map(EnvelopeFormsDomain::wire_code)
        .collect();
    let algebra_names: HashSet<&'static str> = algebras
        .into_iter()
        .map(EnvelopeAlgebraIdentifier::name)
        .collect();
    let algebra_codes: HashSet<u8> = algebras
        .into_iter()
        .map(EnvelopeAlgebraIdentifier::wire_code)
        .collect();

    let bad_domain_name = EnvelopeFormsDomain::try_from_name("unknown_domain");
    let bad_domain_try_str = EnvelopeFormsDomain::try_from("DOMAIN");
    let bad_domain_zero = EnvelopeFormsDomain::try_from_wire_code(0);
    let bad_domain_oob = EnvelopeFormsDomain::try_from(8_u8);

    let bad_alg_empty = EnvelopeAlgebraIdentifier::try_from_name("");
    let bad_alg_name = EnvelopeAlgebraIdentifier::try_from_name("rsa_oaep");
    let bad_alg_upper = EnvelopeAlgebraIdentifier::try_from("MODULE_LWE");
    let bad_alg_zero = EnvelopeAlgebraIdentifier::try_from_wire_code(0);
    let bad_alg_oob = EnvelopeAlgebraIdentifier::try_from(7_u8);
    let bad_alg_max = EnvelopeAlgebraIdentifier::try_from_wire_code(255);

    // Assert
    assert_eq!(domains.len(), 7);
    assert_eq!(domain_names.len(), 7);
    assert_eq!(domain_codes.len(), 7);
    assert!(!domain_codes.contains(&0));
    for variant in domains {
        assert_eq!(
            EnvelopeFormsDomain::try_from_name(variant.name()),
            Ok(variant)
        );
        assert_eq!(EnvelopeFormsDomain::try_from(variant.name()), Ok(variant));
        assert_eq!(
            EnvelopeFormsDomain::try_from_wire_code(variant.wire_code()),
            Ok(variant)
        );
        assert_eq!(
            EnvelopeFormsDomain::try_from(variant.wire_code()),
            Ok(variant)
        );
    }

    assert_eq!(algebras.len(), 6);
    assert_eq!(algebra_names.len(), 6);
    assert_eq!(algebra_codes.len(), 6);
    assert!(!algebra_codes.contains(&0));
    assert_eq!(EnvelopeAlgebraIdentifier::ModuleLwe.name(), "module_lwe");
    assert_eq!(
        EnvelopeAlgebraIdentifier::ElGamalBls12_381.name(),
        "elgamal_bls12_381"
    );
    assert_eq!(
        EnvelopeAlgebraIdentifier::ElGamalBn254.name(),
        "elgamal_bn254"
    );
    assert_eq!(
        EnvelopeAlgebraIdentifier::DualModuleLweBls12_381.name(),
        "dual_module_lwe_bls12_381"
    );
    assert_eq!(
        EnvelopeAlgebraIdentifier::MlKem1024Pairwise.name(),
        "ml_kem_1024_pairwise"
    );
    assert_eq!(
        EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise.name(),
        "ml_kem_1024_p384_pairwise"
    );
    for (idx, variant) in algebras.into_iter().enumerate() {
        let expected_code = u8::try_from(idx + 1).expect("1..=6 fits in u8");
        assert_eq!(variant.wire_code(), expected_code);
        assert_eq!(
            EnvelopeAlgebraIdentifier::try_from_name(variant.name()),
            Ok(variant)
        );
        assert_eq!(
            EnvelopeAlgebraIdentifier::try_from(variant.name()),
            Ok(variant)
        );
        assert_eq!(
            EnvelopeAlgebraIdentifier::try_from_wire_code(variant.wire_code()),
            Ok(variant)
        );
        assert_eq!(
            EnvelopeAlgebraIdentifier::try_from(variant.wire_code()),
            Ok(variant)
        );
    }

    assert_eq!(
        bad_domain_name,
        Err(EnvelopeFormsError::UnknownIdentifierName {
            domain: EnvelopeFormsDomain::Domain,
            unrecognized_name: "unknown_domain".to_owned(),
        })
    );
    assert_eq!(
        bad_domain_try_str,
        Err(EnvelopeFormsError::UnknownIdentifierName {
            domain: EnvelopeFormsDomain::Domain,
            unrecognized_name: "DOMAIN".to_owned(),
        })
    );
    assert_eq!(
        bad_domain_zero,
        Err(EnvelopeFormsError::UnknownWireCode {
            domain: EnvelopeFormsDomain::Domain,
            wire_code: 0,
        })
    );
    assert_eq!(
        bad_domain_oob,
        Err(EnvelopeFormsError::UnknownWireCode {
            domain: EnvelopeFormsDomain::Domain,
            wire_code: 8,
        })
    );
    assert_eq!(
        bad_alg_empty,
        Err(EnvelopeFormsError::UnknownIdentifierName {
            domain: EnvelopeFormsDomain::EnvelopeAlgebra,
            unrecognized_name: String::new(),
        })
    );
    assert_eq!(
        bad_alg_name,
        Err(EnvelopeFormsError::UnknownIdentifierName {
            domain: EnvelopeFormsDomain::EnvelopeAlgebra,
            unrecognized_name: "rsa_oaep".to_owned(),
        })
    );
    assert_eq!(
        bad_alg_upper,
        Err(EnvelopeFormsError::UnknownIdentifierName {
            domain: EnvelopeFormsDomain::EnvelopeAlgebra,
            unrecognized_name: "MODULE_LWE".to_owned(),
        })
    );
    assert_eq!(
        bad_alg_zero,
        Err(EnvelopeFormsError::UnknownWireCode {
            domain: EnvelopeFormsDomain::EnvelopeAlgebra,
            wire_code: 0,
        })
    );
    assert_eq!(
        bad_alg_oob,
        Err(EnvelopeFormsError::UnknownWireCode {
            domain: EnvelopeFormsDomain::EnvelopeAlgebra,
            wire_code: 7,
        })
    );
    assert_eq!(
        bad_alg_max,
        Err(EnvelopeFormsError::UnknownWireCode {
            domain: EnvelopeFormsDomain::EnvelopeAlgebra,
            wire_code: 255,
        })
    );
} // domain_and_algebra_identifiers_round_trip_spellings_and_wire_codes_and_refuse_unknowns

/// Covers: CR-04, IW-05, LC-08, S32, BRANCH-ALGEBRA-FAMILY-AND-CUSTODY-PROJECTIONS, BRANCH-ALGEBRA-CREDENTIAL-FORM-COMPATIBLE, BRANCH-ALGEBRA-CREDENTIAL-FORM-INCOMPATIBLE
/// Contract: EnvelopeAlgebraIdentifier projects exact lattice/pairing membership, recipient vs Q17g pairwise role, SecretMaterialKind, AlgebraicCapabilityChoice, DidKeyAgreementSuiteIdentifier, and HPKE KEM code points across all 6 variants, maps CredentialForm to its recipient algebra via for_credential_form, and admits only compatible (algebra, credential_form) pairs.
/// Arrange: all 6 EnvelopeAlgebraIdentifier variants and all 6 CredentialForm variants.
/// Act: evaluate uses_lattice_algebra, uses_pairing_algebra, is_recipient_delivery_algebra, is_pairwise_device_pairing_algebra, secret_key_material_kind, capability_choice, did_key_agreement_suite, hpke_kem_id, admits_credential_form across all 36 (algebra, credential_form) pairs, and for_credential_form across all 6 CredentialForm variants.
/// Assert: projections match exact declared values for all 6 algebras, for_credential_form selects the owning recipient algebra for all 6 CredentialForm variants, and admits_credential_form returns true on the 6 compatible recipient pairs and false on all 30 cross-algebra and pairwise combinations.
#[test]
fn algebra_projections_and_credential_form_compatibility_matrix_match_specification() {
    // Arrange
    let algebras = EnvelopeAlgebraIdentifier::ALL;
    let credential_forms = CredentialForm::ALL;

    // Act
    let mut compatible_count = 0_usize;
    let mut incompatible_count = 0_usize;
    for algebra in algebras {
        for cf in credential_forms {
            if algebra.admits_credential_form(cf) {
                compatible_count += 1;
            } else {
                incompatible_count += 1;
            }
        }
    }

    // Assert
    assert!(EnvelopeAlgebraIdentifier::ModuleLwe.uses_lattice_algebra());
    assert!(!EnvelopeAlgebraIdentifier::ModuleLwe.uses_pairing_algebra());
    assert!(EnvelopeAlgebraIdentifier::ElGamalBls12_381.uses_pairing_algebra());
    assert!(!EnvelopeAlgebraIdentifier::ElGamalBls12_381.uses_lattice_algebra());
    assert!(EnvelopeAlgebraIdentifier::ElGamalBn254.uses_pairing_algebra());
    assert!(!EnvelopeAlgebraIdentifier::ElGamalBn254.uses_lattice_algebra());
    assert!(EnvelopeAlgebraIdentifier::DualModuleLweBls12_381.uses_lattice_algebra());
    assert!(EnvelopeAlgebraIdentifier::DualModuleLweBls12_381.uses_pairing_algebra());
    assert!(EnvelopeAlgebraIdentifier::MlKem1024Pairwise.uses_lattice_algebra());
    assert!(!EnvelopeAlgebraIdentifier::MlKem1024Pairwise.uses_pairing_algebra());
    assert!(EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise.uses_lattice_algebra());
    assert!(!EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise.uses_pairing_algebra());

    for alg in [
        EnvelopeAlgebraIdentifier::ModuleLwe,
        EnvelopeAlgebraIdentifier::ElGamalBls12_381,
        EnvelopeAlgebraIdentifier::ElGamalBn254,
        EnvelopeAlgebraIdentifier::DualModuleLweBls12_381,
    ] {
        assert!(alg.is_recipient_delivery_algebra());
        assert!(!alg.is_pairwise_device_pairing_algebra());
        assert_eq!(
            alg.secret_key_material_kind(),
            SecretMaterialKind::RecipientEnvelopeSecret
        );
        assert_eq!(alg.hpke_kem_id(), None);
    }

    for alg in [
        EnvelopeAlgebraIdentifier::MlKem1024Pairwise,
        EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise,
    ] {
        assert!(!alg.is_recipient_delivery_algebra());
        assert!(alg.is_pairwise_device_pairing_algebra());
        assert_eq!(
            alg.secret_key_material_kind(),
            SecretMaterialKind::EphemeralPairingSecret
        );
        assert_eq!(alg.capability_choice(), None);
        assert_eq!(
            alg.did_key_agreement_suite(),
            Some(DidKeyAgreementSuiteIdentifier::MultikeyMlKem1024)
        );
    }

    assert_eq!(
        EnvelopeAlgebraIdentifier::ModuleLwe.capability_choice(),
        Some(AlgebraicCapabilityChoice::ModuleLweCat5)
    );
    assert_eq!(
        EnvelopeAlgebraIdentifier::ElGamalBls12_381.capability_choice(),
        Some(AlgebraicCapabilityChoice::Bls12_381)
    );
    assert_eq!(
        EnvelopeAlgebraIdentifier::ElGamalBn254.capability_choice(),
        Some(AlgebraicCapabilityChoice::Bn254)
    );
    assert_eq!(
        EnvelopeAlgebraIdentifier::DualModuleLweBls12_381.capability_choice(),
        Some(AlgebraicCapabilityChoice::DualModuleLweBls12_381)
    );

    assert_eq!(
        EnvelopeAlgebraIdentifier::ModuleLwe.did_key_agreement_suite(),
        Some(DidKeyAgreementSuiteIdentifier::ChainTorrentModuleLweEnvelopeKey2026)
    );
    assert_eq!(
        EnvelopeAlgebraIdentifier::DualModuleLweBls12_381.did_key_agreement_suite(),
        Some(DidKeyAgreementSuiteIdentifier::ChainTorrentModuleLweEnvelopeKey2026)
    );
    assert_eq!(
        EnvelopeAlgebraIdentifier::ElGamalBls12_381.did_key_agreement_suite(),
        None
    );
    assert_eq!(
        EnvelopeAlgebraIdentifier::ElGamalBn254.did_key_agreement_suite(),
        None
    );

    assert_eq!(
        EnvelopeAlgebraIdentifier::MlKem1024Pairwise.hpke_kem_id(),
        Some(HPKE_KEM_ID_ML_KEM_1024)
    );
    assert_eq!(
        EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise.hpke_kem_id(),
        Some(HPKE_KEM_ID_MLKEM1024_P384)
    );

    assert_eq!(compatible_count, 6);
    assert_eq!(incompatible_count, 30);
    for cf in credential_forms {
        let mapped = EnvelopeAlgebraIdentifier::for_credential_form(cf);
        assert!(mapped.is_recipient_delivery_algebra());
        assert!(mapped.admits_credential_form(cf));
    }
    assert_eq!(
        EnvelopeAlgebraIdentifier::for_credential_form(CredentialForm::C12MpAsset),
        EnvelopeAlgebraIdentifier::ModuleLwe
    );
    assert_eq!(
        EnvelopeAlgebraIdentifier::for_credential_form(CredentialForm::BonehBoyenBls12_381Asset),
        EnvelopeAlgebraIdentifier::ElGamalBls12_381
    );
    assert_eq!(
        EnvelopeAlgebraIdentifier::for_credential_form(
            CredentialForm::BonehBoyenBls12_381Entitlement
        ),
        EnvelopeAlgebraIdentifier::ElGamalBls12_381
    );
    assert_eq!(
        EnvelopeAlgebraIdentifier::for_credential_form(CredentialForm::BonehBoyenBn254Asset),
        EnvelopeAlgebraIdentifier::ElGamalBn254
    );
    assert_eq!(
        EnvelopeAlgebraIdentifier::for_credential_form(CredentialForm::BonehBoyenBn254Entitlement),
        EnvelopeAlgebraIdentifier::ElGamalBn254
    );
    assert_eq!(
        EnvelopeAlgebraIdentifier::for_credential_form(CredentialForm::AlternativeDDualEntitlement),
        EnvelopeAlgebraIdentifier::DualModuleLweBls12_381
    );
} // algebra_projections_and_credential_form_compatibility_matrix_match_specification
