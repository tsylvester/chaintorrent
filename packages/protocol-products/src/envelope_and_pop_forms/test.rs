//! Unit tests for [`EnvelopeFormsDomain`], [`EnvelopeFormsEncodingVersion`], and [`EnvelopeAlgebraIdentifier`] spellings, wire codes, boundary admissions, custody classifications, code points, and `CredentialForm` compatibility (`CR-04@v2`, `IW-05@v2`, `LC-08@v2`, `S32@v2`, `XA-01@v2`).

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretMaterialKind;

use crate::credential_forms::{AlgebraicCapabilityChoice, CredentialForm};
use crate::key_commitment::DidKeyAgreementSuiteIdentifier;

use super::{
    EnvelopeAlgebraIdentifier, EnvelopeFormsConformanceCheck, EnvelopeFormsDomain,
    EnvelopeFormsEncodingVersion, EnvelopeFormsError, EnvelopeProductFormDescriptor,
    EnvelopePublicKeyFormDescriptor, EnvelopeSecretKeyFormDescriptor, HPKE_KEM_ID_ML_KEM_1024,
    HPKE_KEM_ID_MLKEM1024_P384, PopStatementFormDescriptor, WrapCoinsFormDescriptor,
};

/// Covers: CR-04@v2, IW-05@v2, LC-08@v2, S32@v2, XA-01@v2, BRANCH-DOMAIN-IDENTIFIER-SPELLING@v2, BRANCH-DOMAIN-IDENTIFIER-ADMIT-KNOWN-NAME@v2, BRANCH-DOMAIN-IDENTIFIER-REFUSE-UNKNOWN-NAME@v2, BRANCH-DOMAIN-IDENTIFIER-WIRE-CODE@v2, BRANCH-DOMAIN-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE@v2, BRANCH-DOMAIN-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE@v2
/// Contract: EnvelopeFormsDomain (8 variants), EnvelopeFormsEncodingVersion (1 variant V1), and EnvelopeAlgebraIdentifier (7 variants including ModuleLweCat5 and ModuleLweCat3) expose complete ALL arrays with distinct lowercase snake-case spellings and distinct nonzero u8 wire codes, round-trip through try_from_name/TryFrom<&str> and try_from_wire_code/TryFrom<u8>, and fail closed on unknown spellings (including categoryless "module_lwe") and wire codes (including 0 and out-of-range codes).
/// Arrange: EnvelopeFormsDomain::ALL (8 variants), EnvelopeFormsEncodingVersion::ALL (1 variant), EnvelopeAlgebraIdentifier::ALL (7 variants), unknown names ("", "unknown_domain", "DOMAIN", "v2", "module_lwe", "MODULE_LWE_CAT5", "rsa_oaep"), and unknown wire codes (0, 2, 8, 9, 255).
/// Act: query name() and wire_code() on every variant, invoke try_from_name/TryFrom<&str> and try_from_wire_code/TryFrom<u8> on every valid spelling/code and every invalid spelling/code.
/// Assert: all 8 domain spellings/codes (1..=8), V1 spelling/code ("v1" / 1), and all 7 algebra spellings/codes (1..=7) are mutually distinct and round-trip identically, and unknown spellings/codes return exact UnknownIdentifierName and UnknownWireCode errors.
#[test]
fn domain_version_and_algebra_identifiers_round_trip_spellings_and_wire_codes_and_refuse_unknowns()
{
    // Arrange
    let domains = EnvelopeFormsDomain::ALL;
    let versions = EnvelopeFormsEncodingVersion::ALL;
    let algebras = EnvelopeAlgebraIdentifier::ALL;

    // Act
    let domain_names: BTreeSet<&'static str> =
        domains.into_iter().map(EnvelopeFormsDomain::name).collect();
    let domain_codes: BTreeSet<u8> = domains
        .into_iter()
        .map(EnvelopeFormsDomain::wire_code)
        .collect();
    let algebra_names: BTreeSet<&'static str> = algebras
        .into_iter()
        .map(EnvelopeAlgebraIdentifier::name)
        .collect();
    let algebra_codes: BTreeSet<u8> = algebras
        .into_iter()
        .map(EnvelopeAlgebraIdentifier::wire_code)
        .collect();

    let bad_domain_name = EnvelopeFormsDomain::try_from_name("unknown_domain");
    let bad_domain_try_str = EnvelopeFormsDomain::try_from("DOMAIN");
    let bad_domain_zero = EnvelopeFormsDomain::try_from_wire_code(0);
    let bad_domain_oob = EnvelopeFormsDomain::try_from(9_u8);

    let bad_ver_name = EnvelopeFormsEncodingVersion::try_from_name("v2");
    let bad_ver_upper = EnvelopeFormsEncodingVersion::try_from("V1");
    let bad_ver_zero = EnvelopeFormsEncodingVersion::try_from_wire_code(0);
    let bad_ver_oob = EnvelopeFormsEncodingVersion::try_from(2_u8);

    let bad_alg_empty = EnvelopeAlgebraIdentifier::try_from_name("");
    let bad_alg_categoryless = EnvelopeAlgebraIdentifier::try_from_name("module_lwe");
    let bad_alg_name = EnvelopeAlgebraIdentifier::try_from_name("rsa_oaep");
    let bad_alg_upper = EnvelopeAlgebraIdentifier::try_from("MODULE_LWE_CAT5");
    let bad_alg_zero = EnvelopeAlgebraIdentifier::try_from_wire_code(0);
    let bad_alg_oob = EnvelopeAlgebraIdentifier::try_from(8_u8);
    let bad_alg_max = EnvelopeAlgebraIdentifier::try_from_wire_code(255);

    // Assert
    assert_eq!(domains.len(), 8);
    assert_eq!(domain_names.len(), 8);
    assert_eq!(domain_codes.len(), 8);
    assert!(!domain_codes.contains(&0));
    assert_eq!(
        EnvelopeFormsDomain::EncodingVersion.name(),
        "encoding_version"
    );
    assert_eq!(EnvelopeFormsDomain::EncodingVersion.wire_code(), 2);
    for (idx, variant) in domains.into_iter().enumerate() {
        let expected_code = u8::try_from(idx + 1).expect("1..=8 fits in u8");
        assert_eq!(variant.wire_code(), expected_code);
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

    assert_eq!(versions, [EnvelopeFormsEncodingVersion::V1]);
    assert_eq!(EnvelopeFormsEncodingVersion::V1.name(), "v1");
    assert_eq!(EnvelopeFormsEncodingVersion::V1.wire_code(), 1);
    assert_eq!(
        EnvelopeFormsEncodingVersion::try_from_name("v1"),
        Ok(EnvelopeFormsEncodingVersion::V1)
    );
    assert_eq!(
        EnvelopeFormsEncodingVersion::try_from("v1"),
        Ok(EnvelopeFormsEncodingVersion::V1)
    );
    assert_eq!(
        EnvelopeFormsEncodingVersion::try_from_wire_code(1),
        Ok(EnvelopeFormsEncodingVersion::V1)
    );
    assert_eq!(
        EnvelopeFormsEncodingVersion::try_from(1_u8),
        Ok(EnvelopeFormsEncodingVersion::V1)
    );

    assert_eq!(algebras.len(), 7);
    assert_eq!(algebra_names.len(), 7);
    assert_eq!(algebra_codes.len(), 7);
    assert!(!algebra_codes.contains(&0));
    assert_eq!(
        EnvelopeAlgebraIdentifier::ModuleLweCat5.name(),
        "module_lwe_cat5"
    );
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
    assert_eq!(
        EnvelopeAlgebraIdentifier::ModuleLweCat3.name(),
        "module_lwe_cat3"
    );
    for (idx, variant) in algebras.into_iter().enumerate() {
        let expected_code = u8::try_from(idx + 1).expect("1..=7 fits in u8");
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
            wire_code: 9,
        })
    );
    assert_eq!(
        bad_ver_name,
        Err(EnvelopeFormsError::UnknownIdentifierName {
            domain: EnvelopeFormsDomain::EncodingVersion,
            unrecognized_name: "v2".to_owned(),
        })
    );
    assert_eq!(
        bad_ver_upper,
        Err(EnvelopeFormsError::UnknownIdentifierName {
            domain: EnvelopeFormsDomain::EncodingVersion,
            unrecognized_name: "V1".to_owned(),
        })
    );
    assert_eq!(
        bad_ver_zero,
        Err(EnvelopeFormsError::UnknownWireCode {
            domain: EnvelopeFormsDomain::EncodingVersion,
            wire_code: 0,
        })
    );
    assert_eq!(
        bad_ver_oob,
        Err(EnvelopeFormsError::UnknownWireCode {
            domain: EnvelopeFormsDomain::EncodingVersion,
            wire_code: 2,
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
        bad_alg_categoryless,
        Err(EnvelopeFormsError::UnknownIdentifierName {
            domain: EnvelopeFormsDomain::EnvelopeAlgebra,
            unrecognized_name: "module_lwe".to_owned(),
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
            unrecognized_name: "MODULE_LWE_CAT5".to_owned(),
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
            wire_code: 8,
        })
    );
    assert_eq!(
        bad_alg_max,
        Err(EnvelopeFormsError::UnknownWireCode {
            domain: EnvelopeFormsDomain::EnvelopeAlgebra,
            wire_code: 255,
        })
    );
} // domain_version_and_algebra_identifiers_round_trip_spellings_and_wire_codes_and_refuse_unknowns

/// Covers: CR-04@v2, IW-05@v2, LC-08@v2, S32@v2, BRANCH-ALGEBRA-FAMILY-AND-CUSTODY-PROJECTIONS@v2, BRANCH-ALGEBRA-CREDENTIAL-FORM-COMPATIBLE@v2, BRANCH-ALGEBRA-CREDENTIAL-FORM-INCOMPATIBLE@v2
/// Contract: EnvelopeAlgebraIdentifier projects exact lattice/pairing membership, recipient vs Q17g pairwise role, SecretMaterialKind, AlgebraicCapabilityChoice, DidKeyAgreementSuiteIdentifier, and HPKE KEM code points across all 7 variants, maps CredentialForm to its recipient algebra via for_credential_form, and admits only compatible (algebra, credential_form) pairs while refusing cross-category lattice pairs.
/// Arrange: all 7 EnvelopeAlgebraIdentifier variants and all 7 CredentialForm variants.
/// Act: evaluate uses_lattice_algebra, uses_pairing_algebra, is_recipient_delivery_algebra, is_pairwise_device_pairing_algebra, secret_key_material_kind, capability_choice, did_key_agreement_suite, hpke_kem_id, admits_credential_form across all 49 (algebra, credential_form) pairs, and for_credential_form across all 7 CredentialForm variants.
/// Assert: projections match exact declared values for all 7 algebras, for_credential_form selects the owning recipient algebra for all 7 CredentialForm variants, and admits_credential_form returns true on the 7 compatible recipient pairs and false on all 42 cross-category, cross-algebra, and pairwise combinations.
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
    assert!(EnvelopeAlgebraIdentifier::ModuleLweCat5.uses_lattice_algebra());
    assert!(!EnvelopeAlgebraIdentifier::ModuleLweCat5.uses_pairing_algebra());
    assert!(EnvelopeAlgebraIdentifier::ModuleLweCat3.uses_lattice_algebra());
    assert!(!EnvelopeAlgebraIdentifier::ModuleLweCat3.uses_pairing_algebra());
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
        EnvelopeAlgebraIdentifier::ModuleLweCat5,
        EnvelopeAlgebraIdentifier::ModuleLweCat3,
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
        EnvelopeAlgebraIdentifier::ModuleLweCat5.capability_choice(),
        Some(AlgebraicCapabilityChoice::ModuleLweCat5)
    );
    assert_eq!(
        EnvelopeAlgebraIdentifier::ModuleLweCat3.capability_choice(),
        Some(AlgebraicCapabilityChoice::ModuleLweCat3)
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
        EnvelopeAlgebraIdentifier::ModuleLweCat5.did_key_agreement_suite(),
        Some(DidKeyAgreementSuiteIdentifier::ChainTorrentModuleLweEnvelopeKey2026)
    );
    assert_eq!(
        EnvelopeAlgebraIdentifier::ModuleLweCat3.did_key_agreement_suite(),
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

    assert_eq!(compatible_count, 7);
    assert_eq!(incompatible_count, 42);
    assert!(
        !EnvelopeAlgebraIdentifier::ModuleLweCat5
            .admits_credential_form(CredentialForm::C12MpCat3Asset)
    );
    assert!(
        !EnvelopeAlgebraIdentifier::ModuleLweCat3
            .admits_credential_form(CredentialForm::C12MpCat5Asset)
    );
    for cf in credential_forms {
        let mapped = EnvelopeAlgebraIdentifier::for_credential_form(cf);
        assert!(mapped.is_recipient_delivery_algebra());
        assert!(mapped.admits_credential_form(cf));
    }
    assert_eq!(
        EnvelopeAlgebraIdentifier::for_credential_form(CredentialForm::C12MpCat5Asset),
        EnvelopeAlgebraIdentifier::ModuleLweCat5
    );
    assert_eq!(
        EnvelopeAlgebraIdentifier::for_credential_form(CredentialForm::C12MpCat3Asset),
        EnvelopeAlgebraIdentifier::ModuleLweCat3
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

/// Covers: CR-04@v2, IW-05@v2, LC-08@v2, S32@v2, XA-01@v2, BRANCH-CLOSED-SET-ORDER
/// Contract: every closed identifier, form descriptor, and conformance check in envelope_and_pop_forms derives total Ord matching its ALL slice and ascending wire_code order.
/// Arrange: ALL slices of all three identifiers, all five form descriptors, and EnvelopeFormsConformanceCheck.
/// Act: verify strict ascending Ord and wire_code windows and collect reversed ALL slices into BTreeSet.
/// Assert: every adjacent pair satisfies w[0] < w[1] and wire_code(w[0]) < wire_code(w[1]) and every BTreeSet reproduces ALL.
#[test]
fn closed_sets_satisfy_canonical_ord_and_btreeset_ordering() {
    fn assert_coded_ord<T: Copy + Ord + std::fmt::Debug>(all: &[T], code: fn(T) -> u8) {
        assert!(
            all.windows(2)
                .all(|w| w[0] < w[1] && code(w[0]) < code(w[1]))
        );
        let set: BTreeSet<T> = all.iter().rev().copied().collect();
        assert_eq!(set.into_iter().collect::<Vec<_>>(), all);
    }

    // Arrange / Act / Assert
    assert_coded_ord(&EnvelopeFormsDomain::ALL, EnvelopeFormsDomain::wire_code);
    assert_coded_ord(
        &EnvelopeFormsEncodingVersion::ALL,
        EnvelopeFormsEncodingVersion::wire_code,
    );
    assert_coded_ord(
        &EnvelopeAlgebraIdentifier::ALL,
        EnvelopeAlgebraIdentifier::wire_code,
    );
    assert_coded_ord(
        &EnvelopePublicKeyFormDescriptor::ALL,
        EnvelopePublicKeyFormDescriptor::wire_code,
    );
    assert_coded_ord(
        &EnvelopeSecretKeyFormDescriptor::ALL,
        EnvelopeSecretKeyFormDescriptor::wire_code,
    );
    assert_coded_ord(
        &PopStatementFormDescriptor::ALL,
        PopStatementFormDescriptor::wire_code,
    );
    assert_coded_ord(
        &EnvelopeProductFormDescriptor::ALL,
        EnvelopeProductFormDescriptor::wire_code,
    );
    assert_coded_ord(
        &WrapCoinsFormDescriptor::ALL,
        WrapCoinsFormDescriptor::wire_code,
    );
    assert!(
        EnvelopeFormsConformanceCheck::ALL
            .windows(2)
            .all(|w| w[0] < w[1])
    );
    let checks: BTreeSet<EnvelopeFormsConformanceCheck> = EnvelopeFormsConformanceCheck::ALL
        .iter()
        .rev()
        .copied()
        .collect();
    assert_eq!(
        checks.into_iter().collect::<Vec<_>>(),
        EnvelopeFormsConformanceCheck::ALL
    );
} // closed_sets_satisfy_canonical_ord_and_btreeset_ordering
