//! Unit tests for closed domain, encoding-version, verifier-form, statement-version, and delivery-purpose identifiers and semantic projections.

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use crate::credential_forms::{AlgebraicCapabilityChoice, CredentialForm, WitnessOrigin};
use crate::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;

use super::{
    DeliveryProofFormDescriptor, DeliveryPurpose, DeliveryStatementFormDescriptor,
    DeliveryStatementVersion, DeliveryStatementsConformanceCheck, DeliveryStatementsDomain,
    DeliveryStatementsEncodingVersion, DeliveryStatementsError, VerifierForm,
};

/// Covers: CD-01@v2, CD-02@v2, CR-09@v2, S32@v2, XA-01@v2, BRANCH-DOMAIN-IDENTIFIER-SPELLING@v2, BRANCH-DOMAIN-IDENTIFIER-ADMIT-KNOWN-NAME@v2, BRANCH-DOMAIN-IDENTIFIER-REFUSE-UNKNOWN-NAME@v2, BRANCH-DOMAIN-IDENTIFIER-WIRE-CODE@v2, BRANCH-U8-WIRE-CODE-ADMIT-KNOWN@v2, BRANCH-U8-WIRE-CODE-REFUSE-UNKNOWN@v2, BRANCH-U16-WIRE-CODE-ADMIT-KNOWN, BRANCH-U16-WIRE-CODE-REFUSE-UNKNOWN
/// Contract: DeliveryStatementsDomain, DeliveryStatementsEncodingVersion, VerifierForm, DeliveryStatementVersion, and DeliveryPurpose expose distinct lowercase snake-case spellings and nonzero wire codes, round-trip via try_from_name/TryFrom<&str> and try_from_wire_code/TryFrom<u8|u16>, and fail closed with typed errors on unrecognized spellings (including unsplit Lnp22Ve names) or zero/out-of-range wire codes.
/// Arrange: ALL slices of DeliveryStatementsDomain, DeliveryStatementsEncodingVersion, VerifierForm, DeliveryStatementVersion, and DeliveryPurpose, plus unrecognized spellings ("unrecognized_identifier", "v2", "lnp22_ve_regime_b") and 0 / out-of-range u8 and u16 wire codes.
/// Act: project name() and wire_code() across all five closed enums and evaluate try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8|u16> on valid and invalid inputs.
/// Assert: every enum's spellings are distinct, wire codes equal 1..=7, [1], 1..=8, 0x0001..=0x0003, and 1..=4, every valid spelling and wire code round-trips to its exact variant, and every invalid spelling or wire code returns the exact whole DeliveryStatementsError (with non-empty Display text on the domain-name refusal).
#[test]
fn domain_and_identifier_spellings_wire_codes_and_admissions_round_trip_and_fail_closed() {
    // Arrange
    let bad_name = "unrecognized_identifier";
    let bad_ver_name = "v2";
    let unsplit_verifier_name = "lnp22_ve_regime_b";
    let zero_u8 = 0_u8;
    let high_ver_u8 = 2_u8;
    let high_domain_u8 = 8_u8;
    let high_verifier_u8 = 9_u8;
    let zero_u16 = 0_u16;
    let high_version_u16 = 4_u16;
    let high_purpose_u16 = 5_u16;

    // Act
    let domain_names: BTreeSet<&'static str> = DeliveryStatementsDomain::ALL
        .into_iter()
        .map(DeliveryStatementsDomain::name)
        .collect();
    let domain_codes = DeliveryStatementsDomain::ALL.map(DeliveryStatementsDomain::wire_code);
    let enc_ver_names =
        DeliveryStatementsEncodingVersion::ALL.map(DeliveryStatementsEncodingVersion::name);
    let enc_ver_codes =
        DeliveryStatementsEncodingVersion::ALL.map(DeliveryStatementsEncodingVersion::wire_code);
    let verifier_names: BTreeSet<&'static str> = VerifierForm::ALL
        .into_iter()
        .map(VerifierForm::name)
        .collect();
    let verifier_codes = VerifierForm::ALL.map(VerifierForm::wire_code);
    let version_names: BTreeSet<&'static str> = DeliveryStatementVersion::ALL
        .into_iter()
        .map(DeliveryStatementVersion::name)
        .collect();
    let version_codes = DeliveryStatementVersion::ALL.map(DeliveryStatementVersion::wire_code);
    let purpose_names = DeliveryPurpose::ALL.map(DeliveryPurpose::name);
    let purpose_codes = DeliveryPurpose::ALL.map(DeliveryPurpose::wire_code);

    let domain_bad_name = DeliveryStatementsDomain::try_from_name(bad_name);
    let enc_ver_bad_name = DeliveryStatementsEncodingVersion::try_from(bad_ver_name);
    let verifier_bad_name = VerifierForm::try_from(unsplit_verifier_name);
    let version_bad_name = DeliveryStatementVersion::try_from_name(bad_name);
    let purpose_bad_name = DeliveryPurpose::try_from(bad_name);

    let domain_zero_code = DeliveryStatementsDomain::try_from_wire_code(zero_u8);
    let domain_high_code = DeliveryStatementsDomain::try_from(high_domain_u8);
    let enc_ver_zero_code = DeliveryStatementsEncodingVersion::try_from_wire_code(zero_u8);
    let enc_ver_high_code = DeliveryStatementsEncodingVersion::try_from(high_ver_u8);
    let verifier_high_code = VerifierForm::try_from(high_verifier_u8);
    let version_zero_code = DeliveryStatementVersion::try_from_wire_code(zero_u16);
    let version_high_code = DeliveryStatementVersion::try_from(high_version_u16);
    let purpose_zero_code = DeliveryPurpose::try_from_wire_code(zero_u16);
    let purpose_high_code = DeliveryPurpose::try_from(high_purpose_u16);

    // Assert
    assert_eq!(domain_names.len(), 7);
    assert_eq!(domain_codes, [1, 2, 3, 4, 5, 6, 7]);
    assert_eq!(enc_ver_names, ["v1"]);
    assert_eq!(enc_ver_codes, [1]);
    assert_eq!(verifier_names.len(), 8);
    assert_eq!(verifier_codes, [1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(version_names.len(), 3);
    assert_eq!(version_codes, [0x0001, 0x0002, 0x0003]);
    assert_eq!(purpose_names, ["mint", "resale", "grant", "replacement"]);
    assert_eq!(purpose_codes, [1, 2, 3, 4]);

    for variant in DeliveryStatementsDomain::ALL {
        assert_eq!(
            DeliveryStatementsDomain::try_from_name(variant.name()),
            Ok(variant)
        );
        assert_eq!(
            DeliveryStatementsDomain::try_from(variant.name()),
            Ok(variant)
        );
        assert_eq!(
            DeliveryStatementsDomain::try_from_wire_code(variant.wire_code()),
            Ok(variant)
        );
        assert_eq!(
            DeliveryStatementsDomain::try_from(variant.wire_code()),
            Ok(variant)
        );
    }
    for variant in DeliveryStatementsEncodingVersion::ALL {
        assert_eq!(
            DeliveryStatementsEncodingVersion::try_from_name(variant.name()),
            Ok(variant)
        );
        assert_eq!(
            DeliveryStatementsEncodingVersion::try_from(variant.name()),
            Ok(variant)
        );
        assert_eq!(
            DeliveryStatementsEncodingVersion::try_from_wire_code(variant.wire_code()),
            Ok(variant)
        );
        assert_eq!(
            DeliveryStatementsEncodingVersion::try_from(variant.wire_code()),
            Ok(variant)
        );
    }
    for variant in VerifierForm::ALL {
        assert_eq!(VerifierForm::try_from_name(variant.name()), Ok(variant));
        assert_eq!(VerifierForm::try_from(variant.name()), Ok(variant));
        assert_eq!(
            VerifierForm::try_from_wire_code(variant.wire_code()),
            Ok(variant)
        );
        assert_eq!(VerifierForm::try_from(variant.wire_code()), Ok(variant));
    }
    for variant in DeliveryStatementVersion::ALL {
        assert_eq!(
            DeliveryStatementVersion::try_from_name(variant.name()),
            Ok(variant)
        );
        assert_eq!(
            DeliveryStatementVersion::try_from(variant.name()),
            Ok(variant)
        );
        assert_eq!(
            DeliveryStatementVersion::try_from_wire_code(variant.wire_code()),
            Ok(variant)
        );
        assert_eq!(
            DeliveryStatementVersion::try_from(variant.wire_code()),
            Ok(variant)
        );
    }
    for variant in DeliveryPurpose::ALL {
        assert_eq!(DeliveryPurpose::try_from_name(variant.name()), Ok(variant));
        assert_eq!(DeliveryPurpose::try_from(variant.name()), Ok(variant));
        assert_eq!(
            DeliveryPurpose::try_from_wire_code(variant.wire_code()),
            Ok(variant)
        );
        assert_eq!(DeliveryPurpose::try_from(variant.wire_code()), Ok(variant));
    }

    let expected_domain_name_err = DeliveryStatementsError::UnknownIdentifierName {
        domain: DeliveryStatementsDomain::Domain,
        unrecognized_name: bad_name.to_owned(),
    };
    assert_eq!(domain_bad_name, Err(expected_domain_name_err.clone()));
    assert!(!expected_domain_name_err.to_string().is_empty());

    assert_eq!(
        enc_ver_bad_name,
        Err(DeliveryStatementsError::UnknownIdentifierName {
            domain: DeliveryStatementsDomain::EncodingVersion,
            unrecognized_name: bad_ver_name.to_owned(),
        })
    );
    assert_eq!(
        verifier_bad_name,
        Err(DeliveryStatementsError::UnknownIdentifierName {
            domain: DeliveryStatementsDomain::VerifierForm,
            unrecognized_name: unsplit_verifier_name.to_owned(),
        })
    );
    assert_eq!(
        version_bad_name,
        Err(DeliveryStatementsError::UnknownIdentifierName {
            domain: DeliveryStatementsDomain::DeliveryStatementVersion,
            unrecognized_name: bad_name.to_owned(),
        })
    );
    assert_eq!(
        purpose_bad_name,
        Err(DeliveryStatementsError::UnknownIdentifierName {
            domain: DeliveryStatementsDomain::DeliveryPurpose,
            unrecognized_name: bad_name.to_owned(),
        })
    );
    assert_eq!(
        domain_zero_code,
        Err(DeliveryStatementsError::UnknownU8WireCode {
            domain: DeliveryStatementsDomain::Domain,
            wire_code: 0,
        })
    );
    assert_eq!(
        domain_high_code,
        Err(DeliveryStatementsError::UnknownU8WireCode {
            domain: DeliveryStatementsDomain::Domain,
            wire_code: 8,
        })
    );
    assert_eq!(
        enc_ver_zero_code,
        Err(DeliveryStatementsError::UnknownU8WireCode {
            domain: DeliveryStatementsDomain::EncodingVersion,
            wire_code: 0,
        })
    );
    assert_eq!(
        enc_ver_high_code,
        Err(DeliveryStatementsError::UnknownU8WireCode {
            domain: DeliveryStatementsDomain::EncodingVersion,
            wire_code: 2,
        })
    );
    assert_eq!(
        verifier_high_code,
        Err(DeliveryStatementsError::UnknownU8WireCode {
            domain: DeliveryStatementsDomain::VerifierForm,
            wire_code: 9,
        })
    );
    assert_eq!(
        version_zero_code,
        Err(DeliveryStatementsError::UnknownU16WireCode {
            domain: DeliveryStatementsDomain::DeliveryStatementVersion,
            wire_code: 0,
        })
    );
    assert_eq!(
        version_high_code,
        Err(DeliveryStatementsError::UnknownU16WireCode {
            domain: DeliveryStatementsDomain::DeliveryStatementVersion,
            wire_code: 4,
        })
    );
    assert_eq!(
        purpose_zero_code,
        Err(DeliveryStatementsError::UnknownU16WireCode {
            domain: DeliveryStatementsDomain::DeliveryPurpose,
            wire_code: 0,
        })
    );
    assert_eq!(
        purpose_high_code,
        Err(DeliveryStatementsError::UnknownU16WireCode {
            domain: DeliveryStatementsDomain::DeliveryPurpose,
            wire_code: 5,
        })
    );
} // domain_and_identifier_spellings_wire_codes_and_admissions_round_trip_and_fail_closed

/// Covers: CD-01@v2, CD-02@v2, CR-09@v2, S32@v2, BRANCH-VERIFIER-FORM-ALGEBRA-AND-REGIME-PROJECTIONS@v2, BRANCH-VERIFIER-FORM-CREDENTIAL-FORM-ADMITTED@v2, BRANCH-VERIFIER-FORM-CREDENTIAL-FORM-REFUSED@v2, BRANCH-VERSION-AND-PURPOSE-SEMANTIC-PROJECTIONS
/// Contract: VerifierForm projects exact statement_version, capability_choice, envelope_algebra, lattice/pairing/conjunctive/G2/Regime A flags, and NIST category-isolated credential-form compatibility across all 56 (VerifierForm, CredentialForm) pairs, while DeliveryStatementVersion and DeliveryPurpose project exact T3 context, E_o chaining, WitnessOrigin, IdentityScope::Asset, entitlement, principal, and genesis-interval invariants.
/// Arrange: ALL variants of VerifierForm (8), CredentialForm (7), DeliveryStatementVersion (3), and DeliveryPurpose (4).
/// Act: evaluate every projection predicate across all closed variants of VerifierForm, DeliveryStatementVersion, and DeliveryPurpose.
/// Assert: every projection matches its exact specification value and admits_credential_form returns true on the 10 compatible pairs and false on the 46 cross-category/cross-algebra pairs.
#[test]
fn verifier_form_version_and_purpose_projections_enforce_algebra_regime_and_transition_rules() {
    // Arrange
    let verifiers = VerifierForm::ALL;
    let credentials = CredentialForm::ALL;
    let versions = DeliveryStatementVersion::ALL;
    let purposes = DeliveryPurpose::ALL;

    // Act
    let mut admitted_pairs_count = 0_usize;
    let mut refused_pairs_count = 0_usize;
    for vf in verifiers {
        for cf in credentials {
            if vf.admits_credential_form(cf) {
                admitted_pairs_count += 1;
            } else {
                refused_pairs_count += 1;
            }
        }
    }
    let version_t3 = versions.map(DeliveryStatementVersion::carries_shared_t3_context_digest);
    let purpose_origins = purposes.map(DeliveryPurpose::witness_origin);
    let purpose_schnorr_chain = purposes.map(DeliveryPurpose::chains_previous_envelope_in_schnorr);
    let purpose_asset_scope = purposes.map(DeliveryPurpose::requires_asset_identity_scope);
    let purpose_distinct_ent = purposes.map(DeliveryPurpose::requires_distinct_entitlements);
    let purpose_distinct_prin = purposes.map(DeliveryPurpose::requires_distinct_principals);
    let purpose_genesis_new = purposes.map(DeliveryPurpose::records_genesis_new_interval);

    // Assert
    assert_eq!(admitted_pairs_count, 10);
    assert_eq!(refused_pairs_count, 46);

    assert_eq!(
        VerifierForm::SchnorrG2Direct.statement_version(),
        DeliveryStatementVersion::ChainedSchnorr
    );
    assert_eq!(
        VerifierForm::SchnorrG2Direct.capability_choice(),
        AlgebraicCapabilityChoice::Bls12_381
    );
    assert_eq!(
        VerifierForm::SchnorrG2Direct.envelope_algebra(),
        EnvelopeAlgebraIdentifier::ElGamalBls12_381
    );
    assert!(!VerifierForm::SchnorrG2Direct.uses_lattice_verifier());
    assert!(VerifierForm::SchnorrG2Direct.uses_pairing_verifier());
    assert!(!VerifierForm::SchnorrG2Direct.is_conjunctive_hybrid());
    assert!(!VerifierForm::SchnorrG2Direct.requires_g2_first_messages());
    assert!(!VerifierForm::SchnorrG2Direct.is_statistically_binding_regime_a());
    assert!(
        VerifierForm::SchnorrG2Direct
            .admits_credential_form(CredentialForm::BonehBoyenBls12_381Asset)
    );
    assert!(
        VerifierForm::SchnorrG2Direct
            .admits_credential_form(CredentialForm::BonehBoyenBls12_381Entitlement)
    );
    assert!(
        !VerifierForm::SchnorrG2Direct.admits_credential_form(CredentialForm::BonehBoyenBn254Asset)
    );

    assert_eq!(
        VerifierForm::SchnorrBn254G2FirstMessage.capability_choice(),
        AlgebraicCapabilityChoice::Bn254
    );
    assert_eq!(
        VerifierForm::SchnorrBn254G2FirstMessage.envelope_algebra(),
        EnvelopeAlgebraIdentifier::ElGamalBn254
    );
    assert!(VerifierForm::SchnorrBn254G2FirstMessage.requires_g2_first_messages());
    assert!(
        VerifierForm::SchnorrBn254G2FirstMessage
            .admits_credential_form(CredentialForm::BonehBoyenBn254Entitlement)
    );

    assert_eq!(
        VerifierForm::Lnp22VeCat5RegimeB.statement_version(),
        DeliveryStatementVersion::UnchainedLnp22
    );
    assert_eq!(
        VerifierForm::Lnp22VeCat5RegimeB.capability_choice(),
        AlgebraicCapabilityChoice::ModuleLweCat5
    );
    assert_eq!(
        VerifierForm::Lnp22VeCat5RegimeB.envelope_algebra(),
        EnvelopeAlgebraIdentifier::ModuleLweCat5
    );
    assert!(VerifierForm::Lnp22VeCat5RegimeB.uses_lattice_verifier());
    assert!(!VerifierForm::Lnp22VeCat5RegimeB.uses_pairing_verifier());
    assert!(!VerifierForm::Lnp22VeCat5RegimeB.is_statistically_binding_regime_a());
    assert!(VerifierForm::Lnp22VeCat5RegimeA.is_statistically_binding_regime_a());
    assert!(
        VerifierForm::Lnp22VeCat5RegimeA.admits_credential_form(CredentialForm::C12MpCat5Asset)
    );
    assert!(
        !VerifierForm::Lnp22VeCat5RegimeA.admits_credential_form(CredentialForm::C12MpCat3Asset)
    );

    assert_eq!(
        VerifierForm::Lnp22VeCat3RegimeB.statement_version(),
        DeliveryStatementVersion::UnchainedLnp22
    );
    assert_eq!(
        VerifierForm::Lnp22VeCat3RegimeB.capability_choice(),
        AlgebraicCapabilityChoice::ModuleLweCat3
    );
    assert_eq!(
        VerifierForm::Lnp22VeCat3RegimeB.envelope_algebra(),
        EnvelopeAlgebraIdentifier::ModuleLweCat3
    );
    assert!(VerifierForm::Lnp22VeCat3RegimeB.uses_lattice_verifier());
    assert!(!VerifierForm::Lnp22VeCat3RegimeB.uses_pairing_verifier());
    assert!(!VerifierForm::Lnp22VeCat3RegimeB.is_statistically_binding_regime_a());
    assert!(VerifierForm::Lnp22VeCat3RegimeA.is_statistically_binding_regime_a());
    assert!(
        VerifierForm::Lnp22VeCat3RegimeB.admits_credential_form(CredentialForm::C12MpCat3Asset)
    );
    assert!(
        !VerifierForm::Lnp22VeCat3RegimeB.admits_credential_form(CredentialForm::C12MpCat5Asset)
    );

    assert_eq!(
        VerifierForm::AlternativeDConjunctiveRegimeB.statement_version(),
        DeliveryStatementVersion::AlternativeDConjunctive
    );
    assert_eq!(
        VerifierForm::AlternativeDConjunctiveRegimeB.capability_choice(),
        AlgebraicCapabilityChoice::DualModuleLweBls12_381
    );
    assert_eq!(
        VerifierForm::AlternativeDConjunctiveRegimeB.envelope_algebra(),
        EnvelopeAlgebraIdentifier::DualModuleLweBls12_381
    );
    assert!(VerifierForm::AlternativeDConjunctiveRegimeB.uses_lattice_verifier());
    assert!(VerifierForm::AlternativeDConjunctiveRegimeB.uses_pairing_verifier());
    assert!(VerifierForm::AlternativeDConjunctiveRegimeB.is_conjunctive_hybrid());
    assert!(!VerifierForm::AlternativeDConjunctiveRegimeB.is_statistically_binding_regime_a());
    assert!(VerifierForm::AlternativeDConjunctiveRegimeA.is_statistically_binding_regime_a());
    assert!(
        VerifierForm::AlternativeDConjunctiveRegimeA
            .admits_credential_form(CredentialForm::AlternativeDDualEntitlement)
    );

    assert_eq!(version_t3, [false, false, true]);
    assert!(
        DeliveryStatementVersion::ChainedSchnorr
            .chains_previous_envelope_for_purpose(DeliveryPurpose::Resale)
    );
    assert!(
        DeliveryStatementVersion::AlternativeDConjunctive
            .chains_previous_envelope_for_purpose(DeliveryPurpose::Grant)
    );
    assert!(
        !DeliveryStatementVersion::ChainedSchnorr
            .chains_previous_envelope_for_purpose(DeliveryPurpose::Mint)
    );
    assert!(
        !DeliveryStatementVersion::ChainedSchnorr
            .chains_previous_envelope_for_purpose(DeliveryPurpose::Replacement)
    );
    for purpose in purposes {
        assert!(
            !DeliveryStatementVersion::UnchainedLnp22.chains_previous_envelope_for_purpose(purpose)
        );
    }

    assert_eq!(
        purpose_origins,
        [
            WitnessOrigin::MintIssuance,
            WitnessOrigin::TransferReissue,
            WitnessOrigin::TransferReissue,
            WitnessOrigin::MintIssuance,
        ]
    );
    assert_eq!(purpose_schnorr_chain, [false, true, true, false]);
    assert_eq!(purpose_asset_scope, [false, false, true, false]);
    assert_eq!(purpose_distinct_ent, [false, false, true, false]);
    assert_eq!(purpose_distinct_prin, [false, true, true, false]);
    assert_eq!(purpose_genesis_new, [true, false, true, false]);
} // verifier_form_version_and_purpose_projections_enforce_algebra_regime_and_transition_rules

/// Covers: CD-01@v2, CD-02@v2, CR-09@v2, S32@v2, XA-01@v2, BRANCH-CLOSED-SET-ORDER
/// Contract: every closed identifier, form descriptor, and conformance check in delivery_statements derives total Ord matching its ALL slice and ascending u8/u16 wire_code order.
/// Arrange: ALL slices of all five identifiers, both form descriptors, and DeliveryStatementsConformanceCheck.
/// Act: verify strict ascending Ord and wire_code windows and collect reversed ALL slices into BTreeSet.
/// Assert: every adjacent pair satisfies w[0] < w[1] and wire_code(w[0]) < wire_code(w[1]) and every BTreeSet reproduces ALL.
#[test]
fn closed_sets_satisfy_canonical_ord_and_btreeset_ordering() {
    fn assert_u8_ord<T: Copy + Ord + std::fmt::Debug>(all: &[T], code: fn(T) -> u8) {
        assert!(
            all.windows(2)
                .all(|w| w[0] < w[1] && code(w[0]) < code(w[1]))
        );
        let set: BTreeSet<T> = all.iter().rev().copied().collect();
        assert_eq!(set.into_iter().collect::<Vec<_>>(), all);
    }
    fn assert_u16_ord<T: Copy + Ord + std::fmt::Debug>(all: &[T], code: fn(T) -> u16) {
        assert!(
            all.windows(2)
                .all(|w| w[0] < w[1] && code(w[0]) < code(w[1]))
        );
        let set: BTreeSet<T> = all.iter().rev().copied().collect();
        assert_eq!(set.into_iter().collect::<Vec<_>>(), all);
    }

    // Arrange / Act / Assert
    assert_u8_ord(
        &DeliveryStatementsDomain::ALL,
        DeliveryStatementsDomain::wire_code,
    );
    assert_u8_ord(
        &DeliveryStatementsEncodingVersion::ALL,
        DeliveryStatementsEncodingVersion::wire_code,
    );
    assert_u8_ord(&VerifierForm::ALL, VerifierForm::wire_code);
    assert_u16_ord(
        &DeliveryStatementVersion::ALL,
        DeliveryStatementVersion::wire_code,
    );
    assert_u16_ord(&DeliveryPurpose::ALL, DeliveryPurpose::wire_code);
    assert_u8_ord(
        &DeliveryStatementFormDescriptor::ALL,
        DeliveryStatementFormDescriptor::wire_code,
    );
    assert_u8_ord(
        &DeliveryProofFormDescriptor::ALL,
        DeliveryProofFormDescriptor::wire_code,
    );
    assert!(
        DeliveryStatementsConformanceCheck::ALL
            .windows(2)
            .all(|w| w[0] < w[1])
    );
    let checks: BTreeSet<DeliveryStatementsConformanceCheck> =
        DeliveryStatementsConformanceCheck::ALL
            .iter()
            .rev()
            .copied()
            .collect();
    assert_eq!(
        checks.into_iter().collect::<Vec<_>>(),
        DeliveryStatementsConformanceCheck::ALL
    );
} // closed_sets_satisfy_canonical_ord_and_btreeset_ordering
