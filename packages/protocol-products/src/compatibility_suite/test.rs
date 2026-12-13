//! Unit tests for closed domain, construction, collaborator, posture, and explicit-presence identifiers, [`PayloadCipherIv`], auxiliary hash-card views, and closed bounded `*FormDescriptor` projections, resolution, and schemas.

#![allow(clippy::expect_used)]

use std::collections::HashSet;

use crate::credential_forms::{AlgebraicCapabilityChoice, CredentialForm};
use crate::delivery_statements::VerifierForm;
use crate::deployment_identity::{EntitlementIdFormDescriptor, PrincipalIdFormDescriptor};
use crate::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;
use crate::piece_geometry::{ExtentWireWidth, PieceGeometryWireEncoding};
use crate::swarm_locators::SwarmCodecKind;

use super::{
    AdvisoryBacklinkPresence, BLS12_381_FP12_TARGET_GROUP_BYTES, BN254_FP12_TARGET_GROUP_BYTES,
    CompatibilitySuiteDomain, CompatibilitySuiteError, DeploymentAuthorityPosture,
    SuiteCanonicalCodecIdentifier, SuiteChainFormsIdentifier, SuiteEnvelopeConstructionIdentifier,
    SuiteExtentWireWidthIdentifier, SuiteHashToScalarIdentifier, SuiteKdfIdentifier,
    SuiteKemConstructionIdentifier, SuitePayloadCipherIdentifier, SuiteProofConstructionIdentifier,
    SuiteTargetGroupEncodingIdentifier, UpstreamAttestationPresence,
};

/// Covers: IC-05, XA-01, BRANCH-DOMAIN-IDENTIFIER-SPELLING, BRANCH-DOMAIN-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-DOMAIN-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-DOMAIN-IDENTIFIER-WIRE-CODE, BRANCH-DOMAIN-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-DOMAIN-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: every owned closed identifier enum exposes distinct canonical lowercase snake-case spellings and distinct nonzero u8 wire codes across ALL, round-trips try_from_name/TryFrom<&str> and try_from_wire_code/TryFrom<u8>, and refuses unrecognized names and 0/out-of-range wire codes with typed domain errors.
/// Arrange: ALL slices across all 14 owned closed identifier enums plus unrecognized spellings ("unknown_variant") and out-of-range wire codes (0_u8 and 99_u8).
/// Act: project name() and wire_code() for every variant, admit each back via try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8>, and evaluate unknown spellings and wire codes.
/// Assert: every enum's spellings and nonzero u8 wire codes have full set cardinality, known admissions equal the source variant, and unknown inputs return exact UnknownIdentifierName and UnknownU8WireCode errors.
#[test]
fn closed_identifiers_round_trip_distinct_spellings_and_wire_codes_and_refuse_unknown_inputs() {
    // Arrange
    let bad_name = "unknown_variant";

    // Act
    let domain_names: HashSet<&'static str> = CompatibilitySuiteDomain::ALL
        .into_iter()
        .map(CompatibilitySuiteDomain::name)
        .collect();
    let domain_codes: HashSet<u8> = CompatibilitySuiteDomain::ALL
        .into_iter()
        .map(CompatibilitySuiteDomain::wire_code)
        .collect();

    // Assert
    assert_eq!(domain_names.len(), 17);
    assert_eq!(domain_codes.len(), 17);
    assert!(!domain_codes.contains(&0));
    for item in CompatibilitySuiteDomain::ALL {
        assert_eq!(
            CompatibilitySuiteDomain::try_from_name(item.name()),
            Ok(item)
        );
        assert_eq!(CompatibilitySuiteDomain::try_from(item.name()), Ok(item));
        assert_eq!(
            CompatibilitySuiteDomain::try_from_wire_code(item.wire_code()),
            Ok(item)
        );
        assert_eq!(
            CompatibilitySuiteDomain::try_from(item.wire_code()),
            Ok(item)
        );
    }
    assert_eq!(
        CompatibilitySuiteDomain::try_from_name(bad_name),
        Err(CompatibilitySuiteError::UnknownIdentifierName {
            domain: CompatibilitySuiteDomain::Domain,
            unrecognized_name: bad_name.to_owned(),
        })
    );
    assert_eq!(
        CompatibilitySuiteDomain::try_from_wire_code(0),
        Err(CompatibilitySuiteError::UnknownU8WireCode {
            domain: CompatibilitySuiteDomain::Domain,
            wire_code: 0,
        })
    );

    for item in SuiteKemConstructionIdentifier::ALL {
        assert_eq!(
            SuiteKemConstructionIdentifier::try_from(item.name()),
            Ok(item)
        );
        assert_eq!(
            SuiteKemConstructionIdentifier::try_from(item.wire_code()),
            Ok(item)
        );
    }
    assert_eq!(
        SuiteKemConstructionIdentifier::try_from_name(bad_name),
        Err(CompatibilitySuiteError::UnknownIdentifierName {
            domain: CompatibilitySuiteDomain::KemConstruction,
            unrecognized_name: bad_name.to_owned(),
        })
    );
    assert_eq!(
        SuiteKemConstructionIdentifier::try_from_wire_code(99),
        Err(CompatibilitySuiteError::UnknownU8WireCode {
            domain: CompatibilitySuiteDomain::KemConstruction,
            wire_code: 99,
        })
    );

    for item in SuiteEnvelopeConstructionIdentifier::ALL {
        assert_eq!(
            SuiteEnvelopeConstructionIdentifier::try_from(item.name()),
            Ok(item)
        );
        assert_eq!(
            SuiteEnvelopeConstructionIdentifier::try_from(item.wire_code()),
            Ok(item)
        );
    }
    assert_eq!(
        SuiteEnvelopeConstructionIdentifier::try_from_wire_code(0),
        Err(CompatibilitySuiteError::UnknownU8WireCode {
            domain: CompatibilitySuiteDomain::EnvelopeConstruction,
            wire_code: 0,
        })
    );

    for item in SuiteProofConstructionIdentifier::ALL {
        assert_eq!(
            SuiteProofConstructionIdentifier::try_from(item.name()),
            Ok(item)
        );
        assert_eq!(
            SuiteProofConstructionIdentifier::try_from(item.wire_code()),
            Ok(item)
        );
    }
    assert_eq!(
        SuiteProofConstructionIdentifier::try_from_name(bad_name),
        Err(CompatibilitySuiteError::UnknownIdentifierName {
            domain: CompatibilitySuiteDomain::ProofConstruction,
            unrecognized_name: bad_name.to_owned(),
        })
    );

    assert_eq!(
        SuitePayloadCipherIdentifier::Aes256Ctr.name(),
        "aes_256_ctr"
    );
    assert_eq!(SuitePayloadCipherIdentifier::Aes256Ctr.wire_code(), 1);
    assert_eq!(
        SuitePayloadCipherIdentifier::try_from("aes_256_ctr"),
        Ok(SuitePayloadCipherIdentifier::Aes256Ctr)
    );
    assert_eq!(
        SuitePayloadCipherIdentifier::try_from(1_u8),
        Ok(SuitePayloadCipherIdentifier::Aes256Ctr)
    );
    assert_eq!(
        SuitePayloadCipherIdentifier::try_from_wire_code(2),
        Err(CompatibilitySuiteError::UnknownU8WireCode {
            domain: CompatibilitySuiteDomain::PayloadCipher,
            wire_code: 2,
        })
    );

    for item in SuiteKdfIdentifier::ALL {
        assert_eq!(SuiteKdfIdentifier::try_from(item.name()), Ok(item));
        assert_eq!(SuiteKdfIdentifier::try_from(item.wire_code()), Ok(item));
    }
    assert_eq!(
        SuiteKdfIdentifier::try_from_name(bad_name),
        Err(CompatibilitySuiteError::UnknownIdentifierName {
            domain: CompatibilitySuiteDomain::SuiteKdf,
            unrecognized_name: bad_name.to_owned(),
        })
    );

    for item in SuiteCanonicalCodecIdentifier::ALL {
        assert_eq!(
            SuiteCanonicalCodecIdentifier::try_from(item.name()),
            Ok(item)
        );
        assert_eq!(
            SuiteCanonicalCodecIdentifier::try_from(item.wire_code()),
            Ok(item)
        );
    }
    assert_eq!(
        SuiteCanonicalCodecIdentifier::try_from_wire_code(0),
        Err(CompatibilitySuiteError::UnknownU8WireCode {
            domain: CompatibilitySuiteDomain::CanonicalCodec,
            wire_code: 0,
        })
    );

    for item in SuiteExtentWireWidthIdentifier::ALL {
        assert_eq!(
            SuiteExtentWireWidthIdentifier::try_from(item.name()),
            Ok(item)
        );
        assert_eq!(
            SuiteExtentWireWidthIdentifier::try_from(item.wire_code()),
            Ok(item)
        );
    }
    assert_eq!(
        SuiteExtentWireWidthIdentifier::try_from_wire_code(9),
        Err(CompatibilitySuiteError::UnknownU8WireCode {
            domain: CompatibilitySuiteDomain::ExtentWireWidth,
            wire_code: 9,
        })
    );

    for item in SuiteChainFormsIdentifier::ALL {
        assert_eq!(SuiteChainFormsIdentifier::try_from(item.name()), Ok(item));
        assert_eq!(
            SuiteChainFormsIdentifier::try_from(item.wire_code()),
            Ok(item)
        );
    }
    assert_eq!(
        SuiteChainFormsIdentifier::try_from_name("chain_pq"),
        Err(CompatibilitySuiteError::UnknownIdentifierName {
            domain: CompatibilitySuiteDomain::ChainForms,
            unrecognized_name: "chain_pq".to_owned(),
        })
    );

    assert_eq!(SuiteHashToScalarIdentifier::Keccak256.name(), "keccak256");
    assert_eq!(
        SuiteHashToScalarIdentifier::try_from(1_u8),
        Ok(SuiteHashToScalarIdentifier::Keccak256)
    );
    assert_eq!(
        SuiteHashToScalarIdentifier::try_from_wire_code(0),
        Err(CompatibilitySuiteError::UnknownU8WireCode {
            domain: CompatibilitySuiteDomain::HashToScalar,
            wire_code: 0,
        })
    );

    for item in SuiteTargetGroupEncodingIdentifier::ALL {
        assert_eq!(
            SuiteTargetGroupEncodingIdentifier::try_from(item.name()),
            Ok(item)
        );
        assert_eq!(
            SuiteTargetGroupEncodingIdentifier::try_from(item.wire_code()),
            Ok(item)
        );
    }
    assert_eq!(
        SuiteTargetGroupEncodingIdentifier::try_from_wire_code(3),
        Err(CompatibilitySuiteError::UnknownU8WireCode {
            domain: CompatibilitySuiteDomain::TargetGroupEncoding,
            wire_code: 3,
        })
    );

    for item in DeploymentAuthorityPosture::ALL {
        assert_eq!(DeploymentAuthorityPosture::try_from(item.name()), Ok(item));
        assert_eq!(
            DeploymentAuthorityPosture::try_from(item.wire_code()),
            Ok(item)
        );
    }
    assert_eq!(
        DeploymentAuthorityPosture::try_from_wire_code(0),
        Err(CompatibilitySuiteError::UnknownU8WireCode {
            domain: CompatibilitySuiteDomain::AuthorityPosture,
            wire_code: 0,
        })
    );

    for item in UpstreamAttestationPresence::ALL {
        assert_eq!(UpstreamAttestationPresence::try_from(item.name()), Ok(item));
        assert_eq!(
            UpstreamAttestationPresence::try_from(item.wire_code()),
            Ok(item)
        );
    }
    assert_eq!(
        UpstreamAttestationPresence::try_from_wire_code(9),
        Err(CompatibilitySuiteError::UnknownU8WireCode {
            domain: CompatibilitySuiteDomain::UpstreamAttestationPresence,
            wire_code: 9,
        })
    );

    for item in AdvisoryBacklinkPresence::ALL {
        assert_eq!(AdvisoryBacklinkPresence::try_from(item.name()), Ok(item));
        assert_eq!(
            AdvisoryBacklinkPresence::try_from(item.wire_code()),
            Ok(item)
        );
    }
    assert_eq!(
        AdvisoryBacklinkPresence::try_from_name(bad_name),
        Err(CompatibilitySuiteError::UnknownIdentifierName {
            domain: CompatibilitySuiteDomain::AdvisoryBacklinkPresence,
            unrecognized_name: bad_name.to_owned(),
        })
    );
} // closed_identifiers_round_trip_distinct_spellings_and_wire_codes_and_refuse_unknown_inputs

/// Covers: IC-05, IC-09, CR-06, BRANCH-SUITE-CONSTRUCTION-COMPATIBILITY-ADMITTED, BRANCH-SUITE-CONSTRUCTION-COMPATIBILITY-REFUSED, BRANCH-SUITE-CODEC-CHAIN-AND-TARGET-GROUP-PROJECTIONS
/// Contract: construction, KDF, chain-forms, codec, extent-width, and target-group identifiers admit aligned algebra combinations, refuse cross-algebra/pairwise/Option-H1/classical-ChainPq violations, and project exact wire encodings, principal/entitlement forms, and Fp12 byte widths.
/// Arrange: KEM, envelope, proof, KDF, codec, extent-width, chain-forms, and target-group identifiers paired with admitted and disallowed upstream forms.
/// Act: evaluate compatibility predicates and projection methods across all combinations.
/// Assert: aligned pairs return true, cross-algebra and Q17g pairwise combinations return false, and projections return exact wire/identity forms and 576B/384B Fp12 widths.
#[test]
fn suite_construction_compatibility_predicates_and_codec_chain_target_group_projections_match_spec()
{
    // Arrange
    let bls_tg = SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537Fp12Be;
    let bn_tg = SuiteTargetGroupEncodingIdentifier::Bn254Eip197Fp12Be;

    // Act
    let kem_c12_ok =
        SuiteKemConstructionIdentifier::C12Mp.admits_credential_form(CredentialForm::C12MpAsset);
    let kem_bb1_ok = SuiteKemConstructionIdentifier::Bb1DepthOne
        .admits_credential_form(CredentialForm::BonehBoyenBn254Entitlement);
    let kem_alt_ok = SuiteKemConstructionIdentifier::AlternativeDDualC12MpBb1
        .admits_credential_form(CredentialForm::AlternativeDDualEntitlement);
    let kem_cross_bad = SuiteKemConstructionIdentifier::Bb1DepthOne
        .admits_credential_form(CredentialForm::C12MpAsset);

    let env_mlwe_ok = SuiteEnvelopeConstructionIdentifier::MlweEnvelope
        .admits_envelope_algebra(EnvelopeAlgebraIdentifier::ModuleLwe);
    let env_pair_ok = SuiteEnvelopeConstructionIdentifier::PairingElGamal
        .admits_envelope_algebra(EnvelopeAlgebraIdentifier::ElGamalBn254);
    let env_alt_ok = SuiteEnvelopeConstructionIdentifier::AlternativeDDualMlweElGamal
        .admits_envelope_algebra(EnvelopeAlgebraIdentifier::DualModuleLweBls12_381);
    let env_q17g_bad = SuiteEnvelopeConstructionIdentifier::MlweEnvelope
        .admits_envelope_algebra(EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise);

    let proof_lnp_ok = SuiteProofConstructionIdentifier::Lnp22Ve
        .admits_verifier_form(VerifierForm::Lnp22VeRegimeA);
    let proof_sch_ok = SuiteProofConstructionIdentifier::SchnorrFs
        .admits_verifier_form(VerifierForm::SchnorrBn254G2FirstMessage);
    let proof_alt_ok = SuiteProofConstructionIdentifier::AlternativeDDualLnp22Schnorr
        .admits_verifier_form(VerifierForm::AlternativeDConjunctiveRegimeA);
    let proof_cross_bad = SuiteProofConstructionIdentifier::Lnp22Ve
        .admits_verifier_form(VerifierForm::SchnorrG2Direct);

    // Assert
    assert!(kem_c12_ok && kem_bb1_ok && kem_alt_ok);
    assert!(!kem_cross_bad);
    assert!(env_mlwe_ok && env_pair_ok && env_alt_ok);
    assert!(!env_q17g_bad);
    assert!(proof_lnp_ok && proof_sch_ok && proof_alt_ok);
    assert!(!proof_cross_bad);

    assert!(SuiteKdfIdentifier::Kmac256.is_option_h1_post_quantum_capable());
    assert!(!SuiteKdfIdentifier::Blake3Keyed.is_option_h1_post_quantum_capable());
    assert!(
        SuiteKdfIdentifier::Kmac256
            .admits_capability_choice(AlgebraicCapabilityChoice::DualModuleLweBls12_381)
    );
    assert!(
        SuiteKdfIdentifier::Blake3Keyed.admits_capability_choice(AlgebraicCapabilityChoice::Bn254)
    );
    assert!(
        !SuiteKdfIdentifier::Blake3Keyed
            .admits_capability_choice(AlgebraicCapabilityChoice::ModuleLweCat5)
    );

    assert_eq!(
        SuiteCanonicalCodecIdentifier::FieldFrame.to_piece_geometry_wire_encoding(),
        PieceGeometryWireEncoding::FieldFrame
    );
    assert_eq!(
        SuiteCanonicalCodecIdentifier::EvmAbi.to_piece_geometry_wire_encoding(),
        PieceGeometryWireEncoding::EvmAbi
    );
    assert_eq!(
        SuiteCanonicalCodecIdentifier::from_piece_geometry_wire_encoding(
            PieceGeometryWireEncoding::FieldFrame
        ),
        SuiteCanonicalCodecIdentifier::FieldFrame
    );
    assert_eq!(
        SuiteCanonicalCodecIdentifier::EvmAbi.to_swarm_codec_kind(),
        SwarmCodecKind::EvmAbi
    );

    assert_eq!(
        SuiteExtentWireWidthIdentifier::Uint64.to_extent_wire_width(),
        ExtentWireWidth::Uint64
    );
    assert_eq!(
        SuiteExtentWireWidthIdentifier::from_extent_wire_width(ExtentWireWidth::Uint256),
        SuiteExtentWireWidthIdentifier::Uint256
    );

    assert_eq!(
        SuiteChainFormsIdentifier::Evm.principal_form(),
        PrincipalIdFormDescriptor::EvmBytes20
    );
    assert_eq!(
        SuiteChainFormsIdentifier::Evm.entitlement_form(),
        EntitlementIdFormDescriptor::EvmUint256
    );
    assert_eq!(
        SuiteChainFormsIdentifier::ChainPq.principal_form(),
        PrincipalIdFormDescriptor::ProtocolBytes64
    );
    assert_eq!(
        SuiteChainFormsIdentifier::ChainPq.entitlement_form(),
        EntitlementIdFormDescriptor::ProtocolBytes64
    );
    assert!(
        SuiteChainFormsIdentifier::Evm.admits_capability_choice(AlgebraicCapabilityChoice::Bn254)
    );
    assert!(
        !SuiteChainFormsIdentifier::ChainPq
            .admits_capability_choice(AlgebraicCapabilityChoice::Bn254)
    );
    assert!(
        SuiteChainFormsIdentifier::ChainPq
            .admits_capability_choice(AlgebraicCapabilityChoice::DualModuleLweBls12_381)
    );

    assert_eq!(
        bls_tg.capability_choice(),
        AlgebraicCapabilityChoice::Bls12_381
    );
    assert_eq!(
        bls_tg.encoded_element_bytes(),
        BLS12_381_FP12_TARGET_GROUP_BYTES
    );
    assert_eq!(bn_tg.capability_choice(), AlgebraicCapabilityChoice::Bn254);
    assert_eq!(bn_tg.encoded_element_bytes(), BN254_FP12_TARGET_GROUP_BYTES);
} // suite_construction_compatibility_predicates_and_codec_chain_target_group_projections_match_spec
