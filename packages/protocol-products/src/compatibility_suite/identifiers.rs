//! Closed domain, construction, collaborator, posture, and explicit-presence identifier implementations, boundary admissions, compatibility predicates, and projections for [`super`].

use crate::credential_forms::{AlgebraicCapabilityChoice, CredentialForm};
use crate::delivery_statements::VerifierForm;
use crate::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;

use super::interface::{
    CompatibilitySuiteDomain, CompatibilitySuiteDomainAdmissionReturn, InternalAdmissionReturn,
    SuiteEnvelopeConstructionIdentifier, SuiteEnvelopeConstructionIdentifierAdmissionReturn,
    SuiteKdfIdentifier, SuiteKdfIdentifierAdmissionReturn, SuiteKemConstructionIdentifier,
    SuiteKemConstructionIdentifierAdmissionReturn, SuitePayloadCipherIdentifier,
    SuitePayloadCipherIdentifierAdmissionReturn, SuiteProofConstructionIdentifier,
    SuiteProofConstructionIdentifierAdmissionReturn,
};
use super::interface_error::CompatibilitySuiteError;

pub(super) fn admit_by_name<T: Copy>(
    all: &[T],
    name_of: fn(T) -> &'static str,
    domain: CompatibilitySuiteDomain,
    candidate: &str,
) -> InternalAdmissionReturn<T> {
    for &variant in all {
        if name_of(variant) == candidate {
            return Ok(variant);
        }
    }
    Err(CompatibilitySuiteError::UnknownIdentifierName {
        domain,
        unrecognized_name: candidate.to_owned(),
    })
}

pub(super) fn admit_by_u8_wire_code<T: Copy>(
    all: &[T],
    code_of: fn(T) -> u8,
    domain: CompatibilitySuiteDomain,
    wire_code: u8,
) -> InternalAdmissionReturn<T> {
    for &variant in all {
        if code_of(variant) == wire_code {
            return Ok(variant);
        }
    }
    Err(CompatibilitySuiteError::UnknownU8WireCode { domain, wire_code })
}

impl CompatibilitySuiteDomain {
    /// Complete ordered array of all `17` closed [`CompatibilitySuiteDomain`] variants.
    pub const ALL: [Self; 17] = [
        Self::Domain,
        Self::KemConstruction,
        Self::EnvelopeConstruction,
        Self::ProofConstruction,
        Self::PayloadCipher,
        Self::SuiteKdf,
        Self::CanonicalCodec,
        Self::ChainForms,
        Self::HashToScalar,
        Self::TargetGroupEncoding,
        Self::AuthorityPosture,
        Self::UpstreamAttestationPresence,
        Self::AdvisoryBacklinkPresence,
        Self::CompatibilityStatementForm,
        Self::ReleaseCompatibilitySetForm,
        Self::DeploymentHashCardForm,
        Self::ExtentWireWidth,
    ];

    /// Total canonical lowercase snake-case spelling for this domain identifier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::KemConstruction => "kem_construction",
            Self::EnvelopeConstruction => "envelope_construction",
            Self::ProofConstruction => "proof_construction",
            Self::PayloadCipher => "payload_cipher",
            Self::SuiteKdf => "suite_kdf",
            Self::CanonicalCodec => "canonical_codec",
            Self::ChainForms => "chain_forms",
            Self::HashToScalar => "hash_to_scalar",
            Self::TargetGroupEncoding => "target_group_encoding",
            Self::AuthorityPosture => "authority_posture",
            Self::UpstreamAttestationPresence => "upstream_attestation_presence",
            Self::AdvisoryBacklinkPresence => "advisory_backlink_presence",
            Self::CompatibilityStatementForm => "compatibility_statement_form",
            Self::ReleaseCompatibilitySetForm => "release_compatibility_set_form",
            Self::DeploymentHashCardForm => "deployment_hash_card_form",
            Self::ExtentWireWidth => "extent_wire_width",
        }
    }

    /// Admits boundary text into [`CompatibilitySuiteDomain`].
    pub fn try_from_name(name: &str) -> CompatibilitySuiteDomainAdmissionReturn {
        admit_by_name(&Self::ALL, Self::name, Self::Domain, name)
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=17_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1,
            Self::KemConstruction => 2,
            Self::EnvelopeConstruction => 3,
            Self::ProofConstruction => 4,
            Self::PayloadCipher => 5,
            Self::SuiteKdf => 6,
            Self::CanonicalCodec => 7,
            Self::ChainForms => 8,
            Self::HashToScalar => 9,
            Self::TargetGroupEncoding => 10,
            Self::AuthorityPosture => 11,
            Self::UpstreamAttestationPresence => 12,
            Self::AdvisoryBacklinkPresence => 13,
            Self::CompatibilityStatementForm => 14,
            Self::ReleaseCompatibilitySetForm => 15,
            Self::DeploymentHashCardForm => 16,
            Self::ExtentWireWidth => 17,
        }
    }

    /// Admits a boundary `u8` wire code into [`CompatibilitySuiteDomain`].
    pub fn try_from_wire_code(wire_code: u8) -> CompatibilitySuiteDomainAdmissionReturn {
        admit_by_u8_wire_code(&Self::ALL, Self::wire_code, Self::Domain, wire_code)
    }
}

impl TryFrom<&str> for CompatibilitySuiteDomain {
    type Error = CompatibilitySuiteError;
    fn try_from(value: &str) -> CompatibilitySuiteDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for CompatibilitySuiteDomain {
    type Error = CompatibilitySuiteError;
    fn try_from(value: u8) -> CompatibilitySuiteDomainAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl SuiteKemConstructionIdentifier {
    /// Complete ordered array of all `3` closed [`SuiteKemConstructionIdentifier`] variants.
    pub const ALL: [Self; 3] = [
        Self::C12Mp,
        Self::Bb1DepthOne,
        Self::AlternativeDDualC12MpBb1,
    ];

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::C12Mp => "c12_mp",
            Self::Bb1DepthOne => "bb1_depth_one",
            Self::AlternativeDDualC12MpBb1 => "dual_c12_bls12_381",
        }
    }

    pub fn try_from_name(name: &str) -> SuiteKemConstructionIdentifierAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            CompatibilitySuiteDomain::KemConstruction,
            name,
        )
    }

    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::C12Mp => 1,
            Self::Bb1DepthOne => 2,
            Self::AlternativeDDualC12MpBb1 => 3,
        }
    }

    pub fn try_from_wire_code(wire_code: u8) -> SuiteKemConstructionIdentifierAdmissionReturn {
        admit_by_u8_wire_code(
            &Self::ALL,
            Self::wire_code,
            CompatibilitySuiteDomain::KemConstruction,
            wire_code,
        )
    }

    /// Checks whether `credential_form` is compatible with this KEM construction (`IC-05`, `CR-06`).
    #[must_use]
    pub const fn admits_credential_form(self, credential_form: CredentialForm) -> bool {
        matches!(
            (self, credential_form),
            (Self::C12Mp, CredentialForm::C12MpAsset)
                | (
                    Self::Bb1DepthOne,
                    CredentialForm::BonehBoyenBls12_381Asset
                        | CredentialForm::BonehBoyenBls12_381Entitlement
                        | CredentialForm::BonehBoyenBn254Asset
                        | CredentialForm::BonehBoyenBn254Entitlement
                )
                | (
                    Self::AlternativeDDualC12MpBb1,
                    CredentialForm::AlternativeDDualEntitlement
                )
        )
    }
}

impl TryFrom<&str> for SuiteKemConstructionIdentifier {
    type Error = CompatibilitySuiteError;
    fn try_from(value: &str) -> SuiteKemConstructionIdentifierAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for SuiteKemConstructionIdentifier {
    type Error = CompatibilitySuiteError;
    fn try_from(value: u8) -> SuiteKemConstructionIdentifierAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl SuiteEnvelopeConstructionIdentifier {
    /// Complete ordered array of all `3` closed [`SuiteEnvelopeConstructionIdentifier`] variants.
    pub const ALL: [Self; 3] = [
        Self::MlweEnvelope,
        Self::PairingElGamal,
        Self::AlternativeDDualMlweElGamal,
    ];

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MlweEnvelope => "mlwe_envelope",
            Self::PairingElGamal => "pairing_elgamal",
            Self::AlternativeDDualMlweElGamal => "dual_mlwe_elgamal_bls12_381",
        }
    }

    pub fn try_from_name(name: &str) -> SuiteEnvelopeConstructionIdentifierAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            CompatibilitySuiteDomain::EnvelopeConstruction,
            name,
        )
    }

    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::MlweEnvelope => 1,
            Self::PairingElGamal => 2,
            Self::AlternativeDDualMlweElGamal => 3,
        }
    }

    pub fn try_from_wire_code(wire_code: u8) -> SuiteEnvelopeConstructionIdentifierAdmissionReturn {
        admit_by_u8_wire_code(
            &Self::ALL,
            Self::wire_code,
            CompatibilitySuiteDomain::EnvelopeConstruction,
            wire_code,
        )
    }

    /// Checks whether `envelope_algebra` is a recipient delivery algebra compatible with this construction, refusing `Q17g` pairwise device-pairing algebras (`IC-05`, `CR-06`).
    #[must_use]
    pub const fn admits_envelope_algebra(
        self,
        envelope_algebra: EnvelopeAlgebraIdentifier,
    ) -> bool {
        if !envelope_algebra.is_recipient_delivery_algebra() {
            return false;
        }
        matches!(
            (self, envelope_algebra),
            (Self::MlweEnvelope, EnvelopeAlgebraIdentifier::ModuleLwe)
                | (
                    Self::PairingElGamal,
                    EnvelopeAlgebraIdentifier::ElGamalBls12_381
                        | EnvelopeAlgebraIdentifier::ElGamalBn254
                )
                | (
                    Self::AlternativeDDualMlweElGamal,
                    EnvelopeAlgebraIdentifier::DualModuleLweBls12_381
                )
        )
    }
}

impl TryFrom<&str> for SuiteEnvelopeConstructionIdentifier {
    type Error = CompatibilitySuiteError;
    fn try_from(value: &str) -> SuiteEnvelopeConstructionIdentifierAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for SuiteEnvelopeConstructionIdentifier {
    type Error = CompatibilitySuiteError;
    fn try_from(value: u8) -> SuiteEnvelopeConstructionIdentifierAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl SuiteProofConstructionIdentifier {
    /// Complete ordered array of all `3` closed [`SuiteProofConstructionIdentifier`] variants.
    pub const ALL: [Self; 3] = [
        Self::Lnp22Ve,
        Self::SchnorrFs,
        Self::AlternativeDDualLnp22Schnorr,
    ];

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Lnp22Ve => "lnp22_ve",
            Self::SchnorrFs => "schnorr_fs",
            Self::AlternativeDDualLnp22Schnorr => "dual_lnp22_schnorr_bls12_381",
        }
    }

    pub fn try_from_name(name: &str) -> SuiteProofConstructionIdentifierAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            CompatibilitySuiteDomain::ProofConstruction,
            name,
        )
    }

    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Lnp22Ve => 1,
            Self::SchnorrFs => 2,
            Self::AlternativeDDualLnp22Schnorr => 3,
        }
    }

    pub fn try_from_wire_code(wire_code: u8) -> SuiteProofConstructionIdentifierAdmissionReturn {
        admit_by_u8_wire_code(
            &Self::ALL,
            Self::wire_code,
            CompatibilitySuiteDomain::ProofConstruction,
            wire_code,
        )
    }

    /// Checks whether `verifier_form` is compatible with this proof construction (`IC-05`, `CR-06`).
    #[must_use]
    pub const fn admits_verifier_form(self, verifier_form: VerifierForm) -> bool {
        matches!(
            (self, verifier_form),
            (
                Self::Lnp22Ve,
                VerifierForm::Lnp22VeRegimeB | VerifierForm::Lnp22VeRegimeA
            ) | (
                Self::SchnorrFs,
                VerifierForm::SchnorrG2Direct | VerifierForm::SchnorrBn254G2FirstMessage
            ) | (
                Self::AlternativeDDualLnp22Schnorr,
                VerifierForm::AlternativeDConjunctiveRegimeB
                    | VerifierForm::AlternativeDConjunctiveRegimeA
            )
        )
    }
}

impl TryFrom<&str> for SuiteProofConstructionIdentifier {
    type Error = CompatibilitySuiteError;
    fn try_from(value: &str) -> SuiteProofConstructionIdentifierAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for SuiteProofConstructionIdentifier {
    type Error = CompatibilitySuiteError;
    fn try_from(value: u8) -> SuiteProofConstructionIdentifierAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl SuitePayloadCipherIdentifier {
    /// Complete ordered array of all closed [`SuitePayloadCipherIdentifier`] variants.
    pub const ALL: [Self; 1] = [Self::Aes256Ctr];

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Aes256Ctr => "aes_256_ctr",
        }
    }

    pub fn try_from_name(name: &str) -> SuitePayloadCipherIdentifierAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            CompatibilitySuiteDomain::PayloadCipher,
            name,
        )
    }

    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Aes256Ctr => 1,
        }
    }

    pub fn try_from_wire_code(wire_code: u8) -> SuitePayloadCipherIdentifierAdmissionReturn {
        admit_by_u8_wire_code(
            &Self::ALL,
            Self::wire_code,
            CompatibilitySuiteDomain::PayloadCipher,
            wire_code,
        )
    }
}

impl TryFrom<&str> for SuitePayloadCipherIdentifier {
    type Error = CompatibilitySuiteError;
    fn try_from(value: &str) -> SuitePayloadCipherIdentifierAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for SuitePayloadCipherIdentifier {
    type Error = CompatibilitySuiteError;
    fn try_from(value: u8) -> SuitePayloadCipherIdentifierAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl SuiteKdfIdentifier {
    /// Complete ordered array of both closed [`SuiteKdfIdentifier`] variants.
    pub const ALL: [Self; 2] = [Self::Kmac256, Self::Blake3Keyed];

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Kmac256 => "kmac256",
            Self::Blake3Keyed => "blake3_keyed",
        }
    }

    pub fn try_from_name(name: &str) -> SuiteKdfIdentifierAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            CompatibilitySuiteDomain::SuiteKdf,
            name,
        )
    }

    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Kmac256 => 1,
            Self::Blake3Keyed => 2,
        }
    }

    pub fn try_from_wire_code(wire_code: u8) -> SuiteKdfIdentifierAdmissionReturn {
        admit_by_u8_wire_code(
            &Self::ALL,
            Self::wire_code,
            CompatibilitySuiteDomain::SuiteKdf,
            wire_code,
        )
    }

    /// Returns `true` solely for Option H1 post-quantum capable [`SuiteKdfIdentifier::Kmac256`].
    #[must_use]
    pub const fn is_option_h1_post_quantum_capable(self) -> bool {
        matches!(self, Self::Kmac256)
    }

    /// Confines [`SuiteKdfIdentifier::Blake3Keyed`] strictly to classical pairing suites (`IC-05`, `CR-06`).
    #[must_use]
    pub const fn admits_capability_choice(
        self,
        capability_choice: AlgebraicCapabilityChoice,
    ) -> bool {
        match self {
            Self::Kmac256 => true,
            Self::Blake3Keyed => !capability_choice.uses_lattice_algebra(),
        }
    }
}

impl TryFrom<&str> for SuiteKdfIdentifier {
    type Error = CompatibilitySuiteError;
    fn try_from(value: &str) -> SuiteKdfIdentifierAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for SuiteKdfIdentifier {
    type Error = CompatibilitySuiteError;
    fn try_from(value: u8) -> SuiteKdfIdentifierAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
