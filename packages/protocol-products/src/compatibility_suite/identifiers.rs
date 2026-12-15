//! Closed domain, construction, collaborator, posture, and explicit-presence identifier implementations, boundary admissions, compatibility predicates, and projections for [`super`].

use crate::credential_forms::{AlgebraicCapabilityChoice, CredentialForm};
use crate::delivery_statements::VerifierForm;
use crate::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;

use super::interface::{
    CompatibilitySuiteDomain, CompatibilitySuiteDomainAdmissionReturn,
    CompatibilitySuiteEncodingVersion, CompatibilitySuiteEncodingVersionAdmissionReturn,
    InternalAdmissionReturn, SuiteEnvelopeConstructionIdentifier,
    SuiteEnvelopeConstructionIdentifierAdmissionReturn, SuiteKdfIdentifier,
    SuiteKdfIdentifierAdmissionReturn, SuiteKemConstructionIdentifier,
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

macro_rules! impl_closed_u8_identifier_admissions {
    ($ty:ty, $ret:ty, $domain:expr) => {
        impl $ty {
            /// Admits boundary text into its owning closed variant.
            pub fn try_from_name(name: &str) -> $ret {
                admit_by_name(&Self::ALL, Self::name, $domain, name)
            }

            /// Admits a boundary `u8` wire code into its owning closed variant.
            pub fn try_from_wire_code(wire_code: u8) -> $ret {
                admit_by_u8_wire_code(&Self::ALL, Self::wire_code, $domain, wire_code)
            }
        }

        impl TryFrom<&str> for $ty {
            type Error = CompatibilitySuiteError;
            fn try_from(value: &str) -> $ret {
                Self::try_from_name(value)
            }
        }

        impl TryFrom<u8> for $ty {
            type Error = CompatibilitySuiteError;
            fn try_from(value: u8) -> $ret {
                Self::try_from_wire_code(value)
            }
        }
    };
}

pub(super) use impl_closed_u8_identifier_admissions;

impl CompatibilitySuiteDomain {
    /// Complete ordered array of all `18` closed [`CompatibilitySuiteDomain`] variants.
    pub const ALL: [Self; 18] = [
        Self::Domain,
        Self::EncodingVersion,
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
            Self::EncodingVersion => "encoding_version",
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

    /// Distinct nonzero `u8` wire code (`1_u8..=18_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1,
            Self::EncodingVersion => 2,
            Self::KemConstruction => 3,
            Self::EnvelopeConstruction => 4,
            Self::ProofConstruction => 5,
            Self::PayloadCipher => 6,
            Self::SuiteKdf => 7,
            Self::CanonicalCodec => 8,
            Self::ChainForms => 9,
            Self::HashToScalar => 10,
            Self::TargetGroupEncoding => 11,
            Self::AuthorityPosture => 12,
            Self::UpstreamAttestationPresence => 13,
            Self::AdvisoryBacklinkPresence => 14,
            Self::CompatibilityStatementForm => 15,
            Self::ReleaseCompatibilitySetForm => 16,
            Self::DeploymentHashCardForm => 17,
            Self::ExtentWireWidth => 18,
        }
    }
}

impl_closed_u8_identifier_admissions!(
    CompatibilitySuiteDomain,
    CompatibilitySuiteDomainAdmissionReturn,
    CompatibilitySuiteDomain::Domain
);

impl CompatibilitySuiteEncodingVersion {
    /// Complete ordered array of all closed [`CompatibilitySuiteEncodingVersion`] variants.
    pub const ALL: [Self; 1] = [Self::V1];

    /// Total canonical lowercase snake-case spelling for this encoding version (`"v1"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::V1 => "v1",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::V1 => 1,
        }
    }
}

impl_closed_u8_identifier_admissions!(
    CompatibilitySuiteEncodingVersion,
    CompatibilitySuiteEncodingVersionAdmissionReturn,
    CompatibilitySuiteDomain::EncodingVersion
);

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

    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::C12Mp => 1,
            Self::Bb1DepthOne => 2,
            Self::AlternativeDDualC12MpBb1 => 3,
        }
    }

    /// Checks whether `credential_form` is compatible with this KEM construction (`IC-05@v2`, `CR-06@v2`).
    #[must_use]
    pub const fn admits_credential_form(self, credential_form: CredentialForm) -> bool {
        match self {
            Self::C12Mp => match credential_form {
                CredentialForm::C12MpCat5Asset | CredentialForm::C12MpCat3Asset => true,
                CredentialForm::BonehBoyenBls12_381Asset
                | CredentialForm::BonehBoyenBls12_381Entitlement
                | CredentialForm::BonehBoyenBn254Asset
                | CredentialForm::BonehBoyenBn254Entitlement
                | CredentialForm::AlternativeDDualEntitlement => false,
            },
            Self::Bb1DepthOne => match credential_form {
                CredentialForm::BonehBoyenBls12_381Asset
                | CredentialForm::BonehBoyenBls12_381Entitlement
                | CredentialForm::BonehBoyenBn254Asset
                | CredentialForm::BonehBoyenBn254Entitlement => true,
                CredentialForm::C12MpCat5Asset
                | CredentialForm::C12MpCat3Asset
                | CredentialForm::AlternativeDDualEntitlement => false,
            },
            Self::AlternativeDDualC12MpBb1 => match credential_form {
                CredentialForm::AlternativeDDualEntitlement => true,
                CredentialForm::C12MpCat5Asset
                | CredentialForm::C12MpCat3Asset
                | CredentialForm::BonehBoyenBls12_381Asset
                | CredentialForm::BonehBoyenBls12_381Entitlement
                | CredentialForm::BonehBoyenBn254Asset
                | CredentialForm::BonehBoyenBn254Entitlement => false,
            },
        }
    }
}

impl_closed_u8_identifier_admissions!(
    SuiteKemConstructionIdentifier,
    SuiteKemConstructionIdentifierAdmissionReturn,
    CompatibilitySuiteDomain::KemConstruction
);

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

    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::MlweEnvelope => 1,
            Self::PairingElGamal => 2,
            Self::AlternativeDDualMlweElGamal => 3,
        }
    }

    /// Checks whether `envelope_algebra` is a recipient delivery algebra compatible with this construction, refusing `Q17g` pairwise device-pairing algebras (`IC-05@v2`, `CR-06@v2`).
    #[must_use]
    pub const fn admits_envelope_algebra(
        self,
        envelope_algebra: EnvelopeAlgebraIdentifier,
    ) -> bool {
        if !envelope_algebra.is_recipient_delivery_algebra() {
            return false;
        }
        match self {
            Self::MlweEnvelope => match envelope_algebra {
                EnvelopeAlgebraIdentifier::ModuleLweCat5
                | EnvelopeAlgebraIdentifier::ModuleLweCat3 => true,
                EnvelopeAlgebraIdentifier::ElGamalBls12_381
                | EnvelopeAlgebraIdentifier::ElGamalBn254
                | EnvelopeAlgebraIdentifier::DualModuleLweBls12_381
                | EnvelopeAlgebraIdentifier::MlKem1024Pairwise
                | EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise => false,
            },
            Self::PairingElGamal => match envelope_algebra {
                EnvelopeAlgebraIdentifier::ElGamalBls12_381
                | EnvelopeAlgebraIdentifier::ElGamalBn254 => true,
                EnvelopeAlgebraIdentifier::ModuleLweCat5
                | EnvelopeAlgebraIdentifier::ModuleLweCat3
                | EnvelopeAlgebraIdentifier::DualModuleLweBls12_381
                | EnvelopeAlgebraIdentifier::MlKem1024Pairwise
                | EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise => false,
            },
            Self::AlternativeDDualMlweElGamal => match envelope_algebra {
                EnvelopeAlgebraIdentifier::DualModuleLweBls12_381 => true,
                EnvelopeAlgebraIdentifier::ModuleLweCat5
                | EnvelopeAlgebraIdentifier::ModuleLweCat3
                | EnvelopeAlgebraIdentifier::ElGamalBls12_381
                | EnvelopeAlgebraIdentifier::ElGamalBn254
                | EnvelopeAlgebraIdentifier::MlKem1024Pairwise
                | EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise => false,
            },
        }
    }
}

impl_closed_u8_identifier_admissions!(
    SuiteEnvelopeConstructionIdentifier,
    SuiteEnvelopeConstructionIdentifierAdmissionReturn,
    CompatibilitySuiteDomain::EnvelopeConstruction
);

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

    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Lnp22Ve => 1,
            Self::SchnorrFs => 2,
            Self::AlternativeDDualLnp22Schnorr => 3,
        }
    }

    /// Checks whether `verifier_form` is compatible with this proof construction (`IC-05@v2`, `CR-06@v2`).
    #[must_use]
    pub const fn admits_verifier_form(self, verifier_form: VerifierForm) -> bool {
        match self {
            Self::Lnp22Ve => match verifier_form {
                VerifierForm::Lnp22VeCat5RegimeB
                | VerifierForm::Lnp22VeCat5RegimeA
                | VerifierForm::Lnp22VeCat3RegimeB
                | VerifierForm::Lnp22VeCat3RegimeA => true,
                VerifierForm::SchnorrG2Direct
                | VerifierForm::SchnorrBn254G2FirstMessage
                | VerifierForm::AlternativeDConjunctiveRegimeB
                | VerifierForm::AlternativeDConjunctiveRegimeA => false,
            },
            Self::SchnorrFs => match verifier_form {
                VerifierForm::SchnorrG2Direct | VerifierForm::SchnorrBn254G2FirstMessage => true,
                VerifierForm::Lnp22VeCat5RegimeB
                | VerifierForm::Lnp22VeCat5RegimeA
                | VerifierForm::Lnp22VeCat3RegimeB
                | VerifierForm::Lnp22VeCat3RegimeA
                | VerifierForm::AlternativeDConjunctiveRegimeB
                | VerifierForm::AlternativeDConjunctiveRegimeA => false,
            },
            Self::AlternativeDDualLnp22Schnorr => match verifier_form {
                VerifierForm::AlternativeDConjunctiveRegimeB
                | VerifierForm::AlternativeDConjunctiveRegimeA => true,
                VerifierForm::SchnorrG2Direct
                | VerifierForm::SchnorrBn254G2FirstMessage
                | VerifierForm::Lnp22VeCat5RegimeB
                | VerifierForm::Lnp22VeCat5RegimeA
                | VerifierForm::Lnp22VeCat3RegimeB
                | VerifierForm::Lnp22VeCat3RegimeA => false,
            },
        }
    }
}

impl_closed_u8_identifier_admissions!(
    SuiteProofConstructionIdentifier,
    SuiteProofConstructionIdentifierAdmissionReturn,
    CompatibilitySuiteDomain::ProofConstruction
);

impl SuitePayloadCipherIdentifier {
    /// Complete ordered array of all closed [`SuitePayloadCipherIdentifier`] variants.
    pub const ALL: [Self; 1] = [Self::Aes256Ctr];

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Aes256Ctr => "aes_256_ctr",
        }
    }

    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Aes256Ctr => 1,
        }
    }
}

impl_closed_u8_identifier_admissions!(
    SuitePayloadCipherIdentifier,
    SuitePayloadCipherIdentifierAdmissionReturn,
    CompatibilitySuiteDomain::PayloadCipher
);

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

    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Kmac256 => 1,
            Self::Blake3Keyed => 2,
        }
    }

    /// Returns `true` solely for Option H1 post-quantum capable [`SuiteKdfIdentifier::Kmac256`].
    #[must_use]
    pub const fn is_option_h1_post_quantum_capable(self) -> bool {
        match self {
            Self::Kmac256 => true,
            Self::Blake3Keyed => false,
        }
    }

    /// Confines [`SuiteKdfIdentifier::Blake3Keyed`] strictly to classical pairing suites (`IC-05@v2`, `CR-06@v2`).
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

impl_closed_u8_identifier_admissions!(
    SuiteKdfIdentifier,
    SuiteKdfIdentifierAdmissionReturn,
    CompatibilitySuiteDomain::SuiteKdf
);
