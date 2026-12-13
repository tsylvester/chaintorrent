//! Closed domain, verifier-form, statement-version, and delivery-purpose identifier implementations and boundary admissions for [`super`].

use crate::credential_forms::{AlgebraicCapabilityChoice, CredentialForm, WitnessOrigin};
use crate::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;

use super::interface::{
    DeliveryPurpose, DeliveryPurposeAdmissionReturn, DeliveryStatementVersion,
    DeliveryStatementVersionAdmissionReturn, DeliveryStatementsDomain,
    DeliveryStatementsDomainAdmissionReturn, InternalAdmissionReturn, VerifierForm,
    VerifierFormAdmissionReturn,
};
use super::interface_error::DeliveryStatementsError;

pub(super) fn admit_by_name<T: Copy>(
    all: &[T],
    name_of: fn(T) -> &'static str,
    domain: DeliveryStatementsDomain,
    candidate: &str,
) -> InternalAdmissionReturn<T> {
    for &variant in all {
        if name_of(variant) == candidate {
            return Ok(variant);
        }
    }
    Err(DeliveryStatementsError::UnknownIdentifierName {
        domain,
        unrecognized_name: candidate.to_owned(),
    })
}

pub(super) fn admit_by_u8_wire_code<T: Copy>(
    all: &[T],
    code_of: fn(T) -> u8,
    domain: DeliveryStatementsDomain,
    wire_code: u8,
) -> InternalAdmissionReturn<T> {
    for &variant in all {
        if code_of(variant) == wire_code {
            return Ok(variant);
        }
    }
    Err(DeliveryStatementsError::UnknownU8WireCode { domain, wire_code })
}

pub(super) fn admit_by_u16_wire_code<T: Copy>(
    all: &[T],
    code_of: fn(T) -> u16,
    domain: DeliveryStatementsDomain,
    wire_code: u16,
) -> InternalAdmissionReturn<T> {
    for &variant in all {
        if code_of(variant) == wire_code {
            return Ok(variant);
        }
    }
    Err(DeliveryStatementsError::UnknownU16WireCode { domain, wire_code })
}

impl DeliveryStatementsDomain {
    /// Complete ordered array of all six closed [`DeliveryStatementsDomain`] variants.
    pub const ALL: [Self; 6] = [
        Self::Domain,
        Self::VerifierForm,
        Self::DeliveryStatementVersion,
        Self::DeliveryPurpose,
        Self::DeliveryStatementForm,
        Self::DeliveryProofForm,
    ];

    /// Total canonical lowercase snake-case spelling for this domain identifier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::VerifierForm => "verifier_form",
            Self::DeliveryStatementVersion => "delivery_statement_version",
            Self::DeliveryPurpose => "delivery_purpose",
            Self::DeliveryStatementForm => "delivery_statement_form",
            Self::DeliveryProofForm => "delivery_proof_form",
        }
    }

    /// Admits boundary text into [`DeliveryStatementsDomain`].
    pub fn try_from_name(name: &str) -> DeliveryStatementsDomainAdmissionReturn {
        admit_by_name(&Self::ALL, Self::name, Self::Domain, name)
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=6_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1,
            Self::VerifierForm => 2,
            Self::DeliveryStatementVersion => 3,
            Self::DeliveryPurpose => 4,
            Self::DeliveryStatementForm => 5,
            Self::DeliveryProofForm => 6,
        }
    }

    /// Admits a boundary `u8` wire code into [`DeliveryStatementsDomain`].
    pub fn try_from_wire_code(wire_code: u8) -> DeliveryStatementsDomainAdmissionReturn {
        admit_by_u8_wire_code(&Self::ALL, Self::wire_code, Self::Domain, wire_code)
    }
}

impl TryFrom<&str> for DeliveryStatementsDomain {
    type Error = DeliveryStatementsError;

    fn try_from(value: &str) -> DeliveryStatementsDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for DeliveryStatementsDomain {
    type Error = DeliveryStatementsError;

    fn try_from(value: u8) -> DeliveryStatementsDomainAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl VerifierForm {
    /// Complete ordered array of all six closed [`VerifierForm`] variants.
    pub const ALL: [Self; 6] = [
        Self::SchnorrG2Direct,
        Self::SchnorrBn254G2FirstMessage,
        Self::Lnp22VeRegimeB,
        Self::Lnp22VeRegimeA,
        Self::AlternativeDConjunctiveRegimeB,
        Self::AlternativeDConjunctiveRegimeA,
    ];

    /// Total canonical lowercase snake-case spelling for this verifier form.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SchnorrG2Direct => "schnorr_g2_direct",
            Self::SchnorrBn254G2FirstMessage => "schnorr_bn254_g2_first_message",
            Self::Lnp22VeRegimeB => "lnp22_ve_regime_b",
            Self::Lnp22VeRegimeA => "lnp22_ve_regime_a",
            Self::AlternativeDConjunctiveRegimeB => "alternative_d_conjunctive_regime_b",
            Self::AlternativeDConjunctiveRegimeA => "alternative_d_conjunctive_regime_a",
        }
    }

    /// Admits boundary text into [`VerifierForm`].
    pub fn try_from_name(name: &str) -> VerifierFormAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            DeliveryStatementsDomain::VerifierForm,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=6_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::SchnorrG2Direct => 1,
            Self::SchnorrBn254G2FirstMessage => 2,
            Self::Lnp22VeRegimeB => 3,
            Self::Lnp22VeRegimeA => 4,
            Self::AlternativeDConjunctiveRegimeB => 5,
            Self::AlternativeDConjunctiveRegimeA => 6,
        }
    }

    /// Admits a boundary `u8` wire code into [`VerifierForm`].
    pub fn try_from_wire_code(wire_code: u8) -> VerifierFormAdmissionReturn {
        admit_by_u8_wire_code(
            &Self::ALL,
            Self::wire_code,
            DeliveryStatementsDomain::VerifierForm,
            wire_code,
        )
    }

    /// Projects the owning [`DeliveryStatementVersion`].
    #[must_use]
    pub const fn statement_version(self) -> DeliveryStatementVersion {
        match self {
            Self::SchnorrG2Direct | Self::SchnorrBn254G2FirstMessage => {
                DeliveryStatementVersion::ChainedSchnorr
            }
            Self::Lnp22VeRegimeB | Self::Lnp22VeRegimeA => DeliveryStatementVersion::UnchainedLnp22,
            Self::AlternativeDConjunctiveRegimeB | Self::AlternativeDConjunctiveRegimeA => {
                DeliveryStatementVersion::AlternativeDConjunctive
            }
        }
    }

    /// Projects the owning [`AlgebraicCapabilityChoice`].
    #[must_use]
    pub const fn capability_choice(self) -> AlgebraicCapabilityChoice {
        match self {
            Self::SchnorrG2Direct => AlgebraicCapabilityChoice::Bls12_381,
            Self::SchnorrBn254G2FirstMessage => AlgebraicCapabilityChoice::Bn254,
            Self::Lnp22VeRegimeB | Self::Lnp22VeRegimeA => AlgebraicCapabilityChoice::ModuleLweCat5,
            Self::AlternativeDConjunctiveRegimeB | Self::AlternativeDConjunctiveRegimeA => {
                AlgebraicCapabilityChoice::DualModuleLweBls12_381
            }
        }
    }

    /// Projects the recipient [`EnvelopeAlgebraIdentifier`].
    #[must_use]
    pub const fn envelope_algebra(self) -> EnvelopeAlgebraIdentifier {
        match self {
            Self::SchnorrG2Direct => EnvelopeAlgebraIdentifier::ElGamalBls12_381,
            Self::SchnorrBn254G2FirstMessage => EnvelopeAlgebraIdentifier::ElGamalBn254,
            Self::Lnp22VeRegimeB | Self::Lnp22VeRegimeA => EnvelopeAlgebraIdentifier::ModuleLwe,
            Self::AlternativeDConjunctiveRegimeB | Self::AlternativeDConjunctiveRegimeA => {
                EnvelopeAlgebraIdentifier::DualModuleLweBls12_381
            }
        }
    }

    /// Checks whether `credential_form` is compatible with this verifier form (`CR-09`, `S32`).
    #[must_use]
    pub const fn admits_credential_form(self, credential_form: CredentialForm) -> bool {
        matches!(
            (self, credential_form),
            (
                Self::SchnorrG2Direct,
                CredentialForm::BonehBoyenBls12_381Asset
                    | CredentialForm::BonehBoyenBls12_381Entitlement
            ) | (
                Self::SchnorrBn254G2FirstMessage,
                CredentialForm::BonehBoyenBn254Asset | CredentialForm::BonehBoyenBn254Entitlement
            ) | (
                Self::Lnp22VeRegimeB | Self::Lnp22VeRegimeA,
                CredentialForm::C12MpAsset
            ) | (
                Self::AlternativeDConjunctiveRegimeB | Self::AlternativeDConjunctiveRegimeA,
                CredentialForm::AlternativeDDualEntitlement
            )
        )
    }

    /// Returns `true` when this verifier executes an `LNP22` `ABDLOP` lattice verification leg.
    #[must_use]
    pub const fn uses_lattice_verifier(self) -> bool {
        matches!(
            self,
            Self::Lnp22VeRegimeB
                | Self::Lnp22VeRegimeA
                | Self::AlternativeDConjunctiveRegimeB
                | Self::AlternativeDConjunctiveRegimeA
        )
    }

    /// Returns `true` when this verifier executes a pairing Schnorr verification leg.
    #[must_use]
    pub const fn uses_pairing_verifier(self) -> bool {
        matches!(
            self,
            Self::SchnorrG2Direct
                | Self::SchnorrBn254G2FirstMessage
                | Self::AlternativeDConjunctiveRegimeB
                | Self::AlternativeDConjunctiveRegimeA
        )
    }

    /// Returns `true` when this verifier is an `Alternative D` conjunctive (`BLS12-381` + `LNP22`) hybrid (`S32`).
    #[must_use]
    pub const fn is_conjunctive_hybrid(self) -> bool {
        matches!(
            self,
            Self::AlternativeDConjunctiveRegimeB | Self::AlternativeDConjunctiveRegimeA
        )
    }

    /// Returns `true` solely for [`VerifierForm::SchnorrBn254G2FirstMessage`], which carries three `EIP-197` `G2` first messages.
    #[must_use]
    pub const fn requires_g2_first_messages(self) -> bool {
        matches!(self, Self::SchnorrBn254G2FirstMessage)
    }

    /// Returns `true` for statistically binding `Regime A` lattice and conjunctive verifiers.
    #[must_use]
    pub const fn is_statistically_binding_regime_a(self) -> bool {
        matches!(
            self,
            Self::Lnp22VeRegimeA | Self::AlternativeDConjunctiveRegimeA
        )
    }
}

impl TryFrom<&str> for VerifierForm {
    type Error = DeliveryStatementsError;

    fn try_from(value: &str) -> VerifierFormAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for VerifierForm {
    type Error = DeliveryStatementsError;

    fn try_from(value: u8) -> VerifierFormAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl DeliveryStatementVersion {
    /// Complete ordered array of all three closed [`DeliveryStatementVersion`] variants.
    pub const ALL: [Self; 3] = [
        Self::ChainedSchnorr,
        Self::UnchainedLnp22,
        Self::AlternativeDConjunctive,
    ];

    /// Total canonical lowercase snake-case spelling for this statement version.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ChainedSchnorr => "chained_schnorr",
            Self::UnchainedLnp22 => "unchained_lnp22",
            Self::AlternativeDConjunctive => "alternative_d_conjunctive",
        }
    }

    /// Admits boundary text into [`DeliveryStatementVersion`].
    pub fn try_from_name(name: &str) -> DeliveryStatementVersionAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            DeliveryStatementsDomain::DeliveryStatementVersion,
            name,
        )
    }

    /// Distinct nonzero `u16` wire code (`0x0001_u16..=0x0003_u16`).
    #[must_use]
    pub const fn wire_code(self) -> u16 {
        match self {
            Self::ChainedSchnorr => 0x0001,
            Self::UnchainedLnp22 => 0x0002,
            Self::AlternativeDConjunctive => 0x0003,
        }
    }

    /// Admits a boundary `u16` wire code into [`DeliveryStatementVersion`].
    pub fn try_from_wire_code(wire_code: u16) -> DeliveryStatementVersionAdmissionReturn {
        admit_by_u16_wire_code(
            &Self::ALL,
            Self::wire_code,
            DeliveryStatementsDomain::DeliveryStatementVersion,
            wire_code,
        )
    }

    /// Returns `true` solely on [`DeliveryStatementVersion::AlternativeDConjunctive`] (`S32`).
    #[must_use]
    pub const fn carries_shared_t3_context_digest(self) -> bool {
        matches!(self, Self::AlternativeDConjunctive)
    }

    /// Returns `true` when this statement version chains a stored prior envelope `E_o` for `purpose`.
    #[must_use]
    pub const fn chains_previous_envelope_for_purpose(self, purpose: DeliveryPurpose) -> bool {
        match self {
            Self::ChainedSchnorr | Self::AlternativeDConjunctive => {
                purpose.chains_previous_envelope_in_schnorr()
            }
            Self::UnchainedLnp22 => false,
        }
    }
}

impl TryFrom<&str> for DeliveryStatementVersion {
    type Error = DeliveryStatementsError;

    fn try_from(value: &str) -> DeliveryStatementVersionAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u16> for DeliveryStatementVersion {
    type Error = DeliveryStatementsError;

    fn try_from(value: u16) -> DeliveryStatementVersionAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl DeliveryPurpose {
    /// Complete ordered array of all four closed [`DeliveryPurpose`] variants in specification order (`1..=4`).
    pub const ALL: [Self; 4] = [Self::Mint, Self::Resale, Self::Grant, Self::Replacement];

    /// Total canonical lowercase snake-case spelling for this delivery purpose.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Mint => "mint",
            Self::Resale => "resale",
            Self::Grant => "grant",
            Self::Replacement => "replacement",
        }
    }

    /// Admits boundary text into [`DeliveryPurpose`].
    pub fn try_from_name(name: &str) -> DeliveryPurposeAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            DeliveryStatementsDomain::DeliveryPurpose,
            name,
        )
    }

    /// Distinct nonzero `u16` wire code (`1_u16..=4_u16`).
    #[must_use]
    pub const fn wire_code(self) -> u16 {
        match self {
            Self::Mint => 1,
            Self::Resale => 2,
            Self::Grant => 3,
            Self::Replacement => 4,
        }
    }

    /// Admits a boundary `u16` wire code into [`DeliveryPurpose`].
    pub fn try_from_wire_code(wire_code: u16) -> DeliveryPurposeAdmissionReturn {
        admit_by_u16_wire_code(
            &Self::ALL,
            Self::wire_code,
            DeliveryStatementsDomain::DeliveryPurpose,
            wire_code,
        )
    }

    /// Projects the required [`WitnessOrigin`] (`MintIssuance` for `Mint`/`Replacement`; `TransferReissue` for `Resale`/`Grant`).
    #[must_use]
    pub const fn witness_origin(self) -> WitnessOrigin {
        match self {
            Self::Mint | Self::Replacement => WitnessOrigin::MintIssuance,
            Self::Resale | Self::Grant => WitnessOrigin::TransferReissue,
        }
    }

    /// Returns `true` when pairing/conjunctive statements chain a prior envelope `E_o` (`Resale` and `Grant`).
    #[must_use]
    pub const fn chains_previous_envelope_in_schnorr(self) -> bool {
        matches!(self, Self::Resale | Self::Grant)
    }

    /// Returns `true` solely for [`DeliveryPurpose::Grant`], which requires `IdentityScope::AssetScope` (`CD-08`).
    #[must_use]
    pub const fn requires_asset_identity_scope(self) -> bool {
        matches!(self, Self::Grant)
    }

    /// Returns `true` solely for [`DeliveryPurpose::Grant`], which requires `source_entitlement != target_entitlement`.
    #[must_use]
    pub const fn requires_distinct_entitlements(self) -> bool {
        matches!(self, Self::Grant)
    }

    /// Returns `true` for `Resale` and `Grant`, which require `author_principal != recipient_principal`.
    #[must_use]
    pub const fn requires_distinct_principals(self) -> bool {
        matches!(self, Self::Resale | Self::Grant)
    }

    /// Returns `true` for `Mint` and `Grant`, which record `new_interval == 0`.
    #[must_use]
    pub const fn records_genesis_new_interval(self) -> bool {
        matches!(self, Self::Mint | Self::Grant)
    }
}

impl TryFrom<&str> for DeliveryPurpose {
    type Error = DeliveryStatementsError;

    fn try_from(value: &str) -> DeliveryPurposeAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u16> for DeliveryPurpose {
    type Error = DeliveryStatementsError;

    fn try_from(value: u16) -> DeliveryPurposeAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
