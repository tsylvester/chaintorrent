//! Closed declaration identifier implementations, boundary text and `u8` wire-code admissions, member projections, and operation posture methods for [`super`].

use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteEnvelopeConstructionIdentifier,
    SuiteHashToScalarIdentifier, SuiteKemConstructionIdentifier, SuiteProofConstructionIdentifier,
    SuiteTargetGroupEncodingIdentifier,
};
use protocol_products::credential_forms::{AlgebraicCapabilityChoice, IdentityScope};
use protocol_products::delivery_statements::{DeliveryPurpose, DeliveryStatementVersion};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeSecretKeyFormDescriptor,
};

use super::interface::{
    DeliveryProofChainingMode, DeliveryProofCrashRepetitionPolicy, DeliveryProofDeclarationDomain,
    DeliveryProofDeclarationDomainAdmissionReturn, DeliveryProofIdentifier,
    DeliveryProofIdentifierAdmissionReturn, DeliveryProofOperationKind,
    DeliveryProofOperationKindAdmissionReturn, DeliveryProofSoundnessMode, InternalAdmissionReturn,
};
use super::interface_declarations::DeliveryProofDeclarationError;

pub(super) fn admit_by_name<T: Copy>(
    all: &[T],
    name_of: fn(T) -> &'static str,
    domain: DeliveryProofDeclarationDomain,
    candidate: &str,
) -> InternalAdmissionReturn<T> {
    for &variant in all {
        if name_of(variant) == candidate {
            return Ok(variant);
        }
    }
    Err(DeliveryProofDeclarationError::UnknownIdentifierName {
        domain,
        unrecognized_name: candidate.to_owned(),
    })
}

pub(super) fn admit_by_wire_code<T: Copy>(
    all: &[T],
    code_of: fn(T) -> u8,
    domain: DeliveryProofDeclarationDomain,
    wire_code: u8,
) -> InternalAdmissionReturn<T> {
    for &variant in all {
        if code_of(variant) == wire_code {
            return Ok(variant);
        }
    }
    Err(DeliveryProofDeclarationError::UnknownWireCode { domain, wire_code })
}

macro_rules! impl_closed_u8_identifier_admissions {
    ($ty:ty, $ret:ty, $domain:expr) => {
        impl $ty {
            /// Admits boundary text into its owning closed variant.
            pub fn try_from_name(name: &str) -> $ret {
                admit_by_name(&Self::ALL, Self::name, $domain, name)
            }

            /// Admits a boundary `u8` wire code into its owning closed variant (`0_u8` reserved and refused).
            pub fn try_from_wire_code(wire_code: u8) -> $ret {
                admit_by_wire_code(&Self::ALL, Self::wire_code, $domain, wire_code)
            }
        }

        impl TryFrom<&str> for $ty {
            type Error = DeliveryProofDeclarationError;

            fn try_from(value: &str) -> $ret {
                Self::try_from_name(value)
            }
        }

        impl TryFrom<u8> for $ty {
            type Error = DeliveryProofDeclarationError;

            fn try_from(value: u8) -> $ret {
                Self::try_from_wire_code(value)
            }
        }
    };
}

pub(super) use impl_closed_u8_identifier_admissions;

impl DeliveryProofDeclarationDomain {
    /// Complete ordered array of all eleven closed [`DeliveryProofDeclarationDomain`] variants.
    pub const ALL: [Self; 11] = [
        Self::Domain,
        Self::MemberIdentifier,
        Self::OperationKind,
        Self::ChainingMode,
        Self::SoundnessMode,
        Self::FinalityPosture,
        Self::CrashRepetitionPolicy,
        Self::InputSlot,
        Self::CrossSlotRelation,
        Self::InheritedProperty,
        Self::CollaboratorRole,
    ];

    /// Total canonical lowercase snake-case spelling for this domain identifier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::MemberIdentifier => "delivery_proof_member",
            Self::OperationKind => "delivery_proof_operation",
            Self::ChainingMode => "delivery_proof_chaining_mode",
            Self::SoundnessMode => "delivery_proof_soundness_mode",
            Self::FinalityPosture => "delivery_proof_finality_posture",
            Self::CrashRepetitionPolicy => "delivery_proof_crash_repetition_policy",
            Self::InputSlot => "delivery_proof_input_slot",
            Self::CrossSlotRelation => "delivery_proof_cross_slot_relation",
            Self::InheritedProperty => "delivery_proof_inherited_property",
            Self::CollaboratorRole => "delivery_proof_collaborator_role",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=11_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1,
            Self::MemberIdentifier => 2,
            Self::OperationKind => 3,
            Self::ChainingMode => 4,
            Self::SoundnessMode => 5,
            Self::FinalityPosture => 6,
            Self::CrashRepetitionPolicy => 7,
            Self::InputSlot => 8,
            Self::CrossSlotRelation => 9,
            Self::InheritedProperty => 10,
            Self::CollaboratorRole => 11,
        }
    }
}

impl_closed_u8_identifier_admissions!(
    DeliveryProofDeclarationDomain,
    DeliveryProofDeclarationDomainAdmissionReturn,
    DeliveryProofDeclarationDomain::Domain
);

impl DeliveryProofIdentifier {
    /// Complete ordered array of all seven closed [`DeliveryProofIdentifier`] variants.
    pub const ALL: [Self; 7] = [
        Self::Lnp22VeCat5,
        Self::Lnp22VeCat3,
        Self::DualLnp22SchnorrBls12_381,
        Self::SchnorrBls12_381Arkworks,
        Self::SchnorrBls12_381Halo2curves,
        Self::SchnorrBn254Arkworks,
        Self::SchnorrBn254Halo2curves,
    ];

    /// Total canonical lowercase snake-case spelling for this selectable proof member.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Lnp22VeCat5 => "lnp22_ve_cat5",
            Self::Lnp22VeCat3 => "lnp22_ve_cat3",
            Self::DualLnp22SchnorrBls12_381 => "dual_lnp22_schnorr_bls12_381",
            Self::SchnorrBls12_381Arkworks => "schnorr_bls12_381_arkworks",
            Self::SchnorrBls12_381Halo2curves => "schnorr_bls12_381_halo2curves",
            Self::SchnorrBn254Arkworks => "schnorr_bn254_arkworks",
            Self::SchnorrBn254Halo2curves => "schnorr_bn254_halo2curves",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=7_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Lnp22VeCat5 => 1,
            Self::Lnp22VeCat3 => 2,
            Self::DualLnp22SchnorrBls12_381 => 3,
            Self::SchnorrBls12_381Arkworks => 4,
            Self::SchnorrBls12_381Halo2curves => 5,
            Self::SchnorrBn254Arkworks => 6,
            Self::SchnorrBn254Halo2curves => 7,
        }
    }

    /// Projects the vendor-free [`AlgebraicCapabilityChoice`] governed by this member.
    #[must_use]
    pub const fn capability_choice(self) -> AlgebraicCapabilityChoice {
        match self {
            Self::Lnp22VeCat5 => AlgebraicCapabilityChoice::ModuleLweCat5,
            Self::Lnp22VeCat3 => AlgebraicCapabilityChoice::ModuleLweCat3,
            Self::DualLnp22SchnorrBls12_381 => AlgebraicCapabilityChoice::DualModuleLweBls12_381,
            Self::SchnorrBls12_381Arkworks | Self::SchnorrBls12_381Halo2curves => {
                AlgebraicCapabilityChoice::Bls12_381
            }
            Self::SchnorrBn254Arkworks | Self::SchnorrBn254Halo2curves => {
                AlgebraicCapabilityChoice::Bn254
            }
        }
    }

    /// Projects the recipient [`EnvelopeAlgebraIdentifier`] governed by this member.
    #[must_use]
    pub const fn envelope_algebra(self) -> EnvelopeAlgebraIdentifier {
        match self {
            Self::Lnp22VeCat5 => EnvelopeAlgebraIdentifier::ModuleLweCat5,
            Self::Lnp22VeCat3 => EnvelopeAlgebraIdentifier::ModuleLweCat3,
            Self::DualLnp22SchnorrBls12_381 => EnvelopeAlgebraIdentifier::DualModuleLweBls12_381,
            Self::SchnorrBls12_381Arkworks | Self::SchnorrBls12_381Halo2curves => {
                EnvelopeAlgebraIdentifier::ElGamalBls12_381
            }
            Self::SchnorrBn254Arkworks | Self::SchnorrBn254Halo2curves => {
                EnvelopeAlgebraIdentifier::ElGamalBn254
            }
        }
    }

    /// Projects the [`DeliveryStatementVersion`] emitted and verified by this member.
    #[must_use]
    pub const fn statement_version(self) -> DeliveryStatementVersion {
        match self {
            Self::Lnp22VeCat5 | Self::Lnp22VeCat3 => DeliveryStatementVersion::UnchainedLnp22,
            Self::DualLnp22SchnorrBls12_381 => DeliveryStatementVersion::AlternativeDConjunctive,
            Self::SchnorrBls12_381Arkworks
            | Self::SchnorrBls12_381Halo2curves
            | Self::SchnorrBn254Arkworks
            | Self::SchnorrBn254Halo2curves => DeliveryStatementVersion::ChainedSchnorr,
        }
    }

    /// Projects the compatible [`SuiteKemConstructionIdentifier`].
    #[must_use]
    pub const fn kem_construction(self) -> SuiteKemConstructionIdentifier {
        match self {
            Self::Lnp22VeCat5 | Self::Lnp22VeCat3 => SuiteKemConstructionIdentifier::C12Mp,
            Self::DualLnp22SchnorrBls12_381 => {
                SuiteKemConstructionIdentifier::AlternativeDDualC12MpBb1
            }
            Self::SchnorrBls12_381Arkworks
            | Self::SchnorrBls12_381Halo2curves
            | Self::SchnorrBn254Arkworks
            | Self::SchnorrBn254Halo2curves => SuiteKemConstructionIdentifier::Bb1DepthOne,
        }
    }

    /// Projects the compatible [`SuiteEnvelopeConstructionIdentifier`].
    #[must_use]
    pub const fn envelope_construction(self) -> SuiteEnvelopeConstructionIdentifier {
        match self {
            Self::Lnp22VeCat5 | Self::Lnp22VeCat3 => {
                SuiteEnvelopeConstructionIdentifier::MlweEnvelope
            }
            Self::DualLnp22SchnorrBls12_381 => {
                SuiteEnvelopeConstructionIdentifier::AlternativeDDualMlweElGamal
            }
            Self::SchnorrBls12_381Arkworks
            | Self::SchnorrBls12_381Halo2curves
            | Self::SchnorrBn254Arkworks
            | Self::SchnorrBn254Halo2curves => SuiteEnvelopeConstructionIdentifier::PairingElGamal,
        }
    }

    /// Projects the compatible [`SuiteProofConstructionIdentifier`].
    #[must_use]
    pub const fn proof_construction(self) -> SuiteProofConstructionIdentifier {
        match self {
            Self::Lnp22VeCat5 | Self::Lnp22VeCat3 => SuiteProofConstructionIdentifier::Lnp22Ve,
            Self::DualLnp22SchnorrBls12_381 => {
                SuiteProofConstructionIdentifier::AlternativeDDualLnp22Schnorr
            }
            Self::SchnorrBls12_381Arkworks
            | Self::SchnorrBls12_381Halo2curves
            | Self::SchnorrBn254Arkworks
            | Self::SchnorrBn254Halo2curves => SuiteProofConstructionIdentifier::SchnorrFs,
        }
    }

    /// Projects the [`CompatibilityStatementFormDescriptor`] owning this member's capability choice.
    #[must_use]
    pub const fn compatibility_statement_form(self) -> CompatibilityStatementFormDescriptor {
        CompatibilityStatementFormDescriptor::from_capability_choice(self.capability_choice())
    }

    /// Projects the [`DeliveryProofChainingMode`] of this member.
    #[must_use]
    pub const fn chaining_mode(self) -> DeliveryProofChainingMode {
        match self {
            Self::Lnp22VeCat5 | Self::Lnp22VeCat3 => DeliveryProofChainingMode::OneStepUnchainedEn,
            Self::DualLnp22SchnorrBls12_381 => {
                DeliveryProofChainingMode::ConjunctiveHybridSharedT3Context
            }
            Self::SchnorrBls12_381Arkworks
            | Self::SchnorrBls12_381Halo2curves
            | Self::SchnorrBn254Arkworks
            | Self::SchnorrBn254Halo2curves => {
                DeliveryProofChainingMode::PreviousEnvelopeEoChainedTransfer
            }
        }
    }

    /// Projects the [`DeliveryProofSoundnessMode`] of this member.
    #[must_use]
    pub const fn soundness_mode(self) -> DeliveryProofSoundnessMode {
        match self {
            Self::Lnp22VeCat5 | Self::Lnp22VeCat3 => {
                DeliveryProofSoundnessMode::QromExactLnp22ZeroOuterRepetition
            }
            Self::DualLnp22SchnorrBls12_381 => {
                DeliveryProofSoundnessMode::ConjunctiveQromLnp22AndRomSchnorr
            }
            Self::SchnorrBls12_381Arkworks
            | Self::SchnorrBls12_381Halo2curves
            | Self::SchnorrBn254Arkworks
            | Self::SchnorrBn254Halo2curves => {
                DeliveryProofSoundnessMode::ClassicalRomPairingSchnorr
            }
        }
    }

    /// Reports whether this member executes an `LNP22` `Module-LWE` lattice prover leg.
    #[must_use]
    pub const fn uses_lattice_prover(self) -> bool {
        match self {
            Self::Lnp22VeCat5 | Self::Lnp22VeCat3 | Self::DualLnp22SchnorrBls12_381 => true,
            Self::SchnorrBls12_381Arkworks
            | Self::SchnorrBls12_381Halo2curves
            | Self::SchnorrBn254Arkworks
            | Self::SchnorrBn254Halo2curves => false,
        }
    }

    /// Reports whether this member executes a bilinear-pairing Schnorr prover leg.
    #[must_use]
    pub const fn uses_pairing_prover(self) -> bool {
        match self {
            Self::DualLnp22SchnorrBls12_381
            | Self::SchnorrBls12_381Arkworks
            | Self::SchnorrBls12_381Halo2curves
            | Self::SchnorrBn254Arkworks
            | Self::SchnorrBn254Halo2curves => true,
            Self::Lnp22VeCat5 | Self::Lnp22VeCat3 => false,
        }
    }

    /// Projects the required pairing [`SuiteHashToScalarIdentifier`] (`None` on pure-PQ lattice members).
    #[must_use]
    pub const fn hash_to_scalar(self) -> Option<SuiteHashToScalarIdentifier> {
        match self {
            Self::Lnp22VeCat5 | Self::Lnp22VeCat3 => None,
            Self::DualLnp22SchnorrBls12_381 => Some(SuiteHashToScalarIdentifier::CShake256Wide),
            Self::SchnorrBls12_381Arkworks
            | Self::SchnorrBls12_381Halo2curves
            | Self::SchnorrBn254Arkworks
            | Self::SchnorrBn254Halo2curves => Some(SuiteHashToScalarIdentifier::Keccak256),
        }
    }

    /// Projects the required pairing [`SuiteTargetGroupEncodingIdentifier`] (`None` on pure-PQ lattice members).
    #[must_use]
    pub const fn target_group_encoding(self) -> Option<SuiteTargetGroupEncodingIdentifier> {
        match self {
            Self::Lnp22VeCat5 | Self::Lnp22VeCat3 => None,
            Self::DualLnp22SchnorrBls12_381
            | Self::SchnorrBls12_381Arkworks
            | Self::SchnorrBls12_381Halo2curves => {
                Some(SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537)
            }
            Self::SchnorrBn254Arkworks | Self::SchnorrBn254Halo2curves => {
                Some(SuiteTargetGroupEncodingIdentifier::Bn254Eip197)
            }
        }
    }

    /// Projects the required [`EnvelopeSecretKeyFormDescriptor`] on `ProveTransfer` (`None` on `1`-step unchained `LNP22`).
    #[must_use]
    pub const fn author_secret_key_form_on_transfer(
        self,
    ) -> Option<EnvelopeSecretKeyFormDescriptor> {
        match self {
            Self::Lnp22VeCat5 | Self::Lnp22VeCat3 => None,
            Self::DualLnp22SchnorrBls12_381
            | Self::SchnorrBls12_381Arkworks
            | Self::SchnorrBls12_381Halo2curves
            | Self::SchnorrBn254Arkworks
            | Self::SchnorrBn254Halo2curves => Some(EnvelopeSecretKeyFormDescriptor::from_algebra(
                self.envelope_algebra(),
            )),
        }
    }

    /// Reports whether `ProveTransfer` requires the author's recipient-envelope secret key (`CD-02`, `S32`).
    #[must_use]
    pub const fn requires_author_envelope_secret_on_transfer(self) -> bool {
        match self {
            Self::Lnp22VeCat5 | Self::Lnp22VeCat3 => false,
            Self::DualLnp22SchnorrBls12_381
            | Self::SchnorrBls12_381Arkworks
            | Self::SchnorrBls12_381Halo2curves
            | Self::SchnorrBn254Arkworks
            | Self::SchnorrBn254Halo2curves => true,
        }
    }
}

impl_closed_u8_identifier_admissions!(
    DeliveryProofIdentifier,
    DeliveryProofIdentifierAdmissionReturn,
    DeliveryProofDeclarationDomain::MemberIdentifier
);

impl DeliveryProofOperationKind {
    /// Complete ordered array of all three closed [`DeliveryProofOperationKind`] variants.
    pub const ALL: [Self; 3] = [Self::ProveMint, Self::ProveTransfer, Self::Verify];

    /// Total canonical lowercase snake-case spelling for this port operation.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ProveMint => "prove_mint",
            Self::ProveTransfer => "prove_transfer",
            Self::Verify => "verify",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=3_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ProveMint => 1,
            Self::ProveTransfer => 2,
            Self::Verify => 3,
        }
    }

    /// Checks whether `(purpose, identity_scope)` is admitted by this port operation (`CD-01`, `CD-02`, `S32`).
    #[must_use]
    pub const fn admits_purpose(
        self,
        purpose: DeliveryPurpose,
        identity_scope: IdentityScope,
    ) -> bool {
        match self {
            Self::ProveMint => match purpose {
                DeliveryPurpose::Mint | DeliveryPurpose::Replacement => true,
                DeliveryPurpose::Resale | DeliveryPurpose::Grant => false,
            },
            Self::ProveTransfer => match purpose {
                DeliveryPurpose::Resale => true,
                DeliveryPurpose::Grant => identity_scope.admits_holder_assisted_grant(),
                DeliveryPurpose::Mint | DeliveryPurpose::Replacement => false,
            },
            Self::Verify => match purpose {
                DeliveryPurpose::Mint | DeliveryPurpose::Resale | DeliveryPurpose::Replacement => {
                    true
                }
                DeliveryPurpose::Grant => identity_scope.admits_holder_assisted_grant(),
            },
        }
    }

    /// Reports whether this operation consumes move-only single-use witness and wrap-coins wrappers.
    #[must_use]
    pub const fn consumes_single_use_inputs(self) -> bool {
        match self {
            Self::ProveMint | Self::ProveTransfer => true,
            Self::Verify => false,
        }
    }

    /// Reports whether this operation requires zero-knowledge prover masking entropy.
    #[must_use]
    pub const fn requires_entropy(self) -> bool {
        match self {
            Self::ProveMint | Self::ProveTransfer => true,
            Self::Verify => false,
        }
    }

    /// Projects the [`DeliveryProofCrashRepetitionPolicy`] governing this operation.
    #[must_use]
    pub const fn crash_repetition_policy(self) -> DeliveryProofCrashRepetitionPolicy {
        match self {
            Self::ProveMint | Self::ProveTransfer => {
                DeliveryProofCrashRepetitionPolicy::FreshSingleUseInputsAfterCrash
            }
            Self::Verify => DeliveryProofCrashRepetitionPolicy::SafeStatelessReplay,
        }
    }
}

impl_closed_u8_identifier_admissions!(
    DeliveryProofOperationKind,
    DeliveryProofOperationKindAdmissionReturn,
    DeliveryProofDeclarationDomain::OperationKind
);
