//! Implementations for closed failure-classification identifiers and [`SchnorrBls12_381ArkworksError`] in [`super`].

use std::fmt;

use chain_forms_port::declaration::ChainFormsDeclarationError;
use chain_forms_port::error::{ChainFormsDisposition, ChainFormsError};
use entropy_port::declaration::EntropyDeclarationError;
use entropy_port::error::{EntropyDisposition, EntropyError};
use envelope_port::declaration::EnvelopeDeclarationError;
use envelope_port::error::{EnvelopeDisposition, EnvelopeError};
use hashing_port::declaration::HashingDeclarationError;
use hashing_port::error::{HashingDisposition, HashingError};
use kem_port::declaration::KemDeclarationError;
use kem_port::error::{KemDisposition, KemError};
use proof_port::declaration::DeliveryProofDeclarationError;
use proof_port::error::{DeliveryProofDisposition, DeliveryProofPreEffectDisposition};

use crate::declaration::SchnorrBls12_381ArkworksDeclarationError;

use super::interface::{
    SchnorrBls12_381ArkworksArithmeticStage, SchnorrBls12_381ArkworksError,
    SchnorrBls12_381ArkworksSlotRefusalKind, SchnorrBls12_381ArkworksVerificationStage,
};

impl SchnorrBls12_381ArkworksSlotRefusalKind {
    /// All six closed [`SchnorrBls12_381ArkworksSlotRefusalKind`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 6] = [
        Self::MalformedEncoding,
        Self::UnexpectedByteWidth,
        Self::NonCanonicalGroupElement,
        Self::SubgroupCheckFailed,
        Self::ScalarOutOfRange,
        Self::UnexpectedFormDescriptor,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this slot refusal kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MalformedEncoding => "malformed_encoding",
            Self::UnexpectedByteWidth => "unexpected_byte_width",
            Self::NonCanonicalGroupElement => "non_canonical_group_element",
            Self::SubgroupCheckFailed => "subgroup_check_failed",
            Self::ScalarOutOfRange => "scalar_out_of_range",
            Self::UnexpectedFormDescriptor => "unexpected_form_descriptor",
        }
    }
}

impl fmt::Display for SchnorrBls12_381ArkworksSlotRefusalKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl SchnorrBls12_381ArkworksArithmeticStage {
    /// All five closed [`SchnorrBls12_381ArkworksArithmeticStage`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 5] = [
        Self::TranscriptChallengeHash,
        Self::MaskingScalarSampling,
        Self::GroupCommitmentEvaluation,
        Self::ResponseScalarDerivation,
        Self::CanonicalProofSerialization,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this proving arithmetic stage.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::TranscriptChallengeHash => "transcript_challenge_hash",
            Self::MaskingScalarSampling => "masking_scalar_sampling",
            Self::GroupCommitmentEvaluation => "group_commitment_evaluation",
            Self::ResponseScalarDerivation => "response_scalar_derivation",
            Self::CanonicalProofSerialization => "canonical_proof_serialization",
        }
    }
}

impl fmt::Display for SchnorrBls12_381ArkworksArithmeticStage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl SchnorrBls12_381ArkworksVerificationStage {
    /// All four closed [`SchnorrBls12_381ArkworksVerificationStage`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 4] = [
        Self::ProofPointDecode,
        Self::ChallengeRecomputation,
        Self::G2DirectMsmEquation,
        Self::PreviousEnvelopeChainCheck,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this verification stage.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ProofPointDecode => "proof_point_decode",
            Self::ChallengeRecomputation => "challenge_recomputation",
            Self::G2DirectMsmEquation => "g2_direct_msm_equation",
            Self::PreviousEnvelopeChainCheck => "previous_envelope_chain_check",
        }
    }
}

impl fmt::Display for SchnorrBls12_381ArkworksVerificationStage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl SchnorrBls12_381ArkworksError {
    /// Classifies this concrete member error onto its pre-effect [`DeliveryProofPreEffectDisposition`] (`CD-01`, `CD-02`, `CR-09`).
    #[must_use]
    pub fn pre_effect_disposition(&self) -> DeliveryProofPreEffectDisposition {
        match self {
            Self::Declaration(_)
            | Self::ProofDeclaration(_)
            | Self::EntropyDeclaration(_)
            | Self::HashingDeclaration(_)
            | Self::ChainFormsDeclaration(_)
            | Self::KemDeclaration(_)
            | Self::EnvelopeDeclaration(_)
            | Self::SlotEncoding { .. }
            | Self::CrossSlotInvariant { .. }
            | Self::MaskingEntropyWidth { .. }
            | Self::ProvingArithmetic { .. }
            | Self::VerificationFailed { .. }
            | Self::CollaboratorOutputMismatch { .. } => {
                DeliveryProofPreEffectDisposition::ValueRefusal
            }
            Self::Entropy(inner) => match inner.disposition() {
                EntropyDisposition::ValueRefusal => DeliveryProofPreEffectDisposition::ValueRefusal,
                EntropyDisposition::PreEffectFailure
                | EntropyDisposition::SettledPostEffectFailure
                | EntropyDisposition::AmbiguousInFlightFailure => {
                    DeliveryProofPreEffectDisposition::PreEffectFailure
                }
            },
            Self::Hashing(inner) => match inner.disposition() {
                HashingDisposition::ValueRefusal => DeliveryProofPreEffectDisposition::ValueRefusal,
                HashingDisposition::PreEffectFailure
                | HashingDisposition::SettledPostEffectFailure
                | HashingDisposition::AmbiguousInFlightFailure => {
                    DeliveryProofPreEffectDisposition::PreEffectFailure
                }
            },
            Self::ChainForms(inner) => match inner.disposition() {
                ChainFormsDisposition::ValueRefusal => {
                    DeliveryProofPreEffectDisposition::ValueRefusal
                }
                ChainFormsDisposition::PreEffectFailure
                | ChainFormsDisposition::SettledPostEffectFailure
                | ChainFormsDisposition::AmbiguousInFlightFailure => {
                    DeliveryProofPreEffectDisposition::PreEffectFailure
                }
            },
            Self::Kem(inner) => match inner.disposition() {
                KemDisposition::ValueRefusal => DeliveryProofPreEffectDisposition::ValueRefusal,
                KemDisposition::PreEffectFailure
                | KemDisposition::SettledPostEffectFailure
                | KemDisposition::AmbiguousInFlightFailure => {
                    DeliveryProofPreEffectDisposition::PreEffectFailure
                }
            },
            Self::Envelope(inner) => match inner.disposition() {
                EnvelopeDisposition::ValueRefusal => {
                    DeliveryProofPreEffectDisposition::ValueRefusal
                }
                EnvelopeDisposition::PreEffectFailure
                | EnvelopeDisposition::SettledPostEffectFailure
                | EnvelopeDisposition::AmbiguousInFlightFailure => {
                    DeliveryProofPreEffectDisposition::PreEffectFailure
                }
            },
        }
    }

    /// Projects this concrete member error onto [`DeliveryProofDisposition`] via [`Self::pre_effect_disposition`] (`CD-01`, `CD-02`, `CR-09`).
    #[must_use]
    pub fn disposition(&self) -> DeliveryProofDisposition {
        self.pre_effect_disposition().to_disposition()
    }

    /// Borrows the preserved [`SchnorrBls12_381ArkworksDeclarationError`] when present.
    #[must_use]
    pub fn declaration_error(&self) -> Option<&SchnorrBls12_381ArkworksDeclarationError> {
        match self {
            Self::Declaration(inner) => Some(&**inner),
            Self::ProofDeclaration(_)
            | Self::EntropyDeclaration(_)
            | Self::HashingDeclaration(_)
            | Self::ChainFormsDeclaration(_)
            | Self::KemDeclaration(_)
            | Self::EnvelopeDeclaration(_)
            | Self::Entropy(_)
            | Self::Hashing(_)
            | Self::ChainForms(_)
            | Self::Kem(_)
            | Self::Envelope(_)
            | Self::SlotEncoding { .. }
            | Self::CrossSlotInvariant { .. }
            | Self::MaskingEntropyWidth { .. }
            | Self::ProvingArithmetic { .. }
            | Self::VerificationFailed { .. }
            | Self::CollaboratorOutputMismatch { .. } => None,
        }
    }

    /// Borrows the preserved [`DeliveryProofDeclarationError`] when present.
    #[must_use]
    pub fn proof_declaration_error(&self) -> Option<&DeliveryProofDeclarationError> {
        match self {
            Self::ProofDeclaration(inner) => Some(&**inner),
            Self::Declaration(_)
            | Self::EntropyDeclaration(_)
            | Self::HashingDeclaration(_)
            | Self::ChainFormsDeclaration(_)
            | Self::KemDeclaration(_)
            | Self::EnvelopeDeclaration(_)
            | Self::Entropy(_)
            | Self::Hashing(_)
            | Self::ChainForms(_)
            | Self::Kem(_)
            | Self::Envelope(_)
            | Self::SlotEncoding { .. }
            | Self::CrossSlotInvariant { .. }
            | Self::MaskingEntropyWidth { .. }
            | Self::ProvingArithmetic { .. }
            | Self::VerificationFailed { .. }
            | Self::CollaboratorOutputMismatch { .. } => None,
        }
    }

    /// Borrows the preserved [`EntropyDeclarationError`] when present.
    #[must_use]
    pub fn entropy_declaration_error(&self) -> Option<&EntropyDeclarationError> {
        match self {
            Self::EntropyDeclaration(inner) => Some(&**inner),
            Self::Declaration(_)
            | Self::ProofDeclaration(_)
            | Self::HashingDeclaration(_)
            | Self::ChainFormsDeclaration(_)
            | Self::KemDeclaration(_)
            | Self::EnvelopeDeclaration(_)
            | Self::Entropy(_)
            | Self::Hashing(_)
            | Self::ChainForms(_)
            | Self::Kem(_)
            | Self::Envelope(_)
            | Self::SlotEncoding { .. }
            | Self::CrossSlotInvariant { .. }
            | Self::MaskingEntropyWidth { .. }
            | Self::ProvingArithmetic { .. }
            | Self::VerificationFailed { .. }
            | Self::CollaboratorOutputMismatch { .. } => None,
        }
    }

    /// Borrows the preserved [`HashingDeclarationError`] when present.
    #[must_use]
    pub fn hashing_declaration_error(&self) -> Option<&HashingDeclarationError> {
        match self {
            Self::HashingDeclaration(inner) => Some(&**inner),
            Self::Declaration(_)
            | Self::ProofDeclaration(_)
            | Self::EntropyDeclaration(_)
            | Self::ChainFormsDeclaration(_)
            | Self::KemDeclaration(_)
            | Self::EnvelopeDeclaration(_)
            | Self::Entropy(_)
            | Self::Hashing(_)
            | Self::ChainForms(_)
            | Self::Kem(_)
            | Self::Envelope(_)
            | Self::SlotEncoding { .. }
            | Self::CrossSlotInvariant { .. }
            | Self::MaskingEntropyWidth { .. }
            | Self::ProvingArithmetic { .. }
            | Self::VerificationFailed { .. }
            | Self::CollaboratorOutputMismatch { .. } => None,
        }
    }

    /// Borrows the preserved [`ChainFormsDeclarationError`] when present.
    #[must_use]
    pub fn chain_forms_declaration_error(&self) -> Option<&ChainFormsDeclarationError> {
        match self {
            Self::ChainFormsDeclaration(inner) => Some(&**inner),
            Self::Declaration(_)
            | Self::ProofDeclaration(_)
            | Self::EntropyDeclaration(_)
            | Self::HashingDeclaration(_)
            | Self::KemDeclaration(_)
            | Self::EnvelopeDeclaration(_)
            | Self::Entropy(_)
            | Self::Hashing(_)
            | Self::ChainForms(_)
            | Self::Kem(_)
            | Self::Envelope(_)
            | Self::SlotEncoding { .. }
            | Self::CrossSlotInvariant { .. }
            | Self::MaskingEntropyWidth { .. }
            | Self::ProvingArithmetic { .. }
            | Self::VerificationFailed { .. }
            | Self::CollaboratorOutputMismatch { .. } => None,
        }
    }

    /// Borrows the preserved [`KemDeclarationError`] when present.
    #[must_use]
    pub fn kem_declaration_error(&self) -> Option<&KemDeclarationError> {
        match self {
            Self::KemDeclaration(inner) => Some(&**inner),
            Self::Declaration(_)
            | Self::ProofDeclaration(_)
            | Self::EntropyDeclaration(_)
            | Self::HashingDeclaration(_)
            | Self::ChainFormsDeclaration(_)
            | Self::EnvelopeDeclaration(_)
            | Self::Entropy(_)
            | Self::Hashing(_)
            | Self::ChainForms(_)
            | Self::Kem(_)
            | Self::Envelope(_)
            | Self::SlotEncoding { .. }
            | Self::CrossSlotInvariant { .. }
            | Self::MaskingEntropyWidth { .. }
            | Self::ProvingArithmetic { .. }
            | Self::VerificationFailed { .. }
            | Self::CollaboratorOutputMismatch { .. } => None,
        }
    }

    /// Borrows the preserved [`EnvelopeDeclarationError`] when present.
    #[must_use]
    pub fn envelope_declaration_error(&self) -> Option<&EnvelopeDeclarationError> {
        match self {
            Self::EnvelopeDeclaration(inner) => Some(&**inner),
            Self::Declaration(_)
            | Self::ProofDeclaration(_)
            | Self::EntropyDeclaration(_)
            | Self::HashingDeclaration(_)
            | Self::ChainFormsDeclaration(_)
            | Self::KemDeclaration(_)
            | Self::Entropy(_)
            | Self::Hashing(_)
            | Self::ChainForms(_)
            | Self::Kem(_)
            | Self::Envelope(_)
            | Self::SlotEncoding { .. }
            | Self::CrossSlotInvariant { .. }
            | Self::MaskingEntropyWidth { .. }
            | Self::ProvingArithmetic { .. }
            | Self::VerificationFailed { .. }
            | Self::CollaboratorOutputMismatch { .. } => None,
        }
    }

    /// Borrows the preserved inner [`EntropyError`] when present.
    #[must_use]
    pub fn entropy_error(&self) -> Option<&EntropyError> {
        match self {
            Self::Entropy(inner) => Some(&**inner),
            Self::Declaration(_)
            | Self::ProofDeclaration(_)
            | Self::EntropyDeclaration(_)
            | Self::HashingDeclaration(_)
            | Self::ChainFormsDeclaration(_)
            | Self::KemDeclaration(_)
            | Self::EnvelopeDeclaration(_)
            | Self::Hashing(_)
            | Self::ChainForms(_)
            | Self::Kem(_)
            | Self::Envelope(_)
            | Self::SlotEncoding { .. }
            | Self::CrossSlotInvariant { .. }
            | Self::MaskingEntropyWidth { .. }
            | Self::ProvingArithmetic { .. }
            | Self::VerificationFailed { .. }
            | Self::CollaboratorOutputMismatch { .. } => None,
        }
    }

    /// Borrows the preserved inner [`HashingError`] when present.
    #[must_use]
    pub fn hashing_error(&self) -> Option<&HashingError> {
        match self {
            Self::Hashing(inner) => Some(&**inner),
            Self::Declaration(_)
            | Self::ProofDeclaration(_)
            | Self::EntropyDeclaration(_)
            | Self::HashingDeclaration(_)
            | Self::ChainFormsDeclaration(_)
            | Self::KemDeclaration(_)
            | Self::EnvelopeDeclaration(_)
            | Self::Entropy(_)
            | Self::ChainForms(_)
            | Self::Kem(_)
            | Self::Envelope(_)
            | Self::SlotEncoding { .. }
            | Self::CrossSlotInvariant { .. }
            | Self::MaskingEntropyWidth { .. }
            | Self::ProvingArithmetic { .. }
            | Self::VerificationFailed { .. }
            | Self::CollaboratorOutputMismatch { .. } => None,
        }
    }

    /// Borrows the preserved inner [`ChainFormsError`] when present.
    #[must_use]
    pub fn chain_forms_error(&self) -> Option<&ChainFormsError> {
        match self {
            Self::ChainForms(inner) => Some(&**inner),
            Self::Declaration(_)
            | Self::ProofDeclaration(_)
            | Self::EntropyDeclaration(_)
            | Self::HashingDeclaration(_)
            | Self::ChainFormsDeclaration(_)
            | Self::KemDeclaration(_)
            | Self::EnvelopeDeclaration(_)
            | Self::Entropy(_)
            | Self::Hashing(_)
            | Self::Kem(_)
            | Self::Envelope(_)
            | Self::SlotEncoding { .. }
            | Self::CrossSlotInvariant { .. }
            | Self::MaskingEntropyWidth { .. }
            | Self::ProvingArithmetic { .. }
            | Self::VerificationFailed { .. }
            | Self::CollaboratorOutputMismatch { .. } => None,
        }
    }

    /// Borrows the preserved inner [`KemError`] when present.
    #[must_use]
    pub fn kem_error(&self) -> Option<&KemError> {
        match self {
            Self::Kem(inner) => Some(&**inner),
            Self::Declaration(_)
            | Self::ProofDeclaration(_)
            | Self::EntropyDeclaration(_)
            | Self::HashingDeclaration(_)
            | Self::ChainFormsDeclaration(_)
            | Self::KemDeclaration(_)
            | Self::EnvelopeDeclaration(_)
            | Self::Entropy(_)
            | Self::Hashing(_)
            | Self::ChainForms(_)
            | Self::Envelope(_)
            | Self::SlotEncoding { .. }
            | Self::CrossSlotInvariant { .. }
            | Self::MaskingEntropyWidth { .. }
            | Self::ProvingArithmetic { .. }
            | Self::VerificationFailed { .. }
            | Self::CollaboratorOutputMismatch { .. } => None,
        }
    }

    /// Borrows the preserved inner [`EnvelopeError`] when present.
    #[must_use]
    pub fn envelope_error(&self) -> Option<&EnvelopeError> {
        match self {
            Self::Envelope(inner) => Some(&**inner),
            Self::Declaration(_)
            | Self::ProofDeclaration(_)
            | Self::EntropyDeclaration(_)
            | Self::HashingDeclaration(_)
            | Self::ChainFormsDeclaration(_)
            | Self::KemDeclaration(_)
            | Self::EnvelopeDeclaration(_)
            | Self::Entropy(_)
            | Self::Hashing(_)
            | Self::ChainForms(_)
            | Self::Kem(_)
            | Self::SlotEncoding { .. }
            | Self::CrossSlotInvariant { .. }
            | Self::MaskingEntropyWidth { .. }
            | Self::ProvingArithmetic { .. }
            | Self::VerificationFailed { .. }
            | Self::CollaboratorOutputMismatch { .. } => None,
        }
    }
}
