//! Secret-free [`std::fmt::Display`] and intact [`std::error::Error`] source delegation for [`Lnp22VeVerifierError`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use super::interface::Lnp22VeVerifierError;

impl Display for Lnp22VeVerifierError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownLinearRelationKindName { unrecognized_name } => {
                write!(
                    f,
                    "unrecognized LNP22 linear relation kind name: {unrecognized_name}"
                )
            }
            Self::UnknownVerificationStageName { unrecognized_name } => {
                write!(
                    f,
                    "unrecognized LNP22 verification stage name: {unrecognized_name}"
                )
            }
            Self::ParallelRepetitionForbidden {
                requested_executions,
            } => write!(
                f,
                "outer parallel repetition forbidden (expected 1 execution, got {requested_executions})"
            ),
            Self::TranscriptContextExceedsMaximum {
                max_byte_length,
                actual_byte_length,
            } => write!(
                f,
                "verifier transcript context length {actual_byte_length} exceeds maximum {max_byte_length}"
            ),
            Self::ParameterSetMismatch => {
                write!(f, "LNP22 verifier parameter set mismatch across inputs")
            }
            Self::ZeroParameterSetDigest => {
                write!(f, "LNP22 parameter_set_digest must not be all-zero")
            }
            Self::ParameterSetDigestMismatch => {
                write!(
                    f,
                    "prepared statement parameter_set_digest disagreed with public parameters"
                )
            }
            Self::UnsupportedVerifierForm { verifier_form } => {
                write!(
                    f,
                    "unsupported or mismatched LNP22 verifier form: {}",
                    verifier_form.name()
                )
            }
            Self::BindingRegimeMismatch {
                expected_regime,
                actual_regime,
            } => write!(
                f,
                "ABDLOP binding regime mismatch: expected {}, got {}",
                expected_regime.name(),
                actual_regime.name()
            ),
            Self::PurposeMismatch {
                expected_purpose,
                actual_purpose,
            } => write!(
                f,
                "delivery purpose mismatch: expected {}, got {}",
                expected_purpose.name(),
                actual_purpose.name()
            ),
            Self::PurposeDisallowedForStatement {
                statement_form,
                purpose,
            } => write!(
                f,
                "delivery purpose {} disallowed for statement form {}",
                purpose.name(),
                statement_form.name()
            ),
            Self::HolderAssistedGrantRefusedForEntitlement { purpose } => write!(
                f,
                "holder-assisted {} refused under Entitlement scope or conjunctive hybrid form",
                purpose.name()
            ),
            Self::MissingSharedT3ContextDigest => {
                write!(
                    f,
                    "Alternative D conjunctive statement, proof, or receipt missing non-zero shared_t3_context_digest"
                )
            }
            Self::UnexpectedSharedT3ContextDigest => {
                write!(
                    f,
                    "pure-PQ unchained LNP22 statement, proof, or receipt carried unexpected shared_t3_context_digest"
                )
            }
            Self::SharedT3ContextDigestMismatch => {
                write!(
                    f,
                    "Alternative D proof shared_t3_context_digest disagreed with prepared statement"
                )
            }
            Self::RoundChallengeDigestZero { round_index } => {
                write!(
                    f,
                    "E84 round challenge digest at round index {round_index} must not be all-zero"
                )
            }
            Self::DuplicateRoundChallengeDigest {
                first_index,
                second_index,
            } => write!(
                f,
                "E84 round challenge digests duplicated across indices {first_index} and {second_index}"
            ),
            Self::RoundChallengeStageOrderInvalid {
                expected_stage,
                actual_stage,
                round_index,
            } => write!(
                f,
                "E84 round challenge stage order invalid at index {round_index}: expected {}, got {}",
                expected_stage.name(),
                actual_stage.name()
            ),
            Self::ProofWireWidthOutOfBounds {
                binding_regime,
                min_bytes,
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "proof wire byte length {actual_bytes} outside {} bounds {min_bytes}..={max_bytes}",
                binding_regime.name()
            ),
            Self::NonCanonicalTranscriptWireBytes { stage } => write!(
                f,
                "non-canonical LNP22 transcript wire bytes detected at stage {}",
                stage.name()
            ),
            Self::MissingRegimeBHighBitsVector => {
                write!(
                    f,
                    "CompressingRegimeB proof transcript missing high-bits masked round vector w_1"
                )
            }
            Self::UnexpectedRegimeAHighBitsVector => {
                write!(
                    f,
                    "StatisticallyBindingRegimeA proof transcript carried unexpected high-bits vector w_1"
                )
            }
            Self::VerifiedEquationCountInvalid {
                expected_count,
                actual_count,
            } => write!(
                f,
                "verified linear equation count invalid: expected {expected_count}, got {actual_count}"
            ),
            Self::VerifiedExactClaimCountInvalid {
                expected_count,
                actual_count,
            } => write!(
                f,
                "verified exact norm claim count invalid: expected {expected_count}, got {actual_count}"
            ),
            Self::QromRoundDigestMismatch { stage, round_index } => write!(
                f,
                "E84 QROM Fiat-Shamir round digest mismatch at stage {} (round {round_index})",
                stage.name()
            ),
            Self::SymmetricChallengeTranscriptMismatch => write!(
                f,
                "ChallengeStage-derived symmetric challenge disagreed with transcript challenge"
            ),
            Self::EnvelopeForms(inner) => Display::fmt(inner, f),
            Self::DeliveryStatements(inner) => Display::fmt(inner, f),
            Self::LatticeRing(inner) => Display::fmt(inner, f),
            Self::AbdlopCommitment(inner) => Display::fmt(inner, f),
            Self::Lnp22VeProver(inner) => Display::fmt(inner, f),
        }
    }
}

impl Error for Lnp22VeVerifierError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::EnvelopeForms(inner) => Some(inner),
            Self::DeliveryStatements(inner) => Some(inner),
            Self::LatticeRing(inner) => Some(inner),
            Self::AbdlopCommitment(inner) => Some(inner),
            Self::Lnp22VeProver(inner) => Some(inner),
            Self::UnknownLinearRelationKindName { .. }
            | Self::UnknownVerificationStageName { .. }
            | Self::ParallelRepetitionForbidden { .. }
            | Self::TranscriptContextExceedsMaximum { .. }
            | Self::ParameterSetMismatch
            | Self::ZeroParameterSetDigest
            | Self::ParameterSetDigestMismatch
            | Self::UnsupportedVerifierForm { .. }
            | Self::BindingRegimeMismatch { .. }
            | Self::PurposeMismatch { .. }
            | Self::PurposeDisallowedForStatement { .. }
            | Self::HolderAssistedGrantRefusedForEntitlement { .. }
            | Self::MissingSharedT3ContextDigest
            | Self::UnexpectedSharedT3ContextDigest
            | Self::SharedT3ContextDigestMismatch
            | Self::RoundChallengeDigestZero { .. }
            | Self::DuplicateRoundChallengeDigest { .. }
            | Self::RoundChallengeStageOrderInvalid { .. }
            | Self::ProofWireWidthOutOfBounds { .. }
            | Self::NonCanonicalTranscriptWireBytes { .. }
            | Self::MissingRegimeBHighBitsVector
            | Self::UnexpectedRegimeAHighBitsVector
            | Self::VerifiedEquationCountInvalid { .. }
            | Self::VerifiedExactClaimCountInvalid { .. }
            | Self::QromRoundDigestMismatch { .. }
            | Self::SymmetricChallengeTranscriptMismatch => None,
        }
    }
}
