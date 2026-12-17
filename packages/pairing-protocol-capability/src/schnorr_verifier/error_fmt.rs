//! Secret-free [`Display`] and [`std::error::Error`] implementations for [`SchnorrVerifierError`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use super::interface::OptionalStdErrorSource;
use super::interface_error::SchnorrVerifierError;

impl Display for SchnorrVerifierError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EnvelopeForms(inner) => write!(f, "envelope forms refusal: {inner}"),
            Self::DeliveryStatements(inner) => write!(f, "delivery statements refusal: {inner}"),
            Self::PairingCapability(inner) => write!(f, "pairing capability refusal: {inner}"),
            Self::ScalarHash(inner) => write!(f, "scalar hash refusal: {inner}"),
            Self::SchnorrProver(inner) => write!(f, "schnorr prover refusal: {inner}"),
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized identifier {:?} in schnorr_verifier domain {}",
                unrecognized_name,
                domain.name()
            ),
            Self::NonPairingVerifierForm { verifier_form } => write!(
                f,
                "verifier_form {} does not use a pairing Schnorr verifier",
                verifier_form.name()
            ),
            Self::VerifierFormIncompatibleWithCurve {
                curve,
                verifier_form,
            } => write!(
                f,
                "verifier_form {} is incompatible with suite curve {}",
                verifier_form.name(),
                curve.name()
            ),
            Self::StatementFormDisagreesWithRelation {
                expected_chained_transfer,
                statement_form,
            } => write!(
                f,
                "statement form {} disagreed with expected_chained_transfer={expected_chained_transfer}",
                statement_form.name()
            ),
            Self::ProofFormDisagreesWithExpected {
                expected_form,
                actual_form,
            } => write!(
                f,
                "proof form {} disagreed with expected form {}",
                actual_form.name(),
                expected_form.name()
            ),
            Self::RelationModeDisagreesWithPurpose {
                expected_chained_transfer,
                purpose,
            } => write!(
                f,
                "delivery purpose {} disagreed with expected_chained_transfer={expected_chained_transfer}",
                purpose.name()
            ),
            Self::HolderAssistedGrantRefusedForScope { identity_scope } => write!(
                f,
                "holder-assisted zero-price grant verification refused for identity_scope {}",
                identity_scope.name()
            ),
            Self::CurveDisagreement {
                expected_curve,
                actual_curve,
            } => write!(
                f,
                "proof material curve {} disagreed with suite curve {}",
                actual_curve.name(),
                expected_curve.name()
            ),
            Self::VerifierFormDisagreement {
                expected_form,
                actual_form,
            } => write!(
                f,
                "proof verifier_form {} disagreed with expected {}",
                actual_form.name(),
                expected_form.name()
            ),
            Self::PurposeDisagreement {
                expected_purpose,
                actual_purpose,
            } => write!(
                f,
                "proof delivery purpose {} disagreed with statement purpose {}",
                actual_purpose.name(),
                expected_purpose.name()
            ),
            Self::SharedT3ContextDigestDisagreement => {
                f.write_str("Alternative D shared T3 settlement context digest disagreed")
            }
            Self::Bn254G2FirstMessagesPresenceMismatch { verifier_form } => write!(
                f,
                "BN254 G2 first-message presence disagreed with verifier_form {}",
                verifier_form.name()
            ),
            Self::IdentityProofFirstMessage { slot } => write!(
                f,
                "proof G2 first-message commitment in slot {} equaled group identity",
                slot.name()
            ),
            Self::InconsistentProofMaterialEncoding => f.write_str(
                "cached proof scalar or BN254 G2 EvmPrecompile bytes disagreed with canonical element serialization",
            ),
            Self::WeightTranscriptLengthOverflow {
                component_byte_length,
            } => write!(
                f,
                "BN254 batching-weight transcript framing overflowed at component byte length {component_byte_length}"
            ),
            Self::UnexpectedChainedContractStateOnMint { slot } => write!(
                f,
                "transfer-only contract-state expectation {} was supplied on an unchained mint statement",
                slot.name()
            ),
            Self::ContractStateMismatch { slot } => write!(
                f,
                "decoded statement contradicted expected contract state in slot {}",
                slot.name()
            ),
            Self::ReconstructedFirstMessageIsIdentity { slot } => write!(
                f,
                "reconstructed Schnorr first-message commitment in slot {} collapsed to identity",
                slot.name()
            ),
            Self::ChallengeScalarMismatch => {
                f.write_str("recomputed Fiat-Shamir challenge scalar disagreed with proof challenge")
            }
            Self::Bn254WeightedPairingEquationFailed => f.write_str(
                "single-call BN254 hash-weighted pairing product did not equal 1_GT",
            ),
        }
    }
}

impl Error for SchnorrVerifierError {
    fn source(&self) -> OptionalStdErrorSource<'_> {
        match self {
            Self::EnvelopeForms(inner) => Some(inner),
            Self::DeliveryStatements(inner) => Some(inner),
            Self::PairingCapability(inner) => Some(inner),
            Self::ScalarHash(inner) => Some(inner),
            Self::SchnorrProver(inner) => Some(inner),
            Self::UnknownIdentifierName { .. }
            | Self::NonPairingVerifierForm { .. }
            | Self::VerifierFormIncompatibleWithCurve { .. }
            | Self::StatementFormDisagreesWithRelation { .. }
            | Self::ProofFormDisagreesWithExpected { .. }
            | Self::RelationModeDisagreesWithPurpose { .. }
            | Self::HolderAssistedGrantRefusedForScope { .. }
            | Self::CurveDisagreement { .. }
            | Self::VerifierFormDisagreement { .. }
            | Self::PurposeDisagreement { .. }
            | Self::SharedT3ContextDigestDisagreement
            | Self::Bn254G2FirstMessagesPresenceMismatch { .. }
            | Self::IdentityProofFirstMessage { .. }
            | Self::InconsistentProofMaterialEncoding
            | Self::WeightTranscriptLengthOverflow { .. }
            | Self::UnexpectedChainedContractStateOnMint { .. }
            | Self::ContractStateMismatch { .. }
            | Self::ReconstructedFirstMessageIsIdentity { .. }
            | Self::ChallengeScalarMismatch
            | Self::Bn254WeightedPairingEquationFailed => None,
        }
    }
}
