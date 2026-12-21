//! Fixed 3-arity verifier capability method `Params`, `Payload`, `SuccessReturn`, and `Return` types and cohesive
//! [`ILnp22VeVerifierCapability`] trait declaration for [`super`].

use protocol_products::delivery_statements::{
    DeliveryProofProduct, DeliveryPurpose, DeliveryStatementProduct, VerifierForm,
};

use crate::abdlop_commitment::{E84_QROM_STAGE_COUNT, QromChainingDigest};
use crate::lnp22_ve_prover::{
    Lnp22VeParameterSet, Lnp22VePreparedStatement, Lnp22VeProofTranscript, Lnp22VePublicParameters,
};

use super::interface::{Lnp22VeVerifiedDeliveryReceipt, Lnp22VeVerifierError};

/// Parameters slot for [`ILnp22VeVerifierCapability::prepare_delivery_statement`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifierPrepareStatementParams {
    /// Governing validated `LNP22` parameter set.
    pub parameters: Lnp22VeParameterSet,
}

/// Borrowed payload slot for [`ILnp22VeVerifierCapability::prepare_delivery_statement`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifierPrepareStatementPayload<'a> {
    /// Prepared `LNP22` public parameters matching `params.parameters`.
    pub public_parameters: &'a Lnp22VePublicParameters,
    /// Boundary [`DeliveryStatementProduct`] (`UnchainedLnp22*` or Category 5 `AlternativeDConjunctive*`).
    pub statement_product: &'a DeliveryStatementProduct,
}

/// Success return value of [`ILnp22VeVerifierCapability::prepare_delivery_statement`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifierPrepareStatementSuccessReturn {
    /// Validated `1`-step unchained `LNP22` prepared statement with expanded `(B_0, B_0^T, A_{str})` and `(t_B, E_n)`.
    pub prepared_statement: Lnp22VePreparedStatement,
}

/// Two-arm return type for [`ILnp22VeVerifierCapability::prepare_delivery_statement`].
pub type VerifierPrepareStatementReturn =
    Result<VerifierPrepareStatementSuccessReturn, Lnp22VeVerifierError>;

/// Parameters slot for [`ILnp22VeVerifierCapability::decode_proof_transcript`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifierDecodeTranscriptParams {
    /// Governing validated `LNP22` parameter set.
    pub parameters: Lnp22VeParameterSet,
    /// Admitted lattice-using [`VerifierForm`].
    pub verifier_form: VerifierForm,
    /// Admitted settlement [`DeliveryPurpose`].
    pub purpose: DeliveryPurpose,
}

/// Borrowed payload slot for [`ILnp22VeVerifierCapability::decode_proof_transcript`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifierDecodeTranscriptPayload<'a> {
    /// Four non-zero pairwise-distinct `E84` `cSHAKE256-512` round challenge digests ordered across `FiatShamirStage::ALL`.
    pub round_challenge_digests: [QromChainingDigest; E84_QROM_STAGE_COUNT],
    /// Candidate fixed-width proof wire slice of length `params.parameters.encoded_proof_byte_length()`.
    pub commitment_and_opening_bytes: &'a [u8],
}

/// Success return value of [`ILnp22VeVerifierCapability::decode_proof_transcript`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifierDecodeTranscriptSuccessReturn {
    /// Unpacked and validated `Lnp22VeProofTranscript` ready for `E77`+`E84` reference verification.
    pub transcript: Lnp22VeProofTranscript,
}

/// Two-arm return type for [`ILnp22VeVerifierCapability::decode_proof_transcript`].
pub type VerifierDecodeTranscriptReturn =
    Result<VerifierDecodeTranscriptSuccessReturn, Lnp22VeVerifierError>;

/// Parameters slot for [`ILnp22VeVerifierCapability::verify_unchained_transcript`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyUnchainedTranscriptParams {
    /// Governing validated `LNP22` parameter set.
    pub parameters: Lnp22VeParameterSet,
    /// Enforced single protocol execution count (`SINGLE_PROTOCOL_EXECUTION_COUNT = 1`; `!= 1` is refused closed, `X31`).
    pub execution_count: usize,
}

/// Borrowed payload slot for [`ILnp22VeVerifierCapability::verify_unchained_transcript`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifyUnchainedTranscriptPayload<'a> {
    /// Prepared `LNP22` public parameters matching `params.parameters`.
    pub public_parameters: &'a Lnp22VePublicParameters,
    /// Prepared `1`-step unchained `LNP22` delivery statement (`Regime B`, `Regime A`, or `Alternative D`).
    pub prepared_statement: &'a Lnp22VePreparedStatement,
    /// Unpacked fixed-width `4`-round `E84` QROM Fiat–Shamir `Lnp22VeProofTranscript`.
    pub transcript: &'a Lnp22VeProofTranscript,
    /// Public caller transcript context (`0..=65_536` bytes).
    pub transcript_context: &'a [u8],
}

/// Success return value of [`ILnp22VeVerifierCapability::verify_unchained_transcript`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyUnchainedTranscriptSuccessReturn {
    /// Validated public verification receipt proving all `4` `R_p`-linear equations, exact norm claims, and `E84` rounds.
    pub verified_receipt: Lnp22VeVerifiedDeliveryReceipt,
}

/// Two-arm return type for [`ILnp22VeVerifierCapability::verify_unchained_transcript`].
pub type VerifyUnchainedTranscriptReturn =
    Result<VerifyUnchainedTranscriptSuccessReturn, Lnp22VeVerifierError>;

/// Parameters slot for [`ILnp22VeVerifierCapability::verify_delivery_proof_product`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyDeliveryProofProductParams {
    /// Governing validated `LNP22` parameter set.
    pub parameters: Lnp22VeParameterSet,
    /// Enforced single protocol execution count (`SINGLE_PROTOCOL_EXECUTION_COUNT = 1`; `!= 1` is refused closed, `X31`).
    pub execution_count: usize,
}

/// Borrowed payload slot for [`ILnp22VeVerifierCapability::verify_delivery_proof_product`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifyDeliveryProofProductPayload<'a> {
    /// Prepared `LNP22` public parameters matching `params.parameters`.
    pub public_parameters: &'a Lnp22VePublicParameters,
    /// Boundary [`DeliveryStatementProduct`] (`UnchainedLnp22*` or Category 5 `AlternativeDConjunctive*`).
    pub statement_product: &'a DeliveryStatementProduct,
    /// Boundary [`DeliveryProofProduct`] (`Lnp22Ve*` or Category 5 `AlternativeDConjunctive*`).
    pub proof_product: &'a DeliveryProofProduct,
    /// Public caller transcript context (`0..=65_536` bytes).
    pub transcript_context: &'a [u8],
}

/// Success return value of [`ILnp22VeVerifierCapability::verify_delivery_proof_product`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyDeliveryProofProductSuccessReturn {
    /// Validated public verification receipt emitted upon successful end-to-end verification.
    pub verified_receipt: Lnp22VeVerifiedDeliveryReceipt,
    /// Validated prepared delivery statement decoded during end-to-end verification.
    pub prepared_statement: Lnp22VePreparedStatement,
}

/// Two-arm return type for [`ILnp22VeVerifierCapability::verify_delivery_proof_product`].
pub type VerifyDeliveryProofProductReturn =
    Result<VerifyDeliveryProofProductSuccessReturn, Lnp22VeVerifierError>;

/// Cohesive thread-safe algebraic-capability trait for `1`-step unchained `LNP22` exact (`c_bar = 1, α_slack = 1`)
/// linear verifiable-encryption reference verification (`CD-03`, `CR-09`, `X29`, `X31`), `4`-round `E84`
/// `512`-bit `cSHAKE256-512` QROM Fiat–Shamir transcript replay (`CompressingRegimeB`, `StatisticallyBindingRegimeA`,
/// and `Alternative D`), and boundary `(DeliveryStatementProduct, DeliveryProofProduct)` receipt verification.
pub trait ILnp22VeVerifierCapability: Send + Sync {
    /// Validates a pure-PQ `UnchainedLnp22` or Category 5 `AlternativeDConjunctive` `DeliveryStatementProduct` and frames `Lnp22VePreparedStatement`.
    fn prepare_delivery_statement(
        &self,
        params: VerifierPrepareStatementParams,
        payload: VerifierPrepareStatementPayload<'_>,
    ) -> VerifierPrepareStatementReturn;

    /// Unpacks and validates fixed-width `commitment_and_opening_bytes` and `4`-stage `E84` digests into `Lnp22VeProofTranscript`.
    fn decode_proof_transcript(
        &self,
        params: VerifierDecodeTranscriptParams,
        payload: VerifierDecodeTranscriptPayload<'_>,
    ) -> VerifierDecodeTranscriptReturn;

    /// Verifies an unpacked `Lnp22VeProofTranscript` against `public_parameters` and `prepared_statement` across `ABDLOP`, exact norms, `4` `R_p`-linear equations, and `4` `E84` QROM stages (`execution_count == 1`).
    fn verify_unchained_transcript(
        &self,
        params: VerifyUnchainedTranscriptParams,
        payload: VerifyUnchainedTranscriptPayload<'_>,
    ) -> VerifyUnchainedTranscriptReturn;

    /// Verifies a boundary `(DeliveryStatementProduct, DeliveryProofProduct)` pair end-to-end with relational receipt conformance and `E77`+`E84` transcript verification (`execution_count == 1`).
    fn verify_delivery_proof_product(
        &self,
        params: VerifyDeliveryProofProductParams,
        payload: VerifyDeliveryProofProductPayload<'_>,
    ) -> VerifyDeliveryProofProductReturn;
}
