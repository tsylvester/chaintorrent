//! Four-slot associated-function dependencies, witness-source union, 3-arity capability method `Params`, `Payload`,
//! `SuccessReturn`, and `Return` types, and cohesive [`ILnp22VeProverCapability`] trait declaration for [`super`].

use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::{SingleUseCommitReceipt, SingleUseWrapper};
use protocol_products::credential_forms::{ParameterSetProduct, ReissueWitnessProduct};
use protocol_products::delivery_statements::{
    DeliveryProofProduct, DeliveryPurpose, DeliveryStatementProduct, Lnp22VeProofView, VerifierForm,
};
use protocol_products::envelope_and_pop_forms::WrapCoinsProduct;

use crate::abdlop_commitment::{E84_QROM_STAGE_COUNT, QromChainingDigest};
use crate::c12_mp_kem::{C12MpMintWitness, C12MpPublicParameters, C12MpTransferWitness};
use crate::mlwe_envelope_pop::MlweSampledWrapCoins;

use super::interface::{Lnp22VeParameterSet, Lnp22VeProverError};
use super::interface_containers::{
    Lnp22VeDeliveryWitness, Lnp22VePreparedStatement, Lnp22VeProofTranscript,
    Lnp22VePublicParameters, Lnp22VeSingleUseProvingError,
};

/// Collaborator dependency slot for [`Lnp22VePublicParameters::prepare_delivery_statement`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrepareStatementWithRingDeps<'a, R> {
    /// Cyclotomic ring, incomplete NTT, and bit-unpacking capability (`R: ILatticeRingCapability`).
    pub lattice_ring: &'a R,
}

/// Collaborator dependency slot for [`Lnp22VeParameterSet::decode_proof_transcript`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodeProofTranscriptDeps<'a, R, A> {
    /// Cyclotomic ring and signed/unsigned bit-unpacking capability (`R: ILatticeRingCapability`).
    pub lattice_ring: &'a R,
    /// `ABDLOP` commitment frame decoding and symmetric-challenge validation capability (`A: IAbdlopCommitmentCapability`).
    pub abdlop_commitment: &'a A,
}

/// Non-consuming borrowed witness source supplied to [`ILnp22VeProverCapability::extract_delivery_witness`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Copy, Debug)]
pub enum Lnp22VeWitnessSource<'a> {
    /// Borrowed single-use boundary products (`ReissueWitnessProduct` and `WrapCoinsProduct`) inspected without consumption.
    BoundaryProducts {
        /// Borrowed single-use mint or transfer witness product (`C12-MP` or `Alternative D`).
        witness_product: &'a ReissueWitnessProduct,
        /// Borrowed single-use `Module-LWE` wrap-coins product (`C12-MP` or `Alternative D`).
        wrap_coins_product: &'a WrapCoinsProduct,
    },
    /// Borrowed algebraic `C12-MP` mint witness (`Mint` or `Replacement`) and `Module-LWE` sampled wrap coins.
    AlgebraicMint {
        /// Borrowed `WitnessOrigin::MintIssuance` `C12-MP` mint witness.
        mint_witness: &'a C12MpMintWitness,
        /// Borrowed `Module-LWE` wrap coins `(s_{eph}, r_{kem, 0}, e_{kem, 0}, e_{kem, 1}, e_{str})`.
        wrap_coins: &'a MlweSampledWrapCoins,
    },
    /// Borrowed algebraic `C12-MP` transfer witness (`Resale` or `Grant`) and `Module-LWE` sampled wrap coins.
    AlgebraicTransfer {
        /// Borrowed `WitnessOrigin::TransferReissue` `C12-MP` transfer witness `(e'_{rest}, r)`.
        transfer_witness: &'a C12MpTransferWitness,
        /// Borrowed `Module-LWE` wrap coins `(s_{eph}, r_{kem, 0}, e_{kem, 0}, e_{kem, 1}, e_{str})`.
        wrap_coins: &'a MlweSampledWrapCoins,
    },
}

/// Parameters slot for [`ILnp22VeProverCapability::prepare_public_parameters`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreparePublicParametersParams {
    /// Governing validated `LNP22` parameter set.
    pub parameters: Lnp22VeParameterSet,
}

/// Borrowed payload slot for [`ILnp22VeProverCapability::prepare_public_parameters`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PreparePublicParametersPayload<'a> {
    /// Validated `C12-MP` public parameter bundle `(A_0, A_1, z_{pub}, u, pp_binding_digest)`.
    pub c12_public_parameters: &'a C12MpPublicParameters,
    /// Optional boundary [`ParameterSetProduct`] cross-checked via `decode_receipt` against `c12_public_parameters`.
    pub parameter_set_product: Option<&'a ParameterSetProduct>,
}

/// Success return value of [`ILnp22VeProverCapability::prepare_public_parameters`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreparePublicParametersSuccessReturn {
    /// Prepared `LNP22` public parameters with deterministically expanded `AbdlopPublicMatrix` and `A_{rest}`.
    pub public_parameters: Lnp22VePublicParameters,
}

/// Two-arm return type for [`ILnp22VeProverCapability::prepare_public_parameters`].
pub type PreparePublicParametersReturn =
    Result<PreparePublicParametersSuccessReturn, Lnp22VeProverError>;

/// Parameters slot for [`ILnp22VeProverCapability::prepare_delivery_statement`] and
/// [`Lnp22VePublicParameters::prepare_delivery_statement`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrepareDeliveryStatementParams {
    /// Governing validated `LNP22` parameter set.
    pub parameters: Lnp22VeParameterSet,
}

/// Borrowed payload slot for [`ILnp22VeProverCapability::prepare_delivery_statement`] and
/// [`Lnp22VePublicParameters::prepare_delivery_statement`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrepareDeliveryStatementPayload<'a> {
    /// Prepared `LNP22` public parameters matching `params.parameters`.
    pub public_parameters: &'a Lnp22VePublicParameters,
    /// Boundary [`DeliveryStatementProduct`] (`UnchainedLnp22*` or Category 5 `AlternativeDConjunctive*`).
    pub statement_product: &'a DeliveryStatementProduct,
}

/// Success return value of [`ILnp22VeProverCapability::prepare_delivery_statement`] and
/// [`Lnp22VePublicParameters::prepare_delivery_statement`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrepareDeliveryStatementSuccessReturn {
    /// Validated `1`-step unchained `LNP22` prepared statement with expanded `(B_0, B_0^T, A_{str})` and `(t_B, E_n)`.
    pub prepared_statement: Lnp22VePreparedStatement,
}

/// Two-arm return type for [`ILnp22VeProverCapability::prepare_delivery_statement`] and
/// [`Lnp22VePublicParameters::prepare_delivery_statement`].
pub type PrepareDeliveryStatementReturn =
    Result<PrepareDeliveryStatementSuccessReturn, Lnp22VeProverError>;

/// Parameters slot for [`ILnp22VeProverCapability::extract_delivery_witness`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtractDeliveryWitnessParams {
    /// Governing validated `LNP22` parameter set.
    pub parameters: Lnp22VeParameterSet,
}

/// Borrowed payload slot for [`ILnp22VeProverCapability::extract_delivery_witness`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Copy, Debug)]
pub struct ExtractDeliveryWitnessPayload<'a> {
    /// Prepared `LNP22` public parameters matching `params.parameters`.
    pub public_parameters: &'a Lnp22VePublicParameters,
    /// Prepared `1`-step unchained `LNP22` delivery statement matching `public_parameters`.
    pub prepared_statement: &'a Lnp22VePreparedStatement,
    /// Non-consuming borrowed boundary product pair or algebraic witness pair.
    pub witness_source: Lnp22VeWitnessSource<'a>,
}

/// Success return value of [`ILnp22VeProverCapability::extract_delivery_witness`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Debug)]
pub struct ExtractDeliveryWitnessSuccessReturn {
    /// Validated zeroize-on-drop `Lnp22VeDeliveryWitness` with binary-decomposed `s_{eph} = b^+_{eph} - b^-_{eph}`.
    pub witness: Lnp22VeDeliveryWitness,
}

/// Two-arm return type for [`ILnp22VeProverCapability::extract_delivery_witness`].
pub type ExtractDeliveryWitnessReturn =
    Result<ExtractDeliveryWitnessSuccessReturn, Lnp22VeProverError>;

/// Parameters slot for [`ILnp22VeProverCapability::prove_unchained_delivery`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProveUnchainedDeliveryParams {
    /// Governing validated `LNP22` parameter set.
    pub parameters: Lnp22VeParameterSet,
    /// Enforced single protocol execution count (`SINGLE_PROTOCOL_EXECUTION_COUNT = 1`; `!= 1` is refused closed, `X31`).
    pub execution_count: usize,
}

/// Borrowed payload slot for [`ILnp22VeProverCapability::prove_unchained_delivery`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Copy, Debug)]
pub struct ProveUnchainedDeliveryPayload<'a> {
    /// Prepared `LNP22` public parameters matching `params.parameters`.
    pub public_parameters: &'a Lnp22VePublicParameters,
    /// Prepared `1`-step unchained `LNP22` delivery statement (`Regime B`, `Regime A`, or `Alternative D`).
    pub prepared_statement: &'a Lnp22VePreparedStatement,
    /// Validated zeroize-on-drop delivery witness matching `prepared_statement`.
    pub witness: &'a Lnp22VeDeliveryWitness,
    /// Borrowed `SecretWrapper` proving seed (`32..=1024` declared bytes).
    pub proving_seed: &'a SecretWrapper,
    /// Public caller transcript context (`0..=65_536` bytes).
    pub transcript_context: &'a [u8],
}

/// Success return value of [`ILnp22VeProverCapability::prove_unchained_delivery`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProveUnchainedDeliverySuccessReturn {
    /// Validated fixed-width `4`-round `E84` QROM Fiat–Shamir `Lnp22VeProofTranscript`.
    pub transcript: Lnp22VeProofTranscript,
    /// Projected `Lnp22VeProofView` ready for pure-PQ or `Alternative D` proof product assembly.
    pub proof_view: Lnp22VeProofView,
}

/// Two-arm return type for [`ILnp22VeProverCapability::prove_unchained_delivery`].
pub type ProveUnchainedDeliveryReturn =
    Result<ProveUnchainedDeliverySuccessReturn, Lnp22VeProverError>;

/// Parameters slot for [`ILnp22VeProverCapability::prove_single_use_delivery`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProveSingleUseDeliveryParams {
    /// Governing validated `LNP22` parameter set.
    pub parameters: Lnp22VeParameterSet,
    /// Enforced single protocol execution count (`SINGLE_PROTOCOL_EXECUTION_COUNT = 1`; `!= 1` is refused closed, `X31`).
    pub execution_count: usize,
}

/// Consuming single-use payload slot for [`ILnp22VeProverCapability::prove_single_use_delivery`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Debug)]
pub struct ProveSingleUseDeliveryPayload<'a> {
    /// Prepared `LNP22` public parameters matching `params.parameters`.
    pub public_parameters: &'a Lnp22VePublicParameters,
    /// Pure-PQ `UnchainedLnp22Cat{5,3}Regime{B,A}Asset` boundary statement product.
    pub statement_product: &'a DeliveryStatementProduct,
    /// Move-only single-use mint or transfer witness product returned unconsumed on pre-commit refusal.
    pub witness_product: ReissueWitnessProduct,
    /// Move-only single-use `Module-LWE` wrap-coins product returned unconsumed on pre-commit refusal.
    pub wrap_coins_product: WrapCoinsProduct,
    /// Secret-backed move-only `SingleUseWrapper` proving entropy coin (`32..=1024` B) returned unconsumed on pre-commit refusal.
    pub proving_coin: SingleUseWrapper,
    /// Public caller transcript context (`0..=65_536` bytes).
    pub transcript_context: &'a [u8],
}

/// Success return value of [`ILnp22VeProverCapability::prove_single_use_delivery`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProveSingleUseDeliverySuccessReturn {
    /// Validated boundary `DeliveryProofProduct` relationally verified against `payload.statement_product`.
    pub delivery_proof_product: DeliveryProofProduct,
    /// Validated fixed-width `4`-round `E84` QROM Fiat–Shamir `Lnp22VeProofTranscript`.
    pub transcript: Lnp22VeProofTranscript,
    /// Secret-free consumption receipt emitted when `witness_product` committed.
    pub witness_commit_receipt: SingleUseCommitReceipt,
    /// Secret-free consumption receipt emitted when `wrap_coins_product` committed.
    pub wrap_coins_commit_receipt: SingleUseCommitReceipt,
    /// Secret-free consumption receipt emitted when `proving_coin` committed under `OutputEmission`.
    pub coin_commit_receipt: SingleUseCommitReceipt,
}

/// Two-arm pre-effect single-use recovery return type for [`ILnp22VeProverCapability::prove_single_use_delivery`].
pub type ProveSingleUseDeliveryReturn =
    Result<ProveSingleUseDeliverySuccessReturn, Lnp22VeSingleUseProvingError>;

/// Parameters slot for [`ILnp22VeProverCapability::encode_proof_transcript`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncodeProofTranscriptParams {
    /// Governing validated `LNP22` parameter set.
    pub parameters: Lnp22VeParameterSet,
}

/// Borrowed payload slot for [`ILnp22VeProverCapability::encode_proof_transcript`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EncodeProofTranscriptPayload<'a> {
    /// Validated `Lnp22VeProofTranscript` matching `params.parameters`.
    pub transcript: &'a Lnp22VeProofTranscript,
}

/// Success return value of [`ILnp22VeProverCapability::encode_proof_transcript`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncodeProofTranscriptSuccessReturn {
    /// Canonical fixed-width `PROOF_TRANSCRIPT_HEADER_MAGIC`-framed proof bytes of length `encoded_proof_byte_length()`.
    pub commitment_and_opening_bytes: Vec<u8>,
}

/// Two-arm return type for [`ILnp22VeProverCapability::encode_proof_transcript`].
pub type EncodeProofTranscriptReturn =
    Result<EncodeProofTranscriptSuccessReturn, Lnp22VeProverError>;

/// Parameters slot for [`ILnp22VeProverCapability::decode_proof_transcript`] and
/// [`Lnp22VeParameterSet::decode_proof_transcript`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodeProofTranscriptParams {
    /// Governing validated `LNP22` parameter set.
    pub parameters: Lnp22VeParameterSet,
    /// Admitted lattice-using [`VerifierForm`].
    pub verifier_form: VerifierForm,
    /// Admitted settlement [`DeliveryPurpose`].
    pub purpose: DeliveryPurpose,
}

/// Borrowed payload slot for [`ILnp22VeProverCapability::decode_proof_transcript`] and
/// [`Lnp22VeParameterSet::decode_proof_transcript`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodeProofTranscriptPayload<'a> {
    /// Four non-zero pairwise-distinct `E84` `cSHAKE256-512` round challenge digests ordered across `FiatShamirStage::ALL`.
    pub round_challenge_digests: [QromChainingDigest; E84_QROM_STAGE_COUNT],
    /// Candidate fixed-width proof wire slice of length `params.parameters.encoded_proof_byte_length()`.
    pub commitment_and_opening_bytes: &'a [u8],
}

/// Success return value of [`ILnp22VeProverCapability::decode_proof_transcript`] and
/// [`Lnp22VeParameterSet::decode_proof_transcript`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodeProofTranscriptSuccessReturn {
    /// Reconstructed validated `Lnp22VeProofTranscript`.
    pub transcript: Lnp22VeProofTranscript,
}

/// Two-arm return type for [`ILnp22VeProverCapability::decode_proof_transcript`] and
/// [`Lnp22VeParameterSet::decode_proof_transcript`].
pub type DecodeProofTranscriptReturn =
    Result<DecodeProofTranscriptSuccessReturn, Lnp22VeProverError>;

/// Parameters slot for [`ILnp22VeProverCapability::assemble_delivery_proof_product`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssembleDeliveryProofProductParams {
    /// Governing validated `LNP22` parameter set.
    pub parameters: Lnp22VeParameterSet,
}

/// Borrowed payload slot for [`ILnp22VeProverCapability::assemble_delivery_proof_product`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AssembleDeliveryProofProductPayload<'a> {
    /// Pure-PQ `UnchainedLnp22Cat{5,3}Regime{B,A}Asset` companion statement product.
    pub statement_product: &'a DeliveryStatementProduct,
    /// Validated `Lnp22VeProofTranscript` matching `params.parameters` and `statement_product`.
    pub transcript: &'a Lnp22VeProofTranscript,
}

/// Success return value of [`ILnp22VeProverCapability::assemble_delivery_proof_product`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssembleDeliveryProofProductSuccessReturn {
    /// Relationally validated `DeliveryProofProduct` under `Lnp22VeCat{5,3}Regime{B,A}`.
    pub delivery_proof_product: DeliveryProofProduct,
}

/// Two-arm return type for [`ILnp22VeProverCapability::assemble_delivery_proof_product`].
pub type AssembleDeliveryProofProductReturn =
    Result<AssembleDeliveryProofProductSuccessReturn, Lnp22VeProverError>;

/// Cohesive thread-safe algebraic-capability trait for `1`-step unchained `LNP22` exact (`c_bar = 1, α_slack = 1`)
/// linear verifiable-encryption parameter/statement preparation, non-consuming witness extraction, `4`-round `E84`
/// `512`-bit `cSHAKE256-512` QROM Fiat–Shamir proving (`CompressingRegimeB`, `StatisticallyBindingRegimeA`, and
/// `Alternative D`), `CD-08`-gated single-use proving with pre-effect move recovery, fixed-width transcript wire
/// codecs, and pure-PQ boundary `DeliveryProofProduct` assembly.
pub trait ILnp22VeProverCapability: Send + Sync {
    /// Prepares `Lnp22VePublicParameters` (`A_{rest}`, `u`, `Lnp22VePublicHintRelation`, and expanded `AbdlopPublicMatrix`).
    fn prepare_public_parameters(
        &self,
        params: PreparePublicParametersParams,
        payload: PreparePublicParametersPayload<'_>,
    ) -> PreparePublicParametersReturn;

    /// Validates a pure-PQ `UnchainedLnp22` or Category 5 `AlternativeDConjunctive` `DeliveryStatementProduct` and frames `Lnp22VePreparedStatement`.
    fn prepare_delivery_statement(
        &self,
        params: PrepareDeliveryStatementParams,
        payload: PrepareDeliveryStatementPayload<'_>,
    ) -> PrepareDeliveryStatementReturn;

    /// Borrow-inspects boundary products or algebraic witnesses, checks `CD-08`, reconstructs `a_head`, and verifies exact norms and `E_n` consistency.
    fn extract_delivery_witness(
        &self,
        params: ExtractDeliveryWitnessParams,
        payload: ExtractDeliveryWitnessPayload<'_>,
    ) -> ExtractDeliveryWitnessReturn;

    /// Runs `1`-step unchained `4`-round `E84` `cSHAKE256-512` QROM Fiat–Shamir proving (`execution_count == 1`, `X29`, `X31`) without consuming inputs.
    fn prove_unchained_delivery(
        &self,
        params: ProveUnchainedDeliveryParams,
        payload: ProveUnchainedDeliveryPayload<'_>,
    ) -> ProveUnchainedDeliveryReturn;

    /// Runs end-to-end pure-PQ single-use delivery proving, returning all three move-only inputs unconsumed on any pre-commit failure (`CD-01`, `CD-02`).
    fn prove_single_use_delivery(
        &self,
        params: ProveSingleUseDeliveryParams,
        payload: ProveSingleUseDeliveryPayload<'_>,
    ) -> ProveSingleUseDeliveryReturn;

    /// Serializes a validated `Lnp22VeProofTranscript` into fixed-width `encoded_proof_byte_length()` wire bytes.
    fn encode_proof_transcript(
        &self,
        params: EncodeProofTranscriptParams,
        payload: EncodeProofTranscriptPayload<'_>,
    ) -> EncodeProofTranscriptReturn;

    /// Unpacks and validates fixed-width `commitment_and_opening_bytes` and `4`-stage `E84` digests into `Lnp22VeProofTranscript`.
    fn decode_proof_transcript(
        &self,
        params: DecodeProofTranscriptParams,
        payload: DecodeProofTranscriptPayload<'_>,
    ) -> DecodeProofTranscriptReturn;

    /// Wraps `Lnp22VeProofTranscript` into a relationally verified pure-PQ `DeliveryProofProduct`.
    fn assemble_delivery_proof_product(
        &self,
        params: AssembleDeliveryProofProductParams,
        payload: AssembleDeliveryProofProductPayload<'_>,
    ) -> AssembleDeliveryProofProductReturn;
}
