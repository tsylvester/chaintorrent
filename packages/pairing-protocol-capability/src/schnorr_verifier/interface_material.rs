//! Decoded Schnorr proof material, dual-form verification-receipt value types, and [`SchnorrVerifierCapability`] types for [`super`].

use hash_to_scalar_capability::scalar_hash_trait::HashToScalarAlgorithmId;
use pairing_capability::pairing_trait::{
    BN254_G2_EVM_BYTES, PairingCurveIdentifier, SCALAR_CANONICAL_BYTES,
};
use protocol_products::delivery_statements::{
    BN254_G2_FIRST_MESSAGE_COUNT, DeliveryPurpose, SCHNORR_MINT_SCALAR_COUNT,
    SCHNORR_TRANSFER_SCALAR_COUNT, VerifierForm,
};

use crate::schnorr_prover::{
    SchnorrChallengeTranscriptOutput, SchnorrMintFirstMessages, SchnorrProverCapability,
    SchnorrStatementContext, SchnorrTransferFirstMessages,
};

use super::interface::{
    SHARED_T3_CONTEXT_DIGEST_BYTES, SchnorrVerificationForm, SchnorrVerifierSuiteDeclaration,
};
use super::interface_error::SchnorrVerifierError;

/// Decoded `R_M` mint or replacement Schnorr delivery proof carrying `5` nonzero scalars and optional `BN254` `G2` first messages (omitting `G1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchnorrDecodedMintProof<G2, S> {
    /// Validated pairing curve identifier (`Bn254` or `Bls12_381`).
    pub curve: PairingCurveIdentifier,
    /// Admitted pairing [`VerifierForm`].
    pub verifier_form: VerifierForm,
    /// Admitted mint or replacement [`DeliveryPurpose`].
    pub purpose: DeliveryPurpose,
    /// Optional `64`-byte `Alternative D` shared `T3` settlement context digest (`Some` on `AlternativeDConjunctive*`; `None` on `ChainedSchnorr`).
    pub shared_t3_context_digest: Option<[u8; SHARED_T3_CONTEXT_DIGEST_BYTES]>,
    /// Nonzero Fiat–Shamir challenge scalar `c in Fr \ {0}`.
    pub challenge_c: S,
    /// Nonzero Schnorr response scalar `s_alpha = k_alpha + c * alpha`.
    pub response_s_alpha: S,
    /// Nonzero Schnorr response scalar `s_r = k_r + c * r`.
    pub response_s_r: S,
    /// Nonzero Schnorr response scalar `s_rho = k_rho + c * rho`.
    pub response_s_rho: S,
    /// Nonzero Schnorr response scalar `s_sigma = k_sigma + c * sigma`.
    pub response_s_sigma: S,
    /// Canonical `32`-byte big-endian scalars ordered `[c, s_alpha, s_r, s_rho, s_sigma]`.
    pub scalars_be_bytes: [[u8; SCALAR_CANONICAL_BYTES]; SCHNORR_MINT_SCALAR_COUNT],
    /// Prime-subgroup non-identity `BN254` `G2` first messages ordered `[r_hpub_g2, r_d1_g2, r_d2_g2]` (`Some` iff `verifier_form.requires_g2_first_messages()`).
    pub bn254_g2_first_messages: Option<[G2; BN254_G2_FIRST_MESSAGE_COUNT]>,
    /// Canonical `128`-byte `EIP-197` `EvmPrecompile` encodings of `bn254_g2_first_messages` (`Some` iff `verifier_form.requires_g2_first_messages()`).
    pub bn254_g2_first_messages_evm_bytes:
        Option<[[u8; BN254_G2_EVM_BYTES]; BN254_G2_FIRST_MESSAGE_COUNT]>,
}

/// Decoded `E_o`-chained `R_T` resale or `Asset`-scoped grant Schnorr delivery proof carrying `6` nonzero scalars and optional `BN254` `G2` first messages (omitting `G1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchnorrDecodedTransferProof<G2, S> {
    /// Validated pairing curve identifier (`Bn254` or `Bls12_381`).
    pub curve: PairingCurveIdentifier,
    /// Admitted pairing [`VerifierForm`].
    pub verifier_form: VerifierForm,
    /// Admitted resale or `Asset`-scoped grant [`DeliveryPurpose`].
    pub purpose: DeliveryPurpose,
    /// Optional `64`-byte `Alternative D` shared `T3` settlement context digest (`Some` on `AlternativeDConjunctive*`; `None` on `ChainedSchnorr`).
    pub shared_t3_context_digest: Option<[u8; SHARED_T3_CONTEXT_DIGEST_BYTES]>,
    /// Nonzero Fiat–Shamir challenge scalar `c in Fr \ {0}`.
    pub challenge_c: S,
    /// Nonzero Schnorr response scalar `s_x_s = k_x_s + c * x_s`.
    pub response_s_x_s: S,
    /// Nonzero Schnorr response scalar `s_y_s = k_y_s + c * y_s`.
    pub response_s_y_s: S,
    /// Nonzero Schnorr response scalar `s_s = k_s + c * s`.
    pub response_s_s: S,
    /// Nonzero Schnorr response scalar `s_rho = k_rho + c * rho`.
    pub response_s_rho: S,
    /// Nonzero Schnorr response scalar `s_sigma = k_sigma + c * sigma`.
    pub response_s_sigma: S,
    /// Canonical `32`-byte big-endian scalars ordered `[c, s_x_s, s_y_s, s_s, s_rho, s_sigma]`.
    pub scalars_be_bytes: [[u8; SCALAR_CANONICAL_BYTES]; SCHNORR_TRANSFER_SCALAR_COUNT],
    /// Prime-subgroup non-identity `BN254` `G2` first messages ordered `[r_pk2_g2, r_d1_g2, r_d2_g2]` (`Some` iff `verifier_form.requires_g2_first_messages()`).
    pub bn254_g2_first_messages: Option<[G2; BN254_G2_FIRST_MESSAGE_COUNT]>,
    /// Canonical `128`-byte `EIP-197` `EvmPrecompile` encodings of `bn254_g2_first_messages` (`Some` iff `verifier_form.requires_g2_first_messages()`).
    pub bn254_g2_first_messages_evm_bytes:
        Option<[[u8; BN254_G2_EVM_BYTES]; BN254_G2_FIRST_MESSAGE_COUNT]>,
}

/// Closed decoded Schnorr delivery-proof sum partitioning `R_M` (`MintRelation`) and `E_o`-chained `R_T` (`ChainedTransfer`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SchnorrDecodedProof<G2, S> {
    /// Decoded `5`-scalar `R_M` mint or replacement proof.
    MintRelation(SchnorrDecodedMintProof<G2, S>),
    /// Decoded `6`-scalar `E_o`-chained `R_T` resale or grant proof.
    ChainedTransfer(SchnorrDecodedTransferProof<G2, S>),
}

/// Mode receipt recording post-response `BN254` batching weights `(eta_1, eta_2)` and exact `G1` MSM and pairing-term counts (omitting `G1` and `G2`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchnorrBn254WeightedPairingReceipt<S> {
    /// Derived nonzero batching weight `eta_1 in Fr \ {0}` for the second `G2` equation.
    pub weight_eta1: S,
    /// Canonical `32`-byte big-endian encoding of `weight_eta1`.
    pub weight_eta1_be_bytes: [u8; SCALAR_CANONICAL_BYTES],
    /// Derived nonzero batching weight `eta_2 in Fr \ {0}` for the third `G2` equation.
    pub weight_eta2: S,
    /// Canonical `32`-byte big-endian encoding of `weight_eta2`.
    pub weight_eta2_be_bytes: [u8; SCALAR_CANONICAL_BYTES],
    /// Exact `G1` MSM count evaluated (`2` on `R_M`; `3` on `R_T`).
    pub g1_msm_count: usize,
    /// Exact single-call pairing-product pair count evaluated (`8` on `R_M`; `10` on `R_T`).
    pub pairing_term_count: usize,
}

/// Closed dual-form verification-mode receipt recording exact operation counts and (on `BN254`) post-response batching weights (omitting `G1` and `G2`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SchnorrVerificationModeReceipt<S> {
    /// `BLS12-381` `G2`-direct multi-scalar multiplication receipt (`0` pairings).
    G2DirectMsm {
        /// Exact MSM count (`5` on `R_M`; `6` on `R_T`).
        msm_count: usize,
        /// Exact total scalar-multiplication term count (`13` on `R_M`; `16` on `R_T`).
        scalar_mul_count: usize,
    },
    /// `BN254` `G1`-arithmetic plus single-call hash-weighted pairing-product receipt (`0` `G2` arithmetic operations).
    Bn254HashWeightedPairing(SchnorrBn254WeightedPairingReceipt<S>),
}

/// Accepted `R_M` mint or replacement verification receipt recording reconstructed first messages, Fiat–Shamir challenge transcript, and dual-form mode receipt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchnorrMintVerificationReceipt<G1, G2, S> {
    /// Verified pairing curve identifier (`Bn254` or `Bls12_381`).
    pub curve: PairingCurveIdentifier,
    /// Verified pairing [`VerifierForm`].
    pub verifier_form: VerifierForm,
    /// Dual-form [`SchnorrVerificationForm`] executed (`G2DirectMsm` or `Bn254HashWeightedPairing`).
    pub verification_form: SchnorrVerificationForm,
    /// Verified mint or replacement [`DeliveryPurpose`].
    pub purpose: DeliveryPurpose,
    /// Validated `22`-field [`SchnorrStatementContext`].
    pub context: SchnorrStatementContext,
    /// Reconstructed non-identity `R_M` [`SchnorrMintFirstMessages`].
    pub reconstructed_first_messages: SchnorrMintFirstMessages<G1, G2>,
    /// Recomputed Fiat–Shamir [`SchnorrChallengeTranscriptOutput`] matching `proof.challenge_c`.
    pub challenge_transcript: SchnorrChallengeTranscriptOutput<S>,
    /// Dual-form [`SchnorrVerificationModeReceipt`] recording exact operation counts and batching weights.
    pub mode_receipt: SchnorrVerificationModeReceipt<S>,
}

/// Accepted `E_o`-chained `R_T` resale or `Asset`-scoped grant verification receipt recording reconstructed first messages, Fiat–Shamir challenge transcript, and dual-form mode receipt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchnorrTransferVerificationReceipt<G1, G2, S> {
    /// Verified pairing curve identifier (`Bn254` or `Bls12_381`).
    pub curve: PairingCurveIdentifier,
    /// Verified pairing [`VerifierForm`].
    pub verifier_form: VerifierForm,
    /// Dual-form [`SchnorrVerificationForm`] executed (`G2DirectMsm` or `Bn254HashWeightedPairing`).
    pub verification_form: SchnorrVerificationForm,
    /// Verified resale or `Asset`-scoped grant [`DeliveryPurpose`].
    pub purpose: DeliveryPurpose,
    /// Validated `22`-field [`SchnorrStatementContext`].
    pub context: SchnorrStatementContext,
    /// Reconstructed non-identity `R_T` [`SchnorrTransferFirstMessages`].
    pub reconstructed_first_messages: SchnorrTransferFirstMessages<G1, G2>,
    /// Recomputed Fiat–Shamir [`SchnorrChallengeTranscriptOutput`] matching `proof.challenge_c`.
    pub challenge_transcript: SchnorrChallengeTranscriptOutput<S>,
    /// Dual-form [`SchnorrVerificationModeReceipt`] recording exact operation counts and batching weights.
    pub mode_receipt: SchnorrVerificationModeReceipt<S>,
}

/// Closed accepted verification-receipt sum emitted by [`super::ISchnorrVerifierCapability::verify_delivery_products`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SchnorrDeliveryVerificationReceipt<G1, G2, S> {
    /// Accepted `R_M` mint or replacement verification receipt.
    MintRelation(SchnorrMintVerificationReceipt<G1, G2, S>),
    /// Accepted `E_o`-chained `R_T` resale or `Asset`-scoped grant verification receipt.
    ChainedTransfer(SchnorrTransferVerificationReceipt<G1, G2, S>),
}

/// Collaborator and expected-suite constructor parameters for [`SchnorrVerifierCapability::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SchnorrVerifierCapabilityConstructorParams<P, H> {
    /// Expected pairing curve identifier (`Bn254` or `Bls12_381`) verified against `pairing`.
    pub expected_curve: PairingCurveIdentifier,
    /// Expected Fiat–Shamir hash-to-scalar algorithm identifier verified against `scalar_hash`.
    pub expected_scalar_hash_algorithm: HashToScalarAlgorithmId,
    /// Owned curve pairing capability collaborator implementing `IPairingCapability`.
    pub pairing: P,
    /// Owned Fiat–Shamir hash-to-scalar capability collaborator implementing `IHashToScalarCapability + 'static`.
    pub scalar_hash: H,
}

/// Dedicated typed constructor parameters for [`SchnorrVerifierCapability::from_prover`], whose validated [`SchnorrProverCapability`] guarantees suite invariants by construction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SchnorrVerifierCapabilityFromProverParams<P, H> {
    /// Already-admitted [`SchnorrProverCapability`] wrapped infallibly by [`SchnorrVerifierCapability::from_prover`].
    pub prover: SchnorrProverCapability<P, H>,
}

/// Generic dual-form Schnorr delivery-proof reference verifier algebraic capability over `IPairingCapability` and `IHashToScalarCapability`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SchnorrVerifierCapability<P, H> {
    pub(super) declaration: SchnorrVerifierSuiteDeclaration,
    pub(super) prover: SchnorrProverCapability<P, H>,
}

/// Named two-arm outcome of [`SchnorrVerifierCapability::try_new`].
pub type SchnorrVerifierCapabilityTryNewReturn<P, H> =
    Result<SchnorrVerifierCapability<P, H>, SchnorrVerifierError>;

pub(super) type InternalModeReceiptReturn<S> =
    Result<SchnorrVerificationModeReceipt<S>, SchnorrVerifierError>;
