//! Public verification-anchor, statement, first-message, transcript, nonce-seed, zeroizing witness, proof-material, classical-output, and [`SchnorrProverCapability`] types for [`super`].

use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::SingleUseCommitReceipt;
use hash_to_scalar_capability::scalar_hash_trait::HashToScalarAlgorithmId;
use pairing_capability::pairing_trait::{PairingCurveIdentifier, SCALAR_CANONICAL_BYTES};
use protocol_products::credential_forms::{
    BN254_EIP197_G2_BYTES, CredentialForm, PAIRING_SCALAR_BYTES,
};
use protocol_products::delivery_statements::{
    BN254_G2_FIRST_MESSAGE_COUNT, DeliveryProofProduct, DeliveryPurpose, SCHNORR_MINT_SCALAR_COUNT,
    SCHNORR_TRANSFER_SCALAR_COUNT, VerifierForm,
};

use crate::elgamal_envelope::{ElGamalEnvelopeCapability, SecretScalarMaterialInput};

use super::interface::{
    SchnorrIdentityScope, SchnorrProverSuiteDeclaration, SchnorrStatementContext,
};
use super::interface_error::SchnorrProverError;

const ANCHOR_AND_DIGEST_BYTES64: usize = 64;

/// Public verification anchor binding canonical curve generators `(g1, g2)`, non-identity issuer verification key `hpub_g2`, and domain-bound target point `target_point_f_i_g1` (`F_I = u0 · u1^I`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchnorrVerificationAnchor<G1, G2> {
    /// Validated pairing curve identifier (`Bn254` or `Bls12_381`).
    pub curve: PairingCurveIdentifier,
    /// Admitted pairing [`VerifierForm`].
    pub verifier_form: VerifierForm,
    /// Closed [`SchnorrIdentityScope`] (`Asset` vs `Entitlement`) under which `target_point_f_i_g1` was bound.
    pub identity_scope: SchnorrIdentityScope,
    /// Non-zero `64`-byte `ParameterSetDigest` bytes binding parameter set, witnesses, wrap coins, and envelopes.
    pub parameter_set_digest_bytes: [u8; ANCHOR_AND_DIGEST_BYTES64],
    /// Canonical prime-order `G1` generator `g1`.
    pub g1: G1,
    /// Canonical prime-order `G2` generator `g2`.
    pub g2: G2,
    /// Non-identity prime-subgroup `G2` issuer verification key `hpub = g2^alpha`.
    pub hpub_g2: G2,
    /// Non-identity prime-subgroup `G1` Boneh–Boyen identity target point `F_I = u0 · u1^I`.
    pub target_point_f_i_g1: G1,
    /// Canonical `SourceGroupEncodingFormat::EvmPrecompile` encoding of `g1`.
    pub g1_evm_bytes: Vec<u8>,
    /// Canonical `SourceGroupEncodingFormat::EvmPrecompile` encoding of `g2`.
    pub g2_evm_bytes: Vec<u8>,
    /// Canonical `SourceGroupEncodingFormat::EvmPrecompile` encoding of `hpub_g2`.
    pub hpub_g2_evm_bytes: Vec<u8>,
    /// Canonical `SourceGroupEncodingFormat::EvmPrecompile` encoding of `target_point_f_i_g1`.
    pub target_point_f_i_g1_evm_bytes: Vec<u8>,
}

/// Validated non-identity prime-subgroup dual-group recipient or author ElGamal public-key elements `(pk1 in G1 \ {O}, pk2 in G2 \ {O})`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchnorrPublicKeyPoints<G1, G2> {
    /// Validated pairing curve identifier (`Bn254` or `Bls12_381`).
    pub curve: PairingCurveIdentifier,
    /// Non-identity `G1` public-key element `pk1`.
    pub pk1_g1: G1,
    /// Non-identity `G2` public-key element `pk2`.
    pub pk2_g2: G2,
    /// Canonical `SourceGroupEncodingFormat::EvmPrecompile` encoding of `pk1_g1`.
    pub pk1_g1_evm_bytes: Vec<u8>,
    /// Canonical `SourceGroupEncodingFormat::EvmPrecompile` encoding of `pk2_g2`.
    pub pk2_g2_evm_bytes: Vec<u8>,
}

/// Validated non-identity prime-subgroup dual-group ElGamal ciphertext elements `(C1, C2 in G1 \ {O}; D1, D2 in G2 \ {O})`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchnorrEnvelopePoints<G1, G2> {
    /// Validated pairing curve identifier (`Bn254` or `Bls12_381`).
    pub curve: PairingCurveIdentifier,
    /// Non-identity `G1` ephemeral ciphertext component `C1 = g1^rho`.
    pub c1_g1: G1,
    /// Non-identity `G1` masked credential ciphertext component `C2 = A · pk1^rho`.
    pub c2_g1: G1,
    /// Non-identity `G2` ephemeral ciphertext component `D1 = g2^sigma`.
    pub d1_g2: G2,
    /// Non-identity `G2` masked credential ciphertext component `D2 = B · pk2^sigma`.
    pub d2_g2: G2,
    /// Canonical `SourceGroupEncodingFormat::EvmPrecompile` encoding of `c1_g1`.
    pub c1_g1_evm_bytes: Vec<u8>,
    /// Canonical `SourceGroupEncodingFormat::EvmPrecompile` encoding of `c2_g1`.
    pub c2_g1_evm_bytes: Vec<u8>,
    /// Canonical `SourceGroupEncodingFormat::EvmPrecompile` encoding of `d1_g2`.
    pub d1_g2_evm_bytes: Vec<u8>,
    /// Canonical `SourceGroupEncodingFormat::EvmPrecompile` encoding of `d2_g2`.
    pub d2_g2_evm_bytes: Vec<u8>,
}

/// Validated algebraic mint or replacement delivery-statement material (`R_M`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchnorrMintStatementMaterial<G1, G2> {
    /// Validated `22`-field statement transcript context.
    pub context: SchnorrStatementContext,
    /// Validated recipient ElGamal public-key points `(pk1_b, pk2_b)`.
    pub recipient_public_key: SchnorrPublicKeyPoints<G1, G2>,
    /// Validated newly delivered ElGamal ciphertext points `E_n = (C1_n, C2_n, D1_n, D2_n)`.
    pub new_envelope: SchnorrEnvelopePoints<G1, G2>,
}

/// Validated algebraic `E_o`-chained resale or `Asset`-scoped grant delivery-statement material (`R_T`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchnorrTransferStatementMaterial<G1, G2> {
    /// Validated `22`-field statement transcript context (`previous_envelope_digest.is_some()`).
    pub context: SchnorrStatementContext,
    /// Validated author ElGamal public-key points `(pk1_s, pk2_s)`.
    pub author_public_key: SchnorrPublicKeyPoints<G1, G2>,
    /// Validated recipient ElGamal public-key points `(pk1_b, pk2_b)`.
    pub recipient_public_key: SchnorrPublicKeyPoints<G1, G2>,
    /// Non-zero `64`-byte stored digest of `previous_envelope` (`E_o`).
    pub previous_envelope_digest: [u8; ANCHOR_AND_DIGEST_BYTES64],
    /// Validated prior settled ElGamal ciphertext points `E_o = (C1_o, C2_o, D1_o, D2_o)`.
    pub previous_envelope: SchnorrEnvelopePoints<G1, G2>,
    /// Validated newly delivered ElGamal ciphertext points `E_n = (C1_n, C2_n, D1_n, D2_n)` (`!= previous_envelope`).
    pub new_envelope: SchnorrEnvelopePoints<G1, G2>,
}

/// Non-identity Schnorr first-message commitments `(R_c1_g1, R_c2_g1, R_hpub_g2, R_d1_g2, R_d2_g2)` and canonical `EvmPrecompile` encodings for `R_M`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchnorrMintFirstMessages<G1, G2> {
    /// Non-identity `G1` commitment `R_c1_g1 = g1^{k_rho}`.
    pub r_c1_g1: G1,
    /// Non-identity `G1` commitment `R_c2_g1 = g1^{k_alpha} · F_I^{k_r} · pk1_b^{k_rho}`.
    pub r_c2_g1: G1,
    /// Non-identity `G2` commitment `R_hpub_g2 = g2^{k_alpha}`.
    pub r_hpub_g2: G2,
    /// Non-identity `G2` commitment `R_d1_g2 = g2^{k_sigma}`.
    pub r_d1_g2: G2,
    /// Non-identity `G2` commitment `R_d2_g2 = g2^{k_r} · pk2_b^{k_sigma}`.
    pub r_d2_g2: G2,
    /// Canonical `SourceGroupEncodingFormat::EvmPrecompile` encoding of `r_c1_g1`.
    pub r_c1_g1_evm_bytes: Vec<u8>,
    /// Canonical `SourceGroupEncodingFormat::EvmPrecompile` encoding of `r_c2_g1`.
    pub r_c2_g1_evm_bytes: Vec<u8>,
    /// Canonical `SourceGroupEncodingFormat::EvmPrecompile` encoding of `r_hpub_g2`.
    pub r_hpub_g2_evm_bytes: Vec<u8>,
    /// Canonical `SourceGroupEncodingFormat::EvmPrecompile` encoding of `r_d1_g2`.
    pub r_d1_g2_evm_bytes: Vec<u8>,
    /// Canonical `SourceGroupEncodingFormat::EvmPrecompile` encoding of `r_d2_g2`.
    pub r_d2_g2_evm_bytes: Vec<u8>,
}

/// Non-identity Schnorr first-message commitments `(R_pk1_g1, R_c1_g1, R_c2_g1, R_pk2_g2, R_d1_g2, R_d2_g2)` and canonical `EvmPrecompile` encodings for `E_o`-chained `R_T`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchnorrTransferFirstMessages<G1, G2> {
    /// Non-identity `G1` commitment `R_pk1_g1 = g1^{k_x_s}`.
    pub r_pk1_g1: G1,
    /// Non-identity `G1` commitment `R_c1_g1 = g1^{k_rho}`.
    pub r_c1_g1: G1,
    /// Non-identity `G1` commitment `R_c2_g1 = (-C1_o)^{k_x_s} · F_I^{k_s} · pk1_b^{k_rho}`.
    pub r_c2_g1: G1,
    /// Non-identity `G2` commitment `R_pk2_g2 = g2^{k_y_s}`.
    pub r_pk2_g2: G2,
    /// Non-identity `G2` commitment `R_d1_g2 = g2^{k_sigma}`.
    pub r_d1_g2: G2,
    /// Non-identity `G2` commitment `R_d2_g2 = (-D1_o)^{k_y_s} · g2^{k_s} · pk2_b^{k_sigma}`.
    pub r_d2_g2: G2,
    /// Canonical `SourceGroupEncodingFormat::EvmPrecompile` encoding of `r_pk1_g1`.
    pub r_pk1_g1_evm_bytes: Vec<u8>,
    /// Canonical `SourceGroupEncodingFormat::EvmPrecompile` encoding of `r_c1_g1`.
    pub r_c1_g1_evm_bytes: Vec<u8>,
    /// Canonical `SourceGroupEncodingFormat::EvmPrecompile` encoding of `r_c2_g1`.
    pub r_c2_g1_evm_bytes: Vec<u8>,
    /// Canonical `SourceGroupEncodingFormat::EvmPrecompile` encoding of `r_pk2_g2`.
    pub r_pk2_g2_evm_bytes: Vec<u8>,
    /// Canonical `SourceGroupEncodingFormat::EvmPrecompile` encoding of `r_d1_g2`.
    pub r_d1_g2_evm_bytes: Vec<u8>,
    /// Canonical `SourceGroupEncodingFormat::EvmPrecompile` encoding of `r_d2_g2`.
    pub r_d2_g2_evm_bytes: Vec<u8>,
}

/// Injective big-endian Fiat–Shamir transcript bytes and nonzero challenge scalar `c in Fr \ {0}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchnorrChallengeTranscriptOutput<S> {
    /// Serialized injective big-endian Fiat–Shamir transcript byte vector.
    pub transcript_bytes: Vec<u8>,
    /// Nonzero Fiat–Shamir challenge scalar `c in Fr \ {0}`.
    pub challenge_c: S,
    /// Canonical `32`-byte big-endian encoding of `challenge_c`.
    pub challenge_c_be_bytes: [u8; SCALAR_CANONICAL_BYTES],
}

/// Non-consuming secret-scalar seed bundle for the four `R_M` blinding nonces `(k_alpha, k_r, k_rho, k_sigma)`.
#[derive(Clone, Copy, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct SchnorrMintNonceSeeds<'a> {
    /// Borrowed `32`-byte canonical or `64`-byte wide secret seed for `k_alpha`.
    pub nonce_alpha_seed: SecretScalarMaterialInput<'a>,
    /// Borrowed `32`-byte canonical or `64`-byte wide secret seed for `k_r`.
    pub nonce_r_seed: SecretScalarMaterialInput<'a>,
    /// Borrowed `32`-byte canonical or `64`-byte wide secret seed for `k_rho`.
    pub nonce_rho_seed: SecretScalarMaterialInput<'a>,
    /// Borrowed `32`-byte canonical or `64`-byte wide secret seed for `k_sigma`.
    pub nonce_sigma_seed: SecretScalarMaterialInput<'a>,
}

/// Non-consuming secret-scalar seed bundle for the five `R_T` blinding nonces `(k_x_s, k_y_s, k_s, k_rho, k_sigma)`.
#[derive(Clone, Copy, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct SchnorrTransferNonceSeeds<'a> {
    /// Borrowed `32`-byte canonical or `64`-byte wide secret seed for `k_x_s`.
    pub nonce_x_s_seed: SecretScalarMaterialInput<'a>,
    /// Borrowed `32`-byte canonical or `64`-byte wide secret seed for `k_y_s`.
    pub nonce_y_s_seed: SecretScalarMaterialInput<'a>,
    /// Borrowed `32`-byte canonical or `64`-byte wide secret seed for `k_s`.
    pub nonce_s_seed: SecretScalarMaterialInput<'a>,
    /// Borrowed `32`-byte canonical or `64`-byte wide secret seed for `k_rho`.
    pub nonce_rho_seed: SecretScalarMaterialInput<'a>,
    /// Borrowed `32`-byte canonical or `64`-byte wide secret seed for `k_sigma`.
    pub nonce_sigma_seed: SecretScalarMaterialInput<'a>,
}

/// Zeroize-on-drop `R_M` mint/replacement witness material `(alpha, r, rho, sigma)` enforcing `rho != sigma` and secret-redacting `Debug`.
#[derive(Clone)]
pub struct SchnorrMintWitnessMaterial<S: zeroize::Zeroize> {
    /// Validated pairing curve identifier (`Bn254` or `Bls12_381`).
    pub curve: PairingCurveIdentifier,
    /// Admitted pairing [`CredentialForm`].
    pub credential_form: CredentialForm,
    /// Nonzero master issuance scalar `alpha in Fr \ {0}` zeroized on drop.
    pub master_scalar_alpha: S,
    /// Nonzero per-issuance scalar `r in Fr \ {0}` zeroized on drop.
    pub issuance_scalar_r: S,
    /// Nonzero `G1` ElGamal wrap coin `rho in Fr \ {0}` zeroized on drop.
    pub coin_rho: S,
    /// Distinct nonzero `G2` ElGamal wrap coin `sigma in Fr \ {0}` (`rho != sigma`) zeroized on drop.
    pub coin_sigma: S,
    /// `SecretWrapper` holding canonical `32`-byte `alpha` bytes.
    pub master_scalar_alpha_secret: SecretWrapper,
    /// `SecretWrapper` holding canonical `32`-byte `r` bytes.
    pub issuance_scalar_r_secret: SecretWrapper,
    /// `SecretWrapper` holding canonical `32`-byte `rho` bytes.
    pub coin_rho_secret: SecretWrapper,
    /// `SecretWrapper` holding canonical `32`-byte `sigma` bytes.
    pub coin_sigma_secret: SecretWrapper,
}

/// Zeroize-on-drop `R_T` chained transfer/grant witness material `(x_s, y_s, s, rho, sigma)` enforcing `x_s != y_s`, `rho != sigma`, and secret-redacting `Debug`.
#[derive(Clone)]
pub struct SchnorrTransferWitnessMaterial<S: zeroize::Zeroize> {
    /// Validated pairing curve identifier (`Bn254` or `Bls12_381`).
    pub curve: PairingCurveIdentifier,
    /// Admitted pairing [`CredentialForm`].
    pub credential_form: CredentialForm,
    /// Nonzero author `G1` decryption scalar `x_s in Fr \ {0}` zeroized on drop.
    pub author_scalar_x: S,
    /// Distinct nonzero author `G2` decryption scalar `y_s in Fr \ {0}` (`x_s != y_s`) zeroized on drop.
    pub author_scalar_y: S,
    /// Nonzero credential rerandomization scalar `s in Fr \ {0}` zeroized on drop.
    pub rerandomization_scalar_s: S,
    /// Nonzero `G1` ElGamal wrap coin `rho in Fr \ {0}` zeroized on drop.
    pub coin_rho: S,
    /// Distinct nonzero `G2` ElGamal wrap coin `sigma in Fr \ {0}` (`rho != sigma`) zeroized on drop.
    pub coin_sigma: S,
    /// `SecretWrapper` holding canonical `32`-byte `x_s` bytes.
    pub author_scalar_x_secret: SecretWrapper,
    /// `SecretWrapper` holding canonical `32`-byte `y_s` bytes.
    pub author_scalar_y_secret: SecretWrapper,
    /// `SecretWrapper` holding canonical `32`-byte `s` bytes.
    pub rerandomization_scalar_s_secret: SecretWrapper,
    /// `SecretWrapper` holding canonical `32`-byte `rho` bytes.
    pub coin_rho_secret: SecretWrapper,
    /// `SecretWrapper` holding canonical `32`-byte `sigma` bytes.
    pub coin_sigma_secret: SecretWrapper,
}

/// Proved `R_M` mint or replacement Schnorr proof material carrying first messages, nonzero challenge/responses, `5` big-endian scalar encodings, and optional `BN254` `G2` first messages.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchnorrMintProofMaterial<G1, G2, S> {
    /// Validated pairing curve identifier (`Bn254` or `Bls12_381`).
    pub curve: PairingCurveIdentifier,
    /// Admitted pairing [`VerifierForm`].
    pub verifier_form: VerifierForm,
    /// Admitted mint or replacement [`DeliveryPurpose`].
    pub purpose: DeliveryPurpose,
    /// Non-identity Schnorr first-message commitments.
    pub first_messages: SchnorrMintFirstMessages<G1, G2>,
    /// Nonzero Fiat–Shamir challenge `c in Fr \ {0}`.
    pub challenge_c: S,
    /// Nonzero Schnorr response `s_alpha = k_alpha + c * alpha`.
    pub response_s_alpha: S,
    /// Nonzero Schnorr response `s_r = k_r + c * r`.
    pub response_s_r: S,
    /// Nonzero Schnorr response `s_rho = k_rho + c * rho`.
    pub response_s_rho: S,
    /// Nonzero Schnorr response `s_sigma = k_sigma + c * sigma`.
    pub response_s_sigma: S,
    /// Canonical `32`-byte big-endian scalars ordered `[c, s_alpha, s_r, s_rho, s_sigma]`.
    pub scalars_be_bytes: [[u8; PAIRING_SCALAR_BYTES]; SCHNORR_MINT_SCALAR_COUNT],
    /// Canonical `128`-byte `EIP-197` `BN254` `G2` first messages ordered `[r_hpub_g2, r_d1_g2, r_d2_g2]` (`Some` iff `verifier_form.requires_g2_first_messages()`).
    pub bn254_g2_first_messages:
        Option<[[u8; BN254_EIP197_G2_BYTES]; BN254_G2_FIRST_MESSAGE_COUNT]>,
}

/// Proved `E_o`-chained `R_T` resale or `Asset`-scoped grant Schnorr proof material carrying first messages, nonzero challenge/responses, `6` big-endian scalar encodings, and optional `BN254` `G2` first messages.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchnorrTransferProofMaterial<G1, G2, S> {
    /// Validated pairing curve identifier (`Bn254` or `Bls12_381`).
    pub curve: PairingCurveIdentifier,
    /// Admitted pairing [`VerifierForm`].
    pub verifier_form: VerifierForm,
    /// Admitted resale or `Asset`-scoped grant [`DeliveryPurpose`].
    pub purpose: DeliveryPurpose,
    /// Non-identity Schnorr first-message commitments.
    pub first_messages: SchnorrTransferFirstMessages<G1, G2>,
    /// Nonzero Fiat–Shamir challenge `c in Fr \ {0}`.
    pub challenge_c: S,
    /// Nonzero Schnorr response `s_x_s = k_x_s + c * x_s`.
    pub response_s_x_s: S,
    /// Nonzero Schnorr response `s_y_s = k_y_s + c * y_s`.
    pub response_s_y_s: S,
    /// Nonzero Schnorr response `s_s = k_s + c * s`.
    pub response_s_s: S,
    /// Nonzero Schnorr response `s_rho = k_rho + c * rho`.
    pub response_s_rho: S,
    /// Nonzero Schnorr response `s_sigma = k_sigma + c * sigma`.
    pub response_s_sigma: S,
    /// Canonical `32`-byte big-endian scalars ordered `[c, s_x_s, s_y_s, s_s, s_rho, s_sigma]`.
    pub scalars_be_bytes: [[u8; PAIRING_SCALAR_BYTES]; SCHNORR_TRANSFER_SCALAR_COUNT],
    /// Canonical `128`-byte `EIP-197` `BN254` `G2` first messages ordered `[r_pk2_g2, r_d1_g2, r_d2_g2]` (`Some` iff `verifier_form.requires_g2_first_messages()`).
    pub bn254_g2_first_messages:
        Option<[[u8; BN254_EIP197_G2_BYTES]; BN254_G2_FIRST_MESSAGE_COUNT]>,
}

/// Classical single-use-committing mint/replacement proof product, proof material, and consumption receipts emitted by [`super::ISchnorrProverCapability::prove_classical_mint`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchnorrClassicalMintOutput<G1, G2, S> {
    /// Canonically encoded classical [`DeliveryProofProduct`].
    pub proof_product: DeliveryProofProduct,
    /// Algebraic [`SchnorrMintProofMaterial`] backing `proof_product`.
    pub proof_material: SchnorrMintProofMaterial<G1, G2, S>,
    /// Secret-free single-use commit receipt for the consumed `ReissueWitnessProduct`.
    pub reissue_witness_commit_receipt: SingleUseCommitReceipt,
    /// Secret-free single-use commit receipt for the consumed `WrapCoinsProduct`.
    pub wrap_coins_commit_receipt: SingleUseCommitReceipt,
}

/// Classical single-use-committing resale/grant proof product, proof material, and consumption receipts emitted by [`super::ISchnorrProverCapability::prove_classical_transfer`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchnorrClassicalTransferOutput<G1, G2, S> {
    /// Canonically encoded classical [`DeliveryProofProduct`].
    pub proof_product: DeliveryProofProduct,
    /// Algebraic [`SchnorrTransferProofMaterial`] backing `proof_product`.
    pub proof_material: SchnorrTransferProofMaterial<G1, G2, S>,
    /// Secret-free single-use commit receipt for the consumed `ReissueWitnessProduct`.
    pub reissue_witness_commit_receipt: SingleUseCommitReceipt,
    /// Secret-free single-use commit receipt for the consumed `WrapCoinsProduct`.
    pub wrap_coins_commit_receipt: SingleUseCommitReceipt,
}

/// Collaborator and expected-suite constructor parameters for [`SchnorrProverCapability::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SchnorrProverCapabilityConstructorParams<P, H> {
    /// Expected pairing curve identifier (`Bn254` or `Bls12_381`) verified against `pairing`.
    pub expected_curve: PairingCurveIdentifier,
    /// Expected Fiat–Shamir hash-to-scalar algorithm identifier verified against `scalar_hash`.
    pub expected_scalar_hash_algorithm: HashToScalarAlgorithmId,
    /// Owned curve pairing capability collaborator implementing `IPairingCapability`.
    pub pairing: P,
    /// Owned Fiat–Shamir hash-to-scalar capability collaborator implementing `IHashToScalarCapability + 'static`.
    pub scalar_hash: H,
}

/// Generic chained Schnorr Fiat–Shamir delivery-proof prover and transcript builder algebraic capability over `IPairingCapability` and `IHashToScalarCapability`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SchnorrProverCapability<P, H> {
    pub(super) declaration: SchnorrProverSuiteDeclaration,
    pub(super) elgamal: ElGamalEnvelopeCapability<P, H>,
}

/// Named two-arm outcome of [`SchnorrProverCapability::try_new`].
pub type SchnorrProverCapabilityTryNewReturn<P, H> =
    Result<SchnorrProverCapability<P, H>, SchnorrProverError>;
