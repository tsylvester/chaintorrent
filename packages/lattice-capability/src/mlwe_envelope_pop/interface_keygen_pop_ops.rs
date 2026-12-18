//! Parameter, payload, and return types for recipient `Module-LWE` matrix expansion, keypair generation,
//! public/secret key codecs, and `0x09` `ctMlwePopVerify` `T1` short-key proof-of-possession proving and verification.

use boundary_wrappers::secret_wrapper::SecretWrapper;
use protocol_products::envelope_and_pop_forms::MLWE_MATRIX_SEED_B_BYTES;

use crate::abdlop_commitment::QromChainingDigest;

use super::interface::{
    MlweEnvelopeParameterSet, MlweEnvelopePopError, MlwePopRegistrationContext,
    MlweRecipientPublicKey, MlweRecipientPublicMatrix, MlweRecipientSecretKey, MlweT1PopProof,
};
#[cfg(doc)]
use super::interface_envelope_ops::IMlweEnvelopePopCapability;

/// Parameters slot for [`IMlweEnvelopePopCapability::expand_recipient_public_matrix`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExpandRecipientMatrixParams {
    /// Governing validated `Module-LWE` parameter set.
    pub parameters: MlweEnvelopeParameterSet,
}

/// Payload slot for [`IMlweEnvelopePopCapability::expand_recipient_public_matrix`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ExpandRecipientMatrixPayload {
    /// Non-zero `32`-byte public matrix expansion seed `matrix_seed_b`.
    pub matrix_seed_b: [u8; MLWE_MATRIX_SEED_B_BYTES],
}

/// Success return value of [`IMlweEnvelopePopCapability::expand_recipient_public_matrix`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExpandRecipientMatrixSuccessReturn {
    /// Deterministically expanded `B_0 ∈ R_p^{ν_{env} × ν_{env}}` with precomputed NTT columns and transpose rows.
    pub matrix: MlweRecipientPublicMatrix,
}

/// Two-arm return type for [`IMlweEnvelopePopCapability::expand_recipient_public_matrix`].
pub type ExpandRecipientMatrixReturn =
    Result<ExpandRecipientMatrixSuccessReturn, MlweEnvelopePopError>;

/// Parameters slot for [`IMlweEnvelopePopCapability::generate_recipient_keypair`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GenerateRecipientKeypairParams {
    /// Governing validated `Module-LWE` parameter set.
    pub parameters: MlweEnvelopeParameterSet,
}

/// Borrowed payload slot for [`IMlweEnvelopePopCapability::generate_recipient_keypair`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Copy, Debug)]
pub struct GenerateRecipientKeypairPayload<'a> {
    /// Borrowed `SecretWrapper` key-generation seed (`32..=1024` declared bytes).
    pub keygen_seed: &'a SecretWrapper,
    /// Public transcript context (`0..=65_536` bytes).
    pub transcript_context: &'a [u8],
}

/// Success return value of [`IMlweEnvelopePopCapability::generate_recipient_keypair`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Debug)]
pub struct GenerateRecipientKeypairSuccessReturn {
    /// Compact `(matrix_seed_b, t_B)` recipient public key.
    pub public_key: MlweRecipientPublicKey,
    /// Zeroize-on-drop `e_B`-omitted `s_B` recipient secret key under `SecretMaterialKind::RecipientEnvelopeSecret`.
    pub secret_key: MlweRecipientSecretKey,
    /// Expanded public matrix `B_0` corresponding to `public_key.matrix_seed_b()`.
    pub public_matrix: MlweRecipientPublicMatrix,
}

/// Two-arm return type for [`IMlweEnvelopePopCapability::generate_recipient_keypair`].
pub type GenerateRecipientKeypairReturn =
    Result<GenerateRecipientKeypairSuccessReturn, MlweEnvelopePopError>;

/// Parameters slot for [`IMlweEnvelopePopCapability::decode_recipient_public_key`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodeRecipientPublicKeyParams {
    /// Governing validated `Module-LWE` parameter set.
    pub parameters: MlweEnvelopeParameterSet,
}

/// Borrowed payload slot for [`IMlweEnvelopePopCapability::decode_recipient_public_key`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DecodeRecipientPublicKeyPayload<'a> {
    /// Candidate `32`-byte public matrix seed `matrix_seed_b`.
    pub matrix_seed_b: [u8; MLWE_MATRIX_SEED_B_BYTES],
    /// Candidate bit-packed public vector `t_B` byte slice.
    pub public_vector_t_b: &'a [u8],
}

/// Success return value of [`IMlweEnvelopePopCapability::decode_recipient_public_key`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodeRecipientPublicKeySuccessReturn {
    /// Validated non-zero recipient public key `(matrix_seed_b, t_B)`.
    pub public_key: MlweRecipientPublicKey,
}

/// Two-arm return type for [`IMlweEnvelopePopCapability::decode_recipient_public_key`].
pub type DecodeRecipientPublicKeyReturn =
    Result<DecodeRecipientPublicKeySuccessReturn, MlweEnvelopePopError>;

/// Parameters slot for [`IMlweEnvelopePopCapability::decode_recipient_secret_key`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodeRecipientSecretKeyParams {
    /// Governing validated `Module-LWE` parameter set.
    pub parameters: MlweEnvelopeParameterSet,
}

/// Borrowed payload slot for [`IMlweEnvelopePopCapability::decode_recipient_secret_key`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Copy, Debug)]
pub struct DecodeRecipientSecretKeyPayload<'a> {
    /// Borrowed `SecretWrapper` holding packed `s_B` under `SecretMaterialKind::RecipientEnvelopeSecret`.
    pub short_secret_s_b: &'a SecretWrapper,
}

/// Success return value of [`IMlweEnvelopePopCapability::decode_recipient_secret_key`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Debug)]
pub struct DecodeRecipientSecretKeySuccessReturn {
    /// Validated zeroize-on-drop recipient secret key `s_B`.
    pub secret_key: MlweRecipientSecretKey,
}

/// Two-arm return type for [`IMlweEnvelopePopCapability::decode_recipient_secret_key`].
pub type DecodeRecipientSecretKeyReturn =
    Result<DecodeRecipientSecretKeySuccessReturn, MlweEnvelopePopError>;

/// Parameters slot for [`IMlweEnvelopePopCapability::prove_short_key_pop`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProveShortKeyPopParams {
    /// Governing validated `Module-LWE` envelope and `T1` PoP parameter set.
    pub parameters: MlweEnvelopeParameterSet,
}

/// Borrowed payload slot for [`IMlweEnvelopePopCapability::prove_short_key_pop`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Copy, Debug)]
pub struct ProveShortKeyPopPayload<'a> {
    /// Validated registration context binding suite, principal, signer commitment, and public-key digest.
    pub registration_context: &'a MlwePopRegistrationContext,
    /// Registered `(matrix_seed_b, t_B)` recipient public key.
    pub public_key: &'a MlweRecipientPublicKey,
    /// Short `s_B` recipient secret key (`e_B = center_lift(t_B - B_0^T · s_B mod p)` reconstructed internally).
    pub secret_key: &'a MlweRecipientSecretKey,
    /// Borrowed `SecretWrapper` proving randomness seed (`32..=1024` declared bytes).
    pub proving_seed: &'a SecretWrapper,
    /// Public transcript context (`0..=65_536` bytes).
    pub transcript_context: &'a [u8],
}

/// Success return value of [`IMlweEnvelopePopCapability::prove_short_key_pop`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Debug)]
pub struct ProveShortKeyPopSuccessReturn {
    /// Validated `0x09` `ctMlwePopVerify` `T1` short-key proof of possession (`1_024..=262_144` B).
    pub pop_proof: MlweT1PopProof,
    /// Stage-4 `64`-byte `cSHAKE256-512` `E84` QROM Fiat–Shamir chaining digest `h_4`.
    pub final_chaining_digest: QromChainingDigest,
}

/// Two-arm return type for [`IMlweEnvelopePopCapability::prove_short_key_pop`].
pub type ProveShortKeyPopReturn = Result<ProveShortKeyPopSuccessReturn, MlweEnvelopePopError>;

/// Parameters slot for [`IMlweEnvelopePopCapability::verify_short_key_pop`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyShortKeyPopParams {
    /// Governing validated `Module-LWE` envelope and `T1` PoP parameter set.
    pub parameters: MlweEnvelopeParameterSet,
}

/// Borrowed payload slot for [`IMlweEnvelopePopCapability::verify_short_key_pop`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifyShortKeyPopPayload<'a> {
    /// Expected registration context binding suite, principal, signer commitment, and public-key digest.
    pub registration_context: &'a MlwePopRegistrationContext,
    /// Registered `(matrix_seed_b, t_B)` recipient public key.
    pub public_key: &'a MlweRecipientPublicKey,
    /// Candidate `0x09` `T1` PoP wire bytes (`1_024..=262_144` B).
    pub t1_pop_proof_bytes: &'a [u8],
}

/// Success return value of [`IMlweEnvelopePopCapability::verify_short_key_pop`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VerifyShortKeyPopSuccessReturn {
    /// Verified Stage-4 `64`-byte `cSHAKE256-512` `E84` QROM Fiat–Shamir chaining digest `h_4`.
    pub final_chaining_digest: QromChainingDigest,
}

/// Two-arm return type for [`IMlweEnvelopePopCapability::verify_short_key_pop`].
pub type VerifyShortKeyPopReturn = Result<VerifyShortKeyPopSuccessReturn, MlweEnvelopePopError>;
