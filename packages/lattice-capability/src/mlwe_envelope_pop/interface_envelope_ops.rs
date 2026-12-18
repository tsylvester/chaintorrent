//! Parameter, payload, and return types for `E81` `I_ν`-omitted stream-matrix expansion, wrap-coin sampling/codecs,
//! single-use wrap-coin custody, credential tail packing, stream masking, single-use masking, and `1`-step unmasking,
//! plus cohesive [`IMlweEnvelopePopCapability`] trait declaration.

use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::{SingleUseCommitReceipt, SingleUseWrapper};
use protocol_products::credential_forms::{CredentialForm, IdentityScope};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, MLWE_MATRIX_SEED_B_BYTES,
};

use crate::ntt_ring::SignedPolynomial;

use super::interface::{
    MlweEnvelopeCiphertext, MlweEnvelopeParameterSet, MlweEnvelopePopError, MlweRecipientPublicKey,
    MlweRecipientPublicMatrix, MlweRecipientSecretKey, MlweSampledWrapCoins,
    MlweSingleUseMaskError, MlweStreamMatrix, MlweUnmaskedCredential, POP_BINDING_DIGEST_BYTES,
};
use super::interface_keygen_pop_ops::{
    DecodeRecipientPublicKeyParams, DecodeRecipientPublicKeyPayload,
    DecodeRecipientPublicKeyReturn, DecodeRecipientSecretKeyParams,
    DecodeRecipientSecretKeyPayload, DecodeRecipientSecretKeyReturn, ExpandRecipientMatrixParams,
    ExpandRecipientMatrixPayload, ExpandRecipientMatrixReturn, GenerateRecipientKeypairParams,
    GenerateRecipientKeypairPayload, GenerateRecipientKeypairReturn, ProveShortKeyPopParams,
    ProveShortKeyPopPayload, ProveShortKeyPopReturn, VerifyShortKeyPopParams,
    VerifyShortKeyPopPayload, VerifyShortKeyPopReturn,
};

/// Parameters slot for [`IMlweEnvelopePopCapability::expand_stream_matrix`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExpandStreamMatrixParams {
    /// Governing validated `Module-LWE` parameter set.
    pub parameters: MlweEnvelopeParameterSet,
}

/// Payload slot for [`IMlweEnvelopePopCapability::expand_stream_matrix`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ExpandStreamMatrixPayload {
    /// Non-zero `64`-byte deployment `C12-MP` parameter-set digest.
    pub parameter_set_digest: [u8; POP_BINDING_DIGEST_BYTES],
    /// Non-zero `32`-byte recipient public matrix seed `matrix_seed_b`.
    pub matrix_seed_b: [u8; MLWE_MATRIX_SEED_B_BYTES],
}

/// Success return value of [`IMlweEnvelopePopCapability::expand_stream_matrix`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExpandStreamMatrixSuccessReturn {
    /// Deterministically expanded `A_{str} ∈ R_p^{e\_rest\_len × ν_{env}}` with precomputed NTT rows.
    pub stream_matrix: MlweStreamMatrix,
}

/// Two-arm return type for [`IMlweEnvelopePopCapability::expand_stream_matrix`].
pub type ExpandStreamMatrixReturn = Result<ExpandStreamMatrixSuccessReturn, MlweEnvelopePopError>;

/// Parameters slot for [`IMlweEnvelopePopCapability::sample_wrap_coins`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SampleWrapCoinsParams {
    /// Governing validated `Module-LWE` parameter set.
    pub parameters: MlweEnvelopeParameterSet,
}

/// Borrowed payload slot for [`IMlweEnvelopePopCapability::sample_wrap_coins`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Copy, Debug)]
pub struct SampleWrapCoinsPayload<'a> {
    /// Borrowed `SecretWrapper` wrap seed (`32..=1024` declared bytes).
    pub wrap_seed: &'a SecretWrapper,
    /// Public transcript context (`0..=65_536` bytes).
    pub transcript_context: &'a [u8],
}

/// Success return value of [`IMlweEnvelopePopCapability::sample_wrap_coins`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Debug)]
pub struct SampleWrapCoinsSuccessReturn {
    /// Zeroize-on-drop sampled `(s_{eph}, r_{kem, 0}, e_{kem, 0}, e_{kem, 1}, e_{str})` wrap coins.
    pub wrap_coins: MlweSampledWrapCoins,
}

/// Two-arm return type for [`IMlweEnvelopePopCapability::sample_wrap_coins`].
pub type SampleWrapCoinsReturn = Result<SampleWrapCoinsSuccessReturn, MlweEnvelopePopError>;

/// Parameters slot for [`IMlweEnvelopePopCapability::pack_wrap_coins`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackWrapCoinsParams {
    /// Governing validated `Module-LWE` parameter set.
    pub parameters: MlweEnvelopeParameterSet,
}

/// Borrowed payload slot for [`IMlweEnvelopePopCapability::pack_wrap_coins`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Copy, Debug)]
pub struct PackWrapCoinsPayload<'a> {
    /// Sampled wrap coins matching `params.parameters`.
    pub wrap_coins: &'a MlweSampledWrapCoins,
}

/// Success return value of [`IMlweEnvelopePopCapability::pack_wrap_coins`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Debug)]
pub struct PackWrapCoinsSuccessReturn {
    /// Constant-time packed `SecretWrapper` under `SecretMaterialKind::ProtocolWitness`.
    pub lattice_wrap_coins: SecretWrapper,
}

/// Two-arm return type for [`IMlweEnvelopePopCapability::pack_wrap_coins`].
pub type PackWrapCoinsReturn = Result<PackWrapCoinsSuccessReturn, MlweEnvelopePopError>;

/// Parameters slot for [`IMlweEnvelopePopCapability::unpack_wrap_coins`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnpackWrapCoinsParams {
    /// Governing validated `Module-LWE` parameter set.
    pub parameters: MlweEnvelopeParameterSet,
}

/// Borrowed payload slot for [`IMlweEnvelopePopCapability::unpack_wrap_coins`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Copy, Debug)]
pub struct UnpackWrapCoinsPayload<'a> {
    /// Borrowed `SecretWrapper` holding packed wrap coins under `SecretMaterialKind::ProtocolWitness`.
    pub lattice_wrap_coins: &'a SecretWrapper,
}

/// Success return value of [`IMlweEnvelopePopCapability::unpack_wrap_coins`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Debug)]
pub struct UnpackWrapCoinsSuccessReturn {
    /// Unpacked zeroize-on-drop wrap coins `(s_{eph}, r_{kem, 0}, e_{kem, 0}, e_{kem, 1}, e_{str})`.
    pub wrap_coins: MlweSampledWrapCoins,
}

/// Two-arm return type for [`IMlweEnvelopePopCapability::unpack_wrap_coins`].
pub type UnpackWrapCoinsReturn = Result<UnpackWrapCoinsSuccessReturn, MlweEnvelopePopError>;

/// Parameters slot for [`IMlweEnvelopePopCapability::encode_single_use_wrap_coins`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncodeSingleUseWrapCoinsParams {
    /// Governing validated `Module-LWE` parameter set.
    pub parameters: MlweEnvelopeParameterSet,
    /// Explicit credential identity scope (`IdentityScope::Asset` or `IdentityScope::Entitlement`).
    pub identity_scope: IdentityScope,
}

/// Borrowed payload slot for [`IMlweEnvelopePopCapability::encode_single_use_wrap_coins`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Copy, Debug)]
pub struct EncodeSingleUseWrapCoinsPayload<'a> {
    /// Sampled wrap coins to pack and move into scoped `SingleUseWrapper` custody.
    pub wrap_coins: &'a MlweSampledWrapCoins,
}

/// Success return value of [`IMlweEnvelopePopCapability::encode_single_use_wrap_coins`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Debug)]
pub struct EncodeSingleUseWrapCoinsSuccessReturn {
    /// Move-only `AssetScoped` or `EntitlementScoped` `SingleUseWrapper` over `ProtocolWitness` wrap coins.
    pub single_use_wrap_coins: SingleUseWrapper,
}

/// Two-arm return type for [`IMlweEnvelopePopCapability::encode_single_use_wrap_coins`].
pub type EncodeSingleUseWrapCoinsReturn =
    Result<EncodeSingleUseWrapCoinsSuccessReturn, MlweEnvelopePopError>;

/// Parameters slot for [`IMlweEnvelopePopCapability::inspect_single_use_wrap_coins`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InspectSingleUseWrapCoinsParams {
    /// Governing validated `Module-LWE` parameter set.
    pub parameters: MlweEnvelopeParameterSet,
    /// Expected [`IdentityScope`] checked ahead of secret byte exposure.
    pub identity_scope: IdentityScope,
}

/// Borrowed payload slot for [`IMlweEnvelopePopCapability::inspect_single_use_wrap_coins`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Copy, Debug)]
pub struct InspectSingleUseWrapCoinsPayload<'a> {
    /// Borrowed `SingleUseWrapper` inspected without consuming single-use custody.
    pub single_use_wrap_coins: &'a SingleUseWrapper,
}

/// Success return value of [`IMlweEnvelopePopCapability::inspect_single_use_wrap_coins`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Debug)]
pub struct InspectSingleUseWrapCoinsSuccessReturn {
    /// Unpacked zeroize-on-drop wrap coins reconstructed in place.
    pub wrap_coins: MlweSampledWrapCoins,
}

/// Two-arm return type for [`IMlweEnvelopePopCapability::inspect_single_use_wrap_coins`].
pub type InspectSingleUseWrapCoinsReturn =
    Result<InspectSingleUseWrapCoinsSuccessReturn, MlweEnvelopePopError>;

/// Parameters slot for [`IMlweEnvelopePopCapability::pack_credential_e_rest`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackCredentialERestParams {
    /// Governing validated `Module-LWE` parameter set.
    pub parameters: MlweEnvelopeParameterSet,
}

/// Borrowed payload slot for [`IMlweEnvelopePopCapability::pack_credential_e_rest`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PackCredentialERestPayload<'a> {
    /// `e_rest_len` non-zero `Primary256` credential tail polynomials within `[-payload_abs_bound, payload_abs_bound]`.
    pub e_rest_polynomials: &'a [SignedPolynomial],
}

/// Success return value of [`IMlweEnvelopePopCapability::pack_credential_e_rest`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Debug)]
pub struct PackCredentialERestSuccessReturn {
    /// Constant-time packed `SecretWrapper` under `SecretMaterialKind::DecryptedCredential` (`4_096..=131_072` B).
    pub credential_e_rest: SecretWrapper,
}

/// Two-arm return type for [`IMlweEnvelopePopCapability::pack_credential_e_rest`].
pub type PackCredentialERestReturn = Result<PackCredentialERestSuccessReturn, MlweEnvelopePopError>;

/// Parameters slot for [`IMlweEnvelopePopCapability::unpack_credential_e_rest`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnpackCredentialERestParams {
    /// Governing validated `Module-LWE` parameter set.
    pub parameters: MlweEnvelopeParameterSet,
}

/// Borrowed payload slot for [`IMlweEnvelopePopCapability::unpack_credential_e_rest`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Copy, Debug)]
pub struct UnpackCredentialERestPayload<'a> {
    /// Borrowed `SecretWrapper` holding `e_{rest}` under `SecretMaterialKind::DecryptedCredential`.
    pub credential_e_rest: &'a SecretWrapper,
}

/// Success return value of [`IMlweEnvelopePopCapability::unpack_credential_e_rest`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Debug)]
pub struct UnpackCredentialERestSuccessReturn {
    /// Unpacked zeroize-on-drop `MlweUnmaskedCredential`.
    pub credential: MlweUnmaskedCredential,
}

/// Two-arm return type for [`IMlweEnvelopePopCapability::unpack_credential_e_rest`].
pub type UnpackCredentialERestReturn =
    Result<UnpackCredentialERestSuccessReturn, MlweEnvelopePopError>;

/// Parameters slot for [`IMlweEnvelopePopCapability::mask_credential_stream`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MaskCredentialStreamParams {
    /// Governing validated `Module-LWE` parameter set.
    pub parameters: MlweEnvelopeParameterSet,
}

/// Borrowed payload slot for [`IMlweEnvelopePopCapability::mask_credential_stream`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Copy, Debug)]
pub struct MaskCredentialStreamPayload<'a> {
    /// Validated recipient public key `(matrix_seed_b, t_B)`.
    pub public_key: &'a MlweRecipientPublicKey,
    /// Expanded recipient public matrix `B_0` matching `public_key.matrix_seed_b()`.
    pub public_matrix: &'a MlweRecipientPublicMatrix,
    /// Expanded stream matrix `A_{str}` matching `public_key.matrix_seed_b()`.
    pub stream_matrix: &'a MlweStreamMatrix,
    /// Sampled wrap coins `(s_{eph}, r_{kem, 0}, e_{kem, 0}, e_{kem, 1}, e_{str})`.
    pub wrap_coins: &'a MlweSampledWrapCoins,
    /// `e_rest_len` non-zero `Primary256` credential tail polynomials within `[-payload_abs_bound, payload_abs_bound]`.
    pub e_rest_polynomials: &'a [SignedPolynomial],
}

/// Success return value of [`IMlweEnvelopePopCapability::mask_credential_stream`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MaskCredentialStreamSuccessReturn {
    /// Validated `E81` `I_ν`-omitted stream-envelope ciphertext `(ct_{kem}, ct_{pay})`.
    pub ciphertext: MlweEnvelopeCiphertext,
}

/// Two-arm return type for [`IMlweEnvelopePopCapability::mask_credential_stream`].
pub type MaskCredentialStreamReturn =
    Result<MaskCredentialStreamSuccessReturn, MlweEnvelopePopError>;

/// Parameters slot for [`IMlweEnvelopePopCapability::mask_credential_from_single_use_seed`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MaskCredentialSingleUseParams {
    /// Governing validated `Module-LWE` parameter set.
    pub parameters: MlweEnvelopeParameterSet,
    /// Target `Module-LWE`-backed recipient delivery algebra (`ModuleLweCat3`, `ModuleLweCat5`, or `DualModuleLweBls12_381`).
    pub envelope_algebra: EnvelopeAlgebraIdentifier,
    /// Target `C12-MP` or `Alternative D` credential suite form compatible with `envelope_algebra`.
    pub credential_form: CredentialForm,
}

/// Consuming single-use payload slot for [`IMlweEnvelopePopCapability::mask_credential_from_single_use_seed`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Debug)]
pub struct MaskCredentialSingleUsePayload<'a> {
    /// Non-zero `64`-byte deployment `C12-MP` parameter-set digest.
    pub parameter_set_digest: [u8; POP_BINDING_DIGEST_BYTES],
    /// Validated recipient public key `(matrix_seed_b, t_B)`.
    pub public_key: &'a MlweRecipientPublicKey,
    /// Borrowed `SecretWrapper` holding `e_{rest}` under `SecretMaterialKind::DecryptedCredential`.
    pub credential_e_rest: &'a SecretWrapper,
    /// Secret-backed move-only `SingleUseWrapper` wrap seed (`32..=1024` B) returned unconsumed on pre-commit refusal.
    pub wrap_seed: SingleUseWrapper,
    /// Public transcript context (`0..=65_536` bytes).
    pub transcript_context: &'a [u8],
}

/// Success return value of [`IMlweEnvelopePopCapability::mask_credential_from_single_use_seed`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Debug)]
pub struct MaskCredentialSingleUseSuccessReturn {
    /// Masked `E81` `I_ν`-omitted stream-envelope ciphertext `(ct_{kem}, ct_{pay})`.
    pub ciphertext: MlweEnvelopeCiphertext,
    /// Move-only `SingleUseWrapper` (`AssetScoped` or `EntitlementScoped`) holding `ProtocolWitness` wrap coins for downstream `LNP22` VE.
    pub single_use_wrap_coins: SingleUseWrapper,
    /// Secret-free consumption receipt emitted when `wrap_seed` committed under `SingleUseCommitMode::OutputEmission`.
    pub seed_commit_receipt: SingleUseCommitReceipt,
}

/// Two-arm pre-effect single-use recovery return type for [`IMlweEnvelopePopCapability::mask_credential_from_single_use_seed`].
pub type MaskCredentialSingleUseReturn =
    Result<MaskCredentialSingleUseSuccessReturn, MlweSingleUseMaskError>;

/// Parameters slot for [`IMlweEnvelopePopCapability::decode_envelope_ciphertext`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodeEnvelopeCiphertextParams {
    /// Governing validated `Module-LWE` parameter set.
    pub parameters: MlweEnvelopeParameterSet,
}

/// Borrowed payload slot for [`IMlweEnvelopePopCapability::decode_envelope_ciphertext`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DecodeEnvelopeCiphertextPayload<'a> {
    /// Candidate bit-packed `ct_{kem}` wire slice (`(nu_env + 1) * 32 * modulus_bits` B).
    pub kem_ciphertext_ct_kem: &'a [u8],
    /// Candidate bit-packed `ct_{pay}` wire slice (`e_rest_len * 32 * modulus_bits` B).
    pub payload_stream_ct_pay: &'a [u8],
}

/// Success return value of [`IMlweEnvelopePopCapability::decode_envelope_ciphertext`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodeEnvelopeCiphertextSuccessReturn {
    /// Validated canonical non-zero `MlweEnvelopeCiphertext`.
    pub ciphertext: MlweEnvelopeCiphertext,
}

/// Two-arm return type for [`IMlweEnvelopePopCapability::decode_envelope_ciphertext`].
pub type DecodeEnvelopeCiphertextReturn =
    Result<DecodeEnvelopeCiphertextSuccessReturn, MlweEnvelopePopError>;

/// Parameters slot for [`IMlweEnvelopePopCapability::unmask_credential_stream`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnmaskCredentialStreamParams {
    /// Governing validated `Module-LWE` parameter set.
    pub parameters: MlweEnvelopeParameterSet,
}

/// Borrowed payload slot for [`IMlweEnvelopePopCapability::unmask_credential_stream`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Copy, Debug)]
pub struct UnmaskCredentialStreamPayload<'a> {
    /// Recipient short secret key `s_B`.
    pub secret_key: &'a MlweRecipientSecretKey,
    /// Expanded stream matrix `A_{str}` matching the sender's `(parameter_set_digest, matrix_seed_b)`.
    pub stream_matrix: &'a MlweStreamMatrix,
    /// Validated `E81` stream-envelope ciphertext `(ct_{kem}, ct_{pay})`.
    pub ciphertext: &'a MlweEnvelopeCiphertext,
}

/// Success return value of [`IMlweEnvelopePopCapability::unmask_credential_stream`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Debug)]
pub struct UnmaskCredentialStreamSuccessReturn {
    /// Constant-time verified zeroize-on-drop unmasked credential tail `e_{rest}` (`SecretMaterialKind::DecryptedCredential`).
    pub credential: MlweUnmaskedCredential,
}

/// Two-arm return type for [`IMlweEnvelopePopCapability::unmask_credential_stream`].
pub type UnmaskCredentialStreamReturn =
    Result<UnmaskCredentialStreamSuccessReturn, MlweEnvelopePopError>;

/// Cohesive thread-safe algebraic-capability trait for `Module-LWE` recipient key generation, `0x09` `ctMlwePopVerify`
/// `T1` short-key proof-of-possession proving and verification (`LC-08`), and zero-error balanced base-`3` + `E81`
/// `I_ν`-omitted stream-envelope masking, single-use seed custody, and `1`-step unmasking (`CR-04`).
pub trait IMlweEnvelopePopCapability: Send + Sync {
    /// Deterministically expands `B_0 ∈ R_p^{ν_{env} × ν_{env}}` from a non-zero `32`-byte `matrix_seed_b`.
    fn expand_recipient_public_matrix(
        &self,
        params: ExpandRecipientMatrixParams,
        payload: ExpandRecipientMatrixPayload,
    ) -> ExpandRecipientMatrixReturn;

    /// Deterministically generates a compact `(matrix_seed_b, t_B)` recipient public key and `e_B`-omitted `s_B` secret key.
    fn generate_recipient_keypair(
        &self,
        params: GenerateRecipientKeypairParams,
        payload: GenerateRecipientKeypairPayload<'_>,
    ) -> GenerateRecipientKeypairReturn;

    /// Validates and unpacks a compact `(matrix_seed_b, public_vector_t_b)` recipient public key.
    fn decode_recipient_public_key(
        &self,
        params: DecodeRecipientPublicKeyParams,
        payload: DecodeRecipientPublicKeyPayload<'_>,
    ) -> DecodeRecipientPublicKeyReturn;

    /// Validates and unpacks a borrowed `SecretWrapper` (`RecipientEnvelopeSecret`) into a zeroize-on-drop `MlweRecipientSecretKey`.
    fn decode_recipient_secret_key(
        &self,
        params: DecodeRecipientSecretKeyParams,
        payload: DecodeRecipientSecretKeyPayload<'_>,
    ) -> DecodeRecipientSecretKeyReturn;

    /// Proves a `0x09` `ctMlwePopVerify` `T1` short-key proof of possession over `p | q_{pop}` composite CRT and `E84` QROM stages.
    fn prove_short_key_pop(
        &self,
        params: ProveShortKeyPopParams,
        payload: ProveShortKeyPopPayload<'_>,
    ) -> ProveShortKeyPopReturn;

    /// Verifies a `0x09` `ctMlwePopVerify` `T1` short-key proof of possession against a registration context and public key.
    fn verify_short_key_pop(
        &self,
        params: VerifyShortKeyPopParams,
        payload: VerifyShortKeyPopPayload<'_>,
    ) -> VerifyShortKeyPopReturn;

    /// Deterministically expands `A_{str} ∈ R_p^{e\_rest\_len × ν_{env}}` from non-zero `(parameter_set_digest, matrix_seed_b)`.
    fn expand_stream_matrix(
        &self,
        params: ExpandStreamMatrixParams,
        payload: ExpandStreamMatrixPayload,
    ) -> ExpandStreamMatrixReturn;

    /// Deterministically samples ternary `s_{eph}` and `CBD_2` `(r_{kem, 0}, e_{kem, 0}, e_{kem, 1}, e_{str})` wrap coins.
    fn sample_wrap_coins(
        &self,
        params: SampleWrapCoinsParams,
        payload: SampleWrapCoinsPayload<'_>,
    ) -> SampleWrapCoinsReturn;

    /// Packs `MlweSampledWrapCoins` in constant time into a `SecretWrapper` under `SecretMaterialKind::ProtocolWitness`.
    fn pack_wrap_coins(
        &self,
        params: PackWrapCoinsParams,
        payload: PackWrapCoinsPayload<'_>,
    ) -> PackWrapCoinsReturn;

    /// Unpacks a borrowed `SecretWrapper` (`ProtocolWitness`) in constant time into `MlweSampledWrapCoins`.
    fn unpack_wrap_coins(
        &self,
        params: UnpackWrapCoinsParams,
        payload: UnpackWrapCoinsPayload<'_>,
    ) -> UnpackWrapCoinsReturn;

    /// Packs `MlweSampledWrapCoins` into a scoped (`AssetScoped` or `EntitlementScoped`) move-only `SingleUseWrapper`.
    fn encode_single_use_wrap_coins(
        &self,
        params: EncodeSingleUseWrapCoinsParams,
        payload: EncodeSingleUseWrapCoinsPayload<'_>,
    ) -> EncodeSingleUseWrapCoinsReturn;

    /// Borrow-inspects a scoped `SingleUseWrapper` via `inspect_for_receipt` and unpacks `MlweSampledWrapCoins` without consuming custody.
    fn inspect_single_use_wrap_coins(
        &self,
        params: InspectSingleUseWrapCoinsParams,
        payload: InspectSingleUseWrapCoinsPayload<'_>,
    ) -> InspectSingleUseWrapCoinsReturn;

    /// Packs `e_rest_len` bounded credential tail polynomials in constant time into `SecretWrapper` (`DecryptedCredential`).
    fn pack_credential_e_rest(
        &self,
        params: PackCredentialERestParams,
        payload: PackCredentialERestPayload<'_>,
    ) -> PackCredentialERestReturn;

    /// Unpacks a borrowed `SecretWrapper` (`DecryptedCredential`) in constant time into `MlweUnmaskedCredential`.
    fn unpack_credential_e_rest(
        &self,
        params: UnpackCredentialERestParams,
        payload: UnpackCredentialERestPayload<'_>,
    ) -> UnpackCredentialERestReturn;

    /// Masks `e_{rest}` under `(B_0, t_B, A_{str})` and `wrap_coins` into an `E81` `I_ν`-omitted `MlweEnvelopeCiphertext`.
    fn mask_credential_stream(
        &self,
        params: MaskCredentialStreamParams,
        payload: MaskCredentialStreamPayload<'_>,
    ) -> MaskCredentialStreamReturn;

    /// Masks `credential_e_rest` from a single-use `wrap_seed`, returning `wrap_seed` unconsumed inside `MlweSingleUseMaskError` on pre-commit refusal.
    fn mask_credential_from_single_use_seed(
        &self,
        params: MaskCredentialSingleUseParams,
        payload: MaskCredentialSingleUsePayload<'_>,
    ) -> MaskCredentialSingleUseReturn;

    /// Validates and unpacks bit-packed `(kem_ciphertext_ct_kem, payload_stream_ct_pay)` into `MlweEnvelopeCiphertext`.
    fn decode_envelope_ciphertext(
        &self,
        params: DecodeEnvelopeCiphertextParams,
        payload: DecodeEnvelopeCiphertextPayload<'_>,
    ) -> DecodeEnvelopeCiphertextReturn;

    /// Recovers `s_{eph}` and `1`-step unmasks `e_{rest}` with constant-time KEM and stream noise-box verification (`CR-04`).
    fn unmask_credential_stream(
        &self,
        params: UnmaskCredentialStreamParams,
        payload: UnmaskCredentialStreamPayload<'_>,
    ) -> UnmaskCredentialStreamReturn;
}
