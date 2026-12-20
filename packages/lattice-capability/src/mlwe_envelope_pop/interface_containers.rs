//! Validated `T1` PoP proof, `E81` stream ciphertext, zeroize-on-drop secret containers, move-only pre-effect
//! single-use recovery error, and stateless [`MlweEnvelopePopEngine`] types for [`super`].

use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
#[cfg(any(test, feature = "test-support"))]
use protocol_products::credential_forms::CredentialForm;
#[cfg(any(test, feature = "test-support"))]
use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;

use crate::abdlop_commitment::{
    AbdlopCommitment, AbdlopCommitmentEngine, AbdlopOpeningResponse, AbdlopRingElement,
};
use crate::discrete_gaussian::DiscreteGaussianEngine;
use crate::ntt_ring::{LatticeRingEngine, RingPolynomial, SignedPolynomial};

use super::interface::MlweEnvelopeParameterSet;
use super::interface_error::MlweEnvelopePopError;

/// Typed constructor parameters for [`MlweT1PopProof::try_new`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Debug)]
pub struct MlweT1PopProofConstructorParams {
    /// Governing validated `Module-LWE` envelope and `T1` PoP parameter set.
    pub parameters: MlweEnvelopeParameterSet,
    /// Stage-1 `ABDLOP` commitment `(t_{A, 1}, t_B)` over `q_{pop} = p * q_{2, pop}`.
    pub commitment: AbdlopCommitment,
    /// Stage-2 bimodal `Bin_1` projected response `z^{(e)} ∈ R^{N_{proj} / 256}`.
    pub projected_response: Vec<SignedPolynomial>,
    /// Stage-3 `2`-for-`1` `σ_{-1}`-trace-packed evaluation polynomials `h_0 .. h_{λ/2 - 1} ∈ R_{q_{pop}}`.
    pub packed_evaluations: Vec<AbdlopRingElement>,
    /// Stage-4 masked Ajtai round `w_1` (`gamma_cut > 0`) or full `w` (`gamma_cut == 0`).
    pub w_high_or_full: Vec<AbdlopRingElement>,
    /// Stage-4 masked linear quadratic-batching difference `d_1 = g_1 - q_1_mask ∈ R_{q_{pop}}`.
    pub d1_element: AbdlopRingElement,
    /// Stage-4 masked constant quadratic-batching term `v_{quad} = g_0 + b_{1, quad}^T · y_{2, 1} ∈ R_{q_{pop}}`.
    pub v_quad_element: AbdlopRingElement,
    /// Stage-4 `R_p`-linear key-relation mask `u_{mask} = B_0^T · y_{1, s} + y_{1, e} mod p ∈ R_p^{ν_{env}}`.
    pub u_mask_polynomials: Vec<RingPolynomial>,
    /// Stage-4 `RO4` `σ_{-1}`-symmetric challenge polynomial `c ∈ S^{σ_{-1}}_{κ_c}`.
    pub challenge_polynomial: SignedPolynomial,
    /// Final `ABDLOP` opening response `(z_1, z_2` or `z_{2, 1}`, `compression_hints)`.
    pub opening_response: AbdlopOpeningResponse,
    /// Canonical serialized `T1` PoP wire bytes bounded to `MIN_MLWE_T1_POP_PROOF_BYTES..=MAX_MLWE_T1_POP_PROOF_BYTES`.
    pub t1_pop_proof_bytes: Vec<u8>,
}

/// Two-arm return type for [`MlweT1PopProof::try_new`].
pub type MlweT1PopProofTryNewReturn = Result<MlweT1PopProof, MlweEnvelopePopError>;

/// Validated `0x09` `ctMlwePopVerify` `T1` short-key proof-of-possession transcript and canonical wire encoding.
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Debug)]
pub struct MlweT1PopProof {
    /// Governing validated `Module-LWE` envelope and `T1` PoP parameter set.
    pub(super) parameters: MlweEnvelopeParameterSet,
    /// Stage-1 `ABDLOP` commitment `(t_{A, 1}, t_B)`.
    pub(super) commitment: AbdlopCommitment,
    /// Stage-2 bimodal `Bin_1` projected response `z^{(e)}`.
    pub(super) projected_response: Vec<SignedPolynomial>,
    /// Stage-3 `2`-for-`1` trace-packed evaluation polynomials `h_0 .. h_{λ/2 - 1}`.
    pub(super) packed_evaluations: Vec<AbdlopRingElement>,
    /// Stage-4 masked Ajtai round `w_1` or `w`.
    pub(super) w_high_or_full: Vec<AbdlopRingElement>,
    /// Stage-4 masked linear quadratic-batching difference `d_1`.
    pub(super) d1_element: AbdlopRingElement,
    /// Stage-4 masked constant quadratic-batching term `v_{quad}`.
    pub(super) v_quad_element: AbdlopRingElement,
    /// Stage-4 `R_p`-linear key-relation mask `u_{mask}`.
    pub(super) u_mask_polynomials: Vec<RingPolynomial>,
    /// Stage-4 `σ_{-1}`-symmetric challenge polynomial `c`.
    pub(super) challenge_polynomial: SignedPolynomial,
    /// Final `ABDLOP` opening response.
    pub(super) opening_response: AbdlopOpeningResponse,
    /// Canonical `T1` PoP wire payload (`1_024..=262_144` bytes).
    pub(super) t1_pop_proof_bytes: Vec<u8>,
}

/// Typed constructor parameters for [`MlweEnvelopeCiphertext::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlweEnvelopeCiphertextConstructorParams {
    /// Governing validated `Module-LWE` parameter set.
    pub parameters: MlweEnvelopeParameterSet,
    /// KEM vector component `u_{kem} = B_0 · r_{kem, 0} + e_{kem, 0} mod p ∈ R_p^{ν_{env}}`.
    pub u_kem: Vec<RingPolynomial>,
    /// KEM scalar polynomial `v_{kem} = t_B^T · r_{kem, 0} + e_{kem, 1} + Δ_{kem} · m_{eph} mod p ∈ R_p`.
    pub v_kem: RingPolynomial,
    /// `E81` `I_ν`-omitted stream payload `ct_{pay} = A_{str} · s_{eph} + e_{str} + 8 · e_{rest} mod p ∈ R_p^{e\_rest\_len}`.
    pub ct_pay_polynomials: Vec<RingPolynomial>,
    /// Bit-packed `(u_{kem}, v_{kem})` bytes (`1_024..=32_768` B).
    pub kem_ciphertext_ct_kem: Vec<u8>,
    /// Bit-packed `ct_{pay}` bytes (`4_096..=131_072` B).
    pub payload_stream_ct_pay: Vec<u8>,
}

/// Two-arm return type for [`MlweEnvelopeCiphertext::try_new`].
pub type MlweEnvelopeCiphertextTryNewReturn = Result<MlweEnvelopeCiphertext, MlweEnvelopePopError>;

/// Validated `E81` `I_ν`-omitted `Module-LWE` stream-envelope ciphertext `(ct_{kem}, ct_{pay})`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlweEnvelopeCiphertext {
    /// Governing validated `Module-LWE` parameter set.
    pub(super) parameters: MlweEnvelopeParameterSet,
    /// KEM header vector `u_{kem} ∈ R_p^{ν_{env}}`.
    pub(super) u_kem: Vec<RingPolynomial>,
    /// KEM header polynomial `v_{kem} ∈ R_p`.
    pub(super) v_kem: RingPolynomial,
    /// Stream payload polynomials `ct_{pay} ∈ R_p^{e\_rest\_len}`.
    pub(super) ct_pay_polynomials: Vec<RingPolynomial>,
    /// Bit-packed `ct_{kem}` wire bytes.
    pub(super) kem_ciphertext_ct_kem: Vec<u8>,
    /// Bit-packed `ct_{pay}` wire bytes.
    pub(super) payload_stream_ct_pay: Vec<u8>,
}

/// Typed constructor parameters moving short secret polynomials and `SecretWrapper` under [`MlweRecipientSecretKey`] custody.
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone)]
pub struct MlweRecipientSecretKeyConstructorParams {
    /// Governing validated `Module-LWE` parameter set.
    pub parameters: MlweEnvelopeParameterSet,
    /// Short `CBD_2` secret key vector `s_B ∈ [-2, 2]^{ν_{env} × 256}` (`e_B`-omitted).
    pub s_b_polynomials: Vec<SignedPolynomial>,
    /// Packed `SecretWrapper` under `SecretMaterialKind::RecipientEnvelopeSecret` (`nu_env * 96` B).
    pub short_secret_s_b: SecretWrapper,
}

/// Two-arm return type for [`MlweRecipientSecretKey::try_new`].
pub type MlweRecipientSecretKeyTryNewReturn = Result<MlweRecipientSecretKey, MlweEnvelopePopError>;

/// Zeroize-on-drop `Module-LWE` recipient secret key `s_B` redacting coefficients and bytes in `Debug` and `Display`.
#[derive(Clone)]
pub struct MlweRecipientSecretKey {
    /// Governing validated `Module-LWE` parameter set.
    pub(super) parameters: MlweEnvelopeParameterSet,
    /// Short `CBD_2` polynomials `s_B`, cleared and zeroized on `Drop`.
    pub(super) s_b_polynomials: Vec<SignedPolynomial>,
    /// Zeroizing `SecretWrapper` under `SecretMaterialKind::RecipientEnvelopeSecret`.
    pub(super) short_secret_s_b: SecretWrapper,
}

/// Typed constructor parameters moving sampled wrap-coin polynomials under [`MlweSampledWrapCoins`] custody.
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone)]
pub struct MlweSampledWrapCoinsConstructorParams {
    /// Governing validated `Module-LWE` parameter set.
    pub parameters: MlweEnvelopeParameterSet,
    /// Uniform ternary ephemeral stream secret `s_{eph} ∈ {-1, 0, 1}^{ν_{env} × 256}`.
    pub s_eph: Vec<SignedPolynomial>,
    /// `CBD_2` KEM randomness `r_{kem, 0} ∈ [-2, 2]^{ν_{env} × 256}`.
    pub r_kem_0: Vec<SignedPolynomial>,
    /// `CBD_2` KEM vector noise `e_{kem, 0} ∈ [-2, 2]^{ν_{env} × 256}`.
    pub e_kem_0: Vec<SignedPolynomial>,
    /// `CBD_2` KEM scalar noise `e_{kem, 1} ∈ [-2, 2]^{256}`.
    pub e_kem_1: SignedPolynomial,
    /// `CBD_2` payload stream noise `e_{str} ∈ [-2, 2]^{e\_rest\_len × 256}`.
    pub e_str: Vec<SignedPolynomial>,
}

/// Two-arm return type for [`MlweSampledWrapCoins::try_new`].
pub type MlweSampledWrapCoinsTryNewReturn = Result<MlweSampledWrapCoins, MlweEnvelopePopError>;

/// Zeroize-on-drop sampled `Module-LWE` wrap coins `(s_{eph}, r_{kem, 0}, e_{kem, 0}, e_{kem, 1}, e_{str})`.
#[derive(Clone)]
pub struct MlweSampledWrapCoins {
    /// Governing validated `Module-LWE` parameter set.
    pub(super) parameters: MlweEnvelopeParameterSet,
    /// Uniform ternary ephemeral stream secret `s_{eph}`, cleared on `Drop`.
    pub(super) s_eph: Vec<SignedPolynomial>,
    /// `CBD_2` KEM randomness `r_{kem, 0}`, cleared on `Drop`.
    pub(super) r_kem_0: Vec<SignedPolynomial>,
    /// `CBD_2` KEM vector noise `e_{kem, 0}`, cleared on `Drop`.
    pub(super) e_kem_0: Vec<SignedPolynomial>,
    /// Single-element `CBD_2` KEM scalar noise `[e_{kem, 1}]`, cleared on `Drop`.
    pub(super) e_kem_1: Vec<SignedPolynomial>,
    /// `CBD_2` stream noise `e_{str}`, cleared on `Drop`.
    pub(super) e_str: Vec<SignedPolynomial>,
}

/// Typed constructor parameters moving unmasked credential tail polynomials and `SecretWrapper` under [`MlweUnmaskedCredential`] custody.
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone)]
pub struct MlweUnmaskedCredentialConstructorParams {
    /// Governing validated `Module-LWE` parameter set.
    pub parameters: MlweEnvelopeParameterSet,
    /// Unmasked `C12-MP` `I_ν`-omitted credential tail polynomials `e_{rest} ∈ [-payload_abs_bound, payload_abs_bound]^{e\_rest\_len × 256}`.
    pub e_rest_polynomials: Vec<SignedPolynomial>,
    /// Packed `SecretWrapper` under `SecretMaterialKind::DecryptedCredential` (`4_096..=131_072` B).
    pub credential_e_rest: SecretWrapper,
}

/// Two-arm return type for [`MlweUnmaskedCredential::try_new`].
pub type MlweUnmaskedCredentialTryNewReturn = Result<MlweUnmaskedCredential, MlweEnvelopePopError>;

/// Zeroize-on-drop unmasked `C12-MP` credential tail `e_{rest}` redacting coefficients and bytes in `Debug` and `Display`.
#[derive(Clone)]
pub struct MlweUnmaskedCredential {
    /// Governing validated `Module-LWE` parameter set.
    pub(super) parameters: MlweEnvelopeParameterSet,
    /// Unmasked `e_{rest}` polynomials, cleared on `Drop`.
    pub(super) e_rest_polynomials: Vec<SignedPolynomial>,
    /// Zeroizing `SecretWrapper` under `SecretMaterialKind::DecryptedCredential`.
    pub(super) credential_e_rest: SecretWrapper,
}

/// Dedicated typed constructor parameters for [`MlweSingleUseMaskError::new`].
pub struct MlweSingleUseMaskErrorConstructorParams {
    /// Secret-free typed refusal reason explaining why single-use masking halted ahead of seed consumption.
    pub reason: MlweEnvelopePopError,
    /// Unconsumed move-only [`SingleUseWrapper`] preserved intact for pre-effect error recovery.
    pub unconsumed: SingleUseWrapper,
}

pub(super) struct MlweSingleUseMaskErrorData {
    /// Secret-free typed refusal reason.
    pub(super) reason: MlweEnvelopePopError,
    /// Unconsumed move-only single-use wrap seed wrapper.
    pub(super) unconsumed: SingleUseWrapper,
}

pub(super) struct ExtractedCrtPair {
    /// Primary `R_p` residue polynomial component.
    pub(super) primary: RingPolynomial,
    /// Auxiliary `R_{q_2}` residue polynomial component.
    pub(super) auxiliary: RingPolynomial,
}

pub(super) struct TrialBdlopAuxiliaries {
    /// Bimodal range-projection sign `b_sign ∈ {-1, 1}`.
    pub(super) bimodal_sign: i8,
    /// Zero-anchored trace-garbage masks `g_0 .. g_{λ/2 - 1}`.
    pub(super) garbage_masks: Vec<AbdlopRingElement>,
    /// Linear quadratic-batching mask `q_1_mask`.
    pub(super) q1_mask: AbdlopRingElement,
}

pub(super) struct Stage4QuadAndKeyMask {
    /// Stage-4 constant quadratic-batching element `v_{quad}`.
    pub(super) v_quad_element: AbdlopRingElement,
    /// Stage-4 `R_p`-linear key-relation mask `u_{mask}`.
    pub(super) u_mask_polynomials: Vec<RingPolynomial>,
}

#[cfg(any(test, feature = "test-support"))]
pub(super) struct CategoryAlgebraAndForm {
    /// Matching `Module-LWE` recipient envelope algebra identifier.
    pub(super) algebra: EnvelopeAlgebraIdentifier,
    /// Matching `C12-MP` asset-scoped credential suite form.
    pub(super) credential_form: CredentialForm,
}

/// Move-only (`!Clone`, `!Copy`) pre-effect recovery error returning the unconsumed [`SingleUseWrapper`] by move (`CR-04`).
pub struct MlweSingleUseMaskError {
    /// Boxed private error payload keeping [`Result`] error arms pointer-sized (`8` B).
    pub(super) inner: Box<MlweSingleUseMaskErrorData>,
}

/// Typed constructor parameters injecting ring, Gaussian, and `ABDLOP` capabilities into [`MlweEnvelopePopEngine::new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MlweEnvelopePopEngineConstructorParams<
    R = LatticeRingEngine,
    G = DiscreteGaussianEngine,
    A = AbdlopCommitmentEngine<R, G>,
> {
    /// Cyclotomic ring, incomplete NTT, CRT, norm, and secret-packing capability (`R: ILatticeRingCapability`).
    pub lattice_ring: R,
    /// Constant-time `SHAKE256`-seeded discrete Gaussian, `CBD_2`, and uniform ternary sampler (`G: IDiscreteGaussianCapability`).
    pub discrete_gaussian: G,
    /// `ABDLOP` exact binary-slack norm commitment and `E84` `cSHAKE256-512` QROM Fiat–Shamir capability (`A: IAbdlopCommitmentCapability`).
    pub abdlop_commitment: A,
}

/// Stateless deterministic implementation of [`super::IMlweEnvelopePopCapability`] generic over `R`, `G`, and `A`.
///
/// # Examples
///
/// ```
/// // Covers: CR-04@v2, BRANCH-ENGINE-NEW, BRANCH-KEYGEN-SUCCESS, BRANCH-MASK-SINGLE-USE-SUCCESS, BRANCH-UNMASK-SUCCESS
/// // Contract: MlweEnvelopePopEngine generates compact (seed_B, t_B) recipient keys, masks e_rest from a SingleUseWrapper seed, and unmasks with zero error.
/// // Arrange: Cat3SubgaussianFo preset, 32-byte keygen seed, non-zero e_rest polynomials, and AssetScoped SingleUseWrapper wrap seed.
/// // Act: generate recipient keypair, pack e_rest, mask via mask_credential_from_single_use_seed, and unmask via unmask_credential_stream.
/// // Assert: single-use seed commits under OutputEmission and unmasked e_rest polynomials equal the original credential tail bit-for-bit.
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use boundary_wrappers::single_use_wrapper::{
///     SingleUseCommitMode, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
///     SingleUseWrapperConstructorParams,
/// };
/// use lattice_capability::abdlop_commitment::{
///     AbdlopCommitmentEngine, AbdlopCommitmentEngineConstructorParams,
/// };
/// use lattice_capability::discrete_gaussian::{
///     DiscreteGaussianEngine, DiscreteGaussianEngineConstructorParams,
/// };
/// use lattice_capability::mlwe_envelope_pop::{
///     ExpandStreamMatrixParams, ExpandStreamMatrixPayload, GenerateRecipientKeypairParams,
///     GenerateRecipientKeypairPayload, IMlweEnvelopePopCapability, MaskCredentialSingleUseParams,
///     MaskCredentialSingleUsePayload, MlweEnvelopeParameterSet, MlweEnvelopePopEngine,
///     MlweEnvelopePopEngineConstructorParams, MlweParameterPreset, POP_BINDING_DIGEST_BYTES,
///     PackCredentialERestParams, PackCredentialERestPayload, UnmaskCredentialStreamParams,
///     UnmaskCredentialStreamPayload,
/// };
/// use lattice_capability::ntt_ring::{
///     CyclotomicDegree, LatticeRingEngine, LatticeRingEngineConstructorParams, SignedPolynomial,
///     SignedPolynomialConstructorParams,
/// };
/// use protocol_products::credential_forms::CredentialForm;
/// use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;
///
/// // Arrange
/// let parameters = MlweEnvelopeParameterSet::from_preset(MlweParameterPreset::Cat3SubgaussianFo)?;
/// let ring_engine = LatticeRingEngine::new(LatticeRingEngineConstructorParams);
/// let gauss_engine = DiscreteGaussianEngine::new(DiscreteGaussianEngineConstructorParams);
/// let abdlop_engine = AbdlopCommitmentEngine::new(AbdlopCommitmentEngineConstructorParams {
///     ring_capability: ring_engine,
///     gaussian_capability: gauss_engine,
/// });
/// let engine = MlweEnvelopePopEngine::new(MlweEnvelopePopEngineConstructorParams {
///     lattice_ring: ring_engine,
///     discrete_gaussian: gauss_engine,
///     abdlop_commitment: abdlop_engine,
/// });
/// let keygen_seed = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::HolderSeed { declared_byte_length: 32 },
///     secret_bytes: vec![0x42_u8; 32],
/// })?;
/// let mut coeffs = vec![0_i64; 256];
/// coeffs[0] = 1_234;
/// coeffs[1] = -5_678;
/// let poly = SignedPolynomial::try_new(SignedPolynomialConstructorParams {
///     degree: CyclotomicDegree::Primary256,
///     coefficients: coeffs,
/// })?;
/// let e_rest = vec![poly; parameters.e_rest_len()];
/// let wrap_secret_form = SecretFormDescriptor::EntropyDraw { declared_byte_length: 32 };
/// let wrap_seed = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: SingleUseFormDescriptor::AssetScoped { secret_form: wrap_secret_form },
///     material: SingleUseMaterial::Secret(SecretWrapper::try_new(SecretWrapperConstructorParams {
///         form_descriptor: wrap_secret_form,
///         secret_bytes: vec![0x7A_u8; 32],
///     })?),
/// })?;
/// let param_digest = [0x91_u8; POP_BINDING_DIGEST_BYTES];
///
/// // Act
/// let kp = engine.generate_recipient_keypair(
///     GenerateRecipientKeypairParams { parameters: parameters.clone() },
///     GenerateRecipientKeypairPayload { keygen_seed: &keygen_seed, transcript_context: b"doc-keygen" },
/// )?;
/// let packed_e_rest = engine.pack_credential_e_rest(
///     PackCredentialERestParams { parameters: parameters.clone() },
///     PackCredentialERestPayload { e_rest_polynomials: &e_rest },
/// )?.credential_e_rest;
/// let masked = engine.mask_credential_from_single_use_seed(
///     MaskCredentialSingleUseParams {
///         parameters: parameters.clone(),
///         envelope_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat3,
///         credential_form: CredentialForm::C12MpCat3Asset,
///     },
///     MaskCredentialSingleUsePayload {
///         parameter_set_digest: param_digest,
///         public_key: &kp.public_key,
///         credential_e_rest: &packed_e_rest,
///         wrap_seed,
///         transcript_context: b"doc-mask",
///     },
/// ).map_err(|err| err.reason().clone())?;
/// let stream_matrix = engine.expand_stream_matrix(
///     ExpandStreamMatrixParams { parameters: parameters.clone() },
///     ExpandStreamMatrixPayload {
///         parameter_set_digest: param_digest,
///         matrix_seed_b: *kp.public_key.matrix_seed_b(),
///     },
/// )?.stream_matrix;
/// let unmasked = engine.unmask_credential_stream(
///     UnmaskCredentialStreamParams { parameters },
///     UnmaskCredentialStreamPayload {
///         secret_key: &kp.secret_key,
///         stream_matrix: &stream_matrix,
///         ciphertext: &masked.ciphertext,
///     },
/// )?.credential;
///
/// // Assert
/// assert_eq!(masked.seed_commit_receipt.commit_mode, SingleUseCommitMode::OutputEmission);
/// assert_eq!(unmasked.e_rest_polynomials(), e_rest.as_slice());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MlweEnvelopePopEngine<
    R = LatticeRingEngine,
    G = DiscreteGaussianEngine,
    A = AbdlopCommitmentEngine<R, G>,
> {
    /// Injected cyclotomic ring, NTT, CRT, norm, and secret-packing capability.
    pub(super) lattice_ring: R,
    /// Injected constant-time `SHAKE256`-seeded discrete Gaussian, `CBD_2`, and uniform ternary sampler.
    pub(super) discrete_gaussian: G,
    /// Injected `ABDLOP` exact binary-slack norm commitment and `E84` QROM Fiat–Shamir capability.
    pub(super) abdlop_commitment: A,
}
