//! Zeroize-on-drop secret credential, witness, `O(1)` capsule, encapsulated-key, and internal helper type
//! declarations for [`super`].

use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, EncapsulatedKeyFormDescriptor,
};

use crate::mp12_trapdoor::{Mp12HintColumnKind, Mp12TrapdoorSecret};
use crate::ntt_ring::{RingPolynomial, SignedPolynomial};

use super::interface::{
    C12MpKemError, C12MpParameterDescriptor, C12MpPublicHint, C12MpPublicParameters,
};

/// Typed constructor parameters moving a validated [`Mp12TrapdoorSecret`] (`T_0`) under [`C12MpIssuanceSecret`] custody.
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone)]
pub struct C12MpIssuanceSecretConstructorParams {
    /// Validated `C12-MP` parameter descriptor.
    pub descriptor: C12MpParameterDescriptor,
    /// Secret issuance trapdoor `T_0` (`R_0 ∈ R^{(2ν) × w}` with zero `R_Z`).
    pub trapdoor: Mp12TrapdoorSecret,
}

/// Two-arm return type for [`C12MpIssuanceSecret::try_new`].
pub type C12MpIssuanceSecretTryNewReturn = Result<C12MpIssuanceSecret, C12MpKemError>;

/// Zeroize-on-drop `C12-MP` issuance secret holding `T_0` alone (`R_Z` and `z_{rand}` erased at setup) and redacting
/// secret coefficients in `Debug` and `Display`.
#[derive(Clone)]
pub struct C12MpIssuanceSecret {
    /// Validated `C12-MP` parameter descriptor.
    pub(super) descriptor: C12MpParameterDescriptor,
    /// Private zeroize-on-drop `[MP12]` trapdoor secret `T_0`.
    pub(super) trapdoor: Mp12TrapdoorSecret,
}

/// Typed constructor parameters moving `μ - ν` non-identity signed polynomials under [`C12MpCredential`] custody.
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone)]
pub struct C12MpCredentialConstructorParams {
    /// Validated `C12-MP` parameter descriptor.
    pub descriptor: C12MpParameterDescriptor,
    /// Non-zero compact `I_ν`-omitted `e_rest = (a_tail, b_1, b_2) ∈ R^{μ - ν}`, scrubbed on refusal or `Drop`.
    pub e_rest: Vec<SignedPolynomial>,
}

/// Two-arm return type for [`C12MpCredential::try_new`].
pub type C12MpCredentialTryNewReturn = Result<C12MpCredential, C12MpKemError>;

/// Compact `I_ν`-omitted zeroize-on-drop `C12-MP` secret credential `e_rest = (a_tail, b_1, b_2) ∈ R^{μ - ν}`.
#[derive(Clone)]
pub struct C12MpCredential {
    /// Validated `C12-MP` parameter descriptor.
    pub(super) descriptor: C12MpParameterDescriptor,
    /// Private `μ - ν` secret polynomials `(a_tail, b_1, b_2)`, scrubbed on `Drop`.
    pub(super) e_rest: Vec<SignedPolynomial>,
}

/// Zeroize-on-drop exact integer `∞`-hop resale invariant evaluation over `Z[X]/(X^{256} + 1)`.
#[derive(Clone)]
pub enum C12MpEvaluatedInvariants {
    /// Exact integer `R_Z`-erased invariants `Φ_1(e) = 2 * a - z_top * b_1` and `Φ_2(e) = m_2 * b_1 - 2 * b_2`.
    ErasedRz {
        /// Exact integer vector `Φ_1(e) ∈ R^{μ_0}`.
        phi1: Vec<SignedPolynomial>,
        /// Exact integer polynomial `Φ_2(e) ∈ R`.
        phi2: SignedPolynomial,
        /// Exact squared Euclidean norm `‖b_1‖_2^2`.
        b1_l2_squared: u128,
        /// Exact squared Euclidean norm `‖Φ_1(e)‖_2^2`.
        phi1_l2_squared: u128,
        /// Exact squared Euclidean norm `‖Φ_2(e)‖_2^2`.
        phi2_l2_squared: u128,
    },
    /// Exact integer Planted-Bézout orthogonal projection invariant `w_⊥(e) = g_d * e - d_pub * ⟨d_pub, e⟩_R`.
    PlantedBezout {
        /// Exact integer vector `w_⊥(e) ∈ R^{μ_0 + 2}`.
        w_perp: Vec<SignedPolynomial>,
        /// Exact squared Euclidean norm `‖w_⊥(e)‖_2^2`.
        w_perp_l2_squared: u128,
    },
}

/// Typed constructor parameters moving a full `μ`-polynomial credential and evaluated invariants under
/// [`C12MpReconstructedCredential`] custody.
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone)]
pub struct C12MpReconstructedCredentialConstructorParams {
    /// Validated `C12-MP` parameter descriptor.
    pub descriptor: C12MpParameterDescriptor,
    /// Full `μ`-polynomial credential `e = (a_head, a_tail, b_1, b_2) ∈ R^μ`, scrubbed on refusal or `Drop`.
    pub full_e: Vec<SignedPolynomial>,
    /// Evaluated exact `∞`-hop integer invariants, scrubbed on refusal or `Drop`.
    pub evaluated_invariants: C12MpEvaluatedInvariants,
    /// Exact infinity norm `‖a_head‖_∞`.
    pub a_head_linf: u64,
    /// Exact full-credential infinity norm `‖e‖_∞`.
    pub credential_linf: u64,
    /// Exact full-credential squared Euclidean norm `‖e‖_2^2`.
    pub credential_l2_squared: u128,
}

/// Two-arm return type for [`C12MpReconstructedCredential::try_new`].
pub type C12MpReconstructedCredentialTryNewReturn =
    Result<C12MpReconstructedCredential, C12MpKemError>;

/// Full `I_ν`-reconstructed zeroize-on-drop `C12-MP` credential `e = (a_head, a_tail, b_1, b_2) ∈ R^μ` with exact
/// `∞`-hop integer invariants and norms.
#[derive(Clone)]
pub struct C12MpReconstructedCredential {
    /// Validated `C12-MP` parameter descriptor.
    pub(super) descriptor: C12MpParameterDescriptor,
    /// Private full `μ`-polynomial credential `e`, scrubbed on `Drop`.
    pub(super) full_e: Vec<SignedPolynomial>,
    /// Private evaluated `∞`-hop integer invariants, scrubbed on `Drop`.
    pub(super) evaluated_invariants: C12MpEvaluatedInvariants,
    /// Private infinity norm `‖a_head‖_∞`, scrubbed on `Drop`.
    pub(super) a_head_linf: u64,
    /// Private full-credential infinity norm `‖e‖_∞`, scrubbed on `Drop`.
    pub(super) credential_linf: u64,
    /// Private full-credential squared Euclidean norm `‖e‖_2^2`, scrubbed on `Drop`.
    pub(super) credential_l2_squared: u128,
}

/// Typed boundary constructor parameters for [`C12MpMintWitness::try_new`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone)]
pub struct C12MpMintWitnessConstructorParams {
    /// Expected `C12-MP` parameter descriptor matched against `credential.descriptor()`.
    pub descriptor: C12MpParameterDescriptor,
    /// Issued compact `I_ν`-omitted credential `e_rest`, scrubbed on refusal or `Drop`.
    pub credential: C12MpCredential,
}

/// Typed infallible constructor parameters for [`C12MpMintWitness::from_credential`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone)]
pub struct C12MpMintWitnessFromCredentialParams {
    /// Validated issued [`C12MpCredential`] whose `descriptor` and `e_rest` invariants hold by construction.
    pub credential: C12MpCredential,
}

/// Two-arm return type for [`C12MpMintWitness::try_new`].
pub type C12MpMintWitnessTryNewReturn = Result<C12MpMintWitness, C12MpKemError>;

/// Zeroize-on-drop `WitnessOrigin::MintIssuance` witness carrying the issued compact credential `e_rest`.
#[derive(Clone)]
pub struct C12MpMintWitness {
    /// Validated `C12-MP` parameter descriptor.
    pub(super) descriptor: C12MpParameterDescriptor,
    /// Private issued compact credential `e_rest`, scrubbed on `Drop`.
    pub(super) credential: C12MpCredential,
}

/// Typed constructor parameters moving a reissued credential and 1D coset perturbation `r` under
/// [`C12MpTransferWitness`] custody.
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone)]
pub struct C12MpTransferWitnessConstructorParams {
    /// Expected `C12-MP` parameter descriptor matched against `credential.descriptor()`.
    pub descriptor: C12MpParameterDescriptor,
    /// Reissued compact `I_ν`-omitted credential `e'_rest`, scrubbed on refusal or `Drop`.
    pub credential: C12MpCredential,
    /// Non-zero 1D coset perturbation `r ∈ R` (`|r_i| <= max_coset_r_linf`), scrubbed on refusal or `Drop`.
    pub coset_perturbation_r: SignedPolynomial,
}

/// Two-arm return type for [`C12MpTransferWitness::try_new`].
pub type C12MpTransferWitnessTryNewReturn = Result<C12MpTransferWitness, C12MpKemError>;

/// Zeroize-on-drop `WitnessOrigin::TransferReissue` witness carrying reissued `e'_rest` and 1D coset perturbation `r`.
#[derive(Clone)]
pub struct C12MpTransferWitness {
    /// Validated `C12-MP` parameter descriptor.
    pub(super) descriptor: C12MpParameterDescriptor,
    /// Private reissued compact credential `e'_rest`, scrubbed on `Drop`.
    pub(super) credential: C12MpCredential,
    /// Private 1D coset perturbation `r ∈ R`, scrubbed on `Drop`.
    pub(super) coset_perturbation_r: SignedPolynomial,
}

/// Canonical bit-packed byte slices for an `O(1)` supply-independent `C12-MP` capsule `(c_a, c_u)`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PackedC12MpCapsule {
    /// Canonical bit-packed `c_a = (c_{0, base}, c_{0, hint})` bytes (`4_096..=131_072` B).
    pub c_a_bytes: Vec<u8>,
    /// Canonical bit-packed `c_u` bytes (`128..=4_096` B).
    pub c_u_bytes: Vec<u8>,
}

/// Typed constructor parameters for [`C12MpCapsule::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct C12MpCapsuleConstructorParams {
    /// Validated `C12-MP` parameter descriptor.
    pub descriptor: C12MpParameterDescriptor,
    /// Decompressed canonical `μ`-element capsule vector `c_a ∈ R_p^μ`.
    pub c_a: Vec<RingPolynomial>,
    /// Decompressed canonical capsule syndrome polynomial `c_u ∈ R_p`.
    pub c_u: RingPolynomial,
    /// Canonical non-zero bit-packed capsule byte slices `(c_a_bytes, c_u_bytes)`.
    pub packed_components: PackedC12MpCapsule,
}

/// Two-arm return type for [`C12MpCapsule::try_new`].
pub type C12MpCapsuleTryNewReturn = Result<C12MpCapsule, C12MpKemError>;

/// Validated `O(1)` supply-independent `C12-MP` public capsule `(c_a, c_u)` with canonical bit-packed byte components.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct C12MpCapsule {
    /// Validated `C12-MP` parameter descriptor.
    pub(super) descriptor: C12MpParameterDescriptor,
    /// Closed [`CapsuleFormDescriptor`] derived from `descriptor.credential_form()`.
    pub(super) capsule_form: CapsuleFormDescriptor,
    /// Decompressed `μ`-element capsule vector `c_a ∈ R_p^μ`.
    pub(super) c_a: Vec<RingPolynomial>,
    /// Decompressed capsule syndrome `c_u ∈ R_p`.
    pub(super) c_u: RingPolynomial,
    /// Canonical non-zero bit-packed byte components `(c_a_bytes, c_u_bytes)`.
    pub(super) packed_components: PackedC12MpCapsule,
}

/// Typed constructor parameters moving a `64`-byte `DerivedKeyMaterial` [`SecretWrapper`] under
/// [`C12MpEncapsulatedKey`] custody.
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone)]
pub struct C12MpEncapsulatedKeyConstructorParams {
    /// Validated `C12-MP` parameter descriptor.
    pub descriptor: C12MpParameterDescriptor,
    /// Non-zero `64`-byte `SecretMaterialKind::DerivedKeyMaterial` [`SecretWrapper`].
    pub key_material: SecretWrapper,
}

/// Two-arm return type for [`C12MpEncapsulatedKey::try_new`].
pub type C12MpEncapsulatedKeyTryNewReturn = Result<C12MpEncapsulatedKey, C12MpKemError>;

/// Two-arm consuming transition return type for [`C12MpEncapsulatedKey::into_single_use_wrapper`].
pub type C12MpSingleUseKeyReturn = Result<SingleUseWrapper, C12MpKemError>;

/// Zeroize-on-drop `64`-byte (`512`-bit) `KMAC256`-derived `C12-MP` encapsulated key rendering form-descriptor
/// metadata alone in `Debug` and `Display`.
#[derive(Clone)]
pub struct C12MpEncapsulatedKey {
    /// Validated `C12-MP` parameter descriptor.
    pub(super) descriptor: C12MpParameterDescriptor,
    /// Closed [`EncapsulatedKeyFormDescriptor`] derived from `descriptor.credential_form()`.
    pub(super) form_descriptor: EncapsulatedKeyFormDescriptor,
    /// Private zeroize-on-drop `64`-byte `DerivedKeyMaterial` [`SecretWrapper`].
    pub(super) key_material: SecretWrapper,
}

/// Internal `Q30` fixed-point complex evaluation slot `(re, im)` scaled by `2^{30}` for Planted-Bézout projection.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, zeroize::Zeroize)]
pub(super) struct ComplexQ30 {
    /// Real part scaled by `2^{30}`.
    pub(super) re: i128,
    /// Imaginary part scaled by `2^{30}`.
    pub(super) im: i128,
}

/// Internal validated header decoded from `PACKED_MATRIX_A_MAGIC`-framed `matrix_a_bytes`.
pub(super) struct ParsedMatrixAHeader {
    /// `32`-byte public `seed_a_bar` extracted from header.
    pub(super) seed_a_bar: [u8; crate::mp12_trapdoor::TRAPDOOR_SEED_A_BAR_BYTE_LENGTH],
    /// Exact bit-packed byte length per `R_p` polynomial.
    pub(super) per_poly_bytes: usize,
}

/// Internal validated header decoded from `PACKED_HINT_ZPUB_MAGIC`-framed `public_hint_z_pub_bytes`.
pub(super) struct ParsedHintZPubHeader {
    /// Validated `Mp12HintColumnKind` tag from header.
    pub(super) hint_kind: Mp12HintColumnKind,
    /// Signed packing coefficient magnitude bound `B`.
    pub(super) coeff_bound: u64,
    /// Signed packing bit width per coefficient.
    pub(super) bit_width: u32,
    /// Exact packed byte length per signed polynomial.
    pub(super) per_poly_bytes: usize,
    /// Expected number of packed signed polynomials (`μ_0 + 1` or `μ_0 + 3`).
    pub(super) poly_count: usize,
}

/// Internal `G_FO`-expanded LWE secret and noise polynomials scrubbed on drop or exit.
pub(super) struct FoExpandedNoise {
    /// LWE secret vector `s ∈ R_p^ν`.
    pub(super) s_ring: Vec<RingPolynomial>,
    /// Base noise vector `x_0 ∈ R^{μ_0}`.
    pub(super) x0: Vec<SignedPolynomial>,
    /// Hint noise vector `x_1 ∈ R^2`.
    pub(super) x1: Vec<SignedPolynomial>,
    /// Syndrome noise polynomial `x' ∈ R`.
    pub(super) x_prime: SignedPolynomial,
}

/// Internal deterministic `G_FO` capsule synthesis output `(c_a, c_u, packed)`.
pub(super) struct FoDeterministicCapsuleOutput {
    /// Decompressed `c_a ∈ R_p^μ`.
    pub(super) c_a: Vec<RingPolynomial>,
    /// Decompressed `c_u ∈ R_p`.
    pub(super) c_u: RingPolynomial,
    /// Canonical bit-packed `(c_a_bytes, c_u_bytes)`.
    pub(super) packed: PackedC12MpCapsule,
}

/// Internal validated setup pair `(public_parameters, issuance_secret)` prior to single-use coin commit.
pub(super) struct InternalSetupBundle {
    /// Public parameter set with `R_Z` / `z_{rand}` erased.
    pub(super) public_parameters: C12MpPublicParameters,
    /// Custody-protected issuance secret `T_0`.
    pub(super) issuance_secret: C12MpIssuanceSecret,
}

/// Internal validated reissue pair `(credential, transfer_witness)` prior to single-use wrapper commit.
pub(super) struct InternalReissueBundle {
    /// Reissued compact `I_ν`-omitted credential `e'_rest`.
    pub(super) credential: C12MpCredential,
    /// Transfer witness carrying `(e'_rest, r)`.
    pub(super) transfer_witness: C12MpTransferWitness,
}

pub(super) type InternalUnitReturn = Result<(), C12MpKemError>;
pub(super) type InternalBytesReturn = Result<Vec<u8>, C12MpKemError>;
pub(super) type InternalRingPolyReturn = Result<RingPolynomial, C12MpKemError>;
pub(super) type InternalRingPolysReturn = Result<Vec<RingPolynomial>, C12MpKemError>;
pub(super) type InternalSignedPolyReturn = Result<SignedPolynomial, C12MpKemError>;
pub(super) type InternalSecretWrapperReturn = Result<SecretWrapper, C12MpKemError>;
pub(super) type InternalSingleUseWrapperReturn = Result<SingleUseWrapper, C12MpKemError>;
pub(super) type InternalCredentialReturn = Result<C12MpCredential, C12MpKemError>;
pub(super) type InternalEncapsulatedKeyReturn = Result<C12MpEncapsulatedKey, C12MpKemError>;
pub(super) type InternalSetupBundleReturn = Result<InternalSetupBundle, C12MpKemError>;
pub(super) type InternalReissueBundleReturn = Result<InternalReissueBundle, C12MpKemError>;
pub(super) type InternalInvariantsReturn = Result<C12MpEvaluatedInvariants, C12MpKemError>;
pub(super) type InternalPublicHintReturn = Result<C12MpPublicHint, C12MpKemError>;
pub(super) type InternalCosetCentersReturn =
    Result<Vec<crate::discrete_gaussian::RationalCosetCenter>, C12MpKemError>;
pub(super) type InternalMatrixAHeaderReturn = Result<ParsedMatrixAHeader, C12MpKemError>;
pub(super) type InternalHintHeaderReturn = Result<ParsedHintZPubHeader, C12MpKemError>;
pub(super) type InternalFoNoiseReturn = Result<FoExpandedNoise, C12MpKemError>;
pub(super) type InternalFoCapsuleReturn = Result<FoDeterministicCapsuleOutput, C12MpKemError>;
