//! Parameter, payload, return types, generic [`C12MpKemEngine`], and cohesive [`IC12MpKemCapability`] trait
//! declaration for [`super`].

use boundary_wrappers::single_use_wrapper::{SingleUseCommitReceipt, SingleUseWrapper};
use protocol_products::credential_forms::IdentityScope;

#[cfg(doc)]
use crate::discrete_gaussian::IDiscreteGaussianCapability;
#[cfg(doc)]
use crate::mp12_trapdoor::IMp12TrapdoorCapability;
#[cfg(doc)]
use crate::ntt_ring::ILatticeRingCapability;

use super::interface::{
    C12MpCapsule, C12MpCredential, C12MpEncapsulatedKey, C12MpIssuanceSecret, C12MpKemError,
    C12MpMintWitness, C12MpParameterDescriptor, C12MpPublicParameters,
    C12MpReconstructedCredential, C12MpReissuePurpose, C12MpReissueRecoveryError,
    C12MpSingleUseCoinError, C12MpTransferWitness,
};
pub use super::interface_packing::{
    InspectSingleUseCredentialERestParams, InspectSingleUseCredentialERestPayload,
    InspectSingleUseCredentialERestReturn, InspectSingleUseCredentialERestSuccessReturn,
    InspectSingleUseIssuanceSecretParams, InspectSingleUseIssuanceSecretPayload,
    InspectSingleUseIssuanceSecretReturn, InspectSingleUseIssuanceSecretSuccessReturn,
    PackCapsuleParams, PackCapsulePayload, PackCapsuleReturn, PackCapsuleSuccessReturn,
    PackCredentialERestParams, PackCredentialERestPayload, PackCredentialERestReturn,
    PackCredentialERestSuccessReturn, PackIssuanceSecretParams, PackIssuanceSecretPayload,
    PackIssuanceSecretReturn, PackIssuanceSecretSuccessReturn, PackMintWitnessParams,
    PackMintWitnessPayload, PackMintWitnessReturn, PackMintWitnessSuccessReturn,
    PackPublicParametersParams, PackPublicParametersPayload, PackPublicParametersReturn,
    PackPublicParametersSuccessReturn, PackSingleUseCredentialERestParams,
    PackSingleUseCredentialERestPayload, PackSingleUseCredentialERestReturn,
    PackSingleUseCredentialERestSuccessReturn, PackSingleUseIssuanceSecretParams,
    PackSingleUseIssuanceSecretPayload, PackSingleUseIssuanceSecretReturn,
    PackSingleUseIssuanceSecretSuccessReturn, PackTransferWitnessParams,
    PackTransferWitnessPayload, PackTransferWitnessReturn, PackTransferWitnessSuccessReturn,
    UnpackCapsuleParams, UnpackCapsulePayload, UnpackCapsuleReturn, UnpackCapsuleSuccessReturn,
    UnpackCredentialERestParams, UnpackCredentialERestPayload, UnpackCredentialERestReturn,
    UnpackCredentialERestSuccessReturn, UnpackIssuanceSecretParams, UnpackIssuanceSecretPayload,
    UnpackIssuanceSecretReturn, UnpackIssuanceSecretSuccessReturn, UnpackMintWitnessParams,
    UnpackMintWitnessPayload, UnpackMintWitnessReturn, UnpackMintWitnessSuccessReturn,
    UnpackPublicParametersParams, UnpackPublicParametersPayload, UnpackPublicParametersReturn,
    UnpackPublicParametersSuccessReturn, UnpackTransferWitnessParams, UnpackTransferWitnessPayload,
    UnpackTransferWitnessReturn, UnpackTransferWitnessSuccessReturn,
};

/// Typed constructor parameters for [`C12MpKemEngine::new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct C12MpKemEngineConstructorParams<R, G, T> {
    /// Injected negacyclic cyclotomic ring and incomplete NTT capability collaborator.
    pub ring_capability: R,
    /// Injected deterministic `SHAKE256`-seeded discrete Gaussian and coset sampler capability collaborator.
    pub gaussian_capability: G,
    /// Injected `[MP12]` gadget-trapdoor, 2-column kernel-hint, and Schur-complement `SampleD` capability collaborator.
    pub trapdoor_capability: T,
}

/// Deterministic `[MP12]` `C12-MP` credential-KEM algebraic capability implementation generic over
/// `R: ILatticeRingCapability`, `G: IDiscreteGaussianCapability`, and `T: IMp12TrapdoorCapability`.
///
/// # Examples
///
/// ```
/// // Covers: CD-08, CR-08, E93, R09, BRANCH-ENGINE-NEW, BRANCH-SETUP-ERASED-RZ-SUCCESS-COMMITTED, BRANCH-ISSUE-SUCCESS-COMMITTED, BRANCH-REISSUE-ERASED-RZ-SUCCESS-COMMITTED, BRANCH-ENCAPSULATE-SUCCESS-COMMITTED, BRANCH-DECAPSULATE-VALID
/// // Contract: C12MpKemEngine performs setup, I_nu-omitted issuance, 1D coset reissuance, and 0-byte FO encapsulation/decapsulation yielding identical 64-byte KMAC256 keys across holders.
/// // Arrange: compact MIN_C12_MP_RANK Primary256 descriptor derived from Cat3SubgaussianFo, deterministic C12MpKemEngine, and four 32-byte secret SingleUseWrapper coins.
/// // Act: run setup, issue holder-0 credential, reissue holder-1 credential, encapsulate a capsule, and decapsulate under both holders.
/// // Assert: both holders recover the exact 64-byte KMAC256 encapsulated key produced by encapsulate.
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use boundary_wrappers::single_use_wrapper::{
///     SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
///     SingleUseWrapperConstructorParams,
/// };
/// use lattice_capability::c12_mp_kem::{
///     C12MpCapsuleCompression, C12MpCapsuleCompressionConstructorParams, C12MpKemEngine,
///     C12MpKemEngineConstructorParams, C12MpKemError, C12MpParameterDescriptor,
///     C12MpParameterDescriptorConstructorParams, C12MpPresetProfile, C12MpReissuePurpose,
///     DecapsulateC12MpParams, DecapsulateC12MpPayload, EncapsulateC12MpParams,
///     EncapsulateC12MpPayload, IC12MpKemCapability, IssueCredentialParams,
///     IssueCredentialPayload, MIN_C12_MP_RANK, ReissueCredentialParams, ReissueCredentialPayload,
///     SetupC12MpParams, SetupC12MpPayload,
/// };
/// use lattice_capability::discrete_gaussian::{
///     DiscreteGaussianEngine, DiscreteGaussianEngineConstructorParams,
/// };
/// use lattice_capability::mp12_trapdoor::{
///     Mp12GadgetDescriptor, Mp12GadgetDescriptorConstructorParams, Mp12TrapdoorEngine,
///     Mp12TrapdoorEngineConstructorParams,
/// };
/// use lattice_capability::ntt_ring::{LatticeRingEngine, LatticeRingEngineConstructorParams};
/// use protocol_products::credential_forms::IdentityScope;
///
/// fn make_coin(fill: u8) -> SingleUseWrapper {
///     let secret_form = SecretFormDescriptor::EntropyDraw { declared_byte_length: 32 };
///     let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
///         form_descriptor: secret_form,
///         secret_bytes: vec![fill; 32],
///     }).expect("32-byte coin secret valid");
///     SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///         form_descriptor: SingleUseFormDescriptor::Unscoped { secret_form },
///         material: SingleUseMaterial::Secret(secret),
///     }).expect("32-byte single-use coin valid")
/// }
///
/// // Arrange
/// let preset_desc = C12MpPresetProfile::Cat3SubgaussianFo.to_parameter_descriptor()?;
/// let ring_desc = preset_desc.gadget_descriptor().ring().clone();
/// let compact_gadget = Mp12GadgetDescriptor::try_new(Mp12GadgetDescriptorConstructorParams {
///     ring: ring_desc.clone(),
///     module_rank: MIN_C12_MP_RANK,
///     gadget_base: 64,
/// })
/// .map_err(C12MpKemError::Mp12Trapdoor)?;
/// let compact_compression = C12MpCapsuleCompression::try_new(
///     C12MpCapsuleCompressionConstructorParams {
///         modulus_bits: ring_desc.modulus_bits(),
///         base_columns: compact_gadget.base_columns(),
///         c0_base_bits: 28,
///         c0_hint_bits: 16,
///         cu_bits: 5,
///     },
/// )?;
/// let descriptor = C12MpParameterDescriptor::try_new(C12MpParameterDescriptorConstructorParams {
///     security_category: preset_desc.security_category(),
///     credential_form: preset_desc.credential_form(),
///     gadget_descriptor: compact_gadget,
///     trapdoor_distribution: preset_desc.trapdoor_distribution(),
///     hint_kind: preset_desc.hint_kind(),
///     rz_distribution: preset_desc.rz_distribution(),
///     bezout_d_tilde_weight: preset_desc.bezout_d_tilde_weight(),
///     bezout_fg_weight: preset_desc.bezout_fg_weight(),
///     bezout_spectral_ratio_bound: preset_desc.bezout_spectral_ratio_bound(),
///     bezout_max_trials: preset_desc.bezout_max_trials(),
///     gadget_width: preset_desc.gadget_width(),
///     issuance_target_width: preset_desc.issuance_target_width(),
///     sale_width: preset_desc.sale_width(),
///     reissue_width: preset_desc.reissue_width(),
///     capsule_noise: preset_desc.capsule_noise(),
///     capsule_compression: compact_compression,
///     invariant_bounds: *preset_desc.invariant_bounds(),
/// })?;
/// let ring = LatticeRingEngine::new(LatticeRingEngineConstructorParams);
/// let gaussian = DiscreteGaussianEngine::new(DiscreteGaussianEngineConstructorParams);
/// let trapdoor = Mp12TrapdoorEngine::new(Mp12TrapdoorEngineConstructorParams {
///     ring_capability: ring,
///     gaussian_capability: gaussian,
/// });
/// let engine = C12MpKemEngine::new(C12MpKemEngineConstructorParams {
///     ring_capability: ring,
///     gaussian_capability: gaussian,
///     trapdoor_capability: trapdoor,
/// });
///
/// // Act
/// let setup_out = engine
///     .setup(
///         SetupC12MpParams { descriptor },
///         SetupC12MpPayload {
///             setup_coin: make_coin(0x11),
///             domain_tag: b"c12.doc.setup",
///             transcript_context: b"doc-ctx",
///         },
///     )
///     .map_err(|e| e.reason().clone())?;
/// let issued = engine
///     .issue(
///         IssueCredentialParams,
///         IssueCredentialPayload {
///             public_parameters: &setup_out.public_parameters,
///             issuance_secret: &setup_out.issuance_secret,
///             issuance_coin: make_coin(0x22),
///             domain_tag: b"c12.doc.issue",
///             transcript_context: b"doc-ctx",
///         },
///     )
///     .map_err(|e| e.reason().clone())?;
/// let reissued = engine
///     .reissue(
///         ReissueCredentialParams {
///             identity_scope: IdentityScope::Asset,
///             purpose: C12MpReissuePurpose::TransferOrResale,
///         },
///         ReissueCredentialPayload {
///             public_parameters: &setup_out.public_parameters,
///             credential: &issued.credential,
///             reissue_coin: make_coin(0x33),
///             domain_tag: b"c12.doc.reissue",
///             transcript_context: b"doc-ctx",
///         },
///     )
///     .map_err(|e| e.reason().clone())?;
/// let encaps = engine
///     .encapsulate(
///         EncapsulateC12MpParams,
///         EncapsulateC12MpPayload {
///             public_parameters: &setup_out.public_parameters,
///             encapsulation_coin: make_coin(0x44),
///             domain_tag: b"c12.doc.encaps",
///             capsule_context: b"piece-group-0",
///         },
///     )
///     .map_err(|e| e.reason().clone())?;
/// let decaps_0 = engine.decapsulate(
///     DecapsulateC12MpParams,
///     DecapsulateC12MpPayload {
///         public_parameters: &setup_out.public_parameters,
///         credential: &issued.credential,
///         capsule: &encaps.capsule,
///         capsule_context: b"piece-group-0",
///     },
/// )?;
/// let decaps_1 = engine.decapsulate(
///     DecapsulateC12MpParams,
///     DecapsulateC12MpPayload {
///         public_parameters: &setup_out.public_parameters,
///         credential: &reissued.credential,
///         capsule: &encaps.capsule,
///         capsule_context: b"piece-group-0",
///     },
/// )?;
///
/// // Assert
/// assert_eq!(
///     encaps.encapsulated_key.key_material().expose_secret_bytes(),
///     decaps_0.encapsulated_key.key_material().expose_secret_bytes()
/// );
/// assert_eq!(
///     encaps.encapsulated_key.key_material().expose_secret_bytes(),
///     decaps_1.encapsulated_key.key_material().expose_secret_bytes()
/// );
/// # Ok::<(), lattice_capability::c12_mp_kem::C12MpKemError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct C12MpKemEngine<R, G, T> {
    /// Private ring capability collaborator.
    pub(super) ring_capability: R,
    /// Private discrete Gaussian sampler capability collaborator.
    pub(super) gaussian_capability: G,
    /// Private `[MP12]` trapdoor capability collaborator.
    pub(super) trapdoor_capability: T,
}

/// Parameters slot for [`IC12MpKemCapability::setup`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetupC12MpParams {
    /// Validated `C12-MP` parameter descriptor governing `A_0`, 2-column hint construction, and syndrome `u`.
    pub descriptor: C12MpParameterDescriptor,
}

/// Move-only payload slot for [`IC12MpKemCapability::setup`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Debug)]
pub struct SetupC12MpPayload<'a> {
    /// Move-only secret-backed single-use setup coin (`32..=1024` bytes), committed only on emission.
    pub setup_coin: SingleUseWrapper,
    /// Non-empty caller domain-separation tag (`1..=256` bytes).
    pub domain_tag: &'a [u8],
    /// Public transcript context (`0..=65_536` bytes).
    pub transcript_context: &'a [u8],
}

/// Success return value of [`IC12MpKemCapability::setup`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Debug)]
pub struct SetupC12MpSuccessReturn {
    /// Public parameter bundle `(A_0, A_1, z_pub, u)` with `R_Z` / `z_{rand}` erased.
    pub public_parameters: C12MpPublicParameters,
    /// Custody-protected issuance secret holding `T_0` alone (`R_Z` erased).
    pub issuance_secret: C12MpIssuanceSecret,
    /// Secret-free consumption receipt for `setup_coin` under `SingleUseCommitMode::OutputEmission`.
    pub commit_receipt: SingleUseCommitReceipt,
}

/// Two-arm return type for [`IC12MpKemCapability::setup`].
pub type SetupC12MpReturn = Result<SetupC12MpSuccessReturn, C12MpSingleUseCoinError>;

/// Fieldless control parameters slot for [`IC12MpKemCapability::reconstruct_a_head`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ReconstructAHeadParams;

/// Borrowed payload slot for [`IC12MpKemCapability::reconstruct_a_head`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Copy, Debug)]
pub struct ReconstructAHeadPayload<'a> {
    /// Public parameter bundle `(A_0, A_1, z_pub, u)`.
    pub public_parameters: &'a C12MpPublicParameters,
    /// Compact `I_ν`-omitted credential `e_rest = (a_tail, b_1, b_2)`.
    pub credential: &'a C12MpCredential,
}

/// Success return value of [`IC12MpKemCapability::reconstruct_a_head`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Debug)]
pub struct ReconstructAHeadSuccessReturn {
    /// Full reconstructed credential `e = (a_head, a_tail, b_1, b_2)` with evaluated `∞`-hop invariants and norms.
    pub reconstructed: C12MpReconstructedCredential,
}

/// Two-arm return type for [`IC12MpKemCapability::reconstruct_a_head`].
pub type ReconstructAHeadReturn = Result<ReconstructAHeadSuccessReturn, C12MpKemError>;

/// Fieldless control parameters slot for [`IC12MpKemCapability::check_credential`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CheckCredentialParams;

/// Borrowed payload slot for [`IC12MpKemCapability::check_credential`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Copy, Debug)]
pub struct CheckCredentialPayload<'a> {
    /// Public parameter bundle `(A_0, A_1, z_pub, u)`.
    pub public_parameters: &'a C12MpPublicParameters,
    /// Compact `I_ν`-omitted credential `e_rest` to verify against `A * e ≡ u (mod p)` and norm/invariant bounds.
    pub credential: &'a C12MpCredential,
}

/// Success return value of [`IC12MpKemCapability::check_credential`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Debug)]
pub struct CheckCredentialSuccessReturn {
    /// Verified full reconstructed credential `e = (a_head, a_tail, b_1, b_2)`.
    pub reconstructed: C12MpReconstructedCredential,
}

/// Two-arm return type for [`IC12MpKemCapability::check_credential`].
pub type CheckCredentialReturn = Result<CheckCredentialSuccessReturn, C12MpKemError>;

/// Fieldless control parameters slot for [`IC12MpKemCapability::issue`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct IssueCredentialParams;

/// Move-only payload slot for [`IC12MpKemCapability::issue`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Debug)]
pub struct IssueCredentialPayload<'a> {
    /// Public parameter bundle `(A_0, A_1, z_pub, u)`.
    pub public_parameters: &'a C12MpPublicParameters,
    /// Custody-protected issuance secret `T_0`.
    pub issuance_secret: &'a C12MpIssuanceSecret,
    /// Move-only secret-backed single-use issuance coin (`32..=1024` bytes), committed only on emission.
    pub issuance_coin: SingleUseWrapper,
    /// Non-empty caller domain-separation tag (`1..=256` bytes).
    pub domain_tag: &'a [u8],
    /// Public transcript context (`0..=65_536` bytes).
    pub transcript_context: &'a [u8],
}

/// Success return value of [`IC12MpKemCapability::issue`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Debug)]
pub struct IssueCredentialSuccessReturn {
    /// Compact `I_ν`-omitted issued credential `e_rest = (a_tail, b_1, b_2)`.
    pub credential: C12MpCredential,
    /// Mint witness `WitnessOrigin::MintIssuance` carrying `credential`.
    pub mint_witness: C12MpMintWitness,
    /// Secret-free consumption receipt for `issuance_coin` under `SingleUseCommitMode::OutputEmission`.
    pub commit_receipt: SingleUseCommitReceipt,
}

/// Two-arm return type for [`IC12MpKemCapability::issue`].
pub type IssueCredentialReturn = Result<IssueCredentialSuccessReturn, C12MpSingleUseCoinError>;

/// Parameters slot for [`IC12MpKemCapability::reissue`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ReissueCredentialParams {
    /// Explicit [`IdentityScope`] matched against `public_parameters.identity_scope()` and gated for `HolderAssistedGrant` (`CD-08`).
    pub identity_scope: IdentityScope,
    /// Reissuance purpose (`TransferOrResale` vs `HolderAssistedGrant`).
    pub purpose: C12MpReissuePurpose,
}

/// Move-only payload slot for [`IC12MpKemCapability::reissue`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Debug)]
pub struct ReissueCredentialPayload<'a> {
    /// Public parameter bundle `(A_0, A_1, z_pub, u)`.
    pub public_parameters: &'a C12MpPublicParameters,
    /// Validated input credential `e_rest` to rerandomize along the 1D coset.
    pub credential: &'a C12MpCredential,
    /// Move-only secret-backed single-use reissue coin (`32..=1024` bytes), committed only on emission.
    pub reissue_coin: SingleUseWrapper,
    /// Non-empty caller domain-separation tag (`1..=256` bytes).
    pub domain_tag: &'a [u8],
    /// Public transcript context (`0..=65_536` bytes).
    pub transcript_context: &'a [u8],
}

/// Success return value of [`IC12MpKemCapability::reissue`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Debug)]
pub struct ReissueCredentialSuccessReturn {
    /// Memoryless reissued compact `I_ν`-omitted credential `e'_rest`.
    pub credential: C12MpCredential,
    /// Transfer witness `WitnessOrigin::TransferReissue` carrying `(e'_rest, r)`.
    pub transfer_witness: C12MpTransferWitness,
    /// Secret-free consumption receipt for `reissue_coin` under `SingleUseCommitMode::OutputEmission`.
    pub commit_receipt: SingleUseCommitReceipt,
}

/// Two-arm return type for [`IC12MpKemCapability::reissue`].
pub type ReissueCredentialReturn = Result<ReissueCredentialSuccessReturn, C12MpSingleUseCoinError>;

/// Parameters slot for [`IC12MpKemCapability::reissue_single_use_credential`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ReissueSingleUseCredentialParams {
    /// Explicit [`IdentityScope`] matched against `public_parameters.identity_scope()` and gated for `HolderAssistedGrant` (`CD-08`).
    pub identity_scope: IdentityScope,
    /// Reissuance purpose (`TransferOrResale` vs `HolderAssistedGrant`) governing single-use credential commit mode.
    pub purpose: C12MpReissuePurpose,
}

/// Move-only payload slot for [`IC12MpKemCapability::reissue_single_use_credential`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Debug)]
pub struct ReissueSingleUseCredentialPayload<'a> {
    /// Public parameter bundle `(A_0, A_1, z_pub, u)`.
    pub public_parameters: &'a C12MpPublicParameters,
    /// Move-only single-use credential wrapper carrying packed `e_rest`, committed only on success.
    pub single_use_credential: SingleUseWrapper,
    /// Move-only secret-backed single-use reissue coin (`32..=1024` bytes), committed only on success.
    pub reissue_coin: SingleUseWrapper,
    /// Non-empty caller domain-separation tag (`1..=256` bytes).
    pub domain_tag: &'a [u8],
    /// Public transcript context (`0..=65_536` bytes).
    pub transcript_context: &'a [u8],
}

/// Success return value of [`IC12MpKemCapability::reissue_single_use_credential`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Debug)]
pub struct ReissueSingleUseCredentialSuccessReturn {
    /// Memoryless reissued compact `I_ν`-omitted credential `e'_rest`.
    pub credential: C12MpCredential,
    /// Transfer witness `WitnessOrigin::TransferReissue` carrying `(e'_rest, r)`.
    pub transfer_witness: C12MpTransferWitness,
    /// Secret-free consumption receipt for `single_use_credential` under `params.purpose.commit_mode()`.
    pub credential_commit_receipt: SingleUseCommitReceipt,
    /// Secret-free consumption receipt for `reissue_coin` under `SingleUseCommitMode::OutputEmission`.
    pub coin_commit_receipt: SingleUseCommitReceipt,
}

/// Two-arm return type for [`IC12MpKemCapability::reissue_single_use_credential`].
pub type ReissueSingleUseCredentialReturn =
    Result<ReissueSingleUseCredentialSuccessReturn, C12MpReissueRecoveryError>;

/// Fieldless control parameters slot for [`IC12MpKemCapability::encapsulate`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EncapsulateC12MpParams;

/// Move-only payload slot for [`IC12MpKemCapability::encapsulate`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Debug)]
pub struct EncapsulateC12MpPayload<'a> {
    /// Public parameter bundle `(A_0, A_1, z_pub, u)`.
    pub public_parameters: &'a C12MpPublicParameters,
    /// Move-only secret-backed single-use encapsulation coin (`32..=1024` bytes), committed only on emission.
    pub encapsulation_coin: SingleUseWrapper,
    /// Non-empty caller domain-separation tag (`1..=256` bytes).
    pub domain_tag: &'a [u8],
    /// Public capsule context bound into `G_FO` and `KMAC256` (`0..=65_536` bytes).
    pub capsule_context: &'a [u8],
}

/// Success return value of [`IC12MpKemCapability::encapsulate`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Debug)]
pub struct EncapsulateC12MpSuccessReturn {
    /// `O(1)` supply-independent derandomized `FO` capsule `(c_a, c_u)`.
    pub capsule: C12MpCapsule,
    /// Derived `64`-byte (`512`-bit) `KMAC256` encapsulated key `K`.
    pub encapsulated_key: C12MpEncapsulatedKey,
    /// Secret-free consumption receipt for `encapsulation_coin` under `SingleUseCommitMode::OutputEmission`.
    pub commit_receipt: SingleUseCommitReceipt,
}

/// Two-arm return type for [`IC12MpKemCapability::encapsulate`].
pub type EncapsulateC12MpReturn = Result<EncapsulateC12MpSuccessReturn, C12MpSingleUseCoinError>;

/// Fieldless control parameters slot for [`IC12MpKemCapability::check_capsule`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CheckCapsuleParams;

/// Borrowed payload slot for [`IC12MpKemCapability::check_capsule`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Copy, Debug)]
pub struct CheckCapsulePayload<'a> {
    /// Public parameter bundle `(A_0, A_1, z_pub, u)`.
    pub public_parameters: &'a C12MpPublicParameters,
    /// Holder's compact `I_ν`-omitted credential `e_rest`.
    pub credential: &'a C12MpCredential,
    /// Candidate `O(1)` public capsule `(c_a, c_u)` to verify via `0`-byte `FO` re-encapsulation.
    pub capsule: &'a C12MpCapsule,
    /// Public capsule context bound into `G_FO` (`0..=65_536` bytes).
    pub capsule_context: &'a [u8],
}

/// Success return value of [`IC12MpKemCapability::check_capsule`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CheckCapsuleSuccessReturn {
    /// Total verified packed capsule byte length `c_a_bytes.len() + c_u_bytes.len()`.
    pub verified_capsule_bytes: usize,
}

/// Two-arm return type for [`IC12MpKemCapability::check_capsule`].
pub type CheckCapsuleReturn = Result<CheckCapsuleSuccessReturn, C12MpKemError>;

/// Fieldless control parameters slot for [`IC12MpKemCapability::decapsulate`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecapsulateC12MpParams;

/// Borrowed payload slot for [`IC12MpKemCapability::decapsulate`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Copy, Debug)]
pub struct DecapsulateC12MpPayload<'a> {
    /// Public parameter bundle `(A_0, A_1, z_pub, u)`.
    pub public_parameters: &'a C12MpPublicParameters,
    /// Holder's compact `I_ν`-omitted credential `e_rest`.
    pub credential: &'a C12MpCredential,
    /// Candidate `O(1)` public capsule `(c_a, c_u)` to verify and decapsulate.
    pub capsule: &'a C12MpCapsule,
    /// Public capsule context bound into `G_FO` and `KMAC256` (`0..=65_536` bytes).
    pub capsule_context: &'a [u8],
}

/// Success return value of [`IC12MpKemCapability::decapsulate`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Debug)]
pub struct DecapsulateC12MpSuccessReturn {
    /// Recovered `64`-byte (`512`-bit) `KMAC256` encapsulated key `K`.
    pub encapsulated_key: C12MpEncapsulatedKey,
}

/// Two-arm return type for [`IC12MpKemCapability::decapsulate`].
pub type DecapsulateC12MpReturn = Result<DecapsulateC12MpSuccessReturn, C12MpKemError>;

pub use super::interface_capability::IC12MpKemCapability;

/// Internal concrete test-support `C12MpKemEngine` instantiation over default in-crate capability engines.
#[cfg(any(test, feature = "test-support"))]
pub(super) type ConcreteTestKemEngine = C12MpKemEngine<
    crate::ntt_ring::LatticeRingEngine,
    crate::discrete_gaussian::DiscreteGaussianEngine,
    crate::mp12_trapdoor::Mp12TrapdoorEngine<
        crate::ntt_ring::LatticeRingEngine,
        crate::discrete_gaussian::DiscreteGaussianEngine,
    >,
>;
