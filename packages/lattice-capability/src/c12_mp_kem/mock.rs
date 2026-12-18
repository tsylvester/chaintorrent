//! Reusable `test-support` builders and `Overrides` structs for [`super`] owned `C12-MP` descriptors, public
//! parameter/capsule bundles, engine, and re-exports of secret, method-slot, and conformance test-support surfaces.

#![allow(clippy::expect_used)]

use std::sync::OnceLock;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use protocol_products::credential_forms::CredentialForm;

use crate::discrete_gaussian::{
    DiscreteGaussianEngine, DiscreteGaussianEngineConstructorParams, GaussianWidth,
    IDiscreteGaussianCapability, MIN_SAMPLER_SEED_BYTE_LENGTH,
};
use crate::mp12_trapdoor::{
    IMp12TrapdoorCapability, Mp12GadgetDescriptor, Mp12HintColumnKind, Mp12PublicParityMatrix,
    Mp12TrapdoorDistribution, Mp12TrapdoorEngine, Mp12TrapdoorEngineConstructorParams,
    SpectralRatioBound,
};
use crate::ntt_ring::{
    ILatticeRingCapability, LatticeRingEngine, LatticeRingEngineConstructorParams, RingPolynomial,
};

use super::interface::{
    C12MpCapsule, C12MpCapsuleCompression, C12MpCapsuleCompressionConstructorParams,
    C12MpCapsuleNoiseDistribution, C12MpCredential, C12MpEncapsulatedKey, C12MpInvariantBounds,
    C12MpInvariantBoundsConstructorParams, C12MpIssuanceSecret, C12MpMintWitness,
    C12MpParameterDescriptor, C12MpParameterDescriptorConstructorParams, C12MpPublicHint,
    C12MpPublicParameters, C12MpPublicParametersConstructorParams, C12MpReconstructedCredential,
    C12MpReissuePurpose, C12MpSecurityCategory, C12MpTransferWitness, PackedC12MpPublicParameters,
};
use super::interface_ops::{
    C12MpKemEngine, C12MpKemEngineConstructorParams, CheckCredentialParams, CheckCredentialPayload,
    ConcreteTestKemEngine, EncapsulateC12MpParams, EncapsulateC12MpPayload, IC12MpKemCapability,
    IssueCredentialParams, IssueCredentialPayload, ReissueCredentialParams,
    ReissueCredentialPayload, SetupC12MpParams, SetupC12MpPayload,
};

/// Internal `32`-byte deterministic seed for `c12_mp_kem` test-support fixtures.
pub(super) const DEFAULT_C12_MP_TEST_SEED: [u8; 32] = [
    0x43, 0x31, 0x32, 0x4D, 0x50, 0x4B, 0x45, 0x4D, 0x54, 0x65, 0x73, 0x74, 0x53, 0x65, 0x65, 0x64,
    0x43, 0x68, 0x61, 0x69, 0x6E, 0x54, 0x6F, 0x72, 0x72, 0x65, 0x6E, 0x74, 0x56, 0x31, 0x09, 0x0A,
];

/// Internal caller `domain_tag` slice used across `c12_mp_kem` test-support fixtures.
pub(super) const DEFAULT_C12_MP_DOMAIN_TAG: &[u8] =
    b"chaintorrent.lattice_capability.c12_mp_kem.v1";

/// Internal public `transcript_context` slice used across `c12_mp_kem` test-support fixtures.
pub(super) const DEFAULT_C12_MP_TRANSCRIPT_CONTEXT: &[u8] =
    b"default-c12-mp-kem-transcript-context";

/// Internal public `capsule_context` slice used across `c12_mp_kem` test-support fixtures.
pub(super) const DEFAULT_C12_MP_CAPSULE_CONTEXT: &[u8] = b"default-c12-mp-kem-capsule-context";

pub(super) fn default_concrete_kem_engine() -> ConcreteTestKemEngine {
    let ring = LatticeRingEngine::new(LatticeRingEngineConstructorParams);
    let gaussian = DiscreteGaussianEngine::new(DiscreteGaussianEngineConstructorParams);
    let trapdoor = Mp12TrapdoorEngine::new(Mp12TrapdoorEngineConstructorParams {
        ring_capability: ring,
        gaussian_capability: gaussian,
    });
    C12MpKemEngine::new(C12MpKemEngineConstructorParams {
        ring_capability: ring,
        gaussian_capability: gaussian,
        trapdoor_capability: trapdoor,
    })
}

pub(super) fn build_default_secret_coin(fill_byte: u8) -> SingleUseWrapper {
    let secret_form = SecretFormDescriptor::EntropyDraw {
        declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
    };
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(secret_form),
        secret_bytes: Some(vec![fill_byte; MIN_SAMPLER_SEED_BYTE_LENGTH]),
    });
    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::Unscoped { secret_form }),
        material: Some(SingleUseMaterial::Secret(secret)),
    })
}

pub(super) struct CachedDefaultKemArtifacts {
    pub(super) descriptor: C12MpParameterDescriptor,
    pub(super) public_parameters: C12MpPublicParameters,
    pub(super) issuance_secret: C12MpIssuanceSecret,
    pub(super) issued_credential: C12MpCredential,
    pub(super) mint_witness: C12MpMintWitness,
    pub(super) reconstructed: C12MpReconstructedCredential,
    pub(super) reissued_credential: C12MpCredential,
    pub(super) transfer_witness: C12MpTransferWitness,
    pub(super) capsule: C12MpCapsule,
    pub(super) encapsulated_key: C12MpEncapsulatedKey,
}

pub(super) fn build_setup_only_for_descriptor(
    descriptor: C12MpParameterDescriptor,
) -> super::interface_ops::SetupC12MpSuccessReturn {
    default_concrete_kem_engine()
        .setup(
            SetupC12MpParams { descriptor },
            SetupC12MpPayload {
                setup_coin: build_default_secret_coin(0x31),
                domain_tag: DEFAULT_C12_MP_DOMAIN_TAG,
                transcript_context: DEFAULT_C12_MP_TRANSCRIPT_CONTEXT,
            },
        )
        .expect("valid C12MpParameterDescriptor setup succeeds")
}

pub(super) fn build_artifacts_for_descriptor(
    descriptor: C12MpParameterDescriptor,
) -> CachedDefaultKemArtifacts {
    let engine = default_concrete_kem_engine();
    let setup_out = build_setup_only_for_descriptor(descriptor.clone());
    let issued = engine
        .issue(
            IssueCredentialParams,
            IssueCredentialPayload {
                public_parameters: &setup_out.public_parameters,
                issuance_secret: &setup_out.issuance_secret,
                issuance_coin: build_default_secret_coin(0x42),
                domain_tag: DEFAULT_C12_MP_DOMAIN_TAG,
                transcript_context: DEFAULT_C12_MP_TRANSCRIPT_CONTEXT,
            },
        )
        .expect("valid issuance succeeds");
    let checked = engine
        .check_credential(
            CheckCredentialParams,
            CheckCredentialPayload {
                public_parameters: &setup_out.public_parameters,
                credential: &issued.credential,
            },
        )
        .expect("issued credential passes check_credential");
    let reissued = engine
        .reissue(
            ReissueCredentialParams {
                identity_scope: setup_out.public_parameters.identity_scope(),
                purpose: C12MpReissuePurpose::TransferOrResale,
            },
            ReissueCredentialPayload {
                public_parameters: &setup_out.public_parameters,
                credential: &issued.credential,
                reissue_coin: build_default_secret_coin(0x53),
                domain_tag: DEFAULT_C12_MP_DOMAIN_TAG,
                transcript_context: DEFAULT_C12_MP_TRANSCRIPT_CONTEXT,
            },
        )
        .expect("valid TransferOrResale reissue succeeds");
    let encaps = engine
        .encapsulate(
            EncapsulateC12MpParams,
            EncapsulateC12MpPayload {
                public_parameters: &setup_out.public_parameters,
                encapsulation_coin: build_default_secret_coin(0x64),
                domain_tag: DEFAULT_C12_MP_DOMAIN_TAG,
                capsule_context: DEFAULT_C12_MP_CAPSULE_CONTEXT,
            },
        )
        .expect("valid FO encapsulation succeeds");
    CachedDefaultKemArtifacts {
        descriptor,
        public_parameters: setup_out.public_parameters,
        issuance_secret: setup_out.issuance_secret,
        issued_credential: issued.credential,
        mint_witness: issued.mint_witness,
        reconstructed: checked.reconstructed,
        reissued_credential: reissued.credential,
        transfer_witness: reissued.transfer_witness,
        capsule: encaps.capsule,
        encapsulated_key: encaps.encapsulated_key,
    }
}

pub(super) fn cached_default_artifacts() -> &'static CachedDefaultKemArtifacts {
    static CACHE: OnceLock<CachedDefaultKemArtifacts> = OnceLock::new();
    CACHE.get_or_init(|| {
        let descriptor = super::mock_kem_ops::build_compact_e93_cat3_descriptor();
        build_artifacts_for_descriptor(descriptor)
    })
}

/// Optional field overrides for [`build_c12_mp_kem_engine_constructor_params`] and [`build_c12_mp_kem_engine`].
pub struct C12MpKemEngineConstructorParamsOverrides<R, G, T> {
    /// Optional replacement `ring_capability`.
    pub ring_capability: Option<R>,
    /// Optional replacement `gaussian_capability`.
    pub gaussian_capability: Option<G>,
    /// Optional replacement `trapdoor_capability`.
    pub trapdoor_capability: Option<T>,
}

impl<R, G, T> Default for C12MpKemEngineConstructorParamsOverrides<R, G, T> {
    fn default() -> Self {
        Self {
            ring_capability: None,
            gaussian_capability: None,
            trapdoor_capability: None,
        }
    }
}

/// Builds [`C12MpKemEngineConstructorParams`], taking collaborator capability handles ahead of `overrides`.
pub fn build_c12_mp_kem_engine_constructor_params<R, G, T>(
    ring_capability: R,
    gaussian_capability: G,
    trapdoor_capability: T,
    overrides: C12MpKemEngineConstructorParamsOverrides<R, G, T>,
) -> C12MpKemEngineConstructorParams<R, G, T> {
    C12MpKemEngineConstructorParams {
        ring_capability: overrides.ring_capability.unwrap_or(ring_capability),
        gaussian_capability: overrides.gaussian_capability.unwrap_or(gaussian_capability),
        trapdoor_capability: overrides.trapdoor_capability.unwrap_or(trapdoor_capability),
    }
}

/// Builds [`C12MpKemEngine`] via [`C12MpKemEngine::new`], taking collaborator capability handles ahead of `overrides`.
pub fn build_c12_mp_kem_engine<R, G, T>(
    ring_capability: R,
    gaussian_capability: G,
    trapdoor_capability: T,
    overrides: C12MpKemEngineConstructorParamsOverrides<R, G, T>,
) -> C12MpKemEngine<R, G, T>
where
    R: ILatticeRingCapability,
    G: IDiscreteGaussianCapability,
    T: IMp12TrapdoorCapability,
{
    C12MpKemEngine::new(build_c12_mp_kem_engine_constructor_params(
        ring_capability,
        gaussian_capability,
        trapdoor_capability,
        overrides,
    ))
}

pub use super::mock_secrets_and_recovery::{
    C12MpCapsuleConstructorParamsOverrides, C12MpCredentialConstructorParamsOverrides,
    C12MpEncapsulatedKeyConstructorParamsOverrides, C12MpIssuanceSecretConstructorParamsOverrides,
    C12MpMintWitnessConstructorParamsOverrides, C12MpMintWitnessFromCredentialParamsOverrides,
    C12MpReconstructedCredentialConstructorParamsOverrides,
    C12MpReissueRecoveryErrorConstructorParamsOverrides,
    C12MpSingleUseCoinErrorConstructorParamsOverrides,
    C12MpTransferWitnessConstructorParamsOverrides, PackedC12MpCapsuleOverrides,
    RecoveredReissueInputsOverrides, build_c12_mp_capsule, build_c12_mp_capsule_constructor_params,
    build_c12_mp_credential, build_c12_mp_credential_constructor_params,
    build_c12_mp_encapsulated_key, build_c12_mp_encapsulated_key_constructor_params,
    build_c12_mp_issuance_secret, build_c12_mp_issuance_secret_constructor_params,
    build_c12_mp_mint_witness, build_c12_mp_mint_witness_constructor_params,
    build_c12_mp_mint_witness_from_credential_params, build_c12_mp_reconstructed_credential,
    build_c12_mp_reconstructed_credential_constructor_params, build_c12_mp_reissue_recovery_error,
    build_c12_mp_reissue_recovery_error_constructor_params, build_c12_mp_single_use_coin_error,
    build_c12_mp_single_use_coin_error_constructor_params, build_c12_mp_transfer_witness,
    build_c12_mp_transfer_witness_constructor_params, build_packed_c12_mp_capsule,
    build_recovered_reissue_inputs,
};

/// Optional field overrides for [`build_c12_mp_capsule_compression_constructor_params`] and
/// [`build_c12_mp_capsule_compression`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct C12MpCapsuleCompressionConstructorParamsOverrides {
    /// Optional replacement `modulus_bits`.
    pub modulus_bits: Option<u32>,
    /// Optional replacement `base_columns`.
    pub base_columns: Option<usize>,
    /// Optional replacement `c0_base_bits`.
    pub c0_base_bits: Option<u32>,
    /// Optional replacement `c0_hint_bits`.
    pub c0_hint_bits: Option<u32>,
    /// Optional replacement `cu_bits`.
    pub cu_bits: Option<u32>,
}

/// Builds valid [`C12MpCapsuleCompressionConstructorParams`].
pub fn build_c12_mp_capsule_compression_constructor_params(
    overrides: C12MpCapsuleCompressionConstructorParamsOverrides,
) -> C12MpCapsuleCompressionConstructorParams {
    let base_desc = super::mock_kem_ops::build_compact_e93_cat3_descriptor();
    let comp = base_desc.capsule_compression();
    C12MpCapsuleCompressionConstructorParams {
        modulus_bits: overrides
            .modulus_bits
            .unwrap_or_else(|| base_desc.gadget_descriptor().ring().modulus_bits()),
        base_columns: overrides
            .base_columns
            .unwrap_or_else(|| base_desc.gadget_descriptor().base_columns()),
        c0_base_bits: overrides
            .c0_base_bits
            .unwrap_or_else(|| comp.c0_base_bits()),
        c0_hint_bits: overrides
            .c0_hint_bits
            .unwrap_or_else(|| comp.c0_hint_bits()),
        cu_bits: overrides.cu_bits.unwrap_or_else(|| comp.cu_bits()),
    }
}

/// Builds a real validated [`C12MpCapsuleCompression`] via [`C12MpCapsuleCompression::try_new`].
pub fn build_c12_mp_capsule_compression(
    overrides: C12MpCapsuleCompressionConstructorParamsOverrides,
) -> C12MpCapsuleCompression {
    C12MpCapsuleCompression::try_new(build_c12_mp_capsule_compression_constructor_params(
        overrides,
    ))
    .expect("built C12MpCapsuleCompressionConstructorParams satisfy bit and byte bounds")
}

/// Optional field overrides for [`build_c12_mp_invariant_bounds_constructor_params`] and
/// [`build_c12_mp_invariant_bounds`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct C12MpInvariantBoundsConstructorParamsOverrides {
    /// Optional replacement `modulus`.
    pub modulus: Option<u64>,
    /// Optional replacement `max_a_head_linf`.
    pub max_a_head_linf: Option<u64>,
    /// Optional replacement `max_credential_linf`.
    pub max_credential_linf: Option<u64>,
    /// Optional replacement `max_credential_l2_squared`.
    pub max_credential_l2_squared: Option<u128>,
    /// Optional replacement `max_b1_l2_squared`.
    pub max_b1_l2_squared: Option<u128>,
    /// Optional replacement `max_phi1_l2_squared`.
    pub max_phi1_l2_squared: Option<u128>,
    /// Optional replacement `max_phi2_l2_squared`.
    pub max_phi2_l2_squared: Option<u128>,
    /// Optional replacement `max_w_perp_l2_squared`.
    pub max_w_perp_l2_squared: Option<u128>,
    /// Optional replacement `max_coset_r_linf`.
    pub max_coset_r_linf: Option<u64>,
}

/// Builds valid [`C12MpInvariantBoundsConstructorParams`].
pub fn build_c12_mp_invariant_bounds_constructor_params(
    overrides: C12MpInvariantBoundsConstructorParamsOverrides,
) -> C12MpInvariantBoundsConstructorParams {
    let base_desc = super::mock_kem_ops::build_compact_e93_cat3_descriptor();
    let inv = base_desc.invariant_bounds();
    C12MpInvariantBoundsConstructorParams {
        modulus: overrides
            .modulus
            .unwrap_or_else(|| base_desc.gadget_descriptor().ring().modulus()),
        max_a_head_linf: overrides
            .max_a_head_linf
            .unwrap_or_else(|| inv.max_a_head_linf()),
        max_credential_linf: overrides
            .max_credential_linf
            .unwrap_or_else(|| inv.max_credential_linf()),
        max_credential_l2_squared: overrides
            .max_credential_l2_squared
            .unwrap_or_else(|| inv.max_credential_l2_squared()),
        max_b1_l2_squared: overrides
            .max_b1_l2_squared
            .unwrap_or_else(|| inv.max_b1_l2_squared()),
        max_phi1_l2_squared: overrides
            .max_phi1_l2_squared
            .unwrap_or_else(|| inv.max_phi1_l2_squared()),
        max_phi2_l2_squared: overrides
            .max_phi2_l2_squared
            .unwrap_or_else(|| inv.max_phi2_l2_squared()),
        max_w_perp_l2_squared: overrides
            .max_w_perp_l2_squared
            .unwrap_or_else(|| inv.max_w_perp_l2_squared()),
        max_coset_r_linf: overrides
            .max_coset_r_linf
            .unwrap_or_else(|| inv.max_coset_r_linf()),
    }
}

/// Builds a real validated [`C12MpInvariantBounds`] via [`C12MpInvariantBounds::try_new`].
pub fn build_c12_mp_invariant_bounds(
    overrides: C12MpInvariantBoundsConstructorParamsOverrides,
) -> C12MpInvariantBounds {
    C12MpInvariantBounds::try_new(build_c12_mp_invariant_bounds_constructor_params(overrides))
        .expect("built C12MpInvariantBoundsConstructorParams satisfy norm ordering and bounds")
}

/// Optional field overrides for [`build_c12_mp_parameter_descriptor_constructor_params`] and
/// [`build_c12_mp_parameter_descriptor`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct C12MpParameterDescriptorConstructorParamsOverrides {
    /// Optional replacement `security_category`.
    pub security_category: Option<C12MpSecurityCategory>,
    /// Optional replacement `credential_form`.
    pub credential_form: Option<CredentialForm>,
    /// Optional replacement `gadget_descriptor`.
    pub gadget_descriptor: Option<Mp12GadgetDescriptor>,
    /// Optional replacement `trapdoor_distribution`.
    pub trapdoor_distribution: Option<Mp12TrapdoorDistribution>,
    /// Optional replacement `hint_kind`.
    pub hint_kind: Option<Mp12HintColumnKind>,
    /// Optional replacement `rz_distribution`.
    pub rz_distribution: Option<Mp12TrapdoorDistribution>,
    /// Optional replacement `bezout_d_tilde_weight`.
    pub bezout_d_tilde_weight: Option<usize>,
    /// Optional replacement `bezout_fg_weight`.
    pub bezout_fg_weight: Option<usize>,
    /// Optional replacement `bezout_spectral_ratio_bound` (outer `Some` overrides the `Option`).
    pub bezout_spectral_ratio_bound: Option<Option<SpectralRatioBound>>,
    /// Optional replacement `bezout_max_trials`.
    pub bezout_max_trials: Option<u32>,
    /// Optional replacement `gadget_width`.
    pub gadget_width: Option<GaussianWidth>,
    /// Optional replacement `issuance_target_width`.
    pub issuance_target_width: Option<GaussianWidth>,
    /// Optional replacement `sale_width`.
    pub sale_width: Option<GaussianWidth>,
    /// Optional replacement `reissue_width`.
    pub reissue_width: Option<GaussianWidth>,
    /// Optional replacement `capsule_noise`.
    pub capsule_noise: Option<C12MpCapsuleNoiseDistribution>,
    /// Optional replacement `capsule_compression`.
    pub capsule_compression: Option<C12MpCapsuleCompression>,
    /// Optional replacement `invariant_bounds`.
    pub invariant_bounds: Option<C12MpInvariantBounds>,
}

/// Builds valid [`C12MpParameterDescriptorConstructorParams`] defaulting to a compact `MIN_C12_MP_RANK` Category 3
/// `E93` `FiveModEight` descriptor.
pub fn build_c12_mp_parameter_descriptor_constructor_params(
    overrides: C12MpParameterDescriptorConstructorParamsOverrides,
) -> C12MpParameterDescriptorConstructorParams {
    let base = super::mock_kem_ops::build_compact_e93_cat3_descriptor();
    C12MpParameterDescriptorConstructorParams {
        security_category: overrides
            .security_category
            .unwrap_or_else(|| base.security_category()),
        credential_form: overrides
            .credential_form
            .unwrap_or_else(|| base.credential_form()),
        gadget_descriptor: overrides
            .gadget_descriptor
            .unwrap_or_else(|| base.gadget_descriptor().clone()),
        trapdoor_distribution: overrides
            .trapdoor_distribution
            .unwrap_or_else(|| base.trapdoor_distribution()),
        hint_kind: overrides.hint_kind.unwrap_or_else(|| base.hint_kind()),
        rz_distribution: overrides
            .rz_distribution
            .unwrap_or_else(|| base.rz_distribution()),
        bezout_d_tilde_weight: overrides
            .bezout_d_tilde_weight
            .unwrap_or_else(|| base.bezout_d_tilde_weight()),
        bezout_fg_weight: overrides
            .bezout_fg_weight
            .unwrap_or_else(|| base.bezout_fg_weight()),
        bezout_spectral_ratio_bound: overrides
            .bezout_spectral_ratio_bound
            .unwrap_or_else(|| base.bezout_spectral_ratio_bound()),
        bezout_max_trials: overrides
            .bezout_max_trials
            .unwrap_or_else(|| base.bezout_max_trials()),
        gadget_width: overrides
            .gadget_width
            .unwrap_or_else(|| base.gadget_width()),
        issuance_target_width: overrides
            .issuance_target_width
            .unwrap_or_else(|| base.issuance_target_width()),
        sale_width: overrides.sale_width.unwrap_or_else(|| base.sale_width()),
        reissue_width: overrides
            .reissue_width
            .unwrap_or_else(|| base.reissue_width()),
        capsule_noise: overrides
            .capsule_noise
            .unwrap_or_else(|| base.capsule_noise()),
        capsule_compression: overrides
            .capsule_compression
            .unwrap_or_else(|| *base.capsule_compression()),
        invariant_bounds: overrides
            .invariant_bounds
            .unwrap_or_else(|| *base.invariant_bounds()),
    }
}

/// Builds a real validated [`C12MpParameterDescriptor`] via [`C12MpParameterDescriptor::try_new`].
pub fn build_c12_mp_parameter_descriptor(
    overrides: C12MpParameterDescriptorConstructorParamsOverrides,
) -> C12MpParameterDescriptor {
    C12MpParameterDescriptor::try_new(build_c12_mp_parameter_descriptor_constructor_params(
        overrides,
    ))
    .expect("built C12MpParameterDescriptorConstructorParams satisfy all C12-MP invariants")
}

/// Optional field overrides for [`build_packed_c12_mp_public_parameters`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct PackedC12MpPublicParametersOverrides {
    /// Optional replacement `matrix_a_bytes`.
    pub matrix_a_bytes: Option<Vec<u8>>,
    /// Optional replacement `target_syndrome_u_bytes`.
    pub target_syndrome_u_bytes: Option<Vec<u8>>,
    /// Optional replacement `public_hint_z_pub_bytes`.
    pub public_hint_z_pub_bytes: Option<Vec<u8>>,
}

/// Builds valid [`PackedC12MpPublicParameters`].
pub fn build_packed_c12_mp_public_parameters(
    overrides: PackedC12MpPublicParametersOverrides,
) -> PackedC12MpPublicParameters {
    let base = cached_default_artifacts()
        .public_parameters
        .packed_components();
    PackedC12MpPublicParameters {
        matrix_a_bytes: overrides
            .matrix_a_bytes
            .unwrap_or_else(|| base.matrix_a_bytes.clone()),
        target_syndrome_u_bytes: overrides
            .target_syndrome_u_bytes
            .unwrap_or_else(|| base.target_syndrome_u_bytes.clone()),
        public_hint_z_pub_bytes: overrides
            .public_hint_z_pub_bytes
            .unwrap_or_else(|| base.public_hint_z_pub_bytes.clone()),
    }
}

/// Optional field overrides for [`build_c12_mp_public_parameters_constructor_params`] and
/// [`build_c12_mp_public_parameters`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct C12MpPublicParametersConstructorParamsOverrides {
    /// Optional replacement `descriptor`.
    pub descriptor: Option<C12MpParameterDescriptor>,
    /// Optional replacement `parity_matrix`.
    pub parity_matrix: Option<Mp12PublicParityMatrix>,
    /// Optional replacement `public_hint`.
    pub public_hint: Option<C12MpPublicHint>,
    /// Optional replacement `target_syndrome_u`.
    pub target_syndrome_u: Option<Vec<RingPolynomial>>,
    /// Optional replacement `packed_components`.
    pub packed_components: Option<PackedC12MpPublicParameters>,
}

/// Builds valid [`C12MpPublicParametersConstructorParams`].
pub fn build_c12_mp_public_parameters_constructor_params(
    overrides: C12MpPublicParametersConstructorParamsOverrides,
) -> C12MpPublicParametersConstructorParams {
    let needs_base = overrides.descriptor.is_none()
        || overrides.parity_matrix.is_none()
        || overrides.public_hint.is_none()
        || overrides.target_syndrome_u.is_none()
        || overrides.packed_components.is_none();
    let base_pp = needs_base.then(|| match overrides.descriptor.as_ref() {
        Some(desc) => build_setup_only_for_descriptor(desc.clone()).public_parameters,
        None => cached_default_artifacts().public_parameters.clone(),
    });
    let base = || base_pp.as_ref().expect("base_pp synthesized when needed");
    C12MpPublicParametersConstructorParams {
        descriptor: overrides
            .descriptor
            .unwrap_or_else(|| base().descriptor().clone()),
        parity_matrix: overrides
            .parity_matrix
            .unwrap_or_else(|| base().parity_matrix().clone()),
        public_hint: overrides
            .public_hint
            .unwrap_or_else(|| base().public_hint().clone()),
        target_syndrome_u: overrides
            .target_syndrome_u
            .unwrap_or_else(|| base().target_syndrome_u().to_vec()),
        packed_components: overrides
            .packed_components
            .unwrap_or_else(|| base().packed_components().clone()),
    }
}

/// Builds a real validated [`C12MpPublicParameters`] via [`C12MpPublicParameters::try_new`].
pub fn build_c12_mp_public_parameters(
    overrides: C12MpPublicParametersConstructorParamsOverrides,
) -> C12MpPublicParameters {
    C12MpPublicParameters::try_new(build_c12_mp_public_parameters_constructor_params(overrides))
        .expect("built C12MpPublicParametersConstructorParams satisfy public parameter invariants")
}
