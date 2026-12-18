//! Public 2-column hint union [`super::C12MpPublicHint`] and validated public parameter and `O(1)` capsule bundles
//! [`super::C12MpPublicParameters`] and [`super::C12MpCapsule`].

use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, MAX_C12_MP_CAPSULE_C_A_BYTES, MAX_C12_MP_CAPSULE_C_U_BYTES,
    MIN_C12_MP_CAPSULE_C_A_BYTES, MIN_C12_MP_CAPSULE_C_U_BYTES,
};
use protocol_products::credential_forms::{
    CredentialForm, IdentityScope, MAX_C12_MP_HINT_Z_PUB_BYTES, MAX_C12_MP_MATRIX_A_BYTES,
    MAX_C12_MP_SYNDROME_U_BYTES, MIN_C12_MP_HINT_Z_PUB_BYTES, MIN_C12_MP_MATRIX_A_BYTES,
    MIN_C12_MP_SYNDROME_U_BYTES,
};
use subtle::ConstantTimeEq;
use tiny_keccak::{Hasher, Shake, Xof};

use crate::mp12_trapdoor::{
    Mp12GadgetDescriptor, Mp12HintBundleRef, Mp12HintColumnKind, Mp12PublicParityMatrix,
    Mp12TrapdoorDistribution,
};
use crate::ntt_ring::{LatticeRingError, PrimeRingDescriptor, RingPolynomial};

use super::interface::{
    C12_MP_PP_BINDING_DIGEST_BYTES, C12MpCapsule, C12MpCapsuleConstructorParams,
    C12MpCapsuleNoiseDistribution, C12MpCapsuleTryNewReturn, C12MpComponentKind, C12MpKemError,
    C12MpParameterDescriptor, C12MpPublicHint, C12MpPublicParameters,
    C12MpPublicParametersConstructorParams, C12MpPublicParametersTryNewReturn, InternalUnitReturn,
    PackedC12MpCapsule, PackedC12MpPublicParameters,
};

pub(super) fn is_slice_all_zero_ct(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return true;
    }
    let mut acc: u8 = 0;
    for &b in bytes {
        acc |= b;
    }
    bool::from(acc.ct_eq(&0_u8))
}

pub(super) fn check_ring_match(
    expected_ring: &PrimeRingDescriptor,
    poly: &RingPolynomial,
) -> InternalUnitReturn {
    if poly.ring() != expected_ring {
        return Err(C12MpKemError::LatticeRing(
            LatticeRingError::RingDescriptorMismatch {
                expected_degree: expected_ring.degree(),
                expected_modulus: expected_ring.modulus(),
                actual_degree: poly.ring().degree(),
                actual_modulus: poly.ring().modulus(),
            },
        ));
    }
    Ok(())
}

pub(super) fn validate_non_zero_bounded_slice(
    bytes: &[u8],
    component: C12MpComponentKind,
    min_bytes: usize,
    max_bytes: usize,
) -> InternalUnitReturn {
    let actual_bytes = bytes.len();
    if actual_bytes < min_bytes || actual_bytes > max_bytes {
        return Err(C12MpKemError::ComponentByteLengthOutOfBounds {
            component,
            min_bytes,
            max_bytes,
            actual_bytes,
        });
    }
    if is_slice_all_zero_ct(bytes) {
        return Err(C12MpKemError::ZeroComponentMaterial { component });
    }
    Ok(())
}

fn absorb_distribution(shake: &mut Shake, dist: Mp12TrapdoorDistribution) {
    shake.update(&[dist.kind().tag()]);
    match dist {
        Mp12TrapdoorDistribution::ZeroCenteredGaussian { width } => {
            shake.update(&width.numerator().to_le_bytes());
            shake.update(&width.denominator().to_le_bytes());
        }
        Mp12TrapdoorDistribution::CenteredBinomialEta2
        | Mp12TrapdoorDistribution::UniformTernary => {
            shake.update(&0_u64.to_le_bytes());
            shake.update(&0_u64.to_le_bytes());
        }
    }
}

pub(super) fn absorb_parameter_descriptor(shake: &mut Shake, desc: &C12MpParameterDescriptor) {
    let gad = desc.gadget_descriptor();
    shake.update(&[desc.security_category().tag()]);
    shake.update(&[desc.credential_form().wire_code()]);
    shake.update(
        &u64::try_from(gad.degree().degree())
            .unwrap_or(0)
            .to_le_bytes(),
    );
    shake.update(&gad.ring().modulus().to_le_bytes());
    shake.update(&u64::try_from(gad.module_rank()).unwrap_or(0).to_le_bytes());
    shake.update(&gad.gadget_base().to_le_bytes());
    absorb_distribution(shake, desc.trapdoor_distribution());
    shake.update(&[desc.hint_kind().tag()]);
    absorb_distribution(shake, desc.rz_distribution());
    shake.update(
        &u64::try_from(desc.bezout_d_tilde_weight())
            .unwrap_or(0)
            .to_le_bytes(),
    );
    shake.update(
        &u64::try_from(desc.bezout_fg_weight())
            .unwrap_or(0)
            .to_le_bytes(),
    );
    match desc.bezout_spectral_ratio_bound() {
        Some(ratio) => {
            shake.update(&[1_u8]);
            shake.update(&ratio.numerator().to_le_bytes());
            shake.update(&ratio.denominator().to_le_bytes());
        }
        None => {
            shake.update(&[0_u8]);
            shake.update(&0_u64.to_le_bytes());
            shake.update(&0_u64.to_le_bytes());
        }
    }
    shake.update(&desc.bezout_max_trials().to_le_bytes());
    shake.update(&desc.gadget_width().numerator().to_le_bytes());
    shake.update(&desc.gadget_width().denominator().to_le_bytes());
    shake.update(&desc.issuance_target_width().numerator().to_le_bytes());
    shake.update(&desc.issuance_target_width().denominator().to_le_bytes());
    shake.update(&desc.sale_width().numerator().to_le_bytes());
    shake.update(&desc.sale_width().denominator().to_le_bytes());
    shake.update(&desc.reissue_width().numerator().to_le_bytes());
    shake.update(&desc.reissue_width().denominator().to_le_bytes());
    match desc.capsule_noise() {
        C12MpCapsuleNoiseDistribution::UniformSecretGaussianNoise { x0_width, x1_width } => {
            shake.update(&[1_u8]);
            shake.update(&x0_width.numerator().to_le_bytes());
            shake.update(&x0_width.denominator().to_le_bytes());
            shake.update(&x1_width.numerator().to_le_bytes());
            shake.update(&x1_width.denominator().to_le_bytes());
        }
        C12MpCapsuleNoiseDistribution::Cbd2SecretAndNoise => {
            shake.update(&[2_u8]);
            shake.update(&0_u64.to_le_bytes());
            shake.update(&0_u64.to_le_bytes());
            shake.update(&0_u64.to_le_bytes());
            shake.update(&0_u64.to_le_bytes());
        }
    }
    let comp = desc.capsule_compression();
    shake.update(&comp.c0_base_bits().to_le_bytes());
    shake.update(&comp.c0_hint_bits().to_le_bytes());
    shake.update(&comp.cu_bits().to_le_bytes());
    let inv = desc.invariant_bounds();
    shake.update(&inv.max_a_head_linf().to_le_bytes());
    shake.update(&inv.max_credential_linf().to_le_bytes());
    shake.update(&inv.max_credential_l2_squared().to_le_bytes());
    shake.update(&inv.max_b1_l2_squared().to_le_bytes());
    shake.update(&inv.max_phi1_l2_squared().to_le_bytes());
    shake.update(&inv.max_phi2_l2_squared().to_le_bytes());
    shake.update(&inv.max_w_perp_l2_squared().to_le_bytes());
    shake.update(&inv.max_coset_r_linf().to_le_bytes());
}

fn compute_pp_binding_digest(
    descriptor: &C12MpParameterDescriptor,
    packed: &PackedC12MpPublicParameters,
) -> [u8; C12_MP_PP_BINDING_DIGEST_BYTES] {
    let mut shake = Shake::v256();
    shake.update(b"CT-C12-MP-PP-BINDING-DIGEST-V1");
    absorb_parameter_descriptor(&mut shake, descriptor);
    shake.update(
        &u64::try_from(packed.matrix_a_bytes.len())
            .unwrap_or(0)
            .to_le_bytes(),
    );
    shake.update(&packed.matrix_a_bytes);
    shake.update(
        &u64::try_from(packed.target_syndrome_u_bytes.len())
            .unwrap_or(0)
            .to_le_bytes(),
    );
    shake.update(&packed.target_syndrome_u_bytes);
    shake.update(
        &u64::try_from(packed.public_hint_z_pub_bytes.len())
            .unwrap_or(0)
            .to_le_bytes(),
    );
    shake.update(&packed.public_hint_z_pub_bytes);
    let mut out = [0_u8; C12_MP_PP_BINDING_DIGEST_BYTES];
    shake.squeeze(&mut out);
    out
}

impl C12MpPublicHint {
    /// Classifies the closed [`Mp12HintColumnKind`] of this public hint bundle.
    #[must_use]
    pub const fn kind(&self) -> Mp12HintColumnKind {
        match self {
            Self::ErasedRz(_) => Mp12HintColumnKind::ErasedRzLinearHint,
            Self::PlantedBezout(_) => Mp12HintColumnKind::PlantedBezoutHint,
        }
    }

    /// Borrows this public hint as an [`Mp12HintBundleRef`].
    #[must_use]
    pub const fn as_hint_bundle_ref(&self) -> Mp12HintBundleRef<'_> {
        match self {
            Self::ErasedRz(bundle) => Mp12HintBundleRef::ErasedRz(bundle),
            Self::PlantedBezout(bundle) => Mp12HintBundleRef::PlantedBezout(bundle),
        }
    }

    /// Borrows the `2` public hint column vectors `A_1 ∈ R_p^{ν × 2}`.
    #[must_use]
    pub fn a1_columns(&self) -> &[Vec<RingPolynomial>] {
        self.as_hint_bundle_ref().a1_columns()
    }

    pub(super) const fn gadget_descriptor(&self) -> &Mp12GadgetDescriptor {
        self.as_hint_bundle_ref().descriptor()
    }
}

impl C12MpPublicParameters {
    /// Validates descriptor, hint kind, syndrome length, ring descriptors, non-zero byte slices, and exact component
    /// byte bounds, precomputing the `64`-byte `SHAKE256` `pp_binding_digest`.
    pub fn try_new(
        params: C12MpPublicParametersConstructorParams,
    ) -> C12MpPublicParametersTryNewReturn {
        let expected_gad = params.descriptor.gadget_descriptor();
        if params.parity_matrix.descriptor() != expected_gad {
            return Err(C12MpKemError::ParameterDescriptorMismatch);
        }
        let actual_hint_kind = params.public_hint.kind();
        let expected_hint_kind = params.descriptor.hint_kind();
        if actual_hint_kind != expected_hint_kind {
            return Err(C12MpKemError::HintKindMismatch {
                expected_kind: expected_hint_kind,
                actual_kind: actual_hint_kind,
            });
        }
        if params.public_hint.gadget_descriptor() != expected_gad {
            return Err(C12MpKemError::ParameterDescriptorMismatch);
        }

        let nu = expected_gad.module_rank();
        let actual_u_len = params.target_syndrome_u.len();
        if actual_u_len != nu {
            return Err(C12MpKemError::PolynomialCountMismatch {
                component: C12MpComponentKind::TargetSyndromeU,
                expected_count: nu,
                actual_count: actual_u_len,
            });
        }
        let expected_ring = expected_gad.ring();
        let mut any_u_nonzero = false;
        for poly in &params.target_syndrome_u {
            check_ring_match(expected_ring, poly)?;
            if poly.coefficients().iter().any(|&c| c != 0) {
                any_u_nonzero = true;
            }
        }
        if !any_u_nonzero {
            return Err(C12MpKemError::ZeroComponentMaterial {
                component: C12MpComponentKind::TargetSyndromeU,
            });
        }

        let expected_mat_len = params.descriptor.packed_matrix_a_byte_length();
        validate_non_zero_bounded_slice(
            &params.packed_components.matrix_a_bytes,
            C12MpComponentKind::MatrixA,
            MIN_C12_MP_MATRIX_A_BYTES,
            MAX_C12_MP_MATRIX_A_BYTES,
        )?;
        if params.packed_components.matrix_a_bytes.len() != expected_mat_len {
            return Err(C12MpKemError::ComponentByteLengthOutOfBounds {
                component: C12MpComponentKind::MatrixA,
                min_bytes: expected_mat_len,
                max_bytes: expected_mat_len,
                actual_bytes: params.packed_components.matrix_a_bytes.len(),
            });
        }

        let expected_u_len = params.descriptor.packed_syndrome_u_byte_length();
        validate_non_zero_bounded_slice(
            &params.packed_components.target_syndrome_u_bytes,
            C12MpComponentKind::TargetSyndromeU,
            MIN_C12_MP_SYNDROME_U_BYTES,
            MAX_C12_MP_SYNDROME_U_BYTES,
        )?;
        if params.packed_components.target_syndrome_u_bytes.len() != expected_u_len {
            return Err(C12MpKemError::ComponentByteLengthOutOfBounds {
                component: C12MpComponentKind::TargetSyndromeU,
                min_bytes: expected_u_len,
                max_bytes: expected_u_len,
                actual_bytes: params.packed_components.target_syndrome_u_bytes.len(),
            });
        }

        validate_non_zero_bounded_slice(
            &params.packed_components.public_hint_z_pub_bytes,
            C12MpComponentKind::PublicHintZPub,
            MIN_C12_MP_HINT_Z_PUB_BYTES,
            MAX_C12_MP_HINT_Z_PUB_BYTES,
        )?;

        let pp_binding_digest =
            compute_pp_binding_digest(&params.descriptor, &params.packed_components);

        Ok(Self {
            descriptor: params.descriptor,
            parity_matrix: params.parity_matrix,
            public_hint: params.public_hint,
            target_syndrome_u: params.target_syndrome_u,
            packed_components: params.packed_components,
            pp_binding_digest,
        })
    }

    /// Borrows the validated [`C12MpParameterDescriptor`].
    #[must_use]
    pub const fn descriptor(&self) -> &C12MpParameterDescriptor {
        &self.descriptor
    }

    /// Projects the [`CredentialForm`] bound to this parameter set.
    #[must_use]
    pub const fn credential_form(&self) -> CredentialForm {
        self.descriptor.credential_form()
    }

    /// Projects the [`IdentityScope`] bound to this parameter set.
    #[must_use]
    pub const fn identity_scope(&self) -> IdentityScope {
        self.descriptor.identity_scope()
    }

    /// Borrows the HNF public parity matrix `A_0`.
    #[must_use]
    pub const fn parity_matrix(&self) -> &Mp12PublicParityMatrix {
        &self.parity_matrix
    }

    /// Borrows the `R_Z`-free / `z_{rand}`-free 2-column [`C12MpPublicHint`].
    #[must_use]
    pub const fn public_hint(&self) -> &C12MpPublicHint {
        &self.public_hint
    }

    /// Borrows the `ν`-element target syndrome `u ∈ R_p^ν`.
    #[must_use]
    pub fn target_syndrome_u(&self) -> &[RingPolynomial] {
        &self.target_syndrome_u
    }

    /// Borrows the canonical packed public byte slices.
    #[must_use]
    pub const fn packed_components(&self) -> &PackedC12MpPublicParameters {
        &self.packed_components
    }

    /// Borrows the precomputed `64`-byte `SHAKE256` transcript binding digest.
    #[must_use]
    pub const fn pp_binding_digest(&self) -> &[u8; C12_MP_PP_BINDING_DIGEST_BYTES] {
        &self.pp_binding_digest
    }
}

impl C12MpCapsule {
    /// Validates `c_a.len() == μ`, ring alignment, non-zero byte content, and exact compressed byte lengths.
    pub fn try_new(params: C12MpCapsuleConstructorParams) -> C12MpCapsuleTryNewReturn {
        let gad = params.descriptor.gadget_descriptor();
        let mu = gad.extended_columns();
        let actual_ca_len = params.c_a.len();
        if actual_ca_len != mu {
            return Err(C12MpKemError::PolynomialCountMismatch {
                component: C12MpComponentKind::CapsuleCA,
                expected_count: mu,
                actual_count: actual_ca_len,
            });
        }
        let expected_ring = gad.ring();
        for poly in &params.c_a {
            check_ring_match(expected_ring, poly)?;
        }
        check_ring_match(expected_ring, &params.c_u)?;

        let comp = params.descriptor.capsule_compression();
        let expected_ca_bytes = comp.packed_c_a_byte_length();
        let expected_cu_bytes = comp.packed_c_u_byte_length();

        let actual_ca_bytes = params.packed_components.c_a_bytes.len();
        if !(MIN_C12_MP_CAPSULE_C_A_BYTES..=MAX_C12_MP_CAPSULE_C_A_BYTES).contains(&actual_ca_bytes)
            || actual_ca_bytes != expected_ca_bytes
        {
            return Err(C12MpKemError::ComponentByteLengthOutOfBounds {
                component: C12MpComponentKind::CapsuleCA,
                min_bytes: expected_ca_bytes,
                max_bytes: expected_ca_bytes,
                actual_bytes: actual_ca_bytes,
            });
        }
        if is_slice_all_zero_ct(&params.packed_components.c_a_bytes) {
            return Err(C12MpKemError::ZeroComponentMaterial {
                component: C12MpComponentKind::CapsuleCA,
            });
        }

        let actual_cu_bytes = params.packed_components.c_u_bytes.len();
        if !(MIN_C12_MP_CAPSULE_C_U_BYTES..=MAX_C12_MP_CAPSULE_C_U_BYTES).contains(&actual_cu_bytes)
            || actual_cu_bytes != expected_cu_bytes
        {
            return Err(C12MpKemError::ComponentByteLengthOutOfBounds {
                component: C12MpComponentKind::CapsuleCU,
                min_bytes: expected_cu_bytes,
                max_bytes: expected_cu_bytes,
                actual_bytes: actual_cu_bytes,
            });
        }
        if is_slice_all_zero_ct(&params.packed_components.c_u_bytes) {
            return Err(C12MpKemError::ZeroComponentMaterial {
                component: C12MpComponentKind::CapsuleCU,
            });
        }

        let capsule_form =
            CapsuleFormDescriptor::from_credential_form(params.descriptor.credential_form());
        Ok(Self {
            descriptor: params.descriptor,
            capsule_form,
            c_a: params.c_a,
            c_u: params.c_u,
            packed_components: params.packed_components,
        })
    }

    /// Borrows the validated [`C12MpParameterDescriptor`].
    #[must_use]
    pub const fn descriptor(&self) -> &C12MpParameterDescriptor {
        &self.descriptor
    }

    /// Returns the closed [`CapsuleFormDescriptor`] bound to this capsule.
    #[must_use]
    pub const fn capsule_form(&self) -> CapsuleFormDescriptor {
        self.capsule_form
    }

    /// Borrows the decompressed `μ`-element capsule vector `c_a ∈ R_p^μ`.
    #[must_use]
    pub fn c_a(&self) -> &[RingPolynomial] {
        &self.c_a
    }

    /// Borrows the decompressed capsule syndrome `c_u ∈ R_p`.
    #[must_use]
    pub const fn c_u(&self) -> &RingPolynomial {
        &self.c_u
    }

    /// Borrows the canonical bit-packed byte components.
    #[must_use]
    pub const fn packed_components(&self) -> &PackedC12MpCapsule {
        &self.packed_components
    }

    /// Borrows the canonical bit-packed `c_a` byte slice.
    #[must_use]
    pub fn c_a_bytes(&self) -> &[u8] {
        &self.packed_components.c_a_bytes
    }

    /// Borrows the canonical bit-packed `c_u` byte slice.
    #[must_use]
    pub fn c_u_bytes(&self) -> &[u8] {
        &self.packed_components.c_u_bytes
    }
}
