//! Validated constructor and getters for [`super::C12MpParameterDescriptor`].

use protocol_products::credential_forms::{
    CredentialForm, IdentityScope, MAX_C12_MP_COSET_PERTURBATION_R_BYTES,
    MAX_C12_MP_CREDENTIAL_E_REST_BYTES, MAX_C12_MP_MATRIX_A_BYTES, MAX_C12_MP_SYNDROME_U_BYTES,
    MAX_C12_MP_TRAPDOOR_T0_BYTES, MIN_C12_MP_COSET_PERTURBATION_R_BYTES,
    MIN_C12_MP_CREDENTIAL_E_REST_BYTES, MIN_C12_MP_MATRIX_A_BYTES, MIN_C12_MP_SYNDROME_U_BYTES,
    MIN_C12_MP_TRAPDOOR_T0_BYTES,
};

use crate::discrete_gaussian::GaussianWidth;
use crate::mp12_trapdoor::{
    MAX_BEZOUT_SPECTRAL_TRIALS, MAX_TRAPDOOR_COEFF_ABS_BOUND, Mp12GadgetDescriptor,
    Mp12HintColumnKind, Mp12TrapdoorDistribution, Mp12TrapdoorError,
    PERTURBATION_ROUNDING_STD_DENOMINATOR, PERTURBATION_ROUNDING_STD_NUMERATOR, SpectralRatioBound,
};
use crate::ntt_ring::{CyclotomicDegree, RING_DEGREE_PRIMARY};

use super::interface::{
    C12MpCapsuleCompression, C12MpCapsuleCompressionConstructorParams,
    C12MpCapsuleNoiseDistribution, C12MpComponentKind, C12MpInvariantBounds, C12MpKemError,
    C12MpParameterDescriptor, C12MpParameterDescriptorConstructorParams,
    C12MpParameterDescriptorTryNewReturn, C12MpSecurityCategory, InternalUnitReturn,
    MAX_C12_MP_RANK, MIN_C12_MP_RANK, MIN_COSET_PERTURBATION_PACK_BOUND,
    MIN_CREDENTIAL_SECRET_PACK_BOUND,
};

pub(super) const PACKED_MATRIX_A_HEADER_BYTES: usize = 74;
pub(super) const PACKED_TRAPDOOR_HEADER_BYTES: usize = 89;
pub(super) const BYTES_PER_BIT_D256: usize = 32;

pub(super) const fn required_signed_bit_width_d256(coefficient_bound: u64) -> u32 {
    let two_bound = coefficient_bound.saturating_mul(2);
    let bits = u64::BITS.saturating_sub(two_bound.leading_zeros());
    if bits == 0 { 1 } else { bits }
}

pub(super) fn exact_secret_packed_bytes_d256(
    polynomial_count: usize,
    coefficient_bound: u64,
) -> Option<usize> {
    let bits = usize::try_from(required_signed_bit_width_d256(coefficient_bound)).ok()?;
    let per_poly = BYTES_PER_BIT_D256.checked_mul(bits)?;
    polynomial_count.checked_mul(per_poly)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct WideU256 {
    hi: u128,
    lo: u128,
}

impl WideU256 {
    const fn from_mul_u128(lhs: u128, rhs: u128) -> Self {
        let mask_lo: u128 = 0xFFFF_FFFF_FFFF_FFFF;
        let lhs_lo = lhs & mask_lo;
        let lhs_hi = lhs.wrapping_shr(64);
        let rhs_lo = rhs & mask_lo;
        let rhs_hi = rhs.wrapping_shr(64);

        let p0 = lhs_lo.wrapping_mul(rhs_lo);
        let p1 = lhs_lo.wrapping_mul(rhs_hi);
        let p2 = lhs_hi.wrapping_mul(rhs_lo);
        let p3 = lhs_hi.wrapping_mul(rhs_hi);

        let mid1 = (p0.wrapping_shr(64))
            .wrapping_add(p1 & mask_lo)
            .wrapping_add(p2 & mask_lo);
        let hi = p3
            .wrapping_add(p1.wrapping_shr(64))
            .wrapping_add(p2.wrapping_shr(64))
            .wrapping_add(mid1.wrapping_shr(64));
        let lo = (p0 & mask_lo) | mid1.wrapping_shl(64);
        Self { hi, lo }
    }

    const fn add_u128(self, addend: u128) -> Self {
        let (lo, carry) = self.lo.overflowing_add(addend);
        let hi = self.hi.wrapping_add(if carry { 1 } else { 0 });
        Self { hi, lo }
    }
}

fn check_gadget_and_target_widths(
    gadget_base: u64,
    gadget_width: GaussianWidth,
    target_width: GaussianWidth,
) -> InternalUnitReturn {
    let b = u128::from(gadget_base);
    let ng = u128::from(gadget_width.numerator());
    let dg = u128::from(gadget_width.denominator());
    let ng_sq = ng.wrapping_mul(ng);
    let dg_sq = dg.wrapping_mul(dg);
    let b_sq_plus_one = b.wrapping_mul(b).wrapping_add(1);
    let lhs_g = WideU256 { hi: 0, lo: ng_sq };
    let rhs_g = WideU256::from_mul_u128(b_sq_plus_one, dg_sq);
    if lhs_g < rhs_g {
        return Err(C12MpKemError::Mp12Trapdoor(
            Mp12TrapdoorError::GadgetWidthBelowSmoothingBound {
                gadget_base,
                width_numerator: gadget_width.numerator(),
                width_denominator: gadget_width.denominator(),
            },
        ));
    }

    let ns = u128::from(target_width.numerator());
    let ds = u128::from(target_width.denominator());
    let rn = u128::from(PERTURBATION_ROUNDING_STD_NUMERATOR);
    let rd = u128::from(PERTURBATION_ROUNDING_STD_DENOMINATOR);
    let ns_sq = ns.wrapping_mul(ns);
    let ds_sq = ds.wrapping_mul(ds);
    let rn_sq = rn.wrapping_mul(rn);
    let rd_sq = rd.wrapping_mul(rd);
    let dg_rd_sq = dg_sq.wrapping_mul(rd_sq);
    let ds_rd_sq = ds_sq.wrapping_mul(rd_sq);
    let r_term = rn_sq.wrapping_mul(ds_sq).wrapping_mul(dg_sq);
    let lhs_s = WideU256::from_mul_u128(ns_sq, dg_rd_sq);
    let rhs_s = WideU256::from_mul_u128(ng_sq, ds_rd_sq).add_u128(r_term);
    if lhs_s <= rhs_s {
        return Err(C12MpKemError::Mp12Trapdoor(
            Mp12TrapdoorError::TargetWidthBelowSmoothingBound {
                target_numerator: target_width.numerator(),
                target_denominator: target_width.denominator(),
                gadget_numerator: gadget_width.numerator(),
                gadget_denominator: gadget_width.denominator(),
                slot_index: None,
                pivot_row: None,
            },
        ));
    }
    Ok(())
}

impl C12MpParameterDescriptor {
    /// Validates `Primary256` degree, `module_rank ∈ 3..=63`, lattice-backed `CredentialForm` category alignment,
    /// trapdoor/smoothing/reissue width relations, hint parameters, `mod^± p` `a_head` injectivity ceiling, and exact
    /// packed component byte bounds.
    pub fn try_new(
        params: C12MpParameterDescriptorConstructorParams,
    ) -> C12MpParameterDescriptorTryNewReturn {
        let actual_degree = params.gadget_descriptor.degree();
        if actual_degree != CyclotomicDegree::Primary256 {
            return Err(C12MpKemError::Primary256DegreeRequired { actual_degree });
        }
        let actual_rank = params.gadget_descriptor.module_rank();
        if !(MIN_C12_MP_RANK..=MAX_C12_MP_RANK).contains(&actual_rank) {
            return Err(C12MpKemError::RankOutOfBounds {
                min_rank: MIN_C12_MP_RANK,
                max_rank: MAX_C12_MP_RANK,
                actual_rank,
            });
        }
        if !params
            .credential_form
            .capability_choice()
            .uses_lattice_algebra()
        {
            return Err(C12MpKemError::NonLatticeCredentialForm {
                credential_form: params.credential_form,
            });
        }
        if !params
            .security_category
            .admits_credential_form(params.credential_form)
        {
            return Err(C12MpKemError::CategoryCredentialFormMismatch {
                security_category: params.security_category,
                credential_form: params.credential_form,
            });
        }

        let trap_bound = params.trapdoor_distribution.coefficient_tail_bound();
        if trap_bound > MAX_TRAPDOOR_COEFF_ABS_BOUND {
            return Err(C12MpKemError::Mp12Trapdoor(
                Mp12TrapdoorError::TrapdoorDistributionBoundExceedsMaximum {
                    max_abs_bound: MAX_TRAPDOOR_COEFF_ABS_BOUND,
                    actual_abs_bound: trap_bound,
                },
            ));
        }
        let rz_bound = params.rz_distribution.coefficient_tail_bound();
        if rz_bound > MAX_TRAPDOOR_COEFF_ABS_BOUND {
            return Err(C12MpKemError::Mp12Trapdoor(
                Mp12TrapdoorError::TrapdoorDistributionBoundExceedsMaximum {
                    max_abs_bound: MAX_TRAPDOOR_COEFF_ABS_BOUND,
                    actual_abs_bound: rz_bound,
                },
            ));
        }

        check_gadget_and_target_widths(
            params.gadget_descriptor.gadget_base(),
            params.gadget_width,
            params.issuance_target_width,
        )?;

        match params.hint_kind {
            Mp12HintColumnKind::ErasedRzLinearHint => {
                let lhs = u128::from(params.reissue_width.numerator())
                    .saturating_mul(2)
                    .saturating_mul(u128::from(params.sale_width.denominator()));
                let rhs = u128::from(params.sale_width.numerator())
                    .saturating_mul(u128::from(params.reissue_width.denominator()));
                if lhs != rhs {
                    return Err(C12MpKemError::ReissueWidthMismatch {
                        sale_numerator: params.sale_width.numerator(),
                        sale_denominator: params.sale_width.denominator(),
                        reissue_numerator: params.reissue_width.numerator(),
                        reissue_denominator: params.reissue_width.denominator(),
                    });
                }
            }
            Mp12HintColumnKind::PlantedBezoutHint => {
                if params.bezout_d_tilde_weight == 0
                    || params.bezout_d_tilde_weight > RING_DEGREE_PRIMARY
                {
                    return Err(C12MpKemError::Mp12Trapdoor(
                        Mp12TrapdoorError::BezoutWeightOutOfBounds {
                            min_weight: 1,
                            max_weight: RING_DEGREE_PRIMARY,
                            actual_weight: params.bezout_d_tilde_weight,
                        },
                    ));
                }
                if params.bezout_fg_weight == 0 || params.bezout_fg_weight > RING_DEGREE_PRIMARY {
                    return Err(C12MpKemError::Mp12Trapdoor(
                        Mp12TrapdoorError::BezoutWeightOutOfBounds {
                            min_weight: 1,
                            max_weight: RING_DEGREE_PRIMARY,
                            actual_weight: params.bezout_fg_weight,
                        },
                    ));
                }
                if params.bezout_max_trials == 0
                    || params.bezout_max_trials > MAX_BEZOUT_SPECTRAL_TRIALS
                {
                    return Err(C12MpKemError::Mp12Trapdoor(
                        Mp12TrapdoorError::BezoutTrialBudgetOutOfBounds {
                            min_trials: 1,
                            max_trials: MAX_BEZOUT_SPECTRAL_TRIALS,
                            actual_trials: params.bezout_max_trials,
                        },
                    ));
                }
            }
        }

        let ring = params.gadget_descriptor.ring();
        let half_modulus = ring.modulus().saturating_sub(1).wrapping_shr(1);
        if params.invariant_bounds.max_a_head_linf() > half_modulus {
            return Err(C12MpKemError::InvariantThresholdInvalid);
        }

        let capsule_compression =
            C12MpCapsuleCompression::try_new(C12MpCapsuleCompressionConstructorParams {
                modulus_bits: ring.modulus_bits(),
                base_columns: params.gadget_descriptor.base_columns(),
                c0_base_bits: params.capsule_compression.c0_base_bits(),
                c0_hint_bits: params.capsule_compression.c0_hint_bits(),
                cu_bits: params.capsule_compression.cu_bits(),
            })?;

        let mod_bits_usize = usize::try_from(ring.modulus_bits()).unwrap_or(0);
        let per_ring_poly_bytes = BYTES_PER_BIT_D256.saturating_mul(mod_bits_usize);
        let matrix_polys = actual_rank
            .saturating_mul(params.gadget_descriptor.gadget_columns())
            .saturating_add(actual_rank.saturating_mul(2));
        let packed_matrix_a_byte_length = PACKED_MATRIX_A_HEADER_BYTES
            .saturating_add(matrix_polys.saturating_mul(per_ring_poly_bytes));
        if !(MIN_C12_MP_MATRIX_A_BYTES..=MAX_C12_MP_MATRIX_A_BYTES)
            .contains(&packed_matrix_a_byte_length)
        {
            return Err(C12MpKemError::ComponentByteLengthOutOfBounds {
                component: C12MpComponentKind::MatrixA,
                min_bytes: MIN_C12_MP_MATRIX_A_BYTES,
                max_bytes: MAX_C12_MP_MATRIX_A_BYTES,
                actual_bytes: packed_matrix_a_byte_length,
            });
        }

        let packed_syndrome_u_byte_length = actual_rank.saturating_mul(ring.u64le_byte_length());
        if !(MIN_C12_MP_SYNDROME_U_BYTES..=MAX_C12_MP_SYNDROME_U_BYTES)
            .contains(&packed_syndrome_u_byte_length)
        {
            return Err(C12MpKemError::ComponentByteLengthOutOfBounds {
                component: C12MpComponentKind::TargetSyndromeU,
                min_bytes: MIN_C12_MP_SYNDROME_U_BYTES,
                max_bytes: MAX_C12_MP_SYNDROME_U_BYTES,
                actual_bytes: packed_syndrome_u_byte_length,
            });
        }

        let credential_secret_pack_bound = params
            .invariant_bounds
            .max_credential_linf()
            .max(MIN_CREDENTIAL_SECRET_PACK_BOUND);
        let e_rest_count = params
            .gadget_descriptor
            .extended_columns()
            .saturating_sub(actual_rank);
        let packed_credential_e_rest_byte_length =
            exact_secret_packed_bytes_d256(e_rest_count, credential_secret_pack_bound)
                .unwrap_or(usize::MAX);
        if !(MIN_C12_MP_CREDENTIAL_E_REST_BYTES..=MAX_C12_MP_CREDENTIAL_E_REST_BYTES)
            .contains(&packed_credential_e_rest_byte_length)
        {
            return Err(C12MpKemError::ComponentByteLengthOutOfBounds {
                component: C12MpComponentKind::CredentialERest,
                min_bytes: MIN_C12_MP_CREDENTIAL_E_REST_BYTES,
                max_bytes: MAX_C12_MP_CREDENTIAL_E_REST_BYTES,
                actual_bytes: packed_credential_e_rest_byte_length,
            });
        }

        let coset_perturbation_pack_bound = params
            .invariant_bounds
            .max_coset_r_linf()
            .max(MIN_COSET_PERTURBATION_PACK_BOUND);
        let packed_coset_r_byte_length =
            exact_secret_packed_bytes_d256(1, coset_perturbation_pack_bound).unwrap_or(usize::MAX);
        if !(MIN_C12_MP_COSET_PERTURBATION_R_BYTES..=MAX_C12_MP_COSET_PERTURBATION_R_BYTES)
            .contains(&packed_coset_r_byte_length)
        {
            return Err(C12MpKemError::ComponentByteLengthOutOfBounds {
                component: C12MpComponentKind::CosetPerturbationR,
                min_bytes: MIN_C12_MP_COSET_PERTURBATION_R_BYTES,
                max_bytes: MAX_C12_MP_COSET_PERTURBATION_R_BYTES,
                actual_bytes: packed_coset_r_byte_length,
            });
        }

        let t0_row_bytes =
            exact_secret_packed_bytes_d256(params.gadget_descriptor.gadget_columns(), trap_bound)
                .unwrap_or(usize::MAX);
        let packed_trapdoor_t0_byte_length = PACKED_TRAPDOOR_HEADER_BYTES.saturating_add(
            params
                .gadget_descriptor
                .semi_random_columns()
                .saturating_mul(t0_row_bytes),
        );
        if !(MIN_C12_MP_TRAPDOOR_T0_BYTES..=MAX_C12_MP_TRAPDOOR_T0_BYTES)
            .contains(&packed_trapdoor_t0_byte_length)
        {
            return Err(C12MpKemError::ComponentByteLengthOutOfBounds {
                component: C12MpComponentKind::IssuanceTrapdoorT0,
                min_bytes: MIN_C12_MP_TRAPDOOR_T0_BYTES,
                max_bytes: MAX_C12_MP_TRAPDOOR_T0_BYTES,
                actual_bytes: packed_trapdoor_t0_byte_length,
            });
        }

        Ok(Self {
            security_category: params.security_category,
            credential_form: params.credential_form,
            gadget_descriptor: params.gadget_descriptor,
            trapdoor_distribution: params.trapdoor_distribution,
            hint_kind: params.hint_kind,
            rz_distribution: params.rz_distribution,
            bezout_d_tilde_weight: params.bezout_d_tilde_weight,
            bezout_fg_weight: params.bezout_fg_weight,
            bezout_spectral_ratio_bound: params.bezout_spectral_ratio_bound,
            bezout_max_trials: params.bezout_max_trials,
            gadget_width: params.gadget_width,
            issuance_target_width: params.issuance_target_width,
            sale_width: params.sale_width,
            reissue_width: params.reissue_width,
            capsule_noise: params.capsule_noise,
            capsule_compression,
            invariant_bounds: params.invariant_bounds,
            credential_secret_pack_bound,
            coset_perturbation_pack_bound,
            packed_matrix_a_byte_length,
            packed_syndrome_u_byte_length,
            packed_credential_e_rest_byte_length,
            packed_coset_r_byte_length,
            packed_trapdoor_t0_byte_length,
        })
    }

    /// Returns the NIST post-quantum [`C12MpSecurityCategory`].
    #[must_use]
    pub const fn security_category(&self) -> C12MpSecurityCategory {
        self.security_category
    }

    /// Returns the admitted lattice-bearing [`CredentialForm`].
    #[must_use]
    pub const fn credential_form(&self) -> CredentialForm {
        self.credential_form
    }

    /// Projects the [`IdentityScope`] bound to `self.credential_form()`.
    #[must_use]
    pub const fn identity_scope(&self) -> IdentityScope {
        self.credential_form.identity_scope()
    }

    /// Borrows the validated `[MP12]` [`Mp12GadgetDescriptor`].
    #[must_use]
    pub const fn gadget_descriptor(&self) -> &Mp12GadgetDescriptor {
        &self.gadget_descriptor
    }

    /// Returns the secret trapdoor `R_0` distribution.
    #[must_use]
    pub const fn trapdoor_distribution(&self) -> Mp12TrapdoorDistribution {
        self.trapdoor_distribution
    }

    /// Returns the homogeneous 2-column [`Mp12HintColumnKind`].
    #[must_use]
    pub const fn hint_kind(&self) -> Mp12HintColumnKind {
        self.hint_kind
    }

    /// Returns the transient `R_Z` distribution (erased at setup under `ErasedRzLinearHint`).
    #[must_use]
    pub const fn rz_distribution(&self) -> Mp12TrapdoorDistribution {
        self.rz_distribution
    }

    /// Returns the fixed-weight ternary Hamming weight for `d̃`.
    #[must_use]
    pub const fn bezout_d_tilde_weight(&self) -> usize {
        self.bezout_d_tilde_weight
    }

    /// Returns the fixed-weight ternary Hamming weight for `(f, g)`.
    #[must_use]
    pub const fn bezout_fg_weight(&self) -> usize {
        self.bezout_fg_weight
    }

    /// Returns the optional Planted-Bézout spectral ratio ceiling.
    #[must_use]
    pub const fn bezout_spectral_ratio_bound(&self) -> Option<SpectralRatioBound> {
        self.bezout_spectral_ratio_bound
    }

    /// Returns the deterministic Planted-Bézout trial budget.
    #[must_use]
    pub const fn bezout_max_trials(&self) -> u32 {
        self.bezout_max_trials
    }

    /// Returns the gadget preimage Gaussian width `σ_G`.
    #[must_use]
    pub const fn gadget_width(&self) -> GaussianWidth {
        self.gadget_width
    }

    /// Returns the spherical issuance target Gaussian width `s_0`.
    #[must_use]
    pub const fn issuance_target_width(&self) -> GaussianWidth {
        self.issuance_target_width
    }

    /// Returns the sale blindness Gaussian width `σ_sale`.
    #[must_use]
    pub const fn sale_width(&self) -> GaussianWidth {
        self.sale_width
    }

    /// Returns the 1D coset `reissue` Gaussian width.
    #[must_use]
    pub const fn reissue_width(&self) -> GaussianWidth {
        self.reissue_width
    }

    /// Returns the `G_FO` capsule secret and noise distribution.
    #[must_use]
    pub const fn capsule_noise(&self) -> C12MpCapsuleNoiseDistribution {
        self.capsule_noise
    }

    /// Borrows the validated [`C12MpCapsuleCompression`] descriptor.
    #[must_use]
    pub const fn capsule_compression(&self) -> &C12MpCapsuleCompression {
        &self.capsule_compression
    }

    /// Borrows the validated [`C12MpInvariantBounds`] descriptor.
    #[must_use]
    pub const fn invariant_bounds(&self) -> &C12MpInvariantBounds {
        &self.invariant_bounds
    }

    /// Returns the precomputed `SecretWrapper` packing magnitude bound for `e_rest`.
    #[must_use]
    pub const fn credential_secret_pack_bound(&self) -> u64 {
        self.credential_secret_pack_bound
    }

    /// Returns the precomputed `SecretWrapper` packing magnitude bound for `coset_perturbation_r`.
    #[must_use]
    pub const fn coset_perturbation_pack_bound(&self) -> u64 {
        self.coset_perturbation_pack_bound
    }

    /// Returns the precomputed exact packed `matrix_a_bytes` byte length.
    #[must_use]
    pub const fn packed_matrix_a_byte_length(&self) -> usize {
        self.packed_matrix_a_byte_length
    }

    /// Returns the precomputed exact packed `target_syndrome_u_bytes` byte length.
    #[must_use]
    pub const fn packed_syndrome_u_byte_length(&self) -> usize {
        self.packed_syndrome_u_byte_length
    }

    /// Returns the precomputed exact packed `e_rest` byte length.
    #[must_use]
    pub const fn packed_credential_e_rest_byte_length(&self) -> usize {
        self.packed_credential_e_rest_byte_length
    }

    /// Returns the precomputed exact packed `coset_perturbation_r` byte length.
    #[must_use]
    pub const fn packed_coset_r_byte_length(&self) -> usize {
        self.packed_coset_r_byte_length
    }

    /// Returns the precomputed exact packed `T_0` byte length.
    #[must_use]
    pub const fn packed_trapdoor_t0_byte_length(&self) -> usize {
        self.packed_trapdoor_t0_byte_length
    }
}
