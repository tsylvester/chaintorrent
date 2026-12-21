//! Validated [`super::Lnp22VeExactNormBounds`] and [`super::Lnp22VeParameterSet`] constructors, exact signed
//! bit-packing bounds, and fixed-width wire layout.

use protocol_products::credential_forms::AlgebraicCapabilityChoice;
use protocol_products::delivery_statements::{
    MAX_LNP22_REGIME_A_PROOF_BYTES, MAX_LNP22_REGIME_B_PROOF_BYTES, MIN_LNP22_REGIME_A_PROOF_BYTES,
    MIN_LNP22_REGIME_B_PROOF_BYTES, VerifierForm,
};

use crate::abdlop_commitment::{
    AbdlopBindingRegime, AbdlopModulusRingSource, AbdlopParameterSet, MAX_EVALUATION_RELATIONS,
};
use crate::mlwe_envelope_pop::{MAX_MLWE_NU_ENV, MIN_MLWE_NU_ENV, TERNARY_RADIX_BASE};
use crate::ntt_ring::{
    CyclotomicDegree, ModulusSplittingKind, PrimeRingDescriptor, RING_DEGREE_PRIMARY,
};

use super::interface::{
    BIMODAL_SIGN_NON_CONSTANT_EVALUATION_COUNT, Lnp22VeExactNormBounds,
    Lnp22VeExactNormBoundsConstructorParams, Lnp22VeExactNormClaimKind, Lnp22VeHintInvariantKind,
    Lnp22VeParameterSet, Lnp22VeParameterSetConstructorParams, Lnp22VeParameterSetTryNewReturn,
    Lnp22VeProverError, MAX_LNP22_VE_E_REST_LEN, MAX_LNP22_VE_MODULE_RANK,
    MAX_LNP22_VE_REJECTION_TRIALS, MIN_LNP22_VE_E_REST_LEN, MIN_LNP22_VE_MODULE_RANK,
};
use super::norm_bounds::{
    WireSectionAbsBounds, claim_bound_from_norm_bounds, compute_pack_abs_bounds,
    compute_pack_widths_and_wire_length,
};

/// Fixed byte length of the canonical `Lnp22VeProofTranscript` wire header (`32`).
pub(super) const PROOF_TRANSCRIPT_HEADER_BYTES: usize = 32;
/// Fixed overhead of `IAbdlopCommitmentCapability::encode_commitment_frame` over `CompositeCrt` (`62`).
pub(super) const COMMITMENT_FIELD_FRAME_OVERHEAD_BYTES: usize = 62;
/// Fixed `u64le` byte length of one `Primary256` `CompositeCrt` `AbdlopRingElement` (`2 * 256 * 8 = 4_096`).
pub(super) const CRT_ELEMENT_U64LE_BYTES: usize = 4_096;

impl Lnp22VeParameterSet {
    /// Validates `Primary256` `FiveModEight` ring structure, `VerifierForm` and regime alignment, rank/tail bounds,
    /// `p | q` `CompositeCrt` `ABDLOP` embedding, `E77` Theorem 5.3 wrap-free integer lifting across all active claims,
    /// trial-budget bounds, and fixed-width [`protocol_products::delivery_statements`] proof byte bounds.
    pub fn try_new(
        params: Lnp22VeParameterSetConstructorParams,
    ) -> Lnp22VeParameterSetTryNewReturn {
        if params.payload_ring.degree() != CyclotomicDegree::Primary256 {
            return Err(Lnp22VeProverError::PrimaryDegreeRequired {
                actual_degree: params.payload_ring.degree(),
            });
        }
        if params.payload_ring.splitting_kind() != ModulusSplittingKind::FiveModEight {
            return Err(Lnp22VeProverError::ModulusSplittingNotFiveModEight {
                modulus: params.payload_ring.modulus(),
                actual_kind: params.payload_ring.splitting_kind(),
            });
        }
        if !params.primary_verifier_form.uses_lattice_verifier()
            || params.primary_verifier_form.is_conjunctive_hybrid()
        {
            return Err(Lnp22VeProverError::UnsupportedVerifierForm {
                verifier_form: params.primary_verifier_form,
            });
        }
        if params.primary_verifier_form.capability_choice() != params.capability_choice {
            return Err(Lnp22VeProverError::CategoryVerifierMismatch {
                expected_capability: params.capability_choice,
                verifier_form: params.primary_verifier_form,
            });
        }
        let expected_regime = if params
            .primary_verifier_form
            .is_statistically_binding_regime_a()
        {
            AbdlopBindingRegime::StatisticallyBindingRegimeA
        } else {
            AbdlopBindingRegime::CompressingRegimeB
        };
        if params.abdlop.regime() != expected_regime {
            return Err(Lnp22VeProverError::BindingRegimeMismatch {
                expected_regime,
                actual_regime: params.abdlop.regime(),
            });
        }
        if !(MIN_LNP22_VE_MODULE_RANK..=MAX_LNP22_VE_MODULE_RANK).contains(&params.module_rank) {
            return Err(Lnp22VeProverError::ModuleRankOutOfBounds {
                min_rank: MIN_LNP22_VE_MODULE_RANK,
                max_rank: MAX_LNP22_VE_MODULE_RANK,
                actual_rank: params.module_rank,
            });
        }
        if !(MIN_LNP22_VE_E_REST_LEN..=MAX_LNP22_VE_E_REST_LEN).contains(&params.e_rest_len) {
            return Err(Lnp22VeProverError::CredentialTailDimensionOutOfBounds {
                min_len: MIN_LNP22_VE_E_REST_LEN,
                max_len: MAX_LNP22_VE_E_REST_LEN,
                actual_len: params.e_rest_len,
            });
        }
        if !(MIN_MLWE_NU_ENV..=MAX_MLWE_NU_ENV).contains(&params.nu_env) {
            return Err(Lnp22VeProverError::RecipientRankOutOfBounds {
                min_nu_env: MIN_MLWE_NU_ENV,
                max_nu_env: MAX_MLWE_NU_ENV,
                actual_nu_env: params.nu_env,
            });
        }

        // Re-validate norm_bounds against payload_ring.modulus():
        let _ = Lnp22VeExactNormBounds::try_new(Lnp22VeExactNormBoundsConstructorParams {
            modulus: params.payload_ring.modulus(),
            max_a_head_linf: params.norm_bounds.max_a_head_linf(),
            max_credential_linf: params.norm_bounds.max_credential_linf(),
            max_coset_r_linf: params.norm_bounds.max_coset_r_linf(),
            max_a_head_l2_squared: params.norm_bounds.max_a_head_l2_squared(),
            max_credential_l2_squared: params.norm_bounds.max_credential_l2_squared(),
            max_b1_l2_squared: params.norm_bounds.max_b1_l2_squared(),
            max_phi1_l2_squared: params.norm_bounds.max_phi1_l2_squared(),
            max_phi2_l2_squared: params.norm_bounds.max_phi2_l2_squared(),
            max_w_perp_l2_squared: params.norm_bounds.max_w_perp_l2_squared(),
            max_kem_coins_l2_squared: params.norm_bounds.max_kem_coins_l2_squared(),
            max_stream_noise_l2_squared: params.norm_bounds.max_stream_noise_l2_squared(),
        })?;

        let p = params.payload_ring.modulus();
        let nu_u32 = u32::try_from(params.nu_env)
            .map_err(|_| Lnp22VeProverError::AbdlopConfigurationInvalid)?;
        let nu_u64 = u64::try_from(params.nu_env)
            .map_err(|_| Lnp22VeProverError::AbdlopConfigurationInvalid)?;
        let d_u64 = u64::try_from(RING_DEGREE_PRIMARY)
            .map_err(|_| Lnp22VeProverError::AbdlopConfigurationInvalid)?;
        let max_kem_noise = nu_u64
            .checked_mul(8)
            .and_then(|v| v.checked_mul(d_u64))
            .and_then(|v| v.checked_add(2))
            .ok_or(Lnp22VeProverError::AbdlopConfigurationInvalid)?;
        let kem_message_scale = TERNARY_RADIX_BASE
            .checked_pow(nu_u32)
            .and_then(|span| p.checked_div(span))
            .ok_or(Lnp22VeProverError::AbdlopConfigurationInvalid)?;
        if max_kem_noise
            .checked_mul(2)
            .is_none_or(|two_noise| two_noise >= kem_message_scale)
        {
            return Err(Lnp22VeProverError::AbdlopConfigurationInvalid);
        }

        let crt_ok = match params.abdlop.modulus_ring().source() {
            AbdlopModulusRingSource::CompositeCrt(crt) => {
                crt.degree() == CyclotomicDegree::Primary256
                    && crt.primary_ring() == &params.payload_ring
            }
            AbdlopModulusRingSource::SinglePrime(_) => false,
        };
        if !crt_ok {
            return Err(Lnp22VeProverError::AbdlopConfigurationInvalid);
        }

        let claim_count = params.hint_invariant_kind.exact_norm_claim_count();
        let expected_m1 = params
            .module_rank
            .checked_add(params.e_rest_len.saturating_mul(2))
            .and_then(|v| v.checked_add(params.nu_env.saturating_mul(4)))
            .and_then(|v| v.checked_add(1))
            .and_then(|v| v.checked_add(claim_count));
        if Some(params.abdlop.ajtai_cols_m1()) != expected_m1 {
            return Err(Lnp22VeProverError::AbdlopConfigurationInvalid);
        }

        let proj_blocks = params
            .abdlop
            .projection_rows()
            .checked_div(RING_DEGREE_PRIMARY);
        let half_lambda = params.abdlop.garbage_boost_lambda().checked_div(2);
        let expected_ell = proj_blocks
            .and_then(|pb| half_lambda.and_then(|hl| pb.checked_add(hl)))
            .and_then(|v| v.checked_add(2));
        if Some(params.abdlop.bdlop_rows_ell()) != expected_ell {
            return Err(Lnp22VeProverError::AbdlopConfigurationInvalid);
        }

        let total_ro2_evals = params
            .abdlop
            .projection_rows()
            .checked_add(BIMODAL_SIGN_NON_CONSTANT_EVALUATION_COUNT)
            .and_then(|v| v.checked_add(1))
            .and_then(|v| v.checked_add(claim_count));
        if total_ro2_evals.is_none_or(|tot| tot > MAX_EVALUATION_RELATIONS) {
            return Err(Lnp22VeProverError::AbdlopConfigurationInvalid);
        }

        if params.abdlop.regime() == AbdlopBindingRegime::StatisticallyBindingRegimeA {
            let b_bar_ok = params
                .abdlop
                .stat_binding_b_bar()
                .is_some_and(|b_bar| b_bar >= params.norm_bounds.max_credential_linf());
            if !b_bar_ok {
                return Err(Lnp22VeProverError::AbdlopConfigurationInvalid);
            }
        }

        let q = params.abdlop.modulus_ring().modulus();
        let proj_l2_sq = params.abdlop.max_projection_l2_squared();
        for &claim_kind in params.hint_invariant_kind.claim_kinds() {
            let bound_sq = claim_bound_from_norm_bounds(&params.norm_bounds, claim_kind);
            let lhs = bound_sq
                .checked_mul(3)
                .and_then(|v| v.checked_add(proj_l2_sq));
            if lhs.is_none_or(|val| val >= q) {
                return Err(Lnp22VeProverError::WrapFreeModulusTooSmall {
                    claim_kind,
                    bound_squared: bound_sq,
                    projection_l2_bound_squared: proj_l2_sq,
                    modulus: q,
                });
            }
        }

        if !(1..=MAX_LNP22_VE_REJECTION_TRIALS).contains(&params.max_rejection_trials) {
            return Err(Lnp22VeProverError::RejectionBudgetOutOfBounds {
                min_trials: 1,
                max_trials: MAX_LNP22_VE_REJECTION_TRIALS,
                actual_trials: params.max_rejection_trials,
            });
        }

        let abs_bounds = compute_pack_abs_bounds(&params.abdlop, &params.norm_bounds)?;
        let layout = compute_pack_widths_and_wire_length(&params.abdlop, &params.norm_bounds)?;
        let binding_regime = params.abdlop.regime();
        let (min_wire, max_wire) = match binding_regime {
            AbdlopBindingRegime::CompressingRegimeB => (
                MIN_LNP22_REGIME_B_PROOF_BYTES,
                MAX_LNP22_REGIME_B_PROOF_BYTES,
            ),
            AbdlopBindingRegime::StatisticallyBindingRegimeA => (
                MIN_LNP22_REGIME_A_PROOF_BYTES,
                MAX_LNP22_REGIME_A_PROOF_BYTES,
            ),
        };
        if !(min_wire..=max_wire).contains(&layout.total_bytes) {
            return Err(Lnp22VeProverError::ProofWireWidthOutsideProductBounds {
                binding_regime,
                min_bytes: min_wire,
                max_bytes: max_wire,
                actual_bytes: layout.total_bytes,
            });
        }

        Ok(Self {
            capability_choice: params.capability_choice,
            primary_verifier_form: params.primary_verifier_form,
            binding_regime,
            hint_invariant_kind: params.hint_invariant_kind,
            payload_ring: params.payload_ring,
            abdlop: params.abdlop,
            module_rank: params.module_rank,
            e_rest_len: params.e_rest_len,
            nu_env: params.nu_env,
            kem_message_scale,
            max_kem_noise,
            norm_bounds: params.norm_bounds,
            max_rejection_trials: params.max_rejection_trials,
            z1_coeff_bound: abs_bounds.z1_abs,
            z2_coeff_bound: abs_bounds.z2_abs,
            projection_coeff_bound: abs_bounds.proj_abs,
            hint_coeff_bound: abs_bounds.hint_abs,
            z1_signed_pack_bits: layout.z1_bits,
            z2_signed_pack_bits: layout.z2_bits,
            projection_signed_pack_bits: layout.proj_bits,
            hint_signed_pack_bits: layout.hint_bits,
            challenge_signed_pack_bits: layout.chal_bits,
            encoded_proof_byte_length: layout.total_bytes,
        })
    }

    /// Returns the pure-PQ NIST category [`AlgebraicCapabilityChoice`].
    #[must_use]
    pub const fn capability_choice(&self) -> AlgebraicCapabilityChoice {
        self.capability_choice
    }

    /// Returns the primary pure-PQ `Lnp22Ve` [`VerifierForm`].
    #[must_use]
    pub const fn primary_verifier_form(&self) -> VerifierForm {
        self.primary_verifier_form
    }

    /// Returns the commitment [`AbdlopBindingRegime`].
    #[must_use]
    pub const fn binding_regime(&self) -> AbdlopBindingRegime {
        self.abdlop.regime()
    }

    /// Returns the `∞`-hop hint-invariant family [`Lnp22VeHintInvariantKind`].
    #[must_use]
    pub const fn hint_invariant_kind(&self) -> Lnp22VeHintInvariantKind {
        self.hint_invariant_kind
    }

    /// Borrows the validated `Primary256` `FiveModEight` payload [`PrimeRingDescriptor`] `R_p`.
    #[must_use]
    pub const fn payload_ring(&self) -> &PrimeRingDescriptor {
        &self.payload_ring
    }

    /// Borrows the validated `CompositeCrt` [`AbdlopParameterSet`] (`q = p * q_2`).
    #[must_use]
    pub const fn abdlop(&self) -> &AbdlopParameterSet {
        &self.abdlop
    }

    /// Returns the `C12-MP` module rank `ν`.
    #[must_use]
    pub const fn module_rank(&self) -> usize {
        self.module_rank
    }

    /// Returns the `I_ν`-omitted credential tail polynomial count `e_rest_len`.
    #[must_use]
    pub const fn e_rest_len(&self) -> usize {
        self.e_rest_len
    }

    /// Returns the recipient `Module-LWE` rank `ν_{env}`.
    #[must_use]
    pub const fn nu_env(&self) -> usize {
        self.nu_env
    }

    /// Returns the zero-error base-`3` KEM message scale `p / 3^{ν_{env}}`.
    #[must_use]
    pub const fn kem_message_scale(&self) -> u64 {
        self.kem_message_scale
    }

    /// Returns the inclusive worst-case KEM decryption noise bound `8 * ν_{env} * 256 + 2`.
    #[must_use]
    pub const fn max_kem_noise(&self) -> u64 {
        self.max_kem_noise
    }

    /// Borrows the exact (`c_bar = 1, α_slack = 1`) [`Lnp22VeExactNormBounds`].
    #[must_use]
    pub const fn norm_bounds(&self) -> &Lnp22VeExactNormBounds {
        &self.norm_bounds
    }

    /// Returns the deterministic rejection-sampling trial budget (`1..=256`).
    #[must_use]
    pub const fn max_rejection_trials(&self) -> usize {
        self.max_rejection_trials
    }

    /// Returns the signed bit-packing width for each polynomial of `z_1`.
    #[must_use]
    pub const fn z1_signed_pack_bits(&self) -> u32 {
        self.z1_signed_pack_bits
    }

    /// Returns the signed bit-packing width for each polynomial of `z_2` (or `z_{2, 1}`).
    #[must_use]
    pub const fn z2_signed_pack_bits(&self) -> u32 {
        self.z2_signed_pack_bits
    }

    /// Returns the signed bit-packing width for each polynomial of `z^{(e)}`.
    #[must_use]
    pub const fn projection_signed_pack_bits(&self) -> u32 {
        self.projection_signed_pack_bits
    }

    /// Returns the signed bit-packing width for each polynomial of `compression_hints` (`0` when `gamma_cut == 0`).
    #[must_use]
    pub const fn hint_signed_pack_bits(&self) -> u32 {
        self.hint_signed_pack_bits
    }

    /// Returns the signed bit-packing width for symmetric challenge `c`.
    #[must_use]
    pub const fn challenge_signed_pack_bits(&self) -> u32 {
        self.challenge_signed_pack_bits
    }

    /// Returns the secret-independent fixed byte length of `commitment_and_opening_bytes`.
    #[must_use]
    pub const fn encoded_proof_byte_length(&self) -> usize {
        self.encoded_proof_byte_length
    }

    /// Returns `true` iff `verifier_form` is admitted for this parameter set (`primary_verifier_form`, plus
    /// `AlternativeDConjunctiveRegime{B,A}` on Category 5 parameter sets of matching binding regime).
    #[must_use]
    pub fn admits_verifier_form(&self, verifier_form: VerifierForm) -> bool {
        if verifier_form == self.primary_verifier_form {
            return true;
        }
        match (self.capability_choice, self.binding_regime()) {
            (AlgebraicCapabilityChoice::ModuleLweCat5, AbdlopBindingRegime::CompressingRegimeB) => {
                verifier_form == VerifierForm::AlternativeDConjunctiveRegimeB
            }
            (
                AlgebraicCapabilityChoice::ModuleLweCat5,
                AbdlopBindingRegime::StatisticallyBindingRegimeA,
            ) => verifier_form == VerifierForm::AlternativeDConjunctiveRegimeA,
            (
                AlgebraicCapabilityChoice::ModuleLweCat3
                | AlgebraicCapabilityChoice::Bls12_381
                | AlgebraicCapabilityChoice::Bn254
                | AlgebraicCapabilityChoice::DualModuleLweBls12_381,
                AbdlopBindingRegime::CompressingRegimeB
                | AbdlopBindingRegime::StatisticallyBindingRegimeA,
            ) => false,
        }
    }

    /// Returns `Some(bound_squared)` iff `claim_kind` is active under [`Self::hint_invariant_kind`].
    #[must_use]
    pub fn claim_bound_l2_squared(&self, claim_kind: Lnp22VeExactNormClaimKind) -> Option<u128> {
        if self.hint_invariant_kind.claim_kinds().contains(&claim_kind) {
            Some(claim_bound_from_norm_bounds(&self.norm_bounds, claim_kind))
        } else {
            None
        }
    }

    /// Returns the exact signed-packing `max_abs_bound` for `z_1`, `z_2`, `z^{(e)}`, and `compression_hints`.
    pub(super) fn wire_section_abs_bounds(
        &self,
    ) -> Result<WireSectionAbsBounds, Lnp22VeProverError> {
        compute_pack_abs_bounds(&self.abdlop, &self.norm_bounds)
    }
}
