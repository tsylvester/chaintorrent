//! Validated [`super::Lnp22VeProofTranscript`] and stateless [`super::Lnp22VeProverEngine`] constructors,
//! getters, manual `PartialEq`/`Eq`, and `Lnp22VeProofView` projection.

use protocol_products::delivery_statements::{DeliveryPurpose, Lnp22VeProofView, VerifierForm};

use crate::abdlop_commitment::{
    AbdlopBindingRegime, AbdlopCommitment, AbdlopModulusRing, AbdlopOpeningResponse,
    AbdlopRingElement, AbdlopSymmetricChallenge, E84_QROM_STAGE_COUNT, FiatShamirStage,
    QromChainingDigest,
};
use crate::ntt_ring::{
    ILatticeRingCapability, RING_DEGREE_PRIMARY, SignedPolynomial, UnpackU64LeCoeffsParams,
    UnpackU64LeCoeffsPayload,
};

use super::containers::{
    check_signed_poly_slice, is_all_zero_bytes, ring_element_slices_eq, ring_elements_eq,
};
use super::crt_algebra::{extract_crt_ring, make_crt_element};
use super::interface::{
    Lnp22VeParameterSet, Lnp22VeProverError, Lnp22VeWireSection, PROOF_TRANSCRIPT_HEADER_MAGIC,
};
use super::interface_containers::{
    Lnp22VeProofTranscript, Lnp22VeProofTranscriptConstructorParams,
    Lnp22VeProofTranscriptTryNewReturn, Lnp22VeProverEngine, Lnp22VeProverEngineConstructorParams,
};
use super::parameter_set::CRT_ELEMENT_U64LE_BYTES;

/// Validates the `4` ordered `E84` `cSHAKE256-512` round challenge digests for stage order, non-zero bytes, and uniqueness.
pub(super) fn validate_round_challenge_digests(
    digests: &[QromChainingDigest; E84_QROM_STAGE_COUNT],
) -> Result<(), Lnp22VeProverError> {
    for (idx, expected_stage) in FiatShamirStage::ALL.iter().copied().enumerate() {
        let Some(entry) = digests.get(idx) else {
            return Err(Lnp22VeProverError::RoundChallengeDigestZero { round_index: idx });
        };
        if entry.stage != expected_stage || is_all_zero_bytes(&entry.bytes) {
            return Err(Lnp22VeProverError::RoundChallengeDigestZero { round_index: idx });
        }
    }
    for first_index in 0..E84_QROM_STAGE_COUNT {
        let start_second = first_index.saturating_add(1);
        for second_index in start_second..E84_QROM_STAGE_COUNT {
            if let (Some(a), Some(b)) = (digests.get(first_index), digests.get(second_index))
                && a.bytes == b.bytes
            {
                return Err(Lnp22VeProverError::DuplicateRoundChallengeDigest {
                    first_index,
                    second_index,
                });
            }
        }
    }
    Ok(())
}

impl Lnp22VeProofTranscript {
    /// Validates `VerifierForm`, `CD-08` `Grant` gating, `4`-stage `E84` digest invariants, commitment/response arities,
    /// regime-specific `w_1` / `compression_hints` presence, and fixed-width `commitment_and_opening_bytes`.
    pub fn try_new(
        params: Lnp22VeProofTranscriptConstructorParams,
    ) -> Lnp22VeProofTranscriptTryNewReturn {
        if !params
            .parameter_set
            .admits_verifier_form(params.verifier_form)
        {
            return Err(Lnp22VeProverError::UnsupportedVerifierForm {
                verifier_form: params.verifier_form,
            });
        }
        if params.purpose == DeliveryPurpose::Grant && params.verifier_form.is_conjunctive_hybrid()
        {
            return Err(
                Lnp22VeProverError::HolderAssistedGrantRefusedForEntitlement {
                    purpose: params.purpose,
                },
            );
        }
        validate_round_challenge_digests(&params.round_challenge_digests)?;

        let ab = params.parameter_set.abdlop();
        let mod_ring = ab.modulus_ring();
        let n = ab.ajtai_rows_n();
        let ell = ab.bdlop_rows_ell();
        let m1 = ab.ajtai_cols_m1();
        let m2 = ab.randomness_cols_m2();
        let proj_len = ab
            .projection_rows()
            .checked_div(RING_DEGREE_PRIMARY)
            .ok_or(Lnp22VeProverError::AbdlopConfigurationInvalid)?;
        let half_lambda = ab
            .garbage_boost_lambda()
            .checked_div(2)
            .ok_or(Lnp22VeProverError::AbdlopConfigurationInvalid)?;

        if params.commitment.t_a_high.len() != n {
            return Err(Lnp22VeProverError::VectorLengthMismatch {
                expected_length: n,
                actual_length: params.commitment.t_a_high.len(),
            });
        }
        if params.commitment.t_b.len() != ell {
            return Err(Lnp22VeProverError::VectorLengthMismatch {
                expected_length: ell,
                actual_length: params.commitment.t_b.len(),
            });
        }
        for el in params
            .commitment
            .t_a_high
            .iter()
            .chain(params.commitment.t_b.iter())
        {
            if el.modulus_ring() != mod_ring {
                return Err(Lnp22VeProverError::ParameterSetMismatch);
            }
        }
        check_signed_poly_slice(&params.projected_response, proj_len)?;
        if params.trace_garbage_evaluations.len() != half_lambda {
            return Err(Lnp22VeProverError::VectorLengthMismatch {
                expected_length: half_lambda,
                actual_length: params.trace_garbage_evaluations.len(),
            });
        }
        for el in params
            .trace_garbage_evaluations
            .iter()
            .chain(std::iter::once(&params.quadratic_mask_difference))
        {
            if el.modulus_ring() != mod_ring {
                return Err(Lnp22VeProverError::ParameterSetMismatch);
            }
        }
        match (ab.regime(), &params.w_high_in_regime_b) {
            (AbdlopBindingRegime::CompressingRegimeB, Some(w1)) => {
                if w1.len() != n {
                    return Err(Lnp22VeProverError::VectorLengthMismatch {
                        expected_length: n,
                        actual_length: w1.len(),
                    });
                }
                for el in w1 {
                    if el.modulus_ring() != mod_ring {
                        return Err(Lnp22VeProverError::ParameterSetMismatch);
                    }
                }
            }
            (AbdlopBindingRegime::StatisticallyBindingRegimeA, None) => {}
            (AbdlopBindingRegime::CompressingRegimeB, None)
            | (AbdlopBindingRegime::StatisticallyBindingRegimeA, Some(_)) => {
                return Err(Lnp22VeProverError::InvalidProofTranscriptEncoding {
                    section: Lnp22VeWireSection::HighBitsMaskedRound,
                });
            }
        }

        check_signed_poly_slice(&params.opening_response.z1, m1)?;
        let expected_z2_len = if ab.gamma_cut() > 0 {
            m2.saturating_sub(n)
        } else {
            m2
        };
        check_signed_poly_slice(&params.opening_response.z2_response, expected_z2_len)?;
        match (
            ab.gamma_cut() > 0,
            &params.opening_response.compression_hints,
        ) {
            (true, Some(hints)) => check_signed_poly_slice(hints, n)?,
            (false, None) => {}
            (true, None) | (false, Some(_)) => {
                return Err(Lnp22VeProverError::InvalidProofTranscriptEncoding {
                    section: Lnp22VeWireSection::CompressionHints,
                });
            }
        }
        if params.challenge.ring_element().modulus_ring() != mod_ring {
            return Err(Lnp22VeProverError::ParameterSetMismatch);
        }
        check_signed_poly_slice(std::slice::from_ref(params.challenge.polynomial()), 1)?;

        if params.commitment_and_opening_bytes.len()
            != params.parameter_set.encoded_proof_byte_length()
            || is_all_zero_bytes(&params.commitment_and_opening_bytes)
            || params
                .commitment_and_opening_bytes
                .get(..PROOF_TRANSCRIPT_HEADER_MAGIC.len())
                != Some(&PROOF_TRANSCRIPT_HEADER_MAGIC)
        {
            return Err(Lnp22VeProverError::InvalidProofTranscriptEncoding {
                section: Lnp22VeWireSection::CommitmentFrame,
            });
        }

        Ok(Self {
            parameter_set: params.parameter_set,
            verifier_form: params.verifier_form,
            purpose: params.purpose,
            round_challenge_digests: params.round_challenge_digests,
            commitment: params.commitment,
            projected_response: params.projected_response,
            trace_garbage_evaluations: params.trace_garbage_evaluations,
            quadratic_mask_difference: params.quadratic_mask_difference,
            w_high_in_regime_b: params.w_high_in_regime_b,
            opening_response: params.opening_response,
            challenge: params.challenge,
            commitment_and_opening_bytes: params.commitment_and_opening_bytes,
        })
    }

    /// Borrows the governing [`Lnp22VeParameterSet`].
    #[must_use]
    pub const fn parameter_set(&self) -> &Lnp22VeParameterSet {
        &self.parameter_set
    }
    /// Returns the [`VerifierForm`].
    #[must_use]
    pub const fn verifier_form(&self) -> VerifierForm {
        self.verifier_form
    }
    /// Returns the settlement [`DeliveryPurpose`].
    #[must_use]
    pub const fn purpose(&self) -> DeliveryPurpose {
        self.purpose
    }
    /// Returns the commitment [`AbdlopBindingRegime`].
    #[must_use]
    pub const fn binding_regime(&self) -> AbdlopBindingRegime {
        self.parameter_set.binding_regime()
    }
    /// Borrows the `4` ordered `E84` `cSHAKE256-512` [`QromChainingDigest`] entries.
    #[must_use]
    pub const fn round_challenge_digests(&self) -> &[QromChainingDigest; E84_QROM_STAGE_COUNT] {
        &self.round_challenge_digests
    }
    /// Borrows the public [`AbdlopCommitment`].
    #[must_use]
    pub const fn commitment(&self) -> &AbdlopCommitment {
        &self.commitment
    }
    /// Borrows the `Bin_1` projected range response `z^{(e)}`.
    #[must_use]
    pub fn projected_response(&self) -> &[SignedPolynomial] {
        &self.projected_response
    }
    /// Borrows the `λ / 2` `2`-for-`1` `σ_{-1}`-trace garbage evaluations.
    #[must_use]
    pub fn trace_garbage_evaluations(&self) -> &[AbdlopRingElement] {
        &self.trace_garbage_evaluations
    }
    /// Borrows the `RO3`-batched quadratic mask difference `v_{quad} ∈ R_q`.
    #[must_use]
    pub const fn quadratic_mask_difference(&self) -> &AbdlopRingElement {
        &self.quadratic_mask_difference
    }
    /// Borrows the `CompressingRegimeB` high-bits vector `w_1` (`None` on `StatisticallyBindingRegimeA`).
    #[must_use]
    pub fn w_high_in_regime_b(&self) -> Option<&[AbdlopRingElement]> {
        self.w_high_in_regime_b.as_deref()
    }
    /// Borrows the public [`AbdlopOpeningResponse`].
    #[must_use]
    pub const fn opening_response(&self) -> &AbdlopOpeningResponse {
        &self.opening_response
    }
    /// Borrows the `RO4` `σ_{-1}`-symmetric challenge `c`.
    #[must_use]
    pub const fn challenge(&self) -> &AbdlopSymmetricChallenge {
        &self.challenge
    }
    /// Borrows the fixed-width serialized `commitment_and_opening_bytes`.
    #[must_use]
    pub fn commitment_and_opening_bytes(&self) -> &[u8] {
        &self.commitment_and_opening_bytes
    }
    /// Projects this transcript to a [`protocol_products::delivery_statements::Lnp22VeProofView`].
    #[must_use]
    pub fn to_proof_view(&self) -> Lnp22VeProofView {
        Lnp22VeProofView {
            verifier_form: self.verifier_form,
            purpose: self.purpose,
            round_challenge_digests: self.round_challenge_digests.map(|d| d.bytes),
            abdlop_commitment_and_opening_bytes: self.commitment_and_opening_bytes.clone(),
        }
    }
}

impl PartialEq for Lnp22VeProofTranscript {
    fn eq(&self, other: &Self) -> bool {
        let w1_eq = match (&self.w_high_in_regime_b, &other.w_high_in_regime_b) {
            (Some(a), Some(b)) => ring_element_slices_eq(a, b),
            (None, None) => true,
            (Some(_), None) | (None, Some(_)) => false,
        };
        self.parameter_set == other.parameter_set
            && self.verifier_form == other.verifier_form
            && self.purpose == other.purpose
            && self.round_challenge_digests == other.round_challenge_digests
            && ring_element_slices_eq(&self.commitment.t_a_high, &other.commitment.t_a_high)
            && ring_element_slices_eq(&self.commitment.t_b, &other.commitment.t_b)
            && self.projected_response == other.projected_response
            && ring_element_slices_eq(
                &self.trace_garbage_evaluations,
                &other.trace_garbage_evaluations,
            )
            && ring_elements_eq(
                &self.quadratic_mask_difference,
                &other.quadratic_mask_difference,
            )
            && w1_eq
            && self.opening_response == other.opening_response
            && self.challenge.polynomial() == other.challenge.polynomial()
            && ring_elements_eq(
                self.challenge.ring_element(),
                other.challenge.ring_element(),
            )
            && self.commitment_and_opening_bytes == other.commitment_and_opening_bytes
    }
}

impl Eq for Lnp22VeProofTranscript {}

impl<R, A, M> Lnp22VeProverEngine<R, A, M> {
    /// Constructs a stateless deterministic [`Lnp22VeProverEngine`] over `lattice_ring`, `abdlop_commitment`, and
    /// `mlwe_envelope_pop`.
    #[must_use]
    pub fn new(params: Lnp22VeProverEngineConstructorParams<R, A, M>) -> Self {
        Self {
            lattice_ring: params.lattice_ring,
            abdlop_commitment: params.abdlop_commitment,
            mlwe_envelope_pop: params.mlwe_envelope_pop,
        }
    }

    /// Borrows the injected cyclotomic ring and NTT algebraic capability.
    #[must_use]
    pub const fn lattice_ring(&self) -> &R {
        &self.lattice_ring
    }

    /// Borrows the injected `ABDLOP` commitment and `E84` QROM Fiat–Shamir capability.
    #[must_use]
    pub const fn abdlop_commitment(&self) -> &A {
        &self.abdlop_commitment
    }

    /// Borrows the injected `Module-LWE` recipient envelope capability.
    #[must_use]
    pub const fn mlwe_envelope_pop(&self) -> &M {
        &self.mlwe_envelope_pop
    }
}

/// Serializes each `CompositeCrt` `AbdlopRingElement` in `elements` as `4_096` `BS33` `u64le` bytes (`primary || auxiliary`).
pub(super) fn pack_crt_elements_u64le<R: ILatticeRingCapability>(
    _ring_cap: &R,
    modulus_ring: &AbdlopModulusRing,
    elements: &[AbdlopRingElement],
    out: &mut Vec<u8>,
) -> Result<(), Lnp22VeProverError> {
    let _crt = extract_crt_ring(modulus_ring)?;
    out.reserve(elements.len().saturating_mul(CRT_ELEMENT_U64LE_BYTES));
    for el in elements {
        let Some(aux_slice) = el.auxiliary_coefficients() else {
            return Err(Lnp22VeProverError::AbdlopConfigurationInvalid);
        };
        for &c in el.primary_coefficients() {
            out.extend_from_slice(&c.to_le_bytes());
        }
        for &c in aux_slice {
            out.extend_from_slice(&c.to_le_bytes());
        }
    }
    Ok(())
}

/// Deserializes `count` `CompositeCrt` `AbdlopRingElement` values (`count * 4_096` `u64le` bytes) from `bytes`.
pub(super) fn unpack_crt_elements_u64le<R: ILatticeRingCapability>(
    ring_cap: &R,
    modulus_ring: &AbdlopModulusRing,
    bytes: &[u8],
    count: usize,
    section: Lnp22VeWireSection,
) -> Result<Vec<AbdlopRingElement>, Lnp22VeProverError> {
    let expected_bytes = count
        .checked_mul(CRT_ELEMENT_U64LE_BYTES)
        .ok_or(Lnp22VeProverError::InvalidProofTranscriptEncoding { section })?;
    if bytes.len() != expected_bytes {
        return Err(Lnp22VeProverError::InvalidProofTranscriptEncoding { section });
    }
    let crt = extract_crt_ring(modulus_ring)?;
    let half_chunk = CRT_ELEMENT_U64LE_BYTES.wrapping_shr(1);
    let mut out = Vec::with_capacity(count);
    for chunk in bytes.as_chunks::<CRT_ELEMENT_U64LE_BYTES>().0 {
        let (p_raw, q_raw) = chunk.split_at(half_chunk);
        let primary = ring_cap
            .unpack_u64le_coeffs(
                UnpackU64LeCoeffsParams {
                    ring: crt.primary_ring().clone(),
                },
                UnpackU64LeCoeffsPayload { bytes: p_raw },
            )
            .map_err(Lnp22VeProverError::LatticeRing)?
            .polynomial;
        let auxiliary = ring_cap
            .unpack_u64le_coeffs(
                UnpackU64LeCoeffsParams {
                    ring: crt.auxiliary_ring().clone(),
                },
                UnpackU64LeCoeffsPayload { bytes: q_raw },
            )
            .map_err(Lnp22VeProverError::LatticeRing)?
            .polynomial;
        out.push(make_crt_element(modulus_ring, crt, primary, auxiliary)?);
    }
    Ok(out)
}
