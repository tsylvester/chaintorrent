//! Public matrix, `Bin_1` projection matrix, `QromChainingDigest` codec projections, symmetric challenge getters,
//! and redacted zeroize-on-drop secret containers (`AbdlopSampledMasks`, `AbdlopCommitmentOpening`,
//! `AbdlopMaskedRound`, `ExactNormSlackGadget`) for [`super`].

use std::fmt::{Debug, Display, Formatter};

use canonical_codec::field_frame::{
    FieldValue, QrvmUint512Word, QrvmUint512WordConstructorParams, QrvmUint512WordTryNewReturn,
};
#[cfg(any(test, feature = "test-support"))]
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::ntt_ring::{CyclotomicDegree, SignedPolynomial};

#[cfg(any(test, feature = "test-support"))]
use super::descriptors::{ct_eq_i64_slices, ct_eq_ring_element_vecs, ct_eq_signed_poly_vecs};
use super::interface::{
    AbdlopCommitmentError, AbdlopCommitmentOpening, AbdlopMaskedRound, AbdlopModulusRing,
    AbdlopParameterSet, AbdlopProjectionMatrix, AbdlopProjectionMatrixConstructorParams,
    AbdlopProjectionMatrixTryNewReturn, AbdlopPublicMatrix, AbdlopRingElement, AbdlopSampledMasks,
    AbdlopSymmetricChallenge, CSHAKE256_512_DIGEST_BYTES, ExactNormSlackGadget, FiatShamirStage,
    MAX_PROJECTED_COLUMNS, MAX_PROJECTION_ROWS, QromChainingDigest,
};

impl AbdlopPublicMatrix {
    /// Returns the governing validated [`AbdlopParameterSet`].
    #[must_use]
    pub const fn parameters(&self) -> &AbdlopParameterSet {
        &self.parameters
    }

    /// Borrows the `n × m_1` Ajtai commitment submatrix `A_1`.
    #[must_use]
    pub fn a1_rows(&self) -> &[Vec<AbdlopRingElement>] {
        &self.a1_rows
    }

    /// Borrows the `n × (m_2 - n)` randomness commitment submatrix `A'_2`.
    #[must_use]
    pub fn a2_prime_rows(&self) -> &[Vec<AbdlopRingElement>] {
        &self.a2_prime_rows
    }

    /// Borrows the `ℓ × (m_2 - n)` BDLOP message randomness submatrix `B_1`.
    #[must_use]
    pub fn b1_rows(&self) -> &[Vec<AbdlopRingElement>] {
        &self.b1_rows
    }
}

impl AbdlopProjectionMatrix {
    /// Validates degree-aligned `(projection_rows, projected_columns)` dimensions and `{-1, 0, 1}` entries.
    pub fn try_new(
        params: AbdlopProjectionMatrixConstructorParams,
    ) -> AbdlopProjectionMatrixTryNewReturn {
        let d = params.degree.degree();
        if params.projection_rows < d
            || params.projection_rows > MAX_PROJECTION_ROWS
            || params.projection_rows.checked_rem(d) != Some(0)
        {
            return Err(AbdlopCommitmentError::ProjectionRowsInvalid {
                degree: params.degree,
                max_rows: MAX_PROJECTION_ROWS,
                actual_rows: params.projection_rows,
            });
        }
        if params.projected_columns < d
            || params.projected_columns > MAX_PROJECTED_COLUMNS
            || params.projected_columns.checked_rem(d) != Some(0)
        {
            return Err(AbdlopCommitmentError::ProjectedColumnsInvalid {
                degree: params.degree,
                max_columns: MAX_PROJECTED_COLUMNS,
                actual_columns: params.projected_columns,
            });
        }
        let expected_len = params
            .projection_rows
            .checked_mul(params.projected_columns)
            .unwrap_or(0);
        if params.entries.len() != expected_len {
            return Err(AbdlopCommitmentError::MatrixDimensionMismatch {
                expected_rows: params.projection_rows,
                expected_columns: params.projected_columns,
                actual_rows: 1,
                actual_columns: params.entries.len(),
            });
        }
        for &entry in &params.entries {
            if !(-1..=1).contains(&entry) {
                return Err(AbdlopCommitmentError::InvalidBimodalSign { actual_sign: entry });
            }
        }
        Ok(Self {
            degree: params.degree,
            projection_rows: params.projection_rows,
            projected_columns: params.projected_columns,
            entries: params.entries,
        })
    }

    /// Returns the governing [`CyclotomicDegree`].
    #[must_use]
    pub const fn degree(&self) -> CyclotomicDegree {
        self.degree
    }

    /// Returns the `Bin_1` row count `N_{proj}`.
    #[must_use]
    pub const fn projection_rows(&self) -> usize {
        self.projection_rows
    }

    /// Returns the projected witness coordinate column count.
    #[must_use]
    pub const fn projected_columns(&self) -> usize {
        self.projected_columns
    }

    /// Borrows the row-major `{-1, 0, 1}` matrix entry slice.
    #[must_use]
    pub fn entries(&self) -> &[i8] {
        &self.entries
    }
}

impl QromChainingDigest {
    /// Returns the [`FiatShamirStage`] that emitted this `64`-byte chaining digest.
    #[must_use]
    pub const fn stage(&self) -> FiatShamirStage {
        self.stage
    }

    /// Borrows the raw `64`-byte `cSHAKE256-512` chaining digest bytes.
    #[must_use]
    pub const fn bytes(&self) -> &[u8; CSHAKE256_512_DIGEST_BYTES] {
        &self.bytes
    }

    /// Projects the `64`-byte `cSHAKE256-512` digest to [`FieldValue::Bytes64`].
    #[must_use]
    pub const fn to_field_value(&self) -> FieldValue {
        FieldValue::Bytes64(self.bytes)
    }

    /// Projects the `64`-byte `cSHAKE256-512` digest into a `512`-bit big-endian [`QrvmUint512Word`] (`BS33`).
    pub fn to_qrvm_uint512_word(&self) -> QrvmUint512WordTryNewReturn {
        QrvmUint512Word::try_new(QrvmUint512WordConstructorParams {
            big_endian_bytes: self.bytes.to_vec(),
            require_u64_range: false,
        })
    }
}

impl AbdlopSymmetricChallenge {
    /// Borrows the validated `σ_{-1}`-symmetric [`SignedPolynomial`] `c`.
    #[must_use]
    pub const fn polynomial(&self) -> &SignedPolynomial {
        &self.polynomial
    }

    /// Borrows the canonical `R_q` [`AbdlopRingElement`] embedding of `c`.
    #[must_use]
    pub const fn ring_element(&self) -> &AbdlopRingElement {
        &self.ring_element
    }
}

impl AbdlopSampledMasks {
    /// Returns the shared [`CyclotomicDegree`].
    #[must_use]
    pub const fn degree(&self) -> CyclotomicDegree {
        self.degree
    }

    /// Borrows the short randomness vector `s_2 ∈ [-ν, ν]^{m_2 * d}`.
    #[must_use]
    pub fn s2(&self) -> &[SignedPolynomial] {
        &self.s2
    }

    /// Borrows the Ajtai witness Gaussian mask `y_1`.
    #[must_use]
    pub fn y1(&self) -> &[SignedPolynomial] {
        &self.y1
    }

    /// Borrows the randomness Gaussian mask `y_2`.
    #[must_use]
    pub fn y2(&self) -> &[SignedPolynomial] {
        &self.y2
    }

    /// Borrows the approximate-range projection Gaussian mask `y^{(e)}`.
    #[must_use]
    pub fn ye(&self) -> &[SignedPolynomial] {
        &self.ye
    }
}

impl Debug for AbdlopSampledMasks {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AbdlopSampledMasks")
            .field("degree", &self.degree)
            .field("s2_len", &self.s2.len())
            .field("y1_len", &self.y1.len())
            .field("y2_len", &self.y2.len())
            .field("ye_len", &self.ye.len())
            .finish()
    }
}

impl Display for AbdlopSampledMasks {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "AbdlopSampledMasks({}, s2={}, y1={}, y2={}, ye={}, <redacted>)",
            self.degree.name(),
            self.s2.len(),
            self.y1.len(),
            self.y2.len(),
            self.ye.len()
        )
    }
}

impl Drop for AbdlopSampledMasks {
    fn drop(&mut self) {
        self.s2.clear();
        self.y1.clear();
        self.y2.clear();
        self.ye.clear();
        #[cfg(test)]
        super::test::observe_scrubbed_container_cleared("AbdlopSampledMasks");
    }
}

impl ZeroizeOnDrop for AbdlopSampledMasks {}

#[cfg(any(test, feature = "test-support"))]
impl ConstantTimeEq for AbdlopSampledMasks {
    fn ct_eq(&self, other: &Self) -> Choice {
        Choice::from(u8::from(self.degree == other.degree))
            & ct_eq_signed_poly_vecs(&self.s2, &other.s2)
            & ct_eq_signed_poly_vecs(&self.y1, &other.y1)
            & ct_eq_signed_poly_vecs(&self.y2, &other.y2)
            & ct_eq_signed_poly_vecs(&self.ye, &other.ye)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for AbdlopSampledMasks {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for AbdlopSampledMasks {}

impl AbdlopCommitmentOpening {
    /// Returns the governing [`AbdlopModulusRing`].
    #[must_use]
    pub const fn modulus_ring(&self) -> &AbdlopModulusRing {
        &self.modulus_ring
    }

    /// Borrows the short Ajtai witness vector `s_1`.
    #[must_use]
    pub fn ajtai_witness_s1(&self) -> &[SignedPolynomial] {
        &self.ajtai_witness_s1
    }

    /// Borrows the BDLOP message vector `m`.
    #[must_use]
    pub fn bdlop_message_m(&self) -> &[AbdlopRingElement] {
        &self.bdlop_message_m
    }

    /// Borrows the short commitment randomness vector `s_2`.
    #[must_use]
    pub fn randomness_s2(&self) -> &[SignedPolynomial] {
        &self.randomness_s2
    }

    /// Borrows the `Power2Round_q` low-bits remainder `t_{A,2}`.
    #[must_use]
    pub fn t_a_low(&self) -> &[SignedPolynomial] {
        &self.t_a_low
    }
}

impl Debug for AbdlopCommitmentOpening {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AbdlopCommitmentOpening")
            .field("degree", &self.modulus_ring.degree())
            .field("modulus", &self.modulus_ring.modulus())
            .field("s1_len", &self.ajtai_witness_s1.len())
            .field("m_len", &self.bdlop_message_m.len())
            .field("s2_len", &self.randomness_s2.len())
            .finish()
    }
}

impl Display for AbdlopCommitmentOpening {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "AbdlopCommitmentOpening({}, q={}, s1={}, m={}, s2={}, <redacted>)",
            self.modulus_ring.degree().name(),
            self.modulus_ring.modulus(),
            self.ajtai_witness_s1.len(),
            self.bdlop_message_m.len(),
            self.randomness_s2.len()
        )
    }
}

impl Drop for AbdlopCommitmentOpening {
    fn drop(&mut self) {
        self.ajtai_witness_s1.clear();
        self.bdlop_message_m.clear();
        self.randomness_s2.clear();
        self.t_a_low.clear();
        #[cfg(test)]
        super::test::observe_scrubbed_container_cleared("AbdlopCommitmentOpening");
    }
}

impl ZeroizeOnDrop for AbdlopCommitmentOpening {}

#[cfg(any(test, feature = "test-support"))]
impl ConstantTimeEq for AbdlopCommitmentOpening {
    fn ct_eq(&self, other: &Self) -> Choice {
        Choice::from(u8::from(self.modulus_ring == other.modulus_ring))
            & ct_eq_signed_poly_vecs(&self.ajtai_witness_s1, &other.ajtai_witness_s1)
            & ct_eq_ring_element_vecs(&self.bdlop_message_m, &other.bdlop_message_m)
            & ct_eq_signed_poly_vecs(&self.randomness_s2, &other.randomness_s2)
            & ct_eq_signed_poly_vecs(&self.t_a_low, &other.t_a_low)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for AbdlopCommitmentOpening {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for AbdlopCommitmentOpening {}

impl AbdlopMaskedRound {
    /// Returns the governing [`AbdlopModulusRing`].
    #[must_use]
    pub const fn modulus_ring(&self) -> &AbdlopModulusRing {
        &self.modulus_ring
    }

    /// Borrows public `w_1` (`gamma_cut > 0`) or full `w` (`gamma_cut == 0`).
    #[must_use]
    pub fn w_high_or_full(&self) -> &[AbdlopRingElement] {
        &self.w_high_or_full
    }

    /// Borrows secret `Decompose_q` low bits `w_0` (`0` when `gamma_cut == 0`).
    #[must_use]
    pub fn w_low(&self) -> &[SignedPolynomial] {
        &self.w_low
    }
}

impl Debug for AbdlopMaskedRound {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AbdlopMaskedRound")
            .field("degree", &self.modulus_ring.degree())
            .field("modulus", &self.modulus_ring.modulus())
            .field("rows", &self.w_high_or_full.len())
            .finish()
    }
}

impl Display for AbdlopMaskedRound {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "AbdlopMaskedRound({}, q={}, rows={}, <redacted>)",
            self.modulus_ring.degree().name(),
            self.modulus_ring.modulus(),
            self.w_high_or_full.len()
        )
    }
}

impl Drop for AbdlopMaskedRound {
    fn drop(&mut self) {
        self.w_high_or_full.clear();
        self.w_low.clear();
        #[cfg(test)]
        super::test::observe_scrubbed_container_cleared("AbdlopMaskedRound");
    }
}

impl ZeroizeOnDrop for AbdlopMaskedRound {}

#[cfg(any(test, feature = "test-support"))]
impl ConstantTimeEq for AbdlopMaskedRound {
    fn ct_eq(&self, other: &Self) -> Choice {
        Choice::from(u8::from(self.modulus_ring == other.modulus_ring))
            & ct_eq_ring_element_vecs(&self.w_high_or_full, &other.w_high_or_full)
            & ct_eq_signed_poly_vecs(&self.w_low, &other.w_low)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for AbdlopMaskedRound {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for AbdlopMaskedRound {}

impl ExactNormSlackGadget {
    /// Borrows the zeroize-on-drop binary slack polynomial `x_i ∈ {0, 1}^d`.
    ///
    /// Note: `slack_bits_poly` is populated with length `1` on construction and cleared only inside `Drop`.
    #[must_use]
    pub fn slack_bits_poly(&self) -> &SignedPolynomial {
        &self.slack_bits_poly[0]
    }

    /// Borrows the public power-of-two weight element `p_i = ∑_{j=0}^{bit_width - 1} 2^j X^j ∈ R_q`.
    #[must_use]
    pub fn power_weights_element(&self) -> &AbdlopRingElement {
        &self.power_weights_element[0]
    }

    /// Returns the active binary slack bit width (`1..=123`).
    #[must_use]
    pub const fn bit_width(&self) -> u32 {
        self.bit_width
    }
}

impl Debug for ExactNormSlackGadget {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExactNormSlackGadget")
            .field("bit_width", &self.bit_width)
            .finish()
    }
}

impl Display for ExactNormSlackGadget {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "ExactNormSlackGadget(bit_width={}, <redacted>)",
            self.bit_width
        )
    }
}

impl Drop for ExactNormSlackGadget {
    fn drop(&mut self) {
        self.slack_bits.as_mut_slice().zeroize();
        #[cfg(test)]
        super::test::observe_scrubbed_i64_slice(&self.slack_bits);
        self.slack_bits.clear();
        self.slack_bits_poly.clear();
        self.power_weights_element.clear();
        self.bit_width.zeroize();
        #[cfg(test)]
        super::test::observe_scrubbed_container_cleared("ExactNormSlackGadget");
    }
}

impl ZeroizeOnDrop for ExactNormSlackGadget {}

#[cfg(any(test, feature = "test-support"))]
impl ConstantTimeEq for ExactNormSlackGadget {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.bit_width.ct_eq(&other.bit_width)
            & ct_eq_i64_slices(&self.slack_bits, &other.slack_bits)
            & ct_eq_signed_poly_vecs(&self.slack_bits_poly, &other.slack_bits_poly)
            & ct_eq_ring_element_vecs(&self.power_weights_element, &other.power_weights_element)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for ExactNormSlackGadget {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for ExactNormSlackGadget {}
