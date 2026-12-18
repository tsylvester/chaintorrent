//! Public value-object constructors and getters (`MlweRecipientPublicMatrix`, `MlweStreamMatrix`,
//! `MlweRecipientPublicKey`, `MlwePopRegistrationContext`, `MlweT1PopProof`, and `MlweEnvelopeCiphertext`).

use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, MAX_MLWE_T1_POP_PROOF_BYTES, MIN_MLWE_T1_POP_PROOF_BYTES,
    MLWE_MATRIX_SEED_B_BYTES,
};

use crate::abdlop_commitment::{AbdlopCommitment, AbdlopOpeningResponse, AbdlopRingElement};
use crate::ntt_ring::{CyclotomicDegree, NttPolynomial, RingPolynomial, SignedPolynomial};

use super::descriptors::{is_all_zero_bytes, is_all_zero_ring_polys};
use super::interface::{
    EVM_PRINCIPAL_BYTES, MLWE_T1_POP_CONTEXT_TAG, MlweEnvelopeParameterSet, MlweEnvelopePopError,
    MlwePackedComponent, MlwePopRegistrationContext, MlwePopRegistrationContextConstructorParams,
    MlwePopRegistrationContextTryNewReturn, MlweRecipientPublicKey,
    MlweRecipientPublicKeyConstructorParams, MlweRecipientPublicKeyTryNewReturn,
    MlweRecipientPublicMatrix, MlweSecurityCategory, MlweStreamMatrix, MlweT1PopProof,
    MlweT1PopProofConstructorParams, MlweT1PopProofTryNewReturn, POP_BINDING_DIGEST_BYTES,
    PQ_PRINCIPAL_BYTES,
};

impl MlweRecipientPublicMatrix {
    /// Returns the governing validated [`MlweEnvelopeParameterSet`].
    #[must_use]
    pub const fn parameters(&self) -> &MlweEnvelopeParameterSet {
        &self.parameters
    }

    /// Borrows the non-zero `32`-byte public matrix seed `matrix_seed_b`.
    #[must_use]
    pub const fn matrix_seed_b(&self) -> &[u8; MLWE_MATRIX_SEED_B_BYTES] {
        &self.matrix_seed_b
    }

    /// Borrows the `ν_{env} × ν_{env}` coefficient-domain rows of `B_0`.
    #[must_use]
    pub fn rows(&self) -> &[Vec<RingPolynomial>] {
        &self.rows
    }

    /// Borrows the precomputed forward-NTT rows of `B_0` (`B_0 · r_{kem, 0}`).
    #[must_use]
    pub fn ntt_rows(&self) -> &[Vec<NttPolynomial>] {
        &self.ntt_rows
    }

    /// Borrows the precomputed forward-NTT columns of `B_0` (`B_0^T` rows).
    #[must_use]
    pub fn ntt_columns(&self) -> &[Vec<NttPolynomial>] {
        &self.transpose_ntt_rows
    }

    /// Borrows the precomputed forward-NTT rows of `B_0^T` (`B_0^T · s_B`).
    #[must_use]
    pub fn transpose_ntt_rows(&self) -> &[Vec<NttPolynomial>] {
        &self.transpose_ntt_rows
    }
}

impl MlweStreamMatrix {
    /// Returns the governing validated [`MlweEnvelopeParameterSet`].
    #[must_use]
    pub const fn parameters(&self) -> &MlweEnvelopeParameterSet {
        &self.parameters
    }

    /// Borrows the non-zero `64`-byte deployment `parameter_set_digest`.
    #[must_use]
    pub const fn parameter_set_digest(&self) -> &[u8; POP_BINDING_DIGEST_BYTES] {
        &self.parameter_set_digest
    }

    /// Borrows the non-zero `32`-byte recipient public matrix seed `matrix_seed_b`.
    #[must_use]
    pub const fn matrix_seed_b(&self) -> &[u8; MLWE_MATRIX_SEED_B_BYTES] {
        &self.matrix_seed_b
    }

    /// Borrows the `e_rest_len × ν_{env}` coefficient-domain rows of `A_{str}`.
    #[must_use]
    pub fn rows(&self) -> &[Vec<RingPolynomial>] {
        &self.rows
    }

    /// Borrows the precomputed forward-NTT rows of `A_{str}` (`A_{str} · s_{eph}`).
    #[must_use]
    pub fn ntt_rows(&self) -> &[Vec<NttPolynomial>] {
        &self.ntt_rows
    }
}

impl MlweRecipientPublicKey {
    /// Validates non-zero `matrix_seed_b`, `ν_{env}` `R_p` polynomials, exact `t_b_packed_bytes`, and non-zero `t_B`.
    pub fn try_new(
        params: MlweRecipientPublicKeyConstructorParams,
    ) -> MlweRecipientPublicKeyTryNewReturn {
        if is_all_zero_bytes(&params.matrix_seed_b) {
            return Err(MlweEnvelopePopError::ZeroMatrixSeed);
        }
        let nu_env = params.parameters.nu_env();
        if params.t_b_polynomials.len() != nu_env {
            return Err(MlweEnvelopePopError::VectorLengthMismatch {
                expected_length: nu_env,
                actual_length: params.t_b_polynomials.len(),
            });
        }
        let expected_ring = params.parameters.payload_ring();
        for poly in &params.t_b_polynomials {
            if poly.ring() != expected_ring {
                return Err(MlweEnvelopePopError::ParameterSetMismatch);
            }
        }
        let expected_bytes = params.parameters.t_b_packed_bytes();
        if params.public_vector_t_b.len() != expected_bytes {
            return Err(MlweEnvelopePopError::PackedByteLengthMismatch {
                component: MlwePackedComponent::PublicVectorTb,
                expected_bytes,
                actual_bytes: params.public_vector_t_b.len(),
            });
        }
        if is_all_zero_ring_polys(&params.t_b_polynomials)
            || is_all_zero_bytes(&params.public_vector_t_b)
        {
            return Err(MlweEnvelopePopError::DegenerateZeroPublicKey);
        }
        Ok(Self {
            parameters: params.parameters,
            matrix_seed_b: params.matrix_seed_b,
            t_b_polynomials: params.t_b_polynomials,
            public_vector_t_b: params.public_vector_t_b,
        })
    }

    /// Returns the governing validated [`MlweEnvelopeParameterSet`].
    #[must_use]
    pub const fn parameters(&self) -> &MlweEnvelopeParameterSet {
        &self.parameters
    }

    /// Borrows the non-zero `32`-byte public matrix seed `matrix_seed_b`.
    #[must_use]
    pub const fn matrix_seed_b(&self) -> &[u8; MLWE_MATRIX_SEED_B_BYTES] {
        &self.matrix_seed_b
    }

    /// Borrows the canonical `R_p` public vector polynomials `t_B`.
    #[must_use]
    pub fn t_b_polynomials(&self) -> &[RingPolynomial] {
        &self.t_b_polynomials
    }

    /// Borrows the canonical bit-packed `t_B` bytes.
    #[must_use]
    pub fn public_vector_t_b(&self) -> &[u8] {
        &self.public_vector_t_b
    }
}

impl MlwePopRegistrationContext {
    /// Validates `Module-LWE` delivery algebra, non-zero `64`-byte digests, nonzero wire/scheme codes, and
    /// `20`-byte (`EVM_PRINCIPAL_BYTES`) or `64`-byte (`PQ_PRINCIPAL_BYTES`) non-zero principal bytes (`LC-08`).
    pub fn try_new(
        params: MlwePopRegistrationContextConstructorParams,
    ) -> MlwePopRegistrationContextTryNewReturn {
        let security_category =
            MlweSecurityCategory::try_from_envelope_algebra(params.envelope_algebra)?;
        let principal_len_valid = params.principal_bytes.len() == EVM_PRINCIPAL_BYTES
            || params.principal_bytes.len() == PQ_PRINCIPAL_BYTES;
        if is_all_zero_bytes(&params.suite_id_bytes)
            || params.principal_wire_code == 0
            || !principal_len_valid
            || is_all_zero_bytes(&params.principal_bytes)
            || params.signer_commitment_wire_code == 0
            || params.signer_scheme_id == 0
            || is_all_zero_bytes(&params.signer_key_commitment_bytes)
            || is_all_zero_bytes(&params.public_key_digest)
        {
            return Err(MlweEnvelopePopError::InvalidRegistrationContext);
        }
        Ok(Self {
            envelope_algebra: params.envelope_algebra,
            security_category,
            suite_id_bytes: params.suite_id_bytes,
            principal_wire_code: params.principal_wire_code,
            principal_bytes: params.principal_bytes,
            signer_commitment_wire_code: params.signer_commitment_wire_code,
            signer_scheme_id: params.signer_scheme_id,
            signer_key_commitment_bytes: params.signer_key_commitment_bytes,
            public_key_digest: params.public_key_digest,
        })
    }

    /// Returns the validated `Module-LWE`-backed [`EnvelopeAlgebraIdentifier`].
    #[must_use]
    pub const fn envelope_algebra(&self) -> EnvelopeAlgebraIdentifier {
        self.envelope_algebra
    }

    /// Returns the derived [`MlweSecurityCategory`].
    #[must_use]
    pub const fn security_category(&self) -> MlweSecurityCategory {
        self.security_category
    }

    /// Borrows the non-zero `64`-byte compatibility suite identifier digest.
    #[must_use]
    pub const fn suite_id_bytes(&self) -> &[u8; POP_BINDING_DIGEST_BYTES] {
        &self.suite_id_bytes
    }

    /// Returns the nonzero principal form wire discriminant.
    #[must_use]
    pub const fn principal_wire_code(&self) -> u8 {
        self.principal_wire_code
    }

    /// Borrows the non-zero `20`- or `64`-byte recipient principal bytes.
    #[must_use]
    pub fn principal_bytes(&self) -> &[u8] {
        &self.principal_bytes
    }

    /// Returns the nonzero signer key-commitment form wire discriminant.
    #[must_use]
    pub const fn signer_commitment_wire_code(&self) -> u8 {
        self.signer_commitment_wire_code
    }

    /// Returns the nonzero authorizing signature-scheme code point.
    #[must_use]
    pub const fn signer_scheme_id(&self) -> u16 {
        self.signer_scheme_id
    }

    /// Borrows the non-zero `64`-byte authorizing signer key commitment.
    #[must_use]
    pub const fn signer_key_commitment_bytes(&self) -> &[u8; POP_BINDING_DIGEST_BYTES] {
        &self.signer_key_commitment_bytes
    }

    /// Borrows the non-zero `64`-byte registered public-key digest.
    #[must_use]
    pub const fn public_key_digest(&self) -> &[u8; POP_BINDING_DIGEST_BYTES] {
        &self.public_key_digest
    }

    /// Frames injective length-prefixed statement bytes binding registration metadata and `(matrix_seed_b, t_B)`.
    #[must_use]
    pub fn transcript_statement_bytes(&self, public_key: &MlweRecipientPublicKey) -> Vec<u8> {
        let tb_bytes = public_key.public_vector_t_b();
        let cap = MLWE_T1_POP_CONTEXT_TAG
            .len()
            .saturating_add(256)
            .saturating_add(tb_bytes.len());
        let mut out = Vec::with_capacity(cap);
        out.extend_from_slice(MLWE_T1_POP_CONTEXT_TAG);
        out.push(self.envelope_algebra.wire_code());
        out.extend_from_slice(&self.suite_id_bytes);
        out.push(self.principal_wire_code);
        let p_len = u32::try_from(self.principal_bytes.len()).unwrap_or(0);
        out.extend_from_slice(&p_len.to_be_bytes());
        out.extend_from_slice(&self.principal_bytes);
        out.push(self.signer_commitment_wire_code);
        out.extend_from_slice(&self.signer_scheme_id.to_be_bytes());
        out.extend_from_slice(&self.signer_key_commitment_bytes);
        out.extend_from_slice(&self.public_key_digest);
        out.extend_from_slice(public_key.matrix_seed_b());
        let tb_len = u32::try_from(tb_bytes.len()).unwrap_or(0);
        out.extend_from_slice(&tb_len.to_be_bytes());
        out.extend_from_slice(tb_bytes);
        out
    }
}

impl MlweT1PopProof {
    /// Validates all `T1` PoP transcript component dimensions, rings/degrees, and canonical `1_024..=262_144`-byte wire framing.
    pub fn try_new(params: MlweT1PopProofConstructorParams) -> MlweT1PopProofTryNewReturn {
        let pop_abdlop = params.parameters.pop_abdlop();
        let pop_ring = pop_abdlop.modulus_ring();
        let n = pop_abdlop.ajtai_rows_n();
        let m1 = pop_abdlop.ajtai_cols_m1();
        let ell = pop_abdlop.bdlop_rows_ell();
        let m2 = pop_abdlop.randomness_cols_m2();
        let proj_len = pop_abdlop.projection_rows().checked_div(256).unwrap_or(1);
        let half_lambda = pop_abdlop
            .garbage_boost_lambda()
            .checked_div(2)
            .unwrap_or(1);
        let expected_z2_len = if pop_abdlop.gamma_cut() > 0 {
            m2.saturating_sub(n)
        } else {
            m2
        };

        if params.commitment.t_a_high.len() != n {
            return Err(MlweEnvelopePopError::VectorLengthMismatch {
                expected_length: n,
                actual_length: params.commitment.t_a_high.len(),
            });
        }
        if params.commitment.t_b.len() != ell {
            return Err(MlweEnvelopePopError::VectorLengthMismatch {
                expected_length: ell,
                actual_length: params.commitment.t_b.len(),
            });
        }
        if params.projected_response.len() != proj_len {
            return Err(MlweEnvelopePopError::VectorLengthMismatch {
                expected_length: proj_len,
                actual_length: params.projected_response.len(),
            });
        }
        if params.packed_evaluations.len() != half_lambda {
            return Err(MlweEnvelopePopError::VectorLengthMismatch {
                expected_length: half_lambda,
                actual_length: params.packed_evaluations.len(),
            });
        }
        if params.w_high_or_full.len() != n {
            return Err(MlweEnvelopePopError::VectorLengthMismatch {
                expected_length: n,
                actual_length: params.w_high_or_full.len(),
            });
        }
        if params.u_mask_polynomials.len() != params.parameters.nu_env() {
            return Err(MlweEnvelopePopError::VectorLengthMismatch {
                expected_length: params.parameters.nu_env(),
                actual_length: params.u_mask_polynomials.len(),
            });
        }
        if params.opening_response.z1.len() != m1 {
            return Err(MlweEnvelopePopError::VectorLengthMismatch {
                expected_length: m1,
                actual_length: params.opening_response.z1.len(),
            });
        }
        if params.opening_response.z2_response.len() != expected_z2_len {
            return Err(MlweEnvelopePopError::VectorLengthMismatch {
                expected_length: expected_z2_len,
                actual_length: params.opening_response.z2_response.len(),
            });
        }
        match (
            pop_abdlop.gamma_cut() > 0,
            &params.opening_response.compression_hints,
        ) {
            (true, Some(hints)) => {
                if hints.len() != n {
                    return Err(MlweEnvelopePopError::VectorLengthMismatch {
                        expected_length: n,
                        actual_length: hints.len(),
                    });
                }
                for h in hints {
                    if h.degree() != CyclotomicDegree::Primary256 {
                        return Err(MlweEnvelopePopError::ParameterSetMismatch);
                    }
                }
            }
            (false, None) => {}
            (true, None) => {
                return Err(MlweEnvelopePopError::VectorLengthMismatch {
                    expected_length: n,
                    actual_length: 0,
                });
            }
            (false, Some(hints)) => {
                return Err(MlweEnvelopePopError::VectorLengthMismatch {
                    expected_length: 0,
                    actual_length: hints.len(),
                });
            }
        }

        for el in params
            .commitment
            .t_a_high
            .iter()
            .chain(&params.commitment.t_b)
            .chain(&params.packed_evaluations)
            .chain(&params.w_high_or_full)
            .chain(std::iter::once(&params.d1_element))
            .chain(std::iter::once(&params.v_quad_element))
        {
            if el.modulus_ring() != pop_ring {
                return Err(MlweEnvelopePopError::ParameterSetMismatch);
            }
        }
        let payload_ring = params.parameters.payload_ring();
        for poly in &params.u_mask_polynomials {
            if poly.ring() != payload_ring {
                return Err(MlweEnvelopePopError::ParameterSetMismatch);
            }
        }
        for poly in params
            .projected_response
            .iter()
            .chain(std::iter::once(&params.challenge_polynomial))
            .chain(&params.opening_response.z1)
            .chain(&params.opening_response.z2_response)
        {
            if poly.degree() != CyclotomicDegree::Primary256 {
                return Err(MlweEnvelopePopError::ParameterSetMismatch);
            }
        }

        if !(MIN_MLWE_T1_POP_PROOF_BYTES..=MAX_MLWE_T1_POP_PROOF_BYTES)
            .contains(&params.t1_pop_proof_bytes.len())
            || is_all_zero_bytes(&params.t1_pop_proof_bytes)
        {
            return Err(MlweEnvelopePopError::InvalidPopProofEncoding);
        }

        Ok(Self {
            parameters: params.parameters,
            commitment: params.commitment,
            projected_response: params.projected_response,
            packed_evaluations: params.packed_evaluations,
            w_high_or_full: params.w_high_or_full,
            d1_element: params.d1_element,
            v_quad_element: params.v_quad_element,
            u_mask_polynomials: params.u_mask_polynomials,
            challenge_polynomial: params.challenge_polynomial,
            opening_response: params.opening_response,
            t1_pop_proof_bytes: params.t1_pop_proof_bytes,
        })
    }

    /// Returns the governing validated [`MlweEnvelopeParameterSet`].
    #[must_use]
    pub const fn parameters(&self) -> &MlweEnvelopeParameterSet {
        &self.parameters
    }

    /// Borrows the Stage-1 [`AbdlopCommitment`].
    #[must_use]
    pub const fn commitment(&self) -> &AbdlopCommitment {
        &self.commitment
    }

    /// Borrows the Stage-2 projected response `z^{(e)}`.
    #[must_use]
    pub fn projected_response(&self) -> &[SignedPolynomial] {
        &self.projected_response
    }

    /// Borrows the Stage-3 trace-packed evaluation polynomials `h_0 .. h_{λ/2 - 1}`.
    #[must_use]
    pub fn packed_evaluations(&self) -> &[AbdlopRingElement] {
        &self.packed_evaluations
    }

    /// Borrows the Stage-4 masked Ajtai round `w_1` or `w`.
    #[must_use]
    pub fn w_high_or_full(&self) -> &[AbdlopRingElement] {
        &self.w_high_or_full
    }

    /// Borrows Stage-4 `d_1 = g_1 - q_1_mask`.
    #[must_use]
    pub const fn d1_element(&self) -> &AbdlopRingElement {
        &self.d1_element
    }

    /// Borrows Stage-4 `v_{quad} = g_0 + b_{1, quad}^T · y_{2, 1}`.
    #[must_use]
    pub const fn v_quad_element(&self) -> &AbdlopRingElement {
        &self.v_quad_element
    }

    /// Borrows Stage-4 `u_{mask} ∈ R_p^{ν_{env}}`.
    #[must_use]
    pub fn u_mask_polynomials(&self) -> &[RingPolynomial] {
        &self.u_mask_polynomials
    }

    /// Borrows the Stage-4 symmetric challenge polynomial `c`.
    #[must_use]
    pub const fn challenge_polynomial(&self) -> &SignedPolynomial {
        &self.challenge_polynomial
    }

    /// Borrows the final [`AbdlopOpeningResponse`].
    #[must_use]
    pub const fn opening_response(&self) -> &AbdlopOpeningResponse {
        &self.opening_response
    }

    /// Borrows the canonical `1_024..=262_144`-byte `T1` PoP wire bytes.
    #[must_use]
    pub fn t1_pop_proof_bytes(&self) -> &[u8] {
        &self.t1_pop_proof_bytes
    }
}
