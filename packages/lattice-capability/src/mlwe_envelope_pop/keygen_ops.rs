//! Stateless [`super::MlweEnvelopePopEngine`] constructor, `SHAKE256` `B_0` public-matrix expansion, deterministic
//! `(seed_B, t_B, s_B)` recipient keypair generation, and public/secret key codecs.

use boundary_wrappers::secret_wrapper::SecretMaterialKind;
use protocol_products::envelope_and_pop_forms::MLWE_MATRIX_SEED_B_BYTES;
use tiny_keccak::{Hasher, Shake, Xof};
use zeroize::Zeroize;

use crate::abdlop_commitment::IAbdlopCommitmentCapability;
use crate::discrete_gaussian::{
    CBD2_ABS_BOUND, IDiscreteGaussianCapability, MAX_SAMPLER_SEED_BYTE_LENGTH,
    MAX_TRANSCRIPT_CONTEXT_BYTE_LENGTH, MIN_SAMPLER_SEED_BYTE_LENGTH, SampleCbd2VectorParams,
    SampleCbd2VectorPayload,
};
use crate::ntt_ring::{
    CyclotomicDegree, EmbedSignedParams, EmbedSignedPayload, ILatticeRingCapability,
    NttForwardParams, NttForwardPayload, NttInnerProductParams, NttInnerProductPayload,
    NttInverseParams, NttInversePayload, PackBitPackedPolynomialParams,
    PackBitPackedPolynomialPayload, PackSecretPolynomialsParams, PackSecretPolynomialsPayload,
    PrimeRingDescriptor, RingAddModParams, RingAddModPayload, RingPolynomial,
    RingPolynomialConstructorParams, UnpackBitPackedPolynomialParams,
    UnpackBitPackedPolynomialPayload, UnpackSecretPolynomialsParams,
    UnpackSecretPolynomialsPayload,
};

use super::descriptors::{
    ct_is_all_zero_signed_polys, is_all_zero_bytes, is_all_zero_ring_polys, scrub_signed_poly_vec,
};
use super::interface::{
    MLWE_B0_DOMAIN_TAG, MLWE_KEYGEN_DOMAIN_TAG, MlweEnvelopePopEngine,
    MlweEnvelopePopEngineConstructorParams, MlweEnvelopePopError, MlwePackedComponent,
    MlweRecipientPublicKey, MlweRecipientPublicKeyConstructorParams, MlweRecipientPublicMatrix,
    MlweRecipientSecretKey, MlweRecipientSecretKeyConstructorParams,
};
use super::interface_keygen_pop_ops::{
    DecodeRecipientPublicKeyParams, DecodeRecipientPublicKeyPayload,
    DecodeRecipientPublicKeyReturn, DecodeRecipientPublicKeySuccessReturn,
    DecodeRecipientSecretKeyParams, DecodeRecipientSecretKeyPayload,
    DecodeRecipientSecretKeyReturn, DecodeRecipientSecretKeySuccessReturn,
    ExpandRecipientMatrixParams, ExpandRecipientMatrixPayload, ExpandRecipientMatrixReturn,
    ExpandRecipientMatrixSuccessReturn, GenerateRecipientKeypairParams,
    GenerateRecipientKeypairPayload, GenerateRecipientKeypairReturn,
    GenerateRecipientKeypairSuccessReturn,
};
use super::parameter_set::poly_packed_bytes_d256;

const KEYGEN_SB_SUBDOMAIN_TAG: &[u8] = b"CT-MLWE-ENVELOPE-KEYGEN-SB-V1";
const KEYGEN_EB_SUBDOMAIN_TAG: &[u8] = b"CT-MLWE-ENVELOPE-KEYGEN-EB-V1";

/// Unbiased `modulus_bits`-masked rejection sampling of one canonical `R_p` polynomial from `shake`.
pub(super) fn sample_rp_polynomial_from_shake(
    shake: &mut Shake,
    ring: &PrimeRingDescriptor,
) -> Result<RingPolynomial, MlweEnvelopePopError> {
    let modulus = ring.modulus();
    let degree_len = ring.degree().degree();
    let bits = ring.modulus_bits();
    let mask = if bits >= u64::BITS {
        u64::MAX
    } else {
        1_u64.wrapping_shl(bits).saturating_sub(1)
    };

    let mut coefficients = Vec::with_capacity(degree_len);
    let mut word_bytes = [0_u8; 8];
    while coefficients.len() < degree_len {
        shake.squeeze(&mut word_bytes);
        let candidate = u64::from_le_bytes(word_bytes) & mask;
        if candidate < modulus {
            coefficients.push(candidate);
        }
    }
    word_bytes.zeroize();
    RingPolynomial::try_new(RingPolynomialConstructorParams {
        ring: ring.clone(),
        coefficients,
    })
    .map_err(MlweEnvelopePopError::LatticeRing)
}

pub(super) fn validate_seed_and_context_bounds(
    declared_seed_bytes: usize,
    transcript_context_len: usize,
) -> Result<(), MlweEnvelopePopError> {
    if !(MIN_SAMPLER_SEED_BYTE_LENGTH..=MAX_SAMPLER_SEED_BYTE_LENGTH).contains(&declared_seed_bytes)
    {
        return Err(MlweEnvelopePopError::SeedByteLengthOutOfBounds {
            min_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
            max_byte_length: MAX_SAMPLER_SEED_BYTE_LENGTH,
            actual_byte_length: declared_seed_bytes,
        });
    }
    if transcript_context_len > MAX_TRANSCRIPT_CONTEXT_BYTE_LENGTH {
        return Err(MlweEnvelopePopError::TranscriptContextExceedsMaximum {
            max_byte_length: MAX_TRANSCRIPT_CONTEXT_BYTE_LENGTH,
            actual_byte_length: transcript_context_len,
        });
    }
    Ok(())
}

impl<R, G, A> MlweEnvelopePopEngine<R, G, A>
where
    R: ILatticeRingCapability,
    G: IDiscreteGaussianCapability,
    A: IAbdlopCommitmentCapability,
{
    /// Constructs a stateless deterministic [`MlweEnvelopePopEngine`] over `lattice_ring`, `discrete_gaussian`, and `abdlop_commitment`.
    #[must_use]
    pub fn new(params: MlweEnvelopePopEngineConstructorParams<R, G, A>) -> Self {
        Self {
            lattice_ring: params.lattice_ring,
            discrete_gaussian: params.discrete_gaussian,
            abdlop_commitment: params.abdlop_commitment,
        }
    }

    /// Deterministically expands `B_0 ∈ R_p^{ν_{env} × ν_{env}}` and precomputes forward-NTT rows and transpose rows.
    pub(super) fn expand_recipient_public_matrix_impl(
        &self,
        params: ExpandRecipientMatrixParams,
        payload: ExpandRecipientMatrixPayload,
    ) -> ExpandRecipientMatrixReturn {
        if is_all_zero_bytes(&payload.matrix_seed_b) {
            return Err(MlweEnvelopePopError::ZeroMatrixSeed);
        }
        let nu_env = params.parameters.nu_env();
        let ring = params.parameters.payload_ring();
        let p_bytes = ring.modulus().to_le_bytes();
        let nu_bytes = u32::try_from(nu_env).unwrap_or(0).to_le_bytes();
        let cat_tag = params.parameters.security_category().tag();

        let mut rows = Vec::with_capacity(nu_env);
        let mut ntt_rows = Vec::with_capacity(nu_env);
        for row_idx in 0..nu_env {
            let row_u16 = u16::try_from(row_idx).unwrap_or(0).to_le_bytes();
            let mut row_polys = Vec::with_capacity(nu_env);
            let mut row_ntts = Vec::with_capacity(nu_env);
            for col_idx in 0..nu_env {
                let col_u16 = u16::try_from(col_idx).unwrap_or(0).to_le_bytes();
                let mut shake = Shake::v256();
                shake.update(MLWE_B0_DOMAIN_TAG);
                shake.update(&[cat_tag]);
                shake.update(&p_bytes);
                shake.update(&nu_bytes);
                shake.update(&payload.matrix_seed_b);
                shake.update(&row_u16);
                shake.update(&col_u16);
                let poly = sample_rp_polynomial_from_shake(&mut shake, ring)?;
                let ntt = self
                    .lattice_ring
                    .ntt_forward(
                        NttForwardParams { ring: ring.clone() },
                        NttForwardPayload { polynomial: &poly },
                    )
                    .map_err(MlweEnvelopePopError::LatticeRing)?
                    .ntt_polynomial;
                row_polys.push(poly);
                row_ntts.push(ntt);
            }
            rows.push(row_polys);
            ntt_rows.push(row_ntts);
        }

        let mut transpose_ntt_rows = Vec::with_capacity(nu_env);
        for col_idx in 0..nu_env {
            let mut col_ntts = Vec::with_capacity(nu_env);
            for row_ntts in &ntt_rows {
                if let Some(entry) = row_ntts.get(col_idx) {
                    col_ntts.push(entry.clone());
                }
            }
            transpose_ntt_rows.push(col_ntts);
        }

        Ok(ExpandRecipientMatrixSuccessReturn {
            matrix: MlweRecipientPublicMatrix {
                parameters: params.parameters,
                matrix_seed_b: payload.matrix_seed_b,
                rows,
                ntt_rows,
                transpose_ntt_rows,
            },
        })
    }

    /// Deterministically derives `(matrix_seed_b, s_B, e_B)` and emits compact `(matrix_seed_b, t_B)` and `s_B`.
    pub(super) fn generate_recipient_keypair_impl(
        &self,
        params: GenerateRecipientKeypairParams,
        payload: GenerateRecipientKeypairPayload<'_>,
    ) -> GenerateRecipientKeypairReturn {
        let seed_len = payload.keygen_seed.form_descriptor().declared_byte_length();
        validate_seed_and_context_bounds(seed_len, payload.transcript_context.len())?;

        let nu_env = params.parameters.nu_env();
        let ring = params.parameters.payload_ring().clone();
        let mut shake = Shake::v256();
        shake.update(MLWE_KEYGEN_DOMAIN_TAG);
        shake.update(&[params.parameters.security_category().tag()]);
        shake.update(&ring.modulus().to_le_bytes());
        shake.update(&u32::try_from(nu_env).unwrap_or(0).to_le_bytes());
        shake.update(
            &u32::try_from(payload.transcript_context.len())
                .unwrap_or(0)
                .to_le_bytes(),
        );
        shake.update(payload.transcript_context);
        let secret_seed_slice = payload.keygen_seed.expose_secret_bytes();
        shake.update(
            &u32::try_from(secret_seed_slice.len())
                .unwrap_or(0)
                .to_le_bytes(),
        );
        shake.update(secret_seed_slice);

        let mut matrix_seed_b = [0_u8; MLWE_MATRIX_SEED_B_BYTES];
        shake.squeeze(&mut matrix_seed_b);
        while is_all_zero_bytes(&matrix_seed_b) {
            shake.squeeze(&mut matrix_seed_b);
        }

        let public_matrix = self
            .expand_recipient_public_matrix_impl(
                ExpandRecipientMatrixParams {
                    parameters: params.parameters.clone(),
                },
                ExpandRecipientMatrixPayload { matrix_seed_b },
            )?
            .matrix;

        let mut s_b_polynomials = self
            .discrete_gaussian
            .sample_cbd2_vector(
                SampleCbd2VectorParams {
                    degree: CyclotomicDegree::Primary256,
                    polynomial_count: nu_env,
                    stream_counter: 0,
                },
                SampleCbd2VectorPayload {
                    seed: payload.keygen_seed,
                    domain_tag: KEYGEN_SB_SUBDOMAIN_TAG,
                    transcript_context: payload.transcript_context,
                },
            )
            .map_err(MlweEnvelopePopError::DiscreteGaussian)?
            .polynomials;

        // Guarantee non-zero s_B even on astronomically unlikely all-zero CBD_2 draws:
        if bool::from(ct_is_all_zero_signed_polys(&s_b_polynomials)) {
            scrub_signed_poly_vec(&mut s_b_polynomials);
            return Err(MlweEnvelopePopError::DegenerateZeroSecretKey);
        }

        let mut e_b_polynomials = match self.discrete_gaussian.sample_cbd2_vector(
            SampleCbd2VectorParams {
                degree: CyclotomicDegree::Primary256,
                polynomial_count: nu_env,
                stream_counter: 1,
            },
            SampleCbd2VectorPayload {
                seed: payload.keygen_seed,
                domain_tag: KEYGEN_EB_SUBDOMAIN_TAG,
                transcript_context: payload.transcript_context,
            },
        ) {
            Ok(ok) => ok.polynomials,
            Err(err) => {
                scrub_signed_poly_vec(&mut s_b_polynomials);
                return Err(MlweEnvelopePopError::DiscreteGaussian(err));
            }
        };

        let mut s_b_ntt = Vec::with_capacity(nu_env);
        for s_poly in &s_b_polynomials {
            let embedded = match self.lattice_ring.embed_signed(
                EmbedSignedParams { ring: ring.clone() },
                EmbedSignedPayload { polynomial: s_poly },
            ) {
                Ok(ok) => ok.polynomial,
                Err(err) => {
                    s_b_ntt.clear();
                    scrub_signed_poly_vec(&mut s_b_polynomials);
                    scrub_signed_poly_vec(&mut e_b_polynomials);
                    return Err(MlweEnvelopePopError::LatticeRing(err));
                }
            };
            let ntt = match self.lattice_ring.ntt_forward(
                NttForwardParams { ring: ring.clone() },
                NttForwardPayload {
                    polynomial: &embedded,
                },
            ) {
                Ok(ok) => ok.ntt_polynomial,
                Err(err) => {
                    s_b_ntt.clear();
                    scrub_signed_poly_vec(&mut s_b_polynomials);
                    scrub_signed_poly_vec(&mut e_b_polynomials);
                    return Err(MlweEnvelopePopError::LatticeRing(err));
                }
            };
            s_b_ntt.push(ntt);
        }

        let bit_width = ring.modulus_bits();
        let mut t_b_polynomials = Vec::with_capacity(nu_env);
        let mut public_vector_t_b = Vec::with_capacity(params.parameters.t_b_packed_bytes());
        for (col_idx, e_poly) in e_b_polynomials.iter().enumerate() {
            let bt_row = public_matrix
                .transpose_ntt_rows
                .get(col_idx)
                .map_or(&[][..], Vec::as_slice);
            let prod_ntt = match self.lattice_ring.ntt_inner_product(
                NttInnerProductParams { ring: ring.clone() },
                NttInnerProductPayload {
                    lhs: bt_row,
                    rhs: &s_b_ntt,
                },
            ) {
                Ok(ok) => ok.inner_product,
                Err(err) => {
                    s_b_ntt.clear();
                    scrub_signed_poly_vec(&mut s_b_polynomials);
                    scrub_signed_poly_vec(&mut e_b_polynomials);
                    return Err(MlweEnvelopePopError::LatticeRing(err));
                }
            };
            let bt_s = match self.lattice_ring.ntt_inverse(
                NttInverseParams { ring: ring.clone() },
                NttInversePayload {
                    ntt_polynomial: &prod_ntt,
                },
            ) {
                Ok(ok) => ok.polynomial,
                Err(err) => {
                    s_b_ntt.clear();
                    scrub_signed_poly_vec(&mut s_b_polynomials);
                    scrub_signed_poly_vec(&mut e_b_polynomials);
                    return Err(MlweEnvelopePopError::LatticeRing(err));
                }
            };
            let e_mod = match self.lattice_ring.embed_signed(
                EmbedSignedParams { ring: ring.clone() },
                EmbedSignedPayload { polynomial: e_poly },
            ) {
                Ok(ok) => ok.polynomial,
                Err(err) => {
                    s_b_ntt.clear();
                    scrub_signed_poly_vec(&mut s_b_polynomials);
                    scrub_signed_poly_vec(&mut e_b_polynomials);
                    return Err(MlweEnvelopePopError::LatticeRing(err));
                }
            };
            let t_b_col = match self.lattice_ring.add_mod(
                RingAddModParams { ring: ring.clone() },
                RingAddModPayload {
                    lhs: &bt_s,
                    rhs: &e_mod,
                },
            ) {
                Ok(ok) => ok.sum,
                Err(err) => {
                    s_b_ntt.clear();
                    scrub_signed_poly_vec(&mut s_b_polynomials);
                    scrub_signed_poly_vec(&mut e_b_polynomials);
                    return Err(MlweEnvelopePopError::LatticeRing(err));
                }
            };
            let packed_col = match self.lattice_ring.pack_bit_packed_polynomial(
                PackBitPackedPolynomialParams {
                    ring: ring.clone(),
                    bit_width,
                },
                PackBitPackedPolynomialPayload {
                    polynomial: &t_b_col,
                },
            ) {
                Ok(ok) => ok.bytes,
                Err(err) => {
                    s_b_ntt.clear();
                    scrub_signed_poly_vec(&mut s_b_polynomials);
                    scrub_signed_poly_vec(&mut e_b_polynomials);
                    return Err(MlweEnvelopePopError::LatticeRing(err));
                }
            };
            public_vector_t_b.extend_from_slice(&packed_col);
            t_b_polynomials.push(t_b_col);
        }
        s_b_ntt.clear();
        scrub_signed_poly_vec(&mut e_b_polynomials);

        let short_secret_s_b = match self.lattice_ring.pack_secret_polynomials(
            PackSecretPolynomialsParams {
                degree: CyclotomicDegree::Primary256,
                coefficient_bound: CBD2_ABS_BOUND,
                material_kind: SecretMaterialKind::RecipientEnvelopeSecret,
            },
            PackSecretPolynomialsPayload {
                polynomials: &s_b_polynomials,
            },
        ) {
            Ok(ok) => ok.secret_wrapper,
            Err(err) => {
                scrub_signed_poly_vec(&mut s_b_polynomials);
                return Err(MlweEnvelopePopError::LatticeRing(err));
            }
        };

        let public_key =
            match MlweRecipientPublicKey::try_new(MlweRecipientPublicKeyConstructorParams {
                parameters: params.parameters.clone(),
                matrix_seed_b,
                t_b_polynomials,
                public_vector_t_b,
            }) {
                Ok(pk) => pk,
                Err(err) => {
                    scrub_signed_poly_vec(&mut s_b_polynomials);
                    return Err(err);
                }
            };
        let secret_key =
            MlweRecipientSecretKey::try_new(MlweRecipientSecretKeyConstructorParams {
                parameters: params.parameters,
                s_b_polynomials,
                short_secret_s_b,
            })?;

        Ok(GenerateRecipientKeypairSuccessReturn {
            public_key,
            secret_key,
            public_matrix,
        })
    }

    /// Validates and unpacks `(matrix_seed_b, public_vector_t_b)` into [`MlweRecipientPublicKey`].
    pub(super) fn decode_recipient_public_key_impl(
        &self,
        params: DecodeRecipientPublicKeyParams,
        payload: DecodeRecipientPublicKeyPayload<'_>,
    ) -> DecodeRecipientPublicKeyReturn {
        if is_all_zero_bytes(&payload.matrix_seed_b) {
            return Err(MlweEnvelopePopError::ZeroMatrixSeed);
        }
        let expected_bytes = params.parameters.t_b_packed_bytes();
        if payload.public_vector_t_b.len() != expected_bytes {
            return Err(MlweEnvelopePopError::PackedByteLengthMismatch {
                component: MlwePackedComponent::PublicVectorTb,
                expected_bytes,
                actual_bytes: payload.public_vector_t_b.len(),
            });
        }
        let ring = params.parameters.payload_ring();
        let bit_width = ring.modulus_bits();
        let per_poly_bytes = poly_packed_bytes_d256(bit_width)
            .ok_or(MlweEnvelopePopError::PopAbdlopConfigurationInvalid)?;
        let mut t_b_polynomials = Vec::with_capacity(params.parameters.nu_env());
        for chunk in payload.public_vector_t_b.chunks_exact(per_poly_bytes) {
            let poly = self
                .lattice_ring
                .unpack_bit_packed_polynomial(
                    UnpackBitPackedPolynomialParams {
                        ring: ring.clone(),
                        bit_width,
                    },
                    UnpackBitPackedPolynomialPayload { bytes: chunk },
                )
                .map_err(MlweEnvelopePopError::LatticeRing)?
                .polynomial;
            t_b_polynomials.push(poly);
        }
        if is_all_zero_ring_polys(&t_b_polynomials) {
            return Err(MlweEnvelopePopError::DegenerateZeroPublicKey);
        }
        let public_key =
            MlweRecipientPublicKey::try_new(MlweRecipientPublicKeyConstructorParams {
                parameters: params.parameters,
                matrix_seed_b: payload.matrix_seed_b,
                t_b_polynomials,
                public_vector_t_b: payload.public_vector_t_b.to_vec(),
            })?;
        Ok(DecodeRecipientPublicKeySuccessReturn { public_key })
    }

    /// Validates and unpacks `payload.short_secret_s_b` into [`MlweRecipientSecretKey`].
    pub(super) fn decode_recipient_secret_key_impl(
        &self,
        params: DecodeRecipientSecretKeyParams,
        payload: DecodeRecipientSecretKeyPayload<'_>,
    ) -> DecodeRecipientSecretKeyReturn {
        let mut s_b_polynomials = self
            .lattice_ring
            .unpack_secret_polynomials(
                UnpackSecretPolynomialsParams {
                    degree: CyclotomicDegree::Primary256,
                    polynomial_count: params.parameters.nu_env(),
                    coefficient_bound: CBD2_ABS_BOUND,
                    expected_material_kind: SecretMaterialKind::RecipientEnvelopeSecret,
                },
                UnpackSecretPolynomialsPayload {
                    secret_wrapper: payload.short_secret_s_b,
                },
            )
            .map_err(MlweEnvelopePopError::LatticeRing)?
            .polynomials;
        if bool::from(ct_is_all_zero_signed_polys(&s_b_polynomials)) {
            scrub_signed_poly_vec(&mut s_b_polynomials);
            return Err(MlweEnvelopePopError::DegenerateZeroSecretKey);
        }
        let secret_key =
            MlweRecipientSecretKey::try_new(MlweRecipientSecretKeyConstructorParams {
                parameters: params.parameters,
                s_b_polynomials,
                short_secret_s_b: payload.short_secret_s_b.clone(),
            })?;
        Ok(DecodeRecipientSecretKeySuccessReturn { secret_key })
    }
}
