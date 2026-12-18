//! `SHAKE256` `G_FO` derandomized capsule noise expansion, message encoding/decoding, and `KMAC256` key derivation
//! subroutines for [`super::C12MpKemEngine`].

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use protocol_products::capsule_and_key_forms::C12_MP_ENCAPSULATED_KEY_BYTES;
use tiny_keccak::{Hasher, Kmac, Shake, Xof};
use zeroize::Zeroize;

use crate::discrete_gaussian::{
    IDiscreteGaussianCapability, MIN_SAMPLER_SEED_BYTE_LENGTH, SampleCbd2PolynomialParams,
    SampleCbd2PolynomialPayload, SampleCbd2VectorParams, SampleCbd2VectorPayload,
    SampleGaussianPolynomialParams, SampleGaussianPolynomialPayload, SampleGaussianVectorParams,
    SampleGaussianVectorPayload,
};
use crate::mp12_trapdoor::IMp12TrapdoorCapability;
use crate::ntt_ring::{
    CyclotomicDegree, EmbedSignedParams, EmbedSignedPayload, ILatticeRingCapability,
    NttForwardParams, NttForwardPayload, NttInnerProductParams, NttInnerProductPayload,
    NttInverseParams, NttInversePayload, NttPolynomial, PrimeRingDescriptor, RING_DEGREE_PRIMARY,
    RingAddModParams, RingAddModPayload, RingPolynomial, RingPolynomialConstructorParams,
    SignedPolynomial,
};

use super::interface::{
    C12_MP_FO_SEED_BYTES_1BIT, C12_MP_FO_SEED_BYTES_2BIT, C12_MP_G_FO_DOMAIN,
    C12_MP_KMAC_CUSTOMIZATION, C12MpCapsuleNoiseDistribution, C12MpEncapsulatedKey,
    C12MpEncapsulatedKeyConstructorParams, C12MpKemError, C12MpParameterDescriptor,
    C12MpPublicParameters, FoDeterministicCapsuleOutput, FoExpandedNoise,
    InternalEncapsulatedKeyReturn, InternalFoCapsuleReturn, InternalFoNoiseReturn,
    InternalRingPolyReturn, PackedC12MpCapsule,
};
use super::interface_ops::C12MpKemEngine;
use super::setup_and_check::sample_uniform_ring_poly_from_shake;

fn encode_fo_seed_polynomial(
    ring: &PrimeRingDescriptor,
    mu_seed: &[u8],
    bits_per_coeff: u32,
) -> InternalRingPolyReturn {
    let modulus = ring.modulus();
    let mut coefficients = Vec::with_capacity(RING_DEGREE_PRIMARY);
    if bits_per_coeff == 1 {
        let half_p = modulus.saturating_sub(1).wrapping_shr(1);
        for idx in 0..RING_DEGREE_PRIMARY {
            let byte_idx = idx.wrapping_shr(3);
            let bit_shift = u32::try_from(idx & 7).unwrap_or(0);
            let byte_val = *mu_seed.get(byte_idx).unwrap_or(&0);
            let bit = u64::from(byte_val.wrapping_shr(bit_shift) & 1);
            coefficients.push(bit.saturating_mul(half_p));
        }
    } else {
        for idx in 0..RING_DEGREE_PRIMARY {
            let byte_idx = idx.wrapping_shr(2);
            let bit_shift = u32::try_from((idx & 3).saturating_mul(2)).unwrap_or(0);
            let byte_val = *mu_seed.get(byte_idx).unwrap_or(&0);
            let sym = u128::from(byte_val.wrapping_shr(bit_shift) & 0b11);
            let scaled = sym
                .saturating_mul(2)
                .saturating_mul(u128::from(modulus))
                .saturating_add(4)
                .wrapping_shr(3);
            coefficients.push(u64::try_from(scaled).unwrap_or(0));
        }
    }
    RingPolynomial::try_new(RingPolynomialConstructorParams {
        ring: ring.clone(),
        coefficients,
    })
    .map_err(C12MpKemError::LatticeRing)
}

pub(super) fn decode_fo_seed_from_noisy_residue(
    w_mod: &RingPolynomial,
    modulus: u64,
    bits_per_coeff: u32,
) -> Vec<u8> {
    let two_p = u128::from(modulus).saturating_mul(2).max(1);
    if bits_per_coeff == 1 {
        let mut mu_hat = vec![0_u8; C12_MP_FO_SEED_BYTES_1BIT];
        for (idx, &r) in w_mod
            .coefficients()
            .iter()
            .enumerate()
            .take(RING_DEGREE_PRIMARY)
        {
            let numer = u128::from(r)
                .saturating_mul(4)
                .saturating_add(u128::from(modulus));
            let bit = u8::try_from(numer.checked_div(two_p).unwrap_or(0) & 1).unwrap_or(0);
            let byte_idx = idx.wrapping_shr(3);
            let bit_shift = u32::try_from(idx & 7).unwrap_or(0);
            if let Some(dst) = mu_hat.get_mut(byte_idx) {
                *dst |= bit.wrapping_shl(bit_shift);
            }
        }
        mu_hat
    } else {
        let mut mu_hat = vec![0_u8; C12_MP_FO_SEED_BYTES_2BIT];
        for (idx, &r) in w_mod
            .coefficients()
            .iter()
            .enumerate()
            .take(RING_DEGREE_PRIMARY)
        {
            let numer = u128::from(r)
                .saturating_mul(8)
                .saturating_add(u128::from(modulus));
            let sym = u8::try_from(numer.checked_div(two_p).unwrap_or(0) & 0b11).unwrap_or(0);
            let byte_idx = idx.wrapping_shr(2);
            let bit_shift = u32::try_from((idx & 3).saturating_mul(2)).unwrap_or(0);
            if let Some(dst) = mu_hat.get_mut(byte_idx) {
                *dst |= sym.wrapping_shl(bit_shift);
            }
        }
        mu_hat
    }
}

pub(super) fn derive_kmac256_encapsulated_key(
    descriptor: &C12MpParameterDescriptor,
    pp_binding_digest: &[u8; 64],
    packed_capsule: &PackedC12MpCapsule,
    capsule_context: &[u8],
    mu_seed: &[u8],
) -> InternalEncapsulatedKeyReturn {
    let mut kmac = Kmac::v256(mu_seed, C12_MP_KMAC_CUSTOMIZATION);
    kmac.update(pp_binding_digest);
    kmac.update(
        &u64::try_from(packed_capsule.c_a_bytes.len())
            .unwrap_or(0)
            .to_le_bytes(),
    );
    kmac.update(&packed_capsule.c_a_bytes);
    kmac.update(
        &u64::try_from(packed_capsule.c_u_bytes.len())
            .unwrap_or(0)
            .to_le_bytes(),
    );
    kmac.update(&packed_capsule.c_u_bytes);
    kmac.update(
        &u64::try_from(capsule_context.len())
            .unwrap_or(0)
            .to_le_bytes(),
    );
    kmac.update(capsule_context);

    let mut key_arr = [0_u8; C12_MP_ENCAPSULATED_KEY_BYTES];
    kmac.finalize(&mut key_arr);
    let key_vec = key_arr.to_vec();
    key_arr.zeroize();

    let key_material = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: C12_MP_ENCAPSULATED_KEY_BYTES,
        },
        secret_bytes: key_vec,
    })
    .map_err(C12MpKemError::SecretWrapper)?;
    C12MpEncapsulatedKey::try_new(C12MpEncapsulatedKeyConstructorParams {
        descriptor: descriptor.clone(),
        key_material,
    })
}

pub(super) fn derive_fo_mu_seed(
    coin_bytes: &[u8],
    pp_binding_digest: &[u8; 64],
    domain_tag: &[u8],
    capsule_context: &[u8],
    fo_seed_len: usize,
) -> Vec<u8> {
    let mut shake = Shake::v256();
    shake.update(b"CT-C12-MP-ENCAPS-MU-V1");
    shake.update(pp_binding_digest);
    shake.update(&u64::try_from(domain_tag.len()).unwrap_or(0).to_le_bytes());
    shake.update(domain_tag);
    shake.update(
        &u64::try_from(capsule_context.len())
            .unwrap_or(0)
            .to_le_bytes(),
    );
    shake.update(capsule_context);
    shake.update(&u64::try_from(coin_bytes.len()).unwrap_or(0).to_le_bytes());
    shake.update(coin_bytes);
    let mut mu = vec![0_u8; fo_seed_len];
    shake.squeeze(&mut mu);
    mu
}

impl<R, G, T> C12MpKemEngine<R, G, T>
where
    R: ILatticeRingCapability,
    G: IDiscreteGaussianCapability,
    T: IMp12TrapdoorCapability,
{
    fn expand_g_fo_noise(
        &self,
        public_parameters: &C12MpPublicParameters,
        capsule_context: &[u8],
        mu_seed: &[u8],
    ) -> InternalFoNoiseReturn {
        let desc = public_parameters.descriptor();
        let gad = desc.gadget_descriptor();
        let ring = gad.ring().clone();
        let nu = gad.module_rank();
        let mu0 = gad.base_columns();

        let mut shake = Shake::v256();
        shake.update(C12_MP_G_FO_DOMAIN);
        shake.update(public_parameters.pp_binding_digest());
        shake.update(
            &u64::try_from(capsule_context.len())
                .unwrap_or(0)
                .to_le_bytes(),
        );
        shake.update(capsule_context);
        shake.update(&u64::try_from(mu_seed.len()).unwrap_or(0).to_le_bytes());
        shake.update(mu_seed);

        let mut sampler_seed_bytes = vec![0_u8; MIN_SAMPLER_SEED_BYTE_LENGTH];
        shake.squeeze(&mut sampler_seed_bytes);
        let sampler_seed = SecretWrapper::try_new(SecretWrapperConstructorParams {
            form_descriptor: SecretFormDescriptor::EntropyDraw {
                declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
            },
            secret_bytes: sampler_seed_bytes,
        })
        .map_err(C12MpKemError::SecretWrapper)?;

        match desc.capsule_noise() {
            C12MpCapsuleNoiseDistribution::UniformSecretGaussianNoise { x0_width, x1_width } => {
                let mut s_ring = Vec::with_capacity(nu);
                for _ in 0..nu {
                    s_ring.push(sample_uniform_ring_poly_from_shake(&mut shake, &ring)?);
                }
                let x0 = self
                    .gaussian_capability
                    .sample_gaussian_vector(
                        SampleGaussianVectorParams {
                            degree: CyclotomicDegree::Primary256,
                            width: x0_width,
                            polynomial_count: mu0,
                            stream_counter: 0,
                        },
                        SampleGaussianVectorPayload {
                            seed: &sampler_seed,
                            domain_tag: b"CT-C12-MP-GFO-X0-V1",
                            transcript_context: capsule_context,
                        },
                    )
                    .map_err(|e| {
                        s_ring.clear();
                        C12MpKemError::DiscreteGaussian(e)
                    })?
                    .polynomials;
                let x1 = self
                    .gaussian_capability
                    .sample_gaussian_vector(
                        SampleGaussianVectorParams {
                            degree: CyclotomicDegree::Primary256,
                            width: x1_width,
                            polynomial_count: 2,
                            stream_counter: 1,
                        },
                        SampleGaussianVectorPayload {
                            seed: &sampler_seed,
                            domain_tag: b"CT-C12-MP-GFO-X1-V1",
                            transcript_context: capsule_context,
                        },
                    )
                    .map_err(|e| {
                        s_ring.clear();
                        C12MpKemError::DiscreteGaussian(e)
                    })?
                    .polynomials;
                let x_prime = self
                    .gaussian_capability
                    .sample_gaussian_polynomial(
                        SampleGaussianPolynomialParams {
                            degree: CyclotomicDegree::Primary256,
                            width: x0_width,
                            stream_counter: 2,
                        },
                        SampleGaussianPolynomialPayload {
                            seed: &sampler_seed,
                            domain_tag: b"CT-C12-MP-GFO-XPRIME-V1",
                            transcript_context: capsule_context,
                        },
                    )
                    .map_err(|e| {
                        s_ring.clear();
                        C12MpKemError::DiscreteGaussian(e)
                    })?
                    .polynomial;
                Ok(FoExpandedNoise {
                    s_ring,
                    x0,
                    x1,
                    x_prime,
                })
            }
            C12MpCapsuleNoiseDistribution::Cbd2SecretAndNoise => {
                let s_signed = self
                    .gaussian_capability
                    .sample_cbd2_vector(
                        SampleCbd2VectorParams {
                            degree: CyclotomicDegree::Primary256,
                            polynomial_count: nu,
                            stream_counter: 0,
                        },
                        SampleCbd2VectorPayload {
                            seed: &sampler_seed,
                            domain_tag: b"CT-C12-MP-GFO-CBD-S-V1",
                            transcript_context: capsule_context,
                        },
                    )
                    .map_err(C12MpKemError::DiscreteGaussian)?
                    .polynomials;
                let mut s_ring = Vec::with_capacity(nu);
                for poly in &s_signed {
                    let emb = self
                        .ring_capability
                        .embed_signed(
                            EmbedSignedParams { ring: ring.clone() },
                            EmbedSignedPayload { polynomial: poly },
                        )
                        .map_err(C12MpKemError::LatticeRing)?
                        .polynomial;
                    s_ring.push(emb);
                }
                drop(s_signed);

                let x0 = self
                    .gaussian_capability
                    .sample_cbd2_vector(
                        SampleCbd2VectorParams {
                            degree: CyclotomicDegree::Primary256,
                            polynomial_count: mu0,
                            stream_counter: 1,
                        },
                        SampleCbd2VectorPayload {
                            seed: &sampler_seed,
                            domain_tag: b"CT-C12-MP-GFO-CBD-X0-V1",
                            transcript_context: capsule_context,
                        },
                    )
                    .map_err(C12MpKemError::DiscreteGaussian)?
                    .polynomials;
                let x1 = self
                    .gaussian_capability
                    .sample_cbd2_vector(
                        SampleCbd2VectorParams {
                            degree: CyclotomicDegree::Primary256,
                            polynomial_count: 2,
                            stream_counter: 2,
                        },
                        SampleCbd2VectorPayload {
                            seed: &sampler_seed,
                            domain_tag: b"CT-C12-MP-GFO-CBD-X1-V1",
                            transcript_context: capsule_context,
                        },
                    )
                    .map_err(C12MpKemError::DiscreteGaussian)?
                    .polynomials;
                let x_prime = self
                    .gaussian_capability
                    .sample_cbd2_polynomial(
                        SampleCbd2PolynomialParams {
                            degree: CyclotomicDegree::Primary256,
                            stream_counter: 3,
                        },
                        SampleCbd2PolynomialPayload {
                            seed: &sampler_seed,
                            domain_tag: b"CT-C12-MP-GFO-CBD-XPRIME-V1",
                            transcript_context: capsule_context,
                        },
                    )
                    .map_err(C12MpKemError::DiscreteGaussian)?
                    .polynomial;
                Ok(FoExpandedNoise {
                    s_ring,
                    x0,
                    x1,
                    x_prime,
                })
            }
        }
    }

    fn eval_col_dot_s_plus_noise<'a, I>(
        &self,
        ring: &PrimeRingDescriptor,
        col_entries: I,
        s_ntt: &[NttPolynomial],
        noise_poly: &SignedPolynomial,
    ) -> InternalRingPolyReturn
    where
        I: IntoIterator<Item = &'a RingPolynomial>,
    {
        let mut col_ntt: Vec<NttPolynomial> = Vec::with_capacity(s_ntt.len());
        for entry in col_entries {
            let fwd = self
                .ring_capability
                .ntt_forward(
                    NttForwardParams { ring: ring.clone() },
                    NttForwardPayload { polynomial: entry },
                )
                .map_err(C12MpKemError::LatticeRing)?
                .ntt_polynomial;
            col_ntt.push(fwd);
        }
        let ip_ntt = self
            .ring_capability
            .ntt_inner_product(
                NttInnerProductParams { ring: ring.clone() },
                NttInnerProductPayload {
                    lhs: &col_ntt,
                    rhs: s_ntt,
                },
            )
            .map_err(C12MpKemError::LatticeRing)?
            .inner_product;
        let prod = self
            .ring_capability
            .ntt_inverse(
                NttInverseParams { ring: ring.clone() },
                NttInversePayload {
                    ntt_polynomial: &ip_ntt,
                },
            )
            .map_err(C12MpKemError::LatticeRing)?
            .polynomial;
        let x_emb = self
            .ring_capability
            .embed_signed(
                EmbedSignedParams { ring: ring.clone() },
                EmbedSignedPayload {
                    polynomial: noise_poly,
                },
            )
            .map_err(C12MpKemError::LatticeRing)?
            .polynomial;
        self.ring_capability
            .add_mod(
                RingAddModParams { ring: ring.clone() },
                RingAddModPayload {
                    lhs: &prod,
                    rhs: &x_emb,
                },
            )
            .map(|r| r.sum)
            .map_err(C12MpKemError::LatticeRing)
    }

    pub(super) fn synthesize_fo_capsule(
        &self,
        public_parameters: &C12MpPublicParameters,
        capsule_context: &[u8],
        mu_seed: &[u8],
    ) -> InternalFoCapsuleReturn {
        let mut noise = self.expand_g_fo_noise(public_parameters, capsule_context, mu_seed)?;
        let desc = public_parameters.descriptor();
        let gad = desc.gadget_descriptor();
        let ring = gad.ring().clone();
        let nu = gad.module_rank();
        let w = gad.gadget_columns();
        let mu0 = gad.base_columns();
        let mu = gad.extended_columns();

        let mut s_ntt: Vec<NttPolynomial> = Vec::with_capacity(nu);
        for s_poly in &noise.s_ring {
            let ntt = self
                .ring_capability
                .ntt_forward(
                    NttForwardParams { ring: ring.clone() },
                    NttForwardPayload { polynomial: s_poly },
                )
                .map_err(C12MpKemError::LatticeRing)?
                .ntt_polynomial;
            s_ntt.push(ntt);
        }

        let mut raw_c_a: Vec<RingPolynomial> = Vec::with_capacity(mu);
        for row_idx in 0..nu {
            let x_emb = self
                .ring_capability
                .embed_signed(
                    EmbedSignedParams { ring: ring.clone() },
                    EmbedSignedPayload {
                        polynomial: &noise.x0[row_idx],
                    },
                )
                .map_err(C12MpKemError::LatticeRing)?
                .polynomial;
            let sum = self
                .ring_capability
                .add_mod(
                    RingAddModParams { ring: ring.clone() },
                    RingAddModPayload {
                        lhs: &noise.s_ring[row_idx],
                        rhs: &x_emb,
                    },
                )
                .map_err(C12MpKemError::LatticeRing)?
                .sum;
            raw_c_a.push(sum);
        }

        let parity_matrix = public_parameters.parity_matrix();
        for col_idx in 0..nu {
            let col_iter = (0..nu).map(|r| &parity_matrix.a_bar_prime_rows()[r][col_idx]);
            raw_c_a.push(self.eval_col_dot_s_plus_noise(
                &ring,
                col_iter,
                &s_ntt,
                &noise.x0[nu.saturating_add(col_idx)],
            )?);
        }

        let two_nu = gad.semi_random_columns();
        for col_idx in 0..w {
            let col_iter = (0..nu).map(|r| &parity_matrix.a_gadget_rows()[r][col_idx]);
            raw_c_a.push(self.eval_col_dot_s_plus_noise(
                &ring,
                col_iter,
                &s_ntt,
                &noise.x0[two_nu.saturating_add(col_idx)],
            )?);
        }

        let a1_cols = public_parameters.public_hint().a1_columns();
        for (hint_idx, a1_col) in a1_cols.iter().enumerate().take(2) {
            raw_c_a.push(self.eval_col_dot_s_plus_noise(
                &ring,
                a1_col.iter().take(nu),
                &s_ntt,
                &noise.x1[hint_idx],
            )?);
        }

        let u_s_xp = self.eval_col_dot_s_plus_noise(
            &ring,
            public_parameters.target_syndrome_u().iter().take(nu),
            &s_ntt,
            &noise.x_prime,
        )?;
        let encoded_mu = encode_fo_seed_polynomial(
            &ring,
            mu_seed,
            desc.capsule_noise().message_bits_per_coeff(),
        )?;
        let raw_c_u = self
            .ring_capability
            .add_mod(
                RingAddModParams { ring: ring.clone() },
                RingAddModPayload {
                    lhs: &u_s_xp,
                    rhs: &encoded_mu,
                },
            )
            .map_err(C12MpKemError::LatticeRing)?
            .sum;

        s_ntt.clear();
        noise.s_ring.clear();
        noise.x0.clear();
        noise.x1.clear();

        let comp = desc.capsule_compression();
        let mut c_a_bytes = Vec::with_capacity(comp.packed_c_a_byte_length());
        let mut c_u_bytes = Vec::with_capacity(comp.packed_c_u_byte_length());
        let mut c_a = Vec::with_capacity(mu);
        for (idx, poly) in raw_c_a.iter().enumerate() {
            let bw = if idx < mu0 {
                comp.c0_base_bits()
            } else {
                comp.c0_hint_bits()
            };
            c_a.push(self.compress_and_pack_ring_poly(&ring, poly, bw, &mut c_a_bytes)?);
        }
        let c_u =
            self.compress_and_pack_ring_poly(&ring, &raw_c_u, comp.cu_bits(), &mut c_u_bytes)?;

        Ok(FoDeterministicCapsuleOutput {
            c_a,
            c_u,
            packed: PackedC12MpCapsule {
                c_a_bytes,
                c_u_bytes,
            },
        })
    }
}
