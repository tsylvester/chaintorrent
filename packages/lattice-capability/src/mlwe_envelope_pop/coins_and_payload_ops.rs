//! `E81` `I_ν`-omitted `A_{str}` stream-matrix expansion, `MlweSampledWrapCoins` sampling/packing/unpacking,
//! scoped `SingleUseWrapper` wrap-coin custody and non-consuming receipt inspection, and `C12-MP` `e_{rest}` codecs.

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapper, SecretWrapperConstructorParams,
};
use boundary_wrappers::single_use_wrapper::{
    ReceiptInspectionParams, SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParams,
};
use subtle::{Choice, ConditionallySelectable};
use tiny_keccak::{Hasher, Shake};
use zeroize::Zeroize;

use crate::abdlop_commitment::IAbdlopCommitmentCapability;
use crate::discrete_gaussian::{
    CBD2_ABS_BOUND, IDiscreteGaussianCapability, SampleCbd2PolynomialParams,
    SampleCbd2PolynomialPayload, SampleCbd2VectorParams, SampleCbd2VectorPayload,
    SampleUniformTernaryVectorParams, SampleUniformTernaryVectorPayload, TERNARY_ABS_BOUND,
};
use crate::ntt_ring::{
    CyclotomicDegree, ILatticeRingCapability, NttForwardParams, NttForwardPayload,
    PackSecretPolynomialsParams, PackSecretPolynomialsPayload, RING_DEGREE_PRIMARY,
    SignedPolynomial, SignedPolynomialConstructorParams, UnpackSecretPolynomialsParams,
    UnpackSecretPolynomialsPayload,
};

use super::descriptors::{ct_is_all_zero_signed_polys, is_all_zero_bytes, scrub_signed_poly_vec};
use super::interface::{
    MLWE_A_STR_DOMAIN_TAG, MlweEnvelopePopEngine, MlweEnvelopePopError, MlwePackedComponent,
    MlweSampledWrapCoins, MlweSampledWrapCoinsConstructorParams, MlweStreamMatrix,
    MlweUnmaskedCredential, MlweUnmaskedCredentialConstructorParams,
};
use super::interface_envelope_ops::{
    EncodeSingleUseWrapCoinsParams, EncodeSingleUseWrapCoinsPayload,
    EncodeSingleUseWrapCoinsReturn, EncodeSingleUseWrapCoinsSuccessReturn,
    ExpandStreamMatrixParams, ExpandStreamMatrixPayload, ExpandStreamMatrixReturn,
    ExpandStreamMatrixSuccessReturn, InspectSingleUseWrapCoinsParams,
    InspectSingleUseWrapCoinsPayload, InspectSingleUseWrapCoinsReturn,
    InspectSingleUseWrapCoinsSuccessReturn, PackCredentialERestParams, PackCredentialERestPayload,
    PackCredentialERestReturn, PackCredentialERestSuccessReturn, PackWrapCoinsParams,
    PackWrapCoinsPayload, PackWrapCoinsReturn, PackWrapCoinsSuccessReturn, SampleWrapCoinsParams,
    SampleWrapCoinsPayload, SampleWrapCoinsReturn, SampleWrapCoinsSuccessReturn,
    UnpackCredentialERestParams, UnpackCredentialERestPayload, UnpackCredentialERestReturn,
    UnpackCredentialERestSuccessReturn, UnpackWrapCoinsParams, UnpackWrapCoinsPayload,
    UnpackWrapCoinsReturn, UnpackWrapCoinsSuccessReturn,
};
use super::keygen_ops::{sample_rp_polynomial_from_shake, validate_seed_and_context_bounds};
use super::parameter_set::{poly_packed_bytes_d256, required_signed_bit_width_u64};

const COINS_SEPH_SUBDOMAIN_TAG: &[u8] = b"CT-MLWE-ENVELOPE-COINS-SEPH-V1";
const COINS_RKEM0_SUBDOMAIN_TAG: &[u8] = b"CT-MLWE-ENVELOPE-COINS-RKEM0-V1";
const COINS_EKEM0_SUBDOMAIN_TAG: &[u8] = b"CT-MLWE-ENVELOPE-COINS-EKEM0-V1";
const COINS_EKEM1_SUBDOMAIN_TAG: &[u8] = b"CT-MLWE-ENVELOPE-COINS-EKEM1-V1";
const COINS_ESTR_SUBDOMAIN_TAG: &[u8] = b"CT-MLWE-ENVELOPE-COINS-ESTR-V1";

/// Unpacks `poly_count` exact-byte-aligned ascending little-endian biased signed polynomials in constant time.
fn ct_unpack_biased_signed_polys(
    bytes: &[u8],
    poly_count: usize,
    max_abs_bound: u64,
    bit_width: u32,
    base_poly_index: usize,
) -> Result<Vec<SignedPolynomial>, MlweEnvelopePopError> {
    let mask: u128 = 1_u128.wrapping_shl(bit_width).saturating_sub(1);
    let max_biased = max_abs_bound.saturating_mul(2);
    let bound_i128 = i128::from(max_abs_bound);

    let mut found_violation = Choice::from(0_u8);
    let mut first_poly_idx: u64 = 0;
    let mut first_coeff_idx: u64 = 0;

    let mut acc: u128 = 0;
    let mut acc_bits: u32 = 0;
    let mut byte_iter = bytes.iter();
    let mut out = Vec::with_capacity(poly_count);

    for offset_idx in 0..poly_count {
        let poly_idx_u64 = u64::try_from(base_poly_index.saturating_add(offset_idx)).unwrap_or(0);
        let mut coeffs = Vec::with_capacity(RING_DEGREE_PRIMARY);
        for coeff_idx in 0..RING_DEGREE_PRIMARY {
            while acc_bits < bit_width {
                let next_byte = u128::from(byte_iter.next().copied().unwrap_or(0));
                acc |= next_byte.wrapping_shl(acc_bits);
                acc_bits = acc_bits.saturating_add(8);
            }
            let raw_u64 = u64::try_from(acc & mask).unwrap_or(0);
            acc = acc.wrapping_shr(bit_width);
            acc_bits = acc_bits.saturating_sub(bit_width);

            let coeff_idx_u64 = u64::try_from(coeff_idx).unwrap_or(0);
            let (_, borrow) = max_biased.overflowing_sub(raw_u64);
            let exceeds = Choice::from(u8::from(borrow));
            let take_first = exceeds & (!found_violation);
            first_poly_idx = u64::conditional_select(&first_poly_idx, &poly_idx_u64, take_first);
            first_coeff_idx = u64::conditional_select(&first_coeff_idx, &coeff_idx_u64, take_first);
            found_violation |= exceeds;

            let safe_raw = u64::conditional_select(&raw_u64, &max_abs_bound, exceeds);
            let unbiased = i128::from(safe_raw).wrapping_sub(bound_i128);
            coeffs.push(i64::try_from(unbiased).unwrap_or(0));
        }
        match SignedPolynomial::try_new(SignedPolynomialConstructorParams {
            degree: CyclotomicDegree::Primary256,
            coefficients: coeffs,
        }) {
            Ok(poly) => out.push(poly),
            Err(err) => {
                acc.zeroize();
                scrub_signed_poly_vec(&mut out);
                return Err(MlweEnvelopePopError::LatticeRing(err));
            }
        }
    }
    acc.zeroize();

    if bool::from(found_violation) {
        scrub_signed_poly_vec(&mut out);
        return Err(MlweEnvelopePopError::SecretCoefficientOutOfBounds {
            polynomial_index: usize::try_from(first_poly_idx).unwrap_or(0),
            coefficient_index: usize::try_from(first_coeff_idx).unwrap_or(0),
            max_abs_bound,
        });
    }
    Ok(out)
}

fn unpack_wrap_coins_from_bytes(
    parameters: &super::interface::MlweEnvelopeParameterSet,
    secret_bytes: &[u8],
) -> Result<MlweSampledWrapCoins, MlweEnvelopePopError> {
    let nu_env = parameters.nu_env();
    let e_rest_len = parameters.e_rest_len();
    let ternary_bits = required_signed_bit_width_u64(TERNARY_ABS_BOUND);
    let cbd2_bits = required_signed_bit_width_u64(CBD2_ABS_BOUND);
    let ternary_poly_bytes = poly_packed_bytes_d256(ternary_bits)
        .ok_or(MlweEnvelopePopError::PopAbdlopConfigurationInvalid)?;
    let s_eph_byte_len = nu_env.saturating_mul(ternary_poly_bytes);
    let Some((s_eph_slice, cbd2_slice)) = secret_bytes.split_at_checked(s_eph_byte_len) else {
        return Err(MlweEnvelopePopError::PackedByteLengthMismatch {
            component: MlwePackedComponent::WrapCoins,
            expected_bytes: parameters.wrap_coins_packed_bytes(),
            actual_bytes: secret_bytes.len(),
        });
    };

    let mut s_eph =
        ct_unpack_biased_signed_polys(s_eph_slice, nu_env, TERNARY_ABS_BOUND, ternary_bits, 0)?;
    let total_cbd2_polys = nu_env
        .saturating_mul(2)
        .saturating_add(1)
        .saturating_add(e_rest_len);
    let mut cbd2_polys = match ct_unpack_biased_signed_polys(
        cbd2_slice,
        total_cbd2_polys,
        CBD2_ABS_BOUND,
        cbd2_bits,
        nu_env,
    ) {
        Ok(polys) => polys,
        Err(err) => {
            scrub_signed_poly_vec(&mut s_eph);
            return Err(err);
        }
    };

    let mut iter = cbd2_polys.drain(..);
    let r_kem_0: Vec<_> = iter.by_ref().take(nu_env).collect();
    let e_kem_0: Vec<_> = iter.by_ref().take(nu_env).collect();
    let Some(e_kem_1) = iter.next() else {
        scrub_signed_poly_vec(&mut s_eph);
        return Err(MlweEnvelopePopError::VectorLengthMismatch {
            expected_length: 1,
            actual_length: 0,
        });
    };
    let e_str: Vec<_> = iter.collect();
    drop(cbd2_polys);

    MlweSampledWrapCoins::try_new(MlweSampledWrapCoinsConstructorParams {
        parameters: parameters.clone(),
        s_eph,
        r_kem_0,
        e_kem_0,
        e_kem_1,
        e_str,
    })
}

impl<R, G, A> MlweEnvelopePopEngine<R, G, A>
where
    R: ILatticeRingCapability,
    G: IDiscreteGaussianCapability,
    A: IAbdlopCommitmentCapability,
{
    /// Deterministically expands `A_{str} ∈ R_p^{e\_rest\_len × ν_{env}}` and precomputes forward-NTT rows.
    pub(super) fn expand_stream_matrix_impl(
        &self,
        params: ExpandStreamMatrixParams,
        payload: ExpandStreamMatrixPayload,
    ) -> ExpandStreamMatrixReturn {
        if is_all_zero_bytes(&payload.parameter_set_digest) {
            return Err(MlweEnvelopePopError::ZeroParameterSetDigest);
        }
        if is_all_zero_bytes(&payload.matrix_seed_b) {
            return Err(MlweEnvelopePopError::ZeroMatrixSeed);
        }
        let nu_env = params.parameters.nu_env();
        let e_rest_len = params.parameters.e_rest_len();
        let ring = params.parameters.payload_ring();
        let p_bytes = ring.modulus().to_le_bytes();
        let erest_bytes = u32::try_from(e_rest_len).unwrap_or(0).to_le_bytes();
        let nu_bytes = u32::try_from(nu_env).unwrap_or(0).to_le_bytes();
        let cat_tag = params.parameters.security_category().tag();

        let mut rows = Vec::with_capacity(e_rest_len);
        let mut ntt_rows = Vec::with_capacity(e_rest_len);
        for row_idx in 0..e_rest_len {
            let row_u16 = u16::try_from(row_idx).unwrap_or(0).to_le_bytes();
            let mut row_polys = Vec::with_capacity(nu_env);
            let mut row_ntts = Vec::with_capacity(nu_env);
            for col_idx in 0..nu_env {
                let col_u16 = u16::try_from(col_idx).unwrap_or(0).to_le_bytes();
                let mut shake = Shake::v256();
                shake.update(MLWE_A_STR_DOMAIN_TAG);
                shake.update(&[cat_tag]);
                shake.update(&p_bytes);
                shake.update(&erest_bytes);
                shake.update(&nu_bytes);
                shake.update(&payload.parameter_set_digest);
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

        Ok(ExpandStreamMatrixSuccessReturn {
            stream_matrix: MlweStreamMatrix {
                parameters: params.parameters,
                parameter_set_digest: payload.parameter_set_digest,
                matrix_seed_b: payload.matrix_seed_b,
                rows,
                ntt_rows,
            },
        })
    }

    /// Deterministically samples ternary `s_{eph}` and `CBD_2` `(r_{kem, 0}, e_{kem, 0}, e_{kem, 1}, e_{str})` wrap coins.
    pub(super) fn sample_wrap_coins_impl(
        &self,
        params: SampleWrapCoinsParams,
        payload: SampleWrapCoinsPayload<'_>,
    ) -> SampleWrapCoinsReturn {
        let seed_len = payload.wrap_seed.form_descriptor().declared_byte_length();
        validate_seed_and_context_bounds(seed_len, payload.transcript_context.len())?;

        let nu_env = params.parameters.nu_env();
        let e_rest_len = params.parameters.e_rest_len();
        let mut s_eph = self
            .discrete_gaussian
            .sample_uniform_ternary_vector(
                SampleUniformTernaryVectorParams {
                    degree: CyclotomicDegree::Primary256,
                    polynomial_count: nu_env,
                    stream_counter: 0,
                },
                SampleUniformTernaryVectorPayload {
                    seed: payload.wrap_seed,
                    domain_tag: COINS_SEPH_SUBDOMAIN_TAG,
                    transcript_context: payload.transcript_context,
                },
            )
            .map_err(MlweEnvelopePopError::DiscreteGaussian)?
            .polynomials;

        let mut r_kem_0 = match self.discrete_gaussian.sample_cbd2_vector(
            SampleCbd2VectorParams {
                degree: CyclotomicDegree::Primary256,
                polynomial_count: nu_env,
                stream_counter: 1,
            },
            SampleCbd2VectorPayload {
                seed: payload.wrap_seed,
                domain_tag: COINS_RKEM0_SUBDOMAIN_TAG,
                transcript_context: payload.transcript_context,
            },
        ) {
            Ok(ok) => ok.polynomials,
            Err(err) => {
                scrub_signed_poly_vec(&mut s_eph);
                return Err(MlweEnvelopePopError::DiscreteGaussian(err));
            }
        };

        let mut e_kem_0 = match self.discrete_gaussian.sample_cbd2_vector(
            SampleCbd2VectorParams {
                degree: CyclotomicDegree::Primary256,
                polynomial_count: nu_env,
                stream_counter: 2,
            },
            SampleCbd2VectorPayload {
                seed: payload.wrap_seed,
                domain_tag: COINS_EKEM0_SUBDOMAIN_TAG,
                transcript_context: payload.transcript_context,
            },
        ) {
            Ok(ok) => ok.polynomials,
            Err(err) => {
                scrub_signed_poly_vec(&mut s_eph);
                scrub_signed_poly_vec(&mut r_kem_0);
                return Err(MlweEnvelopePopError::DiscreteGaussian(err));
            }
        };

        let e_kem_1 = match self.discrete_gaussian.sample_cbd2_polynomial(
            SampleCbd2PolynomialParams {
                degree: CyclotomicDegree::Primary256,
                stream_counter: 3,
            },
            SampleCbd2PolynomialPayload {
                seed: payload.wrap_seed,
                domain_tag: COINS_EKEM1_SUBDOMAIN_TAG,
                transcript_context: payload.transcript_context,
            },
        ) {
            Ok(ok) => ok.polynomial,
            Err(err) => {
                scrub_signed_poly_vec(&mut s_eph);
                scrub_signed_poly_vec(&mut r_kem_0);
                scrub_signed_poly_vec(&mut e_kem_0);
                return Err(MlweEnvelopePopError::DiscreteGaussian(err));
            }
        };

        let e_str = match self.discrete_gaussian.sample_cbd2_vector(
            SampleCbd2VectorParams {
                degree: CyclotomicDegree::Primary256,
                polynomial_count: e_rest_len,
                stream_counter: 4,
            },
            SampleCbd2VectorPayload {
                seed: payload.wrap_seed,
                domain_tag: COINS_ESTR_SUBDOMAIN_TAG,
                transcript_context: payload.transcript_context,
            },
        ) {
            Ok(ok) => ok.polynomials,
            Err(err) => {
                scrub_signed_poly_vec(&mut s_eph);
                scrub_signed_poly_vec(&mut r_kem_0);
                scrub_signed_poly_vec(&mut e_kem_0);
                return Err(MlweEnvelopePopError::DiscreteGaussian(err));
            }
        };

        let wrap_coins = MlweSampledWrapCoins::try_new(MlweSampledWrapCoinsConstructorParams {
            parameters: params.parameters,
            s_eph,
            r_kem_0,
            e_kem_0,
            e_kem_1,
            e_str,
        })?;
        Ok(SampleWrapCoinsSuccessReturn { wrap_coins })
    }

    /// Packs `MlweSampledWrapCoins` in constant time into `SecretWrapper` (`ProtocolWitness`).
    pub(super) fn pack_wrap_coins_impl(
        &self,
        params: PackWrapCoinsParams,
        payload: PackWrapCoinsPayload<'_>,
    ) -> PackWrapCoinsReturn {
        if payload.wrap_coins.parameters() != &params.parameters {
            return Err(MlweEnvelopePopError::ParameterSetMismatch);
        }
        let s_eph_packed = self
            .lattice_ring
            .pack_secret_polynomials(
                PackSecretPolynomialsParams {
                    degree: CyclotomicDegree::Primary256,
                    coefficient_bound: TERNARY_ABS_BOUND,
                    material_kind: SecretMaterialKind::ProtocolWitness,
                },
                PackSecretPolynomialsPayload {
                    polynomials: payload.wrap_coins.s_eph(),
                },
            )
            .map_err(MlweEnvelopePopError::LatticeRing)?
            .secret_wrapper;

        let total_cbd2 = params
            .parameters
            .nu_env()
            .saturating_mul(2)
            .saturating_add(1)
            .saturating_add(params.parameters.e_rest_len());
        let mut cbd2_polys = Vec::with_capacity(total_cbd2);
        cbd2_polys.extend_from_slice(payload.wrap_coins.r_kem_0());
        cbd2_polys.extend_from_slice(payload.wrap_coins.e_kem_0());
        cbd2_polys.push(payload.wrap_coins.e_kem_1().clone());
        cbd2_polys.extend_from_slice(payload.wrap_coins.e_str());

        let cbd2_res = self.lattice_ring.pack_secret_polynomials(
            PackSecretPolynomialsParams {
                degree: CyclotomicDegree::Primary256,
                coefficient_bound: CBD2_ABS_BOUND,
                material_kind: SecretMaterialKind::ProtocolWitness,
            },
            PackSecretPolynomialsPayload {
                polynomials: &cbd2_polys,
            },
        );
        scrub_signed_poly_vec(&mut cbd2_polys);
        let cbd2_packed = cbd2_res
            .map_err(MlweEnvelopePopError::LatticeRing)?
            .secret_wrapper;

        let declared_byte_length = params.parameters.wrap_coins_packed_bytes();
        let mut combined_bytes = Vec::with_capacity(declared_byte_length);
        combined_bytes.extend_from_slice(s_eph_packed.expose_secret_bytes());
        combined_bytes.extend_from_slice(cbd2_packed.expose_secret_bytes());
        drop(s_eph_packed);
        drop(cbd2_packed);

        let lattice_wrap_coins = SecretWrapper::try_new(SecretWrapperConstructorParams {
            form_descriptor: SecretFormDescriptor::ProtocolWitness {
                declared_byte_length,
            },
            secret_bytes: combined_bytes,
        })
        .map_err(MlweEnvelopePopError::SecretWrapper)?;

        Ok(PackWrapCoinsSuccessReturn { lattice_wrap_coins })
    }

    /// Unpacks `SecretWrapper` (`ProtocolWitness`) in constant time into `MlweSampledWrapCoins`.
    pub(super) fn unpack_wrap_coins_impl(
        &self,
        params: UnpackWrapCoinsParams,
        payload: UnpackWrapCoinsPayload<'_>,
    ) -> UnpackWrapCoinsReturn {
        let form = payload.lattice_wrap_coins.form_descriptor();
        if form.material_kind() != SecretMaterialKind::ProtocolWitness {
            return Err(MlweEnvelopePopError::SecretMaterialKindMismatch {
                expected_kind: SecretMaterialKind::ProtocolWitness,
                actual_kind: form.material_kind(),
            });
        }
        let expected_bytes = params.parameters.wrap_coins_packed_bytes();
        if form.declared_byte_length() != expected_bytes {
            return Err(MlweEnvelopePopError::PackedByteLengthMismatch {
                component: MlwePackedComponent::WrapCoins,
                expected_bytes,
                actual_bytes: form.declared_byte_length(),
            });
        }
        let wrap_coins = unpack_wrap_coins_from_bytes(
            &params.parameters,
            payload.lattice_wrap_coins.expose_secret_bytes(),
        )?;
        Ok(UnpackWrapCoinsSuccessReturn { wrap_coins })
    }

    /// Packs `MlweSampledWrapCoins` into a scoped move-only `SingleUseWrapper`.
    pub(super) fn encode_single_use_wrap_coins_impl(
        &self,
        params: EncodeSingleUseWrapCoinsParams,
        payload: EncodeSingleUseWrapCoinsPayload<'_>,
    ) -> EncodeSingleUseWrapCoinsReturn {
        let packed = self
            .pack_wrap_coins_impl(
                PackWrapCoinsParams {
                    parameters: params.parameters,
                },
                PackWrapCoinsPayload {
                    wrap_coins: payload.wrap_coins,
                },
            )?
            .lattice_wrap_coins;
        let form_descriptor = params
            .identity_scope
            .to_single_use_form_descriptor(packed.form_descriptor());
        let single_use_wrap_coins = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
            form_descriptor,
            material: SingleUseMaterial::Secret(packed),
        })
        .map_err(MlweEnvelopePopError::SingleUseWrapper)?;
        Ok(EncodeSingleUseWrapCoinsSuccessReturn {
            single_use_wrap_coins,
        })
    }

    /// Borrow-inspects `SingleUseWrapper` via `inspect_for_receipt` and unpacks `MlweSampledWrapCoins` without consuming custody.
    pub(super) fn inspect_single_use_wrap_coins_impl(
        &self,
        params: InspectSingleUseWrapCoinsParams,
        payload: InspectSingleUseWrapCoinsPayload<'_>,
    ) -> InspectSingleUseWrapCoinsReturn {
        let accepted_form = params.identity_scope.to_single_use_form_descriptor(
            SecretFormDescriptor::ProtocolWitness {
                declared_byte_length: params.parameters.wrap_coins_packed_bytes(),
            },
        );
        let borrowed_bytes = payload
            .single_use_wrap_coins
            .inspect_for_receipt(ReceiptInspectionParams { accepted_form })
            .map_err(MlweEnvelopePopError::SingleUseWrapper)?;
        let wrap_coins = unpack_wrap_coins_from_bytes(&params.parameters, borrowed_bytes)?;
        Ok(InspectSingleUseWrapCoinsSuccessReturn { wrap_coins })
    }

    /// Packs `e_rest_len` credential tail polynomials in constant time into `SecretWrapper` (`DecryptedCredential`).
    pub(super) fn pack_credential_e_rest_impl(
        &self,
        params: PackCredentialERestParams,
        payload: PackCredentialERestPayload<'_>,
    ) -> PackCredentialERestReturn {
        let expected_len = params.parameters.e_rest_len();
        if payload.e_rest_polynomials.len() != expected_len {
            return Err(MlweEnvelopePopError::VectorLengthMismatch {
                expected_length: expected_len,
                actual_length: payload.e_rest_polynomials.len(),
            });
        }
        let credential_e_rest = self
            .lattice_ring
            .pack_secret_polynomials(
                PackSecretPolynomialsParams {
                    degree: CyclotomicDegree::Primary256,
                    coefficient_bound: params.parameters.payload_abs_bound(),
                    material_kind: SecretMaterialKind::DecryptedCredential,
                },
                PackSecretPolynomialsPayload {
                    polynomials: payload.e_rest_polynomials,
                },
            )
            .map_err(MlweEnvelopePopError::LatticeRing)?
            .secret_wrapper;
        if bool::from(ct_is_all_zero_signed_polys(payload.e_rest_polynomials)) {
            return Err(MlweEnvelopePopError::DegenerateZeroCredentialPayload);
        }
        Ok(PackCredentialERestSuccessReturn { credential_e_rest })
    }

    /// Unpacks `SecretWrapper` (`DecryptedCredential`) in constant time into `MlweUnmaskedCredential`.
    pub(super) fn unpack_credential_e_rest_impl(
        &self,
        params: UnpackCredentialERestParams,
        payload: UnpackCredentialERestPayload<'_>,
    ) -> UnpackCredentialERestReturn {
        let mut e_rest_polynomials = self
            .lattice_ring
            .unpack_secret_polynomials(
                UnpackSecretPolynomialsParams {
                    degree: CyclotomicDegree::Primary256,
                    polynomial_count: params.parameters.e_rest_len(),
                    coefficient_bound: params.parameters.payload_abs_bound(),
                    expected_material_kind: SecretMaterialKind::DecryptedCredential,
                },
                UnpackSecretPolynomialsPayload {
                    secret_wrapper: payload.credential_e_rest,
                },
            )
            .map_err(MlweEnvelopePopError::LatticeRing)?
            .polynomials;
        if bool::from(ct_is_all_zero_signed_polys(&e_rest_polynomials)) {
            scrub_signed_poly_vec(&mut e_rest_polynomials);
            return Err(MlweEnvelopePopError::DegenerateZeroCredentialPayload);
        }
        let credential =
            MlweUnmaskedCredential::try_new(MlweUnmaskedCredentialConstructorParams {
                parameters: params.parameters,
                e_rest_polynomials,
                credential_e_rest: payload.credential_e_rest.clone(),
            })?;
        Ok(UnpackCredentialERestSuccessReturn { credential })
    }
}
