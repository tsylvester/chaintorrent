//! [`super::C12MpKemEngine::new`], single-use coin and framing validation, `SHAKE256` sub-seed derivation,
//! and `setup` implementation for [`super::C12MpKemEngine`].

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitParams, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUsePayloadKind, SingleUseWrapper, SingleUseWrapperConstructorParams,
};
use tiny_keccak::{Hasher, Shake, Xof};
use zeroize::Zeroize;

use crate::discrete_gaussian::{
    IDiscreteGaussianCapability, MAX_DOMAIN_TAG_BYTE_LENGTH, MAX_SAMPLER_SEED_BYTE_LENGTH,
    MIN_SAMPLER_SEED_BYTE_LENGTH,
};
use crate::mp12_trapdoor::{
    DEFAULT_M2_CONST_COEFF, DEFAULT_M2_X_COEFF, GenTrapParams, GenTrapPayload,
    GenerateErasedRzHintColumnsParams, GenerateErasedRzHintColumnsPayload, IMp12TrapdoorCapability,
    Mp12HintColumnKind, PlantBezoutHintColumnsParams, PlantBezoutHintColumnsPayload,
    VerifyHintKernelRelationParams, VerifyHintKernelRelationPayload,
};
use crate::ntt_ring::{
    CyclotomicDegree, ILatticeRingCapability, PrimeRingDescriptor, RING_DEGREE_PRIMARY,
    RingPolynomial, RingPolynomialConstructorParams, SignedPolynomial,
    SignedPolynomialConstructorParams,
};

use super::interface::{
    C12MpIssuanceSecret, C12MpIssuanceSecretConstructorParams, C12MpKemError,
    C12MpParameterDescriptor, C12MpPublicHint, C12MpPublicParameters,
    C12MpPublicParametersConstructorParams, C12MpSingleUseCoinError,
    C12MpSingleUseCoinErrorConstructorParams, InternalRingPolyReturn, InternalRingPolysReturn,
    InternalSecretWrapperReturn, InternalSetupBundle, InternalSetupBundleReturn,
    InternalSignedPolyReturn, InternalSingleUseWrapperReturn, InternalUnitReturn,
    MAX_CAPSULE_CONTEXT_BYTE_LENGTH, PackedC12MpPublicParameters,
};
use super::interface_ops::{
    C12MpKemEngine, C12MpKemEngineConstructorParams, SetupC12MpParams, SetupC12MpPayload,
    SetupC12MpReturn, SetupC12MpSuccessReturn,
};
use super::public_bundles::absorb_parameter_descriptor;

pub(super) fn validate_coin_and_framing(
    coin: &SingleUseWrapper,
    domain_tag: &[u8],
    context: &[u8],
) -> InternalUnitReturn {
    let form = coin.form_descriptor();
    let actual_kind = form.payload_kind();
    if actual_kind != SingleUsePayloadKind::Secret {
        return Err(C12MpKemError::SingleUseCoinNotSecret { actual_kind });
    }
    let actual_byte_length = form.declared_byte_length();
    if !(MIN_SAMPLER_SEED_BYTE_LENGTH..=MAX_SAMPLER_SEED_BYTE_LENGTH).contains(&actual_byte_length)
    {
        return Err(C12MpKemError::SeedByteLengthOutOfBounds {
            min_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
            max_byte_length: MAX_SAMPLER_SEED_BYTE_LENGTH,
            actual_byte_length,
        });
    }
    if domain_tag.is_empty() {
        return Err(C12MpKemError::EmptyDomainTag);
    }
    if domain_tag.len() > MAX_DOMAIN_TAG_BYTE_LENGTH {
        return Err(C12MpKemError::DomainTagExceedsMaximum {
            max_byte_length: MAX_DOMAIN_TAG_BYTE_LENGTH,
            actual_byte_length: domain_tag.len(),
        });
    }
    if context.len() > MAX_CAPSULE_CONTEXT_BYTE_LENGTH {
        return Err(C12MpKemError::ContextExceedsMaximum {
            max_byte_length: MAX_CAPSULE_CONTEXT_BYTE_LENGTH,
            actual_byte_length: context.len(),
        });
    }
    Ok(())
}

pub(super) fn derive_kem_subseed_wrapper(
    coin_bytes: &[u8],
    sub_label: &[u8],
    descriptor: &C12MpParameterDescriptor,
    domain_tag: &[u8],
    context: &[u8],
) -> InternalSecretWrapperReturn {
    let mut shake = Shake::v256();
    shake.update(sub_label);
    absorb_parameter_descriptor(&mut shake, descriptor);
    shake.update(&u64::try_from(domain_tag.len()).unwrap_or(0).to_le_bytes());
    shake.update(domain_tag);
    shake.update(&u64::try_from(context.len()).unwrap_or(0).to_le_bytes());
    shake.update(context);
    shake.update(&u64::try_from(coin_bytes.len()).unwrap_or(0).to_le_bytes());
    shake.update(coin_bytes);
    let mut derived = vec![0_u8; MIN_SAMPLER_SEED_BYTE_LENGTH];
    shake.squeeze(&mut derived);
    SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::EntropyDraw {
            declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
        },
        secret_bytes: derived,
    })
    .map_err(C12MpKemError::SecretWrapper)
}

pub(super) fn derive_kem_subcoin_wrapper(
    coin_bytes: &[u8],
    sub_label: &[u8],
    descriptor: &C12MpParameterDescriptor,
    domain_tag: &[u8],
    context: &[u8],
) -> InternalSingleUseWrapperReturn {
    let secret =
        derive_kem_subseed_wrapper(coin_bytes, sub_label, descriptor, domain_tag, context)?;
    let secret_form = secret.form_descriptor();
    SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: SingleUseFormDescriptor::Unscoped { secret_form },
        material: SingleUseMaterial::Secret(secret),
    })
    .map_err(C12MpKemError::SingleUseWrapper)
}

pub(super) fn sample_uniform_ring_poly_from_shake(
    shake: &mut Shake,
    ring: &PrimeRingDescriptor,
) -> InternalRingPolyReturn {
    let modulus = ring.modulus();
    let bits = ring.modulus_bits();
    let mask = if bits >= u64::BITS {
        u64::MAX
    } else {
        1_u64.wrapping_shl(bits).saturating_sub(1)
    };
    let mut coefficients = Vec::with_capacity(RING_DEGREE_PRIMARY);
    let mut word = [0_u8; 8];
    while coefficients.len() < RING_DEGREE_PRIMARY {
        shake.squeeze(&mut word);
        let candidate = u64::from_le_bytes(word) & mask;
        if candidate < modulus {
            coefficients.push(candidate);
        }
    }
    word.zeroize();
    RingPolynomial::try_new(RingPolynomialConstructorParams {
        ring: ring.clone(),
        coefficients,
    })
    .map_err(C12MpKemError::LatticeRing)
}

fn sample_nonzero_target_syndrome_u(
    u_seed: &SecretWrapper,
    descriptor: &C12MpParameterDescriptor,
) -> InternalRingPolysReturn {
    let gad = descriptor.gadget_descriptor();
    let nu = gad.module_rank();
    let ring = gad.ring();
    let mut attempt: u64 = 0;
    loop {
        let mut shake = Shake::v256();
        shake.update(b"CT-C12-MP-SETUP-SYNDROME-U-V1");
        absorb_parameter_descriptor(&mut shake, descriptor);
        shake.update(&attempt.to_le_bytes());
        shake.update(u_seed.expose_secret_bytes());
        let mut u_vec = Vec::with_capacity(nu);
        let mut any_nonzero = false;
        for _ in 0..nu {
            let poly = sample_uniform_ring_poly_from_shake(&mut shake, ring)?;
            if poly.coefficients().iter().any(|&c| c != 0) {
                any_nonzero = true;
            }
            u_vec.push(poly);
        }
        if any_nonzero {
            return Ok(u_vec);
        }
        attempt = attempt.saturating_add(1);
    }
}

fn build_default_m2_polynomial() -> InternalSignedPolyReturn {
    let mut coeffs = vec![0_i64; RING_DEGREE_PRIMARY];
    if let Some(c0) = coeffs.get_mut(0) {
        *c0 = DEFAULT_M2_CONST_COEFF;
    }
    if let Some(c1) = coeffs.get_mut(1) {
        *c1 = DEFAULT_M2_X_COEFF;
    }
    SignedPolynomial::try_new(SignedPolynomialConstructorParams {
        degree: CyclotomicDegree::Primary256,
        coefficients: coeffs,
    })
    .map_err(C12MpKemError::LatticeRing)
}

impl<R, G, T> C12MpKemEngine<R, G, T>
where
    R: ILatticeRingCapability,
    G: IDiscreteGaussianCapability,
    T: IMp12TrapdoorCapability,
{
    /// Constructs a deterministic [`C12MpKemEngine`] over injected `ring_capability`, `gaussian_capability`, and
    /// `trapdoor_capability`.
    #[must_use]
    pub fn new(params: C12MpKemEngineConstructorParams<R, G, T>) -> Self {
        Self {
            ring_capability: params.ring_capability,
            gaussian_capability: params.gaussian_capability,
            trapdoor_capability: params.trapdoor_capability,
        }
    }

    pub(super) fn setup_impl(
        &self,
        params: SetupC12MpParams,
        payload: SetupC12MpPayload<'_>,
    ) -> SetupC12MpReturn {
        if let Err(reason) = validate_coin_and_framing(
            &payload.setup_coin,
            payload.domain_tag,
            payload.transcript_context,
        ) {
            return Err(C12MpSingleUseCoinError::new(
                C12MpSingleUseCoinErrorConstructorParams {
                    reason,
                    unconsumed_coin: payload.setup_coin,
                },
            ));
        }

        let inner_res = self.setup_from_validated_coin(
            &params.descriptor,
            payload.setup_coin.expose_secret_bytes(),
            payload.domain_tag,
            payload.transcript_context,
        );
        let bundle = match inner_res {
            Ok(b) => b,
            Err(reason) => {
                return Err(C12MpSingleUseCoinError::new(
                    C12MpSingleUseCoinErrorConstructorParams {
                        reason,
                        unconsumed_coin: payload.setup_coin,
                    },
                ));
            }
        };

        let commit_receipt = match payload.setup_coin.commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::OutputEmission,
        }) {
            Ok(receipt) => receipt,
            Err(commit_err) => {
                drop(bundle.issuance_secret);
                return Err(C12MpSingleUseCoinError::new(
                    C12MpSingleUseCoinErrorConstructorParams {
                        reason: C12MpKemError::SingleUseWrapper(commit_err.reason),
                        unconsumed_coin: commit_err.into_unconsumed(),
                    },
                ));
            }
        };

        Ok(SetupC12MpSuccessReturn {
            public_parameters: bundle.public_parameters,
            issuance_secret: bundle.issuance_secret,
            commit_receipt,
        })
    }

    fn setup_from_validated_coin(
        &self,
        descriptor: &C12MpParameterDescriptor,
        coin_bytes: &[u8],
        domain_tag: &[u8],
        transcript_context: &[u8],
    ) -> InternalSetupBundleReturn {
        let gentrap_seed = derive_kem_subseed_wrapper(
            coin_bytes,
            b"CT-C12-MP-SETUP-GENTRAP-V1",
            descriptor,
            domain_tag,
            transcript_context,
        )?;
        let hint_seed = derive_kem_subseed_wrapper(
            coin_bytes,
            b"CT-C12-MP-SETUP-HINT-V1",
            descriptor,
            domain_tag,
            transcript_context,
        )?;
        let u_seed = derive_kem_subseed_wrapper(
            coin_bytes,
            b"CT-C12-MP-SETUP-U-V1",
            descriptor,
            domain_tag,
            transcript_context,
        )?;

        let generated = self
            .trapdoor_capability
            .gen_trap(
                GenTrapParams {
                    descriptor: descriptor.gadget_descriptor().clone(),
                    distribution: descriptor.trapdoor_distribution(),
                },
                GenTrapPayload {
                    seed: &gentrap_seed,
                    domain_tag: b"CT-C12-MP-GENTRAP-V1",
                    transcript_context: b"",
                },
            )
            .map_err(C12MpKemError::Mp12Trapdoor)?;

        let public_hint = match descriptor.hint_kind() {
            Mp12HintColumnKind::ErasedRzLinearHint => {
                let m2 = build_default_m2_polynomial()?;
                let erased = self
                    .trapdoor_capability
                    .generate_erased_rz_hint_columns(
                        GenerateErasedRzHintColumnsParams {
                            rz_distribution: descriptor.rz_distribution(),
                        },
                        GenerateErasedRzHintColumnsPayload {
                            parity_matrix: &generated.parity_matrix,
                            m2: &m2,
                            rz_seed: &hint_seed,
                            domain_tag: b"CT-C12-MP-HINT-ERASED-RZ-V1",
                            transcript_context,
                        },
                    )
                    .map_err(C12MpKemError::Mp12Trapdoor)?
                    .hint_bundle;
                C12MpPublicHint::ErasedRz(erased)
            }
            Mp12HintColumnKind::PlantedBezoutHint => {
                let planted = self
                    .trapdoor_capability
                    .plant_bezout_hint_columns(
                        PlantBezoutHintColumnsParams {
                            d_tilde_ternary_weight: descriptor.bezout_d_tilde_weight(),
                            fg_ternary_weight: descriptor.bezout_fg_weight(),
                            spectral_ratio_bound: descriptor.bezout_spectral_ratio_bound(),
                            max_trials: descriptor.bezout_max_trials(),
                        },
                        PlantBezoutHintColumnsPayload {
                            parity_matrix: &generated.parity_matrix,
                            seed: &hint_seed,
                            domain_tag: b"CT-C12-MP-HINT-PLANTED-BEZOUT-V1",
                            transcript_context,
                        },
                    )
                    .map_err(C12MpKemError::Mp12Trapdoor)?
                    .hint_bundle;
                C12MpPublicHint::PlantedBezout(planted)
            }
        };

        self.trapdoor_capability
            .verify_hint_kernel_relation(
                VerifyHintKernelRelationParams,
                VerifyHintKernelRelationPayload {
                    parity_matrix: &generated.parity_matrix,
                    hint_bundle: public_hint.as_hint_bundle_ref(),
                },
            )
            .map_err(C12MpKemError::Mp12Trapdoor)?;

        let target_syndrome_u = sample_nonzero_target_syndrome_u(&u_seed, descriptor)?;
        let matrix_a_bytes =
            self.encode_matrix_a_bytes(descriptor, &generated.parity_matrix, &public_hint)?;
        let target_syndrome_u_bytes =
            self.encode_syndrome_u_bytes(descriptor, &target_syndrome_u)?;
        let public_hint_z_pub_bytes = self.encode_public_hint_bytes(descriptor, &public_hint)?;

        let public_parameters =
            C12MpPublicParameters::try_new(C12MpPublicParametersConstructorParams {
                descriptor: descriptor.clone(),
                parity_matrix: generated.parity_matrix,
                public_hint,
                target_syndrome_u,
                packed_components: PackedC12MpPublicParameters {
                    matrix_a_bytes,
                    target_syndrome_u_bytes,
                    public_hint_z_pub_bytes,
                },
            })?;
        let issuance_secret = C12MpIssuanceSecret::try_new(C12MpIssuanceSecretConstructorParams {
            descriptor: descriptor.clone(),
            trapdoor: generated.trapdoor,
        })?;
        Ok(InternalSetupBundle {
            public_parameters,
            issuance_secret,
        })
    }
}
