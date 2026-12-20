//! Reusable `test-support` `Overrides` structs and `build_*` builders for [`super::interface_containers`]
//! secret containers, proofs, and ciphertexts.

#![allow(clippy::expect_used)]

use std::sync::OnceLock;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapper,
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};

use crate::abdlop_commitment::{AbdlopCommitment, AbdlopOpeningResponse, AbdlopRingElement};
use crate::discrete_gaussian::{CBD2_ABS_BOUND, MIN_SAMPLER_SEED_BYTE_LENGTH};
use crate::ntt_ring::{
    CyclotomicDegree, ILatticeRingCapability, LatticeRingEngineConstructorParamsOverrides,
    PackSecretPolynomialsParams, PackSecretPolynomialsPayload, RingPolynomial, SignedPolynomial,
    SignedPolynomialConstructorParamsOverrides, build_lattice_ring_engine, build_signed_polynomial,
};

use super::interface::{
    MlweEnvelopeCiphertext, MlweEnvelopeCiphertextConstructorParams, MlweEnvelopeParameterSet,
    MlweRecipientSecretKey, MlweRecipientSecretKeyConstructorParams, MlweSampledWrapCoins,
    MlweSampledWrapCoinsConstructorParams, MlweT1PopProof, MlweT1PopProofConstructorParams,
    MlweUnmaskedCredential, MlweUnmaskedCredentialConstructorParams,
};
#[cfg(test)]
use super::interface::{MlwePopRegistrationContext, MlweRecipientPublicKey};
use super::interface_envelope_ops::{
    ExpandStreamMatrixParams, ExpandStreamMatrixPayload, IMlweEnvelopePopCapability,
    MaskCredentialStreamParams, MaskCredentialStreamPayload, SampleWrapCoinsParams,
    SampleWrapCoinsPayload,
};
use super::interface_keygen_pop_ops::{
    GenerateRecipientKeypairParams, GenerateRecipientKeypairPayload, ProveShortKeyPopParams,
    ProveShortKeyPopPayload, ProveShortKeyPopSuccessReturn,
};
use super::mock::{
    DEFAULT_MLWE_PARAMETER_SET_DIGEST, DEFAULT_MLWE_TEST_SEED, DEFAULT_MLWE_TRANSCRIPT_CONTEXT,
    MlweEnvelopeParameterSetConstructorParamsOverrides,
    MlwePopRegistrationContextConstructorParamsOverrides, build_default_mlwe_envelope_pop_engine,
    build_mlwe_envelope_parameter_set, build_mlwe_pop_registration_context,
};
use super::mock_seeded::derive_trial0_pop_seed;

/// Optional field overrides for [`build_mlwe_recipient_secret_key_constructor_params`] and [`build_mlwe_recipient_secret_key`].
#[derive(Clone, Default)]
pub struct MlweRecipientSecretKeyConstructorParamsOverrides {
    /// Optional replacement [`MlweEnvelopeParameterSet`].
    pub parameters: Option<MlweEnvelopeParameterSet>,
    /// Optional replacement `s_b_polynomials`.
    pub s_b_polynomials: Option<Vec<SignedPolynomial>>,
    /// Optional replacement `short_secret_s_b` (`RecipientEnvelopeSecret`).
    pub short_secret_s_b: Option<SecretWrapper>,
}

/// Builds valid [`MlweRecipientSecretKeyConstructorParams`].
pub fn build_mlwe_recipient_secret_key_constructor_params(
    overrides: MlweRecipientSecretKeyConstructorParamsOverrides,
) -> MlweRecipientSecretKeyConstructorParams {
    let parameters = overrides.parameters.unwrap_or_else(|| {
        build_mlwe_envelope_parameter_set(
            MlweEnvelopeParameterSetConstructorParamsOverrides::default(),
        )
    });
    let s_b_polynomials = overrides.s_b_polynomials.unwrap_or_else(|| {
        let mut coeffs = vec![0_i64; 256];
        coeffs[0] = 1;
        coeffs[1] = -2;
        let poly = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
            degree: Some(CyclotomicDegree::Primary256),
            coefficients: Some(coeffs),
        });
        vec![poly; parameters.nu_env()]
    });
    let short_secret_s_b = overrides.short_secret_s_b.unwrap_or_else(|| {
        let ring_engine = build_lattice_ring_engine(LatticeRingEngineConstructorParamsOverrides);
        ring_engine
            .pack_secret_polynomials(
                PackSecretPolynomialsParams {
                    degree: CyclotomicDegree::Primary256,
                    coefficient_bound: CBD2_ABS_BOUND,
                    material_kind: SecretMaterialKind::RecipientEnvelopeSecret,
                },
                PackSecretPolynomialsPayload {
                    polynomials: &s_b_polynomials,
                },
            )
            .expect("default s_B polynomials pack under RecipientEnvelopeSecret")
            .secret_wrapper
    });
    MlweRecipientSecretKeyConstructorParams {
        parameters,
        s_b_polynomials,
        short_secret_s_b,
    }
}

/// Builds a real validated zeroize-on-drop [`MlweRecipientSecretKey`] via [`MlweRecipientSecretKey::try_new`].
pub fn build_mlwe_recipient_secret_key(
    overrides: MlweRecipientSecretKeyConstructorParamsOverrides,
) -> MlweRecipientSecretKey {
    MlweRecipientSecretKey::try_new(build_mlwe_recipient_secret_key_constructor_params(
        overrides,
    ))
    .expect("built MlweRecipientSecretKeyConstructorParams satisfy CBD_2 and wrapper bounds")
}

/// Optional field overrides for [`build_mlwe_sampled_wrap_coins_constructor_params`] and [`build_mlwe_sampled_wrap_coins`].
#[derive(Clone, Default)]
pub struct MlweSampledWrapCoinsConstructorParamsOverrides {
    /// Optional replacement [`MlweEnvelopeParameterSet`].
    pub parameters: Option<MlweEnvelopeParameterSet>,
    /// Optional replacement `s_eph`.
    pub s_eph: Option<Vec<SignedPolynomial>>,
    /// Optional replacement `r_kem_0`.
    pub r_kem_0: Option<Vec<SignedPolynomial>>,
    /// Optional replacement `e_kem_0`.
    pub e_kem_0: Option<Vec<SignedPolynomial>>,
    /// Optional replacement `e_kem_1`.
    pub e_kem_1: Option<SignedPolynomial>,
    /// Optional replacement `e_str`.
    pub e_str: Option<Vec<SignedPolynomial>>,
}

/// Builds valid [`MlweSampledWrapCoinsConstructorParams`].
pub fn build_mlwe_sampled_wrap_coins_constructor_params(
    overrides: MlweSampledWrapCoinsConstructorParamsOverrides,
) -> MlweSampledWrapCoinsConstructorParams {
    let parameters = overrides.parameters.unwrap_or_else(|| {
        build_mlwe_envelope_parameter_set(
            MlweEnvelopeParameterSetConstructorParamsOverrides::default(),
        )
    });
    let seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
            declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
        }),
        secret_bytes: Some(DEFAULT_MLWE_TEST_SEED.to_vec()),
    });
    let engine = build_default_mlwe_envelope_pop_engine();
    let sampled = engine
        .sample_wrap_coins(
            SampleWrapCoinsParams {
                parameters: parameters.clone(),
            },
            SampleWrapCoinsPayload {
                wrap_seed: &seed,
                transcript_context: DEFAULT_MLWE_TRANSCRIPT_CONTEXT,
            },
        )
        .expect("default seed samples valid MlweSampledWrapCoins")
        .wrap_coins;
    MlweSampledWrapCoinsConstructorParams {
        parameters,
        s_eph: overrides.s_eph.unwrap_or_else(|| sampled.s_eph().to_vec()),
        r_kem_0: overrides
            .r_kem_0
            .unwrap_or_else(|| sampled.r_kem_0().to_vec()),
        e_kem_0: overrides
            .e_kem_0
            .unwrap_or_else(|| sampled.e_kem_0().to_vec()),
        e_kem_1: overrides
            .e_kem_1
            .unwrap_or_else(|| sampled.e_kem_1().clone()),
        e_str: overrides.e_str.unwrap_or_else(|| sampled.e_str().to_vec()),
    }
}

/// Builds a real validated zeroize-on-drop [`MlweSampledWrapCoins`] via [`MlweSampledWrapCoins::try_new`].
pub fn build_mlwe_sampled_wrap_coins(
    overrides: MlweSampledWrapCoinsConstructorParamsOverrides,
) -> MlweSampledWrapCoins {
    MlweSampledWrapCoins::try_new(build_mlwe_sampled_wrap_coins_constructor_params(overrides))
        .expect("built MlweSampledWrapCoinsConstructorParams satisfy ternary and CBD_2 bounds")
}

/// Optional field overrides for [`build_mlwe_t1_pop_proof_constructor_params`] and [`build_mlwe_t1_pop_proof`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MlweT1PopProofConstructorParamsOverrides {
    /// Optional replacement [`MlweEnvelopeParameterSet`].
    pub parameters: Option<MlweEnvelopeParameterSet>,
    /// Optional replacement `commitment`.
    pub commitment: Option<AbdlopCommitment>,
    /// Optional replacement `projected_response`.
    pub projected_response: Option<Vec<SignedPolynomial>>,
    /// Optional replacement `packed_evaluations`.
    pub packed_evaluations: Option<Vec<AbdlopRingElement>>,
    /// Optional replacement `w_high_or_full`.
    pub w_high_or_full: Option<Vec<AbdlopRingElement>>,
    /// Optional replacement `d1_element`.
    pub d1_element: Option<AbdlopRingElement>,
    /// Optional replacement `v_quad_element`.
    pub v_quad_element: Option<AbdlopRingElement>,
    /// Optional replacement `u_mask_polynomials`.
    pub u_mask_polynomials: Option<Vec<RingPolynomial>>,
    /// Optional replacement `challenge_polynomial`.
    pub challenge_polynomial: Option<SignedPolynomial>,
    /// Optional replacement `opening_response`.
    pub opening_response: Option<AbdlopOpeningResponse>,
    /// Optional replacement `t1_pop_proof_bytes`.
    pub t1_pop_proof_bytes: Option<Vec<u8>>,
}

pub(super) struct CachedDefaultCat3PopArtifacts {
    pub(super) parameters: MlweEnvelopeParameterSet,
    #[cfg(test)]
    pub(super) registration_context: MlwePopRegistrationContext,
    #[cfg(test)]
    pub(super) public_key: MlweRecipientPublicKey,
    #[cfg(test)]
    pub(super) secret_key: MlweRecipientSecretKey,
    #[cfg(test)]
    pub(super) proving_seed: SecretWrapper,
    pub(super) proven: ProveShortKeyPopSuccessReturn,
}

static DEFAULT_CAT3_POP_CACHE: OnceLock<CachedDefaultCat3PopArtifacts> = OnceLock::new();

pub(super) fn cached_default_cat3_pop_artifacts() -> &'static CachedDefaultCat3PopArtifacts {
    DEFAULT_CAT3_POP_CACHE.get_or_init(|| {
        let parameters = build_mlwe_envelope_parameter_set(
            MlweEnvelopeParameterSetConstructorParamsOverrides::default(),
        );
        let registration_context = build_mlwe_pop_registration_context(
            MlwePopRegistrationContextConstructorParamsOverrides::default(),
        );
        let keygen_seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::HolderSeed {
                declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
            }),
            secret_bytes: Some(DEFAULT_MLWE_TEST_SEED.to_vec()),
        });
        let engine = build_default_mlwe_envelope_pop_engine();
        let kp = engine
            .generate_recipient_keypair(
                GenerateRecipientKeypairParams {
                    parameters: parameters.clone(),
                },
                GenerateRecipientKeypairPayload {
                    keygen_seed: &keygen_seed,
                    transcript_context: DEFAULT_MLWE_TRANSCRIPT_CONTEXT,
                },
            )
            .expect("default seed generates valid keypair");
        let proving_seed =
            derive_trial0_pop_seed(parameters.pop_abdlop(), DEFAULT_MLWE_TEST_SEED, 0);
        let proven = engine
            .prove_short_key_pop(
                ProveShortKeyPopParams {
                    parameters: parameters.clone(),
                },
                ProveShortKeyPopPayload {
                    registration_context: &registration_context,
                    public_key: &kp.public_key,
                    secret_key: &kp.secret_key,
                    proving_seed: &proving_seed,
                    transcript_context: DEFAULT_MLWE_TRANSCRIPT_CONTEXT,
                },
            )
            .expect("default keypair proves valid T1 short-key PoP");
        #[cfg(not(test))]
        let _ = (
            &registration_context,
            &kp.public_key,
            &kp.secret_key,
            &proving_seed,
        );
        CachedDefaultCat3PopArtifacts {
            parameters,
            #[cfg(test)]
            registration_context,
            #[cfg(test)]
            public_key: kp.public_key,
            #[cfg(test)]
            secret_key: kp.secret_key,
            #[cfg(test)]
            proving_seed,
            proven,
        }
    })
}

fn build_t1_pop_proof_params_from_source(
    parameters: MlweEnvelopeParameterSet,
    proven: &MlweT1PopProof,
    overrides: MlweT1PopProofConstructorParamsOverrides,
) -> MlweT1PopProofConstructorParams {
    MlweT1PopProofConstructorParams {
        parameters,
        commitment: overrides
            .commitment
            .unwrap_or_else(|| proven.commitment().clone()),
        projected_response: overrides
            .projected_response
            .unwrap_or_else(|| proven.projected_response().to_vec()),
        packed_evaluations: overrides
            .packed_evaluations
            .unwrap_or_else(|| proven.packed_evaluations().to_vec()),
        w_high_or_full: overrides
            .w_high_or_full
            .unwrap_or_else(|| proven.w_high_or_full().to_vec()),
        d1_element: overrides
            .d1_element
            .unwrap_or_else(|| proven.d1_element().clone()),
        v_quad_element: overrides
            .v_quad_element
            .unwrap_or_else(|| proven.v_quad_element().clone()),
        u_mask_polynomials: overrides
            .u_mask_polynomials
            .unwrap_or_else(|| proven.u_mask_polynomials().to_vec()),
        challenge_polynomial: overrides
            .challenge_polynomial
            .unwrap_or_else(|| proven.challenge_polynomial().clone()),
        opening_response: overrides
            .opening_response
            .unwrap_or_else(|| proven.opening_response().clone()),
        t1_pop_proof_bytes: overrides
            .t1_pop_proof_bytes
            .unwrap_or_else(|| proven.t1_pop_proof_bytes().to_vec()),
    }
}

/// Builds valid [`MlweT1PopProofConstructorParams`].
pub fn build_mlwe_t1_pop_proof_constructor_params(
    overrides: MlweT1PopProofConstructorParamsOverrides,
) -> MlweT1PopProofConstructorParams {
    let custom_parameters = overrides.parameters.clone();
    let cached = cached_default_cat3_pop_artifacts();
    let Some(parameters) = custom_parameters.filter(|p| p != &cached.parameters) else {
        return build_t1_pop_proof_params_from_source(
            cached.parameters.clone(),
            &cached.proven.pop_proof,
            overrides,
        );
    };
    let envelope_algebra = match parameters.security_category() {
        super::interface::MlweSecurityCategory::Cat3 => {
            protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier::ModuleLweCat3
        }
        super::interface::MlweSecurityCategory::Cat5 => {
            protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier::ModuleLweCat5
        }
    };
    let ctx =
        build_mlwe_pop_registration_context(MlwePopRegistrationContextConstructorParamsOverrides {
            envelope_algebra: Some(envelope_algebra),
            ..Default::default()
        });
    let keygen_seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
            declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
        }),
        secret_bytes: Some(DEFAULT_MLWE_TEST_SEED.to_vec()),
    });
    let engine = build_default_mlwe_envelope_pop_engine();
    let kp = engine
        .generate_recipient_keypair(
            GenerateRecipientKeypairParams {
                parameters: parameters.clone(),
            },
            GenerateRecipientKeypairPayload {
                keygen_seed: &keygen_seed,
                transcript_context: DEFAULT_MLWE_TRANSCRIPT_CONTEXT,
            },
        )
        .expect("default seed generates valid keypair");
    let proving_seed = derive_trial0_pop_seed(parameters.pop_abdlop(), DEFAULT_MLWE_TEST_SEED, 0);
    let proven = engine
        .prove_short_key_pop(
            ProveShortKeyPopParams {
                parameters: parameters.clone(),
            },
            ProveShortKeyPopPayload {
                registration_context: &ctx,
                public_key: &kp.public_key,
                secret_key: &kp.secret_key,
                proving_seed: &proving_seed,
                transcript_context: DEFAULT_MLWE_TRANSCRIPT_CONTEXT,
            },
        )
        .expect("default keypair proves valid T1 short-key PoP")
        .pop_proof;
    build_t1_pop_proof_params_from_source(parameters, &proven, overrides)
}

/// Builds a real validated [`MlweT1PopProof`] via [`MlweT1PopProof::try_new`].
pub fn build_mlwe_t1_pop_proof(
    overrides: MlweT1PopProofConstructorParamsOverrides,
) -> MlweT1PopProof {
    MlweT1PopProof::try_new(build_mlwe_t1_pop_proof_constructor_params(overrides))
        .expect("built MlweT1PopProofConstructorParams satisfy T1 PoP framing bounds")
}

/// Optional field overrides for [`build_mlwe_envelope_ciphertext_constructor_params`] and [`build_mlwe_envelope_ciphertext`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MlweEnvelopeCiphertextConstructorParamsOverrides {
    /// Optional replacement [`MlweEnvelopeParameterSet`].
    pub parameters: Option<MlweEnvelopeParameterSet>,
    /// Optional replacement `u_kem`.
    pub u_kem: Option<Vec<RingPolynomial>>,
    /// Optional replacement `v_kem`.
    pub v_kem: Option<RingPolynomial>,
    /// Optional replacement `ct_pay_polynomials`.
    pub ct_pay_polynomials: Option<Vec<RingPolynomial>>,
    /// Optional replacement `kem_ciphertext_ct_kem`.
    pub kem_ciphertext_ct_kem: Option<Vec<u8>>,
    /// Optional replacement `payload_stream_ct_pay`.
    pub payload_stream_ct_pay: Option<Vec<u8>>,
}

/// Builds valid [`MlweEnvelopeCiphertextConstructorParams`].
pub fn build_mlwe_envelope_ciphertext_constructor_params(
    overrides: MlweEnvelopeCiphertextConstructorParamsOverrides,
) -> MlweEnvelopeCiphertextConstructorParams {
    let parameters = overrides.parameters.unwrap_or_else(|| {
        build_mlwe_envelope_parameter_set(
            MlweEnvelopeParameterSetConstructorParamsOverrides::default(),
        )
    });
    let seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
            declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
        }),
        secret_bytes: Some(DEFAULT_MLWE_TEST_SEED.to_vec()),
    });
    let engine = build_default_mlwe_envelope_pop_engine();
    let kp = engine
        .generate_recipient_keypair(
            GenerateRecipientKeypairParams {
                parameters: parameters.clone(),
            },
            GenerateRecipientKeypairPayload {
                keygen_seed: &seed,
                transcript_context: DEFAULT_MLWE_TRANSCRIPT_CONTEXT,
            },
        )
        .expect("default seed generates valid keypair");
    let stream_matrix = engine
        .expand_stream_matrix(
            ExpandStreamMatrixParams {
                parameters: parameters.clone(),
            },
            ExpandStreamMatrixPayload {
                parameter_set_digest: DEFAULT_MLWE_PARAMETER_SET_DIGEST,
                matrix_seed_b: *kp.public_key.matrix_seed_b(),
            },
        )
        .expect("default digest expands valid stream matrix")
        .stream_matrix;
    let coins = build_mlwe_sampled_wrap_coins(MlweSampledWrapCoinsConstructorParamsOverrides {
        parameters: Some(parameters.clone()),
        ..Default::default()
    });
    let mut coeffs = vec![0_i64; 256];
    coeffs[0] = 42;
    coeffs[1] = -99;
    let e_poly = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Primary256),
        coefficients: Some(coeffs),
    });
    let e_rest = vec![e_poly; parameters.e_rest_len()];
    let ct = engine
        .mask_credential_stream(
            MaskCredentialStreamParams {
                parameters: parameters.clone(),
            },
            MaskCredentialStreamPayload {
                public_key: &kp.public_key,
                public_matrix: &kp.public_matrix,
                stream_matrix: &stream_matrix,
                wrap_coins: &coins,
                e_rest_polynomials: &e_rest,
            },
        )
        .expect("default inputs mask valid ciphertext")
        .ciphertext;
    MlweEnvelopeCiphertextConstructorParams {
        parameters,
        u_kem: overrides.u_kem.unwrap_or_else(|| ct.u_kem().to_vec()),
        v_kem: overrides.v_kem.unwrap_or_else(|| ct.v_kem().clone()),
        ct_pay_polynomials: overrides
            .ct_pay_polynomials
            .unwrap_or_else(|| ct.ct_pay_polynomials().to_vec()),
        kem_ciphertext_ct_kem: overrides
            .kem_ciphertext_ct_kem
            .unwrap_or_else(|| ct.kem_ciphertext_ct_kem().to_vec()),
        payload_stream_ct_pay: overrides
            .payload_stream_ct_pay
            .unwrap_or_else(|| ct.payload_stream_ct_pay().to_vec()),
    }
}

/// Builds a real validated [`MlweEnvelopeCiphertext`] via [`MlweEnvelopeCiphertext::try_new`].
pub fn build_mlwe_envelope_ciphertext(
    overrides: MlweEnvelopeCiphertextConstructorParamsOverrides,
) -> MlweEnvelopeCiphertext {
    MlweEnvelopeCiphertext::try_new(build_mlwe_envelope_ciphertext_constructor_params(overrides))
        .expect("built MlweEnvelopeCiphertextConstructorParams satisfy non-zero and width bounds")
}

/// Optional field overrides for [`build_mlwe_unmasked_credential_constructor_params`] and [`build_mlwe_unmasked_credential`].
#[derive(Clone, Default)]
pub struct MlweUnmaskedCredentialConstructorParamsOverrides {
    /// Optional replacement [`MlweEnvelopeParameterSet`].
    pub parameters: Option<MlweEnvelopeParameterSet>,
    /// Optional replacement `e_rest_polynomials`.
    pub e_rest_polynomials: Option<Vec<SignedPolynomial>>,
    /// Optional replacement `credential_e_rest` (`DecryptedCredential`).
    pub credential_e_rest: Option<SecretWrapper>,
}

/// Builds valid [`MlweUnmaskedCredentialConstructorParams`].
pub fn build_mlwe_unmasked_credential_constructor_params(
    overrides: MlweUnmaskedCredentialConstructorParamsOverrides,
) -> MlweUnmaskedCredentialConstructorParams {
    let parameters = overrides.parameters.unwrap_or_else(|| {
        build_mlwe_envelope_parameter_set(
            MlweEnvelopeParameterSetConstructorParamsOverrides::default(),
        )
    });
    let e_rest_polynomials = overrides.e_rest_polynomials.unwrap_or_else(|| {
        let mut coeffs = vec![0_i64; 256];
        coeffs[0] = 321;
        coeffs[1] = -654;
        let poly = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
            degree: Some(CyclotomicDegree::Primary256),
            coefficients: Some(coeffs),
        });
        vec![poly; parameters.e_rest_len()]
    });
    let credential_e_rest = overrides.credential_e_rest.unwrap_or_else(|| {
        let ring_engine = build_lattice_ring_engine(LatticeRingEngineConstructorParamsOverrides);
        ring_engine
            .pack_secret_polynomials(
                PackSecretPolynomialsParams {
                    degree: CyclotomicDegree::Primary256,
                    coefficient_bound: parameters.payload_abs_bound(),
                    material_kind: SecretMaterialKind::DecryptedCredential,
                },
                PackSecretPolynomialsPayload {
                    polynomials: &e_rest_polynomials,
                },
            )
            .expect("default e_rest polynomials pack under DecryptedCredential")
            .secret_wrapper
    });
    MlweUnmaskedCredentialConstructorParams {
        parameters,
        e_rest_polynomials,
        credential_e_rest,
    }
}

/// Builds a real validated zeroize-on-drop [`MlweUnmaskedCredential`] via [`MlweUnmaskedCredential::try_new`].
pub fn build_mlwe_unmasked_credential(
    overrides: MlweUnmaskedCredentialConstructorParamsOverrides,
) -> MlweUnmaskedCredential {
    MlweUnmaskedCredential::try_new(build_mlwe_unmasked_credential_constructor_params(overrides))
        .expect("built MlweUnmaskedCredentialConstructorParams satisfy payload and wrapper bounds")
}
