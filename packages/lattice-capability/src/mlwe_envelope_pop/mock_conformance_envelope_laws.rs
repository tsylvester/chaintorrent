//! `E81` `I_ν`-omitted stream masking/unmasking, single-use pre-effect recovery, swap-refusal, and secret
//! redaction/zeroization conformance laws for [`super::mock_conformance::run_mlwe_envelope_pop_conformance`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_public_single_use_wrapper, build_single_use_wrapper,
};
use protocol_products::credential_forms::{CredentialForm, IdentityScope};
use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;

use crate::discrete_gaussian::MIN_SAMPLER_SEED_BYTE_LENGTH;
use crate::ntt_ring::SignedPolynomial;

use super::interface::{
    MlweEnvelopeParameterSet, MlwePopRegistrationContext, MlweSecurityCategory,
    POP_BINDING_DIGEST_BYTES,
};
use super::interface_containers::CategoryAlgebraAndForm;
use super::interface_envelope_ops::{
    DecodeEnvelopeCiphertextParams, DecodeEnvelopeCiphertextPayload,
    EncodeSingleUseWrapCoinsParams, EncodeSingleUseWrapCoinsPayload, ExpandStreamMatrixParams,
    ExpandStreamMatrixPayload, IMlweEnvelopePopCapability, InspectSingleUseWrapCoinsParams,
    InspectSingleUseWrapCoinsPayload, MaskCredentialSingleUseParams,
    MaskCredentialSingleUsePayload, MaskCredentialStreamParams, MaskCredentialStreamPayload,
    PackCredentialERestParams, PackCredentialERestPayload, PackWrapCoinsParams,
    PackWrapCoinsPayload, SampleWrapCoinsParams, SampleWrapCoinsPayload,
    UnmaskCredentialStreamParams, UnmaskCredentialStreamPayload, UnpackCredentialERestParams,
    UnpackCredentialERestPayload, UnpackWrapCoinsParams, UnpackWrapCoinsPayload,
};
use super::interface_keygen_pop_ops::{
    ExpandRecipientMatrixParams, ExpandRecipientMatrixPayload, GenerateRecipientKeypairParams,
    GenerateRecipientKeypairPayload,
};
use super::mock::{
    DEFAULT_MLWE_PARAMETER_SET_DIGEST, MlwePopRegistrationContextConstructorParamsOverrides,
    build_mlwe_pop_registration_context, build_seeded_e_rest_vector,
};
use super::mock_conformance::{
    MlweEnvelopePopConformanceCheck, MlweEnvelopePopConformanceError,
    MlweEnvelopePopConformanceParams, MlweEnvelopePopConformancePayload,
    MlweEnvelopePopConformanceReturn, MlweEnvelopePopConformanceSuccessReturn,
};
use super::mock_conformance_laws::{
    VerifiedKeypairArtifact, conformance_op_failed, verify_recipient_keygen_law, verify_t1_pop_law,
};

fn algebra_and_form_for_category(category: MlweSecurityCategory) -> CategoryAlgebraAndForm {
    match category {
        MlweSecurityCategory::Cat3 => CategoryAlgebraAndForm {
            algebra: EnvelopeAlgebraIdentifier::ModuleLweCat3,
            credential_form: CredentialForm::C12MpCat3Asset,
        },
        MlweSecurityCategory::Cat5 => CategoryAlgebraAndForm {
            algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
            credential_form: CredentialForm::C12MpCat5Asset,
        },
    }
}

pub(super) fn verify_e81_stream_and_single_use_laws<C: IMlweEnvelopePopCapability>(
    capability: &C,
    parameters: &MlweEnvelopeParameterSet,
    parameter_set_digest: [u8; POP_BINDING_DIGEST_BYTES],
    keypair: &VerifiedKeypairArtifact,
    sampler_seed: &SecretWrapper,
    e_rest_polynomials: &[SignedPolynomial],
    sample_index: u64,
) -> Result<(), MlweEnvelopePopConformanceError> {
    let public_key = &keypair.public_key;
    let secret_key = &keypair.secret_key;
    let check_stream = MlweEnvelopePopConformanceCheck::E81StreamMaskUnmaskZeroErrorRoundTrip;
    let regime = parameters.pop_abdlop().regime();
    let category = parameters.security_category();
    let ctx_bytes = sample_index.to_le_bytes();

    let public_matrix = capability
        .expand_recipient_public_matrix(
            ExpandRecipientMatrixParams {
                parameters: parameters.clone(),
            },
            ExpandRecipientMatrixPayload {
                matrix_seed_b: *public_key.matrix_seed_b(),
            },
        )
        .map_err(|e| conformance_op_failed(check_stream, parameters, sample_index, e))?
        .matrix;
    let stream_matrix = capability
        .expand_stream_matrix(
            ExpandStreamMatrixParams {
                parameters: parameters.clone(),
            },
            ExpandStreamMatrixPayload {
                parameter_set_digest,
                matrix_seed_b: *public_key.matrix_seed_b(),
            },
        )
        .map_err(|e| conformance_op_failed(check_stream, parameters, sample_index, e))?
        .stream_matrix;
    let wrap_coins = capability
        .sample_wrap_coins(
            SampleWrapCoinsParams {
                parameters: parameters.clone(),
            },
            SampleWrapCoinsPayload {
                wrap_seed: sampler_seed,
                transcript_context: &ctx_bytes,
            },
        )
        .map_err(|e| conformance_op_failed(check_stream, parameters, sample_index, e))?
        .wrap_coins;
    let packed_coins = capability
        .pack_wrap_coins(
            PackWrapCoinsParams {
                parameters: parameters.clone(),
            },
            PackWrapCoinsPayload {
                wrap_coins: &wrap_coins,
            },
        )
        .map_err(|e| conformance_op_failed(check_stream, parameters, sample_index, e))?
        .lattice_wrap_coins;
    let unpacked_coins = capability
        .unpack_wrap_coins(
            UnpackWrapCoinsParams {
                parameters: parameters.clone(),
            },
            UnpackWrapCoinsPayload {
                lattice_wrap_coins: &packed_coins,
            },
        )
        .map_err(|e| conformance_op_failed(check_stream, parameters, sample_index, e))?
        .wrap_coins;

    let packed_e_rest = capability
        .pack_credential_e_rest(
            PackCredentialERestParams {
                parameters: parameters.clone(),
            },
            PackCredentialERestPayload { e_rest_polynomials },
        )
        .map_err(|e| conformance_op_failed(check_stream, parameters, sample_index, e))?
        .credential_e_rest;
    let unpacked_cred = capability
        .unpack_credential_e_rest(
            UnpackCredentialERestParams {
                parameters: parameters.clone(),
            },
            UnpackCredentialERestPayload {
                credential_e_rest: &packed_e_rest,
            },
        )
        .map_err(|e| conformance_op_failed(check_stream, parameters, sample_index, e))?
        .credential;

    let ciphertext = capability
        .mask_credential_stream(
            MaskCredentialStreamParams {
                parameters: parameters.clone(),
            },
            MaskCredentialStreamPayload {
                public_key,
                public_matrix: &public_matrix,
                stream_matrix: &stream_matrix,
                wrap_coins: &wrap_coins,
                e_rest_polynomials,
            },
        )
        .map_err(|e| conformance_op_failed(check_stream, parameters, sample_index, e))?
        .ciphertext;
    let decoded_ct = capability
        .decode_envelope_ciphertext(
            DecodeEnvelopeCiphertextParams {
                parameters: parameters.clone(),
            },
            DecodeEnvelopeCiphertextPayload {
                kem_ciphertext_ct_kem: ciphertext.kem_ciphertext_ct_kem(),
                payload_stream_ct_pay: ciphertext.payload_stream_ct_pay(),
            },
        )
        .map_err(|e| conformance_op_failed(check_stream, parameters, sample_index, e))?
        .ciphertext;
    let unmasked = capability
        .unmask_credential_stream(
            UnmaskCredentialStreamParams {
                parameters: parameters.clone(),
            },
            UnmaskCredentialStreamPayload {
                secret_key,
                stream_matrix: &stream_matrix,
                ciphertext: &decoded_ct,
            },
        )
        .map_err(|e| conformance_op_failed(check_stream, parameters, sample_index, e))?
        .credential;

    if unpacked_coins != wrap_coins
        || unpacked_cred.e_rest_polynomials() != e_rest_polynomials
        || decoded_ct != ciphertext
        || unmasked.e_rest_polynomials() != e_rest_polynomials
    {
        return Err(MlweEnvelopePopConformanceError::LawViolated {
            check: check_stream,
            category,
            regime,
            sample_index,
        });
    }

    // Law 5: SingleUseSeedAndWrapCoinsPreEffectRecovery
    let check_su = MlweEnvelopePopConformanceCheck::SingleUseSeedAndWrapCoinsPreEffectRecovery;
    let suite = algebra_and_form_for_category(category);
    let single_use_coins = capability
        .encode_single_use_wrap_coins(
            EncodeSingleUseWrapCoinsParams {
                parameters: parameters.clone(),
                identity_scope: IdentityScope::Asset,
            },
            EncodeSingleUseWrapCoinsPayload {
                wrap_coins: &wrap_coins,
            },
        )
        .map_err(|e| conformance_op_failed(check_su, parameters, sample_index, e))?
        .single_use_wrap_coins;
    let wrong_scope_inspect = capability.inspect_single_use_wrap_coins(
        InspectSingleUseWrapCoinsParams {
            parameters: parameters.clone(),
            identity_scope: IdentityScope::Entitlement,
        },
        InspectSingleUseWrapCoinsPayload {
            single_use_wrap_coins: &single_use_coins,
        },
    );
    if wrong_scope_inspect.is_ok() {
        return Err(MlweEnvelopePopConformanceError::RefusalContractBroken {
            check: check_su,
            category,
            regime,
            sample_index,
            actual_error: None,
        });
    }
    let inspected_coins = capability
        .inspect_single_use_wrap_coins(
            InspectSingleUseWrapCoinsParams {
                parameters: parameters.clone(),
                identity_scope: IdentityScope::Asset,
            },
            InspectSingleUseWrapCoinsPayload {
                single_use_wrap_coins: &single_use_coins,
            },
        )
        .map_err(|e| conformance_op_failed(check_su, parameters, sample_index, e))?
        .wrap_coins;
    if inspected_coins != wrap_coins {
        return Err(MlweEnvelopePopConformanceError::LawViolated {
            check: check_su,
            category,
            regime,
            sample_index,
        });
    }

    let public_su =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default());
    let expected_public_form = public_su.form_descriptor();
    let refusal = capability.mask_credential_from_single_use_seed(
        MaskCredentialSingleUseParams {
            parameters: parameters.clone(),
            envelope_algebra: suite.algebra,
            credential_form: suite.credential_form,
        },
        MaskCredentialSingleUsePayload {
            parameter_set_digest,
            public_key,
            credential_e_rest: &packed_e_rest,
            wrap_seed: public_su,
            transcript_context: &ctx_bytes,
        },
    );
    let Err(mask_err) = refusal else {
        return Err(MlweEnvelopePopConformanceError::RefusalContractBroken {
            check: check_su,
            category,
            regime,
            sample_index,
            actual_error: None,
        });
    };
    let recovered_su = mask_err.into_unconsumed();
    if recovered_su.form_descriptor() != expected_public_form {
        return Err(MlweEnvelopePopConformanceError::LawViolated {
            check: check_su,
            category,
            regime,
            sample_index,
        });
    }

    let secret_form = sampler_seed.form_descriptor();
    let valid_su_seed = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::AssetScoped { secret_form }),
        material: Some(SingleUseMaterial::Secret(sampler_seed.clone())),
    });
    let su_masked = capability
        .mask_credential_from_single_use_seed(
            MaskCredentialSingleUseParams {
                parameters: parameters.clone(),
                envelope_algebra: suite.algebra,
                credential_form: suite.credential_form,
            },
            MaskCredentialSingleUsePayload {
                parameter_set_digest,
                public_key,
                credential_e_rest: &packed_e_rest,
                wrap_seed: valid_su_seed,
                transcript_context: &ctx_bytes,
            },
        )
        .map_err(|e| {
            conformance_op_failed(check_su, parameters, sample_index, e.reason().clone())
        })?;
    let su_unmasked = capability
        .unmask_credential_stream(
            UnmaskCredentialStreamParams {
                parameters: parameters.clone(),
            },
            UnmaskCredentialStreamPayload {
                secret_key,
                stream_matrix: &stream_matrix,
                ciphertext: &su_masked.ciphertext,
            },
        )
        .map_err(|e| conformance_op_failed(check_su, parameters, sample_index, e))?
        .credential;
    if su_unmasked.e_rest_polynomials() != e_rest_polynomials {
        return Err(MlweEnvelopePopConformanceError::LawViolated {
            check: check_su,
            category,
            regime,
            sample_index,
        });
    }

    // Law 6: CrossKeyCoinAndAlgebraSwapRefusal
    let check_swap = MlweEnvelopePopConformanceCheck::CrossKeyCoinAndAlgebraSwapRefusal;
    let other_kp = capability
        .generate_recipient_keypair(
            GenerateRecipientKeypairParams {
                parameters: parameters.clone(),
            },
            GenerateRecipientKeypairPayload {
                keygen_seed: sampler_seed,
                transcript_context: b"conformance-other-recipient-keypair",
            },
        )
        .map_err(|e| conformance_op_failed(check_swap, parameters, sample_index, e))?;
    let wrong_key_unmask = capability.unmask_credential_stream(
        UnmaskCredentialStreamParams {
            parameters: parameters.clone(),
        },
        UnmaskCredentialStreamPayload {
            secret_key: &other_kp.secret_key,
            stream_matrix: &stream_matrix,
            ciphertext: &ciphertext,
        },
    );
    if wrong_key_unmask.is_ok() {
        return Err(MlweEnvelopePopConformanceError::RefusalContractBroken {
            check: check_swap,
            category,
            regime,
            sample_index,
            actual_error: None,
        });
    }

    let mut swapped_digest = parameter_set_digest;
    swapped_digest[0] ^= 0xFF;
    if swapped_digest == [0_u8; POP_BINDING_DIGEST_BYTES] {
        swapped_digest[0] = 1;
    }
    let wrong_stream_matrix = capability
        .expand_stream_matrix(
            ExpandStreamMatrixParams {
                parameters: parameters.clone(),
            },
            ExpandStreamMatrixPayload {
                parameter_set_digest: swapped_digest,
                matrix_seed_b: *public_key.matrix_seed_b(),
            },
        )
        .map_err(|e| conformance_op_failed(check_swap, parameters, sample_index, e))?
        .stream_matrix;
    let wrong_digest_unmask = capability.unmask_credential_stream(
        UnmaskCredentialStreamParams {
            parameters: parameters.clone(),
        },
        UnmaskCredentialStreamPayload {
            secret_key,
            stream_matrix: &wrong_stream_matrix,
            ciphertext: &ciphertext,
        },
    );
    if wrong_digest_unmask.is_ok() {
        return Err(MlweEnvelopePopConformanceError::RefusalContractBroken {
            check: check_swap,
            category,
            regime,
            sample_index,
            actual_error: None,
        });
    }

    // Law 7: SecretRedactionAndZeroizationSafety
    let check_redact = MlweEnvelopePopConformanceCheck::SecretRedactionAndZeroizationSafety;
    let sk_dbg = format!("{secret_key:?} {secret_key}");
    let coins_dbg = format!("{wrap_coins:?} {wrap_coins}");
    let cred_dbg = format!("{unmasked:?} {unmasked}");
    let first_e_coeff = e_rest_polynomials
        .first()
        .and_then(|p| p.coefficients().iter().find(|&&v| v.unsigned_abs() > 1_000))
        .copied();
    if let Some(marker_coeff) = first_e_coeff {
        let needle = marker_coeff.to_string();
        if cred_dbg.contains(&needle) {
            return Err(MlweEnvelopePopConformanceError::LawViolated {
                check: check_redact,
                category,
                regime,
                sample_index,
            });
        }
    }
    if !sk_dbg.contains("MlweRecipientSecretKey")
        || !coins_dbg.contains("MlweSampledWrapCoins")
        || !cred_dbg.contains("MlweUnmaskedCredential")
    {
        return Err(MlweEnvelopePopConformanceError::LawViolated {
            check: check_redact,
            category,
            regime,
            sample_index,
        });
    }

    Ok(())
}

fn verify_one_mlwe_conformance_case<C: IMlweEnvelopePopCapability>(
    capability: &C,
    parameters: &MlweEnvelopeParameterSet,
    registration_context: &MlwePopRegistrationContext,
    parameter_set_digest: [u8; POP_BINDING_DIGEST_BYTES],
    sampler_seed: &SecretWrapper,
    e_rest_polynomials: &[SignedPolynomial],
    sample_index: u64,
) -> Result<(), MlweEnvelopePopConformanceError> {
    let keypair = verify_recipient_keygen_law(capability, parameters, sampler_seed, sample_index)?;
    verify_t1_pop_law(
        capability,
        parameters,
        registration_context,
        &keypair.public_key,
        &keypair.secret_key,
        sampler_seed,
        sample_index,
    )?;
    verify_e81_stream_and_single_use_laws(
        capability,
        parameters,
        parameter_set_digest,
        &keypair,
        sampler_seed,
        e_rest_polynomials,
        sample_index,
    )?;
    Ok(())
}

pub(super) fn verify_all_mlwe_conformance_laws<C: IMlweEnvelopePopCapability>(
    capability: &C,
    params: MlweEnvelopePopConformanceParams,
    payload: &MlweEnvelopePopConformancePayload,
) -> MlweEnvelopePopConformanceReturn {
    let mut cases_verified: usize = 0;

    for (idx, reg) in payload.regression_cases.iter().enumerate() {
        let sample_index = u64::try_from(idx).unwrap_or(0);
        verify_one_mlwe_conformance_case(
            capability,
            &reg.parameters,
            &reg.registration_context,
            reg.parameter_set_digest,
            &reg.sampler_seed,
            &reg.e_rest_polynomials,
            sample_index,
        )?;
        cases_verified = cases_verified.saturating_add(1);
    }

    let sampler_seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
            declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
        }),
        secret_bytes: Some(params.seed.to_vec()),
    });

    for parameters in &payload.parameter_sets {
        let suite = algebra_and_form_for_category(parameters.security_category());
        let registration_context = build_mlwe_pop_registration_context(
            MlwePopRegistrationContextConstructorParamsOverrides {
                envelope_algebra: Some(suite.algebra),
                ..Default::default()
            },
        );
        for sample_offset in 0..params.sample_count {
            let sample_index = u64::from(sample_offset);
            let e_rest_polynomials =
                build_seeded_e_rest_vector(parameters, params.seed, sample_index);
            verify_one_mlwe_conformance_case(
                capability,
                parameters,
                &registration_context,
                DEFAULT_MLWE_PARAMETER_SET_DIGEST,
                &sampler_seed,
                &e_rest_polynomials,
                sample_index,
            )?;
            cases_verified = cases_verified.saturating_add(1);
        }
    }

    Ok(MlweEnvelopePopConformanceSuccessReturn { cases_verified })
}
