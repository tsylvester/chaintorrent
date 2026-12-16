//! Suite-isolation, keygen, and Schnorr PoP conformance checks for [`super::run_elgamal_envelope_conformance`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretWrapper,
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use hash_to_scalar_capability::scalar_hash_trait::IHashToScalarCapability;
use pairing_capability::pairing_trait::{
    AdmitPairingCollaboratorDeps, AdmitPairingCollaboratorParams, AdmitPairingCollaboratorPayload,
    DeclarationParams, DeclarationPayload, DecodePointParams, DecodeScalarParams,
    DecodeScalarPayload, EncodePointParams, EncodedPointPayload, GroupConstantParams,
    GroupConstantPayload, GroupInspectPayload, GroupScalarMulParams, GroupScalarMulPayload,
    IPairingCapability, IdentityPointPolicy, PairingCurveIdentifier, SCALAR_CANONICAL_BYTES,
    ScalarConstantParams, ScalarConstantPayload, ScalarUnaryParams, ScalarUnaryPayload,
    ScalarZeroPolicy, SourceGroupEncodingFormat, admit_pairing_collaborator,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;

use super::interface::{
    BYTES64_DIGEST_LENGTH, EVM_PRINCIPAL_BYTE_LENGTH, ElGamalPopContext,
    ElGamalPopContextConstructorParams, ElGamalPopPrincipalBytes, ElGamalSecretSlot,
    InternalCredentialMaterialReturn, SecretScalarMaterialInput,
};
use super::interface_capability::{
    DecodePublicKeyProductParams, DecodePublicKeyProductPayload, DeriveRecipientKeypairParams,
    DeriveRecipientKeypairPayload, IElGamalEnvelopeCapability, ProveSchnorrPopParams,
    ProveSchnorrPopPayload, SuiteDeclarationParams, SuiteDeclarationPayload,
    VerifyPopProductsParams, VerifyPopProductsPayload, VerifySchnorrPopParams,
    VerifySchnorrPopPayload,
};
use super::interface_error::{
    ElGamalEnvelopeConformanceCheck, ElGamalEnvelopeConformanceError,
    ElGamalEnvelopeConformanceParams, ElGamalEnvelopeError, ElGamalEnvelopeRegressionCase,
    InternalConformanceUnitReturn, InternalDerivedKeypairConformanceReturn,
};
use super::interface_material::{ElGamalCredentialMaterial, ElGamalEnvelopeCapability};
use super::mock::default_algebra_for_curve;
use super::mock_pop_and_credential::{
    SchnorrPopProofMaterialOverrides, build_schnorr_pop_proof_material,
};
use super::mock_product_helpers::{
    encode_pop_statement_product_from_material, encode_public_key_product_from_material,
};

pub(super) fn fail_conformance(
    failed_check: ElGamalEnvelopeConformanceCheck,
    detail: impl Into<String>,
    regression: Option<&ElGamalEnvelopeRegressionCase>,
) -> ElGamalEnvelopeConformanceError {
    ElGamalEnvelopeConformanceError {
        failed_check,
        detail: detail.into(),
        minimized_regression: regression.cloned().map(Box::new),
    }
}

pub(super) fn wrap_seed_for_slot(
    slot: ElGamalSecretSlot,
    bytes: [u8; SCALAR_CANONICAL_BYTES],
) -> SecretWrapper {
    build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(slot.canonical_secret_form()),
        secret_bytes: Some(bytes.to_vec()),
    })
}

pub(super) fn build_credential_from_seeds<P: IPairingCapability>(
    pairing: &P,
    curve: PairingCurveIdentifier,
    credential_form: CredentialForm,
    a_seed: [u8; SCALAR_CANONICAL_BYTES],
    b_seed: [u8; SCALAR_CANONICAL_BYTES],
) -> InternalCredentialMaterialReturn<P::G1Element, P::G2Element> {
    let scalar_a = pairing
        .decode_scalar(
            DecodeScalarParams {
                zero_policy: ScalarZeroPolicy::Reject,
            },
            DecodeScalarPayload { bytes: &a_seed },
        )
        .map_err(ElGamalEnvelopeError::PairingCapability)?;
    let scalar_b = pairing
        .decode_scalar(
            DecodeScalarParams {
                zero_policy: ScalarZeroPolicy::Reject,
            },
            DecodeScalarPayload { bytes: &b_seed },
        )
        .map_err(ElGamalEnvelopeError::PairingCapability)?;
    let g1 = pairing.g1_generator(GroupConstantParams, GroupConstantPayload);
    let g2 = pairing.g2_generator(GroupConstantParams, GroupConstantPayload);
    let point_a_g1 = pairing.g1_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &g1,
            scalar: &scalar_a,
        },
    );
    let point_b_g2 = pairing.g2_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &g2,
            scalar: &scalar_b,
        },
    );
    let fmt = EncodePointParams {
        format: SourceGroupEncodingFormat::EvmPrecompile,
    };
    let a_bytes = pairing
        .encode_g1(
            fmt,
            GroupInspectPayload {
                element: &point_a_g1,
            },
        )
        .bytes;
    let b_bytes = pairing
        .encode_g2(
            fmt,
            GroupInspectPayload {
                element: &point_b_g2,
            },
        )
        .bytes;
    let a_len = a_bytes.len();
    let b_len = b_bytes.len();
    let point_a_g1_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::DecryptedCredential {
            declared_byte_length: a_len,
        }),
        secret_bytes: Some(a_bytes),
    });
    let point_b_g2_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::DecryptedCredential {
            declared_byte_length: b_len,
        }),
        secret_bytes: Some(b_bytes),
    });
    Ok(ElGamalCredentialMaterial {
        curve,
        credential_form,
        point_a_g1,
        point_b_g2,
        point_a_g1_secret,
        point_b_g2_secret,
    })
}

pub(super) fn verify_suite_and_isolation<
    P: IPairingCapability,
    H: IHashToScalarCapability + 'static,
>(
    capability: &ElGamalEnvelopeCapability<P, H>,
    params: ElGamalEnvelopeConformanceParams,
) -> InternalConformanceUnitReturn {
    let decl = capability.suite_declaration(SuiteDeclarationParams, SuiteDeclarationPayload);
    if decl.curve() != params.expected_curve
        || decl.scalar_hash_algorithm() != params.expected_scalar_hash_algorithm
    {
        return Err(fail_conformance(
            ElGamalEnvelopeConformanceCheck::SuiteDeclarationAdmission,
            "suite_declaration disagreed with expected_curve or expected_scalar_hash_algorithm",
            None,
        ));
    }

    let raw_decl = capability
        .pairing()
        .declaration(DeclarationParams, DeclarationPayload);
    if admit_pairing_collaborator(
        &AdmitPairingCollaboratorDeps,
        AdmitPairingCollaboratorParams {
            expected_curve: params.expected_curve,
            expected_verifier_form: params.expected_curve.verifier_form(),
            expected_target_group_encoding: params.expected_curve.canonical_target_group_encoding(),
            expected_scalar_modulus_be: params.expected_curve.scalar_modulus_be(),
        },
        AdmitPairingCollaboratorPayload {
            declaration: raw_decl,
        },
    )
    .is_err()
    {
        return Err(fail_conformance(
            ElGamalEnvelopeConformanceCheck::SuiteDeclarationAdmission,
            "admit_pairing_collaborator rejected capability pairing declaration",
            None,
        ));
    }

    let other_curve = match params.expected_curve {
        PairingCurveIdentifier::Bn254 => PairingCurveIdentifier::Bls12_381,
        PairingCurveIdentifier::Bls12_381 => PairingCurveIdentifier::Bn254,
    };
    let other_alg = default_algebra_for_curve(other_curve);
    if decl.admits_envelope_algebra(other_alg)
        || decl.admits_envelope_algebra(EnvelopeAlgebraIdentifier::ModuleLweCat5)
        || decl.admits_envelope_algebra(EnvelopeAlgebraIdentifier::ModuleLweCat3)
        || decl.admits_envelope_algebra(EnvelopeAlgebraIdentifier::MlKem1024Pairwise)
        || decl.admits_envelope_algebra(EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise)
    {
        return Err(fail_conformance(
            ElGamalEnvelopeConformanceCheck::CrossAlgebraAndCrossCurveIsolation,
            "suite_declaration admitted non-pairing or cross-curve algebra",
            None,
        ));
    }

    let mut x_seed = [0_u8; SCALAR_CANONICAL_BYTES];
    x_seed[SCALAR_CANONICAL_BYTES.saturating_sub(1)] = 3;
    let mut y_seed = [0_u8; SCALAR_CANONICAL_BYTES];
    y_seed[SCALAR_CANONICAL_BYTES.saturating_sub(1)] = 5;
    let x_sw = wrap_seed_for_slot(ElGamalSecretSlot::RecipientScalarX, x_seed);
    let y_sw = wrap_seed_for_slot(ElGamalSecretSlot::RecipientScalarY, y_seed);
    for bad_alg in [
        EnvelopeAlgebraIdentifier::ModuleLweCat5,
        EnvelopeAlgebraIdentifier::ModuleLweCat3,
        EnvelopeAlgebraIdentifier::MlKem1024Pairwise,
        EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise,
        other_alg,
    ] {
        if capability
            .derive_recipient_keypair(
                DeriveRecipientKeypairParams {
                    envelope_algebra: bad_alg,
                },
                DeriveRecipientKeypairPayload {
                    scalar_x_seed: SecretScalarMaterialInput::CanonicalSecret(&x_sw),
                    scalar_y_seed: SecretScalarMaterialInput::CanonicalSecret(&y_sw),
                },
            )
            .is_ok()
        {
            return Err(fail_conformance(
                ElGamalEnvelopeConformanceCheck::CrossAlgebraAndCrossCurveIsolation,
                "derive_recipient_keypair accepted non-pairing or cross-curve algebra",
                None,
            ));
        }
    }

    let cur_alg = default_algebra_for_curve(params.expected_curve);
    for bad_form in [
        CredentialForm::C12MpCat5Asset,
        CredentialForm::C12MpCat3Asset,
    ] {
        if decl.admits_credential_form(cur_alg, bad_form) {
            return Err(fail_conformance(
                ElGamalEnvelopeConformanceCheck::CrossAlgebraAndCrossCurveIsolation,
                "admits_credential_form accepted pure-lattice C12-MP credential form",
                None,
            ));
        }
    }

    Ok(())
}

pub(super) fn verify_keygen_and_pop_case<
    P: IPairingCapability,
    H: IHashToScalarCapability + 'static,
>(
    capability: &ElGamalEnvelopeCapability<P, H>,
    curve: PairingCurveIdentifier,
    case: &ElGamalEnvelopeRegressionCase,
) -> InternalDerivedKeypairConformanceReturn<P::Scalar, P::G1Element, P::G2Element> {
    let envelope_algebra = default_algebra_for_curve(curve);
    let x_sw = wrap_seed_for_slot(ElGamalSecretSlot::RecipientScalarX, case.scalar_x_seed);
    let y_sw = wrap_seed_for_slot(ElGamalSecretSlot::RecipientScalarY, case.scalar_y_seed);
    let x_dup_sw = wrap_seed_for_slot(ElGamalSecretSlot::RecipientScalarY, case.scalar_x_seed);

    if capability.derive_recipient_keypair(
        DeriveRecipientKeypairParams { envelope_algebra },
        DeriveRecipientKeypairPayload {
            scalar_x_seed: SecretScalarMaterialInput::CanonicalSecret(&x_sw),
            scalar_y_seed: SecretScalarMaterialInput::CanonicalSecret(&x_dup_sw),
        },
    ) != Err(ElGamalEnvelopeError::DuplicateRecipientSecretScalars)
    {
        return Err(fail_conformance(
            ElGamalEnvelopeConformanceCheck::DualSecretKeygenHygiene,
            "derive_recipient_keypair failed to reject equal x == y secret scalars",
            Some(case),
        ));
    }

    let keypair = capability
        .derive_recipient_keypair(
            DeriveRecipientKeypairParams { envelope_algebra },
            DeriveRecipientKeypairPayload {
                scalar_x_seed: SecretScalarMaterialInput::CanonicalSecret(&x_sw),
                scalar_y_seed: SecretScalarMaterialInput::CanonicalSecret(&y_sw),
            },
        )
        .map_err(|err| {
            fail_conformance(
                ElGamalEnvelopeConformanceCheck::DualSecretKeygenHygiene,
                format!("derive_recipient_keypair failed: {err}"),
                Some(case),
            )
        })?;

    if keypair
        .secret_key
        .scalar_x_secret
        .form_descriptor()
        .custody_class()
        != SecretCustodyClass::CustodyProtected
    {
        return Err(fail_conformance(
            ElGamalEnvelopeConformanceCheck::DualSecretKeygenHygiene,
            "recipient secret key must carry CustodyProtected class",
            Some(case),
        ));
    }

    let id_g1_len = curve.g1_encoded_byte_length(SourceGroupEncodingFormat::EvmPrecompile);
    let zero_g1 = vec![0_u8; id_g1_len];
    if capability
        .pairing()
        .decode_g1(
            DecodePointParams {
                format: SourceGroupEncodingFormat::EvmPrecompile,
                identity_policy: IdentityPointPolicy::Reject,
            },
            EncodedPointPayload { bytes: &zero_g1 },
        )
        .is_ok()
    {
        return Err(fail_conformance(
            ElGamalEnvelopeConformanceCheck::PublicKeyAndPopSubgroupRejection,
            "decode_g1 under IdentityPointPolicy::Reject accepted all-zero identity point",
            Some(case),
        ));
    }

    let pk_product = encode_public_key_product_from_material(&keypair.public_key);
    let decoded_pk = capability
        .decode_public_key_product(
            DecodePublicKeyProductParams {
                expected_algebra: envelope_algebra,
            },
            DecodePublicKeyProductPayload {
                public_key_product: &pk_product,
            },
        )
        .map_err(|err| {
            fail_conformance(
                ElGamalEnvelopeConformanceCheck::PublicKeyAndPopSubgroupRejection,
                format!("decode_public_key_product failed: {err}"),
                Some(case),
            )
        })?;
    if decoded_pk != keypair.public_key {
        return Err(fail_conformance(
            ElGamalEnvelopeConformanceCheck::PublicKeyAndPopSubgroupRejection,
            "decoded public key material disagreed with derived public key",
            Some(case),
        ));
    }

    let pop_context = ElGamalPopContext::try_new(ElGamalPopContextConstructorParams {
        envelope_algebra,
        suite_id_bytes: case.suite_id_bytes,
        recipient_principal: ElGamalPopPrincipalBytes::Evm20([0x42_u8; EVM_PRINCIPAL_BYTE_LENGTH]),
        signer_scheme_id: 1_u16,
        signer_key_commitment_bytes: [0x53_u8; BYTES64_DIGEST_LENGTH],
        public_key_digest: case.public_key_digest,
    })
    .map_err(|err| {
        fail_conformance(
            ElGamalEnvelopeConformanceCheck::SchnorrPopCompletenessAndSoundness,
            format!("ElGamalPopContext::try_new failed: {err}"),
            Some(case),
        )
    })?;

    let k1_sw = wrap_seed_for_slot(ElGamalSecretSlot::PopNonceK1, case.nonce_k1_seed);
    let k2_sw = wrap_seed_for_slot(ElGamalSecretSlot::PopNonceK2, case.nonce_k2_seed);
    let k1_dup_sw = wrap_seed_for_slot(ElGamalSecretSlot::PopNonceK2, case.nonce_k1_seed);

    if capability.prove_schnorr_pop(
        ProveSchnorrPopParams { envelope_algebra },
        ProveSchnorrPopPayload {
            public_key: &keypair.public_key,
            secret_key: &keypair.secret_key,
            pop_context: &pop_context,
            nonce_k1_seed: SecretScalarMaterialInput::CanonicalSecret(&k1_sw),
            nonce_k2_seed: SecretScalarMaterialInput::CanonicalSecret(&k1_dup_sw),
        },
    ) != Err(ElGamalEnvelopeError::DuplicatePopNonceScalars)
    {
        return Err(fail_conformance(
            ElGamalEnvelopeConformanceCheck::SchnorrPopCompletenessAndSoundness,
            "prove_schnorr_pop accepted equal k1 == k2 nonces",
            Some(case),
        ));
    }

    let pop_proof = capability
        .prove_schnorr_pop(
            ProveSchnorrPopParams { envelope_algebra },
            ProveSchnorrPopPayload {
                public_key: &keypair.public_key,
                secret_key: &keypair.secret_key,
                pop_context: &pop_context,
                nonce_k1_seed: SecretScalarMaterialInput::CanonicalSecret(&k1_sw),
                nonce_k2_seed: SecretScalarMaterialInput::CanonicalSecret(&k2_sw),
            },
        )
        .map_err(|err| {
            fail_conformance(
                ElGamalEnvelopeConformanceCheck::SchnorrPopCompletenessAndSoundness,
                format!("prove_schnorr_pop failed: {err}"),
                Some(case),
            )
        })?;

    let verified = capability
        .verify_schnorr_pop(
            VerifySchnorrPopParams { envelope_algebra },
            VerifySchnorrPopPayload {
                public_key: &keypair.public_key,
                pop_context: &pop_context,
                pop_proof: &pop_proof,
            },
        )
        .map_err(|err| {
            fail_conformance(
                ElGamalEnvelopeConformanceCheck::SchnorrPopCompletenessAndSoundness,
                format!("verify_schnorr_pop rejected valid proof: {err}"),
                Some(case),
            )
        })?;
    if verified.verifier_form != curve.verifier_form() {
        return Err(fail_conformance(
            ElGamalEnvelopeConformanceCheck::SchnorrPopCompletenessAndSoundness,
            "verify_schnorr_pop reported mismatched verifier_form",
            Some(case),
        ));
    }

    let pop_product = encode_pop_statement_product_from_material(&pop_proof);
    capability
        .verify_pop_products(
            VerifyPopProductsParams {
                expected_algebra: envelope_algebra,
            },
            VerifyPopProductsPayload {
                public_key_product: &pk_product,
                pop_statement_product: &pop_product,
                pop_context: &pop_context,
            },
        )
        .map_err(|err| {
            fail_conformance(
                ElGamalEnvelopeConformanceCheck::SchnorrPopCompletenessAndSoundness,
                format!("verify_pop_products failed: {err}"),
                Some(case),
            )
        })?;

    let one = capability
        .pairing()
        .scalar_one(ScalarConstantParams, ScalarConstantPayload);
    let neg_s2 = capability.pairing().scalar_neg(
        ScalarUnaryParams,
        ScalarUnaryPayload {
            scalar: &pop_proof.response_s2,
        },
    );
    let mutated_s2 = if neg_s2 == pop_proof.response_s2 {
        one
    } else {
        neg_s2
    };
    let mutated_proof = build_schnorr_pop_proof_material(
        capability.pairing(),
        SchnorrPopProofMaterialOverrides {
            curve: Some(pop_proof.curve),
            envelope_algebra: Some(pop_proof.envelope_algebra),
            public_key_digest: Some(pop_proof.public_key_digest),
            commitment_r1_g1: Some(pop_proof.commitment_r1_g1.clone()),
            response_s1: Some(pop_proof.response_s1.clone()),
            commitment_r2_g2: Some(pop_proof.commitment_r2_g2.clone()),
            response_s2: Some(mutated_s2),
            ..SchnorrPopProofMaterialOverrides::default()
        },
    );
    if capability
        .verify_schnorr_pop(
            VerifySchnorrPopParams { envelope_algebra },
            VerifySchnorrPopPayload {
                public_key: &keypair.public_key,
                pop_context: &pop_context,
                pop_proof: &mutated_proof,
            },
        )
        .is_ok()
    {
        return Err(fail_conformance(
            ElGamalEnvelopeConformanceCheck::SchnorrPopCompletenessAndSoundness,
            "verify_schnorr_pop accepted proof with mutated G2 response s2",
            Some(case),
        ));
    }

    Ok(keypair)
}
