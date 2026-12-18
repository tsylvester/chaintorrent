//! Recipient keygen/codec and `0x09` `ctMlwePopVerify` `T1` short-key PoP (`CompressingRegimeB` and
//! `StatisticallyBindingRegimeA`) conformance laws for [`super::mock_conformance::run_mlwe_envelope_pop_conformance`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::SecretWrapper;

use crate::abdlop_commitment::{AbdlopBindingRegime, FiatShamirStage};

use super::interface::{
    MlweEnvelopeParameterSet, MlweEnvelopePopError, MlwePopRegistrationContext,
    MlwePopRegistrationContextConstructorParams, MlweRecipientPublicKey, MlweRecipientSecretKey,
};
use super::interface_envelope_ops::IMlweEnvelopePopCapability;
use super::interface_keygen_pop_ops::{
    DecodeRecipientPublicKeyParams, DecodeRecipientPublicKeyPayload,
    DecodeRecipientSecretKeyParams, DecodeRecipientSecretKeyPayload, ExpandRecipientMatrixParams,
    ExpandRecipientMatrixPayload, GenerateRecipientKeypairParams, GenerateRecipientKeypairPayload,
    ProveShortKeyPopParams, ProveShortKeyPopPayload, VerifyShortKeyPopParams,
    VerifyShortKeyPopPayload,
};
use super::mock_conformance::{MlweEnvelopePopConformanceCheck, MlweEnvelopePopConformanceError};

pub(super) fn conformance_op_failed(
    check: MlweEnvelopePopConformanceCheck,
    parameters: &MlweEnvelopeParameterSet,
    sample_index: u64,
    error: MlweEnvelopePopError,
) -> MlweEnvelopePopConformanceError {
    MlweEnvelopePopConformanceError::OperationFailed {
        check,
        category: parameters.security_category(),
        regime: parameters.pop_abdlop().regime(),
        sample_index,
        error: Box::new(error),
    }
}

pub(super) struct VerifiedKeypairArtifact {
    pub(super) public_key: MlweRecipientPublicKey,
    pub(super) secret_key: MlweRecipientSecretKey,
}

pub(super) fn verify_recipient_keygen_law<C: IMlweEnvelopePopCapability>(
    capability: &C,
    parameters: &MlweEnvelopeParameterSet,
    sampler_seed: &SecretWrapper,
    sample_index: u64,
) -> Result<VerifiedKeypairArtifact, MlweEnvelopePopConformanceError> {
    let check = MlweEnvelopePopConformanceCheck::RecipientKeygenDeterminismAndPackingRoundTrip;
    let ctx_bytes = sample_index.to_le_bytes();

    let first = capability
        .generate_recipient_keypair(
            GenerateRecipientKeypairParams {
                parameters: parameters.clone(),
            },
            GenerateRecipientKeypairPayload {
                keygen_seed: sampler_seed,
                transcript_context: &ctx_bytes,
            },
        )
        .map_err(|e| conformance_op_failed(check, parameters, sample_index, e))?;
    let replay = capability
        .generate_recipient_keypair(
            GenerateRecipientKeypairParams {
                parameters: parameters.clone(),
            },
            GenerateRecipientKeypairPayload {
                keygen_seed: sampler_seed,
                transcript_context: &ctx_bytes,
            },
        )
        .map_err(|e| conformance_op_failed(check, parameters, sample_index, e))?;
    let other_ctx = sample_index.wrapping_add(1).to_le_bytes();
    let separated = capability
        .generate_recipient_keypair(
            GenerateRecipientKeypairParams {
                parameters: parameters.clone(),
            },
            GenerateRecipientKeypairPayload {
                keygen_seed: sampler_seed,
                transcript_context: &other_ctx,
            },
        )
        .map_err(|e| conformance_op_failed(check, parameters, sample_index, e))?;

    let reexpanded_b0 = capability
        .expand_recipient_public_matrix(
            ExpandRecipientMatrixParams {
                parameters: parameters.clone(),
            },
            ExpandRecipientMatrixPayload {
                matrix_seed_b: *first.public_key.matrix_seed_b(),
            },
        )
        .map_err(|e| conformance_op_failed(check, parameters, sample_index, e))?
        .matrix;
    let decoded_pk = capability
        .decode_recipient_public_key(
            DecodeRecipientPublicKeyParams {
                parameters: parameters.clone(),
            },
            DecodeRecipientPublicKeyPayload {
                matrix_seed_b: *first.public_key.matrix_seed_b(),
                public_vector_t_b: first.public_key.public_vector_t_b(),
            },
        )
        .map_err(|e| conformance_op_failed(check, parameters, sample_index, e))?
        .public_key;
    let decoded_sk = capability
        .decode_recipient_secret_key(
            DecodeRecipientSecretKeyParams {
                parameters: parameters.clone(),
            },
            DecodeRecipientSecretKeyPayload {
                short_secret_s_b: first.secret_key.short_secret_s_b(),
            },
        )
        .map_err(|e| conformance_op_failed(check, parameters, sample_index, e))?
        .secret_key;

    if first.public_key != replay.public_key
        || first.secret_key != replay.secret_key
        || first.public_matrix != reexpanded_b0
        || first.public_key == separated.public_key
        || decoded_pk != first.public_key
        || decoded_sk != first.secret_key
    {
        return Err(MlweEnvelopePopConformanceError::LawViolated {
            check,
            category: parameters.security_category(),
            regime: parameters.pop_abdlop().regime(),
            sample_index,
        });
    }

    Ok(VerifiedKeypairArtifact {
        public_key: first.public_key,
        secret_key: first.secret_key,
    })
}

pub(super) fn verify_t1_pop_law<C: IMlweEnvelopePopCapability>(
    capability: &C,
    parameters: &MlweEnvelopeParameterSet,
    registration_context: &MlwePopRegistrationContext,
    public_key: &MlweRecipientPublicKey,
    secret_key: &MlweRecipientSecretKey,
    sampler_seed: &SecretWrapper,
    sample_index: u64,
) -> Result<(), MlweEnvelopePopConformanceError> {
    let regime = parameters.pop_abdlop().regime();
    let check = match regime {
        AbdlopBindingRegime::CompressingRegimeB => {
            MlweEnvelopePopConformanceCheck::T1ShortKeyPopRegimeBCompletenessAndBinding
        }
        AbdlopBindingRegime::StatisticallyBindingRegimeA => {
            MlweEnvelopePopConformanceCheck::T1ShortKeyPopRegimeACompletenessAndTamperRefusal
        }
    };
    let ctx_bytes = sample_index.to_le_bytes();

    let proven = capability
        .prove_short_key_pop(
            ProveShortKeyPopParams {
                parameters: parameters.clone(),
            },
            ProveShortKeyPopPayload {
                registration_context,
                public_key,
                secret_key,
                proving_seed: sampler_seed,
                transcript_context: &ctx_bytes,
            },
        )
        .map_err(|e| conformance_op_failed(check, parameters, sample_index, e))?;

    let verified = capability
        .verify_short_key_pop(
            VerifyShortKeyPopParams {
                parameters: parameters.clone(),
            },
            VerifyShortKeyPopPayload {
                registration_context,
                public_key,
                t1_pop_proof_bytes: proven.pop_proof.t1_pop_proof_bytes(),
            },
        )
        .map_err(|e| conformance_op_failed(check, parameters, sample_index, e))?;

    if proven.final_chaining_digest.stage() != FiatShamirStage::ChallengeStage
        || verified.final_chaining_digest != proven.final_chaining_digest
    {
        return Err(MlweEnvelopePopConformanceError::LawViolated {
            check,
            category: parameters.security_category(),
            regime,
            sample_index,
        });
    }

    let mut swapped_suite = *registration_context.suite_id_bytes();
    swapped_suite[0] ^= 0x01;
    if swapped_suite == [0_u8; 64] {
        swapped_suite[0] = 1;
    }
    let tampered_ctx =
        MlwePopRegistrationContext::try_new(MlwePopRegistrationContextConstructorParams {
            envelope_algebra: registration_context.envelope_algebra(),
            suite_id_bytes: swapped_suite,
            principal_wire_code: registration_context.principal_wire_code(),
            principal_bytes: registration_context.principal_bytes().to_vec(),
            signer_commitment_wire_code: registration_context.signer_commitment_wire_code(),
            signer_scheme_id: registration_context.signer_scheme_id(),
            signer_key_commitment_bytes: *registration_context.signer_key_commitment_bytes(),
            public_key_digest: *registration_context.public_key_digest(),
        })
        .expect("non-zero flipped suite_id_bytes constructs valid registration context");

    let swapped_res = capability.verify_short_key_pop(
        VerifyShortKeyPopParams {
            parameters: parameters.clone(),
        },
        VerifyShortKeyPopPayload {
            registration_context: &tampered_ctx,
            public_key,
            t1_pop_proof_bytes: proven.pop_proof.t1_pop_proof_bytes(),
        },
    );
    if swapped_res.is_ok() {
        return Err(MlweEnvelopePopConformanceError::RefusalContractBroken {
            check,
            category: parameters.security_category(),
            regime,
            sample_index,
            actual_error: None,
        });
    }

    let mut truncated = proven.pop_proof.t1_pop_proof_bytes().to_vec();
    truncated.pop();
    let tampered_wire_res = capability.verify_short_key_pop(
        VerifyShortKeyPopParams {
            parameters: parameters.clone(),
        },
        VerifyShortKeyPopPayload {
            registration_context,
            public_key,
            t1_pop_proof_bytes: &truncated,
        },
    );
    if tampered_wire_res.is_ok() {
        return Err(MlweEnvelopePopConformanceError::RefusalContractBroken {
            check,
            category: parameters.security_category(),
            regime,
            sample_index,
            actual_error: None,
        });
    }

    Ok(())
}
