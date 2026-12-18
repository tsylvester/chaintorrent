//! Pre-effect single-use wrap-seed masking (`mask_credential_from_single_use_seed`) returning unconsumed
//! [`boundary_wrappers::single_use_wrapper::SingleUseWrapper`] inside [`super::MlweSingleUseMaskError`] on refusal.

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitParams, SingleUsePayloadKind,
};

use crate::abdlop_commitment::IAbdlopCommitmentCapability;
use crate::discrete_gaussian::{
    IDiscreteGaussianCapability, MAX_SAMPLER_SEED_BYTE_LENGTH, MAX_TRANSCRIPT_CONTEXT_BYTE_LENGTH,
    MIN_SAMPLER_SEED_BYTE_LENGTH,
};
use crate::ntt_ring::ILatticeRingCapability;

use super::descriptors::is_all_zero_bytes;
use super::interface::{
    MlweEnvelopePopEngine, MlweEnvelopePopError, MlweSecurityCategory, MlweSingleUseMaskError,
    MlweSingleUseMaskErrorConstructorParams,
};
use super::interface_envelope_ops::{
    EncodeSingleUseWrapCoinsParams, EncodeSingleUseWrapCoinsPayload, ExpandStreamMatrixParams,
    ExpandStreamMatrixPayload, MaskCredentialSingleUseParams, MaskCredentialSingleUsePayload,
    MaskCredentialSingleUseReturn, MaskCredentialSingleUseSuccessReturn,
    MaskCredentialStreamParams, MaskCredentialStreamPayload, SampleWrapCoinsParams,
    SampleWrapCoinsPayload, UnpackCredentialERestParams, UnpackCredentialERestPayload,
};
use super::interface_keygen_pop_ops::{ExpandRecipientMatrixParams, ExpandRecipientMatrixPayload};

impl<R, G, A> MlweEnvelopePopEngine<R, G, A>
where
    R: ILatticeRingCapability,
    G: IDiscreteGaussianCapability,
    A: IAbdlopCommitmentCapability,
{
    /// Masks `credential_e_rest` from a single-use `wrap_seed`, returning `wrap_seed` unconsumed on any pre-commit refusal.
    pub(super) fn mask_credential_from_single_use_seed_impl(
        &self,
        params: MaskCredentialSingleUseParams,
        payload: MaskCredentialSingleUsePayload<'_>,
    ) -> MaskCredentialSingleUseReturn {
        let wrap_seed = payload.wrap_seed;
        let fail_with = |reason: MlweEnvelopePopError, unconsumed| {
            Err(MlweSingleUseMaskError::new(
                MlweSingleUseMaskErrorConstructorParams { reason, unconsumed },
            ))
        };

        let algebra_category =
            match MlweSecurityCategory::try_from_envelope_algebra(params.envelope_algebra) {
                Ok(cat) => cat,
                Err(reason) => return fail_with(reason, wrap_seed),
            };
        if algebra_category != params.parameters.security_category() {
            return fail_with(
                MlweEnvelopePopError::CategoryMismatch {
                    expected_category: params.parameters.security_category(),
                    actual_category: algebra_category,
                },
                wrap_seed,
            );
        }
        if !params
            .envelope_algebra
            .admits_credential_form(params.credential_form)
        {
            return fail_with(
                MlweEnvelopePopError::IncompatibleCredentialForm {
                    envelope_algebra: params.envelope_algebra,
                    credential_form: params.credential_form,
                },
                wrap_seed,
            );
        }
        if is_all_zero_bytes(&payload.parameter_set_digest) {
            return fail_with(MlweEnvelopePopError::ZeroParameterSetDigest, wrap_seed);
        }
        if payload.public_key.parameters() != &params.parameters {
            return fail_with(MlweEnvelopePopError::ParameterSetMismatch, wrap_seed);
        }

        let seed_form = wrap_seed.form_descriptor();
        if seed_form.payload_kind() != SingleUsePayloadKind::Secret {
            return fail_with(
                MlweEnvelopePopError::SingleUseSeedNotSecret {
                    actual_payload_kind: seed_form.payload_kind(),
                },
                wrap_seed,
            );
        }
        let seed_len = seed_form.declared_byte_length();
        if !(MIN_SAMPLER_SEED_BYTE_LENGTH..=MAX_SAMPLER_SEED_BYTE_LENGTH).contains(&seed_len) {
            return fail_with(
                MlweEnvelopePopError::SeedByteLengthOutOfBounds {
                    min_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
                    max_byte_length: MAX_SAMPLER_SEED_BYTE_LENGTH,
                    actual_byte_length: seed_len,
                },
                wrap_seed,
            );
        }
        if payload.transcript_context.len() > MAX_TRANSCRIPT_CONTEXT_BYTE_LENGTH {
            return fail_with(
                MlweEnvelopePopError::TranscriptContextExceedsMaximum {
                    max_byte_length: MAX_TRANSCRIPT_CONTEXT_BYTE_LENGTH,
                    actual_byte_length: payload.transcript_context.len(),
                },
                wrap_seed,
            );
        }

        let unpacked_cred = match self.unpack_credential_e_rest_impl(
            UnpackCredentialERestParams {
                parameters: params.parameters.clone(),
            },
            UnpackCredentialERestPayload {
                credential_e_rest: payload.credential_e_rest,
            },
        ) {
            Ok(ok) => ok.credential,
            Err(reason) => return fail_with(reason, wrap_seed),
        };

        let public_matrix = match self.expand_recipient_public_matrix_impl(
            ExpandRecipientMatrixParams {
                parameters: params.parameters.clone(),
            },
            ExpandRecipientMatrixPayload {
                matrix_seed_b: *payload.public_key.matrix_seed_b(),
            },
        ) {
            Ok(ok) => ok.matrix,
            Err(reason) => return fail_with(reason, wrap_seed),
        };

        let stream_matrix = match self.expand_stream_matrix_impl(
            ExpandStreamMatrixParams {
                parameters: params.parameters.clone(),
            },
            ExpandStreamMatrixPayload {
                parameter_set_digest: payload.parameter_set_digest,
                matrix_seed_b: *payload.public_key.matrix_seed_b(),
            },
        ) {
            Ok(ok) => ok.stream_matrix,
            Err(reason) => return fail_with(reason, wrap_seed),
        };

        let borrowed_seed_bytes = wrap_seed.expose_secret_bytes().to_vec();
        let transient_seed = match SecretWrapper::try_new(SecretWrapperConstructorParams {
            form_descriptor: SecretFormDescriptor::EntropyDraw {
                declared_byte_length: seed_len,
            },
            secret_bytes: borrowed_seed_bytes,
        }) {
            Ok(sw) => sw,
            Err(err) => return fail_with(MlweEnvelopePopError::SecretWrapper(err), wrap_seed),
        };

        let wrap_coins = match self.sample_wrap_coins_impl(
            SampleWrapCoinsParams {
                parameters: params.parameters.clone(),
            },
            SampleWrapCoinsPayload {
                wrap_seed: &transient_seed,
                transcript_context: payload.transcript_context,
            },
        ) {
            Ok(ok) => ok.wrap_coins,
            Err(reason) => {
                drop(transient_seed);
                return fail_with(reason, wrap_seed);
            }
        };
        drop(transient_seed);

        let ciphertext = match self.mask_credential_stream_impl(
            MaskCredentialStreamParams {
                parameters: params.parameters.clone(),
            },
            MaskCredentialStreamPayload {
                public_key: payload.public_key,
                public_matrix: &public_matrix,
                stream_matrix: &stream_matrix,
                wrap_coins: &wrap_coins,
                e_rest_polynomials: unpacked_cred.e_rest_polynomials(),
            },
        ) {
            Ok(ok) => ok.ciphertext,
            Err(reason) => return fail_with(reason, wrap_seed),
        };

        let single_use_wrap_coins = match self.encode_single_use_wrap_coins_impl(
            EncodeSingleUseWrapCoinsParams {
                parameters: params.parameters,
                identity_scope: params.credential_form.identity_scope(),
            },
            EncodeSingleUseWrapCoinsPayload {
                wrap_coins: &wrap_coins,
            },
        ) {
            Ok(ok) => ok.single_use_wrap_coins,
            Err(reason) => return fail_with(reason, wrap_seed),
        };

        let seed_commit_receipt = match wrap_seed.commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::OutputEmission,
        }) {
            Ok(receipt) => receipt,
            Err(commit_err) => {
                return fail_with(
                    MlweEnvelopePopError::SingleUseWrapper(commit_err.reason),
                    commit_err.into_unconsumed(),
                );
            }
        };

        Ok(MaskCredentialSingleUseSuccessReturn {
            ciphertext,
            single_use_wrap_coins,
            seed_commit_receipt,
        })
    }
}
