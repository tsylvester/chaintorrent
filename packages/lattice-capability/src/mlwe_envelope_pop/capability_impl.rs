//! Cohesive [`super::IMlweEnvelopePopCapability`] trait implementation for [`super::MlweEnvelopePopEngine`].

use crate::abdlop_commitment::IAbdlopCommitmentCapability;
use crate::discrete_gaussian::IDiscreteGaussianCapability;
use crate::ntt_ring::ILatticeRingCapability;

use super::interface::MlweEnvelopePopEngine;
use super::interface_envelope_ops::{
    DecodeEnvelopeCiphertextParams, DecodeEnvelopeCiphertextPayload,
    DecodeEnvelopeCiphertextReturn, EncodeSingleUseWrapCoinsParams,
    EncodeSingleUseWrapCoinsPayload, EncodeSingleUseWrapCoinsReturn, ExpandStreamMatrixParams,
    ExpandStreamMatrixPayload, ExpandStreamMatrixReturn, IMlweEnvelopePopCapability,
    InspectSingleUseWrapCoinsParams, InspectSingleUseWrapCoinsPayload,
    InspectSingleUseWrapCoinsReturn, MaskCredentialSingleUseParams, MaskCredentialSingleUsePayload,
    MaskCredentialSingleUseReturn, MaskCredentialStreamParams, MaskCredentialStreamPayload,
    MaskCredentialStreamReturn, PackCredentialERestParams, PackCredentialERestPayload,
    PackCredentialERestReturn, PackWrapCoinsParams, PackWrapCoinsPayload, PackWrapCoinsReturn,
    SampleWrapCoinsParams, SampleWrapCoinsPayload, SampleWrapCoinsReturn,
    UnmaskCredentialStreamParams, UnmaskCredentialStreamPayload, UnmaskCredentialStreamReturn,
    UnpackCredentialERestParams, UnpackCredentialERestPayload, UnpackCredentialERestReturn,
    UnpackWrapCoinsParams, UnpackWrapCoinsPayload, UnpackWrapCoinsReturn,
};
use super::interface_keygen_pop_ops::{
    DecodeRecipientPublicKeyParams, DecodeRecipientPublicKeyPayload,
    DecodeRecipientPublicKeyReturn, DecodeRecipientSecretKeyParams,
    DecodeRecipientSecretKeyPayload, DecodeRecipientSecretKeyReturn, ExpandRecipientMatrixParams,
    ExpandRecipientMatrixPayload, ExpandRecipientMatrixReturn, GenerateRecipientKeypairParams,
    GenerateRecipientKeypairPayload, GenerateRecipientKeypairReturn, ProveShortKeyPopParams,
    ProveShortKeyPopPayload, ProveShortKeyPopReturn, VerifyShortKeyPopParams,
    VerifyShortKeyPopPayload, VerifyShortKeyPopReturn,
};

impl<R, G, A> IMlweEnvelopePopCapability for MlweEnvelopePopEngine<R, G, A>
where
    R: ILatticeRingCapability,
    G: IDiscreteGaussianCapability,
    A: IAbdlopCommitmentCapability,
{
    fn expand_recipient_public_matrix(
        &self,
        params: ExpandRecipientMatrixParams,
        payload: ExpandRecipientMatrixPayload,
    ) -> ExpandRecipientMatrixReturn {
        self.expand_recipient_public_matrix_impl(params, payload)
    }

    fn generate_recipient_keypair(
        &self,
        params: GenerateRecipientKeypairParams,
        payload: GenerateRecipientKeypairPayload<'_>,
    ) -> GenerateRecipientKeypairReturn {
        self.generate_recipient_keypair_impl(params, payload)
    }

    fn decode_recipient_public_key(
        &self,
        params: DecodeRecipientPublicKeyParams,
        payload: DecodeRecipientPublicKeyPayload<'_>,
    ) -> DecodeRecipientPublicKeyReturn {
        self.decode_recipient_public_key_impl(params, payload)
    }

    fn decode_recipient_secret_key(
        &self,
        params: DecodeRecipientSecretKeyParams,
        payload: DecodeRecipientSecretKeyPayload<'_>,
    ) -> DecodeRecipientSecretKeyReturn {
        self.decode_recipient_secret_key_impl(params, payload)
    }

    fn prove_short_key_pop(
        &self,
        params: ProveShortKeyPopParams,
        payload: ProveShortKeyPopPayload<'_>,
    ) -> ProveShortKeyPopReturn {
        self.prove_short_key_pop_impl(params, payload)
    }

    fn verify_short_key_pop(
        &self,
        params: VerifyShortKeyPopParams,
        payload: VerifyShortKeyPopPayload<'_>,
    ) -> VerifyShortKeyPopReturn {
        self.verify_short_key_pop_impl(params, payload)
    }

    fn expand_stream_matrix(
        &self,
        params: ExpandStreamMatrixParams,
        payload: ExpandStreamMatrixPayload,
    ) -> ExpandStreamMatrixReturn {
        self.expand_stream_matrix_impl(params, payload)
    }

    fn sample_wrap_coins(
        &self,
        params: SampleWrapCoinsParams,
        payload: SampleWrapCoinsPayload<'_>,
    ) -> SampleWrapCoinsReturn {
        self.sample_wrap_coins_impl(params, payload)
    }

    fn pack_wrap_coins(
        &self,
        params: PackWrapCoinsParams,
        payload: PackWrapCoinsPayload<'_>,
    ) -> PackWrapCoinsReturn {
        self.pack_wrap_coins_impl(params, payload)
    }

    fn unpack_wrap_coins(
        &self,
        params: UnpackWrapCoinsParams,
        payload: UnpackWrapCoinsPayload<'_>,
    ) -> UnpackWrapCoinsReturn {
        self.unpack_wrap_coins_impl(params, payload)
    }

    fn encode_single_use_wrap_coins(
        &self,
        params: EncodeSingleUseWrapCoinsParams,
        payload: EncodeSingleUseWrapCoinsPayload<'_>,
    ) -> EncodeSingleUseWrapCoinsReturn {
        self.encode_single_use_wrap_coins_impl(params, payload)
    }

    fn inspect_single_use_wrap_coins(
        &self,
        params: InspectSingleUseWrapCoinsParams,
        payload: InspectSingleUseWrapCoinsPayload<'_>,
    ) -> InspectSingleUseWrapCoinsReturn {
        self.inspect_single_use_wrap_coins_impl(params, payload)
    }

    fn pack_credential_e_rest(
        &self,
        params: PackCredentialERestParams,
        payload: PackCredentialERestPayload<'_>,
    ) -> PackCredentialERestReturn {
        self.pack_credential_e_rest_impl(params, payload)
    }

    fn unpack_credential_e_rest(
        &self,
        params: UnpackCredentialERestParams,
        payload: UnpackCredentialERestPayload<'_>,
    ) -> UnpackCredentialERestReturn {
        self.unpack_credential_e_rest_impl(params, payload)
    }

    fn mask_credential_stream(
        &self,
        params: MaskCredentialStreamParams,
        payload: MaskCredentialStreamPayload<'_>,
    ) -> MaskCredentialStreamReturn {
        self.mask_credential_stream_impl(params, payload)
    }

    fn mask_credential_from_single_use_seed(
        &self,
        params: MaskCredentialSingleUseParams,
        payload: MaskCredentialSingleUsePayload<'_>,
    ) -> MaskCredentialSingleUseReturn {
        self.mask_credential_from_single_use_seed_impl(params, payload)
    }

    fn decode_envelope_ciphertext(
        &self,
        params: DecodeEnvelopeCiphertextParams,
        payload: DecodeEnvelopeCiphertextPayload<'_>,
    ) -> DecodeEnvelopeCiphertextReturn {
        self.decode_envelope_ciphertext_impl(params, payload)
    }

    fn unmask_credential_stream(
        &self,
        params: UnmaskCredentialStreamParams,
        payload: UnmaskCredentialStreamPayload<'_>,
    ) -> UnmaskCredentialStreamReturn {
        self.unmask_credential_stream_impl(params, payload)
    }
}
