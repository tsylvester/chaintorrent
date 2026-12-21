//! Implementation of [`super::ILnp22VeVerifierCapability`] on stateless [`super::Lnp22VeVerifierEngine`].

use protocol_products::delivery_statements::DeliveryPurpose;

use crate::abdlop_commitment::IAbdlopCommitmentCapability;
use crate::lnp22_ve_prover::{
    DecodeProofTranscriptDeps, DecodeProofTranscriptParams, DecodeProofTranscriptPayload,
    Lnp22VeParameterSet, Lnp22VePublicParameters, PrepareDeliveryStatementParams,
    PrepareDeliveryStatementPayload, PrepareStatementWithRingDeps,
};
use crate::ntt_ring::ILatticeRingCapability;

use super::containers::validate_verifier_round_digests;
use super::interface::{Lnp22VeVerifierEngine, Lnp22VeVerifierError};
use super::interface_ops::{
    ILnp22VeVerifierCapability, VerifierDecodeTranscriptParams, VerifierDecodeTranscriptPayload,
    VerifierDecodeTranscriptReturn, VerifierDecodeTranscriptSuccessReturn,
    VerifierPrepareStatementParams, VerifierPrepareStatementPayload,
    VerifierPrepareStatementReturn, VerifierPrepareStatementSuccessReturn,
    VerifyDeliveryProofProductParams, VerifyDeliveryProofProductPayload,
    VerifyDeliveryProofProductReturn, VerifyUnchainedTranscriptParams,
    VerifyUnchainedTranscriptPayload, VerifyUnchainedTranscriptReturn,
};
use super::verify_ops::{verify_delivery_proof_product_impl, verify_unchained_transcript_impl};

impl<R, A> ILnp22VeVerifierCapability for Lnp22VeVerifierEngine<R, A>
where
    R: ILatticeRingCapability,
    A: IAbdlopCommitmentCapability,
{
    fn prepare_delivery_statement(
        &self,
        params: VerifierPrepareStatementParams,
        payload: VerifierPrepareStatementPayload<'_>,
    ) -> VerifierPrepareStatementReturn {
        if payload.public_parameters.parameter_set() != &params.parameters {
            return Err(Lnp22VeVerifierError::ParameterSetMismatch);
        }
        let prepared_statement = Lnp22VePublicParameters::prepare_delivery_statement(
            &PrepareStatementWithRingDeps {
                lattice_ring: &self.lattice_ring,
            },
            PrepareDeliveryStatementParams {
                parameters: params.parameters,
            },
            PrepareDeliveryStatementPayload {
                public_parameters: payload.public_parameters,
                statement_product: payload.statement_product,
            },
        )
        .map_err(Lnp22VeVerifierError::Lnp22VeProver)?
        .prepared_statement;
        Ok(VerifierPrepareStatementSuccessReturn { prepared_statement })
    }

    fn decode_proof_transcript(
        &self,
        params: VerifierDecodeTranscriptParams,
        payload: VerifierDecodeTranscriptPayload<'_>,
    ) -> VerifierDecodeTranscriptReturn {
        if !params.parameters.admits_verifier_form(params.verifier_form) {
            return Err(Lnp22VeVerifierError::UnsupportedVerifierForm {
                verifier_form: params.verifier_form,
            });
        }
        if params.purpose == DeliveryPurpose::Grant && params.verifier_form.is_conjunctive_hybrid()
        {
            return Err(
                Lnp22VeVerifierError::HolderAssistedGrantRefusedForEntitlement {
                    purpose: params.purpose,
                },
            );
        }
        let expected_len = params.parameters.encoded_proof_byte_length();
        let actual_len = payload.commitment_and_opening_bytes.len();
        if actual_len != expected_len {
            return Err(Lnp22VeVerifierError::ProofWireWidthOutOfBounds {
                binding_regime: params.parameters.binding_regime(),
                min_bytes: expected_len,
                max_bytes: expected_len,
                actual_bytes: actual_len,
            });
        }
        validate_verifier_round_digests(&payload.round_challenge_digests)?;

        let transcript = Lnp22VeParameterSet::decode_proof_transcript(
            &DecodeProofTranscriptDeps {
                lattice_ring: &self.lattice_ring,
                abdlop_commitment: &self.abdlop_commitment,
            },
            DecodeProofTranscriptParams {
                parameters: params.parameters,
                verifier_form: params.verifier_form,
                purpose: params.purpose,
            },
            DecodeProofTranscriptPayload {
                round_challenge_digests: payload.round_challenge_digests,
                commitment_and_opening_bytes: payload.commitment_and_opening_bytes,
            },
        )
        .map_err(Lnp22VeVerifierError::Lnp22VeProver)?
        .transcript;
        Ok(VerifierDecodeTranscriptSuccessReturn { transcript })
    }

    fn verify_unchained_transcript(
        &self,
        params: VerifyUnchainedTranscriptParams,
        payload: VerifyUnchainedTranscriptPayload<'_>,
    ) -> VerifyUnchainedTranscriptReturn {
        verify_unchained_transcript_impl(
            &self.lattice_ring,
            &self.abdlop_commitment,
            params,
            payload,
        )
    }

    fn verify_delivery_proof_product(
        &self,
        params: VerifyDeliveryProofProductParams,
        payload: VerifyDeliveryProofProductPayload<'_>,
    ) -> VerifyDeliveryProofProductReturn {
        verify_delivery_proof_product_impl(self, params, payload)
    }
}
