//! [`super::ILnp22VeProverCapability`] trait implementation for stateless [`super::Lnp22VeProverEngine`].

use crate::abdlop_commitment::IAbdlopCommitmentCapability;
use crate::mlwe_envelope_pop::IMlweEnvelopePopCapability;
use crate::ntt_ring::ILatticeRingCapability;

use super::interface::Lnp22VeParameterSet;
use super::interface_containers::{Lnp22VeProverEngine, Lnp22VePublicParameters};
use super::interface_ops::{
    AssembleDeliveryProofProductParams, AssembleDeliveryProofProductPayload,
    AssembleDeliveryProofProductReturn, DecodeProofTranscriptDeps, DecodeProofTranscriptParams,
    DecodeProofTranscriptPayload, DecodeProofTranscriptReturn, EncodeProofTranscriptParams,
    EncodeProofTranscriptPayload, EncodeProofTranscriptReturn, ExtractDeliveryWitnessParams,
    ExtractDeliveryWitnessPayload, ExtractDeliveryWitnessReturn, ILnp22VeProverCapability,
    PrepareDeliveryStatementParams, PrepareDeliveryStatementPayload,
    PrepareDeliveryStatementReturn, PreparePublicParametersParams, PreparePublicParametersPayload,
    PreparePublicParametersReturn, PrepareStatementWithRingDeps, ProveSingleUseDeliveryParams,
    ProveSingleUseDeliveryPayload, ProveSingleUseDeliveryReturn, ProveUnchainedDeliveryParams,
    ProveUnchainedDeliveryPayload, ProveUnchainedDeliveryReturn,
};
use super::prepare_ops::prepare_public_parameters_impl;
use super::prove_ops::prove_unchained_delivery_impl;
use super::single_use_ops::{assemble_delivery_proof_product_impl, prove_single_use_delivery_impl};
use super::wire_ops::encode_proof_transcript_impl;
use super::witness_ops::extract_delivery_witness_impl;

impl<R, A, M> ILnp22VeProverCapability for Lnp22VeProverEngine<R, A, M>
where
    R: ILatticeRingCapability,
    A: IAbdlopCommitmentCapability,
    M: IMlweEnvelopePopCapability,
{
    fn prepare_public_parameters(
        &self,
        params: PreparePublicParametersParams,
        payload: PreparePublicParametersPayload<'_>,
    ) -> PreparePublicParametersReturn {
        prepare_public_parameters_impl(&self.abdlop_commitment, params, payload)
    }

    fn prepare_delivery_statement(
        &self,
        params: PrepareDeliveryStatementParams,
        payload: PrepareDeliveryStatementPayload<'_>,
    ) -> PrepareDeliveryStatementReturn {
        Lnp22VePublicParameters::prepare_delivery_statement(
            &PrepareStatementWithRingDeps {
                lattice_ring: &self.lattice_ring,
            },
            params,
            payload,
        )
    }

    fn extract_delivery_witness(
        &self,
        params: ExtractDeliveryWitnessParams,
        payload: ExtractDeliveryWitnessPayload<'_>,
    ) -> ExtractDeliveryWitnessReturn {
        extract_delivery_witness_impl(&self.lattice_ring, &self.mlwe_envelope_pop, params, payload)
    }

    fn prove_unchained_delivery(
        &self,
        params: ProveUnchainedDeliveryParams,
        payload: ProveUnchainedDeliveryPayload<'_>,
    ) -> ProveUnchainedDeliveryReturn {
        prove_unchained_delivery_impl(&self.lattice_ring, &self.abdlop_commitment, params, payload)
    }

    fn prove_single_use_delivery(
        &self,
        params: ProveSingleUseDeliveryParams,
        payload: ProveSingleUseDeliveryPayload<'_>,
    ) -> ProveSingleUseDeliveryReturn {
        prove_single_use_delivery_impl(
            &self.lattice_ring,
            &self.abdlop_commitment,
            &self.mlwe_envelope_pop,
            params,
            payload,
        )
    }

    fn encode_proof_transcript(
        &self,
        params: EncodeProofTranscriptParams,
        payload: EncodeProofTranscriptPayload<'_>,
    ) -> EncodeProofTranscriptReturn {
        encode_proof_transcript_impl(&self.lattice_ring, &self.abdlop_commitment, params, payload)
    }

    fn decode_proof_transcript(
        &self,
        params: DecodeProofTranscriptParams,
        payload: DecodeProofTranscriptPayload<'_>,
    ) -> DecodeProofTranscriptReturn {
        Lnp22VeParameterSet::decode_proof_transcript(
            &DecodeProofTranscriptDeps {
                lattice_ring: &self.lattice_ring,
                abdlop_commitment: &self.abdlop_commitment,
            },
            params,
            payload,
        )
    }

    fn assemble_delivery_proof_product(
        &self,
        params: AssembleDeliveryProofProductParams,
        payload: AssembleDeliveryProofProductPayload<'_>,
    ) -> AssembleDeliveryProofProductReturn {
        assemble_delivery_proof_product_impl(params, payload)
    }
}
