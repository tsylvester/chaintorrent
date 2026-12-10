#[cfg(test)]
mod integration_test;
mod interface;
#[cfg(any(test, feature = "mocks"))]
mod mock;
pub mod provides;
#[cfg(test)]
mod test_basic;
#[cfg(test)]
mod test_error;

use chain::ICreateChainAdapter;
use chain_forms::{
    CreateChainFormsAdapterPayload, CreateChainFormsParams, ICreateChainFormsAdapter,
};
use encoding::{
    ConsumeEncodingParams, ConsumeEncodingPayload, IDecoderAdapter, IEncoderAdapter,
    IEncodingConsumer,
};
use envelope::{ICreateKeyAgreementAdapter, ILookupEnvelopeDeclarationAdapter};
use hash_to_scalar::IHashToScalarAdapter;
use kem::ICreateKemAdapter;
use pairing::{IPairingArithmetic, IPairingReference};
use proof::ICreateDeliveryProofAdapter;
use random::IRandomSourceAdapter;

use crate::delivery::provides::{IMintAdapter, ITransferAdapter};
use crate::generate::provides::{
    IAdmitGenerateCompositionAdapter, ICreateGenerateAdapter, ILookupGenerateDeclarationAdapter,
};
use crate::measure::provides::IMeasureAdapter;
use crate::run::provides::{
    ChainFormsConsumer, ChainFormsConsumerConstructorParams, IAdmitContextsAdapter,
};
use crate::verifier::provides::{IAdmitVerifierCompositionAdapter, ICreateVerifierAdapter};
use interface::{
    EncodingConsumer, EncodingConsumerConstructorParams, EncodingConsumerErrorReturn,
    EncodingConsumerReturn, EncodingConsumerTryNewReturn,
};

impl<'a, P, H, R, M, T, Me, Lg, Av, Ag, Cg, Cv, Le, Cd, Ck, Ac, Ckm, Cc, Cf>
    EncodingConsumer<'a, P, H, R, M, T, Me, Lg, Av, Ag, Cg, Cv, Le, Cd, Ck, Ac, Ckm, Cc, Cf>
where
    P: IPairingArithmetic + IPairingReference,
    H: IHashToScalarAdapter<P::Scalar>,
    R: IRandomSourceAdapter,
    M: IMintAdapter,
    T: ITransferAdapter,
    Me: IMeasureAdapter,
    Lg: ILookupGenerateDeclarationAdapter,
    Av: IAdmitVerifierCompositionAdapter,
    Ag: IAdmitGenerateCompositionAdapter,
    Cg: ICreateGenerateAdapter,
    Cv: ICreateVerifierAdapter,
    Le: ILookupEnvelopeDeclarationAdapter,
    Cd: ICreateDeliveryProofAdapter,
    Ck: ICreateKeyAgreementAdapter,
    Ac: IAdmitContextsAdapter,
    Ckm: ICreateKemAdapter,
    Cc: ICreateChainAdapter,
    Cf: ICreateChainFormsAdapter,
{
    pub fn try_new(
        params: EncodingConsumerConstructorParams<
            'a,
            P,
            H,
            R,
            M,
            T,
            Me,
            Lg,
            Av,
            Ag,
            Cg,
            Cv,
            Le,
            Cd,
            Ck,
            Ac,
            Ckm,
            Cc,
            Cf,
        >,
    ) -> EncodingConsumerTryNewReturn<
        'a,
        P,
        H,
        R,
        M,
        T,
        Me,
        Lg,
        Av,
        Ag,
        Cg,
        Cv,
        Le,
        Cd,
        Ck,
        Ac,
        Ckm,
        Cc,
        Cf,
    > {
        Ok(EncodingConsumer {
            pairing: params.pairing,
            hash_to_scalar: params.hash_to_scalar,
            random: params.random,
            mint_adapter: params.mint_adapter,
            transfer_adapter: params.transfer_adapter,
            measure: params.measure,
            lookup_generate_declaration: params.lookup_generate_declaration,
            admit_verifier_composition: params.admit_verifier_composition,
            admit_generate_composition: params.admit_generate_composition,
            create_generate: params.create_generate,
            create_verifier: params.create_verifier,
            lookup_envelope_declaration: params.lookup_envelope_declaration,
            create_delivery_proof: params.create_delivery_proof,
            create_key_agreement: params.create_key_agreement,
            admit_contexts: params.admit_contexts,
            create_kem: params.create_kem,
            create_chain: params.create_chain,
            create_chain_forms: params.create_chain_forms,
            pairing_declaration: params.pairing_declaration,
            statements: params.statements,
            identities: params.identities,
            chain_forms: params.chain_forms,
            chain: params.chain,
            kem: params.kem,
            key_agreement: params.key_agreement,
            delivery_proof: params.delivery_proof,
            generate: params.generate,
            verifier: params.verifier,
            deployment_record: params.deployment_record,
            statement_version: params.statement_version,
            iterations: params.iterations,
        })
    }
}

impl<'a, P, H, R, M, T, Me, Lg, Av, Ag, Cg, Cv, Le, Cd, Ck, Ac, Ckm, Cc, Cf> IEncodingConsumer
    for EncodingConsumer<'a, P, H, R, M, T, Me, Lg, Av, Ag, Cg, Cv, Le, Cd, Ck, Ac, Ckm, Cc, Cf>
where
    P: IPairingArithmetic + IPairingReference,
    H: IHashToScalarAdapter<P::Scalar>,
    R: IRandomSourceAdapter,
    M: IMintAdapter,
    T: ITransferAdapter,
    Me: IMeasureAdapter,
    Lg: ILookupGenerateDeclarationAdapter,
    Av: IAdmitVerifierCompositionAdapter,
    Ag: IAdmitGenerateCompositionAdapter,
    Cg: ICreateGenerateAdapter,
    Cv: ICreateVerifierAdapter,
    Le: ILookupEnvelopeDeclarationAdapter,
    Cd: ICreateDeliveryProofAdapter,
    Ck: ICreateKeyAgreementAdapter,
    Ac: IAdmitContextsAdapter,
    Ckm: ICreateKemAdapter,
    Cc: ICreateChainAdapter,
    Cf: ICreateChainFormsAdapter,
{
    type Output = EncodingConsumerReturn;

    fn consume_encoding<E: IEncoderAdapter + IDecoderAdapter>(
        &self,
        _params: ConsumeEncodingParams,
        payload: ConsumeEncodingPayload<E>,
    ) -> Self::Output {
        let encoder = payload.declaration.concrete;
        let Ok(consumer) = ChainFormsConsumer::try_new(ChainFormsConsumerConstructorParams {
            pairing: self.pairing,
            hash_to_scalar: self.hash_to_scalar,
            encoder: &payload.adapter,
            random: self.random,
            mint_adapter: self.mint_adapter,
            transfer_adapter: self.transfer_adapter,
            measure: self.measure,
            lookup_generate_declaration: self.lookup_generate_declaration,
            admit_verifier_composition: self.admit_verifier_composition,
            admit_generate_composition: self.admit_generate_composition,
            create_generate: self.create_generate,
            create_verifier: self.create_verifier,
            lookup_envelope_declaration: self.lookup_envelope_declaration,
            create_delivery_proof: self.create_delivery_proof,
            create_key_agreement: self.create_key_agreement,
            admit_contexts: self.admit_contexts,
            create_kem: self.create_kem,
            create_chain: self.create_chain,
            pairing_declaration: self.pairing_declaration,
            encoding_declaration: payload.declaration,
            statements: self.statements,
            identities: self.identities,
            chain: self.chain.clone(),
            kem: self.kem,
            key_agreement: self.key_agreement,
            delivery_proof: self.delivery_proof,
            generate: self.generate.clone(),
            verifier: self.verifier.clone(),
            deployment_record: self.deployment_record.clone(),
            statement_version: self.statement_version,
            iterations: self.iterations,
        });
        let output = match self.create_chain_forms.create_chain_forms(
            CreateChainFormsParams {
                concrete: self.chain_forms.concrete,
                identifier: self.chain_forms.identifier,
                encoder,
            },
            CreateChainFormsAdapterPayload {
                encoder: &payload.adapter,
                consumer,
            },
        ) {
            Err(error) => return Err(EncodingConsumerErrorReturn::ChainForms(error)),
            Ok(success) => success.output,
        };
        match output {
            Err(error) => Err(EncodingConsumerErrorReturn::ChainFormsConsumer(error)),
            Ok(success) => Ok(success),
        }
    }
}
