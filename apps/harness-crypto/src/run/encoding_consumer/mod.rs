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

use chain_forms::{
    ADMIT_CHAIN_FORMS_COMPOSITION_DEPS, CreateChainFormsDeps, CreateChainFormsParams,
    CreateChainFormsPayload, admit_chain_forms_composition, create_chain_forms,
    lookup_chain_forms_declaration,
};
use encoding::{
    ConsumeEncodingParams, ConsumeEncodingPayload, IDecoderAdapter, IEncoderAdapter,
    IEncodingConsumer,
};
use pairing::{IPairingArithmetic, IPairingReference};

use crate::run::provides::{ChainFormsConsumer, ChainFormsConsumerConstructorParams};
use interface::{
    EncodingConsumer, EncodingConsumerConstructorParams, EncodingConsumerErrorReturn,
    EncodingConsumerReturn, EncodingConsumerTryNewReturn,
};

impl<'a, P> EncodingConsumer<'a, P>
where
    P: IPairingArithmetic + IPairingReference,
{
    pub fn try_new(
        params: EncodingConsumerConstructorParams<'a, P>,
    ) -> EncodingConsumerTryNewReturn<'a, P> {
        Ok(EncodingConsumer {
            pairing: params.pairing,
            hash_to_scalar: params.hash_to_scalar,
            random: params.random,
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

impl<'a, P> IEncodingConsumer for EncodingConsumer<'a, P>
where
    P: IPairingArithmetic + IPairingReference,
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
            pairing_declaration: self.pairing_declaration,
            encoding_declaration: payload.declaration,
            statements: self.statements,
            identities: self.identities,
            chain: self.chain.clone(),
            kem: self.kem,
            key_agreement: self.key_agreement.clone(),
            delivery_proof: self.delivery_proof,
            generate: self.generate.clone(),
            verifier: self.verifier.clone(),
            deployment_record: self.deployment_record.clone(),
            statement_version: self.statement_version,
            iterations: self.iterations,
        });
        let output = match create_chain_forms(
            &CreateChainFormsDeps {
                consumer,
                encoder: &payload.adapter,
                lookup_chain_forms_declaration,
                admit_chain_forms_composition,
                admit_chain_forms_composition_deps: ADMIT_CHAIN_FORMS_COMPOSITION_DEPS,
            },
            CreateChainFormsParams {
                concrete: self.chain_forms.concrete,
                identifier: self.chain_forms.identifier,
                encoder,
            },
            CreateChainFormsPayload,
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
