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

use chain::{
    CreateChainDeps, CreateChainParams, CreateChainPayload, admit_chain_composition, create_chain,
    lookup_chain_declaration,
};
use chain_forms::{
    ConsumeChainFormsParams, ConsumeChainFormsPayload, IChainForms, IChainFormsConsumer,
};
use encoding::IEncoderAdapter;
use pairing::{IPairingArithmetic, IPairingReference};

use crate::run::provides::{ChainConsumer, ChainConsumerConstructorParams};
use interface::{
    ChainFormsConsumer, ChainFormsConsumerConstructorParams, ChainFormsConsumerErrorReturn,
    ChainFormsConsumerReturn, ChainFormsConsumerTryNewReturn,
};

impl<'a, P, E> ChainFormsConsumer<'a, P, E>
where
    P: IPairingArithmetic + IPairingReference,
    E: IEncoderAdapter,
{
    pub fn try_new(
        params: ChainFormsConsumerConstructorParams<'a, P, E>,
    ) -> ChainFormsConsumerTryNewReturn<'a, P, E> {
        Ok(ChainFormsConsumer {
            pairing: params.pairing,
            hash_to_scalar: params.hash_to_scalar,
            encoder: params.encoder,
            random: params.random,
            pairing_declaration: params.pairing_declaration,
            encoding_declaration: params.encoding_declaration,
            statements: params.statements,
            identities: params.identities,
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

impl<'a, P, E> IChainFormsConsumer for ChainFormsConsumer<'a, P, E>
where
    P: IPairingArithmetic + IPairingReference,
    E: IEncoderAdapter,
{
    type Output = ChainFormsConsumerReturn;

    fn consume_chain_forms<F: IChainForms>(
        &self,
        _params: ConsumeChainFormsParams,
        payload: ConsumeChainFormsPayload<F>,
    ) -> Self::Output {
        let Ok(consumer) = ChainConsumer::try_new(ChainConsumerConstructorParams {
            pairing: self.pairing,
            hash_to_scalar: self.hash_to_scalar,
            encoder: self.encoder,
            random: self.random,
            pairing_declaration: self.pairing_declaration,
            encoding_declaration: self.encoding_declaration,
            chain_forms_declaration: payload.declaration,
            statements: self.statements,
            identities: self.identities,
            kem: self.kem,
            key_agreement: self.key_agreement.clone(),
            delivery_proof: self.delivery_proof,
            generate: self.generate.clone(),
            verifier: self.verifier.clone(),
            deployment_record: self.deployment_record.clone(),
            statement_version: self.statement_version,
            iterations: self.iterations,
        });
        let output = match create_chain::<F, _>(
            &CreateChainDeps {
                admit_chain_composition,
                lookup_chain_declaration,
                consumer,
            },
            CreateChainParams {
                selection: self.chain.clone(),
            },
            CreateChainPayload {
                forms: &payload.declaration,
            },
        ) {
            Err(error) => return Err(ChainFormsConsumerErrorReturn::Chain(error)),
            Ok(success) => success.output,
        };
        match output {
            Err(error) => Err(ChainFormsConsumerErrorReturn::ChainConsumer(error)),
            Ok(success) => Ok(success),
        }
    }
}
