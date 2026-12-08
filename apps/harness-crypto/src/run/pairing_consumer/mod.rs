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

use encoding::{
    CreateEncodingDeps, CreateEncodingParams, CreateEncodingPayload, CreateEncodingSuccessReturn,
    create_encoding, lookup_encoding_declaration,
};
use hash_to_scalar::{
    ConsumeHashToScalarParams, ConsumeHashToScalarPayload, CreateHashToScalarDeps,
    CreateHashToScalarParams, CreateHashToScalarPayload, IHashToScalarAdapter,
    IHashToScalarConsumer, create_hash_to_scalar, lookup_hash_to_scalar_declaration,
};
use pairing::{
    ConsumePairingParams, ConsumePairingPayload, IPairingArithmetic, IPairingConsumer,
    IPairingReference,
};

use crate::run::provides::{EncodingConsumer, EncodingConsumerConstructorParams};
use crate::verifier::provides::{
    LookupVerifierDeclarationDeps, LookupVerifierDeclarationParams,
    LookupVerifierDeclarationPayload, lookup_verifier_declaration,
};
use interface::{
    HashToScalarStage, PairingConsumer, PairingConsumerConstructorParams,
    PairingConsumerErrorReturn, PairingConsumerReturn, PairingConsumerTryNewReturn,
};

impl<'a> PairingConsumer<'a> {
    pub fn try_new(
        params: PairingConsumerConstructorParams<'a>,
    ) -> PairingConsumerTryNewReturn<'a> {
        Ok(PairingConsumer {
            random: params.random,
            statements: params.statements,
            identities: params.identities,
            hash_to_scalar: params.hash_to_scalar,
            encoding: params.encoding,
            chain_forms: params.chain_forms,
            chain: params.chain,
            kem: params.kem,
            key_agreement: params.key_agreement,
            delivery_proof: params.delivery_proof,
            generate: params.generate,
            verifier: params.verifier,
            deployment_records: params.deployment_records,
            statement_version: params.statement_version,
            iterations: params.iterations,
        })
    }
}

impl<'a> IPairingConsumer for PairingConsumer<'a> {
    type Output = PairingConsumerReturn;

    fn consume_pairing<P: IPairingArithmetic + IPairingReference>(
        &self,
        _params: ConsumePairingParams,
        payload: ConsumePairingPayload<P>,
    ) -> Self::Output {
        let consumer = HashToScalarStage {
            owner: self,
            pairing: &payload.adapter,
            pairing_declaration: payload.declaration,
        };
        match create_hash_to_scalar::<P::Scalar, _>(
            &CreateHashToScalarDeps {
                consumer,
                lookup: lookup_hash_to_scalar_declaration,
            },
            CreateHashToScalarParams {
                concrete: self.hash_to_scalar.concrete,
            },
            CreateHashToScalarPayload,
        ) {
            Err(error) => Err(PairingConsumerErrorReturn::HashToScalar(error)),
            Ok(success) => success.output,
        }
    }
}

impl<'a, 'b, P: IPairingArithmetic + IPairingReference> IHashToScalarConsumer<P::Scalar>
    for HashToScalarStage<'a, 'b, P>
{
    type Output = PairingConsumerReturn;

    fn consume_hash_to_scalar<K: IHashToScalarAdapter<P::Scalar>>(
        &self,
        _params: ConsumeHashToScalarParams,
        payload: ConsumeHashToScalarPayload<P::Scalar, K>,
    ) -> Self::Output {
        let Ok(verifier_looked_up) = lookup_verifier_declaration(
            &LookupVerifierDeclarationDeps,
            LookupVerifierDeclarationParams {
                identifier: self.owner.verifier.identifier,
            },
            LookupVerifierDeclarationPayload,
        );
        let verifier_declaration = verifier_looked_up.declaration;
        let deployment_record = self
            .owner
            .deployment_records
            .get(&verifier_declaration.contract_suite)
            .and_then(|records| records.get(&self.pairing_declaration.curve))
            .cloned();
        let Ok(consumer) = EncodingConsumer::try_new(EncodingConsumerConstructorParams {
            pairing: self.pairing,
            hash_to_scalar: &payload.adapter,
            random: self.owner.random,
            pairing_declaration: self.pairing_declaration,
            statements: self.owner.statements,
            identities: self.owner.identities,
            chain_forms: self.owner.chain_forms,
            chain: self.owner.chain.clone(),
            kem: self.owner.kem,
            key_agreement: self.owner.key_agreement,
            delivery_proof: self.owner.delivery_proof,
            generate: self.owner.generate.clone(),
            verifier: self.owner.verifier.clone(),
            deployment_record,
            statement_version: self.owner.statement_version,
            iterations: self.owner.iterations,
        });
        match create_encoding(
            &CreateEncodingDeps {
                consumer,
                lookup: lookup_encoding_declaration,
            },
            CreateEncodingParams {
                selection: self.owner.encoding.concrete,
            },
            CreateEncodingPayload,
        ) {
            Err(error) => Err(PairingConsumerErrorReturn::Encoding(error)),
            Ok(CreateEncodingSuccessReturn { output: Err(error) }) => {
                Err(PairingConsumerErrorReturn::EncodingConsumer(error))
            }
            Ok(CreateEncodingSuccessReturn {
                output: Ok(success),
            }) => Ok(success),
        }
    }
}
