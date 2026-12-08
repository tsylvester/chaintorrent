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
    ChainIdentifierParams, ChainIdentifierPayload, ConsumeChainParams, ConsumeChainPayload,
    EntitlementContractParams, EntitlementContractPayload, IChainAdapter, IChainConsumer,
    IEntitlementStateAdapter,
};
use chain_forms::IChainForms;
use encoding::{EncodingDeclaration, ICanonicalField, IEncoderAdapter, ToFieldParams};
use kem::{
    CreateKemDeps, CreateKemParams, CreateKemPayload, admit_kem_composition, create_kem,
    lookup_kem_declaration,
};
use pairing::{IPairingArithmetic, IPairingReference};
use proof::{MintPurpose, TransferPurpose};

use crate::run::provides::{
    AdmitContextsDeps, AdmitContextsParams, AdmitContextsPayload, KemConsumer,
    KemConsumerConstructorParams, admit_contexts,
};
use interface::{
    ChainConsumer, ChainConsumerConstructorParams, ChainConsumerErrorReturn, ChainConsumerReturn,
    ChainConsumerTryNewReturn,
};

impl<'a, P, E> ChainConsumer<'a, P, E>
where
    P: IPairingArithmetic + IPairingReference,
    E: IEncoderAdapter,
{
    pub fn try_new(
        params: ChainConsumerConstructorParams<'a, P, E>,
    ) -> ChainConsumerTryNewReturn<'a, P, E> {
        Ok(ChainConsumer {
            pairing: params.pairing,
            hash_to_scalar: params.hash_to_scalar,
            encoder: params.encoder,
            random: params.random,
            pairing_declaration: params.pairing_declaration,
            encoding_declaration: params.encoding_declaration,
            chain_forms_declaration: params.chain_forms_declaration,
            statements: params.statements,
            identities: params.identities,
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

impl<'a, P, E> IChainConsumer for ChainConsumer<'a, P, E>
where
    P: IPairingArithmetic + IPairingReference,
    E: IEncoderAdapter,
{
    type Output = ChainConsumerReturn;

    fn consume_chain<K: IChainAdapter>(
        &self,
        _params: ConsumeChainParams,
        payload: ConsumeChainPayload<K>,
    ) -> Self::Output {
        type Forms<K> = <K as IEntitlementStateAdapter>::Forms;

        let chain_identifier_value = match payload
            .adapter
            .chain_identifier(ChainIdentifierParams, ChainIdentifierPayload)
        {
            Err(error) => return Err(ChainConsumerErrorReturn::ChainIdentifier(error)),
            Ok(success) => success.chain_identifier,
        };
        let Ok(chain_identifier_field) =
            <<Forms<K> as IChainForms>::ChainIdentifier as ICanonicalField>::to_field(
                ToFieldParams,
                &chain_identifier_value,
            );
        let chain_identifier = chain_identifier_field.field;

        let entitlement_contract_value = match payload
            .adapter
            .entitlement_contract(EntitlementContractParams, EntitlementContractPayload)
        {
            Err(error) => return Err(ChainConsumerErrorReturn::EntitlementContract(error)),
            Ok(success) => success.contract,
        };
        let Ok(entitlement_contract_field) =
            <<Forms<K> as IChainForms>::Identity as ICanonicalField>::to_field(
                ToFieldParams,
                &entitlement_contract_value,
            );
        let entitlement_contract = entitlement_contract_field.field;

        let mint = match admit_contexts::<Forms<K>, MintPurpose>(
            &AdmitContextsDeps,
            AdmitContextsParams {
                chain_identifier: chain_identifier.clone(),
                entitlement_contract: entitlement_contract.clone(),
            },
            AdmitContextsPayload {
                context: &self.statements.mint,
                purpose: self.statements.mint_purpose,
            },
        ) {
            Err(error) => return Err(ChainConsumerErrorReturn::MintContext(error)),
            Ok(success) => success.context,
        };
        let transfer = match admit_contexts::<Forms<K>, TransferPurpose>(
            &AdmitContextsDeps,
            AdmitContextsParams {
                chain_identifier,
                entitlement_contract,
            },
            AdmitContextsPayload {
                context: &self.statements.transfer,
                purpose: self.statements.transfer_purpose,
            },
        ) {
            Err(error) => return Err(ChainConsumerErrorReturn::TransferContext(error)),
            Ok(success) => success.context,
        };

        let Ok(consumer) = KemConsumer::try_new(KemConsumerConstructorParams {
            pairing: self.pairing,
            chain: &payload.adapter,
            hash_to_scalar: self.hash_to_scalar,
            encoder: self.encoder,
            random: self.random,
            pairing_declaration: self.pairing_declaration,
            chain_declaration: payload.declaration,
            encoding_declaration: EncodingDeclaration {
                concrete: self.encoding_declaration.concrete,
                identifier: self.encoding_declaration.identifier,
                adapter_version: self.encoding_declaration.adapter_version,
                interface_version: self.encoding_declaration.interface_version,
                type_name: self.encoding_declaration.type_name,
            },
            chain_forms_declaration: self.chain_forms_declaration,
            kem_concrete: self.kem.concrete,
            mint,
            transfer,
            identities: self.identities,
            key_agreement: self.key_agreement,
            delivery_proof: self.delivery_proof,
            generate: self.generate.clone(),
            verifier: self.verifier.clone(),
            deployment_record: self.deployment_record.clone(),
            statement_version: self.statement_version,
            iterations: self.iterations,
        });
        let output = match create_kem(
            &CreateKemDeps {
                pairing: self.pairing,
                hash_to_scalar: self.hash_to_scalar,
                consumer,
                admit_kem_composition,
                lookup_kem_declaration,
            },
            CreateKemParams {
                concrete: self.kem.concrete,
                scope: self.kem.scope,
            },
            CreateKemPayload,
        ) {
            Err(error) => return Err(ChainConsumerErrorReturn::Kem(error)),
            Ok(success) => success.output,
        };
        match output {
            Err(error) => Err(ChainConsumerErrorReturn::KemConsumer(error)),
            Ok(success) => Ok(success),
        }
    }
}
