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

use chain::{IChainAdapter, IEntitlementStateAdapter};
use chain_forms::IChainForms;
use encoding::{EncodingDeclaration, IEncoderAdapter};
use envelope::{
    ConsumeKeyAgreementParams, ConsumeKeyAgreementPayload, IKeyAgreementAdapter,
    IKeyAgreementConsumer, LookupEnvelopeDeclarationDeps, LookupEnvelopeDeclarationParams,
    LookupEnvelopeDeclarationPayload, lookup_envelope_declaration,
};
use kem::ICredentialKemAdapter;
use pairing::{IPairingArithmetic, IPairingReference};
use proof::{
    ADMIT_PROOF_COMPOSITION_DEPS, CreateDeliveryProofDeps, CreateDeliveryProofParams,
    CreateDeliveryProofPayload, admit_proof_composition, create_delivery_proof,
    lookup_proof_declaration,
};

use crate::run::provides::{DeliveryProofConsumer, DeliveryProofConsumerConstructorParams};
use interface::{
    KeyAgreementConsumer, KeyAgreementConsumerConstructorParams, KeyAgreementConsumerErrorReturn,
    KeyAgreementConsumerReturn, KeyAgreementConsumerTryNewReturn,
};

impl<'a, P, C, E, K, F> KeyAgreementConsumer<'a, P, C, E, K, F>
where
    P: IPairingArithmetic + IPairingReference,
    C: IChainAdapter + IEntitlementStateAdapter<Forms = F>,
    E: IEncoderAdapter,
    K: ICredentialKemAdapter<Pairing = P>,
    F: IChainForms,
{
    pub fn try_new(
        params: KeyAgreementConsumerConstructorParams<'a, P, C, E, K, F>,
    ) -> KeyAgreementConsumerTryNewReturn<'a, P, C, E, K, F> {
        Ok(KeyAgreementConsumer {
            pairing: params.pairing,
            chain: params.chain,
            hash_to_scalar: params.hash_to_scalar,
            encoder: params.encoder,
            random: params.random,
            kem: params.kem,
            pairing_declaration: params.pairing_declaration,
            chain_declaration: params.chain_declaration,
            encoding_declaration: params.encoding_declaration,
            chain_forms_declaration: params.chain_forms_declaration,
            kem_concrete: params.kem_concrete,
            key_agreement_concrete: params.key_agreement_concrete,
            mint: params.mint,
            transfer: params.transfer,
            identities: params.identities,
            proof_identity: params.proof_identity,
            delivery_proof: params.delivery_proof,
            generate: params.generate,
            verifier: params.verifier,
            deployment_record: params.deployment_record,
            statement_version: params.statement_version,
            iterations: params.iterations,
        })
    }
}

impl<'a, P, C, E, K, F> IKeyAgreementConsumer<P> for KeyAgreementConsumer<'a, P, C, E, K, F>
where
    P: IPairingArithmetic + IPairingReference,
    C: IChainAdapter + IEntitlementStateAdapter<Forms = F>,
    E: IEncoderAdapter,
    K: ICredentialKemAdapter<Pairing = P>,
    F: IChainForms,
{
    type Output = KeyAgreementConsumerReturn;

    fn consume_key_agreement<A: IKeyAgreementAdapter<Pairing = P>>(
        &self,
        _params: ConsumeKeyAgreementParams,
        payload: ConsumeKeyAgreementPayload<A>,
    ) -> Self::Output {
        let Ok(envelope_lookup) = lookup_envelope_declaration(
            &LookupEnvelopeDeclarationDeps,
            LookupEnvelopeDeclarationParams {
                concrete: self.key_agreement_concrete,
            },
            LookupEnvelopeDeclarationPayload,
        );
        let Ok(consumer) = DeliveryProofConsumer::try_new(DeliveryProofConsumerConstructorParams {
            pairing: self.pairing,
            chain: self.chain,
            hash_to_scalar: self.hash_to_scalar,
            encoder: self.encoder,
            random: self.random,
            kem: self.kem,
            key_agreement: &payload.adapter,
            pairing_declaration: self.pairing_declaration,
            chain_declaration: self.chain_declaration,
            encoding_declaration: EncodingDeclaration {
                concrete: self.encoding_declaration.concrete,
                identifier: self.encoding_declaration.identifier,
                adapter_version: self.encoding_declaration.adapter_version,
                interface_version: self.encoding_declaration.interface_version,
                type_name: self.encoding_declaration.type_name,
            },
            chain_forms_declaration: self.chain_forms_declaration,
            kem_concrete: self.kem_concrete,
            key_agreement_concrete: self.key_agreement_concrete,
            mint: self.mint.clone(),
            transfer: self.transfer.clone(),
            identities: self.identities.clone(),
            proof_identity: self.proof_identity,
            generate: self.generate.clone(),
            verifier: self.verifier.clone(),
            deployment_record: self.deployment_record.clone(),
            statement_version: self.statement_version,
            iterations: self.iterations,
        });
        let output = match create_delivery_proof(
            &CreateDeliveryProofDeps {
                pairing: self.pairing,
                hash_to_scalar: self.hash_to_scalar,
                encoder: self.encoder,
                random: self.random,
                lookup_proof_declaration,
                admit_proof_composition,
                admit_proof_composition_deps: ADMIT_PROOF_COMPOSITION_DEPS,
                consumer,
            },
            CreateDeliveryProofParams {
                concrete: self.delivery_proof,
                statement_version: self.statement_version,
            },
            CreateDeliveryProofPayload {
                envelope_declaration: envelope_lookup.declaration,
                pairing_declaration: self.pairing_declaration,
            },
        ) {
            Err(error) => return Err(KeyAgreementConsumerErrorReturn::DeliveryProof(error)),
            Ok(success) => success.output,
        };
        match output {
            Err(error) => Err(KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
                error,
            )),
            Ok(success) => Ok(success),
        }
    }
}
