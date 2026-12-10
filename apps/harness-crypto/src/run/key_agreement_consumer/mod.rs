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
use core::marker::PhantomData;
use encoding::{EncodingDeclaration, IEncoderAdapter};
use envelope::{
    ConsumeKeyAgreementParams, ConsumeKeyAgreementPayload, IKeyAgreementAdapter,
    IKeyAgreementConsumer, ILookupEnvelopeDeclarationAdapter, LookupEnvelopeDeclarationParams,
    LookupEnvelopeDeclarationPayload,
};
use hash_to_scalar::IHashToScalarAdapter;
use kem::ICredentialKemAdapter;
use pairing::{IPairingArithmetic, IPairingReference};
use proof::{
    CreateDeliveryProofAdapterPayload, CreateDeliveryProofParams, ICreateDeliveryProofAdapter,
};
use random::IRandomSourceAdapter;

use crate::delivery::provides::{IMintAdapter, ITransferAdapter};
use crate::generate::provides::{
    IAdmitGenerateCompositionAdapter, ICreateGenerateAdapter, ILookupGenerateDeclarationAdapter,
};
use crate::measure::provides::IMeasureAdapter;
use crate::run::provides::{DeliveryProofConsumer, DeliveryProofConsumerConstructorParams};
use crate::verifier::provides::{IAdmitVerifierCompositionAdapter, ICreateVerifierAdapter};
use interface::{
    KeyAgreementConsumer, KeyAgreementConsumerConstructorParams, KeyAgreementConsumerErrorReturn,
    KeyAgreementConsumerReturn, KeyAgreementConsumerTryNewReturn,
};

impl<'a, P, C, H, E, R, K, M, T, Me, Lg, Av, Ag, Cg, Cv, Le, Cd, F>
    KeyAgreementConsumer<'a, P, C, H, E, R, K, M, T, Me, Lg, Av, Ag, Cg, Cv, Le, Cd, F>
where
    P: IPairingArithmetic + IPairingReference,
    C: IChainAdapter + IEntitlementStateAdapter<Forms = F>,
    H: IHashToScalarAdapter<P::Scalar>,
    E: IEncoderAdapter,
    R: IRandomSourceAdapter,
    K: ICredentialKemAdapter<Pairing = P>,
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
    F: IChainForms,
{
    pub fn try_new(
        params: KeyAgreementConsumerConstructorParams<
            'a,
            P,
            C,
            H,
            E,
            R,
            K,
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
            F,
        >,
    ) -> KeyAgreementConsumerTryNewReturn<
        'a,
        P,
        C,
        H,
        E,
        R,
        K,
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
        F,
    > {
        Ok(KeyAgreementConsumer {
            pairing: params.pairing,
            chain: params.chain,
            hash_to_scalar: params.hash_to_scalar,
            encoder: params.encoder,
            random: params.random,
            kem: params.kem,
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

impl<'a, P, C, H, E, R, K, M, T, Me, Lg, Av, Ag, Cg, Cv, Le, Cd, F> IKeyAgreementConsumer<P>
    for KeyAgreementConsumer<'a, P, C, H, E, R, K, M, T, Me, Lg, Av, Ag, Cg, Cv, Le, Cd, F>
where
    P: IPairingArithmetic + IPairingReference,
    C: IChainAdapter + IEntitlementStateAdapter<Forms = F>,
    H: IHashToScalarAdapter<P::Scalar>,
    E: IEncoderAdapter,
    R: IRandomSourceAdapter,
    K: ICredentialKemAdapter<Pairing = P>,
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
    F: IChainForms,
{
    type Output = KeyAgreementConsumerReturn;

    fn consume_key_agreement<A: IKeyAgreementAdapter<Pairing = P>>(
        &self,
        _params: ConsumeKeyAgreementParams,
        payload: ConsumeKeyAgreementPayload<A>,
    ) -> Self::Output {
        let Ok(envelope_lookup) = self.lookup_envelope_declaration.lookup_declaration(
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
            mint_adapter: self.mint_adapter,
            transfer_adapter: self.transfer_adapter,
            measure: self.measure,
            lookup_generate_declaration: self.lookup_generate_declaration,
            admit_verifier_composition: self.admit_verifier_composition,
            admit_generate_composition: self.admit_generate_composition,
            create_generate: self.create_generate,
            create_verifier: self.create_verifier,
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
        let output = match self.create_delivery_proof.create_delivery_proof_adapter(
            CreateDeliveryProofParams {
                concrete: self.delivery_proof,
                statement_version: self.statement_version,
            },
            CreateDeliveryProofAdapterPayload {
                pairing: self.pairing,
                hash_to_scalar: self.hash_to_scalar,
                encoder: self.encoder,
                random: self.random,
                envelope_declaration: envelope_lookup.declaration,
                pairing_declaration: self.pairing_declaration,
                consumer,
                forms: PhantomData,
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
