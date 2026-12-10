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
use encoding::IEncoderAdapter;
use envelope::IKeyAgreementAdapter;
use hash_to_scalar::IHashToScalarAdapter;
use kem::ICredentialKemAdapter;
use pairing::{IPairingArithmetic, IPairingReference};
use proof::{
    ConsumeDeliveryProofParams, ConsumeDeliveryProofPayload, IDeliveryProofAdapter,
    IDeliveryProofConsumer,
};
use random::IRandomSourceAdapter;

use crate::delivery::provides::{IMintAdapter, ITransferAdapter};
use crate::generate::provides::{
    AdmitGenerateCompositionParams, AdmitGenerateCompositionPayload, CreateGenerateAdapterPayload,
    CreateGenerateParams, IAdmitGenerateCompositionAdapter, ICreateGenerateAdapter,
    ILookupGenerateDeclarationAdapter, LookupGenerateDeclarationParams,
    LookupGenerateDeclarationPayload,
};
use crate::measure::provides::IMeasureAdapter;
use crate::run::provides::{
    GenerateConsumer, GenerateConsumerConstructorParams, VerifierConsumer,
    VerifierConsumerConstructorParams,
};
use crate::verifier::provides::{
    AdmitVerifierCompositionParams, AdmitVerifierCompositionPayload, CreateVerifierAdapterPayload,
    CreateVerifierParams, IAdmitVerifierCompositionAdapter, ICreateVerifierAdapter,
};
use interface::{
    DeliveryProofConsumer, DeliveryProofConsumerConstructorParams,
    DeliveryProofConsumerErrorReturn, DeliveryProofConsumerReturn,
    DeliveryProofConsumerSuccessReturn, DeliveryProofConsumerTryNewReturn,
};

impl<'a, P, C, H, E, R, K, A, M, T, Me, Lg, Av, Ag, Cg, Cv, F>
    DeliveryProofConsumer<'a, P, C, H, E, R, K, A, M, T, Me, Lg, Av, Ag, Cg, Cv, F>
where
    P: IPairingArithmetic + IPairingReference,
    C: IChainAdapter + IEntitlementStateAdapter<Forms = F>,
    H: IHashToScalarAdapter<P::Scalar>,
    E: IEncoderAdapter,
    R: IRandomSourceAdapter,
    K: ICredentialKemAdapter<Pairing = P>,
    A: IKeyAgreementAdapter<Pairing = P>,
    M: IMintAdapter,
    T: ITransferAdapter,
    Me: IMeasureAdapter,
    Lg: ILookupGenerateDeclarationAdapter,
    Av: IAdmitVerifierCompositionAdapter,
    Ag: IAdmitGenerateCompositionAdapter,
    Cg: ICreateGenerateAdapter,
    Cv: ICreateVerifierAdapter,
    F: IChainForms,
{
    pub fn try_new(
        params: DeliveryProofConsumerConstructorParams<
            'a,
            P,
            C,
            H,
            E,
            R,
            K,
            A,
            M,
            T,
            Me,
            Lg,
            Av,
            Ag,
            Cg,
            Cv,
            F,
        >,
    ) -> DeliveryProofConsumerTryNewReturn<'a, P, C, H, E, R, K, A, M, T, Me, Lg, Av, Ag, Cg, Cv, F>
    {
        Ok(DeliveryProofConsumer {
            pairing: params.pairing,
            chain: params.chain,
            hash_to_scalar: params.hash_to_scalar,
            encoder: params.encoder,
            random: params.random,
            kem: params.kem,
            key_agreement: params.key_agreement,
            mint_adapter: params.mint_adapter,
            transfer_adapter: params.transfer_adapter,
            measure: params.measure,
            lookup_generate_declaration: params.lookup_generate_declaration,
            admit_verifier_composition: params.admit_verifier_composition,
            admit_generate_composition: params.admit_generate_composition,
            create_generate: params.create_generate,
            create_verifier: params.create_verifier,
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
            generate: params.generate,
            verifier: params.verifier,
            deployment_record: params.deployment_record,
            statement_version: params.statement_version,
            iterations: params.iterations,
        })
    }
}

impl<'a, P, C, H, E, R, K, A, M, T, Me, Lg, Av, Ag, Cg, Cv, F> IDeliveryProofConsumer<P, F>
    for DeliveryProofConsumer<'a, P, C, H, E, R, K, A, M, T, Me, Lg, Av, Ag, Cg, Cv, F>
where
    P: IPairingArithmetic + IPairingReference,
    C: IChainAdapter + IEntitlementStateAdapter<Forms = F>,
    H: IHashToScalarAdapter<P::Scalar>,
    E: IEncoderAdapter,
    R: IRandomSourceAdapter,
    K: ICredentialKemAdapter<Pairing = P>,
    A: IKeyAgreementAdapter<Pairing = P>,
    M: IMintAdapter,
    T: ITransferAdapter,
    Me: IMeasureAdapter,
    Lg: ILookupGenerateDeclarationAdapter,
    Av: IAdmitVerifierCompositionAdapter,
    Ag: IAdmitGenerateCompositionAdapter,
    Cg: ICreateGenerateAdapter,
    Cv: ICreateVerifierAdapter,
    F: IChainForms,
{
    type Output = DeliveryProofConsumerReturn;

    fn consume_delivery_proof<D: IDeliveryProofAdapter<Pairing = P, Forms = F>>(
        &self,
        _params: ConsumeDeliveryProofParams,
        payload: ConsumeDeliveryProofPayload<D>,
    ) -> Self::Output {
        let Ok(generate_lookup) = self.lookup_generate_declaration.lookup_declaration(
            LookupGenerateDeclarationParams {
                identifier: self.generate.identifier,
            },
            LookupGenerateDeclarationPayload,
        );
        let generate_declaration = generate_lookup.declaration;
        if let Err(error) = self.admit_verifier_composition.admit_composition(
            AdmitVerifierCompositionParams {
                identifier: self.verifier.identifier,
            },
            AdmitVerifierCompositionPayload {
                chain_forms: &self.chain_forms_declaration,
                chain: &self.chain_declaration,
                encoder: &self.encoding_declaration,
                pairing: &self.pairing_declaration,
                generate: &generate_declaration,
            },
        ) {
            return Err(DeliveryProofConsumerErrorReturn::VerifierComposition(error));
        }
        if let Err(error) = self.admit_generate_composition.admit_composition(
            AdmitGenerateCompositionParams {
                identifier: self.generate.identifier,
            },
            AdmitGenerateCompositionPayload {
                chain_forms: &self.chain_forms_declaration,
                encoder: &self.encoding_declaration,
            },
        ) {
            return Err(DeliveryProofConsumerErrorReturn::GenerateComposition(error));
        }
        let Ok(generate_consumer) = GenerateConsumer::try_new(GenerateConsumerConstructorParams {
            mint: self.mint.clone(),
            transfer: self.transfer.clone(),
            identities: self.identities.clone(),
            proof_identity: self.proof_identity,
        });
        let generated = match self.create_generate.create_generate_adapter(
            CreateGenerateParams {
                concrete: self.generate.concrete.clone(),
                kinds: self.generate.kinds.clone(),
                statement_version: self.statement_version,
            },
            CreateGenerateAdapterPayload {
                pairing: self.pairing,
                pairing_concrete: self.pairing_declaration.concrete,
                hash_to_scalar: self.hash_to_scalar,
                encoder: self.encoder,
                encoding_concrete: self.encoding_declaration.concrete,
                random: self.random,
                kem: self.kem,
                kem_concrete: self.kem_concrete,
                key_agreement: self.key_agreement,
                key_agreement_concrete: self.key_agreement_concrete,
                delivery_proof: &payload.adapter,
                delivery_proof_concrete: payload.declaration.concrete,
                chain_forms_concrete: self.chain_forms_declaration.concrete,
                consumer: generate_consumer,
            },
        ) {
            Err(error) => return Err(DeliveryProofConsumerErrorReturn::Generate(error)),
            Ok(success) => success.output,
        };
        let files = match generated {
            Err(error) => return Err(DeliveryProofConsumerErrorReturn::GenerateConsumer(error)),
            Ok(success) => success.files,
        };
        let Some(verifier_address) = self.deployment_record.clone() else {
            return Err(DeliveryProofConsumerErrorReturn::MissingDeploymentRecord {
                curve: self.pairing_declaration.curve,
            });
        };
        let Ok(verifier_consumer) = VerifierConsumer::try_new(VerifierConsumerConstructorParams {
            pairing: self.pairing,
            kem: self.kem,
            key_agreement: self.key_agreement,
            delivery_proof: &payload.adapter,
            random: self.random,
            mint_adapter: self.mint_adapter,
            transfer_adapter: self.transfer_adapter,
            measure: self.measure,
            mint: self.mint.clone(),
            transfer: self.transfer.clone(),
            identity: self.proof_identity,
            iterations: self.iterations,
        });
        let measured = match self.create_verifier.create_verifier_adapter(
            CreateVerifierParams {
                concrete: self.verifier.concrete.clone(),
                verifier_address,
                statement_version: self.statement_version,
            },
            CreateVerifierAdapterPayload {
                pairing: self.pairing,
                chain: self.chain,
                delivery_proof: &payload.adapter,
                chain_forms: &self.chain_forms_declaration,
                chain_declaration: &self.chain_declaration,
                pairing_declaration: &self.pairing_declaration,
                encoder: &self.encoding_declaration,
                generate: &generate_declaration,
                consumer: verifier_consumer,
            },
        ) {
            Err(error) => return Err(DeliveryProofConsumerErrorReturn::Verifier(error)),
            Ok(success) => success.output,
        };
        let measurement = match measured {
            Err(error) => return Err(DeliveryProofConsumerErrorReturn::Measure(error)),
            Ok(success) => success.measurement,
        };
        Ok(DeliveryProofConsumerSuccessReturn { files, measurement })
    }
}
