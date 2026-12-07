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
use chain_forms::{IChainForms, lookup_chain_forms_declaration};
use encoding::{IEncoderAdapter, lookup_encoding_declaration};
use envelope::{IKeyAgreementAdapter, lookup_envelope_declaration};
use hash_to_scalar::IHashToScalarAdapter;
use kem::{ICredentialKemAdapter, lookup_kem_declaration};
use pairing::{IPairingArithmetic, IPairingReference, lookup_pairing_declaration};
use proof::{
    ConsumeDeliveryProofParams, ConsumeDeliveryProofPayload, IDeliveryProofAdapter,
    IDeliveryProofConsumer, lookup_proof_declaration,
};

use crate::generate::provides::{
    AdmitGenerateCompositionDeps, AdmitGenerateCompositionParams, AdmitGenerateCompositionPayload,
    CreateGenerateDeps, CreateGenerateParams, CreateGeneratePayload, LookupGenerateDeclarationDeps,
    LookupGenerateDeclarationParams, LookupGenerateDeclarationPayload, admit_generate_composition,
    create_generate, lookup_generate_declaration,
};
use crate::run::provides::{
    GenerateConsumer, GenerateConsumerConstructorParams, VerifierConsumer,
    VerifierConsumerConstructorParams,
};
use crate::verifier::provides::{
    ADMIT_VERIFIER_COMPOSITION_DEPS, AdmitVerifierCompositionParams,
    AdmitVerifierCompositionPayload, CreateVerifierDeps, CreateVerifierParams, CreateVerifierPayload,
    admit_verifier_composition, create_verifier, lookup_verifier_declaration,
};
use interface::{
    DeliveryProofConsumer, DeliveryProofConsumerConstructorParams,
    DeliveryProofConsumerErrorReturn, DeliveryProofConsumerReturn,
    DeliveryProofConsumerSuccessReturn, DeliveryProofConsumerTryNewReturn,
};

impl<'a, P, C, E, K, A, F> DeliveryProofConsumer<'a, P, C, E, K, A, F>
where
    P: IPairingArithmetic + IPairingReference,
    C: IChainAdapter + IEntitlementStateAdapter<Forms = F>,
    E: IEncoderAdapter,
    K: ICredentialKemAdapter<Pairing = P>,
    A: IKeyAgreementAdapter<Pairing = P>,
    F: IChainForms,
{
    pub fn try_new(
        params: DeliveryProofConsumerConstructorParams<'a, P, C, E, K, A, F>,
    ) -> DeliveryProofConsumerTryNewReturn<'a, P, C, E, K, A, F> {
        Ok(DeliveryProofConsumer {
            pairing: params.pairing,
            chain: params.chain,
            hash_to_scalar: params.hash_to_scalar,
            encoder: params.encoder,
            random: params.random,
            kem: params.kem,
            key_agreement: params.key_agreement,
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

impl<'a, P, C, E, K, A, F> IDeliveryProofConsumer<P, F>
    for DeliveryProofConsumer<'a, P, C, E, K, A, F>
where
    P: IPairingArithmetic + IPairingReference,
    C: IChainAdapter + IEntitlementStateAdapter<Forms = F>,
    E: IEncoderAdapter,
    K: ICredentialKemAdapter<Pairing = P>,
    A: IKeyAgreementAdapter<Pairing = P>,
    F: IChainForms,
{
    type Output = DeliveryProofConsumerReturn;

    fn consume_delivery_proof<D: IDeliveryProofAdapter<Pairing = P, Forms = F>>(
        &self,
        _params: ConsumeDeliveryProofParams,
        payload: ConsumeDeliveryProofPayload<D>,
    ) -> Self::Output {
        let Ok(generate_lookup) = lookup_generate_declaration(
            &LookupGenerateDeclarationDeps,
            LookupGenerateDeclarationParams {
                identifier: self.generate.identifier,
            },
            LookupGenerateDeclarationPayload,
        );
        let generate_declaration = generate_lookup.declaration;
        if let Err(error) = admit_verifier_composition(
            &ADMIT_VERIFIER_COMPOSITION_DEPS,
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
        if let Err(error) = admit_generate_composition(
            &AdmitGenerateCompositionDeps {
                lookup_generate_declaration,
            },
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
        let generated = match create_generate(
            &CreateGenerateDeps {
                pairing: self.pairing,
                hash_to_scalar: self.hash_to_scalar,
                encoder: self.encoder,
                random: self.random,
                kem: self.kem,
                key_agreement: self.key_agreement,
                delivery_proof: &payload.adapter,
                pairing_concrete: self.pairing_declaration.concrete,
                encoding_concrete: self.encoding_declaration.concrete,
                kem_concrete: self.kem_concrete,
                key_agreement_concrete: self.key_agreement_concrete,
                delivery_proof_concrete: payload.declaration.concrete,
                chain_forms_concrete: self.chain_forms_declaration.concrete,
                lookup_generate_declaration,
                lookup_pairing_declaration,
                lookup_encoding_declaration,
                lookup_chain_forms_declaration,
                lookup_kem_declaration,
                lookup_envelope_declaration,
                lookup_proof_declaration,
                admit_generate_composition,
                admit_generate_composition_deps: AdmitGenerateCompositionDeps {
                    lookup_generate_declaration,
                },
                consumer: generate_consumer,
            },
            CreateGenerateParams {
                concrete: self.generate.concrete.clone(),
                kinds: self.generate.kinds.clone(),
                statement_version: self.statement_version,
            },
            CreateGeneratePayload,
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
            mint: self.mint.clone(),
            transfer: self.transfer.clone(),
            identity: self.proof_identity,
            iterations: self.iterations,
        });
        let measured = match create_verifier(
            &CreateVerifierDeps {
                pairing: self.pairing,
                chain: self.chain,
                delivery_proof: &payload.adapter,
                chain_forms: &self.chain_forms_declaration,
                chain_declaration: &self.chain_declaration,
                pairing_declaration: &self.pairing_declaration,
                encoder: &self.encoding_declaration,
                generate: &generate_declaration,
                admit_verifier_composition,
                admit_verifier_composition_deps: &ADMIT_VERIFIER_COMPOSITION_DEPS,
                lookup_verifier_declaration,
                consumer: verifier_consumer,
            },
            CreateVerifierParams {
                concrete: self.verifier.concrete,
                verifier_address,
                statement_version: self.statement_version,
            },
            CreateVerifierPayload,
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
