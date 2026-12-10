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

use chain::{CreateChainAdapterPayload, CreateChainParams, ICreateChainAdapter};
use chain_forms::{
    ConsumeChainFormsParams, ConsumeChainFormsPayload, IChainForms, IChainFormsConsumer,
};
use encoding::IEncoderAdapter;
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
use crate::run::provides::{ChainConsumer, ChainConsumerConstructorParams, IAdmitContextsAdapter};
use crate::verifier::provides::{IAdmitVerifierCompositionAdapter, ICreateVerifierAdapter};
use interface::{
    ChainFormsConsumer, ChainFormsConsumerConstructorParams, ChainFormsConsumerErrorReturn,
    ChainFormsConsumerReturn, ChainFormsConsumerTryNewReturn,
};

impl<'a, P, H, E, R, M, T, Me, Lg, Av, Ag, Cg, Cv, Le, Cd, Ck, Ac, Ckm, Cc>
    ChainFormsConsumer<'a, P, H, E, R, M, T, Me, Lg, Av, Ag, Cg, Cv, Le, Cd, Ck, Ac, Ckm, Cc>
where
    P: IPairingArithmetic + IPairingReference,
    H: IHashToScalarAdapter<P::Scalar>,
    E: IEncoderAdapter,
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
{
    pub fn try_new(
        params: ChainFormsConsumerConstructorParams<
            'a,
            P,
            H,
            E,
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
        >,
    ) -> ChainFormsConsumerTryNewReturn<
        'a,
        P,
        H,
        E,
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
    > {
        Ok(ChainFormsConsumer {
            pairing: params.pairing,
            hash_to_scalar: params.hash_to_scalar,
            encoder: params.encoder,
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

impl<'a, P, H, E, R, M, T, Me, Lg, Av, Ag, Cg, Cv, Le, Cd, Ck, Ac, Ckm, Cc> IChainFormsConsumer
    for ChainFormsConsumer<'a, P, H, E, R, M, T, Me, Lg, Av, Ag, Cg, Cv, Le, Cd, Ck, Ac, Ckm, Cc>
where
    P: IPairingArithmetic + IPairingReference,
    H: IHashToScalarAdapter<P::Scalar>,
    E: IEncoderAdapter,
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
            pairing_declaration: self.pairing_declaration,
            encoding_declaration: self.encoding_declaration,
            chain_forms_declaration: payload.declaration,
            statements: self.statements,
            identities: self.identities,
            kem: self.kem,
            key_agreement: self.key_agreement,
            delivery_proof: self.delivery_proof,
            generate: self.generate.clone(),
            verifier: self.verifier.clone(),
            deployment_record: self.deployment_record.clone(),
            statement_version: self.statement_version,
            iterations: self.iterations,
        });
        let output = match self.create_chain.create_chain::<F, _>(
            CreateChainParams {
                selection: self.chain.clone(),
            },
            CreateChainAdapterPayload {
                forms: &payload.declaration,
                consumer,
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
