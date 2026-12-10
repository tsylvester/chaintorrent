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
use chain_forms::ICreateChainFormsAdapter;
use encoding::{
    CreateEncodingAdapterPayload, CreateEncodingParams, CreateEncodingSuccessReturn,
    ICreateEncodingAdapter,
};
use envelope::{ICreateKeyAgreementAdapter, ILookupEnvelopeDeclarationAdapter};
use hash_to_scalar::{
    ConsumeHashToScalarParams, ConsumeHashToScalarPayload, CreateHashToScalarAdapterPayload,
    CreateHashToScalarParams, ICreateHashToScalarAdapter, IHashToScalarAdapter,
    IHashToScalarConsumer,
};
use kem::ICreateKemAdapter;
use pairing::{
    ConsumePairingParams, ConsumePairingPayload, IPairingArithmetic, IPairingConsumer,
    IPairingReference,
};
use proof::ICreateDeliveryProofAdapter;
use random::IRandomSourceAdapter;

use crate::delivery::provides::{IMintAdapter, ITransferAdapter};
use crate::generate::provides::{
    IAdmitGenerateCompositionAdapter, ICreateGenerateAdapter, ILookupGenerateDeclarationAdapter,
};
use crate::measure::provides::IMeasureAdapter;
use crate::run::provides::{
    EncodingConsumer, EncodingConsumerConstructorParams, IAdmitContextsAdapter,
};
use crate::verifier::provides::{
    IAdmitVerifierCompositionAdapter, ICreateVerifierAdapter, ILookupVerifierDeclarationAdapter,
    LookupVerifierDeclarationParams, LookupVerifierDeclarationPayload,
};
use interface::{
    HashToScalarStage, PairingConsumer, PairingConsumerConstructorParams,
    PairingConsumerErrorReturn, PairingConsumerReturn, PairingConsumerTryNewReturn,
};

impl<'a, R, M, T, Me, Lg, Av, Ag, Cg, Cv, Le, Cd, Ck, Ac, Ckm, Cc, Cf, Chs, Lv, Ce>
    PairingConsumer<'a, R, M, T, Me, Lg, Av, Ag, Cg, Cv, Le, Cd, Ck, Ac, Ckm, Cc, Cf, Chs, Lv, Ce>
where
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
    Chs: ICreateHashToScalarAdapter,
    Lv: ILookupVerifierDeclarationAdapter,
    Ce: ICreateEncodingAdapter,
{
    pub fn try_new(
        params: PairingConsumerConstructorParams<
            'a,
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
            Chs,
            Lv,
            Ce,
        >,
    ) -> PairingConsumerTryNewReturn<
        'a,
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
        Chs,
        Lv,
        Ce,
    > {
        Ok(PairingConsumer {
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
            create_hash_to_scalar: params.create_hash_to_scalar,
            lookup_verifier_declaration: params.lookup_verifier_declaration,
            create_encoding: params.create_encoding,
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

impl<'a, R, M, T, Me, Lg, Av, Ag, Cg, Cv, Le, Cd, Ck, Ac, Ckm, Cc, Cf, Chs, Lv, Ce> IPairingConsumer
    for PairingConsumer<
        'a,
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
        Chs,
        Lv,
        Ce,
    >
where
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
    Chs: ICreateHashToScalarAdapter,
    Lv: ILookupVerifierDeclarationAdapter,
    Ce: ICreateEncodingAdapter,
{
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
        match self
            .create_hash_to_scalar
            .create_hash_to_scalar::<P::Scalar, _>(
                CreateHashToScalarParams {
                    concrete: self.hash_to_scalar.concrete,
                },
                CreateHashToScalarAdapterPayload { consumer },
            ) {
            Err(error) => Err(PairingConsumerErrorReturn::HashToScalar(error)),
            Ok(success) => success.output,
        }
    }
}

impl<
    'a,
    'b,
    P: IPairingArithmetic + IPairingReference,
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
    Chs: ICreateHashToScalarAdapter,
    Lv: ILookupVerifierDeclarationAdapter,
    Ce: ICreateEncodingAdapter,
> IHashToScalarConsumer<P::Scalar>
    for HashToScalarStage<
        'a,
        'b,
        P,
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
        Chs,
        Lv,
        Ce,
    >
{
    type Output = PairingConsumerReturn;

    fn consume_hash_to_scalar<K: IHashToScalarAdapter<P::Scalar>>(
        &self,
        _params: ConsumeHashToScalarParams,
        payload: ConsumeHashToScalarPayload<P::Scalar, K>,
    ) -> Self::Output {
        let Ok(verifier_looked_up) = self
            .owner
            .lookup_verifier_declaration
            .lookup_verifier_declaration(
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
            mint_adapter: self.owner.mint_adapter,
            transfer_adapter: self.owner.transfer_adapter,
            measure: self.owner.measure,
            lookup_generate_declaration: self.owner.lookup_generate_declaration,
            admit_verifier_composition: self.owner.admit_verifier_composition,
            admit_generate_composition: self.owner.admit_generate_composition,
            create_generate: self.owner.create_generate,
            create_verifier: self.owner.create_verifier,
            lookup_envelope_declaration: self.owner.lookup_envelope_declaration,
            create_delivery_proof: self.owner.create_delivery_proof,
            create_key_agreement: self.owner.create_key_agreement,
            admit_contexts: self.owner.admit_contexts,
            create_kem: self.owner.create_kem,
            create_chain: self.owner.create_chain,
            create_chain_forms: self.owner.create_chain_forms,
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
        match self.owner.create_encoding.create_encoding(
            CreateEncodingParams {
                selection: self.owner.encoding.concrete,
            },
            CreateEncodingAdapterPayload { consumer },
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
