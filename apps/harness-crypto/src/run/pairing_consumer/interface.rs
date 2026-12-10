use chain::{ChainSelection, ICreateChainAdapter};
use chain_forms::ICreateChainFormsAdapter;
use core::convert::Infallible;
use core::num::NonZeroU32;
use encoding::{CreateEncodingErrorReturn, ICreateEncodingAdapter};
#[cfg(any(test, feature = "mocks"))]
use encoding::{CreateEncodingParams, IDecoderAdapter};
use envelope::{ICreateKeyAgreementAdapter, ILookupEnvelopeDeclarationAdapter};
use hash_to_scalar::{CreateHashToScalarErrorReturn, ICreateHashToScalarAdapter};
use kem::ICreateKemAdapter;
use pairing::PairingDeclaration;
use proof::{
    DeliveryProofConcrete, DeliveryStatementVersionIdentifier, ICreateDeliveryProofAdapter,
};
use random::IRandomSourceAdapter;
#[cfg(any(test, feature = "mocks"))]
use random::{CreateRandomSourceErrorReturn, CreateRandomSourceParams};

use crate::config::provides::{
    AdmittedChainForms, AdmittedDeploymentRecords, AdmittedEncoding, AdmittedGenerate,
    AdmittedHashToScalar, AdmittedIdentities, AdmittedKem, AdmittedKeyAgreement,
    AdmittedStatements, AdmittedVerifier,
};
use crate::delivery::provides::{IMintAdapter, ITransferAdapter};
use crate::generate::provides::{
    IAdmitGenerateCompositionAdapter, ICreateGenerateAdapter, ILookupGenerateDeclarationAdapter,
};
use crate::measure::provides::IMeasureAdapter;
use crate::run::provides::{
    DeliveryProofConsumerSuccessReturn, EncodingConsumerErrorReturn, IAdmitContextsAdapter,
};
use crate::verifier::provides::{
    IAdmitVerifierCompositionAdapter, ICreateVerifierAdapter, ILookupVerifierDeclarationAdapter,
};

pub struct PairingConsumer<
    'a,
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
> {
    pub(super) random: &'a R,
    pub(super) mint_adapter: &'a M,
    pub(super) transfer_adapter: &'a T,
    pub(super) measure: &'a Me,
    pub(super) lookup_generate_declaration: &'a Lg,
    pub(super) admit_verifier_composition: &'a Av,
    pub(super) admit_generate_composition: &'a Ag,
    pub(super) create_generate: &'a Cg,
    pub(super) create_verifier: &'a Cv,
    pub(super) lookup_envelope_declaration: &'a Le,
    pub(super) create_delivery_proof: &'a Cd,
    pub(super) create_key_agreement: &'a Ck,
    pub(super) admit_contexts: &'a Ac,
    pub(super) create_kem: &'a Ckm,
    pub(super) create_chain: &'a Cc,
    pub(super) create_chain_forms: &'a Cf,
    pub(super) create_hash_to_scalar: &'a Chs,
    pub(super) lookup_verifier_declaration: &'a Lv,
    pub(super) create_encoding: &'a Ce,
    pub(super) statements: &'a AdmittedStatements,
    pub(super) identities: &'a AdmittedIdentities,
    pub(super) hash_to_scalar: AdmittedHashToScalar,
    pub(super) encoding: AdmittedEncoding,
    pub(super) chain_forms: AdmittedChainForms,
    pub(super) chain: ChainSelection,
    pub(super) kem: AdmittedKem,
    pub(super) key_agreement: AdmittedKeyAgreement,
    pub(super) delivery_proof: DeliveryProofConcrete,
    pub(super) generate: AdmittedGenerate,
    pub(super) verifier: AdmittedVerifier,
    pub(super) deployment_records: &'a AdmittedDeploymentRecords,
    pub(super) statement_version: DeliveryStatementVersionIdentifier,
    pub(super) iterations: NonZeroU32,
}

pub(super) struct HashToScalarStage<
    'a,
    'b,
    P,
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
> {
    pub(super) owner: &'b PairingConsumer<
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
    pub(super) pairing: &'b P,
    pub(super) pairing_declaration: PairingDeclaration,
}

#[cfg(any(test, feature = "mocks"))]
pub struct ConsumePairingConsumerCaseParams;

#[cfg(any(test, feature = "mocks"))]
pub struct ConsumePairingConsumerCasePayload<
    'a,
    R: IRandomSourceAdapter,
    D1: IDecoderAdapter,
    D2: IDecoderAdapter,
> {
    pub random: &'a R,
    pub decoder: &'a D1,
    pub other_decoder: &'a D2,
}

#[cfg(any(test, feature = "mocks"))]
pub trait IPairingConsumerCaseConsumer {
    type Output;

    fn consume_pairing_consumer_case<
        R: IRandomSourceAdapter,
        D1: IDecoderAdapter,
        D2: IDecoderAdapter,
    >(
        &self,
        params: ConsumePairingConsumerCaseParams,
        payload: ConsumePairingConsumerCasePayload<'_, R, D1, D2>,
    ) -> Self::Output;
}

#[cfg(any(test, feature = "mocks"))]
pub struct PairingConsumerCaseDeps<C: IPairingConsumerCaseConsumer> {
    pub consumer: C,
}

#[cfg(any(test, feature = "mocks"))]
pub struct PairingConsumerCaseParams {
    pub random_source: CreateRandomSourceParams,
    pub encoding: CreateEncodingParams,
    pub other_encoding: CreateEncodingParams,
}

#[cfg(any(test, feature = "mocks"))]
pub struct PairingConsumerCasePayload;

#[cfg(any(test, feature = "mocks"))]
pub struct PairingConsumerCaseSuccessReturn<O> {
    pub output: O,
}

#[cfg(any(test, feature = "mocks"))]
#[derive(Debug, PartialEq, Eq)]
pub enum PairingConsumerCaseErrorReturn {
    RandomSource(CreateRandomSourceErrorReturn),
    Encoding(CreateEncodingErrorReturn),
    OtherEncoding(CreateEncodingErrorReturn),
}

#[cfg(any(test, feature = "mocks"))]
pub type PairingConsumerCaseReturn<O> =
    Result<PairingConsumerCaseSuccessReturn<O>, PairingConsumerCaseErrorReturn>;

#[cfg(any(test, feature = "mocks"))]
pub type RunPairingConsumerCaseFn<C> =
    fn(
        &PairingConsumerCaseDeps<C>,
        PairingConsumerCaseParams,
        PairingConsumerCasePayload,
    ) -> PairingConsumerCaseReturn<<C as IPairingConsumerCaseConsumer>::Output>;

pub struct PairingConsumerConstructorParams<
    'a,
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
> {
    pub random: &'a R,
    pub mint_adapter: &'a M,
    pub transfer_adapter: &'a T,
    pub measure: &'a Me,
    pub lookup_generate_declaration: &'a Lg,
    pub admit_verifier_composition: &'a Av,
    pub admit_generate_composition: &'a Ag,
    pub create_generate: &'a Cg,
    pub create_verifier: &'a Cv,
    pub lookup_envelope_declaration: &'a Le,
    pub create_delivery_proof: &'a Cd,
    pub create_key_agreement: &'a Ck,
    pub admit_contexts: &'a Ac,
    pub create_kem: &'a Ckm,
    pub create_chain: &'a Cc,
    pub create_chain_forms: &'a Cf,
    pub create_hash_to_scalar: &'a Chs,
    pub lookup_verifier_declaration: &'a Lv,
    pub create_encoding: &'a Ce,
    pub statements: &'a AdmittedStatements,
    pub identities: &'a AdmittedIdentities,
    pub hash_to_scalar: AdmittedHashToScalar,
    pub encoding: AdmittedEncoding,
    pub chain_forms: AdmittedChainForms,
    pub chain: ChainSelection,
    pub kem: AdmittedKem,
    pub key_agreement: AdmittedKeyAgreement,
    pub delivery_proof: DeliveryProofConcrete,
    pub generate: AdmittedGenerate,
    pub verifier: AdmittedVerifier,
    pub deployment_records: &'a AdmittedDeploymentRecords,
    pub statement_version: DeliveryStatementVersionIdentifier,
    pub iterations: NonZeroU32,
}

pub type PairingConsumerTryNewReturn<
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
> = Result<
    PairingConsumer<'a, R, M, T, Me, Lg, Av, Ag, Cg, Cv, Le, Cd, Ck, Ac, Ckm, Cc, Cf, Chs, Lv, Ce>,
    Infallible,
>;

#[derive(Debug)]
pub enum PairingConsumerErrorReturn {
    HashToScalar(CreateHashToScalarErrorReturn),
    Encoding(CreateEncodingErrorReturn),
    EncodingConsumer(EncodingConsumerErrorReturn),
}

pub type PairingConsumerReturn =
    Result<DeliveryProofConsumerSuccessReturn, PairingConsumerErrorReturn>;
