use chain::{ChainSelection, CreateChainErrorReturn, IChainForms, ICreateChainAdapter};
use core::convert::Infallible;
use core::num::NonZeroU32;
use encoding::{CanonicalFieldValue, EncodingDeclaration, IEncoderAdapter};
#[cfg(any(test, feature = "mocks"))]
use encoding::{CreateEncodingErrorReturn, CreateEncodingParams, IDecoderAdapter};
use envelope::{ICreateKeyAgreementAdapter, ILookupEnvelopeDeclarationAdapter};
use hash_to_scalar::IHashToScalarAdapter;
#[cfg(any(test, feature = "mocks"))]
use hash_to_scalar::{CreateHashToScalarErrorReturn, CreateHashToScalarParams};
use kem::ICreateKemAdapter;
#[cfg(any(test, feature = "mocks"))]
use pairing::{CreatePairingErrorReturn, CreatePairingParams};
use pairing::{IPairingArithmetic, IPairingReference, PairingDeclaration};
use proof::{
    DeliveryContext, DeliveryProofConcrete, DeliveryStatementVersionIdentifier,
    ICreateDeliveryProofAdapter, MintPurpose, TransferPurpose,
};
use random::IRandomSourceAdapter;
#[cfg(any(test, feature = "mocks"))]
use random::{CreateRandomSourceErrorReturn, CreateRandomSourceParams};

use crate::config::provides::{
    AdmittedGenerate, AdmittedIdentities, AdmittedKem, AdmittedKeyAgreement, AdmittedStatements,
    AdmittedVerifier,
};
use crate::delivery::provides::{IMintAdapter, ITransferAdapter};
use crate::generate::provides::{
    IAdmitGenerateCompositionAdapter, ICreateGenerateAdapter, ILookupGenerateDeclarationAdapter,
};
use crate::measure::provides::IMeasureAdapter;
use crate::run::provides::{
    ChainConsumerErrorReturn, DeliveryProofConsumerSuccessReturn, IAdmitContextsAdapter,
};
use crate::verifier::provides::{IAdmitVerifierCompositionAdapter, ICreateVerifierAdapter};

pub struct ChainFormsConsumer<
    'a,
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
> {
    pub(super) pairing: &'a P,
    pub(super) hash_to_scalar: &'a H,
    pub(super) encoder: &'a E,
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
    pub(super) pairing_declaration: PairingDeclaration,
    pub(super) encoding_declaration: EncodingDeclaration,
    pub(super) statements: &'a AdmittedStatements,
    pub(super) identities: &'a AdmittedIdentities,
    pub(super) chain: ChainSelection,
    pub(super) kem: AdmittedKem,
    pub(super) key_agreement: AdmittedKeyAgreement,
    pub(super) delivery_proof: DeliveryProofConcrete,
    pub(super) generate: AdmittedGenerate,
    pub(super) verifier: AdmittedVerifier,
    pub(super) deployment_record: Option<CanonicalFieldValue>,
    pub(super) statement_version: DeliveryStatementVersionIdentifier,
    pub(super) iterations: NonZeroU32,
}

pub struct ChainFormsConsumerConstructorParams<
    'a,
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
> {
    pub pairing: &'a P,
    pub hash_to_scalar: &'a H,
    pub encoder: &'a E,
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
    pub pairing_declaration: PairingDeclaration,
    pub encoding_declaration: EncodingDeclaration,
    pub statements: &'a AdmittedStatements,
    pub identities: &'a AdmittedIdentities,
    pub chain: ChainSelection,
    pub kem: AdmittedKem,
    pub key_agreement: AdmittedKeyAgreement,
    pub delivery_proof: DeliveryProofConcrete,
    pub generate: AdmittedGenerate,
    pub verifier: AdmittedVerifier,
    pub deployment_record: Option<CanonicalFieldValue>,
    pub statement_version: DeliveryStatementVersionIdentifier,
    pub iterations: NonZeroU32,
}

pub type ChainFormsConsumerTryNewReturn<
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
> = Result<
    ChainFormsConsumer<'a, P, H, E, R, M, T, Me, Lg, Av, Ag, Cg, Cv, Le, Cd, Ck, Ac, Ckm, Cc>,
    Infallible,
>;

#[derive(Debug)]
pub enum ChainFormsConsumerErrorReturn {
    Chain(CreateChainErrorReturn),
    ChainConsumer(ChainConsumerErrorReturn),
}

pub type ChainFormsConsumerReturn =
    Result<DeliveryProofConsumerSuccessReturn, ChainFormsConsumerErrorReturn>;

#[cfg(any(test, feature = "mocks"))]
pub trait IChainFormsConsumerCaseConsumer {
    type Output;

    fn consume_chain_forms_consumer_case<P, H, E, R>(
        &self,
        params: ConsumeChainFormsConsumerCaseParams,
        payload: ConsumeChainFormsConsumerCasePayload<'_, P, H, E, R>,
    ) -> Self::Output
    where
        P: IPairingArithmetic + IPairingReference,
        H: IHashToScalarAdapter<P::Scalar>,
        E: IEncoderAdapter + IDecoderAdapter,
        R: IRandomSourceAdapter;
}

#[cfg(any(test, feature = "mocks"))]
pub struct ConsumeChainFormsConsumerCaseParams;

#[cfg(any(test, feature = "mocks"))]
pub struct ConsumeChainFormsConsumerCasePayload<
    'a,
    P: IPairingArithmetic + IPairingReference,
    H: IHashToScalarAdapter<P::Scalar>,
    E: IEncoderAdapter + IDecoderAdapter,
    R: IRandomSourceAdapter,
> {
    pub pairing: &'a P,
    pub hash_to_scalar: &'a H,
    pub encoder: &'a E,
    pub decoder: &'a E,
    pub random: &'a R,
    pub pairing_declaration: PairingDeclaration,
    pub encoding_declaration: EncodingDeclaration,
}

#[cfg(any(test, feature = "mocks"))]
pub struct ChainFormsConsumerCaseDeps<C: IChainFormsConsumerCaseConsumer> {
    pub consumer: C,
}

#[cfg(any(test, feature = "mocks"))]
pub struct ChainFormsConsumerCaseParams {
    pub pairing: CreatePairingParams,
    pub hash_to_scalar: CreateHashToScalarParams,
    pub encoding: CreateEncodingParams,
    pub random_source: CreateRandomSourceParams,
}

#[cfg(any(test, feature = "mocks"))]
pub struct ChainFormsConsumerCasePayload;

#[cfg(any(test, feature = "mocks"))]
pub struct ChainFormsConsumerCaseSuccessReturn<O> {
    pub output: O,
}

#[cfg(any(test, feature = "mocks"))]
#[derive(Debug)]
pub enum ChainFormsConsumerCaseErrorReturn {
    Pairing(CreatePairingErrorReturn),
    HashToScalar(CreateHashToScalarErrorReturn),
    Encoding(CreateEncodingErrorReturn),
    RandomSource(CreateRandomSourceErrorReturn),
}

#[cfg(any(test, feature = "mocks"))]
pub type ChainFormsConsumerCaseReturn<O> =
    Result<ChainFormsConsumerCaseSuccessReturn<O>, ChainFormsConsumerCaseErrorReturn>;

#[cfg(any(test, feature = "mocks"))]
pub type RunChainFormsConsumerCaseFn<C> =
    fn(
        &ChainFormsConsumerCaseDeps<C>,
        ChainFormsConsumerCaseParams,
        ChainFormsConsumerCasePayload,
    ) -> ChainFormsConsumerCaseReturn<<C as IChainFormsConsumerCaseConsumer>::Output>;

pub struct AdmitStatementContextsSuccessReturn<F: IChainForms> {
    pub mint: DeliveryContext<F, MintPurpose>,
    pub transfer: DeliveryContext<F, TransferPurpose>,
}

pub type AdmitStatementContextsReturn<F> =
    Result<AdmitStatementContextsSuccessReturn<F>, ChainFormsConsumerErrorReturn>;
