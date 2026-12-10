use chain::{ChainIdentifierErrorReturn, EntitlementContractErrorReturn};
use chain_forms::ChainFormsDeclaration;
#[cfg(any(test, feature = "mocks"))]
use chain_forms::{
    ChainFormsConcrete, ChainFormsIdentifier, CreateChainFormsErrorReturn, IChainForms,
};
use core::convert::Infallible;
use core::num::NonZeroU32;
use encoding::{CanonicalFieldValue, EncodingDeclaration, IEncoderAdapter};
#[cfg(any(test, feature = "mocks"))]
use encoding::{CreateEncodingErrorReturn, CreateEncodingParams, IDecoderAdapter};
use envelope::{ICreateKeyAgreementAdapter, ILookupEnvelopeDeclarationAdapter};
use hash_to_scalar::IHashToScalarAdapter;
#[cfg(any(test, feature = "mocks"))]
use hash_to_scalar::{CreateHashToScalarErrorReturn, CreateHashToScalarParams};
use kem::{CreateKemErrorReturn, ICreateKemAdapter};
#[cfg(any(test, feature = "mocks"))]
use pairing::{CreatePairingErrorReturn, CreatePairingParams};
use pairing::{IPairingArithmetic, IPairingReference, PairingDeclaration};
use proof::{
    DeliveryProofConcrete, DeliveryStatementVersionIdentifier, ICreateDeliveryProofAdapter,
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
    AdmitContextsErrorReturn, DeliveryProofConsumerSuccessReturn, IAdmitContextsAdapter,
    KemConsumerErrorReturn,
};
use crate::verifier::provides::{IAdmitVerifierCompositionAdapter, ICreateVerifierAdapter};

pub struct ChainConsumer<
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
    pub(super) pairing_declaration: PairingDeclaration,
    pub(super) encoding_declaration: EncodingDeclaration,
    pub(super) chain_forms_declaration: ChainFormsDeclaration,
    pub(super) statements: &'a AdmittedStatements,
    pub(super) identities: &'a AdmittedIdentities,
    pub(super) kem: AdmittedKem,
    pub(super) key_agreement: AdmittedKeyAgreement,
    pub(super) delivery_proof: DeliveryProofConcrete,
    pub(super) generate: AdmittedGenerate,
    pub(super) verifier: AdmittedVerifier,
    pub(super) deployment_record: Option<CanonicalFieldValue>,
    pub(super) statement_version: DeliveryStatementVersionIdentifier,
    pub(super) iterations: NonZeroU32,
}

pub struct ChainConsumerConstructorParams<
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
    pub pairing_declaration: PairingDeclaration,
    pub encoding_declaration: EncodingDeclaration,
    pub chain_forms_declaration: ChainFormsDeclaration,
    pub statements: &'a AdmittedStatements,
    pub identities: &'a AdmittedIdentities,
    pub kem: AdmittedKem,
    pub key_agreement: AdmittedKeyAgreement,
    pub delivery_proof: DeliveryProofConcrete,
    pub generate: AdmittedGenerate,
    pub verifier: AdmittedVerifier,
    pub deployment_record: Option<CanonicalFieldValue>,
    pub statement_version: DeliveryStatementVersionIdentifier,
    pub iterations: NonZeroU32,
}

pub type ChainConsumerTryNewReturn<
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
> = Result<
    ChainConsumer<'a, P, H, E, R, M, T, Me, Lg, Av, Ag, Cg, Cv, Le, Cd, Ck, Ac, Ckm>,
    Infallible,
>;

#[derive(Debug)]
pub enum ChainConsumerErrorReturn {
    ChainIdentifier(ChainIdentifierErrorReturn),
    EntitlementContract(EntitlementContractErrorReturn),
    MintContext(AdmitContextsErrorReturn),
    TransferContext(AdmitContextsErrorReturn),
    Kem(CreateKemErrorReturn),
    KemConsumer(KemConsumerErrorReturn),
}

pub type ChainConsumerReturn = Result<DeliveryProofConsumerSuccessReturn, ChainConsumerErrorReturn>;

#[cfg(any(test, feature = "mocks"))]
pub trait IChainConsumerCaseConsumer {
    type Output;

    fn consume_chain_consumer_case<P, H, E, R, F>(
        &self,
        params: ConsumeChainConsumerCaseParams,
        payload: ConsumeChainConsumerCasePayload<'_, P, H, E, R, F>,
    ) -> Self::Output
    where
        P: IPairingArithmetic + IPairingReference,
        H: IHashToScalarAdapter<P::Scalar>,
        E: IEncoderAdapter + IDecoderAdapter,
        R: IRandomSourceAdapter,
        F: IChainForms;
}

#[cfg(any(test, feature = "mocks"))]
pub struct ConsumeChainConsumerCaseParams;

#[cfg(any(test, feature = "mocks"))]
pub struct ConsumeChainConsumerCasePayload<
    'a,
    P: IPairingArithmetic + IPairingReference,
    H: IHashToScalarAdapter<P::Scalar>,
    E: IEncoderAdapter + IDecoderAdapter,
    R: IRandomSourceAdapter,
    F: IChainForms,
> {
    pub pairing: &'a P,
    pub hash_to_scalar: &'a H,
    pub encoder: &'a E,
    pub decoder: &'a E,
    pub random: &'a R,
    pub forms: &'a F,
    pub pairing_declaration: PairingDeclaration,
    pub encoding_declaration: EncodingDeclaration,
    pub chain_forms_declaration: ChainFormsDeclaration,
}

#[cfg(any(test, feature = "mocks"))]
pub struct ChainConsumerChainFormsCaseParams {
    pub concrete: ChainFormsConcrete,
    pub identifier: ChainFormsIdentifier,
}

#[cfg(any(test, feature = "mocks"))]
pub struct ChainConsumerCaseDeps<C: IChainConsumerCaseConsumer> {
    pub consumer: C,
}

#[cfg(any(test, feature = "mocks"))]
pub struct ChainConsumerCaseParams {
    pub pairing: CreatePairingParams,
    pub hash_to_scalar: CreateHashToScalarParams,
    pub encoding: CreateEncodingParams,
    pub chain_forms: ChainConsumerChainFormsCaseParams,
    pub random_source: CreateRandomSourceParams,
}

#[cfg(any(test, feature = "mocks"))]
pub struct ChainConsumerCasePayload;

#[cfg(any(test, feature = "mocks"))]
pub struct ChainConsumerCaseSuccessReturn<O> {
    pub output: O,
}

#[cfg(any(test, feature = "mocks"))]
#[derive(Debug)]
pub enum ChainConsumerCaseErrorReturn {
    Pairing(CreatePairingErrorReturn),
    HashToScalar(CreateHashToScalarErrorReturn),
    Encoding(CreateEncodingErrorReturn),
    ChainForms(CreateChainFormsErrorReturn),
    RandomSource(CreateRandomSourceErrorReturn),
}

#[cfg(any(test, feature = "mocks"))]
pub type ChainConsumerCaseReturn<O> =
    Result<ChainConsumerCaseSuccessReturn<O>, ChainConsumerCaseErrorReturn>;

#[cfg(any(test, feature = "mocks"))]
pub type RunChainConsumerCaseFn<C> =
    fn(
        &ChainConsumerCaseDeps<C>,
        ChainConsumerCaseParams,
        ChainConsumerCasePayload,
    ) -> ChainConsumerCaseReturn<<C as IChainConsumerCaseConsumer>::Output>;
