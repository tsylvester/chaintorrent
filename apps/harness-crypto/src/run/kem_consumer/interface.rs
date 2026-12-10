use chain::{ChainDeclaration, IChainAdapter, IEntitlementStateAdapter};
#[cfg(any(test, feature = "mocks"))]
use chain::{CreateChainErrorReturn, CreateChainParams};
#[cfg(any(test, feature = "mocks"))]
use chain_forms::{ChainFormsConcrete, ChainFormsIdentifier, CreateChainFormsErrorReturn};
use chain_forms::{ChainFormsDeclaration, IChainForms};
use core::convert::Infallible;
use core::num::NonZeroU32;
use encoding::{CanonicalFieldValue, EncodingDeclaration, IEncoderAdapter};
#[cfg(any(test, feature = "mocks"))]
use encoding::{CreateEncodingErrorReturn, CreateEncodingParams, IDecoderAdapter};
use envelope::{
    CreateKeyAgreementErrorReturn, ICreateKeyAgreementAdapter, ILookupEnvelopeDeclarationAdapter,
};
use hash_to_scalar::IHashToScalarAdapter;
#[cfg(any(test, feature = "mocks"))]
use hash_to_scalar::{CreateHashToScalarErrorReturn, CreateHashToScalarParams};
use kem::KemConcrete;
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
    AdmittedGenerate, AdmittedIdentities, AdmittedKeyAgreement, AdmittedVerifier,
};
use crate::delivery::provides::{AdmittedKemIdentity, IMintAdapter, ITransferAdapter};
use crate::generate::provides::{
    IAdmitGenerateCompositionAdapter, ICreateGenerateAdapter, ILookupGenerateDeclarationAdapter,
};
use crate::measure::provides::IMeasureAdapter;
use crate::run::provides::{DeliveryProofConsumerSuccessReturn, KeyAgreementConsumerErrorReturn};
use crate::verifier::provides::{IAdmitVerifierCompositionAdapter, ICreateVerifierAdapter};

pub struct KemConsumer<
    'a,
    P: IPairingArithmetic + IPairingReference,
    C: IChainAdapter,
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
    F: IChainForms,
> where
    C: IEntitlementStateAdapter<Forms = F>,
{
    pub(super) pairing: &'a P,
    pub(super) chain: &'a C,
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
    pub(super) pairing_declaration: PairingDeclaration,
    pub(super) chain_declaration: ChainDeclaration,
    pub(super) encoding_declaration: EncodingDeclaration,
    pub(super) chain_forms_declaration: ChainFormsDeclaration,
    pub(super) kem_concrete: KemConcrete,
    pub(super) mint: DeliveryContext<F, MintPurpose>,
    pub(super) transfer: DeliveryContext<F, TransferPurpose>,
    pub(super) identities: &'a AdmittedIdentities,
    pub(super) key_agreement: AdmittedKeyAgreement,
    pub(super) delivery_proof: DeliveryProofConcrete,
    pub(super) generate: AdmittedGenerate,
    pub(super) verifier: AdmittedVerifier,
    pub(super) deployment_record: Option<CanonicalFieldValue>,
    pub(super) statement_version: DeliveryStatementVersionIdentifier,
    pub(super) iterations: NonZeroU32,
}

pub struct PairedIdentities<'a> {
    pub proof_identity: AdmittedKemIdentity<'a>,
    pub identities: Vec<AdmittedKemIdentity<'a>>,
}

pub struct KemConsumerConstructorParams<
    'a,
    P: IPairingArithmetic + IPairingReference,
    C: IChainAdapter,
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
    F: IChainForms,
> where
    C: IEntitlementStateAdapter<Forms = F>,
{
    pub pairing: &'a P,
    pub chain: &'a C,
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
    pub pairing_declaration: PairingDeclaration,
    pub chain_declaration: ChainDeclaration,
    pub encoding_declaration: EncodingDeclaration,
    pub chain_forms_declaration: ChainFormsDeclaration,
    pub kem_concrete: KemConcrete,
    pub mint: DeliveryContext<F, MintPurpose>,
    pub transfer: DeliveryContext<F, TransferPurpose>,
    pub identities: &'a AdmittedIdentities,
    pub key_agreement: AdmittedKeyAgreement,
    pub delivery_proof: DeliveryProofConcrete,
    pub generate: AdmittedGenerate,
    pub verifier: AdmittedVerifier,
    pub deployment_record: Option<CanonicalFieldValue>,
    pub statement_version: DeliveryStatementVersionIdentifier,
    pub iterations: NonZeroU32,
}

pub type KemConsumerTryNewReturn<'a, P, C, H, E, R, M, T, Me, Lg, Av, Ag, Cg, Cv, Le, Cd, Ck, F> =
    Result<KemConsumer<'a, P, C, H, E, R, M, T, Me, Lg, Av, Ag, Cg, Cv, Le, Cd, Ck, F>, Infallible>;

#[derive(Debug)]
pub enum KemConsumerErrorReturn {
    KeyAgreement(CreateKeyAgreementErrorReturn),
    KeyAgreementConsumer(KeyAgreementConsumerErrorReturn),
}

pub type KemConsumerReturn = Result<DeliveryProofConsumerSuccessReturn, KemConsumerErrorReturn>;

#[cfg(any(test, feature = "mocks"))]
pub trait IKemConsumerCaseConsumer {
    type Output;

    fn consume_kem_consumer_case<P, C, H, E, R>(
        &self,
        params: ConsumeKemConsumerCaseParams,
        payload: ConsumeKemConsumerCasePayload<'_, P, C, H, E, R>,
    ) -> Self::Output
    where
        P: IPairingArithmetic + IPairingReference,
        C: IChainAdapter,
        H: IHashToScalarAdapter<P::Scalar>,
        E: IEncoderAdapter + IDecoderAdapter,
        R: IRandomSourceAdapter;
}

#[cfg(any(test, feature = "mocks"))]
pub struct ConsumeKemConsumerCaseParams;

#[cfg(any(test, feature = "mocks"))]
pub struct ConsumeKemConsumerCasePayload<
    'a,
    P: IPairingArithmetic + IPairingReference,
    C: IChainAdapter,
    H: IHashToScalarAdapter<P::Scalar>,
    E: IEncoderAdapter + IDecoderAdapter,
    R: IRandomSourceAdapter,
> {
    pub pairing: &'a P,
    pub chain: &'a C,
    pub hash_to_scalar: &'a H,
    pub encoder: &'a E,
    pub decoder: &'a E,
    pub random: &'a R,
    pub pairing_declaration: PairingDeclaration,
    pub chain_declaration: ChainDeclaration,
    pub encoding_declaration: EncodingDeclaration,
    pub chain_forms_declaration: ChainFormsDeclaration,
}

#[cfg(any(test, feature = "mocks"))]
pub struct KemConsumerChainFormsCaseParams {
    pub concrete: ChainFormsConcrete,
    pub identifier: ChainFormsIdentifier,
}

#[cfg(any(test, feature = "mocks"))]
pub struct KemConsumerCaseDeps<C: IKemConsumerCaseConsumer> {
    pub consumer: C,
}

#[cfg(any(test, feature = "mocks"))]
pub struct KemConsumerCaseParams {
    pub pairing: CreatePairingParams,
    pub hash_to_scalar: CreateHashToScalarParams,
    pub encoding: CreateEncodingParams,
    pub chain_forms: KemConsumerChainFormsCaseParams,
    pub chain: CreateChainParams,
    pub random_source: CreateRandomSourceParams,
}

#[cfg(any(test, feature = "mocks"))]
pub struct KemConsumerCasePayload;

#[cfg(any(test, feature = "mocks"))]
pub struct KemConsumerCaseSuccessReturn<O> {
    pub output: O,
}

#[cfg(any(test, feature = "mocks"))]
#[derive(Debug)]
pub enum KemConsumerCaseErrorReturn {
    Pairing(CreatePairingErrorReturn),
    HashToScalar(CreateHashToScalarErrorReturn),
    Encoding(CreateEncodingErrorReturn),
    ChainForms(CreateChainFormsErrorReturn),
    Chain(CreateChainErrorReturn),
    RandomSource(CreateRandomSourceErrorReturn),
}

#[cfg(any(test, feature = "mocks"))]
pub type KemConsumerCaseReturn<O> =
    Result<KemConsumerCaseSuccessReturn<O>, KemConsumerCaseErrorReturn>;

#[cfg(any(test, feature = "mocks"))]
pub type RunKemConsumerCaseFn<C> =
    fn(
        &KemConsumerCaseDeps<C>,
        KemConsumerCaseParams,
        KemConsumerCasePayload,
    ) -> KemConsumerCaseReturn<<C as IKemConsumerCaseConsumer>::Output>;
