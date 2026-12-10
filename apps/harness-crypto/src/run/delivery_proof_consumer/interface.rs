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
#[cfg(any(test, feature = "mocks"))]
use envelope::{CreateKeyAgreementErrorReturn, CreateKeyAgreementParams, KeyAgreementDeclaration};
use envelope::{IKeyAgreementAdapter, KeyAgreementConcrete};
use hash_to_scalar::IHashToScalarAdapter;
#[cfg(any(test, feature = "mocks"))]
use hash_to_scalar::{CreateHashToScalarErrorReturn, CreateHashToScalarParams};
#[cfg(any(test, feature = "mocks"))]
use hashing::Root;
#[cfg(any(test, feature = "mocks"))]
use kem::{CreateKemErrorReturn, CreateKemParams};
use kem::{ICredentialKemAdapter, KemConcrete};
#[cfg(any(test, feature = "mocks"))]
use pairing::{CreatePairingErrorReturn, CreatePairingParams};
use pairing::{IPairingArithmetic, IPairingReference, PairingCurve, PairingDeclaration};
use proof::{DeliveryContext, DeliveryStatementVersionIdentifier, MintPurpose, TransferPurpose};
use random::IRandomSourceAdapter;
#[cfg(any(test, feature = "mocks"))]
use random::{CreateRandomSourceErrorReturn, CreateRandomSourceParams};

use crate::config::provides::{AdmittedGenerate, AdmittedVerifier};
use crate::delivery::provides::{AdmittedKemIdentity, IMintAdapter, ITransferAdapter};
use crate::generate::provides::{
    AdmitGenerateCompositionErrorReturn, CreateGenerateErrorReturn, EmitErrorReturn, EmittedFile,
    IAdmitGenerateCompositionAdapter, ICreateGenerateAdapter, ILookupGenerateDeclarationAdapter,
};
use crate::measure::provides::{DeliveryMeasurement, IMeasureAdapter, MeasureErrorReturn};
use crate::verifier::provides::{
    AdmitVerifierCompositionErrorReturn, CreateVerifierErrorReturn,
    IAdmitVerifierCompositionAdapter, ICreateVerifierAdapter,
};

pub struct DeliveryProofConsumer<
    'a,
    P: IPairingArithmetic + IPairingReference,
    C: IChainAdapter,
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
> where
    C: IEntitlementStateAdapter<Forms = F>,
{
    pub(super) pairing: &'a P,
    pub(super) chain: &'a C,
    pub(super) hash_to_scalar: &'a H,
    pub(super) encoder: &'a E,
    pub(super) random: &'a R,
    pub(super) kem: &'a K,
    pub(super) key_agreement: &'a A,
    pub(super) mint_adapter: &'a M,
    pub(super) transfer_adapter: &'a T,
    pub(super) measure: &'a Me,
    pub(super) lookup_generate_declaration: &'a Lg,
    pub(super) admit_verifier_composition: &'a Av,
    pub(super) admit_generate_composition: &'a Ag,
    pub(super) create_generate: &'a Cg,
    pub(super) create_verifier: &'a Cv,
    pub(super) pairing_declaration: PairingDeclaration,
    pub(super) chain_declaration: ChainDeclaration,
    pub(super) encoding_declaration: EncodingDeclaration,
    pub(super) chain_forms_declaration: ChainFormsDeclaration,
    pub(super) kem_concrete: KemConcrete,
    pub(super) key_agreement_concrete: KeyAgreementConcrete,
    pub(super) mint: DeliveryContext<F, MintPurpose>,
    pub(super) transfer: DeliveryContext<F, TransferPurpose>,
    pub(super) identities: Vec<AdmittedKemIdentity<'a>>,
    pub(super) proof_identity: AdmittedKemIdentity<'a>,
    pub(super) generate: AdmittedGenerate,
    pub(super) verifier: AdmittedVerifier,
    pub(super) deployment_record: Option<CanonicalFieldValue>,
    pub(super) statement_version: DeliveryStatementVersionIdentifier,
    pub(super) iterations: NonZeroU32,
}

pub struct DeliveryProofConsumerConstructorParams<
    'a,
    P: IPairingArithmetic + IPairingReference,
    C: IChainAdapter,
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
> where
    C: IEntitlementStateAdapter<Forms = F>,
{
    pub pairing: &'a P,
    pub chain: &'a C,
    pub hash_to_scalar: &'a H,
    pub encoder: &'a E,
    pub random: &'a R,
    pub kem: &'a K,
    pub key_agreement: &'a A,
    pub mint_adapter: &'a M,
    pub transfer_adapter: &'a T,
    pub measure: &'a Me,
    pub lookup_generate_declaration: &'a Lg,
    pub admit_verifier_composition: &'a Av,
    pub admit_generate_composition: &'a Ag,
    pub create_generate: &'a Cg,
    pub create_verifier: &'a Cv,
    pub pairing_declaration: PairingDeclaration,
    pub chain_declaration: ChainDeclaration,
    pub encoding_declaration: EncodingDeclaration,
    pub chain_forms_declaration: ChainFormsDeclaration,
    pub kem_concrete: KemConcrete,
    pub key_agreement_concrete: KeyAgreementConcrete,
    pub mint: DeliveryContext<F, MintPurpose>,
    pub transfer: DeliveryContext<F, TransferPurpose>,
    pub identities: Vec<AdmittedKemIdentity<'a>>,
    pub proof_identity: AdmittedKemIdentity<'a>,
    pub generate: AdmittedGenerate,
    pub verifier: AdmittedVerifier,
    pub deployment_record: Option<CanonicalFieldValue>,
    pub statement_version: DeliveryStatementVersionIdentifier,
    pub iterations: NonZeroU32,
}

pub type DeliveryProofConsumerTryNewReturn<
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
> = Result<
    DeliveryProofConsumer<'a, P, C, H, E, R, K, A, M, T, Me, Lg, Av, Ag, Cg, Cv, F>,
    Infallible,
>;

pub struct DeliveryProofConsumerSuccessReturn {
    pub files: Vec<EmittedFile>,
    pub measurement: DeliveryMeasurement,
}

#[derive(Debug)]
pub enum DeliveryProofConsumerErrorReturn {
    VerifierComposition(AdmitVerifierCompositionErrorReturn),
    GenerateComposition(AdmitGenerateCompositionErrorReturn),
    Generate(CreateGenerateErrorReturn),
    GenerateConsumer(EmitErrorReturn),
    MissingDeploymentRecord { curve: PairingCurve },
    Verifier(CreateVerifierErrorReturn),
    Measure(MeasureErrorReturn),
}

pub type DeliveryProofConsumerReturn =
    Result<DeliveryProofConsumerSuccessReturn, DeliveryProofConsumerErrorReturn>;

#[cfg(any(test, feature = "mocks"))]
pub trait IDeliveryProofConsumerCaseConsumer {
    type Output;

    fn consume_delivery_proof_consumer_case<P, C, H, E, R, K, A>(
        &self,
        params: ConsumeDeliveryProofConsumerCaseParams,
        payload: ConsumeDeliveryProofConsumerCasePayload<'_, P, C, H, E, R, K, A>,
    ) -> Self::Output
    where
        P: IPairingArithmetic + IPairingReference,
        C: IChainAdapter,
        H: IHashToScalarAdapter<P::Scalar>,
        E: IEncoderAdapter + IDecoderAdapter,
        R: IRandomSourceAdapter,
        K: ICredentialKemAdapter<Pairing = P>,
        A: IKeyAgreementAdapter<Pairing = P>;
}

#[cfg(any(test, feature = "mocks"))]
pub struct ConsumeDeliveryProofConsumerCaseParams;

#[cfg(any(test, feature = "mocks"))]
pub struct ConsumeDeliveryProofConsumerCasePayload<
    'a,
    P: IPairingArithmetic + IPairingReference,
    C: IChainAdapter,
    H: IHashToScalarAdapter<P::Scalar>,
    E: IEncoderAdapter + IDecoderAdapter,
    R: IRandomSourceAdapter,
    K: ICredentialKemAdapter<Pairing = P>,
    A: IKeyAgreementAdapter<Pairing = P>,
> {
    pub pairing: &'a P,
    pub chain: &'a C,
    pub hash_to_scalar: &'a H,
    pub encoder: &'a E,
    pub decoder: &'a E,
    pub random: &'a R,
    pub kem: &'a K,
    pub key_agreement: &'a A,
    pub identities: Vec<AdmittedKemIdentity<'a>>,
    pub pairing_declaration: PairingDeclaration,
    pub chain_declaration: ChainDeclaration,
    pub encoding_declaration: EncodingDeclaration,
    pub chain_forms_declaration: ChainFormsDeclaration,
    pub kem_concrete: KemConcrete,
    pub key_agreement_concrete: KeyAgreementConcrete,
    pub envelope_declaration: KeyAgreementDeclaration,
}

#[cfg(any(test, feature = "mocks"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeliveryProofConsumerChainFormsCaseParams {
    pub concrete: ChainFormsConcrete,
    pub identifier: ChainFormsIdentifier,
}

#[cfg(any(test, feature = "mocks"))]
pub struct DeliveryProofConsumerCaseDeps<C: IDeliveryProofConsumerCaseConsumer> {
    pub consumer: C,
}

#[cfg(any(test, feature = "mocks"))]
pub struct DeliveryProofConsumerCaseParams {
    pub pairing: CreatePairingParams,
    pub hash_to_scalar: CreateHashToScalarParams,
    pub encoding: CreateEncodingParams,
    pub chain_forms: DeliveryProofConsumerChainFormsCaseParams,
    pub chain: CreateChainParams,
    pub kem: CreateKemParams,
    pub key_agreement: CreateKeyAgreementParams,
    pub random_source: CreateRandomSourceParams,
}

#[cfg(any(test, feature = "mocks"))]
pub struct DeliveryProofConsumerCasePayload<'a> {
    pub canonicals: &'a [&'a [u8]],
    pub roots: &'a [&'a Root],
}

#[cfg(any(test, feature = "mocks"))]
pub struct DeliveryProofConsumerCaseSuccessReturn<O> {
    pub output: O,
}

#[cfg(any(test, feature = "mocks"))]
#[derive(Debug)]
pub enum DeliveryProofConsumerCaseErrorReturn {
    Pairing(CreatePairingErrorReturn),
    HashToScalar(CreateHashToScalarErrorReturn),
    Encoding(CreateEncodingErrorReturn),
    ChainForms(CreateChainFormsErrorReturn),
    Chain(CreateChainErrorReturn),
    Kem(CreateKemErrorReturn),
    KeyAgreement(CreateKeyAgreementErrorReturn),
    RandomSource(CreateRandomSourceErrorReturn),
}

#[cfg(any(test, feature = "mocks"))]
pub type DeliveryProofConsumerCaseReturn<O> =
    Result<DeliveryProofConsumerCaseSuccessReturn<O>, DeliveryProofConsumerCaseErrorReturn>;

#[cfg(any(test, feature = "mocks"))]
pub type RunDeliveryProofConsumerCaseFn<C> =
    fn(
        &DeliveryProofConsumerCaseDeps<C>,
        DeliveryProofConsumerCaseParams,
        DeliveryProofConsumerCasePayload<'_>,
    ) -> DeliveryProofConsumerCaseReturn<<C as IDeliveryProofConsumerCaseConsumer>::Output>;
