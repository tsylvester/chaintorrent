use chain::{
    ChainDeclaration, ChainValueIdentifier, FeeDescription, IChainAdapter, IEntitlementStateAdapter,
};
#[cfg(any(test, feature = "mocks"))]
use chain::{CreateChainErrorReturn, CreateChainParams};
#[cfg(any(test, feature = "mocks"))]
use chain_forms::{ChainFormsConcrete, CreateChainFormsErrorReturn};
use chain_forms::{ChainFormsDeclaration, ChainFormsIdentifier};
use encoding::{CanonicalFieldValue, EncodingDeclaration, EncodingIdentifier};
#[cfg(any(test, feature = "mocks"))]
use encoding::{CreateEncodingErrorReturn, CreateEncodingParams};
#[cfg(any(test, feature = "mocks"))]
use envelope::KeyAgreementDeclaration;
#[cfg(any(test, feature = "mocks"))]
use hash_to_scalar::{CreateHashToScalarErrorReturn, CreateHashToScalarParams};
#[cfg(any(test, feature = "mocks"))]
use pairing::{
    CreatePairingErrorReturn, CreatePairingParams, IPairingArithmetic, IPairingReference,
};
use pairing::{IPairingAdapter, PairingDeclaration, VerifierGroupArithmetic};
#[cfg(any(test, feature = "mocks"))]
use proof::{CreateDeliveryProofErrorReturn, CreateDeliveryProofParams};
use proof::{
    DeliveryRelation, DeliveryStatementVersionIdentifier, IDeliveryProofAdapter, VerifyPayload,
};
#[cfg(any(test, feature = "mocks"))]
use random::{CreateRandomSourceErrorReturn, CreateRandomSourceParams};

use super::super::admit_verifier_composition::provides::{
    AdmitVerifierCompositionDeps, AdmitVerifierCompositionErrorReturn, AdmitVerifierCompositionFn,
};
use super::super::evm::provides::{EvmVerifierErrorReturn, EvmVerifierTryNewErrorReturn};
use super::super::lookup_verifier_declaration::provides::LookupVerifierDeclarationFn;
use crate::generate::provides::{ContractSuiteIdentifier, GenerateDeclaration};

pub const VERIFIER_INTERFACE_VERSION: u32 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifierDeclaration {
    pub identifier: VerifierConcreteKind,
    pub verifier_forms: &'static [VerifierGroupArithmetic],
    pub statement_versions: &'static [DeliveryStatementVersionIdentifier],
    pub adapter_version: u32,
    pub interface_version: u32,
    pub chain_forms_identifier: ChainFormsIdentifier,
    pub chain_value_identifier: ChainValueIdentifier,
    pub encoding_identifier: EncodingIdentifier,
    pub contract_suite: ContractSuiteIdentifier,
    pub settings: &'static [()],
}

pub struct VerifyOnChainParams;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyCost {
    pub description: FeeDescription,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VerifyOnChainSuccessReturn {
    Accepted { cost: VerifyCost },
    Rejected,
}

#[derive(Debug)]
pub enum VerifyOnChainErrorReturn {
    RelationMismatch {
        statement: DeliveryRelation,
        proof: DeliveryRelation,
    },
    Evm(EvmVerifierErrorReturn),
    #[cfg(any(test, feature = "mocks"))]
    Mock(MockIVerifierAdapterVerifyOnChainErrorReturn),
}

#[cfg(any(test, feature = "mocks"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MockIVerifierAdapterFailureMode {
    NoFailure,
    RpcRefused,
}

#[cfg(any(test, feature = "mocks"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MockIVerifierAdapterVerifyOnChainErrorReturn {
    RpcRefused,
}

pub type VerifyOnChainReturn = Result<VerifyOnChainSuccessReturn, VerifyOnChainErrorReturn>;

pub type VerifyOnChainPayload<'a, D> = VerifyPayload<
    'a,
    <D as IDeliveryProofAdapter>::Forms,
    <<D as IDeliveryProofAdapter>::Pairing as IPairingAdapter>::G1,
    <<D as IDeliveryProofAdapter>::Pairing as IPairingAdapter>::G2,
    <D as IDeliveryProofAdapter>::Proof,
>;

pub trait IVerifierAdapter {
    type DeliveryProof: IDeliveryProofAdapter;

    fn verify_on_chain(
        &self,
        params: VerifyOnChainParams,
        payload: VerifyOnChainPayload<'_, Self::DeliveryProof>,
    ) -> VerifyOnChainReturn;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifierConcreteKind {
    Evm,
    #[cfg(any(test, feature = "mocks"))]
    Mock,
}

impl VerifierConcreteKind {
    pub const fn name(self) -> &'static str {
        match self {
            VerifierConcreteKind::Evm => "evm",
            #[cfg(any(test, feature = "mocks"))]
            VerifierConcreteKind::Mock => "mock",
        }
    }

    pub fn try_new(
        params: VerifierConcreteKindConstructorParams,
    ) -> VerifierConcreteKindTryNewReturn {
        for member in VERIFIER_CONCRETES {
            if params.text == member.name() {
                return Ok(*member);
            }
        }
        Err(VerifierConcreteKindTryNewErrorReturn::Unknown { text: params.text })
    }
}

pub struct VerifierConcreteKindConstructorParams {
    pub text: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VerifierConcreteKindTryNewErrorReturn {
    Unknown { text: String },
}

pub type VerifierConcreteKindTryNewReturn =
    Result<VerifierConcreteKind, VerifierConcreteKindTryNewErrorReturn>;

pub const VERIFIER_CONCRETES: &[VerifierConcreteKind] = &[VerifierConcreteKind::Evm];

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VerifierConcrete {
    Evm,
    #[cfg(any(test, feature = "mocks"))]
    Mock(MockIVerifierAdapterFailureMode),
}

pub trait IVerifierConsumer<D: IDeliveryProofAdapter> {
    type Output;

    fn consume_verifier<V: IVerifierAdapter<DeliveryProof = D>>(
        &self,
        params: ConsumeVerifierParams,
        payload: ConsumeVerifierPayload<V>,
    ) -> Self::Output;
}

pub struct ConsumeVerifierParams;

pub struct ConsumeVerifierPayload<V: IVerifierAdapter> {
    pub adapter: V,
    pub declaration: VerifierDeclaration,
}

pub struct CreateVerifierDeps<
    'a,
    P: IPairingAdapter,
    C: IChainAdapter,
    D: IDeliveryProofAdapter<Pairing = P, Forms = <C as IEntitlementStateAdapter>::Forms>,
    K,
> {
    pub pairing: &'a P,
    pub chain: &'a C,
    pub delivery_proof: &'a D,
    pub chain_forms: &'a ChainFormsDeclaration,
    pub chain_declaration: &'a ChainDeclaration,
    pub pairing_declaration: &'a PairingDeclaration,
    pub encoder: &'a EncodingDeclaration,
    pub generate: &'a GenerateDeclaration,
    pub admit_verifier_composition: AdmitVerifierCompositionFn,
    pub admit_verifier_composition_deps: &'a AdmitVerifierCompositionDeps,
    pub lookup_verifier_declaration: LookupVerifierDeclarationFn,
    pub consumer: K,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreateVerifierParams {
    pub concrete: VerifierConcrete,
    pub verifier_address: CanonicalFieldValue,
    pub statement_version: DeliveryStatementVersionIdentifier,
}

pub struct CreateVerifierPayload;

pub struct CreateVerifierSuccessReturn<O> {
    pub output: O,
}

#[derive(Debug)]
pub enum CreateVerifierErrorReturn {
    Composition(AdmitVerifierCompositionErrorReturn),
    UnsupportedStatementVersion {
        version: DeliveryStatementVersionIdentifier,
    },
    Evm(EvmVerifierTryNewErrorReturn),
}

pub type CreateVerifierReturn<O> =
    Result<CreateVerifierSuccessReturn<O>, CreateVerifierErrorReturn>;

pub type CreateVerifierFn<'a, P, C, D, K> =
    fn(
        &CreateVerifierDeps<'a, P, C, D, K>,
        CreateVerifierParams,
        CreateVerifierPayload,
    ) -> CreateVerifierReturn<<K as IVerifierConsumer<D>>::Output>;

pub struct CreateVerifierAdapterPayload<
    'a,
    P: IPairingAdapter,
    C: IChainAdapter,
    D: IDeliveryProofAdapter<Pairing = P, Forms = <C as IEntitlementStateAdapter>::Forms>,
    K: IVerifierConsumer<D>,
> {
    pub pairing: &'a P,
    pub chain: &'a C,
    pub delivery_proof: &'a D,
    pub chain_forms: &'a ChainFormsDeclaration,
    pub chain_declaration: &'a ChainDeclaration,
    pub pairing_declaration: &'a PairingDeclaration,
    pub encoder: &'a EncodingDeclaration,
    pub generate: &'a GenerateDeclaration,
    pub consumer: K,
}

pub trait ICreateVerifierAdapter {
    fn create_verifier_adapter<P, C, D, K>(
        &self,
        params: CreateVerifierParams,
        payload: CreateVerifierAdapterPayload<'_, P, C, D, K>,
    ) -> CreateVerifierReturn<K::Output>
    where
        P: IPairingAdapter,
        C: IChainAdapter,
        D: IDeliveryProofAdapter<Pairing = P, Forms = <C as IEntitlementStateAdapter>::Forms>,
        K: IVerifierConsumer<D>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CreateVerifierAdapter;

#[cfg(any(test, feature = "mocks"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MockICreateVerifierAdapterFailureMode {
    NoFailure,
    UnsupportedStatementVersion,
}

#[cfg(any(test, feature = "mocks"))]
pub trait ICreateVerifierCaseConsumer {
    type Output;

    fn consume_create_verifier_case<P, C, D>(
        &self,
        params: ConsumeCreateVerifierCaseParams,
        payload: ConsumeCreateVerifierCasePayload<'_, P, C, D>,
    ) -> Self::Output
    where
        P: IPairingArithmetic + IPairingReference,
        C: IChainAdapter,
        D: IDeliveryProofAdapter<Pairing = P, Forms = <C as IEntitlementStateAdapter>::Forms>;
}

#[cfg(any(test, feature = "mocks"))]
pub struct ConsumeCreateVerifierCaseParams;

#[cfg(any(test, feature = "mocks"))]
pub struct ConsumeCreateVerifierCasePayload<
    'a,
    P: IPairingArithmetic + IPairingReference,
    C: IChainAdapter,
    D: IDeliveryProofAdapter<Pairing = P, Forms = <C as IEntitlementStateAdapter>::Forms>,
> {
    pub pairing: &'a P,
    pub chain: &'a C,
    pub delivery_proof: &'a D,
    pub pairing_declaration: &'a PairingDeclaration,
    pub chain_forms_declaration: &'a ChainFormsDeclaration,
    pub chain_declaration: &'a ChainDeclaration,
    pub encoder: &'a EncodingDeclaration,
    pub generate: &'a GenerateDeclaration,
}

#[cfg(any(test, feature = "mocks"))]
pub struct CreateVerifierCaseDeps<C: ICreateVerifierCaseConsumer> {
    pub consumer: C,
}

#[cfg(any(test, feature = "mocks"))]
pub struct CreateVerifierCaseParams {
    pub pairing: CreatePairingParams,
    pub hash_to_scalar: CreateHashToScalarParams,
    pub encoding: CreateEncodingParams,
    pub chain_forms: CreateVerifierChainFormsCaseParams,
    pub chain: CreateChainParams,
    pub delivery_proof: CreateDeliveryProofParams,
    pub random_source: CreateRandomSourceParams,
}

#[cfg(any(test, feature = "mocks"))]
pub struct CreateVerifierChainFormsCaseParams {
    pub concrete: ChainFormsConcrete,
    pub identifier: ChainFormsIdentifier,
}

#[cfg(any(test, feature = "mocks"))]
pub struct CreateVerifierCasePayload<'a> {
    pub envelope: &'a KeyAgreementDeclaration,
    pub generate: &'a GenerateDeclaration,
}

#[cfg(any(test, feature = "mocks"))]
pub struct CreateVerifierCaseSuccessReturn<O> {
    pub output: O,
}

#[cfg(any(test, feature = "mocks"))]
#[derive(Debug)]
pub enum CreateVerifierCaseErrorReturn {
    Pairing(CreatePairingErrorReturn),
    HashToScalar(CreateHashToScalarErrorReturn),
    Encoding(CreateEncodingErrorReturn),
    ChainForms(CreateChainFormsErrorReturn),
    Chain(CreateChainErrorReturn),
    DeliveryProof(CreateDeliveryProofErrorReturn),
    RandomSource(CreateRandomSourceErrorReturn),
}

#[cfg(any(test, feature = "mocks"))]
pub type CreateVerifierCaseReturn<O> =
    Result<CreateVerifierCaseSuccessReturn<O>, CreateVerifierCaseErrorReturn>;

#[cfg(any(test, feature = "mocks"))]
pub type RunCreateVerifierCaseFn<C> =
    fn(
        &CreateVerifierCaseDeps<C>,
        CreateVerifierCaseParams,
        CreateVerifierCasePayload<'_>,
    ) -> CreateVerifierCaseReturn<<C as ICreateVerifierCaseConsumer>::Output>;
