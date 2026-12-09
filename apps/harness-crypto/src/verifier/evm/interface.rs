use alloy::primitives::Address;
use alloy::providers::DynProvider;
use alloy::transports::TransportError;
use chain::{
    ChainValueIdentifier, EstimateFeeErrorReturn, IChainAdapter, IEntitlementStateAdapter,
};
#[cfg(test)]
use chain::{CreateChainErrorReturn, CreateChainParams};
use chain_forms::{ChainFormsIdentifier, IChainForms};
#[cfg(test)]
use chain_forms::{CreateChainFormsErrorReturn, CreateChainFormsParams};
use encoding::{CanonicalFieldKind, CanonicalFieldValue, EncodingIdentifier, FromFieldErrorReturn};
#[cfg(test)]
use encoding::{CreateEncodingErrorReturn, CreateEncodingParams};
#[cfg(test)]
use hash_to_scalar::{CreateHashToScalarErrorReturn, CreateHashToScalarParams};
#[cfg(test)]
use pairing::{
    CreatePairingErrorReturn, CreatePairingParams, IPairingArithmetic, IPairingReference,
};
use pairing::{IPairingAdapter, VerifierGroupArithmetic};
#[cfg(test)]
use proof::{CreateDeliveryProofErrorReturn, CreateDeliveryProofParams};
use proof::{
    DELIVERY_STATEMENT_VERSION_ONE, DeliveryStatementVersionIdentifier, IDeliveryProofAdapter,
};
#[cfg(test)]
use random::{CreateRandomSourceErrorReturn, CreateRandomSourceParams};
use tokio::runtime::Runtime;
use url::ParseError;

use super::super::factory::provides::{
    VERIFIER_INTERFACE_VERSION, VerifierConcreteKind, VerifierDeclaration,
};
use crate::generate::provides::ContractSuiteIdentifier;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvmVerifierField {
    VerifierAddress,
}

pub const EVM_VERIFIER_CONTEXT_FIELD_KINDS: &[CanonicalFieldKind] = &[
    CanonicalFieldKind::Unsigned256,
    CanonicalFieldKind::FixedBytes20,
    CanonicalFieldKind::Unsigned256,
    CanonicalFieldKind::Unsigned256,
    CanonicalFieldKind::Unsigned64,
    CanonicalFieldKind::Unsigned64,
    CanonicalFieldKind::FixedBytes20,
    CanonicalFieldKind::FixedBytes20,
];

pub struct EvmVerifierConstructorParams<
    'a,
    P: IPairingAdapter,
    C: IChainAdapter,
    D: IDeliveryProofAdapter<Pairing = P, Forms = <C as IEntitlementStateAdapter>::Forms>,
> {
    pub pairing: &'a P,
    pub chain: &'a C,
    pub delivery_proof: &'a D,
    pub verifier_address: CanonicalFieldValue,
}

pub struct EvmVerifier<
    'a,
    P: IPairingAdapter,
    C: IChainAdapter,
    D: IDeliveryProofAdapter<Pairing = P, Forms = <C as IEntitlementStateAdapter>::Forms>,
> {
    pub(super) pairing: &'a P,
    pub(super) chain: &'a C,
    pub(super) delivery_proof: &'a D,
    pub(super) verifier: <<C as IEntitlementStateAdapter>::Forms as IChainForms>::Identity,
    pub(super) verifier_address: Address,
    pub(super) provider: DynProvider,
    pub(super) runtime: Runtime,
}

pub type EvmVerifierTryNewReturn<'a, P, C, D> =
    Result<EvmVerifier<'a, P, C, D>, EvmVerifierTryNewErrorReturn>;

#[derive(Debug)]
pub enum EvmVerifierTryNewErrorReturn {
    Identity {
        field: EvmVerifierField,
        error: FromFieldErrorReturn,
    },
    Endpoint {
        error: ParseError,
    },
    Runtime(std::io::Error),
}

#[derive(Debug)]
pub enum EvmVerifierErrorReturn {
    NothingDeployed { address: [u8; 20] },
    ScalarLength { actual: usize },
    Rpc(TransportError),
    ResultDecode(alloy::sol_types::Error),
    Fee(EstimateFeeErrorReturn),
}

const EVM_VERIFIER_STATEMENT_VERSIONS: &[DeliveryStatementVersionIdentifier] =
    &[DELIVERY_STATEMENT_VERSION_ONE];

pub(crate) const EVM_VERIFIER_DECLARATION: VerifierDeclaration = VerifierDeclaration {
    identifier: VerifierConcreteKind::Evm,
    verifier_forms: &[
        VerifierGroupArithmetic::FirstGroupOnly,
        VerifierGroupArithmetic::BothGroups,
    ],
    statement_versions: EVM_VERIFIER_STATEMENT_VERSIONS,
    adapter_version: 1,
    interface_version: VERIFIER_INTERFACE_VERSION,
    chain_forms_identifier: ChainFormsIdentifier::EvmV1,
    chain_value_identifier: ChainValueIdentifier::Base,
    encoding_identifier: EncodingIdentifier::EthereumAbiV1,
    contract_suite: ContractSuiteIdentifier::Evm,
    settings: &[],
};

#[cfg(test)]
pub trait IEvmVerifierCaseConsumer {
    type Output;

    fn consume_evm_verifier_case<P, C, D>(
        &self,
        params: ConsumeEvmVerifierCaseParams,
        payload: ConsumeEvmVerifierCasePayload<'_, P, C, D>,
    ) -> Self::Output
    where
        P: IPairingArithmetic + IPairingReference,
        C: IChainAdapter,
        D: IDeliveryProofAdapter<Pairing = P, Forms = <C as IEntitlementStateAdapter>::Forms>;
}

#[cfg(test)]
pub struct ConsumeEvmVerifierCaseParams;

#[cfg(test)]
pub struct ConsumeEvmVerifierCasePayload<
    'a,
    P: IPairingArithmetic + IPairingReference,
    C: IChainAdapter,
    D: IDeliveryProofAdapter<Pairing = P, Forms = <C as IEntitlementStateAdapter>::Forms>,
> {
    pub pairing: &'a P,
    pub verifier_form: VerifierGroupArithmetic,
    pub chain: &'a C,
    pub delivery_proof: &'a D,
}

#[cfg(test)]
pub struct EvmVerifierCaseDeps<C: IEvmVerifierCaseConsumer> {
    pub consumer: C,
}

#[cfg(test)]
pub struct EvmVerifierCaseParams {
    pub pairing: CreatePairingParams,
    pub hash_to_scalar: CreateHashToScalarParams,
    pub encoding: CreateEncodingParams,
    pub chain_forms: CreateChainFormsParams,
    pub chain: CreateChainParams,
    pub delivery_proof: CreateDeliveryProofParams,
    pub random_source: CreateRandomSourceParams,
}

#[cfg(test)]
pub struct EvmVerifierCasePayload;

#[cfg(test)]
pub struct EvmVerifierCaseSuccessReturn<O> {
    pub output: O,
}

#[cfg(test)]
#[derive(Debug)]
pub enum EvmVerifierCaseErrorReturn {
    Pairing(CreatePairingErrorReturn),
    HashToScalar(CreateHashToScalarErrorReturn),
    Encoding(CreateEncodingErrorReturn),
    ChainForms(CreateChainFormsErrorReturn),
    Chain(CreateChainErrorReturn),
    DeliveryProof(CreateDeliveryProofErrorReturn),
    RandomSource(CreateRandomSourceErrorReturn),
}

#[cfg(test)]
pub type EvmVerifierCaseReturn<O> =
    Result<EvmVerifierCaseSuccessReturn<O>, EvmVerifierCaseErrorReturn>;

#[cfg(test)]
pub type RunEvmVerifierCaseFn<C> =
    fn(
        &EvmVerifierCaseDeps<C>,
        EvmVerifierCaseParams,
        EvmVerifierCasePayload,
    ) -> EvmVerifierCaseReturn<<C as IEvmVerifierCaseConsumer>::Output>;
