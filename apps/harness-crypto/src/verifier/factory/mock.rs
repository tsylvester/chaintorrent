#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_arguments
)]

use chain::{
    AdmitChainCompositionFn, ChainDeclaration, ChainValueIdentifier, ConsumeChainParams,
    ConsumeChainPayload, CreateChainDepsOverrides, CreateChainParams, CreateChainPayload,
    FeeDescription, IChainAdapter, IChainConsumer, IChainForms, IEntitlementStateAdapter,
    admit_chain_composition, build_create_chain_deps, build_create_chain_params,
    build_fee_description, create_chain, lookup_chain_declaration,
};
use chain_forms::{
    ADMIT_CHAIN_FORMS_COMPOSITION_DEPS, ChainFormsConcrete, ChainFormsDeclaration,
    ChainFormsIdentifier, ConsumeChainFormsParams, ConsumeChainFormsPayload,
    CreateChainFormsDepsOverrides, CreateChainFormsParamsOverrides, IChainFormsConsumer,
    admit_chain_forms_composition, build_create_chain_forms_deps, build_create_chain_forms_params,
    build_create_chain_forms_payload, create_chain_forms, lookup_chain_forms_declaration,
};
use core::convert::Infallible;
use encoding::{
    CanonicalFieldValue, ConsumeEncodingParams, ConsumeEncodingPayload, CreateEncodingParams,
    EncodingDeclaration, EncodingIdentifier, IDecoderAdapter, IEncoderAdapter, IEncodingConsumer,
    build_create_encoding_deps, build_create_encoding_params, build_create_encoding_payload,
    create_encoding, lookup_encoding_declaration,
};
use envelope::KeyAgreementDeclaration;
use hash_to_scalar::{
    ConsumeHashToScalarParams, ConsumeHashToScalarPayload, CreateHashToScalarParams,
    IHashToScalarAdapter, IHashToScalarConsumer, build_create_hash_to_scalar_deps,
    build_create_hash_to_scalar_params, build_create_hash_to_scalar_payload, create_hash_to_scalar,
    lookup_hash_to_scalar_declaration,
};
use pairing::{
    ADMIT_PAIRING_COMPOSITION_DEPS, ConsumePairingParams, ConsumePairingPayload,
    CreatePairingParams, IPairingAdapter, IPairingArithmetic, IPairingConsumer, IPairingReference,
    PairingDeclaration, VerifierGroupArithmetic, admit_pairing_composition,
    build_create_pairing_deps, build_create_pairing_params, build_create_pairing_payload,
    create_pairing, lookup_pairing_declaration,
};
use proof::{
    ADMIT_PROOF_COMPOSITION_DEPS, AlgebraicStatement, ConsumeDeliveryProofParams,
    ConsumeDeliveryProofPayload, CreateDeliveryProofDepsOverrides, CreateDeliveryProofParams,
    CreateDeliveryProofPayloadOverrides, DELIVERY_STATEMENT_VERSION_ONE, DeliveryProofComponents,
    DeliveryRelation, DeliveryStatementVersionIdentifier, IDeliveryProofAdapter,
    IDeliveryProofConsumer, ProofComponentsParams, ProofComponentsPayload, VerifyPayload,
    admit_proof_composition, build_create_delivery_proof_deps, build_create_delivery_proof_params,
    build_create_delivery_proof_payload, create_delivery_proof, lookup_proof_declaration,
};
use random::{
    ConsumeRandomSourceParams, ConsumeRandomSourcePayload, CreateRandomSourceParams,
    CreateRandomSourcePayload, IRandomSourceAdapter, IRandomSourceConsumer,
    build_create_random_source_deps, build_create_random_source_params, create_random_source,
};

use super::interface::{
    ConsumeCreateVerifierCaseParams, ConsumeCreateVerifierCasePayload, ConsumeVerifierParams,
    ConsumeVerifierPayload, CreateVerifierAdapterPayload, CreateVerifierCaseDeps,
    CreateVerifierCaseErrorReturn, CreateVerifierCaseParams, CreateVerifierCasePayload,
    CreateVerifierCaseReturn, CreateVerifierCaseSuccessReturn, CreateVerifierChainFormsCaseParams,
    CreateVerifierDeps, CreateVerifierErrorReturn, CreateVerifierFn, CreateVerifierParams,
    CreateVerifierPayload, CreateVerifierReturn, CreateVerifierSuccessReturn,
    ICreateVerifierAdapter, ICreateVerifierCaseConsumer, IVerifierAdapter, IVerifierConsumer,
    MockICreateVerifierAdapterFailureMode, MockIVerifierAdapterFailureMode,
    MockIVerifierAdapterVerifyOnChainErrorReturn, RunCreateVerifierCaseFn,
    VERIFIER_INTERFACE_VERSION, VerifierConcrete, VerifierConcreteKind,
    VerifierConcreteKindConstructorParams, VerifierDeclaration, VerifyCost,
    VerifyOnChainErrorReturn, VerifyOnChainParams, VerifyOnChainReturn, VerifyOnChainSuccessReturn,
};

use super::super::admit_verifier_composition::provides::{
    AdmitVerifierCompositionDeps, AdmitVerifierCompositionFn, mock_admit_verifier_composition,
};
use super::super::lookup_verifier_declaration::provides::{
    LookupVerifierDeclarationFn, mock_lookup_verifier_declaration,
};
use crate::generate::provides::{ContractSuiteIdentifier, GenerateDeclaration};

const MOCK_ADMIT_VERIFIER_COMPOSITION_DEPS: AdmitVerifierCompositionDeps =
    AdmitVerifierCompositionDeps {
        lookup_verifier_declaration: mock_lookup_verifier_declaration,
    };

#[derive(Default)]
pub struct VerifierDeclarationOverrides {
    pub identifier: Option<VerifierConcreteKind>,
    pub verifier_forms: Option<&'static [VerifierGroupArithmetic]>,
    pub statement_versions: Option<&'static [DeliveryStatementVersionIdentifier]>,
    pub adapter_version: Option<u32>,
    pub interface_version: Option<u32>,
    pub chain_forms_identifier: Option<ChainFormsIdentifier>,
    pub chain_value_identifier: Option<ChainValueIdentifier>,
    pub encoding_identifier: Option<EncodingIdentifier>,
    pub contract_suite: Option<ContractSuiteIdentifier>,
    pub settings: Option<&'static [()]>,
}

pub fn build_verifier_declaration(overrides: VerifierDeclarationOverrides) -> VerifierDeclaration {
    VerifierDeclaration {
        identifier: overrides.identifier.unwrap_or(VerifierConcreteKind::Evm),
        verifier_forms: overrides.verifier_forms.unwrap_or(&[
            VerifierGroupArithmetic::FirstGroupOnly,
            VerifierGroupArithmetic::BothGroups,
        ]),
        statement_versions: overrides
            .statement_versions
            .unwrap_or(&[DeliveryStatementVersionIdentifier::V1]),
        adapter_version: overrides.adapter_version.unwrap_or(1),
        interface_version: overrides
            .interface_version
            .unwrap_or(VERIFIER_INTERFACE_VERSION),
        chain_forms_identifier: overrides
            .chain_forms_identifier
            .unwrap_or(ChainFormsIdentifier::EvmV1),
        chain_value_identifier: overrides
            .chain_value_identifier
            .unwrap_or(ChainValueIdentifier::Base),
        encoding_identifier: overrides
            .encoding_identifier
            .unwrap_or(EncodingIdentifier::EthereumAbiV1),
        contract_suite: overrides
            .contract_suite
            .unwrap_or(ContractSuiteIdentifier::Evm),
        settings: overrides.settings.unwrap_or(&[]),
    }
}

#[derive(Default)]
pub struct VerifierConcreteKindConstructorParamsOverrides {
    pub text: Option<String>,
}

pub fn build_verifier_concrete_kind_constructor_params(
    overrides: VerifierConcreteKindConstructorParamsOverrides,
) -> VerifierConcreteKindConstructorParams {
    VerifierConcreteKindConstructorParams {
        text: overrides.text.unwrap_or_else(|| "evm".to_string()),
    }
}

#[derive(Default)]
pub struct VerifierConcreteKindConstructorParamsCorruptions;

pub fn invalidate_verifier_concrete_kind_constructor_params(
    mut params: VerifierConcreteKindConstructorParams,
    _corruptions: VerifierConcreteKindConstructorParamsCorruptions,
) -> VerifierConcreteKindConstructorParams {
    params.text = "unknown".to_string();
    params
}

#[derive(Default)]
pub struct VerifyOnChainParamsOverrides;

pub fn build_verify_on_chain_params(
    _overrides: VerifyOnChainParamsOverrides,
) -> VerifyOnChainParams {
    VerifyOnChainParams
}

#[derive(Default)]
pub struct VerifyCostOverrides {
    pub description: Option<FeeDescription>,
}

pub fn build_verify_cost(overrides: VerifyCostOverrides) -> VerifyCost {
    VerifyCost {
        description: overrides
            .description
            .unwrap_or_else(|| build_fee_description(Default::default())),
    }
}

pub(crate) const MOCK_I_VERIFIER_ADAPTER_DECLARATION: VerifierDeclaration = VerifierDeclaration {
    identifier: VerifierConcreteKind::Mock,
    verifier_forms: &[
        VerifierGroupArithmetic::FirstGroupOnly,
        VerifierGroupArithmetic::BothGroups,
    ],
    statement_versions: &[DeliveryStatementVersionIdentifier::V1],
    adapter_version: 1,
    interface_version: VERIFIER_INTERFACE_VERSION,
    chain_forms_identifier: ChainFormsIdentifier::EvmV1,
    chain_value_identifier: ChainValueIdentifier::Base,
    encoding_identifier: EncodingIdentifier::EthereumAbiV1,
    contract_suite: ContractSuiteIdentifier::Evm,
    settings: &[],
};

pub(crate) struct MockIVerifierAdapterConstructorParams<'a, D: IDeliveryProofAdapter> {
    pub failure_mode: MockIVerifierAdapterFailureMode,
    pub delivery_proof: &'a D,
}

#[derive(Default)]
pub struct MockIVerifierAdapterConstructorParamsOverrides {
    pub failure_mode: Option<MockIVerifierAdapterFailureMode>,
}

pub(crate) fn build_mock_i_verifier_adapter_constructor_params<'a, D: IDeliveryProofAdapter>(
    delivery_proof: &'a D,
    overrides: MockIVerifierAdapterConstructorParamsOverrides,
) -> MockIVerifierAdapterConstructorParams<'a, D> {
    MockIVerifierAdapterConstructorParams {
        failure_mode: overrides
            .failure_mode
            .unwrap_or(MockIVerifierAdapterFailureMode::NoFailure),
        delivery_proof,
    }
}

pub(crate) struct MockIVerifierAdapter<'a, D: IDeliveryProofAdapter> {
    pub(super) failure_mode: MockIVerifierAdapterFailureMode,
    pub(super) delivery_proof: &'a D,
}

pub(crate) type MockIVerifierAdapterTryNewReturn<'a, D> =
    Result<MockIVerifierAdapter<'a, D>, Infallible>;

impl<'a, D: IDeliveryProofAdapter> MockIVerifierAdapter<'a, D> {
    pub(crate) fn try_new(
        params: MockIVerifierAdapterConstructorParams<'a, D>,
    ) -> MockIVerifierAdapterTryNewReturn<'a, D> {
        Ok(MockIVerifierAdapter {
            failure_mode: params.failure_mode,
            delivery_proof: params.delivery_proof,
        })
    }
}

pub(crate) fn build_mock_i_verifier_adapter<'a, D: IDeliveryProofAdapter>(
    delivery_proof: &'a D,
    overrides: MockIVerifierAdapterConstructorParamsOverrides,
) -> MockIVerifierAdapter<'a, D> {
    let Ok(adapter) = MockIVerifierAdapter::try_new(
        build_mock_i_verifier_adapter_constructor_params(delivery_proof, overrides),
    );
    adapter
}

impl<'a, D: IDeliveryProofAdapter> IVerifierAdapter for MockIVerifierAdapter<'a, D> {
    type DeliveryProof = D;

    fn verify_on_chain(
        &self,
        _params: VerifyOnChainParams,
        payload: VerifyPayload<
            '_,
            D::Forms,
            <D::Pairing as IPairingAdapter>::G1,
            <D::Pairing as IPairingAdapter>::G2,
            D::Proof,
        >,
    ) -> VerifyOnChainReturn {
        let statement = match &payload.statement {
            AlgebraicStatement::Mint(_) => DeliveryRelation::Mint,
            AlgebraicStatement::Transfer(_) => DeliveryRelation::Transfer,
        };
        let Ok(components) = self.delivery_proof.proof_components(
            ProofComponentsParams,
            ProofComponentsPayload {
                proof: payload.proof,
            },
        );
        let proof = match components.components {
            DeliveryProofComponents::MintBothGroups { .. }
            | DeliveryProofComponents::MintFirstGroupOnly { .. } => DeliveryRelation::Mint,
            DeliveryProofComponents::TransferBothGroups { .. }
            | DeliveryProofComponents::TransferFirstGroupOnly { .. } => DeliveryRelation::Transfer,
        };
        if statement != proof {
            return Err(VerifyOnChainErrorReturn::RelationMismatch { statement, proof });
        }
        match self.failure_mode {
            MockIVerifierAdapterFailureMode::RpcRefused => Err(VerifyOnChainErrorReturn::Mock(
                MockIVerifierAdapterVerifyOnChainErrorReturn::RpcRefused,
            )),
            MockIVerifierAdapterFailureMode::NoFailure => {
                Ok(VerifyOnChainSuccessReturn::Accepted {
                    cost: build_verify_cost(Default::default()),
                })
            }
        }
    }
}

#[derive(Default)]
pub struct CreateVerifierParamsOverrides {
    pub concrete: Option<VerifierConcrete>,
    pub verifier_address: Option<CanonicalFieldValue>,
    pub statement_version: Option<DeliveryStatementVersionIdentifier>,
}

pub fn build_create_verifier_params(
    overrides: CreateVerifierParamsOverrides,
) -> CreateVerifierParams {
    CreateVerifierParams {
        concrete: overrides.concrete.unwrap_or(VerifierConcrete::Mock(
            MockIVerifierAdapterFailureMode::NoFailure,
        )),
        verifier_address: overrides
            .verifier_address
            .unwrap_or(CanonicalFieldValue::FixedBytes20([0x11; 20])),
        statement_version: overrides
            .statement_version
            .unwrap_or(DELIVERY_STATEMENT_VERSION_ONE),
    }
}

#[derive(Default)]
pub struct VerifierConcreteOverrides;

pub fn build_verifier_concrete(
    kind: VerifierConcreteKind,
    _overrides: VerifierConcreteOverrides,
) -> VerifierConcrete {
    match kind {
        VerifierConcreteKind::Evm => VerifierConcrete::Evm,
        VerifierConcreteKind::Mock => {
            VerifierConcrete::Mock(MockIVerifierAdapterFailureMode::NoFailure)
        }
    }
}

#[derive(Default)]
pub struct CreateVerifierSuccessReturnOverrides;

pub fn build_create_verifier_success_return<O>(
    output: O,
    _overrides: CreateVerifierSuccessReturnOverrides,
) -> CreateVerifierSuccessReturn<O> {
    CreateVerifierSuccessReturn { output }
}

#[derive(Default)]
pub struct ConsumeVerifierParamsOverrides;

pub fn build_consume_verifier_params(
    _overrides: ConsumeVerifierParamsOverrides,
) -> ConsumeVerifierParams {
    ConsumeVerifierParams
}

#[derive(Default)]
pub struct ConsumeVerifierPayloadOverrides {
    pub declaration: Option<VerifierDeclaration>,
}

pub fn build_consume_verifier_payload<V: IVerifierAdapter>(
    adapter: V,
    overrides: ConsumeVerifierPayloadOverrides,
) -> ConsumeVerifierPayload<V> {
    ConsumeVerifierPayload {
        adapter,
        declaration: overrides
            .declaration
            .unwrap_or(MOCK_I_VERIFIER_ADAPTER_DECLARATION),
    }
}

#[derive(Default)]
pub struct CreateVerifierPayloadOverrides;

pub fn build_create_verifier_payload(
    _overrides: CreateVerifierPayloadOverrides,
) -> CreateVerifierPayload {
    CreateVerifierPayload
}

#[derive(Default)]
pub struct CreateVerifierDepsOverrides<'a> {
    pub admit_verifier_composition: Option<AdmitVerifierCompositionFn>,
    pub admit_verifier_composition_deps: Option<&'a AdmitVerifierCompositionDeps>,
    pub lookup_verifier_declaration: Option<LookupVerifierDeclarationFn>,
}

pub fn build_create_verifier_deps<'a, P, C, D, K>(
    pairing: &'a P,
    chain: &'a C,
    delivery_proof: &'a D,
    chain_forms: &'a ChainFormsDeclaration,
    chain_declaration: &'a ChainDeclaration,
    pairing_declaration: &'a PairingDeclaration,
    encoder: &'a EncodingDeclaration,
    generate: &'a GenerateDeclaration,
    consumer: K,
    overrides: CreateVerifierDepsOverrides<'a>,
) -> CreateVerifierDeps<'a, P, C, D, K>
where
    P: IPairingAdapter,
    C: IChainAdapter,
    D: IDeliveryProofAdapter<Pairing = P, Forms = <C as IEntitlementStateAdapter>::Forms>,
{
    let admit_verifier_composition_deps = overrides
        .admit_verifier_composition_deps
        .unwrap_or(&MOCK_ADMIT_VERIFIER_COMPOSITION_DEPS);
    CreateVerifierDeps {
        pairing,
        chain,
        delivery_proof,
        chain_forms,
        chain_declaration,
        pairing_declaration,
        encoder,
        generate,
        admit_verifier_composition: overrides
            .admit_verifier_composition
            .unwrap_or(mock_admit_verifier_composition),
        admit_verifier_composition_deps,
        lookup_verifier_declaration: overrides
            .lookup_verifier_declaration
            .unwrap_or(mock_lookup_verifier_declaration),
        consumer,
    }
}

pub struct MockIVerifierConsumer;

impl<D: IDeliveryProofAdapter> IVerifierConsumer<D> for MockIVerifierConsumer {
    type Output = VerifierDeclaration;

    fn consume_verifier<V: IVerifierAdapter<DeliveryProof = D>>(
        &self,
        _params: ConsumeVerifierParams,
        payload: ConsumeVerifierPayload<V>,
    ) -> Self::Output {
        payload.declaration
    }
}

pub fn mock_create_verifier<'a, P, C, D, K>(
    deps: &CreateVerifierDeps<'a, P, C, D, K>,
    _params: CreateVerifierParams,
    _payload: CreateVerifierPayload,
) -> CreateVerifierReturn<K::Output>
where
    P: IPairingAdapter,
    C: IChainAdapter,
    D: IDeliveryProofAdapter<Pairing = P, Forms = <C as IEntitlementStateAdapter>::Forms>,
    K: IVerifierConsumer<D>,
{
    let _: CreateVerifierFn<'a, P, C, D, K> = mock_create_verifier;
    let adapter = build_mock_i_verifier_adapter(deps.delivery_proof, Default::default());
    let output = deps.consumer.consume_verifier(
        build_consume_verifier_params(Default::default()),
        build_consume_verifier_payload(adapter, Default::default()),
    );
    Ok(build_create_verifier_success_return(
        output,
        Default::default(),
    ))
}

#[derive(Default)]
pub struct CreateVerifierAdapterPayloadOverrides;

pub fn build_create_verifier_adapter_payload<'a, P, C, D, K>(
    pairing: &'a P,
    chain: &'a C,
    delivery_proof: &'a D,
    chain_forms: &'a ChainFormsDeclaration,
    chain_declaration: &'a ChainDeclaration,
    pairing_declaration: &'a PairingDeclaration,
    encoder: &'a EncodingDeclaration,
    generate: &'a GenerateDeclaration,
    consumer: K,
    _overrides: CreateVerifierAdapterPayloadOverrides,
) -> CreateVerifierAdapterPayload<'a, P, C, D, K>
where
    P: IPairingAdapter,
    C: IChainAdapter,
    D: IDeliveryProofAdapter<Pairing = P, Forms = <C as IEntitlementStateAdapter>::Forms>,
    K: IVerifierConsumer<D>,
{
    CreateVerifierAdapterPayload {
        pairing,
        chain,
        delivery_proof,
        chain_forms,
        chain_declaration,
        pairing_declaration,
        encoder,
        generate,
        consumer,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MockICreateVerifierAdapter {
    failure_mode: MockICreateVerifierAdapterFailureMode,
}

#[derive(Default)]
pub struct MockICreateVerifierAdapterOverrides {
    pub failure_mode: Option<MockICreateVerifierAdapterFailureMode>,
}

pub fn build_mock_i_create_verifier_adapter(
    overrides: MockICreateVerifierAdapterOverrides,
) -> MockICreateVerifierAdapter {
    MockICreateVerifierAdapter {
        failure_mode: overrides
            .failure_mode
            .unwrap_or(MockICreateVerifierAdapterFailureMode::NoFailure),
    }
}

impl ICreateVerifierAdapter for MockICreateVerifierAdapter {
    fn create_verifier_adapter<P, C, D, K>(
        &self,
        params: CreateVerifierParams,
        payload: CreateVerifierAdapterPayload<'_, P, C, D, K>,
    ) -> CreateVerifierReturn<K::Output>
    where
        P: IPairingAdapter,
        C: IChainAdapter,
        D: IDeliveryProofAdapter<Pairing = P, Forms = <C as IEntitlementStateAdapter>::Forms>,
        K: IVerifierConsumer<D>,
    {
        match self.failure_mode {
            MockICreateVerifierAdapterFailureMode::UnsupportedStatementVersion => {
                Err(CreateVerifierErrorReturn::UnsupportedStatementVersion {
                    version: params.statement_version,
                })
            }
            MockICreateVerifierAdapterFailureMode::NoFailure => {
                if let VerifierConcrete::Mock(failure_mode) = params.concrete
                    && failure_mode != MockIVerifierAdapterFailureMode::NoFailure
                {
                    let adapter = build_mock_i_verifier_adapter(
                        payload.delivery_proof,
                        MockIVerifierAdapterConstructorParamsOverrides {
                            failure_mode: Some(failure_mode),
                        },
                    );
                    let output = payload.consumer.consume_verifier(
                        build_consume_verifier_params(Default::default()),
                        build_consume_verifier_payload(adapter, Default::default()),
                    );
                    return Ok(build_create_verifier_success_return(
                        output,
                        Default::default(),
                    ));
                }
                let deps = build_create_verifier_deps(
                    payload.pairing,
                    payload.chain,
                    payload.delivery_proof,
                    payload.chain_forms,
                    payload.chain_declaration,
                    payload.pairing_declaration,
                    payload.encoder,
                    payload.generate,
                    payload.consumer,
                    Default::default(),
                );
                mock_create_verifier(&deps, params, CreateVerifierPayload)
            }
        }
    }
}

#[derive(Default)]
pub struct CreateVerifierCaseParamsOverrides {
    pub pairing: Option<CreatePairingParams>,
    pub hash_to_scalar: Option<CreateHashToScalarParams>,
    pub encoding: Option<CreateEncodingParams>,
    pub chain_forms: Option<CreateVerifierChainFormsCaseParams>,
    pub chain: Option<CreateChainParams>,
    pub delivery_proof: Option<CreateDeliveryProofParams>,
    pub random_source: Option<CreateRandomSourceParams>,
}

pub fn build_create_verifier_case_params(
    overrides: CreateVerifierCaseParamsOverrides,
) -> CreateVerifierCaseParams {
    CreateVerifierCaseParams {
        pairing: overrides
            .pairing
            .unwrap_or_else(|| build_create_pairing_params(Default::default())),
        hash_to_scalar: overrides
            .hash_to_scalar
            .unwrap_or_else(|| build_create_hash_to_scalar_params(Default::default())),
        encoding: overrides
            .encoding
            .unwrap_or_else(|| build_create_encoding_params(Default::default())),
        chain_forms: overrides
            .chain_forms
            .unwrap_or_else(|| build_create_verifier_chain_forms_case_params(Default::default())),
        chain: overrides
            .chain
            .unwrap_or_else(|| build_create_chain_params(Default::default())),
        delivery_proof: overrides
            .delivery_proof
            .unwrap_or_else(|| build_create_delivery_proof_params(Default::default())),
        random_source: overrides
            .random_source
            .unwrap_or_else(|| build_create_random_source_params(Default::default())),
    }
}

#[derive(Default)]
pub struct CreateVerifierChainFormsCaseParamsOverrides {
    pub concrete: Option<ChainFormsConcrete>,
    pub identifier: Option<ChainFormsIdentifier>,
}

pub fn build_create_verifier_chain_forms_case_params(
    overrides: CreateVerifierChainFormsCaseParamsOverrides,
) -> CreateVerifierChainFormsCaseParams {
    CreateVerifierChainFormsCaseParams {
        concrete: overrides.concrete.unwrap_or(ChainFormsConcrete::Mock),
        identifier: overrides.identifier.unwrap_or(ChainFormsIdentifier::EvmV1),
    }
}

#[derive(Default)]
pub struct CreateVerifierCaseDepsOverrides;

pub fn build_create_verifier_case_deps<C: ICreateVerifierCaseConsumer>(
    consumer: C,
    _overrides: CreateVerifierCaseDepsOverrides,
) -> CreateVerifierCaseDeps<C> {
    CreateVerifierCaseDeps { consumer }
}

#[derive(Default)]
pub struct CreateVerifierCasePayloadOverrides;

pub fn build_create_verifier_case_payload<'a>(
    envelope: &'a KeyAgreementDeclaration,
    generate: &'a GenerateDeclaration,
    _overrides: CreateVerifierCasePayloadOverrides,
) -> CreateVerifierCasePayload<'a> {
    CreateVerifierCasePayload { envelope, generate }
}

#[derive(Default)]
pub struct ConsumeCreateVerifierCaseParamsOverrides;

pub fn build_consume_create_verifier_case_params(
    _overrides: ConsumeCreateVerifierCaseParamsOverrides,
) -> ConsumeCreateVerifierCaseParams {
    ConsumeCreateVerifierCaseParams
}

#[derive(Default)]
pub struct ConsumeCreateVerifierCasePayloadOverrides;

pub fn build_consume_create_verifier_case_payload<'a, P, C, D>(
    pairing: &'a P,
    chain: &'a C,
    delivery_proof: &'a D,
    pairing_declaration: &'a PairingDeclaration,
    chain_forms_declaration: &'a ChainFormsDeclaration,
    chain_declaration: &'a ChainDeclaration,
    encoder: &'a EncodingDeclaration,
    generate: &'a GenerateDeclaration,
    _overrides: ConsumeCreateVerifierCasePayloadOverrides,
) -> ConsumeCreateVerifierCasePayload<'a, P, C, D>
where
    P: IPairingArithmetic + IPairingReference,
    C: IChainAdapter,
    D: IDeliveryProofAdapter<Pairing = P, Forms = <C as IEntitlementStateAdapter>::Forms>,
{
    ConsumeCreateVerifierCasePayload {
        pairing,
        chain,
        delivery_proof,
        pairing_declaration,
        chain_forms_declaration,
        chain_declaration,
        encoder,
        generate,
    }
}

#[derive(Default)]
pub struct CreateVerifierCaseSuccessReturnOverrides;

pub fn build_create_verifier_case_success_return<O>(
    output: O,
    _overrides: CreateVerifierCaseSuccessReturnOverrides,
) -> CreateVerifierCaseSuccessReturn<O> {
    CreateVerifierCaseSuccessReturn { output }
}

struct CaseAtDeliveryProof<
    'a,
    P: IPairingArithmetic,
    K: IChainAdapter,
    C: ICreateVerifierCaseConsumer,
> {
    pairing: &'a P,
    pairing_declaration: PairingDeclaration,
    chain_forms_declaration: ChainFormsDeclaration,
    chain_declaration: ChainDeclaration,
    chain: &'a K,
    encoder_declaration: &'a EncodingDeclaration,
    generate: &'a GenerateDeclaration,
    consumer: &'a C,
}

impl<'a, P, K, C> IDeliveryProofConsumer<P, K::Forms> for CaseAtDeliveryProof<'a, P, K, C>
where
    P: IPairingArithmetic + IPairingReference,
    K: IChainAdapter,
    C: ICreateVerifierCaseConsumer,
{
    type Output = CreateVerifierCaseReturn<C::Output>;

    fn consume_delivery_proof<D: IDeliveryProofAdapter<Pairing = P, Forms = K::Forms>>(
        &self,
        _params: ConsumeDeliveryProofParams,
        payload: ConsumeDeliveryProofPayload<D>,
    ) -> Self::Output {
        Ok(CreateVerifierCaseSuccessReturn {
            output: self.consumer.consume_create_verifier_case(
                build_consume_create_verifier_case_params(Default::default()),
                build_consume_create_verifier_case_payload(
                    self.pairing,
                    self.chain,
                    &payload.adapter,
                    &self.pairing_declaration,
                    &self.chain_forms_declaration,
                    &self.chain_declaration,
                    self.encoder_declaration,
                    self.generate,
                    Default::default(),
                ),
            ),
        })
    }
}

struct CaseAtChain<'a, P: IPairingArithmetic, E, C: ICreateVerifierCaseConsumer> {
    pairing: &'a P,
    pairing_declaration: PairingDeclaration,
    chain_forms_declaration: ChainFormsDeclaration,
    hashing: &'a dyn IHashToScalarAdapter<P::Scalar>,
    encoder: &'a E,
    encoder_declaration: &'a EncodingDeclaration,
    source: &'a dyn IRandomSourceAdapter,
    delivery_proof: &'a CreateDeliveryProofParams,
    envelope: &'a KeyAgreementDeclaration,
    generate: &'a GenerateDeclaration,
    consumer: &'a C,
}

impl<'a, P, E, C> IChainConsumer for CaseAtChain<'a, P, E, C>
where
    P: IPairingArithmetic + IPairingReference,
    E: IEncoderAdapter,
    C: ICreateVerifierCaseConsumer,
{
    type Output = CreateVerifierCaseReturn<C::Output>;

    fn consume_chain<K: IChainAdapter>(
        &self,
        _params: ConsumeChainParams,
        payload: ConsumeChainPayload<K>,
    ) -> Self::Output {
        let deps = build_create_delivery_proof_deps(
            self.pairing,
            self.hashing,
            self.encoder,
            self.source,
            CaseAtDeliveryProof {
                pairing: self.pairing,
                pairing_declaration: self.pairing_declaration,
                chain_forms_declaration: self.chain_forms_declaration,
                chain_declaration: payload.declaration,
                chain: &payload.adapter,
                encoder_declaration: self.encoder_declaration,
                generate: self.generate,
                consumer: self.consumer,
            },
            CreateDeliveryProofDepsOverrides {
                lookup_proof_declaration: Some(lookup_proof_declaration),
                admit_proof_composition: Some(admit_proof_composition),
                admit_proof_composition_deps: Some(ADMIT_PROOF_COMPOSITION_DEPS),
            },
        );
        match create_delivery_proof(
            &deps,
            CreateDeliveryProofParams {
                concrete: self.delivery_proof.concrete,
                statement_version: self.delivery_proof.statement_version,
            },
            build_create_delivery_proof_payload(CreateDeliveryProofPayloadOverrides {
                envelope_declaration: Some(self.envelope.clone()),
                pairing_declaration: Some(self.pairing_declaration),
            }),
        ) {
            Ok(success) => success.output,
            Err(error) => Err(CreateVerifierCaseErrorReturn::DeliveryProof(error)),
        }
    }
}

struct CaseAtChainForms<'a, P: IPairingArithmetic, E, C: ICreateVerifierCaseConsumer> {
    pairing: &'a P,
    pairing_declaration: PairingDeclaration,
    hashing: &'a dyn IHashToScalarAdapter<P::Scalar>,
    encoder: &'a E,
    encoder_declaration: &'a EncodingDeclaration,
    source: &'a dyn IRandomSourceAdapter,
    chain: &'a CreateChainParams,
    delivery_proof: &'a CreateDeliveryProofParams,
    envelope: &'a KeyAgreementDeclaration,
    generate: &'a GenerateDeclaration,
    consumer: &'a C,
}

impl<'a, P, E, C> IChainFormsConsumer for CaseAtChainForms<'a, P, E, C>
where
    P: IPairingArithmetic + IPairingReference,
    E: IEncoderAdapter,
    C: ICreateVerifierCaseConsumer,
{
    type Output = CreateVerifierCaseReturn<C::Output>;

    fn consume_chain_forms<F: IChainForms>(
        &self,
        _params: ConsumeChainFormsParams,
        payload: ConsumeChainFormsPayload<F>,
    ) -> Self::Output {
        let admit_chain_composition_fn: AdmitChainCompositionFn = admit_chain_composition;
        let deps = build_create_chain_deps(
            admit_chain_composition_fn,
            CaseAtChain {
                pairing: self.pairing,
                pairing_declaration: self.pairing_declaration,
                chain_forms_declaration: payload.declaration,
                hashing: self.hashing,
                encoder: self.encoder,
                encoder_declaration: self.encoder_declaration,
                source: self.source,
                delivery_proof: self.delivery_proof,
                envelope: self.envelope,
                generate: self.generate,
                consumer: self.consumer,
            },
            CreateChainDepsOverrides {
                lookup_chain_declaration: Some(lookup_chain_declaration),
            },
        );
        match create_chain::<F, _>(
            &deps,
            self.chain.clone(),
            CreateChainPayload {
                forms: &payload.declaration,
            },
        ) {
            Ok(success) => success.output,
            Err(error) => Err(CreateVerifierCaseErrorReturn::Chain(error)),
        }
    }
}

struct CaseAtEncoding<'a, P: IPairingArithmetic, C: ICreateVerifierCaseConsumer> {
    pairing: &'a P,
    pairing_declaration: PairingDeclaration,
    hashing: &'a dyn IHashToScalarAdapter<P::Scalar>,
    source: &'a dyn IRandomSourceAdapter,
    chain_forms: &'a CreateVerifierChainFormsCaseParams,
    chain: &'a CreateChainParams,
    delivery_proof: &'a CreateDeliveryProofParams,
    envelope: &'a KeyAgreementDeclaration,
    generate: &'a GenerateDeclaration,
    consumer: &'a C,
}

impl<'a, P, C> IEncodingConsumer for CaseAtEncoding<'a, P, C>
where
    P: IPairingArithmetic + IPairingReference,
    C: ICreateVerifierCaseConsumer,
{
    type Output = CreateVerifierCaseReturn<C::Output>;

    fn consume_encoding<E: IEncoderAdapter + IDecoderAdapter>(
        &self,
        _params: ConsumeEncodingParams,
        payload: ConsumeEncodingPayload<E>,
    ) -> Self::Output {
        let deps = build_create_chain_forms_deps(
            CaseAtChainForms {
                pairing: self.pairing,
                pairing_declaration: self.pairing_declaration,
                hashing: self.hashing,
                encoder: &payload.adapter,
                encoder_declaration: &payload.declaration,
                source: self.source,
                chain: self.chain,
                delivery_proof: self.delivery_proof,
                envelope: self.envelope,
                generate: self.generate,
                consumer: self.consumer,
            },
            &payload.adapter,
            CreateChainFormsDepsOverrides {
                lookup_chain_forms_declaration: Some(lookup_chain_forms_declaration),
                admit_chain_forms_composition: Some(admit_chain_forms_composition),
                admit_chain_forms_composition_deps: Some(ADMIT_CHAIN_FORMS_COMPOSITION_DEPS),
            },
        );
        match create_chain_forms(
            &deps,
            build_create_chain_forms_params(CreateChainFormsParamsOverrides {
                concrete: Some(self.chain_forms.concrete),
                identifier: Some(self.chain_forms.identifier),
                encoder: Some(payload.declaration.concrete),
            }),
            build_create_chain_forms_payload(Default::default()),
        ) {
            Ok(success) => success.output,
            Err(error) => Err(CreateVerifierCaseErrorReturn::ChainForms(error)),
        }
    }
}

struct CaseAtRandomSource<'a, P: IPairingArithmetic, C: ICreateVerifierCaseConsumer> {
    pairing: &'a P,
    pairing_declaration: PairingDeclaration,
    hashing: &'a dyn IHashToScalarAdapter<P::Scalar>,
    encoding: &'a CreateEncodingParams,
    chain_forms: &'a CreateVerifierChainFormsCaseParams,
    chain: &'a CreateChainParams,
    delivery_proof: &'a CreateDeliveryProofParams,
    envelope: &'a KeyAgreementDeclaration,
    generate: &'a GenerateDeclaration,
    consumer: &'a C,
}

impl<P, C> IRandomSourceConsumer for CaseAtRandomSource<'_, P, C>
where
    P: IPairingArithmetic + IPairingReference,
    C: ICreateVerifierCaseConsumer,
{
    type Output = CreateVerifierCaseReturn<C::Output>;

    fn consume_random_source<K: IRandomSourceAdapter>(
        &self,
        _params: ConsumeRandomSourceParams,
        payload: ConsumeRandomSourcePayload<K>,
    ) -> Self::Output {
        let deps = build_create_encoding_deps(
            CaseAtEncoding {
                pairing: self.pairing,
                pairing_declaration: self.pairing_declaration,
                hashing: self.hashing,
                source: &payload.source,
                chain_forms: self.chain_forms,
                chain: self.chain,
                delivery_proof: self.delivery_proof,
                envelope: self.envelope,
                generate: self.generate,
                consumer: self.consumer,
            },
            encoding::CreateEncodingDepsOverrides {
                lookup: Some(lookup_encoding_declaration),
            },
        );
        match create_encoding(
            &deps,
            CreateEncodingParams {
                selection: self.encoding.selection,
            },
            build_create_encoding_payload(Default::default()),
        ) {
            Ok(success) => success.output,
            Err(error) => Err(CreateVerifierCaseErrorReturn::Encoding(error)),
        }
    }
}

struct CaseAtHashToScalar<'a, P: IPairingArithmetic, C: ICreateVerifierCaseConsumer> {
    pairing: &'a P,
    pairing_declaration: PairingDeclaration,
    random_source: &'a CreateRandomSourceParams,
    encoding: &'a CreateEncodingParams,
    chain_forms: &'a CreateVerifierChainFormsCaseParams,
    chain: &'a CreateChainParams,
    delivery_proof: &'a CreateDeliveryProofParams,
    envelope: &'a KeyAgreementDeclaration,
    generate: &'a GenerateDeclaration,
    consumer: &'a C,
}

impl<P, C> IHashToScalarConsumer<P::Scalar> for CaseAtHashToScalar<'_, P, C>
where
    P: IPairingArithmetic + IPairingReference,
    C: ICreateVerifierCaseConsumer,
{
    type Output = CreateVerifierCaseReturn<C::Output>;

    fn consume_hash_to_scalar<K: IHashToScalarAdapter<P::Scalar>>(
        &self,
        _params: ConsumeHashToScalarParams,
        payload: ConsumeHashToScalarPayload<P::Scalar, K>,
    ) -> Self::Output {
        let deps = build_create_random_source_deps(
            CaseAtRandomSource {
                pairing: self.pairing,
                pairing_declaration: self.pairing_declaration,
                hashing: &payload.adapter,
                encoding: self.encoding,
                chain_forms: self.chain_forms,
                chain: self.chain,
                delivery_proof: self.delivery_proof,
                envelope: self.envelope,
                generate: self.generate,
                consumer: self.consumer,
            },
            Default::default(),
        );
        match create_random_source(
            &deps,
            CreateRandomSourceParams {
                kind: self.random_source.kind,
            },
            CreateRandomSourcePayload,
        ) {
            Ok(success) => success.output,
            Err(error) => Err(CreateVerifierCaseErrorReturn::RandomSource(error)),
        }
    }
}

struct CaseAtPairing<'a, C: ICreateVerifierCaseConsumer> {
    hash_to_scalar: &'a CreateHashToScalarParams,
    random_source: &'a CreateRandomSourceParams,
    encoding: &'a CreateEncodingParams,
    chain_forms: &'a CreateVerifierChainFormsCaseParams,
    chain: &'a CreateChainParams,
    delivery_proof: &'a CreateDeliveryProofParams,
    envelope: &'a KeyAgreementDeclaration,
    generate: &'a GenerateDeclaration,
    consumer: &'a C,
}

impl<C: ICreateVerifierCaseConsumer> IPairingConsumer for CaseAtPairing<'_, C> {
    type Output = CreateVerifierCaseReturn<C::Output>;

    fn consume_pairing<P: IPairingArithmetic + IPairingReference>(
        &self,
        _params: ConsumePairingParams,
        payload: ConsumePairingPayload<P>,
    ) -> Self::Output {
        let deps = build_create_hash_to_scalar_deps(
            CaseAtHashToScalar {
                pairing: &payload.adapter,
                pairing_declaration: payload.declaration,
                random_source: self.random_source,
                encoding: self.encoding,
                chain_forms: self.chain_forms,
                chain: self.chain,
                delivery_proof: self.delivery_proof,
                envelope: self.envelope,
                generate: self.generate,
                consumer: self.consumer,
            },
            hash_to_scalar::CreateHashToScalarDepsOverrides {
                lookup: Some(lookup_hash_to_scalar_declaration),
            },
        );
        match create_hash_to_scalar(
            &deps,
            *self.hash_to_scalar,
            build_create_hash_to_scalar_payload(Default::default()),
        ) {
            Ok(success) => success.output,
            Err(error) => Err(CreateVerifierCaseErrorReturn::HashToScalar(error)),
        }
    }
}

pub fn run_create_verifier_case<C: ICreateVerifierCaseConsumer>(
    deps: &CreateVerifierCaseDeps<C>,
    params: CreateVerifierCaseParams,
    payload: CreateVerifierCasePayload<'_>,
) -> CreateVerifierCaseReturn<C::Output> {
    let _: RunCreateVerifierCaseFn<C> = run_create_verifier_case;
    let pairing_deps = build_create_pairing_deps(
        CaseAtPairing {
            hash_to_scalar: &params.hash_to_scalar,
            random_source: &params.random_source,
            encoding: &params.encoding,
            chain_forms: &params.chain_forms,
            chain: &params.chain,
            delivery_proof: &params.delivery_proof,
            envelope: payload.envelope,
            generate: payload.generate,
            consumer: &deps.consumer,
        },
        lookup_pairing_declaration,
        admit_pairing_composition,
        ADMIT_PAIRING_COMPOSITION_DEPS,
        Default::default(),
    );
    match create_pairing(
        &pairing_deps,
        params.pairing,
        build_create_pairing_payload(Default::default()),
    ) {
        Ok(success) => success.output,
        Err(error) => Err(CreateVerifierCaseErrorReturn::Pairing(error)),
    }
}
