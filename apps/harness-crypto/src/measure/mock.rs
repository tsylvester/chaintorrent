#![allow(dead_code, clippy::too_many_arguments)]

use chain::{
    AdmitChainCompositionFn, ChainDeclaration, ConsumeChainParams, ConsumeChainPayload,
    CreateChainDepsOverrides, CreateChainParams, CreateChainPayload, IChainAdapter, IChainConsumer,
    admit_chain_composition, build_create_chain_deps, build_create_chain_params, create_chain,
    lookup_chain_declaration,
};
use chain_forms::{
    ADMIT_CHAIN_FORMS_COMPOSITION_DEPS, ChainFormsConcrete, ChainFormsDeclaration,
    ChainFormsIdentifier, ConsumeChainFormsParams, ConsumeChainFormsPayload,
    CreateChainFormsDepsOverrides, CreateChainFormsParamsOverrides, IChainForms,
    IChainFormsConsumer, admit_chain_forms_composition, build_create_chain_forms_deps,
    build_create_chain_forms_params, build_create_chain_forms_payload, create_chain_forms,
    lookup_chain_forms_declaration,
};
use core::num::NonZeroU32;
use core::time::Duration;
use encoding::{
    ConsumeEncodingParams, ConsumeEncodingPayload, CreateEncodingDepsOverrides,
    CreateEncodingParams, EncodingDeclaration, IDecoderAdapter, IEncoderAdapter, IEncodingConsumer,
    build_create_encoding_deps, build_create_encoding_params, build_create_encoding_payload,
    create_encoding, lookup_encoding_declaration,
};
use envelope::{
    ConsumeKeyAgreementParams, ConsumeKeyAgreementPayload, CreateKeyAgreementParams,
    IKeyAgreementAdapter, IKeyAgreementConsumer, LookupEnvelopeDeclarationDeps,
    LookupEnvelopeDeclarationParams, LookupEnvelopeDeclarationPayload,
    build_create_key_agreement_deps, build_create_key_agreement_params,
    build_create_key_agreement_payload, create_key_agreement, lookup_envelope_declaration,
};
use hash_to_scalar::{
    ConsumeHashToScalarParams, ConsumeHashToScalarPayload, CreateHashToScalarDepsOverrides,
    CreateHashToScalarParams, IHashToScalarAdapter, IHashToScalarConsumer,
    build_create_hash_to_scalar_deps, build_create_hash_to_scalar_params,
    build_create_hash_to_scalar_payload, create_hash_to_scalar, lookup_hash_to_scalar_declaration,
};
use hashing::Root;
use kem::{
    ConsumeKemParams, ConsumeKemPayload, CreateKemDepsOverrides, CreateKemParams,
    ICredentialKemAdapter, IKemConsumer, IdentityScope, KemIdentity, SetupScope,
    admit_kem_composition, build_create_kem_deps, build_create_kem_params,
    build_create_kem_payload, create_kem, lookup_kem_declaration,
};
use pairing::{
    ADMIT_PAIRING_COMPOSITION_DEPS, ConsumePairingParams, ConsumePairingPayload,
    CreatePairingParams, IPairingAdapter, IPairingArithmetic, IPairingConsumer, IPairingReference,
    PairingDeclaration, admit_pairing_composition, build_create_pairing_deps,
    build_create_pairing_params, build_create_pairing_payload, create_pairing,
    lookup_pairing_declaration,
};
use proof::{
    ADMIT_PROOF_COMPOSITION_DEPS, ConsumeDeliveryProofParams, ConsumeDeliveryProofPayload,
    CreateDeliveryProofDepsOverrides, CreateDeliveryProofParams,
    CreateDeliveryProofPayloadOverrides, DeliveryContext, IDeliveryProofAdapter,
    IDeliveryProofConsumer, MintPurpose, TransferPurpose, admit_proof_composition,
    build_create_delivery_proof_deps, build_create_delivery_proof_params,
    build_create_delivery_proof_payload, create_delivery_proof, lookup_proof_declaration,
};
use random::{
    ConsumeRandomSourceParams, ConsumeRandomSourcePayload, CreateRandomSourceParams,
    FillBytesErrorReturn, IRandomSourceAdapter, IRandomSourceConsumer,
    build_create_random_source_deps, build_create_random_source_params,
    build_create_random_source_payload, create_random_source,
};

use super::interface::{
    ConsumeMeasureCaseParams, ConsumeMeasureCasePayload, DeliveryCosts, DeliveryMeasurement,
    DeliveryOperationTimings, DeliverySizes, IMeasureAdapter, IMeasureCaseConsumer,
    MeasureAdapterPayload, MeasureCaseDeps, MeasureCaseErrorReturn, MeasureCaseParams,
    MeasureCasePayload, MeasureCaseReturn, MeasureCaseSuccessReturn, MeasureChainFormsCaseParams,
    MeasureDeps, MeasureErrorReturn, MeasureFn, MeasureParams, MeasurePayload, MeasureReturn,
    MeasureSuccessReturn, MockIMeasureAdapterFailureMode, RunMeasureCaseFn,
};
use crate::delivery::provides::{
    AdmittedKemIdentity, IMintAdapter, ITransferAdapter, build_admitted_kem_identity,
};
use crate::generate::provides::GenerateDeclaration;
use crate::verifier::provides::{
    ConsumeVerifierParams, ConsumeVerifierPayload, CreateVerifierParams, IVerifierAdapter,
    IVerifierConsumer, VerifyCost, build_create_verifier_deps, build_create_verifier_params,
    build_create_verifier_payload, build_verify_cost, create_verifier,
};

#[derive(Default)]
pub struct DeliveryOperationTimingsOverrides {
    pub prove_mint: Option<Duration>,
    pub prove_transfer: Option<Duration>,
    pub verify_mint: Option<Duration>,
    pub verify_transfer: Option<Duration>,
    pub decapsulate: Option<Duration>,
}

pub fn build_delivery_operation_timings(
    overrides: DeliveryOperationTimingsOverrides,
) -> DeliveryOperationTimings {
    DeliveryOperationTimings {
        prove_mint: overrides.prove_mint.unwrap_or(Duration::ZERO),
        prove_transfer: overrides.prove_transfer.unwrap_or(Duration::ZERO),
        verify_mint: overrides.verify_mint.unwrap_or(Duration::ZERO),
        verify_transfer: overrides.verify_transfer.unwrap_or(Duration::ZERO),
        decapsulate: overrides.decapsulate.unwrap_or(Duration::ZERO),
    }
}

#[derive(Default)]
pub struct DeliverySizesOverrides {
    pub capsule: Option<usize>,
    pub envelope: Option<usize>,
    pub mint_proof: Option<usize>,
    pub transfer_proof: Option<usize>,
}

pub fn build_delivery_sizes(overrides: DeliverySizesOverrides) -> DeliverySizes {
    DeliverySizes {
        capsule: overrides.capsule.unwrap_or(0),
        envelope: overrides.envelope.unwrap_or(0),
        mint_proof: overrides.mint_proof.unwrap_or(0),
        transfer_proof: overrides.transfer_proof.unwrap_or(0),
    }
}

#[derive(Default)]
pub struct DeliveryCostsOverrides {
    pub mint: Option<VerifyCost>,
    pub transfer: Option<VerifyCost>,
}

pub fn build_delivery_costs(overrides: DeliveryCostsOverrides) -> DeliveryCosts {
    DeliveryCosts {
        mint: overrides
            .mint
            .unwrap_or_else(|| build_verify_cost(Default::default())),
        transfer: overrides
            .transfer
            .unwrap_or_else(|| build_verify_cost(Default::default())),
    }
}

#[derive(Default)]
pub struct DeliveryMeasurementOverrides {
    pub iterations: Option<NonZeroU32>,
    pub timings: Option<DeliveryOperationTimings>,
    pub sizes: Option<DeliverySizes>,
    pub costs: Option<DeliveryCosts>,
}

pub fn build_delivery_measurement(overrides: DeliveryMeasurementOverrides) -> DeliveryMeasurement {
    DeliveryMeasurement {
        iterations: overrides.iterations.unwrap_or(NonZeroU32::MIN),
        timings: overrides
            .timings
            .unwrap_or_else(|| build_delivery_operation_timings(Default::default())),
        sizes: overrides
            .sizes
            .unwrap_or_else(|| build_delivery_sizes(Default::default())),
        costs: overrides
            .costs
            .unwrap_or_else(|| build_delivery_costs(Default::default())),
    }
}

#[derive(Default)]
pub struct MeasureParamsOverrides {
    pub iterations: Option<NonZeroU32>,
}

pub fn build_measure_params(overrides: MeasureParamsOverrides) -> MeasureParams {
    MeasureParams {
        iterations: overrides.iterations.unwrap_or(NonZeroU32::MIN),
    }
}

#[derive(Default)]
pub struct MeasurePayloadOverrides<'a> {
    pub identity: Option<AdmittedKemIdentity<'a>>,
}

pub fn build_measure_payload<'a, F: IChainForms>(
    mint: &'a DeliveryContext<F, MintPurpose>,
    transfer: &'a DeliveryContext<F, TransferPurpose>,
    overrides: MeasurePayloadOverrides<'a>,
) -> MeasurePayload<'a, F> {
    MeasurePayload {
        mint,
        transfer,
        identity: overrides
            .identity
            .unwrap_or_else(|| build_admitted_kem_identity(Default::default())),
    }
}

#[derive(Default)]
pub struct MeasureDepsOverrides;

pub fn build_measure_deps<
    'a,
    P: IPairingAdapter,
    K: ICredentialKemAdapter<Pairing = P>,
    A: IKeyAgreementAdapter<Pairing = P>,
    D: IDeliveryProofAdapter<Pairing = P>,
    V: IVerifierAdapter<DeliveryProof = D>,
    R: IRandomSourceAdapter,
    M: IMintAdapter,
    T: ITransferAdapter,
>(
    pairing: &'a P,
    kem: &'a K,
    key_agreement: &'a A,
    delivery_proof: &'a D,
    verifier: &'a V,
    random: &'a R,
    mint: &'a M,
    transfer: &'a T,
    _overrides: MeasureDepsOverrides,
) -> MeasureDeps<'a, P, K, A, D, V, R, M, T> {
    MeasureDeps {
        pairing,
        kem,
        key_agreement,
        delivery_proof,
        verifier,
        random,
        mint,
        transfer,
    }
}

#[derive(Default)]
pub struct MeasureSuccessReturnOverrides {
    pub measurement: Option<DeliveryMeasurement>,
}

pub fn build_measure_success_return(
    overrides: MeasureSuccessReturnOverrides,
) -> MeasureSuccessReturn {
    MeasureSuccessReturn {
        measurement: overrides
            .measurement
            .unwrap_or_else(|| build_delivery_measurement(Default::default())),
    }
}

pub fn mock_measure<
    'a,
    P: IPairingAdapter,
    K: ICredentialKemAdapter<Pairing = P>,
    A: IKeyAgreementAdapter<Pairing = P>,
    D: IDeliveryProofAdapter<Pairing = P>,
    V: IVerifierAdapter<DeliveryProof = D>,
    R: IRandomSourceAdapter,
    M: IMintAdapter,
    T: ITransferAdapter,
>(
    _deps: &MeasureDeps<'a, P, K, A, D, V, R, M, T>,
    params: MeasureParams,
    _payload: MeasurePayload<'_, D::Forms>,
) -> MeasureReturn {
    let _: MeasureFn<'a, P, K, A, D, V, R, M, T> = mock_measure;
    Ok(build_measure_success_return(
        MeasureSuccessReturnOverrides {
            measurement: Some(build_delivery_measurement(DeliveryMeasurementOverrides {
                iterations: Some(params.iterations),
                ..Default::default()
            })),
        },
    ))
}

#[derive(Default)]
pub struct MeasureAdapterPayloadOverrides<'a> {
    pub identity: Option<AdmittedKemIdentity<'a>>,
}

pub fn build_measure_adapter_payload<
    'a,
    P: IPairingAdapter,
    K: ICredentialKemAdapter<Pairing = P>,
    A: IKeyAgreementAdapter<Pairing = P>,
    D: IDeliveryProofAdapter<Pairing = P>,
    V: IVerifierAdapter<DeliveryProof = D>,
    R: IRandomSourceAdapter,
    M: IMintAdapter,
    T: ITransferAdapter,
>(
    pairing: &'a P,
    kem: &'a K,
    key_agreement: &'a A,
    delivery_proof: &'a D,
    verifier: &'a V,
    random: &'a R,
    mint_adapter: &'a M,
    transfer_adapter: &'a T,
    mint: &'a DeliveryContext<D::Forms, MintPurpose>,
    transfer: &'a DeliveryContext<D::Forms, TransferPurpose>,
    overrides: MeasureAdapterPayloadOverrides<'a>,
) -> MeasureAdapterPayload<'a, P, K, A, D, V, R, M, T> {
    MeasureAdapterPayload {
        pairing,
        kem,
        key_agreement,
        delivery_proof,
        verifier,
        random,
        mint_adapter,
        transfer_adapter,
        mint,
        transfer,
        identity: overrides
            .identity
            .unwrap_or_else(|| build_admitted_kem_identity(Default::default())),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MockIMeasureAdapter {
    failure_mode: MockIMeasureAdapterFailureMode,
}

#[derive(Default)]
pub struct MockIMeasureAdapterOverrides {
    pub failure_mode: Option<MockIMeasureAdapterFailureMode>,
}

pub fn build_mock_i_measure_adapter(
    overrides: MockIMeasureAdapterOverrides,
) -> MockIMeasureAdapter {
    MockIMeasureAdapter {
        failure_mode: overrides
            .failure_mode
            .unwrap_or(MockIMeasureAdapterFailureMode::NoFailure),
    }
}

impl IMeasureAdapter for MockIMeasureAdapter {
    fn measure_delivery<P, K, A, D, V, R, M, T>(
        &self,
        params: MeasureParams,
        payload: MeasureAdapterPayload<'_, P, K, A, D, V, R, M, T>,
    ) -> MeasureReturn
    where
        P: IPairingAdapter,
        K: ICredentialKemAdapter<Pairing = P>,
        A: IKeyAgreementAdapter<Pairing = P>,
        D: IDeliveryProofAdapter<Pairing = P>,
        V: IVerifierAdapter<DeliveryProof = D>,
        R: IRandomSourceAdapter,
        M: IMintAdapter,
        T: ITransferAdapter,
    {
        match self.failure_mode {
            MockIMeasureAdapterFailureMode::RandomSourceRefused => {
                Err(MeasureErrorReturn::RandomSource(
                    FillBytesErrorReturn::MockIRandomSourceAdapter,
                ))
            }
            MockIMeasureAdapterFailureMode::VerifierRpcRefused => {
                Err(MeasureErrorReturn::Verifier {
                    relation: proof::DeliveryRelation::Mint,
                    error: crate::verifier::provides::VerifyOnChainErrorReturn::Mock(
                        crate::verifier::provides::MockIVerifierAdapterVerifyOnChainErrorReturn::RpcRefused,
                    ),
                })
            }
            MockIMeasureAdapterFailureMode::NoFailure => mock_measure(
                &MeasureDeps {
                    pairing: payload.pairing,
                    kem: payload.kem,
                    key_agreement: payload.key_agreement,
                    delivery_proof: payload.delivery_proof,
                    verifier: payload.verifier,
                    random: payload.random,
                    mint: payload.mint_adapter,
                    transfer: payload.transfer_adapter,
                },
                params,
                MeasurePayload {
                    mint: payload.mint,
                    transfer: payload.transfer,
                    identity: payload.identity,
                },
            ),
        }
    }
}

#[derive(Default)]
pub struct MeasureChainFormsCaseParamsOverrides {
    pub concrete: Option<ChainFormsConcrete>,
    pub identifier: Option<ChainFormsIdentifier>,
}

pub fn build_measure_chain_forms_case_params(
    overrides: MeasureChainFormsCaseParamsOverrides,
) -> MeasureChainFormsCaseParams {
    MeasureChainFormsCaseParams {
        concrete: overrides.concrete.unwrap_or(ChainFormsConcrete::Mock),
        identifier: overrides.identifier.unwrap_or(ChainFormsIdentifier::EvmV1),
    }
}

#[derive(Default)]
pub struct MeasureCaseParamsOverrides {
    pub pairing: Option<CreatePairingParams>,
    pub hash_to_scalar: Option<CreateHashToScalarParams>,
    pub encoding: Option<CreateEncodingParams>,
    pub chain_forms: Option<MeasureChainFormsCaseParams>,
    pub chain: Option<CreateChainParams>,
    pub kem: Option<CreateKemParams>,
    pub key_agreement: Option<CreateKeyAgreementParams>,
    pub delivery_proof: Option<CreateDeliveryProofParams>,
    pub verifier: Option<CreateVerifierParams>,
    pub random_source: Option<CreateRandomSourceParams>,
}

pub fn build_measure_case_params(overrides: MeasureCaseParamsOverrides) -> MeasureCaseParams {
    MeasureCaseParams {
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
            .unwrap_or_else(|| build_measure_chain_forms_case_params(Default::default())),
        chain: overrides
            .chain
            .unwrap_or_else(|| build_create_chain_params(Default::default())),
        kem: overrides
            .kem
            .unwrap_or_else(|| build_create_kem_params(Default::default())),
        key_agreement: overrides
            .key_agreement
            .unwrap_or_else(|| build_create_key_agreement_params(Default::default())),
        delivery_proof: overrides
            .delivery_proof
            .unwrap_or_else(|| build_create_delivery_proof_params(Default::default())),
        verifier: overrides
            .verifier
            .unwrap_or_else(|| build_create_verifier_params(Default::default())),
        random_source: overrides
            .random_source
            .unwrap_or_else(|| build_create_random_source_params(Default::default())),
    }
}

#[derive(Default)]
pub struct MeasureCaseDepsOverrides;

pub fn build_measure_case_deps<C: IMeasureCaseConsumer>(
    consumer: C,
    _overrides: MeasureCaseDepsOverrides,
) -> MeasureCaseDeps<C> {
    MeasureCaseDeps { consumer }
}

#[derive(Default)]
pub struct MeasureCasePayloadOverrides;

pub fn build_measure_case_payload<'a>(
    canonical: &'a [u8],
    root: &'a Root,
    generate: &'a GenerateDeclaration,
    _overrides: MeasureCasePayloadOverrides,
) -> MeasureCasePayload<'a> {
    MeasureCasePayload {
        canonical,
        root,
        generate,
    }
}

#[derive(Default)]
pub struct MeasureCaseSuccessReturnOverrides;

pub fn build_measure_case_success_return<O>(
    output: O,
    _overrides: MeasureCaseSuccessReturnOverrides,
) -> MeasureCaseSuccessReturn<O> {
    MeasureCaseSuccessReturn { output }
}

#[derive(Default)]
pub struct ConsumeMeasureCaseParamsOverrides;

pub fn build_consume_measure_case_params(
    _overrides: ConsumeMeasureCaseParamsOverrides,
) -> ConsumeMeasureCaseParams {
    ConsumeMeasureCaseParams
}

#[derive(Default)]
pub struct ConsumeMeasureCasePayloadOverrides;

pub fn build_consume_measure_case_payload<'a, P, H, E, C, K, A, D, V, R, I>(
    pairing: &'a P,
    hash_to_scalar: &'a H,
    encoder: &'a E,
    chain: &'a C,
    kem: &'a K,
    key_agreement: &'a A,
    delivery_proof: &'a D,
    verifier: &'a V,
    random: &'a R,
    independent: &'a I,
    identity: AdmittedKemIdentity<'a>,
    pairing_declaration: PairingDeclaration,
    _overrides: ConsumeMeasureCasePayloadOverrides,
) -> ConsumeMeasureCasePayload<'a, P, H, E, C, K, A, D, V, R, I>
where
    P: IPairingArithmetic + IPairingReference,
    H: IHashToScalarAdapter<P::Scalar>,
    E: IEncoderAdapter + IDecoderAdapter,
    C: IChainAdapter,
    K: ICredentialKemAdapter<Pairing = P>,
    A: IKeyAgreementAdapter<Pairing = P>,
    D: IDeliveryProofAdapter<Pairing = P, Forms = C::Forms>,
    V: IVerifierAdapter<DeliveryProof = D>,
    R: IRandomSourceAdapter,
    I: IRandomSourceAdapter,
{
    ConsumeMeasureCasePayload {
        pairing,
        hash_to_scalar,
        encoder,
        chain,
        kem,
        key_agreement,
        delivery_proof,
        verifier,
        random,
        independent,
        identity,
        pairing_declaration,
    }
}

struct CaseAtVerifier<'a, P, H, E, Ch, K, A, D, R, I, C> {
    pairing: &'a P,
    hash_to_scalar: &'a H,
    encoder: &'a E,
    chain: &'a Ch,
    kem: &'a K,
    key_agreement: &'a A,
    delivery_proof: &'a D,
    random: &'a R,
    independent: &'a I,
    identity: AdmittedKemIdentity<'a>,
    pairing_declaration: PairingDeclaration,
    consumer: &'a C,
}

impl<'a, P, H, E, Ch, K, A, D, R, I, C> IVerifierConsumer<D>
    for CaseAtVerifier<'a, P, H, E, Ch, K, A, D, R, I, C>
where
    P: IPairingArithmetic + IPairingReference,
    H: IHashToScalarAdapter<P::Scalar>,
    E: IEncoderAdapter + IDecoderAdapter,
    Ch: IChainAdapter,
    K: ICredentialKemAdapter<Pairing = P>,
    A: IKeyAgreementAdapter<Pairing = P>,
    D: IDeliveryProofAdapter<Pairing = P, Forms = Ch::Forms>,
    R: IRandomSourceAdapter,
    I: IRandomSourceAdapter,
    C: IMeasureCaseConsumer,
{
    type Output = MeasureCaseReturn<C::Output>;

    fn consume_verifier<V: IVerifierAdapter<DeliveryProof = D>>(
        &self,
        _params: ConsumeVerifierParams,
        payload: ConsumeVerifierPayload<V>,
    ) -> Self::Output {
        Ok(MeasureCaseSuccessReturn {
            output: self.consumer.consume_measure_case(
                build_consume_measure_case_params(Default::default()),
                build_consume_measure_case_payload(
                    self.pairing,
                    self.hash_to_scalar,
                    self.encoder,
                    self.chain,
                    self.kem,
                    self.key_agreement,
                    self.delivery_proof,
                    &payload.adapter,
                    self.random,
                    self.independent,
                    self.identity,
                    self.pairing_declaration,
                    Default::default(),
                ),
            ),
        })
    }
}

struct CaseAtDeliveryProof<'a, P, H, E, Ch, K, A, R, I, C> {
    pairing: &'a P,
    hash_to_scalar: &'a H,
    encoder: &'a E,
    chain: &'a Ch,
    kem: &'a K,
    key_agreement: &'a A,
    random: &'a R,
    independent: &'a I,
    verifier: &'a CreateVerifierParams,
    identity: AdmittedKemIdentity<'a>,
    pairing_declaration: PairingDeclaration,
    chain_forms_declaration: ChainFormsDeclaration,
    chain_declaration: ChainDeclaration,
    encoding_declaration: &'a EncodingDeclaration,
    generate: &'a GenerateDeclaration,
    consumer: &'a C,
}

impl<'a, P, H, E, Ch, K, A, R, I, C> IDeliveryProofConsumer<P, Ch::Forms>
    for CaseAtDeliveryProof<'a, P, H, E, Ch, K, A, R, I, C>
where
    P: IPairingArithmetic + IPairingReference,
    H: IHashToScalarAdapter<P::Scalar>,
    E: IEncoderAdapter + IDecoderAdapter,
    Ch: IChainAdapter,
    K: ICredentialKemAdapter<Pairing = P>,
    A: IKeyAgreementAdapter<Pairing = P>,
    R: IRandomSourceAdapter,
    I: IRandomSourceAdapter,
    C: IMeasureCaseConsumer,
{
    type Output = MeasureCaseReturn<C::Output>;

    fn consume_delivery_proof<D: IDeliveryProofAdapter<Pairing = P, Forms = Ch::Forms>>(
        &self,
        _params: ConsumeDeliveryProofParams,
        payload: ConsumeDeliveryProofPayload<D>,
    ) -> Self::Output {
        let deps = build_create_verifier_deps(
            self.pairing,
            self.chain,
            &payload.adapter,
            &self.chain_forms_declaration,
            &self.chain_declaration,
            &self.pairing_declaration,
            self.encoding_declaration,
            self.generate,
            CaseAtVerifier {
                pairing: self.pairing,
                hash_to_scalar: self.hash_to_scalar,
                encoder: self.encoder,
                chain: self.chain,
                kem: self.kem,
                key_agreement: self.key_agreement,
                delivery_proof: &payload.adapter,
                random: self.random,
                independent: self.independent,
                identity: self.identity,
                pairing_declaration: self.pairing_declaration,
                consumer: self.consumer,
            },
            Default::default(),
        );
        match create_verifier(
            &deps,
            self.verifier.clone(),
            build_create_verifier_payload(Default::default()),
        ) {
            Ok(success) => success.output,
            Err(error) => Err(MeasureCaseErrorReturn::Verifier(error)),
        }
    }
}

struct CaseAtKeyAgreement<'a, P, H, E, Ch, K, R, I, C> {
    pairing: &'a P,
    hash_to_scalar: &'a H,
    encoder: &'a E,
    chain: &'a Ch,
    kem: &'a K,
    random: &'a R,
    independent: &'a I,
    key_agreement: &'a CreateKeyAgreementParams,
    delivery_proof: &'a CreateDeliveryProofParams,
    verifier: &'a CreateVerifierParams,
    identity: AdmittedKemIdentity<'a>,
    pairing_declaration: PairingDeclaration,
    chain_forms_declaration: ChainFormsDeclaration,
    chain_declaration: ChainDeclaration,
    encoding_declaration: &'a EncodingDeclaration,
    generate: &'a GenerateDeclaration,
    consumer: &'a C,
}

impl<'a, P, H, E, Ch, K, R, I, C> IKeyAgreementConsumer<P>
    for CaseAtKeyAgreement<'a, P, H, E, Ch, K, R, I, C>
where
    P: IPairingArithmetic + IPairingReference,
    H: IHashToScalarAdapter<P::Scalar>,
    E: IEncoderAdapter + IDecoderAdapter,
    Ch: IChainAdapter,
    K: ICredentialKemAdapter<Pairing = P>,
    R: IRandomSourceAdapter,
    I: IRandomSourceAdapter,
    C: IMeasureCaseConsumer,
{
    type Output = MeasureCaseReturn<C::Output>;

    fn consume_key_agreement<A: IKeyAgreementAdapter<Pairing = P>>(
        &self,
        _params: ConsumeKeyAgreementParams,
        payload: ConsumeKeyAgreementPayload<A>,
    ) -> Self::Output {
        let lookup = lookup_envelope_declaration(
            &LookupEnvelopeDeclarationDeps,
            LookupEnvelopeDeclarationParams {
                concrete: self.key_agreement.concrete,
            },
            LookupEnvelopeDeclarationPayload,
        );
        let Ok(envelope) = lookup;
        let deps = build_create_delivery_proof_deps(
            self.pairing,
            self.hash_to_scalar,
            self.encoder,
            self.independent,
            CaseAtDeliveryProof {
                pairing: self.pairing,
                hash_to_scalar: self.hash_to_scalar,
                encoder: self.encoder,
                chain: self.chain,
                kem: self.kem,
                key_agreement: &payload.adapter,
                random: self.random,
                independent: self.independent,
                verifier: self.verifier,
                identity: self.identity,
                pairing_declaration: self.pairing_declaration,
                chain_forms_declaration: self.chain_forms_declaration,
                chain_declaration: self.chain_declaration,
                encoding_declaration: self.encoding_declaration,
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
                envelope_declaration: Some(envelope.declaration),
                pairing_declaration: Some(self.pairing_declaration),
            }),
        ) {
            Ok(success) => success.output,
            Err(error) => Err(MeasureCaseErrorReturn::DeliveryProof(error)),
        }
    }
}

struct CaseAtKem<'a, P, H, E, Ch, R, I, C> {
    pairing: &'a P,
    hash_to_scalar: &'a H,
    encoder: &'a E,
    chain: &'a Ch,
    random: &'a R,
    independent: &'a I,
    key_agreement: &'a CreateKeyAgreementParams,
    delivery_proof: &'a CreateDeliveryProofParams,
    verifier: &'a CreateVerifierParams,
    canonical: &'a [u8],
    root: &'a Root,
    pairing_declaration: PairingDeclaration,
    chain_forms_declaration: ChainFormsDeclaration,
    chain_declaration: ChainDeclaration,
    encoding_declaration: &'a EncodingDeclaration,
    generate: &'a GenerateDeclaration,
    consumer: &'a C,
}

impl<'a, P, H, E, Ch, R, I, C> IKemConsumer<P> for CaseAtKem<'a, P, H, E, Ch, R, I, C>
where
    P: IPairingArithmetic + IPairingReference,
    H: IHashToScalarAdapter<P::Scalar>,
    E: IEncoderAdapter + IDecoderAdapter,
    Ch: IChainAdapter,
    R: IRandomSourceAdapter,
    I: IRandomSourceAdapter,
    C: IMeasureCaseConsumer,
{
    type Output = MeasureCaseReturn<C::Output>;

    fn consume_kem<K: ICredentialKemAdapter<Pairing = P>>(
        &self,
        _params: ConsumeKemParams,
        payload: ConsumeKemPayload<K>,
    ) -> Self::Output {
        let identity = match payload.scope() {
            IdentityScope::Entitlement => AdmittedKemIdentity {
                setup_scope: SetupScope::Entitlement,
                identity: KemIdentity::Entitlement {
                    canonical: self.canonical,
                },
            },
            IdentityScope::Asset => AdmittedKemIdentity {
                setup_scope: SetupScope::Asset { root: self.root },
                identity: KemIdentity::Asset { root: self.root },
            },
        };
        let deps = build_create_key_agreement_deps(
            self.pairing,
            self.hash_to_scalar,
            self.encoder,
            self.independent,
            CaseAtKeyAgreement {
                pairing: self.pairing,
                hash_to_scalar: self.hash_to_scalar,
                encoder: self.encoder,
                chain: self.chain,
                kem: &payload.adapter,
                random: self.random,
                independent: self.independent,
                key_agreement: self.key_agreement,
                delivery_proof: self.delivery_proof,
                verifier: self.verifier,
                identity,
                pairing_declaration: self.pairing_declaration,
                chain_forms_declaration: self.chain_forms_declaration,
                chain_declaration: self.chain_declaration,
                encoding_declaration: self.encoding_declaration,
                generate: self.generate,
                consumer: self.consumer,
            },
            Default::default(),
        );
        match create_key_agreement(
            &deps,
            CreateKeyAgreementParams {
                concrete: self.key_agreement.concrete,
            },
            build_create_key_agreement_payload(Default::default()),
        ) {
            Ok(success) => success.output,
            Err(error) => Err(MeasureCaseErrorReturn::KeyAgreement(error)),
        }
    }
}

struct CaseAtChain<'a, P, H, E, R, I, C> {
    pairing: &'a P,
    hash_to_scalar: &'a H,
    encoder: &'a E,
    random: &'a R,
    independent: &'a I,
    kem: &'a CreateKemParams,
    key_agreement: &'a CreateKeyAgreementParams,
    delivery_proof: &'a CreateDeliveryProofParams,
    verifier: &'a CreateVerifierParams,
    canonical: &'a [u8],
    root: &'a Root,
    pairing_declaration: PairingDeclaration,
    chain_forms_declaration: ChainFormsDeclaration,
    encoding_declaration: &'a EncodingDeclaration,
    generate: &'a GenerateDeclaration,
    consumer: &'a C,
}

impl<'a, P, H, E, R, I, C> IChainConsumer for CaseAtChain<'a, P, H, E, R, I, C>
where
    P: IPairingArithmetic + IPairingReference,
    H: IHashToScalarAdapter<P::Scalar>,
    E: IEncoderAdapter + IDecoderAdapter,
    R: IRandomSourceAdapter,
    I: IRandomSourceAdapter,
    C: IMeasureCaseConsumer,
{
    type Output = MeasureCaseReturn<C::Output>;

    fn consume_chain<Ch: IChainAdapter>(
        &self,
        _params: ConsumeChainParams,
        payload: ConsumeChainPayload<Ch>,
    ) -> Self::Output {
        let deps = build_create_kem_deps(
            self.pairing,
            self.hash_to_scalar,
            CaseAtKem {
                pairing: self.pairing,
                hash_to_scalar: self.hash_to_scalar,
                encoder: self.encoder,
                chain: &payload.adapter,
                random: self.random,
                independent: self.independent,
                key_agreement: self.key_agreement,
                delivery_proof: self.delivery_proof,
                verifier: self.verifier,
                canonical: self.canonical,
                root: self.root,
                pairing_declaration: self.pairing_declaration,
                chain_forms_declaration: self.chain_forms_declaration,
                chain_declaration: payload.declaration,
                encoding_declaration: self.encoding_declaration,
                generate: self.generate,
                consumer: self.consumer,
            },
            CreateKemDepsOverrides {
                admit_kem_composition: Some(admit_kem_composition),
                lookup_kem_declaration: Some(lookup_kem_declaration),
            },
        );
        match create_kem(
            &deps,
            *self.kem,
            build_create_kem_payload(Default::default()),
        ) {
            Ok(success) => success.output,
            Err(error) => Err(MeasureCaseErrorReturn::Kem(error)),
        }
    }
}

struct CaseAtChainForms<'a, P, H, E, R, I, C> {
    pairing: &'a P,
    hash_to_scalar: &'a H,
    encoder: &'a E,
    random: &'a R,
    independent: &'a I,
    chain: &'a CreateChainParams,
    kem: &'a CreateKemParams,
    key_agreement: &'a CreateKeyAgreementParams,
    delivery_proof: &'a CreateDeliveryProofParams,
    verifier: &'a CreateVerifierParams,
    canonical: &'a [u8],
    root: &'a Root,
    pairing_declaration: PairingDeclaration,
    encoding_declaration: &'a EncodingDeclaration,
    generate: &'a GenerateDeclaration,
    consumer: &'a C,
}

impl<'a, P, H, E, R, I, C> IChainFormsConsumer for CaseAtChainForms<'a, P, H, E, R, I, C>
where
    P: IPairingArithmetic + IPairingReference,
    H: IHashToScalarAdapter<P::Scalar>,
    E: IEncoderAdapter + IDecoderAdapter,
    R: IRandomSourceAdapter,
    I: IRandomSourceAdapter,
    C: IMeasureCaseConsumer,
{
    type Output = MeasureCaseReturn<C::Output>;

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
                hash_to_scalar: self.hash_to_scalar,
                encoder: self.encoder,
                random: self.random,
                independent: self.independent,
                kem: self.kem,
                key_agreement: self.key_agreement,
                delivery_proof: self.delivery_proof,
                verifier: self.verifier,
                canonical: self.canonical,
                root: self.root,
                pairing_declaration: self.pairing_declaration,
                chain_forms_declaration: payload.declaration,
                encoding_declaration: self.encoding_declaration,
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
            Err(error) => Err(MeasureCaseErrorReturn::Chain(error)),
        }
    }
}

struct CaseAtEncoding<'a, P, H, R, I, C> {
    pairing: &'a P,
    hash_to_scalar: &'a H,
    random: &'a R,
    independent: &'a I,
    chain_forms: &'a MeasureChainFormsCaseParams,
    chain: &'a CreateChainParams,
    kem: &'a CreateKemParams,
    key_agreement: &'a CreateKeyAgreementParams,
    delivery_proof: &'a CreateDeliveryProofParams,
    verifier: &'a CreateVerifierParams,
    canonical: &'a [u8],
    root: &'a Root,
    pairing_declaration: PairingDeclaration,
    generate: &'a GenerateDeclaration,
    consumer: &'a C,
}

impl<'a, P, H, R, I, C> IEncodingConsumer for CaseAtEncoding<'a, P, H, R, I, C>
where
    P: IPairingArithmetic + IPairingReference,
    H: IHashToScalarAdapter<P::Scalar>,
    R: IRandomSourceAdapter,
    I: IRandomSourceAdapter,
    C: IMeasureCaseConsumer,
{
    type Output = MeasureCaseReturn<C::Output>;

    fn consume_encoding<E: IEncoderAdapter + IDecoderAdapter>(
        &self,
        _params: ConsumeEncodingParams,
        payload: ConsumeEncodingPayload<E>,
    ) -> Self::Output {
        let deps = build_create_chain_forms_deps(
            CaseAtChainForms {
                pairing: self.pairing,
                hash_to_scalar: self.hash_to_scalar,
                encoder: &payload.adapter,
                random: self.random,
                independent: self.independent,
                chain: self.chain,
                kem: self.kem,
                key_agreement: self.key_agreement,
                delivery_proof: self.delivery_proof,
                verifier: self.verifier,
                canonical: self.canonical,
                root: self.root,
                pairing_declaration: self.pairing_declaration,
                encoding_declaration: &payload.declaration,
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
            Err(error) => Err(MeasureCaseErrorReturn::ChainForms(error)),
        }
    }
}

struct CaseAtIndependentRandomSource<'a, P, H, R, C> {
    pairing: &'a P,
    hash_to_scalar: &'a H,
    random: &'a R,
    encoding: &'a CreateEncodingParams,
    chain_forms: &'a MeasureChainFormsCaseParams,
    chain: &'a CreateChainParams,
    kem: &'a CreateKemParams,
    key_agreement: &'a CreateKeyAgreementParams,
    delivery_proof: &'a CreateDeliveryProofParams,
    verifier: &'a CreateVerifierParams,
    canonical: &'a [u8],
    root: &'a Root,
    pairing_declaration: PairingDeclaration,
    generate: &'a GenerateDeclaration,
    consumer: &'a C,
}

impl<P, H, R, C> IRandomSourceConsumer for CaseAtIndependentRandomSource<'_, P, H, R, C>
where
    P: IPairingArithmetic + IPairingReference,
    H: IHashToScalarAdapter<P::Scalar>,
    R: IRandomSourceAdapter,
    C: IMeasureCaseConsumer,
{
    type Output = MeasureCaseReturn<C::Output>;

    fn consume_random_source<K: IRandomSourceAdapter>(
        &self,
        _params: ConsumeRandomSourceParams,
        payload: ConsumeRandomSourcePayload<K>,
    ) -> Self::Output {
        let deps = build_create_encoding_deps(
            CaseAtEncoding {
                pairing: self.pairing,
                hash_to_scalar: self.hash_to_scalar,
                random: self.random,
                independent: &payload.source,
                chain_forms: self.chain_forms,
                chain: self.chain,
                kem: self.kem,
                key_agreement: self.key_agreement,
                delivery_proof: self.delivery_proof,
                verifier: self.verifier,
                canonical: self.canonical,
                root: self.root,
                pairing_declaration: self.pairing_declaration,
                generate: self.generate,
                consumer: self.consumer,
            },
            CreateEncodingDepsOverrides {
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
            Err(error) => Err(MeasureCaseErrorReturn::Encoding(error)),
        }
    }
}

struct CaseAtRandomSource<'a, P, H, C> {
    pairing: &'a P,
    hash_to_scalar: &'a H,
    random_source: &'a CreateRandomSourceParams,
    encoding: &'a CreateEncodingParams,
    chain_forms: &'a MeasureChainFormsCaseParams,
    chain: &'a CreateChainParams,
    kem: &'a CreateKemParams,
    key_agreement: &'a CreateKeyAgreementParams,
    delivery_proof: &'a CreateDeliveryProofParams,
    verifier: &'a CreateVerifierParams,
    canonical: &'a [u8],
    root: &'a Root,
    pairing_declaration: PairingDeclaration,
    generate: &'a GenerateDeclaration,
    consumer: &'a C,
}

impl<P, H, C> IRandomSourceConsumer for CaseAtRandomSource<'_, P, H, C>
where
    P: IPairingArithmetic + IPairingReference,
    H: IHashToScalarAdapter<P::Scalar>,
    C: IMeasureCaseConsumer,
{
    type Output = MeasureCaseReturn<C::Output>;

    fn consume_random_source<K: IRandomSourceAdapter>(
        &self,
        _params: ConsumeRandomSourceParams,
        payload: ConsumeRandomSourcePayload<K>,
    ) -> Self::Output {
        let deps = build_create_random_source_deps(
            CaseAtIndependentRandomSource {
                pairing: self.pairing,
                hash_to_scalar: self.hash_to_scalar,
                random: &payload.source,
                encoding: self.encoding,
                chain_forms: self.chain_forms,
                chain: self.chain,
                kem: self.kem,
                key_agreement: self.key_agreement,
                delivery_proof: self.delivery_proof,
                verifier: self.verifier,
                canonical: self.canonical,
                root: self.root,
                pairing_declaration: self.pairing_declaration,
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
            build_create_random_source_payload(Default::default()),
        ) {
            Ok(success) => success.output,
            Err(error) => Err(MeasureCaseErrorReturn::RandomSource(error)),
        }
    }
}

struct CaseAtHashToScalar<'a, P: IPairingArithmetic, C> {
    pairing: &'a P,
    pairing_declaration: PairingDeclaration,
    random_source: &'a CreateRandomSourceParams,
    encoding: &'a CreateEncodingParams,
    chain_forms: &'a MeasureChainFormsCaseParams,
    chain: &'a CreateChainParams,
    kem: &'a CreateKemParams,
    key_agreement: &'a CreateKeyAgreementParams,
    delivery_proof: &'a CreateDeliveryProofParams,
    verifier: &'a CreateVerifierParams,
    canonical: &'a [u8],
    root: &'a Root,
    generate: &'a GenerateDeclaration,
    consumer: &'a C,
}

impl<P, C> IHashToScalarConsumer<P::Scalar> for CaseAtHashToScalar<'_, P, C>
where
    P: IPairingArithmetic + IPairingReference,
    C: IMeasureCaseConsumer,
{
    type Output = MeasureCaseReturn<C::Output>;

    fn consume_hash_to_scalar<K: IHashToScalarAdapter<P::Scalar>>(
        &self,
        _params: ConsumeHashToScalarParams,
        payload: ConsumeHashToScalarPayload<P::Scalar, K>,
    ) -> Self::Output {
        let deps = build_create_random_source_deps(
            CaseAtRandomSource {
                pairing: self.pairing,
                hash_to_scalar: &payload.adapter,
                random_source: self.random_source,
                encoding: self.encoding,
                chain_forms: self.chain_forms,
                chain: self.chain,
                kem: self.kem,
                key_agreement: self.key_agreement,
                delivery_proof: self.delivery_proof,
                verifier: self.verifier,
                canonical: self.canonical,
                root: self.root,
                pairing_declaration: self.pairing_declaration,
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
            build_create_random_source_payload(Default::default()),
        ) {
            Ok(success) => success.output,
            Err(error) => Err(MeasureCaseErrorReturn::RandomSource(error)),
        }
    }
}

struct CaseAtPairing<'a, C> {
    hash_to_scalar: &'a CreateHashToScalarParams,
    random_source: &'a CreateRandomSourceParams,
    encoding: &'a CreateEncodingParams,
    chain_forms: &'a MeasureChainFormsCaseParams,
    chain: &'a CreateChainParams,
    kem: &'a CreateKemParams,
    key_agreement: &'a CreateKeyAgreementParams,
    delivery_proof: &'a CreateDeliveryProofParams,
    verifier: &'a CreateVerifierParams,
    canonical: &'a [u8],
    root: &'a Root,
    generate: &'a GenerateDeclaration,
    consumer: &'a C,
}

impl<C: IMeasureCaseConsumer> IPairingConsumer for CaseAtPairing<'_, C> {
    type Output = MeasureCaseReturn<C::Output>;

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
                kem: self.kem,
                key_agreement: self.key_agreement,
                delivery_proof: self.delivery_proof,
                verifier: self.verifier,
                canonical: self.canonical,
                root: self.root,
                generate: self.generate,
                consumer: self.consumer,
            },
            CreateHashToScalarDepsOverrides {
                lookup: Some(lookup_hash_to_scalar_declaration),
            },
        );
        match create_hash_to_scalar(
            &deps,
            *self.hash_to_scalar,
            build_create_hash_to_scalar_payload(Default::default()),
        ) {
            Ok(success) => success.output,
            Err(error) => Err(MeasureCaseErrorReturn::HashToScalar(error)),
        }
    }
}

pub fn run_measure_case<C: IMeasureCaseConsumer>(
    deps: &MeasureCaseDeps<C>,
    params: MeasureCaseParams,
    payload: MeasureCasePayload<'_>,
) -> MeasureCaseReturn<C::Output> {
    let _: RunMeasureCaseFn<C> = run_measure_case;
    let pairing_deps = build_create_pairing_deps(
        CaseAtPairing {
            hash_to_scalar: &params.hash_to_scalar,
            random_source: &params.random_source,
            encoding: &params.encoding,
            chain_forms: &params.chain_forms,
            chain: &params.chain,
            kem: &params.kem,
            key_agreement: &params.key_agreement,
            delivery_proof: &params.delivery_proof,
            verifier: &params.verifier,
            canonical: payload.canonical,
            root: payload.root,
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
        Err(error) => Err(MeasureCaseErrorReturn::Pairing(error)),
    }
}
