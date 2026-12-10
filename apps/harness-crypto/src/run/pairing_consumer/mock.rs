#![allow(dead_code, clippy::too_many_arguments)]

use chain::{
    ChainSelection, ChainSelectionOverrides, DECLARED_CHAIN_MEMBERS, ICreateChainAdapter,
    build_chain_selection,
};
use chain_forms::{ChainFormsConcrete, ChainFormsIdentifier, ICreateChainFormsAdapter};
use core::num::NonZeroU32;
use encoding::{
    ConsumeEncodingParams, ConsumeEncodingPayload, CreateEncodingDepsOverrides,
    CreateEncodingParams, CreateEncodingParamsOverrides, EncodingConcrete, ICreateEncodingAdapter,
    IDecoderAdapter, IEncoderAdapter, IEncodingConsumer, build_create_encoding_deps,
    build_create_encoding_params, build_create_encoding_payload, create_encoding,
    lookup_encoding_declaration,
};
use envelope::{ICreateKeyAgreementAdapter, ILookupEnvelopeDeclarationAdapter};
use hash_to_scalar::{
    HashToScalarConcrete, ICreateHashToScalarAdapter, MockIHashToScalarAdapterFailureMode,
};
use kem::ICreateKemAdapter;
use proof::{
    DELIVERY_STATEMENT_VERSION_ONE, DeliveryProofConcrete, DeliveryStatementVersionIdentifier,
    ICreateDeliveryProofAdapter, MockIDeliveryProofAdapterFailureMode,
};
use random::{
    ConsumeRandomSourceParams, ConsumeRandomSourcePayload, CreateRandomSourceParams,
    IRandomSourceAdapter, IRandomSourceConsumer, build_create_random_source_deps,
    build_create_random_source_params, build_create_random_source_payload, create_random_source,
};

use super::interface::{
    ConsumePairingConsumerCaseParams, ConsumePairingConsumerCasePayload,
    IPairingConsumerCaseConsumer, PairingConsumer, PairingConsumerCaseDeps,
    PairingConsumerCaseErrorReturn, PairingConsumerCaseParams, PairingConsumerCasePayload,
    PairingConsumerCaseReturn, PairingConsumerCaseSuccessReturn, PairingConsumerConstructorParams,
    RunPairingConsumerCaseFn,
};
use crate::config::provides::{
    AdmittedChainForms, AdmittedChainFormsOverrides, AdmittedDeploymentRecords, AdmittedEncoding,
    AdmittedEncodingOverrides, AdmittedGenerate, AdmittedHashToScalar,
    AdmittedHashToScalarOverrides, AdmittedIdentities, AdmittedKem, AdmittedKeyAgreement,
    AdmittedStatements, AdmittedVerifier, build_admitted_chain_forms, build_admitted_encoding,
    build_admitted_hash_to_scalar, build_admitted_kem, build_admitted_key_agreement,
};
use crate::delivery::provides::{IMintAdapter, ITransferAdapter};
use crate::generate::provides::{
    GenerateConcrete, GenerateSelection, IAdmitGenerateCompositionAdapter, ICreateGenerateAdapter,
    ILookupGenerateDeclarationAdapter, MockIGenerateAdapterFailureMode,
    build_create_generate_params,
};
use crate::measure::provides::IMeasureAdapter;
use crate::run::provides::IAdmitContextsAdapter;
use crate::verifier::provides::{
    IAdmitVerifierCompositionAdapter, ICreateVerifierAdapter, ILookupVerifierDeclarationAdapter,
    MockIVerifierAdapterFailureMode, VerifierConcrete, VerifierConcreteKind,
};

#[derive(Default)]
pub struct PairingConsumerConstructorParamsOverrides {
    pub hash_to_scalar: Option<AdmittedHashToScalar>,
    pub encoding: Option<AdmittedEncoding>,
    pub chain_forms: Option<AdmittedChainForms>,
    pub chain: Option<ChainSelection>,
    pub kem: Option<AdmittedKem>,
    pub key_agreement: Option<AdmittedKeyAgreement>,
    pub delivery_proof: Option<DeliveryProofConcrete>,
    pub generate: Option<AdmittedGenerate>,
    pub verifier: Option<AdmittedVerifier>,
    pub statement_version: Option<DeliveryStatementVersionIdentifier>,
    pub iterations: Option<NonZeroU32>,
}

pub fn build_pairing_consumer_constructor_params<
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
>(
    random: &'a R,
    mint_adapter: &'a M,
    transfer_adapter: &'a T,
    measure: &'a Me,
    lookup_generate_declaration: &'a Lg,
    admit_verifier_composition: &'a Av,
    admit_generate_composition: &'a Ag,
    create_generate: &'a Cg,
    create_verifier: &'a Cv,
    lookup_envelope_declaration: &'a Le,
    create_delivery_proof: &'a Cd,
    create_key_agreement: &'a Ck,
    admit_contexts: &'a Ac,
    create_kem: &'a Ckm,
    create_chain: &'a Cc,
    create_chain_forms: &'a Cf,
    create_hash_to_scalar: &'a Chs,
    lookup_verifier_declaration: &'a Lv,
    create_encoding: &'a Ce,
    statements: &'a AdmittedStatements,
    identities: &'a AdmittedIdentities,
    deployment_records: &'a AdmittedDeploymentRecords,
    overrides: PairingConsumerConstructorParamsOverrides,
) -> PairingConsumerConstructorParams<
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
    PairingConsumerConstructorParams {
        random,
        mint_adapter,
        transfer_adapter,
        measure,
        lookup_generate_declaration,
        admit_verifier_composition,
        admit_generate_composition,
        create_generate,
        create_verifier,
        lookup_envelope_declaration,
        create_delivery_proof,
        create_key_agreement,
        admit_contexts,
        create_kem,
        create_chain,
        create_chain_forms,
        create_hash_to_scalar,
        lookup_verifier_declaration,
        create_encoding,
        statements,
        identities,
        hash_to_scalar: overrides.hash_to_scalar.unwrap_or_else(|| {
            build_admitted_hash_to_scalar(AdmittedHashToScalarOverrides {
                concrete: Some(HashToScalarConcrete::Mock(
                    MockIHashToScalarAdapterFailureMode::Succeeds,
                )),
            })
        }),
        encoding: overrides.encoding.unwrap_or_else(|| {
            build_admitted_encoding(AdmittedEncodingOverrides {
                concrete: Some(EncodingConcrete::Mock),
            })
        }),
        chain_forms: overrides.chain_forms.unwrap_or_else(|| {
            build_admitted_chain_forms(AdmittedChainFormsOverrides {
                concrete: Some(ChainFormsConcrete::Mock),
                identifier: Some(ChainFormsIdentifier::EvmV1),
            })
        }),
        chain: overrides.chain.unwrap_or_else(|| {
            build_chain_selection(DECLARED_CHAIN_MEMBERS[0], ChainSelectionOverrides)
        }),
        kem: overrides
            .kem
            .unwrap_or_else(|| build_admitted_kem(Default::default())),
        key_agreement: overrides
            .key_agreement
            .unwrap_or_else(|| build_admitted_key_agreement(Default::default())),
        delivery_proof: overrides
            .delivery_proof
            .unwrap_or(DeliveryProofConcrete::Mock(
                MockIDeliveryProofAdapterFailureMode::NoFailure,
            )),
        generate: overrides.generate.unwrap_or_else(|| AdmittedGenerate {
            concrete: GenerateSelection::Mock(MockIGenerateAdapterFailureMode::NoFailure),
            identifier: GenerateConcrete::Mock,
            kinds: build_create_generate_params(Default::default()).kinds,
        }),
        verifier: overrides.verifier.unwrap_or(AdmittedVerifier {
            concrete: VerifierConcrete::Mock(MockIVerifierAdapterFailureMode::NoFailure),
            identifier: VerifierConcreteKind::Mock,
        }),
        deployment_records,
        statement_version: overrides
            .statement_version
            .unwrap_or(DELIVERY_STATEMENT_VERSION_ONE),
        iterations: overrides.iterations.unwrap_or(NonZeroU32::MIN),
    }
}

pub fn build_pairing_consumer<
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
>(
    random: &'a R,
    mint_adapter: &'a M,
    transfer_adapter: &'a T,
    measure: &'a Me,
    lookup_generate_declaration: &'a Lg,
    admit_verifier_composition: &'a Av,
    admit_generate_composition: &'a Ag,
    create_generate: &'a Cg,
    create_verifier: &'a Cv,
    lookup_envelope_declaration: &'a Le,
    create_delivery_proof: &'a Cd,
    create_key_agreement: &'a Ck,
    admit_contexts: &'a Ac,
    create_kem: &'a Ckm,
    create_chain: &'a Cc,
    create_chain_forms: &'a Cf,
    create_hash_to_scalar: &'a Chs,
    lookup_verifier_declaration: &'a Lv,
    create_encoding: &'a Ce,
    statements: &'a AdmittedStatements,
    identities: &'a AdmittedIdentities,
    deployment_records: &'a AdmittedDeploymentRecords,
    overrides: PairingConsumerConstructorParamsOverrides,
) -> PairingConsumer<'a, R, M, T, Me, Lg, Av, Ag, Cg, Cv, Le, Cd, Ck, Ac, Ckm, Cc, Cf, Chs, Lv, Ce>
{
    let Ok(consumer) = PairingConsumer::try_new(build_pairing_consumer_constructor_params(
        random,
        mint_adapter,
        transfer_adapter,
        measure,
        lookup_generate_declaration,
        admit_verifier_composition,
        admit_generate_composition,
        create_generate,
        create_verifier,
        lookup_envelope_declaration,
        create_delivery_proof,
        create_key_agreement,
        admit_contexts,
        create_kem,
        create_chain,
        create_chain_forms,
        create_hash_to_scalar,
        lookup_verifier_declaration,
        create_encoding,
        statements,
        identities,
        deployment_records,
        overrides,
    ));
    consumer
}

#[derive(Default)]
pub struct PairingConsumerCaseDepsOverrides;

pub fn build_pairing_consumer_case_deps<C: IPairingConsumerCaseConsumer>(
    consumer: C,
    _overrides: PairingConsumerCaseDepsOverrides,
) -> PairingConsumerCaseDeps<C> {
    PairingConsumerCaseDeps { consumer }
}

#[derive(Default)]
pub struct PairingConsumerCaseParamsOverrides {
    pub random_source: Option<CreateRandomSourceParams>,
    pub encoding: Option<CreateEncodingParams>,
    pub other_encoding: Option<CreateEncodingParams>,
}

pub fn build_pairing_consumer_case_params(
    overrides: PairingConsumerCaseParamsOverrides,
) -> PairingConsumerCaseParams {
    PairingConsumerCaseParams {
        random_source: overrides
            .random_source
            .unwrap_or_else(|| build_create_random_source_params(Default::default())),
        encoding: overrides
            .encoding
            .unwrap_or_else(|| build_create_encoding_params(Default::default())),
        other_encoding: overrides
            .other_encoding
            .unwrap_or_else(|| build_create_encoding_params(Default::default())),
    }
}

#[derive(Default)]
pub struct PairingConsumerCasePayloadOverrides;

pub fn build_pairing_consumer_case_payload(
    _overrides: PairingConsumerCasePayloadOverrides,
) -> PairingConsumerCasePayload {
    PairingConsumerCasePayload
}

#[derive(Default)]
pub struct ConsumePairingConsumerCaseParamsOverrides;

pub fn build_consume_pairing_consumer_case_params(
    _overrides: ConsumePairingConsumerCaseParamsOverrides,
) -> ConsumePairingConsumerCaseParams {
    ConsumePairingConsumerCaseParams
}

#[derive(Default)]
pub struct ConsumePairingConsumerCasePayloadOverrides;

pub fn build_consume_pairing_consumer_case_payload<
    'a,
    R: IRandomSourceAdapter,
    D1: IDecoderAdapter,
    D2: IDecoderAdapter,
>(
    random: &'a R,
    decoder: &'a D1,
    other_decoder: &'a D2,
    _overrides: ConsumePairingConsumerCasePayloadOverrides,
) -> ConsumePairingConsumerCasePayload<'a, R, D1, D2> {
    ConsumePairingConsumerCasePayload {
        random,
        decoder,
        other_decoder,
    }
}

#[derive(Default)]
pub struct PairingConsumerCaseSuccessReturnOverrides;

pub fn build_pairing_consumer_case_success_return<O>(
    output: O,
    _overrides: PairingConsumerCaseSuccessReturnOverrides,
) -> PairingConsumerCaseSuccessReturn<O> {
    PairingConsumerCaseSuccessReturn { output }
}

struct CaseAtRandomSource<'a, C: IPairingConsumerCaseConsumer> {
    consumer: &'a C,
    encoding: &'a CreateEncodingParams,
    other_encoding: &'a CreateEncodingParams,
}

impl<C: IPairingConsumerCaseConsumer> IRandomSourceConsumer for CaseAtRandomSource<'_, C> {
    type Output = PairingConsumerCaseReturn<C::Output>;

    fn consume_random_source<K: IRandomSourceAdapter>(
        &self,
        _params: ConsumeRandomSourceParams,
        payload: ConsumeRandomSourcePayload<K>,
    ) -> Self::Output {
        let deps = build_create_encoding_deps(
            CaseAtEncoding {
                consumer: self.consumer,
                random: &payload.source,
                other_encoding: self.other_encoding,
            },
            CreateEncodingDepsOverrides {
                lookup: Some(lookup_encoding_declaration),
            },
        );
        let params = build_create_encoding_params(CreateEncodingParamsOverrides {
            selection: Some(self.encoding.selection),
        });
        match create_encoding(
            &deps,
            params,
            build_create_encoding_payload(Default::default()),
        ) {
            Ok(success) => success.output,
            Err(error) => Err(PairingConsumerCaseErrorReturn::Encoding(error)),
        }
    }
}

struct CaseAtEncoding<'a, C: IPairingConsumerCaseConsumer, R: IRandomSourceAdapter> {
    consumer: &'a C,
    random: &'a R,
    other_encoding: &'a CreateEncodingParams,
}

impl<C: IPairingConsumerCaseConsumer, R: IRandomSourceAdapter> IEncodingConsumer
    for CaseAtEncoding<'_, C, R>
{
    type Output = PairingConsumerCaseReturn<C::Output>;

    fn consume_encoding<E: IEncoderAdapter + IDecoderAdapter>(
        &self,
        _params: ConsumeEncodingParams,
        payload: ConsumeEncodingPayload<E>,
    ) -> Self::Output {
        let deps = build_create_encoding_deps(
            CaseAtOtherEncoding {
                consumer: self.consumer,
                random: self.random,
                decoder: &payload.adapter,
            },
            CreateEncodingDepsOverrides {
                lookup: Some(lookup_encoding_declaration),
            },
        );
        let params = build_create_encoding_params(CreateEncodingParamsOverrides {
            selection: Some(self.other_encoding.selection),
        });
        match create_encoding(
            &deps,
            params,
            build_create_encoding_payload(Default::default()),
        ) {
            Ok(success) => success.output,
            Err(error) => Err(PairingConsumerCaseErrorReturn::OtherEncoding(error)),
        }
    }
}

struct CaseAtOtherEncoding<
    'a,
    C: IPairingConsumerCaseConsumer,
    R: IRandomSourceAdapter,
    D1: IDecoderAdapter,
> {
    consumer: &'a C,
    random: &'a R,
    decoder: &'a D1,
}

impl<C: IPairingConsumerCaseConsumer, R: IRandomSourceAdapter, D1: IDecoderAdapter>
    IEncodingConsumer for CaseAtOtherEncoding<'_, C, R, D1>
{
    type Output = PairingConsumerCaseReturn<C::Output>;

    fn consume_encoding<E: IEncoderAdapter + IDecoderAdapter>(
        &self,
        _params: ConsumeEncodingParams,
        payload: ConsumeEncodingPayload<E>,
    ) -> Self::Output {
        let output = self.consumer.consume_pairing_consumer_case(
            build_consume_pairing_consumer_case_params(Default::default()),
            build_consume_pairing_consumer_case_payload(
                self.random,
                self.decoder,
                &payload.adapter,
                Default::default(),
            ),
        );
        Ok(build_pairing_consumer_case_success_return(
            output,
            Default::default(),
        ))
    }
}

pub fn run_pairing_consumer_case<C: IPairingConsumerCaseConsumer>(
    deps: &PairingConsumerCaseDeps<C>,
    params: PairingConsumerCaseParams,
    _payload: PairingConsumerCasePayload,
) -> PairingConsumerCaseReturn<C::Output> {
    let _: RunPairingConsumerCaseFn<C> = run_pairing_consumer_case;
    let random_deps = build_create_random_source_deps(
        CaseAtRandomSource {
            consumer: &deps.consumer,
            encoding: &params.encoding,
            other_encoding: &params.other_encoding,
        },
        Default::default(),
    );
    match create_random_source(
        &random_deps,
        params.random_source,
        build_create_random_source_payload(Default::default()),
    ) {
        Ok(success) => success.output,
        Err(error) => Err(PairingConsumerCaseErrorReturn::RandomSource(error)),
    }
}
