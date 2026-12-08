#![cfg(any(test, feature = "mocks"))]
#![allow(dead_code, clippy::too_many_arguments)]

use chain_forms::{
    ADMIT_CHAIN_FORMS_COMPOSITION_DEPS, ChainFormsConcrete, ChainFormsDeclaration,
    ChainFormsIdentifier, ConsumeChainFormsParams, ConsumeChainFormsPayload,
    CreateChainFormsDepsOverrides, CreateChainFormsParams, IChainForms, IChainFormsConsumer,
    admit_chain_forms_composition, build_chain_forms_declaration, build_create_chain_forms_deps,
    build_create_chain_forms_payload, create_chain_forms, lookup_chain_forms_declaration,
};
use core::num::NonZeroU32;
use encoding::{
    CanonicalFieldValue, ConsumeEncodingParams, ConsumeEncodingPayload,
    CreateEncodingDepsOverrides, CreateEncodingParams, EncodingDeclaration, IDecoderAdapter,
    IEncoderAdapter, IEncodingConsumer, build_create_encoding_deps, build_create_encoding_params,
    build_create_encoding_payload, build_encoding_declaration, create_encoding,
    lookup_encoding_declaration, mock_type_name,
};
use envelope::{EnvelopeAlgebra, KeyAgreementConcrete, MockIKeyAgreementAdapterFailureMode};
use hash_to_scalar::{
    ConsumeHashToScalarParams, ConsumeHashToScalarPayload, CreateHashToScalarDepsOverrides,
    CreateHashToScalarParams, IHashToScalarAdapter, IHashToScalarConsumer,
    build_create_hash_to_scalar_deps, build_create_hash_to_scalar_params,
    build_create_hash_to_scalar_payload, create_hash_to_scalar, lookup_hash_to_scalar_declaration,
};
use kem::{IdentityScope, KemConcrete};
use pairing::{
    ADMIT_PAIRING_COMPOSITION_DEPS, ConsumePairingParams, ConsumePairingPayload,
    CreatePairingParams, IPairingArithmetic, IPairingConsumer, IPairingReference,
    PairingDeclaration, admit_pairing_composition, build_create_pairing_deps,
    build_create_pairing_params, build_create_pairing_payload, build_pairing_declaration,
    create_pairing, lookup_pairing_declaration,
};
use proof::{
    DELIVERY_STATEMENT_VERSION_ONE, DeliveryProofConcrete, DeliveryStatementVersionIdentifier,
    build_create_delivery_proof_params,
};
use random::{
    ConsumeRandomSourceParams, ConsumeRandomSourcePayload, CreateRandomSourceParams,
    CreateRandomSourcePayload, IRandomSourceAdapter, IRandomSourceConsumer,
    build_create_random_source_deps, build_create_random_source_params, create_random_source,
};

use super::interface::{
    ChainConsumer, ChainConsumerCaseDeps, ChainConsumerCaseErrorReturn, ChainConsumerCaseParams,
    ChainConsumerCasePayload, ChainConsumerCaseReturn, ChainConsumerCaseSuccessReturn,
    ChainConsumerChainFormsCaseParams, ChainConsumerConstructorParams,
    ConsumeChainConsumerCaseParams, ConsumeChainConsumerCasePayload, IChainConsumerCaseConsumer,
    RunChainConsumerCaseFn,
};
use crate::config::provides::{
    AdmittedGenerate, AdmittedIdentities, AdmittedKem, AdmittedKeyAgreement, AdmittedStatements,
    AdmittedVerifier,
};
use crate::generate::provides::{
    GenerateConcrete, GenerateSelection, build_create_generate_params,
};
use crate::verifier::provides::{
    MockIVerifierAdapterFailureMode, VerifierConcrete, VerifierConcreteKind,
};

#[derive(Default)]
pub struct ChainConsumerConstructorParamsOverrides {
    pub pairing_declaration: Option<PairingDeclaration>,
    pub encoding_declaration: Option<EncodingDeclaration>,
    pub chain_forms_declaration: Option<ChainFormsDeclaration>,
    pub kem: Option<AdmittedKem>,
    pub key_agreement: Option<AdmittedKeyAgreement>,
    pub delivery_proof: Option<DeliveryProofConcrete>,
    pub generate: Option<AdmittedGenerate>,
    pub verifier: Option<AdmittedVerifier>,
    pub deployment_record: Option<Option<CanonicalFieldValue>>,
    pub statement_version: Option<DeliveryStatementVersionIdentifier>,
    pub iterations: Option<NonZeroU32>,
}

pub fn build_chain_consumer_constructor_params<'a, P, E>(
    pairing: &'a P,
    hash_to_scalar: &'a dyn IHashToScalarAdapter<P::Scalar>,
    encoder: &'a E,
    random: &'a dyn IRandomSourceAdapter,
    statements: &'a AdmittedStatements,
    identities: &'a AdmittedIdentities,
    overrides: ChainConsumerConstructorParamsOverrides,
) -> ChainConsumerConstructorParams<'a, P, E>
where
    P: IPairingArithmetic + IPairingReference,
    E: IEncoderAdapter,
{
    let pairing_declaration = match overrides.pairing_declaration {
        Some(value) => value,
        None => build_pairing_declaration(Default::default()),
    };
    let encoding_declaration = match overrides.encoding_declaration {
        Some(value) => value,
        None => build_encoding_declaration(mock_type_name, Default::default()),
    };
    let chain_forms_declaration = match overrides.chain_forms_declaration {
        Some(value) => value,
        None => build_chain_forms_declaration(Default::default()),
    };
    let kem = match overrides.kem {
        Some(value) => value,
        None => AdmittedKem {
            concrete: KemConcrete::Mock,
            scope: IdentityScope::Entitlement,
        },
    };
    let key_agreement = match overrides.key_agreement {
        Some(value) => value,
        None => AdmittedKeyAgreement {
            concrete: KeyAgreementConcrete::Mock(MockIKeyAgreementAdapterFailureMode::NoFailure),
            algebra: EnvelopeAlgebra::PairingElGamal,
        },
    };
    let delivery_proof = match overrides.delivery_proof {
        Some(value) => value,
        None => build_create_delivery_proof_params(Default::default()).concrete,
    };
    let generate = match overrides.generate {
        Some(value) => value,
        None => {
            let params = build_create_generate_params(Default::default());
            let concrete: GenerateSelection = params.concrete;
            AdmittedGenerate {
                concrete,
                identifier: GenerateConcrete::Mock,
                kinds: params.kinds,
            }
        }
    };
    let verifier = match overrides.verifier {
        Some(value) => value,
        None => AdmittedVerifier {
            concrete: VerifierConcrete::Mock(MockIVerifierAdapterFailureMode::NoFailure),
            identifier: VerifierConcreteKind::Mock,
        },
    };
    let deployment_record = match overrides.deployment_record {
        Some(value) => value,
        None => Some(CanonicalFieldValue::FixedBytes20([0x11; 20])),
    };
    let statement_version = match overrides.statement_version {
        Some(value) => value,
        None => DELIVERY_STATEMENT_VERSION_ONE,
    };
    let iterations = match overrides.iterations {
        Some(value) => value,
        None => NonZeroU32::MIN,
    };

    ChainConsumerConstructorParams {
        pairing,
        hash_to_scalar,
        encoder,
        random,
        pairing_declaration,
        encoding_declaration,
        chain_forms_declaration,
        statements,
        identities,
        kem,
        key_agreement,
        delivery_proof,
        generate,
        verifier,
        deployment_record,
        statement_version,
        iterations,
    }
}

pub fn build_chain_consumer<'a, P, E>(
    pairing: &'a P,
    hash_to_scalar: &'a dyn IHashToScalarAdapter<P::Scalar>,
    encoder: &'a E,
    random: &'a dyn IRandomSourceAdapter,
    statements: &'a AdmittedStatements,
    identities: &'a AdmittedIdentities,
    overrides: ChainConsumerConstructorParamsOverrides,
) -> ChainConsumer<'a, P, E>
where
    P: IPairingArithmetic + IPairingReference,
    E: IEncoderAdapter,
{
    let Ok(consumer) = ChainConsumer::try_new(build_chain_consumer_constructor_params(
        pairing,
        hash_to_scalar,
        encoder,
        random,
        statements,
        identities,
        overrides,
    ));
    consumer
}

#[derive(Default)]
pub struct ChainConsumerChainFormsCaseParamsOverrides {
    pub concrete: Option<ChainFormsConcrete>,
    pub identifier: Option<ChainFormsIdentifier>,
}

pub fn build_chain_consumer_chain_forms_case_params(
    overrides: ChainConsumerChainFormsCaseParamsOverrides,
) -> ChainConsumerChainFormsCaseParams {
    ChainConsumerChainFormsCaseParams {
        concrete: overrides.concrete.unwrap_or(ChainFormsConcrete::Mock),
        identifier: overrides.identifier.unwrap_or(ChainFormsIdentifier::EvmV1),
    }
}

#[derive(Default)]
pub struct ConsumeChainConsumerCaseParamsOverrides;

pub fn build_consume_chain_consumer_case_params(
    _overrides: ConsumeChainConsumerCaseParamsOverrides,
) -> ConsumeChainConsumerCaseParams {
    ConsumeChainConsumerCaseParams
}

#[derive(Default)]
pub struct ConsumeChainConsumerCasePayloadOverrides;

pub fn build_consume_chain_consumer_case_payload<
    'a,
    P: IPairingArithmetic + IPairingReference,
    E: IEncoderAdapter + IDecoderAdapter,
    F: IChainForms,
>(
    pairing: &'a P,
    pairing_declaration: PairingDeclaration,
    hash_to_scalar: &'a dyn IHashToScalarAdapter<P::Scalar>,
    encoder: &'a E,
    decoder: &'a E,
    encoding_declaration: EncodingDeclaration,
    forms: &'a F,
    chain_forms_declaration: ChainFormsDeclaration,
    random: &'a dyn IRandomSourceAdapter,
    _overrides: ConsumeChainConsumerCasePayloadOverrides,
) -> ConsumeChainConsumerCasePayload<'a, P, E, F> {
    ConsumeChainConsumerCasePayload {
        pairing,
        hash_to_scalar,
        encoder,
        decoder,
        random,
        forms,
        pairing_declaration,
        encoding_declaration,
        chain_forms_declaration,
    }
}

#[derive(Default)]
pub struct ChainConsumerCaseSuccessReturnOverrides;

pub fn build_chain_consumer_case_success_return<O>(
    output: O,
    _overrides: ChainConsumerCaseSuccessReturnOverrides,
) -> ChainConsumerCaseSuccessReturn<O> {
    ChainConsumerCaseSuccessReturn { output }
}

#[derive(Default)]
pub struct ChainConsumerCaseDepsOverrides;

pub fn build_chain_consumer_case_deps<C: IChainConsumerCaseConsumer>(
    consumer: C,
    _overrides: ChainConsumerCaseDepsOverrides,
) -> ChainConsumerCaseDeps<C> {
    ChainConsumerCaseDeps { consumer }
}

#[derive(Default)]
pub struct ChainConsumerCaseParamsOverrides {
    pub pairing: Option<CreatePairingParams>,
    pub hash_to_scalar: Option<CreateHashToScalarParams>,
    pub encoding: Option<CreateEncodingParams>,
    pub chain_forms: Option<ChainConsumerChainFormsCaseParams>,
    pub random_source: Option<CreateRandomSourceParams>,
}

pub fn build_chain_consumer_case_params(
    overrides: ChainConsumerCaseParamsOverrides,
) -> ChainConsumerCaseParams {
    ChainConsumerCaseParams {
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
            .unwrap_or_else(|| build_chain_consumer_chain_forms_case_params(Default::default())),
        random_source: overrides
            .random_source
            .unwrap_or_else(|| build_create_random_source_params(Default::default())),
    }
}

#[derive(Default)]
pub struct ChainConsumerCasePayloadOverrides;

pub fn build_chain_consumer_case_payload(
    _overrides: ChainConsumerCasePayloadOverrides,
) -> ChainConsumerCasePayload {
    ChainConsumerCasePayload
}

fn copy_encoding_declaration(declaration: &EncodingDeclaration) -> EncodingDeclaration {
    EncodingDeclaration {
        concrete: declaration.concrete,
        identifier: declaration.identifier,
        adapter_version: declaration.adapter_version,
        interface_version: declaration.interface_version,
        type_name: declaration.type_name,
    }
}

struct CaseAtChainForms<'a, P: IPairingArithmetic, E, C>
where
    C: IChainConsumerCaseConsumer,
{
    pairing: &'a P,
    hash_to_scalar: &'a dyn IHashToScalarAdapter<P::Scalar>,
    encoder: &'a E,
    decoder: &'a E,
    random: &'a dyn IRandomSourceAdapter,
    consumer: &'a C,
    pairing_declaration: PairingDeclaration,
    encoding_declaration: EncodingDeclaration,
}

impl<'a, P, E, C> IChainFormsConsumer for CaseAtChainForms<'a, P, E, C>
where
    P: IPairingArithmetic + IPairingReference,
    E: IEncoderAdapter + IDecoderAdapter,
    C: IChainConsumerCaseConsumer,
{
    type Output = ChainConsumerCaseReturn<C::Output>;

    fn consume_chain_forms<F: IChainForms>(
        &self,
        _params: ConsumeChainFormsParams,
        payload: ConsumeChainFormsPayload<F>,
    ) -> Self::Output {
        let output = self.consumer.consume_chain_consumer_case(
            build_consume_chain_consumer_case_params(Default::default()),
            build_consume_chain_consumer_case_payload(
                self.pairing,
                self.pairing_declaration,
                self.hash_to_scalar,
                self.encoder,
                self.decoder,
                copy_encoding_declaration(&self.encoding_declaration),
                &payload.forms,
                payload.declaration,
                self.random,
                Default::default(),
            ),
        );
        Ok(build_chain_consumer_case_success_return(
            output,
            Default::default(),
        ))
    }
}

struct CaseAtEncoding<'a, P: IPairingArithmetic, C>
where
    C: IChainConsumerCaseConsumer,
{
    pairing: &'a P,
    hash_to_scalar: &'a dyn IHashToScalarAdapter<P::Scalar>,
    random: &'a dyn IRandomSourceAdapter,
    chain_forms: &'a ChainConsumerChainFormsCaseParams,
    consumer: &'a C,
    pairing_declaration: PairingDeclaration,
}

impl<'a, P, C> IEncodingConsumer for CaseAtEncoding<'a, P, C>
where
    P: IPairingArithmetic + IPairingReference,
    C: IChainConsumerCaseConsumer,
{
    type Output = ChainConsumerCaseReturn<C::Output>;

    fn consume_encoding<E: IEncoderAdapter + IDecoderAdapter>(
        &self,
        _params: ConsumeEncodingParams,
        payload: ConsumeEncodingPayload<E>,
    ) -> Self::Output {
        match create_chain_forms(
            &build_create_chain_forms_deps(
                CaseAtChainForms {
                    pairing: self.pairing,
                    hash_to_scalar: self.hash_to_scalar,
                    encoder: &payload.adapter,
                    decoder: &payload.adapter,
                    random: self.random,
                    consumer: self.consumer,
                    pairing_declaration: self.pairing_declaration,
                    encoding_declaration: copy_encoding_declaration(&payload.declaration),
                },
                &payload.adapter,
                CreateChainFormsDepsOverrides {
                    lookup_chain_forms_declaration: Some(lookup_chain_forms_declaration),
                    admit_chain_forms_composition: Some(admit_chain_forms_composition),
                    admit_chain_forms_composition_deps: Some(ADMIT_CHAIN_FORMS_COMPOSITION_DEPS),
                },
            ),
            CreateChainFormsParams {
                concrete: self.chain_forms.concrete,
                identifier: self.chain_forms.identifier,
                encoder: payload.declaration.concrete,
            },
            build_create_chain_forms_payload(Default::default()),
        ) {
            Ok(success) => success.output,
            Err(error) => Err(ChainConsumerCaseErrorReturn::ChainForms(error)),
        }
    }
}

struct CaseAtRandomSource<'a, P: IPairingArithmetic, C>
where
    C: IChainConsumerCaseConsumer,
{
    pairing: &'a P,
    hash_to_scalar: &'a dyn IHashToScalarAdapter<P::Scalar>,
    encoding: &'a CreateEncodingParams,
    chain_forms: &'a ChainConsumerChainFormsCaseParams,
    consumer: &'a C,
    pairing_declaration: PairingDeclaration,
}

impl<P, C> IRandomSourceConsumer for CaseAtRandomSource<'_, P, C>
where
    P: IPairingArithmetic + IPairingReference,
    C: IChainConsumerCaseConsumer,
{
    type Output = ChainConsumerCaseReturn<C::Output>;

    fn consume_random_source<R: IRandomSourceAdapter>(
        &self,
        _params: ConsumeRandomSourceParams,
        payload: ConsumeRandomSourcePayload<R>,
    ) -> Self::Output {
        match create_encoding(
            &build_create_encoding_deps(
                CaseAtEncoding {
                    pairing: self.pairing,
                    hash_to_scalar: self.hash_to_scalar,
                    random: &payload.source,
                    chain_forms: self.chain_forms,
                    consumer: self.consumer,
                    pairing_declaration: self.pairing_declaration,
                },
                CreateEncodingDepsOverrides {
                    lookup: Some(lookup_encoding_declaration),
                },
            ),
            CreateEncodingParams {
                selection: self.encoding.selection,
            },
            build_create_encoding_payload(Default::default()),
        ) {
            Ok(success) => success.output,
            Err(error) => Err(ChainConsumerCaseErrorReturn::Encoding(error)),
        }
    }
}

struct CaseAtHashToScalar<'a, P: IPairingArithmetic, C>
where
    C: IChainConsumerCaseConsumer,
{
    pairing: &'a P,
    random_source: &'a CreateRandomSourceParams,
    encoding: &'a CreateEncodingParams,
    chain_forms: &'a ChainConsumerChainFormsCaseParams,
    consumer: &'a C,
    pairing_declaration: PairingDeclaration,
}

impl<P, C> IHashToScalarConsumer<P::Scalar> for CaseAtHashToScalar<'_, P, C>
where
    P: IPairingArithmetic + IPairingReference,
    C: IChainConsumerCaseConsumer,
{
    type Output = ChainConsumerCaseReturn<C::Output>;

    fn consume_hash_to_scalar<H: IHashToScalarAdapter<P::Scalar>>(
        &self,
        _params: ConsumeHashToScalarParams,
        payload: ConsumeHashToScalarPayload<P::Scalar, H>,
    ) -> Self::Output {
        match create_random_source(
            &build_create_random_source_deps(
                CaseAtRandomSource {
                    pairing: self.pairing,
                    hash_to_scalar: &payload.adapter,
                    encoding: self.encoding,
                    chain_forms: self.chain_forms,
                    consumer: self.consumer,
                    pairing_declaration: self.pairing_declaration,
                },
                Default::default(),
            ),
            CreateRandomSourceParams {
                kind: self.random_source.kind,
            },
            CreateRandomSourcePayload,
        ) {
            Ok(success) => success.output,
            Err(error) => Err(ChainConsumerCaseErrorReturn::RandomSource(error)),
        }
    }
}

struct CaseAtPairing<'a, C>
where
    C: IChainConsumerCaseConsumer,
{
    hash_to_scalar: &'a CreateHashToScalarParams,
    random_source: &'a CreateRandomSourceParams,
    encoding: &'a CreateEncodingParams,
    chain_forms: &'a ChainConsumerChainFormsCaseParams,
    consumer: &'a C,
}

impl<C: IChainConsumerCaseConsumer> IPairingConsumer for CaseAtPairing<'_, C> {
    type Output = ChainConsumerCaseReturn<C::Output>;

    fn consume_pairing<P: IPairingArithmetic + IPairingReference>(
        &self,
        _params: ConsumePairingParams,
        payload: ConsumePairingPayload<P>,
    ) -> Self::Output {
        match create_hash_to_scalar(
            &build_create_hash_to_scalar_deps(
                CaseAtHashToScalar {
                    pairing: &payload.adapter,
                    random_source: self.random_source,
                    encoding: self.encoding,
                    chain_forms: self.chain_forms,
                    consumer: self.consumer,
                    pairing_declaration: payload.declaration,
                },
                CreateHashToScalarDepsOverrides {
                    lookup: Some(lookup_hash_to_scalar_declaration),
                },
            ),
            *self.hash_to_scalar,
            build_create_hash_to_scalar_payload(Default::default()),
        ) {
            Ok(success) => success.output,
            Err(error) => Err(ChainConsumerCaseErrorReturn::HashToScalar(error)),
        }
    }
}

pub fn run_chain_consumer_case<C: IChainConsumerCaseConsumer>(
    deps: &ChainConsumerCaseDeps<C>,
    params: ChainConsumerCaseParams,
    _payload: ChainConsumerCasePayload,
) -> ChainConsumerCaseReturn<C::Output> {
    let _: RunChainConsumerCaseFn<C> = run_chain_consumer_case;
    match create_pairing(
        &build_create_pairing_deps(
            CaseAtPairing {
                hash_to_scalar: &params.hash_to_scalar,
                random_source: &params.random_source,
                encoding: &params.encoding,
                chain_forms: &params.chain_forms,
                consumer: &deps.consumer,
            },
            lookup_pairing_declaration,
            admit_pairing_composition,
            ADMIT_PAIRING_COMPOSITION_DEPS,
            Default::default(),
        ),
        params.pairing,
        build_create_pairing_payload(Default::default()),
    ) {
        Ok(success) => success.output,
        Err(error) => Err(ChainConsumerCaseErrorReturn::Pairing(error)),
    }
}
