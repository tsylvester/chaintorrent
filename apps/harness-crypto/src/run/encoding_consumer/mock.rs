#![allow(dead_code, clippy::too_many_arguments)]

use chain::{
    ChainSelection, ChainSelectionOverrides, DECLARED_CHAIN_MEMBERS, build_chain_selection,
};
use chain_forms::{ChainFormsConcrete, ChainFormsIdentifier};
use core::num::NonZeroU32;
use encoding::{
    CanonicalFieldValue, ConsumeEncodingParams, ConsumeEncodingPayload,
    CreateEncodingDepsOverrides, CreateEncodingParams, EncodingDeclaration, IDecoderAdapter,
    IEncoderAdapter, IEncodingConsumer, build_create_encoding_deps, build_create_encoding_params,
    build_create_encoding_payload, create_encoding, lookup_encoding_declaration,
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
    MockIDeliveryProofAdapterFailureMode,
};
use random::{
    ConsumeRandomSourceParams, ConsumeRandomSourcePayload, CreateRandomSourceParams,
    IRandomSourceAdapter, IRandomSourceConsumer, build_create_random_source_deps,
    build_create_random_source_params, build_create_random_source_payload, create_random_source,
};

use super::interface::{
    ConsumeEncodingConsumerCaseParams, ConsumeEncodingConsumerCasePayload, EncodingConsumer,
    EncodingConsumerCaseDeps, EncodingConsumerCaseErrorReturn, EncodingConsumerCaseParams,
    EncodingConsumerCasePayload, EncodingConsumerCaseReturn, EncodingConsumerCaseSuccessReturn,
    EncodingConsumerConstructorParams, IEncodingConsumerCaseConsumer, RunEncodingConsumerCaseFn,
};
use crate::config::provides::{
    AdmittedChainForms, AdmittedChainFormsOverrides, AdmittedGenerate, AdmittedIdentities,
    AdmittedKem, AdmittedKemOverrides, AdmittedKeyAgreement, AdmittedKeyAgreementOverrides,
    AdmittedStatements, AdmittedVerifier, build_admitted_chain_forms, build_admitted_kem,
    build_admitted_key_agreement,
};
use crate::generate::provides::{
    GenerateConcrete, GenerateSelection, MockIGenerateAdapterFailureMode,
    build_create_generate_params,
};
use crate::verifier::provides::{
    MockIVerifierAdapterFailureMode, VerifierConcrete, VerifierConcreteKind,
};

#[derive(Default)]
pub struct EncodingConsumerConstructorParamsOverrides {
    pub pairing_declaration: Option<PairingDeclaration>,
    pub chain_forms: Option<AdmittedChainForms>,
    pub chain: Option<ChainSelection>,
    pub kem: Option<AdmittedKem>,
    pub key_agreement: Option<AdmittedKeyAgreement>,
    pub delivery_proof: Option<DeliveryProofConcrete>,
    pub generate: Option<AdmittedGenerate>,
    pub verifier: Option<AdmittedVerifier>,
    pub deployment_record: Option<Option<CanonicalFieldValue>>,
    pub statement_version: Option<DeliveryStatementVersionIdentifier>,
    pub iterations: Option<NonZeroU32>,
}

pub fn build_encoding_consumer_constructor_params<'a, P: IPairingArithmetic + IPairingReference>(
    pairing: &'a P,
    hash_to_scalar: &'a dyn IHashToScalarAdapter<P::Scalar>,
    random: &'a dyn IRandomSourceAdapter,
    statements: &'a AdmittedStatements,
    identities: &'a AdmittedIdentities,
    overrides: EncodingConsumerConstructorParamsOverrides,
) -> EncodingConsumerConstructorParams<'a, P> {
    EncodingConsumerConstructorParams {
        pairing,
        hash_to_scalar,
        random,
        pairing_declaration: overrides
            .pairing_declaration
            .unwrap_or_else(|| build_pairing_declaration(Default::default())),
        statements,
        identities,
        chain_forms: overrides.chain_forms.unwrap_or_else(|| {
            build_admitted_chain_forms(AdmittedChainFormsOverrides {
                concrete: Some(ChainFormsConcrete::Mock),
                identifier: Some(ChainFormsIdentifier::EvmV1),
            })
        }),
        chain: overrides.chain.unwrap_or_else(|| {
            build_chain_selection(
                DECLARED_CHAIN_MEMBERS[0],
                ChainSelectionOverrides::default(),
            )
        }),
        kem: overrides.kem.unwrap_or_else(|| {
            build_admitted_kem(AdmittedKemOverrides {
                concrete: Some(KemConcrete::Mock),
                scope: Some(IdentityScope::Entitlement),
            })
        }),
        key_agreement: overrides.key_agreement.unwrap_or_else(|| {
            build_admitted_key_agreement(AdmittedKeyAgreementOverrides {
                concrete: Some(KeyAgreementConcrete::Mock(
                    MockIKeyAgreementAdapterFailureMode::NoFailure,
                )),
                algebra: Some(EnvelopeAlgebra::PairingElGamal),
            })
        }),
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
        deployment_record: overrides
            .deployment_record
            .unwrap_or(Some(CanonicalFieldValue::FixedBytes20([0x11; 20]))),
        statement_version: overrides
            .statement_version
            .unwrap_or(DELIVERY_STATEMENT_VERSION_ONE),
        iterations: overrides.iterations.unwrap_or(NonZeroU32::MIN),
    }
}

pub fn build_encoding_consumer<'a, P: IPairingArithmetic + IPairingReference>(
    pairing: &'a P,
    hash_to_scalar: &'a dyn IHashToScalarAdapter<P::Scalar>,
    random: &'a dyn IRandomSourceAdapter,
    statements: &'a AdmittedStatements,
    identities: &'a AdmittedIdentities,
    overrides: EncodingConsumerConstructorParamsOverrides,
) -> EncodingConsumer<'a, P> {
    let Ok(consumer) = EncodingConsumer::try_new(build_encoding_consumer_constructor_params(
        pairing,
        hash_to_scalar,
        random,
        statements,
        identities,
        overrides,
    ));
    consumer
}

#[derive(Default)]
pub struct EncodingConsumerCaseDepsOverrides;

pub fn build_encoding_consumer_case_deps<C: IEncodingConsumerCaseConsumer>(
    consumer: C,
    _overrides: EncodingConsumerCaseDepsOverrides,
) -> EncodingConsumerCaseDeps<C> {
    EncodingConsumerCaseDeps { consumer }
}

#[derive(Default)]
pub struct EncodingConsumerCaseParamsOverrides {
    pub pairing: Option<CreatePairingParams>,
    pub hash_to_scalar: Option<CreateHashToScalarParams>,
    pub encoding: Option<CreateEncodingParams>,
    pub random_source: Option<CreateRandomSourceParams>,
}

pub fn build_encoding_consumer_case_params(
    overrides: EncodingConsumerCaseParamsOverrides,
) -> EncodingConsumerCaseParams {
    EncodingConsumerCaseParams {
        pairing: overrides
            .pairing
            .unwrap_or_else(|| build_create_pairing_params(Default::default())),
        hash_to_scalar: overrides
            .hash_to_scalar
            .unwrap_or_else(|| build_create_hash_to_scalar_params(Default::default())),
        encoding: overrides
            .encoding
            .unwrap_or_else(|| build_create_encoding_params(Default::default())),
        random_source: overrides
            .random_source
            .unwrap_or_else(|| build_create_random_source_params(Default::default())),
    }
}

#[derive(Default)]
pub struct EncodingConsumerCasePayloadOverrides;

pub fn build_encoding_consumer_case_payload(
    _overrides: EncodingConsumerCasePayloadOverrides,
) -> EncodingConsumerCasePayload {
    EncodingConsumerCasePayload
}

#[derive(Default)]
pub struct ConsumeEncodingConsumerCaseParamsOverrides;

pub fn build_consume_encoding_consumer_case_params(
    _overrides: ConsumeEncodingConsumerCaseParamsOverrides,
) -> ConsumeEncodingConsumerCaseParams {
    ConsumeEncodingConsumerCaseParams
}

#[derive(Default)]
pub struct ConsumeEncodingConsumerCasePayloadOverrides;

pub fn build_consume_encoding_consumer_case_payload<'a, P, E>(
    pairing: &'a P,
    pairing_declaration: PairingDeclaration,
    hash_to_scalar: &'a dyn IHashToScalarAdapter<P::Scalar>,
    decoder: &'a E,
    encoding_declaration: EncodingDeclaration,
    random: &'a dyn IRandomSourceAdapter,
    _overrides: ConsumeEncodingConsumerCasePayloadOverrides,
) -> ConsumeEncodingConsumerCasePayload<'a, P, E>
where
    P: IPairingArithmetic + IPairingReference,
    E: IDecoderAdapter,
{
    ConsumeEncodingConsumerCasePayload {
        pairing,
        hash_to_scalar,
        decoder,
        random,
        pairing_declaration,
        encoding_declaration,
    }
}

#[derive(Default)]
pub struct EncodingConsumerCaseSuccessReturnOverrides;

pub fn build_encoding_consumer_case_success_return<O>(
    output: O,
    _overrides: EncodingConsumerCaseSuccessReturnOverrides,
) -> EncodingConsumerCaseSuccessReturn<O> {
    EncodingConsumerCaseSuccessReturn { output }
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

struct CaseAtEncoding<'a, P: IPairingArithmetic, C>
where
    C: IEncodingConsumerCaseConsumer,
{
    pairing: &'a P,
    hash_to_scalar: &'a dyn IHashToScalarAdapter<P::Scalar>,
    random: &'a dyn IRandomSourceAdapter,
    consumer: &'a C,
    pairing_declaration: PairingDeclaration,
}

impl<P, C> IEncodingConsumer for CaseAtEncoding<'_, P, C>
where
    P: IPairingArithmetic + IPairingReference,
    C: IEncodingConsumerCaseConsumer,
{
    type Output = EncodingConsumerCaseReturn<C::Output>;

    fn consume_encoding<E: IEncoderAdapter + IDecoderAdapter>(
        &self,
        _params: ConsumeEncodingParams,
        payload: ConsumeEncodingPayload<E>,
    ) -> Self::Output {
        let output = self.consumer.consume_encoding_consumer_case(
            build_consume_encoding_consumer_case_params(Default::default()),
            build_consume_encoding_consumer_case_payload(
                self.pairing,
                self.pairing_declaration,
                self.hash_to_scalar,
                &payload.adapter,
                copy_encoding_declaration(&payload.declaration),
                self.random,
                Default::default(),
            ),
        );
        Ok(build_encoding_consumer_case_success_return(
            output,
            Default::default(),
        ))
    }
}

struct CaseAtRandomSource<'a, P: IPairingArithmetic, C>
where
    C: IEncodingConsumerCaseConsumer,
{
    pairing: &'a P,
    hash_to_scalar: &'a dyn IHashToScalarAdapter<P::Scalar>,
    encoding: &'a CreateEncodingParams,
    consumer: &'a C,
    pairing_declaration: PairingDeclaration,
}

impl<P, C> IRandomSourceConsumer for CaseAtRandomSource<'_, P, C>
where
    P: IPairingArithmetic + IPairingReference,
    C: IEncodingConsumerCaseConsumer,
{
    type Output = EncodingConsumerCaseReturn<C::Output>;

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
            Err(error) => Err(EncodingConsumerCaseErrorReturn::Encoding(error)),
        }
    }
}

struct CaseAtHashToScalar<'a, P: IPairingArithmetic, C>
where
    C: IEncodingConsumerCaseConsumer,
{
    pairing: &'a P,
    random_source: &'a CreateRandomSourceParams,
    encoding: &'a CreateEncodingParams,
    consumer: &'a C,
    pairing_declaration: PairingDeclaration,
}

impl<P, C> IHashToScalarConsumer<P::Scalar> for CaseAtHashToScalar<'_, P, C>
where
    P: IPairingArithmetic + IPairingReference,
    C: IEncodingConsumerCaseConsumer,
{
    type Output = EncodingConsumerCaseReturn<C::Output>;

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
                    consumer: self.consumer,
                    pairing_declaration: self.pairing_declaration,
                },
                Default::default(),
            ),
            CreateRandomSourceParams {
                kind: self.random_source.kind,
            },
            build_create_random_source_payload(Default::default()),
        ) {
            Ok(success) => success.output,
            Err(error) => Err(EncodingConsumerCaseErrorReturn::RandomSource(error)),
        }
    }
}

struct CaseAtPairing<'a, C>
where
    C: IEncodingConsumerCaseConsumer,
{
    hash_to_scalar: &'a CreateHashToScalarParams,
    random_source: &'a CreateRandomSourceParams,
    encoding: &'a CreateEncodingParams,
    consumer: &'a C,
}

impl<C: IEncodingConsumerCaseConsumer> IPairingConsumer for CaseAtPairing<'_, C> {
    type Output = EncodingConsumerCaseReturn<C::Output>;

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
            Err(error) => Err(EncodingConsumerCaseErrorReturn::HashToScalar(error)),
        }
    }
}

pub fn run_encoding_consumer_case<C: IEncodingConsumerCaseConsumer>(
    deps: &EncodingConsumerCaseDeps<C>,
    params: EncodingConsumerCaseParams,
    _payload: EncodingConsumerCasePayload,
) -> EncodingConsumerCaseReturn<C::Output> {
    let _: RunEncodingConsumerCaseFn<C> = run_encoding_consumer_case;
    match create_pairing(
        &build_create_pairing_deps(
            CaseAtPairing {
                hash_to_scalar: &params.hash_to_scalar,
                random_source: &params.random_source,
                encoding: &params.encoding,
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
        Err(error) => Err(EncodingConsumerCaseErrorReturn::Pairing(error)),
    }
}
