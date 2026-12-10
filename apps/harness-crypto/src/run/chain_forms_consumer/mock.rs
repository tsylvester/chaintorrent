#![cfg(any(test, feature = "mocks"))]
#![allow(dead_code, clippy::too_many_arguments)]

use core::num::NonZeroU32;
use encoding::{
    CanonicalFieldValue, EncodingDeclaration, IEncoderAdapter, build_encoding_declaration,
    mock_type_name,
};
use pairing::{
    IPairingArithmetic, IPairingReference, PairingDeclaration, build_pairing_declaration,
};
use proof::{
    DELIVERY_STATEMENT_VERSION_ONE, DeliveryProofConcrete, DeliveryStatementVersionIdentifier,
    MockIDeliveryProofAdapterFailureMode, build_delivery_proof_concrete,
};
use random::IRandomSourceAdapter;

use chain::{
    ChainSelection, ChainSelectionOverrides, DECLARED_CHAIN_MEMBERS, ICreateChainAdapter,
    build_chain_selection,
};
use encoding::{
    ConsumeEncodingParams, ConsumeEncodingPayload, CreateEncodingDepsOverrides,
    CreateEncodingParams, IDecoderAdapter, IEncodingConsumer, build_create_encoding_deps,
    build_create_encoding_params, build_create_encoding_payload, create_encoding,
    lookup_encoding_declaration,
};
use envelope::{
    EnvelopeAlgebra, ICreateKeyAgreementAdapter, ILookupEnvelopeDeclarationAdapter,
    KeyAgreementConcrete, MockIKeyAgreementAdapterFailureMode,
};
use hash_to_scalar::{
    ConsumeHashToScalarParams, ConsumeHashToScalarPayload, CreateHashToScalarDepsOverrides,
    CreateHashToScalarParams, IHashToScalarAdapter, IHashToScalarConsumer,
    build_create_hash_to_scalar_deps, build_create_hash_to_scalar_params,
    build_create_hash_to_scalar_payload, create_hash_to_scalar, lookup_hash_to_scalar_declaration,
};
use kem::{ICreateKemAdapter, IdentityScope, KemConcrete};
use pairing::{
    ADMIT_PAIRING_COMPOSITION_DEPS, ConsumePairingParams, ConsumePairingPayload,
    CreatePairingParams, IPairingConsumer, admit_pairing_composition, build_create_pairing_deps,
    build_create_pairing_params, build_create_pairing_payload, create_pairing,
    lookup_pairing_declaration,
};
use proof::ICreateDeliveryProofAdapter;
use random::{
    ConsumeRandomSourceParams, ConsumeRandomSourcePayload, CreateRandomSourceParams,
    CreateRandomSourcePayload, IRandomSourceConsumer, build_create_random_source_deps,
    build_create_random_source_params, create_random_source,
};

use super::interface::{
    ChainFormsConsumer, ChainFormsConsumerCaseDeps, ChainFormsConsumerCaseErrorReturn,
    ChainFormsConsumerCaseParams, ChainFormsConsumerCasePayload, ChainFormsConsumerCaseReturn,
    ChainFormsConsumerCaseSuccessReturn, ChainFormsConsumerConstructorParams,
    ConsumeChainFormsConsumerCaseParams, ConsumeChainFormsConsumerCasePayload,
    IChainFormsConsumerCaseConsumer, RunChainFormsConsumerCaseFn,
};
use crate::config::provides::{
    AdmittedGenerate, AdmittedIdentities, AdmittedKem, AdmittedKemOverrides, AdmittedKeyAgreement,
    AdmittedKeyAgreementOverrides, AdmittedStatements, AdmittedVerifier, build_admitted_kem,
    build_admitted_key_agreement,
};
use crate::delivery::provides::{IMintAdapter, ITransferAdapter};
use crate::generate::provides::{
    GenerateConcrete, GenerateSelection, IAdmitGenerateCompositionAdapter, ICreateGenerateAdapter,
    ILookupGenerateDeclarationAdapter, build_create_generate_params,
};
use crate::measure::provides::IMeasureAdapter;
use crate::run::provides::IAdmitContextsAdapter;
use crate::verifier::provides::{
    IAdmitVerifierCompositionAdapter, ICreateVerifierAdapter, MockIVerifierAdapterFailureMode,
    VerifierConcrete, VerifierConcreteKind,
};

#[derive(Default)]
pub struct ChainFormsConsumerConstructorParamsOverrides {
    pub pairing_declaration: Option<PairingDeclaration>,
    pub encoding_declaration: Option<EncodingDeclaration>,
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

pub fn build_chain_forms_consumer_constructor_params<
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
    Cc: ICreateChainAdapter,
>(
    pairing: &'a P,
    hash_to_scalar: &'a H,
    encoder: &'a E,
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
    statements: &'a AdmittedStatements,
    identities: &'a AdmittedIdentities,
    overrides: ChainFormsConsumerConstructorParamsOverrides,
) -> ChainFormsConsumerConstructorParams<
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
    Cc,
> {
    let pairing_declaration = match overrides.pairing_declaration {
        Some(value) => value,
        None => build_pairing_declaration(Default::default()),
    };
    let encoding_declaration = match overrides.encoding_declaration {
        Some(value) => value,
        None => build_encoding_declaration(mock_type_name, Default::default()),
    };
    let chain = match overrides.chain {
        Some(value) => value,
        None => build_chain_selection(DECLARED_CHAIN_MEMBERS[0], ChainSelectionOverrides),
    };
    let kem = match overrides.kem {
        Some(value) => value,
        None => build_admitted_kem(AdmittedKemOverrides {
            concrete: Some(KemConcrete::Mock),
            scope: Some(IdentityScope::Entitlement),
        }),
    };
    let key_agreement = match overrides.key_agreement {
        Some(value) => value,
        None => build_admitted_key_agreement(AdmittedKeyAgreementOverrides {
            concrete: Some(KeyAgreementConcrete::Mock(
                MockIKeyAgreementAdapterFailureMode::NoFailure,
            )),
            algebra: Some(EnvelopeAlgebra::PairingElGamal),
        }),
    };
    let delivery_proof = match overrides.delivery_proof {
        Some(value) => value,
        None => build_delivery_proof_concrete(
            DeliveryProofConcrete::Mock(MockIDeliveryProofAdapterFailureMode::NoFailure),
            Default::default(),
        ),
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

    ChainFormsConsumerConstructorParams {
        pairing,
        hash_to_scalar,
        encoder,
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
        pairing_declaration,
        encoding_declaration,
        statements,
        identities,
        chain,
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

pub fn build_chain_forms_consumer<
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
    Cc: ICreateChainAdapter,
>(
    pairing: &'a P,
    hash_to_scalar: &'a H,
    encoder: &'a E,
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
    statements: &'a AdmittedStatements,
    identities: &'a AdmittedIdentities,
    overrides: ChainFormsConsumerConstructorParamsOverrides,
) -> ChainFormsConsumer<'a, P, H, E, R, M, T, Me, Lg, Av, Ag, Cg, Cv, Le, Cd, Ck, Ac, Ckm, Cc> {
    let Ok(consumer) = ChainFormsConsumer::try_new(build_chain_forms_consumer_constructor_params(
        pairing,
        hash_to_scalar,
        encoder,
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
        statements,
        identities,
        overrides,
    ));
    consumer
}

#[derive(Default)]
pub struct ChainFormsConsumerCaseDepsOverrides;

pub fn build_chain_forms_consumer_case_deps<C: IChainFormsConsumerCaseConsumer>(
    consumer: C,
    _overrides: ChainFormsConsumerCaseDepsOverrides,
) -> ChainFormsConsumerCaseDeps<C> {
    ChainFormsConsumerCaseDeps { consumer }
}

#[derive(Default)]
pub struct ChainFormsConsumerCaseParamsOverrides {
    pub pairing: Option<CreatePairingParams>,
    pub hash_to_scalar: Option<CreateHashToScalarParams>,
    pub encoding: Option<CreateEncodingParams>,
    pub random_source: Option<CreateRandomSourceParams>,
}

pub fn build_chain_forms_consumer_case_params(
    overrides: ChainFormsConsumerCaseParamsOverrides,
) -> ChainFormsConsumerCaseParams {
    let pairing = match overrides.pairing {
        Some(value) => value,
        None => build_create_pairing_params(Default::default()),
    };
    let hash_to_scalar = match overrides.hash_to_scalar {
        Some(value) => value,
        None => build_create_hash_to_scalar_params(Default::default()),
    };
    let encoding = match overrides.encoding {
        Some(value) => value,
        None => build_create_encoding_params(Default::default()),
    };
    let random_source = match overrides.random_source {
        Some(value) => value,
        None => build_create_random_source_params(Default::default()),
    };
    ChainFormsConsumerCaseParams {
        pairing,
        hash_to_scalar,
        encoding,
        random_source,
    }
}

#[derive(Default)]
pub struct ChainFormsConsumerCasePayloadOverrides;

pub fn build_chain_forms_consumer_case_payload(
    _overrides: ChainFormsConsumerCasePayloadOverrides,
) -> ChainFormsConsumerCasePayload {
    ChainFormsConsumerCasePayload
}

#[derive(Default)]
pub struct ConsumeChainFormsConsumerCaseParamsOverrides;

pub fn build_consume_chain_forms_consumer_case_params(
    _overrides: ConsumeChainFormsConsumerCaseParamsOverrides,
) -> ConsumeChainFormsConsumerCaseParams {
    ConsumeChainFormsConsumerCaseParams
}

#[derive(Default)]
pub struct ConsumeChainFormsConsumerCasePayloadOverrides;

pub fn build_consume_chain_forms_consumer_case_payload<'a, P, H, E, R>(
    pairing: &'a P,
    pairing_declaration: PairingDeclaration,
    hash_to_scalar: &'a H,
    encoder: &'a E,
    decoder: &'a E,
    encoding_declaration: EncodingDeclaration,
    random: &'a R,
    _overrides: ConsumeChainFormsConsumerCasePayloadOverrides,
) -> ConsumeChainFormsConsumerCasePayload<'a, P, H, E, R>
where
    P: IPairingArithmetic + IPairingReference,
    H: IHashToScalarAdapter<P::Scalar>,
    E: IEncoderAdapter + IDecoderAdapter,
    R: IRandomSourceAdapter,
{
    ConsumeChainFormsConsumerCasePayload {
        pairing,
        hash_to_scalar,
        encoder,
        decoder,
        random,
        pairing_declaration,
        encoding_declaration,
    }
}

#[derive(Default)]
pub struct ChainFormsConsumerCaseSuccessReturnOverrides;

pub fn build_chain_forms_consumer_case_success_return<O>(
    output: O,
    _overrides: ChainFormsConsumerCaseSuccessReturnOverrides,
) -> ChainFormsConsumerCaseSuccessReturn<O> {
    ChainFormsConsumerCaseSuccessReturn { output }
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

struct CaseAtEncoding<'a, P: IPairingArithmetic, H, R, C>
where
    C: IChainFormsConsumerCaseConsumer,
{
    pairing: &'a P,
    hash_to_scalar: &'a H,
    random: &'a R,
    consumer: &'a C,
    pairing_declaration: PairingDeclaration,
}

impl<'a, P, H, R, C> IEncodingConsumer for CaseAtEncoding<'a, P, H, R, C>
where
    P: IPairingArithmetic + IPairingReference,
    H: IHashToScalarAdapter<P::Scalar>,
    R: IRandomSourceAdapter,
    C: IChainFormsConsumerCaseConsumer,
{
    type Output = ChainFormsConsumerCaseReturn<C::Output>;

    fn consume_encoding<E: IEncoderAdapter + IDecoderAdapter>(
        &self,
        _params: ConsumeEncodingParams,
        payload: ConsumeEncodingPayload<E>,
    ) -> Self::Output {
        let output = self.consumer.consume_chain_forms_consumer_case(
            build_consume_chain_forms_consumer_case_params(Default::default()),
            build_consume_chain_forms_consumer_case_payload(
                self.pairing,
                self.pairing_declaration,
                self.hash_to_scalar,
                &payload.adapter,
                &payload.adapter,
                copy_encoding_declaration(&payload.declaration),
                self.random,
                Default::default(),
            ),
        );
        Ok(build_chain_forms_consumer_case_success_return(
            output,
            Default::default(),
        ))
    }
}

struct CaseAtRandomSource<'a, P: IPairingArithmetic, H, C>
where
    C: IChainFormsConsumerCaseConsumer,
{
    pairing: &'a P,
    hash_to_scalar: &'a H,
    encoding: &'a CreateEncodingParams,
    consumer: &'a C,
    pairing_declaration: PairingDeclaration,
}

impl<P, H, C> IRandomSourceConsumer for CaseAtRandomSource<'_, P, H, C>
where
    P: IPairingArithmetic + IPairingReference,
    H: IHashToScalarAdapter<P::Scalar>,
    C: IChainFormsConsumerCaseConsumer,
{
    type Output = ChainFormsConsumerCaseReturn<C::Output>;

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
            Err(error) => Err(ChainFormsConsumerCaseErrorReturn::Encoding(error)),
        }
    }
}

struct CaseAtHashToScalar<'a, P: IPairingArithmetic, C>
where
    C: IChainFormsConsumerCaseConsumer,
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
    C: IChainFormsConsumerCaseConsumer,
{
    type Output = ChainFormsConsumerCaseReturn<C::Output>;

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
            CreateRandomSourcePayload,
        ) {
            Ok(success) => success.output,
            Err(error) => Err(ChainFormsConsumerCaseErrorReturn::RandomSource(error)),
        }
    }
}

struct CaseAtPairing<'a, C>
where
    C: IChainFormsConsumerCaseConsumer,
{
    hash_to_scalar: &'a CreateHashToScalarParams,
    random_source: &'a CreateRandomSourceParams,
    encoding: &'a CreateEncodingParams,
    consumer: &'a C,
}

impl<C: IChainFormsConsumerCaseConsumer> IPairingConsumer for CaseAtPairing<'_, C> {
    type Output = ChainFormsConsumerCaseReturn<C::Output>;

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
            Err(error) => Err(ChainFormsConsumerCaseErrorReturn::HashToScalar(error)),
        }
    }
}

pub fn run_chain_forms_consumer_case<C: IChainFormsConsumerCaseConsumer>(
    deps: &ChainFormsConsumerCaseDeps<C>,
    params: ChainFormsConsumerCaseParams,
    _payload: ChainFormsConsumerCasePayload,
) -> ChainFormsConsumerCaseReturn<C::Output> {
    let _: RunChainFormsConsumerCaseFn<C> = run_chain_forms_consumer_case;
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
        Err(error) => Err(ChainFormsConsumerCaseErrorReturn::Pairing(error)),
    }
}
