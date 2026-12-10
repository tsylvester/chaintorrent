#![allow(dead_code, clippy::too_many_arguments)]

use chain::{
    AdmitChainCompositionFn, ChainDeclaration, ChainDeclarationOverrides, ChainMemberIdentifier,
    ConsumeChainParams, ConsumeChainPayload, CreateChainDepsOverrides, CreateChainParams,
    CreateChainPayload, IChainAdapter, IChainConsumer, IEntitlementStateAdapter,
    admit_chain_composition, build_chain_declaration, build_create_chain_deps,
    build_create_chain_params, create_chain, lookup_chain_declaration,
};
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
use kem::KemConcrete;
use pairing::{
    ADMIT_PAIRING_COMPOSITION_DEPS, ConsumePairingParams, ConsumePairingPayload,
    CreatePairingParams, IPairingArithmetic, IPairingConsumer, IPairingReference,
    PairingDeclaration, admit_pairing_composition, build_create_pairing_deps,
    build_create_pairing_params, build_create_pairing_payload, build_pairing_declaration,
    create_pairing, lookup_pairing_declaration,
};
use proof::{
    DELIVERY_STATEMENT_VERSION_ONE, DeliveryContext, DeliveryProofConcrete,
    DeliveryStatementVersionIdentifier, ICreateDeliveryProofAdapter, MintPurpose, TransferPurpose,
    build_create_delivery_proof_params,
};
use random::{
    ConsumeRandomSourceParams, ConsumeRandomSourcePayload, CreateRandomSourceParams,
    CreateRandomSourcePayload, IRandomSourceAdapter, IRandomSourceConsumer,
    build_create_random_source_deps, build_create_random_source_params, create_random_source,
};

use super::interface::{
    ConsumeKemConsumerCaseParams, ConsumeKemConsumerCasePayload, IKemConsumerCaseConsumer,
    KemConsumer, KemConsumerCaseDeps, KemConsumerCaseErrorReturn, KemConsumerCaseParams,
    KemConsumerCasePayload, KemConsumerCaseReturn, KemConsumerCaseSuccessReturn,
    KemConsumerChainFormsCaseParams, KemConsumerConstructorParams, PairedIdentities,
    RunKemConsumerCaseFn,
};
use crate::config::provides::{
    AdmittedGenerate, AdmittedIdentities, AdmittedKeyAgreement, AdmittedVerifier,
};
use crate::delivery::provides::{AdmittedKemIdentity, IMintAdapter, ITransferAdapter};
use crate::generate::provides::{
    GenerateConcrete, GenerateSelection, IAdmitGenerateCompositionAdapter, ICreateGenerateAdapter,
    ILookupGenerateDeclarationAdapter, build_create_generate_params,
};
use crate::measure::provides::IMeasureAdapter;
use crate::verifier::provides::{
    IAdmitVerifierCompositionAdapter, ICreateVerifierAdapter, MockIVerifierAdapterFailureMode,
    VerifierConcrete, VerifierConcreteKind,
};

#[derive(Default)]
pub struct KemConsumerConstructorParamsOverrides {
    pub pairing_declaration: Option<PairingDeclaration>,
    pub chain_declaration: Option<ChainDeclaration>,
    pub encoding_declaration: Option<EncodingDeclaration>,
    pub chain_forms_declaration: Option<ChainFormsDeclaration>,
    pub kem_concrete: Option<KemConcrete>,
    pub key_agreement: Option<AdmittedKeyAgreement>,
    pub delivery_proof: Option<DeliveryProofConcrete>,
    pub generate: Option<AdmittedGenerate>,
    pub verifier: Option<AdmittedVerifier>,
    pub deployment_record: Option<Option<CanonicalFieldValue>>,
    pub statement_version: Option<DeliveryStatementVersionIdentifier>,
    pub iterations: Option<NonZeroU32>,
}

pub fn build_kem_consumer_constructor_params<
    'a,
    P: IPairingArithmetic + IPairingReference,
    C,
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
>(
    pairing: &'a P,
    chain: &'a C,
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
    mint: DeliveryContext<F, MintPurpose>,
    transfer: DeliveryContext<F, TransferPurpose>,
    identities: &'a AdmittedIdentities,
    overrides: KemConsumerConstructorParamsOverrides,
) -> KemConsumerConstructorParams<'a, P, C, H, E, R, M, T, Me, Lg, Av, Ag, Cg, Cv, Le, Cd, Ck, F>
where
    C: IChainAdapter + IEntitlementStateAdapter<Forms = F>,
{
    let generate_params = build_create_generate_params(Default::default());
    KemConsumerConstructorParams {
        pairing,
        chain,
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
        pairing_declaration: overrides
            .pairing_declaration
            .unwrap_or_else(|| build_pairing_declaration(Default::default())),
        chain_declaration: overrides.chain_declaration.unwrap_or_else(|| {
            build_chain_declaration(ChainDeclarationOverrides {
                identifier: Some(ChainMemberIdentifier::Base),
                ..Default::default()
            })
        }),
        encoding_declaration: overrides
            .encoding_declaration
            .unwrap_or_else(|| build_encoding_declaration(mock_type_name, Default::default())),
        chain_forms_declaration: overrides
            .chain_forms_declaration
            .unwrap_or_else(|| build_chain_forms_declaration(Default::default())),
        kem_concrete: overrides.kem_concrete.unwrap_or(KemConcrete::Mock),
        mint,
        transfer,
        identities,
        key_agreement: overrides.key_agreement.unwrap_or(AdmittedKeyAgreement {
            concrete: KeyAgreementConcrete::Mock(MockIKeyAgreementAdapterFailureMode::NoFailure),
            algebra: EnvelopeAlgebra::PairingElGamal,
        }),
        delivery_proof: overrides
            .delivery_proof
            .unwrap_or_else(|| build_create_delivery_proof_params(Default::default()).concrete),
        generate: overrides.generate.unwrap_or_else(|| {
            let concrete: GenerateSelection = generate_params.concrete;
            AdmittedGenerate {
                concrete,
                identifier: GenerateConcrete::Mock,
                kinds: generate_params.kinds,
            }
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

#[derive(Default)]
pub struct PairedIdentitiesOverrides;

pub fn build_paired_identities<'a>(
    proof_identity: AdmittedKemIdentity<'a>,
    identities: Vec<AdmittedKemIdentity<'a>>,
    _overrides: PairedIdentitiesOverrides,
) -> PairedIdentities<'a> {
    PairedIdentities {
        proof_identity,
        identities,
    }
}

pub fn build_kem_consumer<
    'a,
    P: IPairingArithmetic + IPairingReference,
    C,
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
>(
    pairing: &'a P,
    chain: &'a C,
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
    mint: DeliveryContext<F, MintPurpose>,
    transfer: DeliveryContext<F, TransferPurpose>,
    identities: &'a AdmittedIdentities,
    overrides: KemConsumerConstructorParamsOverrides,
) -> KemConsumer<'a, P, C, H, E, R, M, T, Me, Lg, Av, Ag, Cg, Cv, Le, Cd, Ck, F>
where
    C: IChainAdapter + IEntitlementStateAdapter<Forms = F>,
{
    let Ok(consumer) = KemConsumer::try_new(build_kem_consumer_constructor_params(
        pairing,
        chain,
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
        mint,
        transfer,
        identities,
        overrides,
    ));
    consumer
}

#[derive(Default)]
pub struct KemConsumerChainFormsCaseParamsOverrides {
    pub concrete: Option<ChainFormsConcrete>,
    pub identifier: Option<ChainFormsIdentifier>,
}

pub fn build_kem_consumer_chain_forms_case_params(
    overrides: KemConsumerChainFormsCaseParamsOverrides,
) -> KemConsumerChainFormsCaseParams {
    KemConsumerChainFormsCaseParams {
        concrete: overrides.concrete.unwrap_or(ChainFormsConcrete::Mock),
        identifier: overrides.identifier.unwrap_or(ChainFormsIdentifier::EvmV1),
    }
}

#[derive(Default)]
pub struct KemConsumerCaseDepsOverrides;

pub fn build_kem_consumer_case_deps<C: IKemConsumerCaseConsumer>(
    consumer: C,
    _overrides: KemConsumerCaseDepsOverrides,
) -> KemConsumerCaseDeps<C> {
    KemConsumerCaseDeps { consumer }
}

#[derive(Default)]
pub struct KemConsumerCaseParamsOverrides {
    pub pairing: Option<CreatePairingParams>,
    pub hash_to_scalar: Option<CreateHashToScalarParams>,
    pub encoding: Option<CreateEncodingParams>,
    pub chain_forms: Option<KemConsumerChainFormsCaseParams>,
    pub chain: Option<CreateChainParams>,
    pub random_source: Option<CreateRandomSourceParams>,
}

pub fn build_kem_consumer_case_params(
    overrides: KemConsumerCaseParamsOverrides,
) -> KemConsumerCaseParams {
    KemConsumerCaseParams {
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
            .unwrap_or_else(|| build_kem_consumer_chain_forms_case_params(Default::default())),
        chain: overrides
            .chain
            .unwrap_or_else(|| build_create_chain_params(Default::default())),
        random_source: overrides
            .random_source
            .unwrap_or_else(|| build_create_random_source_params(Default::default())),
    }
}

#[derive(Default)]
pub struct KemConsumerCasePayloadOverrides;

pub fn build_kem_consumer_case_payload(
    _overrides: KemConsumerCasePayloadOverrides,
) -> KemConsumerCasePayload {
    KemConsumerCasePayload
}

#[derive(Default)]
pub struct ConsumeKemConsumerCaseParamsOverrides;

pub fn build_consume_kem_consumer_case_params(
    _overrides: ConsumeKemConsumerCaseParamsOverrides,
) -> ConsumeKemConsumerCaseParams {
    ConsumeKemConsumerCaseParams
}

#[derive(Default)]
pub struct ConsumeKemConsumerCasePayloadOverrides;

pub fn build_consume_kem_consumer_case_payload<
    'a,
    P: IPairingArithmetic + IPairingReference,
    C: IChainAdapter,
    H: IHashToScalarAdapter<P::Scalar>,
    E: IEncoderAdapter + IDecoderAdapter,
    R: IRandomSourceAdapter,
>(
    pairing: &'a P,
    chain: &'a C,
    hash_to_scalar: &'a H,
    encoder: &'a E,
    decoder: &'a E,
    random: &'a R,
    pairing_declaration: PairingDeclaration,
    chain_declaration: ChainDeclaration,
    encoding_declaration: EncodingDeclaration,
    chain_forms_declaration: ChainFormsDeclaration,
    _overrides: ConsumeKemConsumerCasePayloadOverrides,
) -> ConsumeKemConsumerCasePayload<'a, P, C, H, E, R> {
    ConsumeKemConsumerCasePayload {
        pairing,
        chain,
        hash_to_scalar,
        encoder,
        decoder,
        random,
        pairing_declaration,
        chain_declaration,
        encoding_declaration,
        chain_forms_declaration,
    }
}

#[derive(Default)]
pub struct KemConsumerCaseSuccessReturnOverrides;

pub fn build_kem_consumer_case_success_return<O>(
    output: O,
    _overrides: KemConsumerCaseSuccessReturnOverrides,
) -> KemConsumerCaseSuccessReturn<O> {
    KemConsumerCaseSuccessReturn { output }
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

struct CaseAtChain<'a, P: IPairingArithmetic, H, E, R, C>
where
    C: IKemConsumerCaseConsumer,
{
    pairing: &'a P,
    hash_to_scalar: &'a H,
    encoder: &'a E,
    decoder: &'a E,
    random: &'a R,
    consumer: &'a C,
    pairing_declaration: PairingDeclaration,
    encoding_declaration: EncodingDeclaration,
    chain_forms_declaration: ChainFormsDeclaration,
}

impl<'a, P, H, E, R, C> IChainConsumer for CaseAtChain<'a, P, H, E, R, C>
where
    P: IPairingArithmetic + IPairingReference,
    H: IHashToScalarAdapter<P::Scalar>,
    E: IEncoderAdapter + IDecoderAdapter,
    R: IRandomSourceAdapter,
    C: IKemConsumerCaseConsumer,
{
    type Output = KemConsumerCaseReturn<C::Output>;

    fn consume_chain<Ch: IChainAdapter>(
        &self,
        _params: ConsumeChainParams,
        payload: ConsumeChainPayload<Ch>,
    ) -> Self::Output {
        let output = self.consumer.consume_kem_consumer_case(
            build_consume_kem_consumer_case_params(Default::default()),
            build_consume_kem_consumer_case_payload(
                self.pairing,
                &payload.adapter,
                self.hash_to_scalar,
                self.encoder,
                self.decoder,
                self.random,
                self.pairing_declaration,
                payload.declaration,
                copy_encoding_declaration(&self.encoding_declaration),
                self.chain_forms_declaration,
                Default::default(),
            ),
        );
        Ok(build_kem_consumer_case_success_return(
            output,
            Default::default(),
        ))
    }
}

struct CaseAtChainForms<'a, P: IPairingArithmetic, H, E, R, C>
where
    C: IKemConsumerCaseConsumer,
{
    pairing: &'a P,
    hash_to_scalar: &'a H,
    encoder: &'a E,
    decoder: &'a E,
    random: &'a R,
    chain: &'a CreateChainParams,
    consumer: &'a C,
    pairing_declaration: PairingDeclaration,
    encoding_declaration: EncodingDeclaration,
}

impl<'a, P, H, E, R, C> IChainFormsConsumer for CaseAtChainForms<'a, P, H, E, R, C>
where
    P: IPairingArithmetic + IPairingReference,
    H: IHashToScalarAdapter<P::Scalar>,
    E: IEncoderAdapter + IDecoderAdapter,
    R: IRandomSourceAdapter,
    C: IKemConsumerCaseConsumer,
{
    type Output = KemConsumerCaseReturn<C::Output>;

    fn consume_chain_forms<F: IChainForms>(
        &self,
        _params: ConsumeChainFormsParams,
        payload: ConsumeChainFormsPayload<F>,
    ) -> Self::Output {
        let admit_chain_composition_fn: AdmitChainCompositionFn = admit_chain_composition;
        match create_chain::<F, _>(
            &build_create_chain_deps(
                admit_chain_composition_fn,
                CaseAtChain {
                    pairing: self.pairing,
                    hash_to_scalar: self.hash_to_scalar,
                    encoder: self.encoder,
                    decoder: self.decoder,
                    random: self.random,
                    consumer: self.consumer,
                    pairing_declaration: self.pairing_declaration,
                    encoding_declaration: copy_encoding_declaration(&self.encoding_declaration),
                    chain_forms_declaration: payload.declaration,
                },
                CreateChainDepsOverrides {
                    lookup_chain_declaration: Some(lookup_chain_declaration),
                },
            ),
            self.chain.clone(),
            CreateChainPayload {
                forms: &payload.declaration,
            },
        ) {
            Ok(success) => success.output,
            Err(error) => Err(KemConsumerCaseErrorReturn::Chain(error)),
        }
    }
}

struct CaseAtEncoding<'a, P: IPairingArithmetic, H, R, C>
where
    C: IKemConsumerCaseConsumer,
{
    pairing: &'a P,
    hash_to_scalar: &'a H,
    random: &'a R,
    chain_forms: &'a KemConsumerChainFormsCaseParams,
    chain: &'a CreateChainParams,
    consumer: &'a C,
    pairing_declaration: PairingDeclaration,
}

impl<'a, P, H, R, C> IEncodingConsumer for CaseAtEncoding<'a, P, H, R, C>
where
    P: IPairingArithmetic + IPairingReference,
    H: IHashToScalarAdapter<P::Scalar>,
    R: IRandomSourceAdapter,
    C: IKemConsumerCaseConsumer,
{
    type Output = KemConsumerCaseReturn<C::Output>;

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
                    chain: self.chain,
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
            Err(error) => Err(KemConsumerCaseErrorReturn::ChainForms(error)),
        }
    }
}

struct CaseAtRandomSource<'a, P: IPairingArithmetic, H, C>
where
    C: IKemConsumerCaseConsumer,
{
    pairing: &'a P,
    hash_to_scalar: &'a H,
    encoding: &'a CreateEncodingParams,
    chain_forms: &'a KemConsumerChainFormsCaseParams,
    chain: &'a CreateChainParams,
    consumer: &'a C,
    pairing_declaration: PairingDeclaration,
}

impl<P, H, C> IRandomSourceConsumer for CaseAtRandomSource<'_, P, H, C>
where
    P: IPairingArithmetic + IPairingReference,
    H: IHashToScalarAdapter<P::Scalar>,
    C: IKemConsumerCaseConsumer,
{
    type Output = KemConsumerCaseReturn<C::Output>;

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
                    chain: self.chain,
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
            Err(error) => Err(KemConsumerCaseErrorReturn::Encoding(error)),
        }
    }
}

struct CaseAtHashToScalar<'a, P: IPairingArithmetic, C>
where
    C: IKemConsumerCaseConsumer,
{
    pairing: &'a P,
    random_source: &'a CreateRandomSourceParams,
    encoding: &'a CreateEncodingParams,
    chain_forms: &'a KemConsumerChainFormsCaseParams,
    chain: &'a CreateChainParams,
    consumer: &'a C,
    pairing_declaration: PairingDeclaration,
}

impl<P, C> IHashToScalarConsumer<P::Scalar> for CaseAtHashToScalar<'_, P, C>
where
    P: IPairingArithmetic + IPairingReference,
    C: IKemConsumerCaseConsumer,
{
    type Output = KemConsumerCaseReturn<C::Output>;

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
                    chain: self.chain,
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
            Err(error) => Err(KemConsumerCaseErrorReturn::RandomSource(error)),
        }
    }
}

struct CaseAtPairing<'a, C>
where
    C: IKemConsumerCaseConsumer,
{
    hash_to_scalar: &'a CreateHashToScalarParams,
    random_source: &'a CreateRandomSourceParams,
    encoding: &'a CreateEncodingParams,
    chain_forms: &'a KemConsumerChainFormsCaseParams,
    chain: &'a CreateChainParams,
    consumer: &'a C,
}

impl<C: IKemConsumerCaseConsumer> IPairingConsumer for CaseAtPairing<'_, C> {
    type Output = KemConsumerCaseReturn<C::Output>;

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
                    chain: self.chain,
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
            Err(error) => Err(KemConsumerCaseErrorReturn::HashToScalar(error)),
        }
    }
}

pub fn run_kem_consumer_case<C: IKemConsumerCaseConsumer>(
    deps: &KemConsumerCaseDeps<C>,
    params: KemConsumerCaseParams,
    _payload: KemConsumerCasePayload,
) -> KemConsumerCaseReturn<C::Output> {
    let _: RunKemConsumerCaseFn<C> = run_kem_consumer_case;
    match create_pairing(
        &build_create_pairing_deps(
            CaseAtPairing {
                hash_to_scalar: &params.hash_to_scalar,
                random_source: &params.random_source,
                encoding: &params.encoding,
                chain_forms: &params.chain_forms,
                chain: &params.chain,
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
        Err(error) => Err(KemConsumerCaseErrorReturn::Pairing(error)),
    }
}
