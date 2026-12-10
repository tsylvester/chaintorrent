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
    ILookupEnvelopeDeclarationAdapter, KeyAgreementConcrete, MockIKeyAgreementAdapterFailureMode,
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
    ICredentialKemAdapter, IKemConsumer, IdentityScope, KemConcrete, admit_kem_composition,
    build_create_kem_deps, build_create_kem_params, build_create_kem_payload, create_kem,
    lookup_kem_declaration,
};
use kem::{KemIdentity, SetupScope};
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
    ConsumeKeyAgreementConsumerCaseParams, ConsumeKeyAgreementConsumerCasePayload,
    IKeyAgreementConsumerCaseConsumer, KeyAgreementConsumer, KeyAgreementConsumerCaseDeps,
    KeyAgreementConsumerCaseErrorReturn, KeyAgreementConsumerCaseParams,
    KeyAgreementConsumerCasePayload, KeyAgreementConsumerCaseReturn,
    KeyAgreementConsumerCaseSuccessReturn, KeyAgreementConsumerChainFormsCaseParams,
    KeyAgreementConsumerConstructorParams, RunKeyAgreementConsumerCaseFn,
};
use crate::config::provides::{AdmittedGenerate, AdmittedVerifier};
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
pub struct KeyAgreementConsumerConstructorParamsOverrides {
    pub pairing_declaration: Option<PairingDeclaration>,
    pub chain_declaration: Option<ChainDeclaration>,
    pub encoding_declaration: Option<EncodingDeclaration>,
    pub chain_forms_declaration: Option<ChainFormsDeclaration>,
    pub kem_concrete: Option<KemConcrete>,
    pub key_agreement_concrete: Option<KeyAgreementConcrete>,
    pub delivery_proof: Option<DeliveryProofConcrete>,
    pub generate: Option<AdmittedGenerate>,
    pub verifier: Option<AdmittedVerifier>,
    pub deployment_record: Option<Option<CanonicalFieldValue>>,
    pub statement_version: Option<DeliveryStatementVersionIdentifier>,
    pub iterations: Option<NonZeroU32>,
}

pub fn build_key_agreement_consumer_constructor_params<
    'a,
    P: IPairingArithmetic + IPairingReference,
    C,
    H: IHashToScalarAdapter<P::Scalar>,
    E: IEncoderAdapter,
    R: IRandomSourceAdapter,
    K: ICredentialKemAdapter<Pairing = P>,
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
    F: IChainForms,
>(
    pairing: &'a P,
    chain: &'a C,
    hash_to_scalar: &'a H,
    encoder: &'a E,
    random: &'a R,
    kem: &'a K,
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
    mint: DeliveryContext<F, MintPurpose>,
    transfer: DeliveryContext<F, TransferPurpose>,
    identities: Vec<AdmittedKemIdentity<'a>>,
    proof_identity: AdmittedKemIdentity<'a>,
    overrides: KeyAgreementConsumerConstructorParamsOverrides,
) -> KeyAgreementConsumerConstructorParams<
    'a,
    P,
    C,
    H,
    E,
    R,
    K,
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
    F,
>
where
    C: IChainAdapter + IEntitlementStateAdapter<Forms = F>,
{
    let generate_params = build_create_generate_params(Default::default());
    KeyAgreementConsumerConstructorParams {
        pairing,
        chain,
        hash_to_scalar,
        encoder,
        random,
        kem,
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
        key_agreement_concrete: overrides.key_agreement_concrete.unwrap_or(
            KeyAgreementConcrete::Mock(MockIKeyAgreementAdapterFailureMode::NoFailure),
        ),
        mint,
        transfer,
        identities,
        proof_identity,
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

pub fn build_key_agreement_consumer<
    'a,
    P: IPairingArithmetic + IPairingReference,
    C,
    H: IHashToScalarAdapter<P::Scalar>,
    E: IEncoderAdapter,
    R: IRandomSourceAdapter,
    K: ICredentialKemAdapter<Pairing = P>,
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
    F: IChainForms,
>(
    pairing: &'a P,
    chain: &'a C,
    hash_to_scalar: &'a H,
    encoder: &'a E,
    random: &'a R,
    kem: &'a K,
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
    mint: DeliveryContext<F, MintPurpose>,
    transfer: DeliveryContext<F, TransferPurpose>,
    identities: Vec<AdmittedKemIdentity<'a>>,
    proof_identity: AdmittedKemIdentity<'a>,
    overrides: KeyAgreementConsumerConstructorParamsOverrides,
) -> KeyAgreementConsumer<'a, P, C, H, E, R, K, M, T, Me, Lg, Av, Ag, Cg, Cv, Le, Cd, F>
where
    C: IChainAdapter + IEntitlementStateAdapter<Forms = F>,
{
    let Ok(consumer) =
        KeyAgreementConsumer::try_new(build_key_agreement_consumer_constructor_params(
            pairing,
            chain,
            hash_to_scalar,
            encoder,
            random,
            kem,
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
            mint,
            transfer,
            identities,
            proof_identity,
            overrides,
        ));
    consumer
}

#[derive(Default)]
pub struct KeyAgreementConsumerChainFormsCaseParamsOverrides {
    pub concrete: Option<ChainFormsConcrete>,
    pub identifier: Option<ChainFormsIdentifier>,
}

pub fn build_key_agreement_consumer_chain_forms_case_params(
    overrides: KeyAgreementConsumerChainFormsCaseParamsOverrides,
) -> KeyAgreementConsumerChainFormsCaseParams {
    KeyAgreementConsumerChainFormsCaseParams {
        concrete: overrides.concrete.unwrap_or(ChainFormsConcrete::Mock),
        identifier: overrides.identifier.unwrap_or(ChainFormsIdentifier::EvmV1),
    }
}

#[derive(Default)]
pub struct KeyAgreementConsumerCaseDepsOverrides;

pub fn build_key_agreement_consumer_case_deps<C: IKeyAgreementConsumerCaseConsumer>(
    consumer: C,
    _overrides: KeyAgreementConsumerCaseDepsOverrides,
) -> KeyAgreementConsumerCaseDeps<C> {
    KeyAgreementConsumerCaseDeps { consumer }
}

#[derive(Default)]
pub struct KeyAgreementConsumerCaseParamsOverrides {
    pub pairing: Option<CreatePairingParams>,
    pub hash_to_scalar: Option<CreateHashToScalarParams>,
    pub encoding: Option<CreateEncodingParams>,
    pub chain_forms: Option<KeyAgreementConsumerChainFormsCaseParams>,
    pub chain: Option<CreateChainParams>,
    pub kem: Option<CreateKemParams>,
    pub random_source: Option<CreateRandomSourceParams>,
}

pub fn build_key_agreement_consumer_case_params(
    overrides: KeyAgreementConsumerCaseParamsOverrides,
) -> KeyAgreementConsumerCaseParams {
    KeyAgreementConsumerCaseParams {
        pairing: overrides
            .pairing
            .unwrap_or_else(|| build_create_pairing_params(Default::default())),
        hash_to_scalar: overrides
            .hash_to_scalar
            .unwrap_or_else(|| build_create_hash_to_scalar_params(Default::default())),
        encoding: overrides
            .encoding
            .unwrap_or_else(|| build_create_encoding_params(Default::default())),
        chain_forms: overrides.chain_forms.unwrap_or_else(|| {
            build_key_agreement_consumer_chain_forms_case_params(Default::default())
        }),
        chain: overrides
            .chain
            .unwrap_or_else(|| build_create_chain_params(Default::default())),
        kem: overrides
            .kem
            .unwrap_or_else(|| build_create_kem_params(Default::default())),
        random_source: overrides
            .random_source
            .unwrap_or_else(|| build_create_random_source_params(Default::default())),
    }
}

#[derive(Default)]
pub struct KeyAgreementConsumerCasePayloadOverrides<'a> {
    pub marker: core::marker::PhantomData<&'a ()>,
}

pub fn build_key_agreement_consumer_case_payload<'a>(
    canonicals: &'a [&'a [u8]],
    roots: &'a [&'a Root],
    _overrides: KeyAgreementConsumerCasePayloadOverrides<'a>,
) -> KeyAgreementConsumerCasePayload<'a> {
    KeyAgreementConsumerCasePayload { canonicals, roots }
}

#[derive(Default)]
pub struct ConsumeKeyAgreementConsumerCaseParamsOverrides;

pub fn build_consume_key_agreement_consumer_case_params(
    _overrides: ConsumeKeyAgreementConsumerCaseParamsOverrides,
) -> ConsumeKeyAgreementConsumerCaseParams {
    ConsumeKeyAgreementConsumerCaseParams
}

#[derive(Default)]
pub struct ConsumeKeyAgreementConsumerCasePayloadOverrides<'a> {
    pub marker: core::marker::PhantomData<&'a ()>,
}

pub fn build_consume_key_agreement_consumer_case_payload<
    'a,
    P: IPairingArithmetic + IPairingReference,
    C: IChainAdapter,
    H: IHashToScalarAdapter<P::Scalar>,
    E: IEncoderAdapter + IDecoderAdapter,
    R: IRandomSourceAdapter,
    K: ICredentialKemAdapter<Pairing = P>,
>(
    pairing: &'a P,
    chain: &'a C,
    hash_to_scalar: &'a H,
    encoder: &'a E,
    decoder: &'a E,
    random: &'a R,
    kem: &'a K,
    pairing_declaration: PairingDeclaration,
    chain_declaration: ChainDeclaration,
    encoding_declaration: EncodingDeclaration,
    chain_forms_declaration: ChainFormsDeclaration,
    kem_concrete: KemConcrete,
    identities: Vec<AdmittedKemIdentity<'a>>,
    _overrides: ConsumeKeyAgreementConsumerCasePayloadOverrides<'a>,
) -> ConsumeKeyAgreementConsumerCasePayload<'a, P, C, H, E, R, K> {
    ConsumeKeyAgreementConsumerCasePayload {
        pairing,
        chain,
        hash_to_scalar,
        encoder,
        decoder,
        random,
        kem,
        pairing_declaration,
        chain_declaration,
        encoding_declaration,
        chain_forms_declaration,
        kem_concrete,
        identities,
    }
}

#[derive(Default)]
pub struct KeyAgreementConsumerCaseSuccessReturnOverrides;

pub fn build_key_agreement_consumer_case_success_return<O>(
    output: O,
    _overrides: KeyAgreementConsumerCaseSuccessReturnOverrides,
) -> KeyAgreementConsumerCaseSuccessReturn<O> {
    KeyAgreementConsumerCaseSuccessReturn { output }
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

struct CaseAtKem<'a, P, Ch, H, E, R, C>
where
    C: IKeyAgreementConsumerCaseConsumer,
{
    pairing: &'a P,
    chain: &'a Ch,
    hash_to_scalar: &'a H,
    encoder: &'a E,
    decoder: &'a E,
    random: &'a R,
    kem: &'a CreateKemParams,
    case_payload: &'a KeyAgreementConsumerCasePayload<'a>,
    consumer: &'a C,
    pairing_declaration: PairingDeclaration,
    chain_declaration: ChainDeclaration,
    encoding_declaration: EncodingDeclaration,
    chain_forms_declaration: ChainFormsDeclaration,
}

impl<'a, P, Ch, H, E, R, C> IKemConsumer<P> for CaseAtKem<'a, P, Ch, H, E, R, C>
where
    P: IPairingArithmetic + IPairingReference,
    Ch: IChainAdapter,
    H: IHashToScalarAdapter<P::Scalar>,
    E: IEncoderAdapter + IDecoderAdapter,
    R: IRandomSourceAdapter,
    C: IKeyAgreementConsumerCaseConsumer,
{
    type Output = KeyAgreementConsumerCaseReturn<C::Output>;

    fn consume_kem<K: ICredentialKemAdapter<Pairing = P>>(
        &self,
        _params: ConsumeKemParams,
        payload: ConsumeKemPayload<K>,
    ) -> Self::Output {
        let identities: Vec<AdmittedKemIdentity<'a>> = match payload.scope() {
            IdentityScope::Entitlement => self
                .case_payload
                .canonicals
                .iter()
                .copied()
                .map(|canonical| AdmittedKemIdentity {
                    setup_scope: SetupScope::Entitlement,
                    identity: KemIdentity::Entitlement { canonical },
                })
                .collect(),
            IdentityScope::Asset => self
                .case_payload
                .roots
                .iter()
                .copied()
                .map(|root| AdmittedKemIdentity {
                    setup_scope: SetupScope::Asset { root },
                    identity: KemIdentity::Asset { root },
                })
                .collect(),
        };
        let output = self.consumer.consume_key_agreement_consumer_case(
            build_consume_key_agreement_consumer_case_params(Default::default()),
            build_consume_key_agreement_consumer_case_payload(
                self.pairing,
                self.chain,
                self.hash_to_scalar,
                self.encoder,
                self.decoder,
                self.random,
                &payload.adapter,
                self.pairing_declaration,
                self.chain_declaration,
                copy_encoding_declaration(&self.encoding_declaration),
                self.chain_forms_declaration,
                self.kem.concrete,
                identities,
                Default::default(),
            ),
        );
        Ok(build_key_agreement_consumer_case_success_return(
            output,
            Default::default(),
        ))
    }
}

struct CaseAtChain<'a, P, H, E, R, C>
where
    C: IKeyAgreementConsumerCaseConsumer,
{
    pairing: &'a P,
    hash_to_scalar: &'a H,
    encoder: &'a E,
    decoder: &'a E,
    random: &'a R,
    kem: &'a CreateKemParams,
    case_payload: &'a KeyAgreementConsumerCasePayload<'a>,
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
    C: IKeyAgreementConsumerCaseConsumer,
{
    type Output = KeyAgreementConsumerCaseReturn<C::Output>;

    fn consume_chain<Ch: IChainAdapter>(
        &self,
        _params: ConsumeChainParams,
        payload: ConsumeChainPayload<Ch>,
    ) -> Self::Output {
        match create_kem(
            &build_create_kem_deps(
                self.pairing,
                self.hash_to_scalar,
                CaseAtKem {
                    pairing: self.pairing,
                    chain: &payload.adapter,
                    hash_to_scalar: self.hash_to_scalar,
                    encoder: self.encoder,
                    decoder: self.decoder,
                    random: self.random,
                    kem: self.kem,
                    case_payload: self.case_payload,
                    consumer: self.consumer,
                    pairing_declaration: self.pairing_declaration,
                    chain_declaration: payload.declaration,
                    encoding_declaration: copy_encoding_declaration(&self.encoding_declaration),
                    chain_forms_declaration: self.chain_forms_declaration,
                },
                CreateKemDepsOverrides {
                    admit_kem_composition: Some(admit_kem_composition),
                    lookup_kem_declaration: Some(lookup_kem_declaration),
                },
            ),
            *self.kem,
            build_create_kem_payload(Default::default()),
        ) {
            Ok(success) => success.output,
            Err(error) => Err(KeyAgreementConsumerCaseErrorReturn::Kem(error)),
        }
    }
}

struct CaseAtChainForms<'a, P, H, E, R, C>
where
    C: IKeyAgreementConsumerCaseConsumer,
{
    pairing: &'a P,
    hash_to_scalar: &'a H,
    encoder: &'a E,
    decoder: &'a E,
    random: &'a R,
    chain: &'a CreateChainParams,
    kem: &'a CreateKemParams,
    case_payload: &'a KeyAgreementConsumerCasePayload<'a>,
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
    C: IKeyAgreementConsumerCaseConsumer,
{
    type Output = KeyAgreementConsumerCaseReturn<C::Output>;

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
                    kem: self.kem,
                    case_payload: self.case_payload,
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
            Err(error) => Err(KeyAgreementConsumerCaseErrorReturn::Chain(error)),
        }
    }
}

struct CaseAtEncoding<'a, P, H, R, C>
where
    C: IKeyAgreementConsumerCaseConsumer,
{
    pairing: &'a P,
    hash_to_scalar: &'a H,
    random: &'a R,
    chain_forms: &'a KeyAgreementConsumerChainFormsCaseParams,
    chain: &'a CreateChainParams,
    kem: &'a CreateKemParams,
    case_payload: &'a KeyAgreementConsumerCasePayload<'a>,
    consumer: &'a C,
    pairing_declaration: PairingDeclaration,
}

impl<'a, P, H, R, C> IEncodingConsumer for CaseAtEncoding<'a, P, H, R, C>
where
    P: IPairingArithmetic + IPairingReference,
    H: IHashToScalarAdapter<P::Scalar>,
    R: IRandomSourceAdapter,
    C: IKeyAgreementConsumerCaseConsumer,
{
    type Output = KeyAgreementConsumerCaseReturn<C::Output>;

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
                    kem: self.kem,
                    case_payload: self.case_payload,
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
            Err(error) => Err(KeyAgreementConsumerCaseErrorReturn::ChainForms(error)),
        }
    }
}

struct CaseAtRandomSource<'a, P, H, C>
where
    C: IKeyAgreementConsumerCaseConsumer,
{
    pairing: &'a P,
    hash_to_scalar: &'a H,
    encoding: &'a CreateEncodingParams,
    chain_forms: &'a KeyAgreementConsumerChainFormsCaseParams,
    chain: &'a CreateChainParams,
    kem: &'a CreateKemParams,
    case_payload: &'a KeyAgreementConsumerCasePayload<'a>,
    consumer: &'a C,
    pairing_declaration: PairingDeclaration,
}

impl<P, H, C> IRandomSourceConsumer for CaseAtRandomSource<'_, P, H, C>
where
    P: IPairingArithmetic + IPairingReference,
    H: IHashToScalarAdapter<P::Scalar>,
    C: IKeyAgreementConsumerCaseConsumer,
{
    type Output = KeyAgreementConsumerCaseReturn<C::Output>;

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
                    kem: self.kem,
                    case_payload: self.case_payload,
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
            Err(error) => Err(KeyAgreementConsumerCaseErrorReturn::Encoding(error)),
        }
    }
}

struct CaseAtHashToScalar<'a, P: IPairingArithmetic, C>
where
    C: IKeyAgreementConsumerCaseConsumer,
{
    pairing: &'a P,
    random_source: &'a CreateRandomSourceParams,
    encoding: &'a CreateEncodingParams,
    chain_forms: &'a KeyAgreementConsumerChainFormsCaseParams,
    chain: &'a CreateChainParams,
    kem: &'a CreateKemParams,
    case_payload: &'a KeyAgreementConsumerCasePayload<'a>,
    consumer: &'a C,
    pairing_declaration: PairingDeclaration,
}

impl<P, C> IHashToScalarConsumer<P::Scalar> for CaseAtHashToScalar<'_, P, C>
where
    P: IPairingArithmetic + IPairingReference,
    C: IKeyAgreementConsumerCaseConsumer,
{
    type Output = KeyAgreementConsumerCaseReturn<C::Output>;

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
                    kem: self.kem,
                    case_payload: self.case_payload,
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
            Err(error) => Err(KeyAgreementConsumerCaseErrorReturn::RandomSource(error)),
        }
    }
}

struct CaseAtPairing<'a, C>
where
    C: IKeyAgreementConsumerCaseConsumer,
{
    hash_to_scalar: &'a CreateHashToScalarParams,
    random_source: &'a CreateRandomSourceParams,
    encoding: &'a CreateEncodingParams,
    chain_forms: &'a KeyAgreementConsumerChainFormsCaseParams,
    chain: &'a CreateChainParams,
    kem: &'a CreateKemParams,
    case_payload: &'a KeyAgreementConsumerCasePayload<'a>,
    consumer: &'a C,
}

impl<C: IKeyAgreementConsumerCaseConsumer> IPairingConsumer for CaseAtPairing<'_, C> {
    type Output = KeyAgreementConsumerCaseReturn<C::Output>;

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
                    kem: self.kem,
                    case_payload: self.case_payload,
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
            Err(error) => Err(KeyAgreementConsumerCaseErrorReturn::HashToScalar(error)),
        }
    }
}

pub fn run_key_agreement_consumer_case<C: IKeyAgreementConsumerCaseConsumer>(
    deps: &KeyAgreementConsumerCaseDeps<C>,
    params: KeyAgreementConsumerCaseParams,
    payload: KeyAgreementConsumerCasePayload<'_>,
) -> KeyAgreementConsumerCaseReturn<C::Output> {
    let _: RunKeyAgreementConsumerCaseFn<C> = run_key_agreement_consumer_case;
    match create_pairing(
        &build_create_pairing_deps(
            CaseAtPairing {
                hash_to_scalar: &params.hash_to_scalar,
                random_source: &params.random_source,
                encoding: &params.encoding,
                chain_forms: &params.chain_forms,
                chain: &params.chain,
                kem: &params.kem,
                case_payload: &payload,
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
        Err(error) => Err(KeyAgreementConsumerCaseErrorReturn::Pairing(error)),
    }
}
