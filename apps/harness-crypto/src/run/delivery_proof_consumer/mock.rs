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
    ConsumeKeyAgreementParams, ConsumeKeyAgreementPayload, CreateKeyAgreementParams,
    IKeyAgreementAdapter, IKeyAgreementConsumer, KeyAgreementConcrete, KeyAgreementDeclaration,
    LookupEnvelopeDeclarationDeps, LookupEnvelopeDeclarationParams,
    LookupEnvelopeDeclarationPayload, MockIKeyAgreementAdapterFailureMode,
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
    ICredentialKemAdapter, IKemConsumer, IdentityScope, KemConcrete, admit_kem_composition,
    build_create_kem_deps, build_create_kem_params, build_create_kem_payload, create_kem,
    lookup_kem_declaration,
};
use pairing::{
    ADMIT_PAIRING_COMPOSITION_DEPS, ConsumePairingParams, ConsumePairingPayload,
    CreatePairingParams, IPairingArithmetic, IPairingConsumer, IPairingReference,
    PairingDeclaration, admit_pairing_composition, build_create_pairing_deps,
    build_create_pairing_params, build_create_pairing_payload, build_pairing_declaration,
    create_pairing, lookup_pairing_declaration,
};
use proof::{
    DELIVERY_STATEMENT_VERSION_ONE, DeliveryContext, DeliveryStatementVersionIdentifier,
    MintPurpose, TransferPurpose,
};
use random::{
    ConsumeRandomSourceParams, ConsumeRandomSourcePayload, CreateRandomSourceParams,
    CreateRandomSourcePayload, IRandomSourceAdapter, IRandomSourceConsumer,
    build_create_random_source_deps, build_create_random_source_params, create_random_source,
};

use super::interface::{
    ConsumeDeliveryProofConsumerCaseParams, ConsumeDeliveryProofConsumerCasePayload,
    DeliveryProofConsumer, DeliveryProofConsumerCaseDeps, DeliveryProofConsumerCaseErrorReturn,
    DeliveryProofConsumerCaseParams, DeliveryProofConsumerCasePayload,
    DeliveryProofConsumerCaseReturn, DeliveryProofConsumerCaseSuccessReturn,
    DeliveryProofConsumerChainFormsCaseParams, DeliveryProofConsumerConstructorParams,
    IDeliveryProofConsumerCaseConsumer, RunDeliveryProofConsumerCaseFn,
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
use kem::{KemIdentity, SetupScope};

#[derive(Default)]
pub struct DeliveryProofConsumerConstructorParamsOverrides {
    pub pairing_declaration: Option<PairingDeclaration>,
    pub chain_declaration: Option<ChainDeclaration>,
    pub encoding_declaration: Option<EncodingDeclaration>,
    pub chain_forms_declaration: Option<ChainFormsDeclaration>,
    pub kem_concrete: Option<KemConcrete>,
    pub key_agreement_concrete: Option<KeyAgreementConcrete>,
    pub generate: Option<AdmittedGenerate>,
    pub verifier: Option<AdmittedVerifier>,
    pub deployment_record: Option<Option<CanonicalFieldValue>>,
    pub statement_version: Option<DeliveryStatementVersionIdentifier>,
    pub iterations: Option<NonZeroU32>,
}

pub fn build_delivery_proof_consumer_constructor_params<
    'a,
    P: IPairingArithmetic + IPairingReference,
    C,
    H: IHashToScalarAdapter<P::Scalar>,
    E: IEncoderAdapter,
    R: IRandomSourceAdapter,
    K: ICredentialKemAdapter<Pairing = P>,
    A: IKeyAgreementAdapter<Pairing = P>,
    M: IMintAdapter,
    T: ITransferAdapter,
    Me: IMeasureAdapter,
    Lg: ILookupGenerateDeclarationAdapter,
    Av: IAdmitVerifierCompositionAdapter,
    Ag: IAdmitGenerateCompositionAdapter,
    Cg: ICreateGenerateAdapter,
    Cv: ICreateVerifierAdapter,
    F: IChainForms,
>(
    pairing: &'a P,
    chain: &'a C,
    hash_to_scalar: &'a H,
    encoder: &'a E,
    random: &'a R,
    kem: &'a K,
    key_agreement: &'a A,
    mint_adapter: &'a M,
    transfer_adapter: &'a T,
    measure: &'a Me,
    lookup_generate_declaration: &'a Lg,
    admit_verifier_composition: &'a Av,
    admit_generate_composition: &'a Ag,
    create_generate: &'a Cg,
    create_verifier: &'a Cv,
    mint: DeliveryContext<F, MintPurpose>,
    transfer: DeliveryContext<F, TransferPurpose>,
    identities: Vec<AdmittedKemIdentity<'a>>,
    proof_identity: AdmittedKemIdentity<'a>,
    overrides: DeliveryProofConsumerConstructorParamsOverrides,
) -> DeliveryProofConsumerConstructorParams<'a, P, C, H, E, R, K, A, M, T, Me, Lg, Av, Ag, Cg, Cv, F>
where
    C: IChainAdapter + IEntitlementStateAdapter<Forms = F>,
{
    let generate_params = build_create_generate_params(Default::default());
    DeliveryProofConsumerConstructorParams {
        pairing,
        chain,
        hash_to_scalar,
        encoder,
        random,
        kem,
        key_agreement,
        mint_adapter,
        transfer_adapter,
        measure,
        lookup_generate_declaration,
        admit_verifier_composition,
        admit_generate_composition,
        create_generate,
        create_verifier,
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

pub fn build_delivery_proof_consumer<
    'a,
    P: IPairingArithmetic + IPairingReference,
    C,
    H: IHashToScalarAdapter<P::Scalar>,
    E: IEncoderAdapter,
    R: IRandomSourceAdapter,
    K: ICredentialKemAdapter<Pairing = P>,
    A: IKeyAgreementAdapter<Pairing = P>,
    M: IMintAdapter,
    T: ITransferAdapter,
    Me: IMeasureAdapter,
    Lg: ILookupGenerateDeclarationAdapter,
    Av: IAdmitVerifierCompositionAdapter,
    Ag: IAdmitGenerateCompositionAdapter,
    Cg: ICreateGenerateAdapter,
    Cv: ICreateVerifierAdapter,
    F: IChainForms,
>(
    pairing: &'a P,
    chain: &'a C,
    hash_to_scalar: &'a H,
    encoder: &'a E,
    random: &'a R,
    kem: &'a K,
    key_agreement: &'a A,
    mint_adapter: &'a M,
    transfer_adapter: &'a T,
    measure: &'a Me,
    lookup_generate_declaration: &'a Lg,
    admit_verifier_composition: &'a Av,
    admit_generate_composition: &'a Ag,
    create_generate: &'a Cg,
    create_verifier: &'a Cv,
    mint: DeliveryContext<F, MintPurpose>,
    transfer: DeliveryContext<F, TransferPurpose>,
    identities: Vec<AdmittedKemIdentity<'a>>,
    proof_identity: AdmittedKemIdentity<'a>,
    overrides: DeliveryProofConsumerConstructorParamsOverrides,
) -> DeliveryProofConsumer<'a, P, C, H, E, R, K, A, M, T, Me, Lg, Av, Ag, Cg, Cv, F>
where
    C: IChainAdapter + IEntitlementStateAdapter<Forms = F>,
{
    let Ok(consumer) =
        DeliveryProofConsumer::try_new(build_delivery_proof_consumer_constructor_params(
            pairing,
            chain,
            hash_to_scalar,
            encoder,
            random,
            kem,
            key_agreement,
            mint_adapter,
            transfer_adapter,
            measure,
            lookup_generate_declaration,
            admit_verifier_composition,
            admit_generate_composition,
            create_generate,
            create_verifier,
            mint,
            transfer,
            identities,
            proof_identity,
            overrides,
        ));
    consumer
}

#[derive(Default)]
pub struct DeliveryProofConsumerChainFormsCaseParamsOverrides {
    pub concrete: Option<ChainFormsConcrete>,
    pub identifier: Option<ChainFormsIdentifier>,
}

pub fn build_delivery_proof_consumer_chain_forms_case_params(
    overrides: DeliveryProofConsumerChainFormsCaseParamsOverrides,
) -> DeliveryProofConsumerChainFormsCaseParams {
    DeliveryProofConsumerChainFormsCaseParams {
        concrete: overrides.concrete.unwrap_or(ChainFormsConcrete::Mock),
        identifier: overrides.identifier.unwrap_or(ChainFormsIdentifier::EvmV1),
    }
}

#[derive(Default)]
pub struct DeliveryProofConsumerCaseDepsOverrides;

pub fn build_delivery_proof_consumer_case_deps<C: IDeliveryProofConsumerCaseConsumer>(
    consumer: C,
    _overrides: DeliveryProofConsumerCaseDepsOverrides,
) -> DeliveryProofConsumerCaseDeps<C> {
    DeliveryProofConsumerCaseDeps { consumer }
}

#[derive(Default)]
pub struct DeliveryProofConsumerCaseParamsOverrides {
    pub pairing: Option<CreatePairingParams>,
    pub hash_to_scalar: Option<CreateHashToScalarParams>,
    pub encoding: Option<CreateEncodingParams>,
    pub chain_forms: Option<DeliveryProofConsumerChainFormsCaseParams>,
    pub chain: Option<CreateChainParams>,
    pub kem: Option<CreateKemParams>,
    pub key_agreement: Option<CreateKeyAgreementParams>,
    pub random_source: Option<CreateRandomSourceParams>,
}

pub fn build_delivery_proof_consumer_case_params(
    overrides: DeliveryProofConsumerCaseParamsOverrides,
) -> DeliveryProofConsumerCaseParams {
    DeliveryProofConsumerCaseParams {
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
            build_delivery_proof_consumer_chain_forms_case_params(Default::default())
        }),
        chain: overrides
            .chain
            .unwrap_or_else(|| build_create_chain_params(Default::default())),
        kem: overrides
            .kem
            .unwrap_or_else(|| build_create_kem_params(Default::default())),
        key_agreement: overrides
            .key_agreement
            .unwrap_or_else(|| build_create_key_agreement_params(Default::default())),
        random_source: overrides
            .random_source
            .unwrap_or_else(|| build_create_random_source_params(Default::default())),
    }
}

#[derive(Default)]
pub struct DeliveryProofConsumerCasePayloadOverrides<'a> {
    pub marker: core::marker::PhantomData<&'a ()>,
}

pub fn build_delivery_proof_consumer_case_payload<'a>(
    canonicals: &'a [&'a [u8]],
    roots: &'a [&'a Root],
    _overrides: DeliveryProofConsumerCasePayloadOverrides<'a>,
) -> DeliveryProofConsumerCasePayload<'a> {
    DeliveryProofConsumerCasePayload { canonicals, roots }
}

#[derive(Default)]
pub struct ConsumeDeliveryProofConsumerCaseParamsOverrides;

pub fn build_consume_delivery_proof_consumer_case_params(
    _overrides: ConsumeDeliveryProofConsumerCaseParamsOverrides,
) -> ConsumeDeliveryProofConsumerCaseParams {
    ConsumeDeliveryProofConsumerCaseParams
}

#[derive(Default)]
pub struct ConsumeDeliveryProofConsumerCasePayloadOverrides<'a> {
    pub marker: core::marker::PhantomData<&'a ()>,
}

pub fn build_consume_delivery_proof_consumer_case_payload<
    'a,
    P: IPairingArithmetic + IPairingReference,
    C: IChainAdapter,
    H: IHashToScalarAdapter<P::Scalar>,
    E: IEncoderAdapter + IDecoderAdapter,
    R: IRandomSourceAdapter,
    K: ICredentialKemAdapter<Pairing = P>,
    A: IKeyAgreementAdapter<Pairing = P>,
>(
    pairing: &'a P,
    chain: &'a C,
    hash_to_scalar: &'a H,
    encoder: &'a E,
    decoder: &'a E,
    random: &'a R,
    kem: &'a K,
    key_agreement: &'a A,
    identities: Vec<AdmittedKemIdentity<'a>>,
    pairing_declaration: PairingDeclaration,
    chain_declaration: ChainDeclaration,
    encoding_declaration: EncodingDeclaration,
    chain_forms_declaration: ChainFormsDeclaration,
    kem_concrete: KemConcrete,
    key_agreement_concrete: KeyAgreementConcrete,
    envelope_declaration: KeyAgreementDeclaration,
    _overrides: ConsumeDeliveryProofConsumerCasePayloadOverrides<'a>,
) -> ConsumeDeliveryProofConsumerCasePayload<'a, P, C, H, E, R, K, A> {
    ConsumeDeliveryProofConsumerCasePayload {
        pairing,
        chain,
        hash_to_scalar,
        encoder,
        decoder,
        random,
        kem,
        key_agreement,
        identities,
        pairing_declaration,
        chain_declaration,
        encoding_declaration,
        chain_forms_declaration,
        kem_concrete,
        key_agreement_concrete,
        envelope_declaration,
    }
}

#[derive(Default)]
pub struct DeliveryProofConsumerCaseSuccessReturnOverrides;

pub fn build_delivery_proof_consumer_case_success_return<O>(
    output: O,
    _overrides: DeliveryProofConsumerCaseSuccessReturnOverrides,
) -> DeliveryProofConsumerCaseSuccessReturn<O> {
    DeliveryProofConsumerCaseSuccessReturn { output }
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

struct CaseAtKeyAgreement<'a, P, Ch, H, E, R, K, C>
where
    C: IDeliveryProofConsumerCaseConsumer,
{
    pairing: &'a P,
    chain: &'a Ch,
    hash_to_scalar: &'a H,
    encoder: &'a E,
    decoder: &'a E,
    random: &'a R,
    kem: &'a K,
    consumer: &'a C,
    pairing_declaration: PairingDeclaration,
    chain_declaration: ChainDeclaration,
    encoding_declaration: EncodingDeclaration,
    chain_forms_declaration: ChainFormsDeclaration,
    kem_concrete: KemConcrete,
    key_agreement_concrete: KeyAgreementConcrete,
    identities: Vec<AdmittedKemIdentity<'a>>,
}

impl<'a, P, Ch, H, E, R, K, C> IKeyAgreementConsumer<P>
    for CaseAtKeyAgreement<'a, P, Ch, H, E, R, K, C>
where
    P: IPairingArithmetic + IPairingReference,
    Ch: IChainAdapter,
    H: IHashToScalarAdapter<P::Scalar>,
    E: IEncoderAdapter + IDecoderAdapter,
    R: IRandomSourceAdapter,
    K: ICredentialKemAdapter<Pairing = P>,
    C: IDeliveryProofConsumerCaseConsumer,
{
    type Output = DeliveryProofConsumerCaseReturn<C::Output>;

    fn consume_key_agreement<A: IKeyAgreementAdapter<Pairing = P>>(
        &self,
        _params: ConsumeKeyAgreementParams,
        payload: ConsumeKeyAgreementPayload<A>,
    ) -> Self::Output {
        let Ok(envelope_lookup) = lookup_envelope_declaration(
            &LookupEnvelopeDeclarationDeps,
            LookupEnvelopeDeclarationParams {
                concrete: self.key_agreement_concrete,
            },
            LookupEnvelopeDeclarationPayload,
        );
        let output = self.consumer.consume_delivery_proof_consumer_case(
            build_consume_delivery_proof_consumer_case_params(Default::default()),
            build_consume_delivery_proof_consumer_case_payload(
                self.pairing,
                self.chain,
                self.hash_to_scalar,
                self.encoder,
                self.decoder,
                self.random,
                self.kem,
                &payload.adapter,
                self.identities.clone(),
                self.pairing_declaration,
                self.chain_declaration,
                copy_encoding_declaration(&self.encoding_declaration),
                self.chain_forms_declaration,
                self.kem_concrete,
                self.key_agreement_concrete,
                envelope_lookup.declaration,
                Default::default(),
            ),
        );
        Ok(build_delivery_proof_consumer_case_success_return(
            output,
            Default::default(),
        ))
    }
}

struct CaseAtKem<'a, P, Ch, H, E, R, C>
where
    C: IDeliveryProofConsumerCaseConsumer,
{
    pairing: &'a P,
    chain: &'a Ch,
    hash_to_scalar: &'a H,
    encoder: &'a E,
    decoder: &'a E,
    random: &'a R,
    kem: &'a CreateKemParams,
    key_agreement: &'a CreateKeyAgreementParams,
    case_payload: &'a DeliveryProofConsumerCasePayload<'a>,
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
    C: IDeliveryProofConsumerCaseConsumer,
{
    type Output = DeliveryProofConsumerCaseReturn<C::Output>;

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
        match create_key_agreement(
            &build_create_key_agreement_deps(
                self.pairing,
                self.hash_to_scalar,
                self.encoder,
                self.random,
                CaseAtKeyAgreement {
                    pairing: self.pairing,
                    chain: self.chain,
                    hash_to_scalar: self.hash_to_scalar,
                    encoder: self.encoder,
                    decoder: self.decoder,
                    random: self.random,
                    kem: &payload.adapter,
                    consumer: self.consumer,
                    pairing_declaration: self.pairing_declaration,
                    chain_declaration: self.chain_declaration,
                    encoding_declaration: copy_encoding_declaration(&self.encoding_declaration),
                    chain_forms_declaration: self.chain_forms_declaration,
                    kem_concrete: self.kem.concrete,
                    key_agreement_concrete: self.key_agreement.concrete,
                    identities,
                },
                Default::default(),
            ),
            CreateKeyAgreementParams {
                concrete: self.key_agreement.concrete,
            },
            build_create_key_agreement_payload(Default::default()),
        ) {
            Ok(success) => success.output,
            Err(error) => Err(DeliveryProofConsumerCaseErrorReturn::KeyAgreement(error)),
        }
    }
}

struct CaseAtChain<'a, P, H, E, R, C>
where
    C: IDeliveryProofConsumerCaseConsumer,
{
    pairing: &'a P,
    hash_to_scalar: &'a H,
    encoder: &'a E,
    decoder: &'a E,
    random: &'a R,
    kem: &'a CreateKemParams,
    key_agreement: &'a CreateKeyAgreementParams,
    case_payload: &'a DeliveryProofConsumerCasePayload<'a>,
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
    C: IDeliveryProofConsumerCaseConsumer,
{
    type Output = DeliveryProofConsumerCaseReturn<C::Output>;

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
                    key_agreement: self.key_agreement,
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
            Err(error) => Err(DeliveryProofConsumerCaseErrorReturn::Kem(error)),
        }
    }
}

struct CaseAtChainForms<'a, P, H, E, R, C>
where
    C: IDeliveryProofConsumerCaseConsumer,
{
    pairing: &'a P,
    hash_to_scalar: &'a H,
    encoder: &'a E,
    decoder: &'a E,
    random: &'a R,
    chain: &'a CreateChainParams,
    kem: &'a CreateKemParams,
    key_agreement: &'a CreateKeyAgreementParams,
    case_payload: &'a DeliveryProofConsumerCasePayload<'a>,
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
    C: IDeliveryProofConsumerCaseConsumer,
{
    type Output = DeliveryProofConsumerCaseReturn<C::Output>;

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
                    key_agreement: self.key_agreement,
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
            Err(error) => Err(DeliveryProofConsumerCaseErrorReturn::Chain(error)),
        }
    }
}

struct CaseAtEncoding<'a, P, H, R, C>
where
    C: IDeliveryProofConsumerCaseConsumer,
{
    pairing: &'a P,
    hash_to_scalar: &'a H,
    random: &'a R,
    chain_forms: &'a DeliveryProofConsumerChainFormsCaseParams,
    chain: &'a CreateChainParams,
    kem: &'a CreateKemParams,
    key_agreement: &'a CreateKeyAgreementParams,
    case_payload: &'a DeliveryProofConsumerCasePayload<'a>,
    consumer: &'a C,
    pairing_declaration: PairingDeclaration,
}

impl<'a, P, H, R, C> IEncodingConsumer for CaseAtEncoding<'a, P, H, R, C>
where
    P: IPairingArithmetic + IPairingReference,
    H: IHashToScalarAdapter<P::Scalar>,
    R: IRandomSourceAdapter,
    C: IDeliveryProofConsumerCaseConsumer,
{
    type Output = DeliveryProofConsumerCaseReturn<C::Output>;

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
                    key_agreement: self.key_agreement,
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
            Err(error) => Err(DeliveryProofConsumerCaseErrorReturn::ChainForms(error)),
        }
    }
}

struct CaseAtRandomSource<'a, P, H, C>
where
    C: IDeliveryProofConsumerCaseConsumer,
{
    pairing: &'a P,
    hash_to_scalar: &'a H,
    encoding: &'a CreateEncodingParams,
    chain_forms: &'a DeliveryProofConsumerChainFormsCaseParams,
    chain: &'a CreateChainParams,
    kem: &'a CreateKemParams,
    key_agreement: &'a CreateKeyAgreementParams,
    case_payload: &'a DeliveryProofConsumerCasePayload<'a>,
    consumer: &'a C,
    pairing_declaration: PairingDeclaration,
}

impl<P, H, C> IRandomSourceConsumer for CaseAtRandomSource<'_, P, H, C>
where
    P: IPairingArithmetic + IPairingReference,
    H: IHashToScalarAdapter<P::Scalar>,
    C: IDeliveryProofConsumerCaseConsumer,
{
    type Output = DeliveryProofConsumerCaseReturn<C::Output>;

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
                    key_agreement: self.key_agreement,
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
            Err(error) => Err(DeliveryProofConsumerCaseErrorReturn::Encoding(error)),
        }
    }
}

struct CaseAtHashToScalar<'a, P: IPairingArithmetic, C>
where
    C: IDeliveryProofConsumerCaseConsumer,
{
    pairing: &'a P,
    random_source: &'a CreateRandomSourceParams,
    encoding: &'a CreateEncodingParams,
    chain_forms: &'a DeliveryProofConsumerChainFormsCaseParams,
    chain: &'a CreateChainParams,
    kem: &'a CreateKemParams,
    key_agreement: &'a CreateKeyAgreementParams,
    case_payload: &'a DeliveryProofConsumerCasePayload<'a>,
    consumer: &'a C,
    pairing_declaration: PairingDeclaration,
}

impl<P, C> IHashToScalarConsumer<P::Scalar> for CaseAtHashToScalar<'_, P, C>
where
    P: IPairingArithmetic + IPairingReference,
    C: IDeliveryProofConsumerCaseConsumer,
{
    type Output = DeliveryProofConsumerCaseReturn<C::Output>;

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
                    key_agreement: self.key_agreement,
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
            Err(error) => Err(DeliveryProofConsumerCaseErrorReturn::RandomSource(error)),
        }
    }
}

struct CaseAtPairing<'a, C>
where
    C: IDeliveryProofConsumerCaseConsumer,
{
    hash_to_scalar: &'a CreateHashToScalarParams,
    random_source: &'a CreateRandomSourceParams,
    encoding: &'a CreateEncodingParams,
    chain_forms: &'a DeliveryProofConsumerChainFormsCaseParams,
    chain: &'a CreateChainParams,
    kem: &'a CreateKemParams,
    key_agreement: &'a CreateKeyAgreementParams,
    case_payload: &'a DeliveryProofConsumerCasePayload<'a>,
    consumer: &'a C,
}

impl<C: IDeliveryProofConsumerCaseConsumer> IPairingConsumer for CaseAtPairing<'_, C> {
    type Output = DeliveryProofConsumerCaseReturn<C::Output>;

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
                    key_agreement: self.key_agreement,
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
            Err(error) => Err(DeliveryProofConsumerCaseErrorReturn::HashToScalar(error)),
        }
    }
}

pub fn run_delivery_proof_consumer_case<C: IDeliveryProofConsumerCaseConsumer>(
    deps: &DeliveryProofConsumerCaseDeps<C>,
    params: DeliveryProofConsumerCaseParams,
    payload: DeliveryProofConsumerCasePayload<'_>,
) -> DeliveryProofConsumerCaseReturn<C::Output> {
    let _: RunDeliveryProofConsumerCaseFn<C> = run_delivery_proof_consumer_case;
    match create_pairing(
        &build_create_pairing_deps(
            CaseAtPairing {
                hash_to_scalar: &params.hash_to_scalar,
                random_source: &params.random_source,
                encoding: &params.encoding,
                chain_forms: &params.chain_forms,
                chain: &params.chain,
                kem: &params.kem,
                key_agreement: &params.key_agreement,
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
        Err(error) => Err(DeliveryProofConsumerCaseErrorReturn::Pairing(error)),
    }
}
