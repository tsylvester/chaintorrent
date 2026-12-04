#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_arguments
)]

use chain_forms::{
    ADMIT_CHAIN_FORMS_COMPOSITION_DEPS, ChainFormsConcrete, ChainFormsDeclaration,
    ChainFormsIdentifier, ConsumeChainFormsParams, ConsumeChainFormsPayload,
    CreateChainFormsDepsOverrides, CreateChainFormsParams, IChainForms, IChainFormsConsumer,
    admit_chain_forms_composition, build_create_chain_forms_deps,
    build_create_chain_forms_payload, create_chain_forms, lookup_chain_forms_declaration,
};
use core::marker::PhantomData;
use encoding::{
    ConsumeEncodingParams, ConsumeEncodingPayload, CreateEncodingDepsOverrides,
    CreateEncodingParams, EncodingDeclaration, IDecoderAdapter, IEncoderAdapter, IEncodingConsumer,
    build_create_encoding_deps, build_create_encoding_params, build_create_encoding_payload,
    create_encoding, lookup_encoding_declaration,
};
use envelope::{
    ConsumeKeyAgreementParams, ConsumeKeyAgreementPayload, CreateKeyAgreementParams,
    IKeyAgreementAdapter, IKeyAgreementConsumer, KeyAgreementDeclaration,
    build_create_key_agreement_deps, build_create_key_agreement_params,
    build_create_key_agreement_payload, create_key_agreement,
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
    ICredentialKemAdapter, IKemConsumer, IdentityScope, KemDeclaration, KemIdentity,
    LookupKemDeclarationParamsOverrides, SetupScope, admit_kem_composition, build_create_kem_deps,
    build_create_kem_params, build_create_kem_payload, build_lookup_kem_declaration_deps,
    build_lookup_kem_declaration_params, build_lookup_kem_declaration_payload, create_kem,
    lookup_kem_declaration,
};
use pairing::{
    ADMIT_PAIRING_COMPOSITION_DEPS, ConsumePairingParams, ConsumePairingPayload,
    CreatePairingParams, IPairingArithmetic, IPairingConsumer, IPairingReference,
    PairingDeclaration, admit_pairing_composition, build_create_pairing_deps,
    build_create_pairing_params, build_create_pairing_payload, create_pairing,
    lookup_pairing_declaration,
};
use proof::{
    ADMIT_PROOF_COMPOSITION_DEPS, ConsumeDeliveryProofParams, ConsumeDeliveryProofPayload,
    CreateDeliveryProofDepsOverrides, CreateDeliveryProofParams, CreateDeliveryProofPayload,
    DELIVERY_STATEMENT_VERSION_ONE, DeliveryProofDeclaration, DeliveryStatementVersionIdentifier,
    IDeliveryProofAdapter, IDeliveryProofConsumer, admit_proof_composition,
    build_create_delivery_proof_deps, build_create_delivery_proof_params, create_delivery_proof,
    lookup_proof_declaration,
};
use random::{
    ConsumeRandomSourceParams, ConsumeRandomSourcePayload, CreateRandomSourceParams,
    CreateRandomSourcePayload, IRandomSourceAdapter, IRandomSourceConsumer,
    build_create_random_source_deps, build_create_random_source_params, create_random_source,
};
use std::path::PathBuf;
use std::{env, process, thread};

use super::super::factory::provides::{
    GenerateConcrete, GenerateDeclaration, MsmTermCountConstructorParamsOverrides,
    VectorCountConstructorParamsOverrides, VectorKindSettings, VectorKindSize, VectorKindSizing,
    build_msm_term_count, build_vector_count,
};
use super::super::lookup_generate_declaration::provides::{
    LookupGenerateDeclarationDeps, LookupGenerateDeclarationParams, LookupGenerateDeclarationPayload,
    lookup_generate_declaration,
};
use super::challenge_vectors::provides::{ChallengeVectorsFn, mock_challenge_vectors};
use super::constants::provides::{ConstantsFn, mock_constants};
use super::group_vectors::provides::{GroupVectorsFn, mock_group_vectors};
use super::interface::{
    ConsumeSolidityGenerateCaseParams, ConsumeSolidityGenerateCasePayload,
    ISolidityGenerateCaseConsumer, RunSolidityGenerateCaseFn, SolidityGenerate,
    SolidityGenerateCaseDeps, SolidityGenerateCaseErrorReturn, SolidityGenerateCaseParams,
    SolidityGenerateCasePayload, SolidityGenerateCaseReturn, SolidityGenerateCaseSuccessReturn,
    SolidityChainFormsCaseParams, SolidityGenerateConstructorParams,
};
use super::mapping_vectors::provides::{MappingVectorsFn, mock_mapping_vectors};
use super::possession_vectors::provides::{PossessionVectorsFn, mock_possession_vectors};
use super::proof_vectors::provides::{ProofVectorsFn, mock_proof_vectors};
use super::rejection_vectors::provides::{RejectionVectorsFn, mock_rejection_vectors};
use super::render::provides::{RenderFn, mock_render};
use super::settings::provides::{
    SolidityGenerateSettings, SolidityGenerateSettingsOverrides, build_solidity_generate_settings,
};
use crate::delivery::provides::AdmittedKemIdentity;

pub(crate) fn build_solidity_generate_root() -> PathBuf {
    env::temp_dir().join(format!(
        "chaintorrent-generate-{}-{:?}",
        process::id(),
        thread::current().id()
    ))
}

pub struct SolidityGenerateConstructorParamsOverrides<
    'a,
    P: IPairingArithmetic + IPairingReference,
    E: IEncoderAdapter,
    K: ICredentialKemAdapter<Pairing = P>,
    A: IKeyAgreementAdapter<Pairing = P>,
    D: IDeliveryProofAdapter<Pairing = P>,
> {
    pub statement_version: Option<DeliveryStatementVersionIdentifier>,
    pub declaration: Option<GenerateDeclaration>,
    pub pairing_declaration: Option<PairingDeclaration>,
    pub encoding_declaration: Option<EncodingDeclaration>,
    pub chain_forms_declaration: Option<ChainFormsDeclaration>,
    pub kem_declaration: Option<KemDeclaration>,
    pub key_agreement_declaration: Option<KeyAgreementDeclaration>,
    pub proof_declaration: Option<DeliveryProofDeclaration>,
    pub settings: Option<SolidityGenerateSettings>,
    pub sizes: Option<Vec<VectorKindSettings>>,
    pub render: Option<RenderFn>,
    pub constants: Option<ConstantsFn<'a, P, E>>,
    pub group_vectors: Option<GroupVectorsFn<'a, P>>,
    pub rejection_vectors: Option<RejectionVectorsFn<'a, P>>,
    pub mapping_vectors: Option<MappingVectorsFn<'a, P, K>>,
    pub possession_vectors: Option<PossessionVectorsFn<'a, P, A>>,
    pub challenge_vectors:
        Option<ChallengeVectorsFn<'a, P, E, <D as IDeliveryProofAdapter>::Forms>>,
    pub proof_vectors: Option<ProofVectorsFn<'a, P, K, A, D>>,
}

impl<'a, P, E, K, A, D> Default for SolidityGenerateConstructorParamsOverrides<'a, P, E, K, A, D>
where
    P: IPairingArithmetic + IPairingReference,
    E: IEncoderAdapter,
    K: ICredentialKemAdapter<Pairing = P>,
    A: IKeyAgreementAdapter<Pairing = P>,
    D: IDeliveryProofAdapter<Pairing = P>,
{
    fn default() -> Self {
        Self {
            statement_version: None,
            declaration: None,
            pairing_declaration: None,
            encoding_declaration: None,
            chain_forms_declaration: None,
            kem_declaration: None,
            key_agreement_declaration: None,
            proof_declaration: None,
            settings: None,
            sizes: None,
            render: None,
            constants: None,
            group_vectors: None,
            rejection_vectors: None,
            mapping_vectors: None,
            possession_vectors: None,
            challenge_vectors: None,
            proof_vectors: None,
        }
    }
}

pub(crate) fn build_solidity_generate_constructor_params<
    'a,
    P: IPairingArithmetic + IPairingReference,
    E: IEncoderAdapter,
    K: ICredentialKemAdapter<Pairing = P>,
    A: IKeyAgreementAdapter<Pairing = P>,
    D: IDeliveryProofAdapter<Pairing = P>,
>(
    pairing: &'a P,
    hash_to_scalar: &'a dyn IHashToScalarAdapter<P::Scalar>,
    encoder: &'a E,
    random: &'a dyn IRandomSourceAdapter,
    kem: &'a K,
    key_agreement: &'a A,
    delivery_proof: &'a D,
    declaration: GenerateDeclaration,
    pairing_declaration: PairingDeclaration,
    encoding_declaration: EncodingDeclaration,
    chain_forms_declaration: ChainFormsDeclaration,
    kem_declaration: KemDeclaration,
    key_agreement_declaration: KeyAgreementDeclaration,
    proof_declaration: DeliveryProofDeclaration,
    overrides: SolidityGenerateConstructorParamsOverrides<'a, P, E, K, A, D>,
) -> SolidityGenerateConstructorParams<'a, P, E, K, A, D> {
    SolidityGenerateConstructorParams {
        pairing,
        hash_to_scalar,
        encoder,
        random,
        kem,
        key_agreement,
        delivery_proof,
        render: overrides.render.unwrap_or(mock_render),
        constants: overrides.constants.unwrap_or(mock_constants),
        group_vectors: overrides.group_vectors.unwrap_or(mock_group_vectors),
        rejection_vectors: overrides
            .rejection_vectors
            .unwrap_or(mock_rejection_vectors),
        mapping_vectors: overrides.mapping_vectors.unwrap_or(mock_mapping_vectors),
        possession_vectors: overrides
            .possession_vectors
            .unwrap_or(mock_possession_vectors),
        challenge_vectors: overrides
            .challenge_vectors
            .unwrap_or(mock_challenge_vectors),
        proof_vectors: overrides.proof_vectors.unwrap_or(mock_proof_vectors),
        declaration: overrides.declaration.unwrap_or(declaration),
        pairing_declaration: overrides
            .pairing_declaration
            .unwrap_or(pairing_declaration),
        encoding_declaration: overrides
            .encoding_declaration
            .unwrap_or(encoding_declaration),
        chain_forms_declaration: overrides
            .chain_forms_declaration
            .unwrap_or(chain_forms_declaration),
        kem_declaration: overrides.kem_declaration.unwrap_or(kem_declaration),
        key_agreement_declaration: overrides
            .key_agreement_declaration
            .unwrap_or(key_agreement_declaration),
        proof_declaration: overrides.proof_declaration.unwrap_or(proof_declaration),
        statement_version: overrides
            .statement_version
            .unwrap_or(DELIVERY_STATEMENT_VERSION_ONE),
        settings: overrides.settings.unwrap_or_else(|| {
            build_solidity_generate_settings(SolidityGenerateSettingsOverrides {
                foundry_root: Some(build_solidity_generate_root()),
                ..Default::default()
            })
        }),
        sizes: overrides.sizes.unwrap_or_else(|| {
            declaration.kinds
                .iter()
                .map(|declaration| VectorKindSettings {
                    kind: declaration.kind,
                    size: match declaration.sizing {
                        VectorKindSizing::Drawn => VectorKindSize::Drawn {
                            count: build_vector_count(
                                VectorCountConstructorParamsOverrides::default(),
                            ),
                        },
                        VectorKindSizing::DrawnTerms => VectorKindSize::DrawnTerms {
                            count: build_vector_count(
                                VectorCountConstructorParamsOverrides::default(),
                            ),
                            terms: build_msm_term_count(
                                MsmTermCountConstructorParamsOverrides::default(),
                            ),
                        },
                        VectorKindSizing::DrawnMessages => VectorKindSize::DrawnMessages {
                            count: build_vector_count(
                                VectorCountConstructorParamsOverrides::default(),
                            ),
                            message_length: 32,
                        },
                        VectorKindSizing::Enumerated => VectorKindSize::Enumerated,
                        VectorKindSizing::OverConfiguredInputs => {
                            VectorKindSize::OverConfiguredInputs
                        }
                    },
                })
                .collect()
        }),
    }
}

pub(crate) fn build_solidity_generate<
    'a,
    P: IPairingArithmetic + IPairingReference,
    E: IEncoderAdapter,
    K: ICredentialKemAdapter<Pairing = P>,
    A: IKeyAgreementAdapter<Pairing = P>,
    D: IDeliveryProofAdapter<Pairing = P>,
>(
    pairing: &'a P,
    hash_to_scalar: &'a dyn IHashToScalarAdapter<P::Scalar>,
    encoder: &'a E,
    random: &'a dyn IRandomSourceAdapter,
    kem: &'a K,
    key_agreement: &'a A,
    delivery_proof: &'a D,
    declaration: GenerateDeclaration,
    pairing_declaration: PairingDeclaration,
    encoding_declaration: EncodingDeclaration,
    chain_forms_declaration: ChainFormsDeclaration,
    kem_declaration: KemDeclaration,
    key_agreement_declaration: KeyAgreementDeclaration,
    proof_declaration: DeliveryProofDeclaration,
    overrides: SolidityGenerateConstructorParamsOverrides<'a, P, E, K, A, D>,
) -> SolidityGenerate<'a, P, E, K, A, D> {
    let Ok(generate) = SolidityGenerate::try_new(build_solidity_generate_constructor_params(
        pairing,
        hash_to_scalar,
        encoder,
        random,
        kem,
        key_agreement,
        delivery_proof,
        declaration,
        pairing_declaration,
        encoding_declaration,
        chain_forms_declaration,
        kem_declaration,
        key_agreement_declaration,
        proof_declaration,
        overrides,
    ));
    generate
}

#[derive(Default)]
pub struct SolidityGenerateCaseParamsOverrides {
    pub pairing: Option<CreatePairingParams>,
    pub hash_to_scalar: Option<CreateHashToScalarParams>,
    pub encoding: Option<CreateEncodingParams>,
    pub chain_forms: Option<SolidityChainFormsCaseParams>,
    pub kem: Option<CreateKemParams>,
    pub key_agreement: Option<CreateKeyAgreementParams>,
    pub delivery_proof: Option<CreateDeliveryProofParams>,
    pub random_source: Option<CreateRandomSourceParams>,
}

pub fn build_solidity_generate_case_params(
    overrides: SolidityGenerateCaseParamsOverrides,
) -> SolidityGenerateCaseParams {
    SolidityGenerateCaseParams {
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
            .unwrap_or_else(|| build_solidity_chain_forms_case_params(Default::default())),
        kem: overrides
            .kem
            .unwrap_or_else(|| build_create_kem_params(Default::default())),
        key_agreement: overrides
            .key_agreement
            .unwrap_or_else(|| build_create_key_agreement_params(Default::default())),
        delivery_proof: overrides
            .delivery_proof
            .unwrap_or_else(|| build_create_delivery_proof_params(Default::default())),
        random_source: overrides
            .random_source
            .unwrap_or_else(|| build_create_random_source_params(Default::default())),
    }
}

#[derive(Default)]
pub struct SolidityChainFormsCaseParamsOverrides {
    pub concrete: Option<ChainFormsConcrete>,
    pub identifier: Option<ChainFormsIdentifier>,
}

pub fn build_solidity_chain_forms_case_params(
    overrides: SolidityChainFormsCaseParamsOverrides,
) -> SolidityChainFormsCaseParams {
    SolidityChainFormsCaseParams {
        concrete: overrides.concrete.unwrap_or(ChainFormsConcrete::Mock),
        identifier: overrides.identifier.unwrap_or(ChainFormsIdentifier::EvmV1),
    }
}

#[derive(Default)]
pub struct SolidityGenerateCaseDepsOverrides;

pub fn build_solidity_generate_case_deps<C: ISolidityGenerateCaseConsumer>(
    consumer: C,
    _overrides: SolidityGenerateCaseDepsOverrides,
) -> SolidityGenerateCaseDeps<C> {
    SolidityGenerateCaseDeps { consumer }
}

#[derive(Default)]
pub struct SolidityGenerateCasePayloadOverrides<'a> {
    pub marker: PhantomData<&'a ()>,
}

pub fn build_solidity_generate_case_payload<'a>(
    canonicals: &'a [&'a [u8]],
    roots: &'a [&'a Root],
    _overrides: SolidityGenerateCasePayloadOverrides<'a>,
) -> SolidityGenerateCasePayload<'a> {
    SolidityGenerateCasePayload { canonicals, roots }
}

#[derive(Default)]
pub struct SolidityGenerateCaseSuccessReturnOverrides;

pub fn build_solidity_generate_case_success_return<O>(
    output: O,
    _overrides: SolidityGenerateCaseSuccessReturnOverrides,
) -> SolidityGenerateCaseSuccessReturn<O> {
    SolidityGenerateCaseSuccessReturn { output }
}

#[derive(Default)]
pub struct ConsumeSolidityGenerateCaseParamsOverrides;

pub fn build_consume_solidity_generate_case_params(
    _overrides: ConsumeSolidityGenerateCaseParamsOverrides,
) -> ConsumeSolidityGenerateCaseParams {
    ConsumeSolidityGenerateCaseParams
}

#[derive(Default)]
pub struct ConsumeSolidityGenerateCasePayloadOverrides<'a> {
    pub marker: PhantomData<&'a ()>,
}

pub fn build_consume_solidity_generate_case_payload<
    'a,
    P: IPairingArithmetic + IPairingReference,
    E: IEncoderAdapter + IDecoderAdapter,
    K: ICredentialKemAdapter<Pairing = P>,
    A: IKeyAgreementAdapter<Pairing = P>,
    D: IDeliveryProofAdapter<Pairing = P>,
>(
    pairing: &'a P,
    hash_to_scalar: &'a dyn IHashToScalarAdapter<P::Scalar>,
    encoder: &'a E,
    decoder: &'a E,
    kem: &'a K,
    key_agreement: &'a A,
    delivery_proof: &'a D,
    random: &'a dyn IRandomSourceAdapter,
    declaration: GenerateDeclaration,
    pairing_declaration: PairingDeclaration,
    encoding_declaration: EncodingDeclaration,
    chain_forms_declaration: ChainFormsDeclaration,
    kem_declaration: KemDeclaration,
    key_agreement_declaration: KeyAgreementDeclaration,
    proof_declaration: DeliveryProofDeclaration,
    identities: Vec<AdmittedKemIdentity<'a>>,
    _overrides: ConsumeSolidityGenerateCasePayloadOverrides<'a>,
) -> ConsumeSolidityGenerateCasePayload<'a, P, E, K, A, D> {
    ConsumeSolidityGenerateCasePayload {
        pairing,
        hash_to_scalar,
        encoder,
        decoder,
        kem,
        key_agreement,
        delivery_proof,
        random,
        generate_declaration: declaration,
        pairing_declaration,
        encoding_declaration,
        chain_forms_declaration,
        kem_declaration,
        key_agreement_declaration,
        proof_declaration,
        identities,
    }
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

fn copy_kem_declaration(declaration: &KemDeclaration) -> KemDeclaration {
    KemDeclaration {
        concrete: declaration.concrete,
        identifier: declaration.identifier,
        identity_scopes: declaration.identity_scopes,
        identity_tag: declaration.identity_tag,
        adapter_version: declaration.adapter_version,
        interface_version: declaration.interface_version,
    }
}

fn copy_key_agreement_declaration(
    declaration: &KeyAgreementDeclaration,
) -> KeyAgreementDeclaration {
    KeyAgreementDeclaration {
        concrete: declaration.concrete,
        identifier: declaration.identifier,
        algebra: declaration.algebra,
        possession_g1_tag: declaration.possession_g1_tag,
        possession_g2_tag: declaration.possession_g2_tag,
        adapter_version: declaration.adapter_version,
        interface_version: declaration.interface_version,
    }
}

struct CaseAtDeliveryProof<'a, P: IPairingArithmetic, E, F, K, A, C: ISolidityGenerateCaseConsumer>
{
    pairing: &'a P,
    hash_to_scalar: &'a dyn IHashToScalarAdapter<P::Scalar>,
    encoder: &'a E,
    decoder: &'a E,
    random: &'a dyn IRandomSourceAdapter,
    kem: &'a K,
    key_agreement: &'a A,
    consumer: &'a C,
    pairing_declaration: PairingDeclaration,
    encoding_declaration: EncodingDeclaration,
    chain_forms_declaration: ChainFormsDeclaration,
    kem_declaration: KemDeclaration,
    key_agreement_declaration: KeyAgreementDeclaration,
    identities: Vec<AdmittedKemIdentity<'a>>,
    marker: PhantomData<F>,
}

impl<'a, P, E, F, K, A, C> IDeliveryProofConsumer<P, F>
    for CaseAtDeliveryProof<'a, P, E, F, K, A, C>
where
    P: IPairingArithmetic + IPairingReference,
    E: IEncoderAdapter + IDecoderAdapter,
    F: IChainForms,
    K: ICredentialKemAdapter<Pairing = P>,
    A: IKeyAgreementAdapter<Pairing = P>,
    C: ISolidityGenerateCaseConsumer,
{
    type Output = SolidityGenerateCaseReturn<C::Output>;

    fn consume_delivery_proof<D: IDeliveryProofAdapter<Pairing = P, Forms = F>>(
        &self,
        _params: ConsumeDeliveryProofParams,
        payload: ConsumeDeliveryProofPayload<D>,
    ) -> Self::Output {
        let Ok(looked_up) = lookup_generate_declaration(
            &LookupGenerateDeclarationDeps,
            LookupGenerateDeclarationParams {
                identifier: GenerateConcrete::Solidity,
            },
            LookupGenerateDeclarationPayload,
        );
        let output = self.consumer.consume_solidity_generate_case(
            build_consume_solidity_generate_case_params(Default::default()),
            build_consume_solidity_generate_case_payload(
                self.pairing,
                self.hash_to_scalar,
                self.encoder,
                self.decoder,
                self.kem,
                self.key_agreement,
                &payload.adapter,
                self.random,
                looked_up.declaration,
                self.pairing_declaration,
                copy_encoding_declaration(&self.encoding_declaration),
                self.chain_forms_declaration,
                copy_kem_declaration(&self.kem_declaration),
                copy_key_agreement_declaration(&self.key_agreement_declaration),
                payload.declaration,
                self.identities.clone(),
                Default::default(),
            ),
        );
        Ok(SolidityGenerateCaseSuccessReturn { output })
    }
}

struct CaseAtKeyAgreement<'a, P: IPairingArithmetic, E, F, K, C: ISolidityGenerateCaseConsumer> {
    pairing: &'a P,
    hash_to_scalar: &'a dyn IHashToScalarAdapter<P::Scalar>,
    encoder: &'a E,
    decoder: &'a E,
    random: &'a dyn IRandomSourceAdapter,
    kem: &'a K,
    delivery_proof: &'a CreateDeliveryProofParams,
    consumer: &'a C,
    pairing_declaration: PairingDeclaration,
    encoding_declaration: EncodingDeclaration,
    chain_forms_declaration: ChainFormsDeclaration,
    kem_declaration: KemDeclaration,
    identities: Vec<AdmittedKemIdentity<'a>>,
    marker: PhantomData<F>,
}

impl<'a, P, E, F, K, C> IKeyAgreementConsumer<P> for CaseAtKeyAgreement<'a, P, E, F, K, C>
where
    P: IPairingArithmetic + IPairingReference,
    E: IEncoderAdapter + IDecoderAdapter,
    F: IChainForms,
    K: ICredentialKemAdapter<Pairing = P>,
    C: ISolidityGenerateCaseConsumer,
{
    type Output = SolidityGenerateCaseReturn<C::Output>;

    fn consume_key_agreement<A: IKeyAgreementAdapter<Pairing = P>>(
        &self,
        _params: ConsumeKeyAgreementParams,
        payload: ConsumeKeyAgreementPayload<A>,
    ) -> Self::Output {
        let key_agreement_declaration = <A as IKeyAgreementAdapter>::DECLARATION;
        match create_delivery_proof(
            &build_create_delivery_proof_deps(
                self.pairing,
                self.hash_to_scalar,
                self.encoder,
                self.random,
                CaseAtDeliveryProof {
                    pairing: self.pairing,
                    hash_to_scalar: self.hash_to_scalar,
                    encoder: self.encoder,
                    decoder: self.decoder,
                    random: self.random,
                    kem: self.kem,
                    key_agreement: &payload.adapter,
                    consumer: self.consumer,
                    pairing_declaration: self.pairing_declaration,
                    encoding_declaration: copy_encoding_declaration(&self.encoding_declaration),
                    chain_forms_declaration: self.chain_forms_declaration,
                    kem_declaration: copy_kem_declaration(&self.kem_declaration),
                    key_agreement_declaration: copy_key_agreement_declaration(
                        &key_agreement_declaration,
                    ),
                    identities: self.identities.clone(),
                    marker: PhantomData::<F>,
                },
                CreateDeliveryProofDepsOverrides {
                    lookup_proof_declaration: Some(lookup_proof_declaration),
                    admit_proof_composition: Some(admit_proof_composition),
                    admit_proof_composition_deps: Some(ADMIT_PROOF_COMPOSITION_DEPS),
                },
            ),
            CreateDeliveryProofParams {
                concrete: self.delivery_proof.concrete,
                statement_version: self.delivery_proof.statement_version,
            },
            CreateDeliveryProofPayload {
                envelope_declaration: key_agreement_declaration,
                pairing_declaration: self.pairing_declaration,
            },
        ) {
            Ok(success) => success.output,
            Err(error) => Err(SolidityGenerateCaseErrorReturn::DeliveryProof(error)),
        }
    }
}

struct CaseAtKem<'a, P: IPairingArithmetic, E, F, C: ISolidityGenerateCaseConsumer> {
    pairing: &'a P,
    hash_to_scalar: &'a dyn IHashToScalarAdapter<P::Scalar>,
    encoder: &'a E,
    decoder: &'a E,
    random: &'a dyn IRandomSourceAdapter,
    kem: &'a CreateKemParams,
    key_agreement: &'a CreateKeyAgreementParams,
    delivery_proof: &'a CreateDeliveryProofParams,
    consumer: &'a C,
    payload: &'a SolidityGenerateCasePayload<'a>,
    pairing_declaration: PairingDeclaration,
    encoding_declaration: EncodingDeclaration,
    chain_forms_declaration: ChainFormsDeclaration,
    marker: PhantomData<F>,
}

impl<'a, P, E, F, C> IKemConsumer<P> for CaseAtKem<'a, P, E, F, C>
where
    P: IPairingArithmetic + IPairingReference,
    E: IEncoderAdapter + IDecoderAdapter,
    F: IChainForms,
    C: ISolidityGenerateCaseConsumer,
{
    type Output = SolidityGenerateCaseReturn<C::Output>;

    fn consume_kem<K: ICredentialKemAdapter<Pairing = P>>(
        &self,
        _params: ConsumeKemParams,
        payload: ConsumeKemPayload<K>,
    ) -> Self::Output {
        let Ok(kem_lookup) = lookup_kem_declaration(
            &build_lookup_kem_declaration_deps(Default::default()),
            build_lookup_kem_declaration_params(LookupKemDeclarationParamsOverrides {
                concrete: Some(self.kem.concrete),
            }),
            build_lookup_kem_declaration_payload(Default::default()),
        );
        let identities: Vec<AdmittedKemIdentity<'a>> = match payload.scope() {
            IdentityScope::Entitlement => self
                .payload
                .canonicals
                .iter()
                .copied()
                .map(|canonical| AdmittedKemIdentity {
                    setup_scope: SetupScope::Entitlement,
                    identity: KemIdentity::Entitlement { canonical },
                })
                .collect(),
            IdentityScope::Asset => self
                .payload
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
                    hash_to_scalar: self.hash_to_scalar,
                    encoder: self.encoder,
                    decoder: self.decoder,
                    random: self.random,
                    kem: &payload.adapter,
                    delivery_proof: self.delivery_proof,
                    consumer: self.consumer,
                    pairing_declaration: self.pairing_declaration,
                    encoding_declaration: copy_encoding_declaration(&self.encoding_declaration),
                    chain_forms_declaration: self.chain_forms_declaration,
                    kem_declaration: kem_lookup.declaration,
                    identities,
                    marker: PhantomData::<F>,
                },
                Default::default(),
            ),
            CreateKeyAgreementParams {
                concrete: self.key_agreement.concrete,
            },
            build_create_key_agreement_payload(Default::default()),
        ) {
            Ok(success) => success.output,
            Err(error) => Err(SolidityGenerateCaseErrorReturn::KeyAgreement(error)),
        }
    }
}

struct CaseAtChainForms<'a, P: IPairingArithmetic, E, C: ISolidityGenerateCaseConsumer> {
    pairing: &'a P,
    hash_to_scalar: &'a dyn IHashToScalarAdapter<P::Scalar>,
    encoder: &'a E,
    decoder: &'a E,
    random: &'a dyn IRandomSourceAdapter,
    kem: &'a CreateKemParams,
    key_agreement: &'a CreateKeyAgreementParams,
    delivery_proof: &'a CreateDeliveryProofParams,
    consumer: &'a C,
    payload: &'a SolidityGenerateCasePayload<'a>,
    pairing_declaration: PairingDeclaration,
    encoding_declaration: EncodingDeclaration,
}

impl<'a, P, E, C> IChainFormsConsumer for CaseAtChainForms<'a, P, E, C>
where
    P: IPairingArithmetic + IPairingReference,
    E: IEncoderAdapter + IDecoderAdapter,
    C: ISolidityGenerateCaseConsumer,
{
    type Output = SolidityGenerateCaseReturn<C::Output>;

    fn consume_chain_forms<F: IChainForms>(
        &self,
        _params: ConsumeChainFormsParams,
        payload: ConsumeChainFormsPayload<F>,
    ) -> Self::Output {
        match create_kem(
            &build_create_kem_deps(
                self.pairing,
                self.hash_to_scalar,
                CaseAtKem {
                    pairing: self.pairing,
                    hash_to_scalar: self.hash_to_scalar,
                    encoder: self.encoder,
                    decoder: self.decoder,
                    random: self.random,
                    kem: self.kem,
                    key_agreement: self.key_agreement,
                    delivery_proof: self.delivery_proof,
                    consumer: self.consumer,
                    payload: self.payload,
                    pairing_declaration: self.pairing_declaration,
                    encoding_declaration: copy_encoding_declaration(&self.encoding_declaration),
                    chain_forms_declaration: payload.declaration,
                    marker: PhantomData::<F>,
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
            Err(error) => Err(SolidityGenerateCaseErrorReturn::Kem(error)),
        }
    }
}

struct CaseAtEncoding<'a, P: IPairingArithmetic, C: ISolidityGenerateCaseConsumer> {
    pairing: &'a P,
    hash_to_scalar: &'a dyn IHashToScalarAdapter<P::Scalar>,
    random: &'a dyn IRandomSourceAdapter,
    chain_forms: &'a SolidityChainFormsCaseParams,
    kem: &'a CreateKemParams,
    key_agreement: &'a CreateKeyAgreementParams,
    delivery_proof: &'a CreateDeliveryProofParams,
    consumer: &'a C,
    payload: &'a SolidityGenerateCasePayload<'a>,
    pairing_declaration: PairingDeclaration,
}

impl<'a, P, C> IEncodingConsumer for CaseAtEncoding<'a, P, C>
where
    P: IPairingArithmetic + IPairingReference,
    C: ISolidityGenerateCaseConsumer,
{
    type Output = SolidityGenerateCaseReturn<C::Output>;

    fn consume_encoding<E: IEncoderAdapter + IDecoderAdapter>(
        &self,
        _params: ConsumeEncodingParams,
        payload: ConsumeEncodingPayload<E>,
    ) -> Self::Output {
        let encoder = payload.declaration.concrete;
        match create_chain_forms(
            &build_create_chain_forms_deps(
                CaseAtChainForms {
                    pairing: self.pairing,
                    hash_to_scalar: self.hash_to_scalar,
                    encoder: &payload.adapter,
                    decoder: &payload.adapter,
                    random: self.random,
                    kem: self.kem,
                    key_agreement: self.key_agreement,
                    delivery_proof: self.delivery_proof,
                    consumer: self.consumer,
                    payload: self.payload,
                    pairing_declaration: self.pairing_declaration,
                    encoding_declaration: payload.declaration,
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
                encoder,
            },
            build_create_chain_forms_payload(Default::default()),
        ) {
            Ok(success) => success.output,
            Err(error) => Err(SolidityGenerateCaseErrorReturn::ChainForms(error)),
        }
    }
}

struct CaseAtPairing<'a, C: ISolidityGenerateCaseConsumer> {
    hash_to_scalar: &'a CreateHashToScalarParams,
    encoding: &'a CreateEncodingParams,
    chain_forms: &'a SolidityChainFormsCaseParams,
    kem: &'a CreateKemParams,
    key_agreement: &'a CreateKeyAgreementParams,
    delivery_proof: &'a CreateDeliveryProofParams,
    random_source: &'a CreateRandomSourceParams,
    consumer: &'a C,
    payload: &'a SolidityGenerateCasePayload<'a>,
}

struct CaseAtRandomSource<'a, P: IPairingArithmetic, C: ISolidityGenerateCaseConsumer> {
    pairing: &'a P,
    hash_to_scalar: &'a dyn IHashToScalarAdapter<P::Scalar>,
    encoding: &'a CreateEncodingParams,
    chain_forms: &'a SolidityChainFormsCaseParams,
    kem: &'a CreateKemParams,
    key_agreement: &'a CreateKeyAgreementParams,
    delivery_proof: &'a CreateDeliveryProofParams,
    consumer: &'a C,
    payload: &'a SolidityGenerateCasePayload<'a>,
    pairing_declaration: PairingDeclaration,
}

impl<'a, P, C> IRandomSourceConsumer for CaseAtRandomSource<'a, P, C>
where
    P: IPairingArithmetic + IPairingReference,
    C: ISolidityGenerateCaseConsumer,
{
    type Output = SolidityGenerateCaseReturn<C::Output>;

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
                    kem: self.kem,
                    key_agreement: self.key_agreement,
                    delivery_proof: self.delivery_proof,
                    consumer: self.consumer,
                    payload: self.payload,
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
            Err(error) => Err(SolidityGenerateCaseErrorReturn::Encoding(error)),
        }
    }
}

struct CaseAtHashToScalar<'a, P: IPairingArithmetic, C: ISolidityGenerateCaseConsumer> {
    pairing: &'a P,
    encoding: &'a CreateEncodingParams,
    chain_forms: &'a SolidityChainFormsCaseParams,
    kem: &'a CreateKemParams,
    key_agreement: &'a CreateKeyAgreementParams,
    delivery_proof: &'a CreateDeliveryProofParams,
    random_source: &'a CreateRandomSourceParams,
    consumer: &'a C,
    payload: &'a SolidityGenerateCasePayload<'a>,
    pairing_declaration: PairingDeclaration,
}

impl<'a, P, C> IHashToScalarConsumer<P::Scalar> for CaseAtHashToScalar<'a, P, C>
where
    P: IPairingArithmetic + IPairingReference,
    C: ISolidityGenerateCaseConsumer,
{
    type Output = SolidityGenerateCaseReturn<C::Output>;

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
                    kem: self.kem,
                    key_agreement: self.key_agreement,
                    delivery_proof: self.delivery_proof,
                    consumer: self.consumer,
                    payload: self.payload,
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
            Err(error) => Err(SolidityGenerateCaseErrorReturn::RandomSource(error)),
        }
    }
}

impl<C: ISolidityGenerateCaseConsumer> IPairingConsumer for CaseAtPairing<'_, C> {
    type Output = SolidityGenerateCaseReturn<C::Output>;

    fn consume_pairing<P: IPairingArithmetic + IPairingReference>(
        &self,
        _params: ConsumePairingParams,
        payload: ConsumePairingPayload<P>,
    ) -> Self::Output {
        match create_hash_to_scalar(
            &build_create_hash_to_scalar_deps(
                CaseAtHashToScalar {
                    pairing: &payload.adapter,
                    encoding: self.encoding,
                    chain_forms: self.chain_forms,
                    kem: self.kem,
                    key_agreement: self.key_agreement,
                    delivery_proof: self.delivery_proof,
                    random_source: self.random_source,
                    consumer: self.consumer,
                    payload: self.payload,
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
            Err(error) => Err(SolidityGenerateCaseErrorReturn::HashToScalar(error)),
        }
    }
}

pub fn run_solidity_generate_case<C: ISolidityGenerateCaseConsumer>(
    deps: &SolidityGenerateCaseDeps<C>,
    params: SolidityGenerateCaseParams,
    payload: SolidityGenerateCasePayload<'_>,
) -> SolidityGenerateCaseReturn<C::Output> {
    let _: RunSolidityGenerateCaseFn<C> = run_solidity_generate_case;
    match create_pairing(
        &build_create_pairing_deps(
            CaseAtPairing {
                hash_to_scalar: &params.hash_to_scalar,
                encoding: &params.encoding,
                chain_forms: &params.chain_forms,
                kem: &params.kem,
                key_agreement: &params.key_agreement,
                delivery_proof: &params.delivery_proof,
                random_source: &params.random_source,
                consumer: &deps.consumer,
                payload: &payload,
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
        Err(error) => Err(SolidityGenerateCaseErrorReturn::Pairing(error)),
    }
}
