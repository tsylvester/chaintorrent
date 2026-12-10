#![allow(dead_code, clippy::expect_used, clippy::too_many_arguments)]

use chain_forms::{
    ADMIT_CHAIN_FORMS_COMPOSITION_DEPS, ChainFormsConcrete, ChainFormsIdentifier,
    ConsumeChainFormsParams, ConsumeChainFormsPayload, CreateChainFormsDepsOverrides,
    CreateChainFormsParamsOverrides, IChainForms, IChainFormsConsumer,
    admit_chain_forms_composition, build_create_chain_forms_deps, build_create_chain_forms_params,
    build_create_chain_forms_payload, create_chain_forms, lookup_chain_forms_declaration,
};
use core::marker::PhantomData;
use domain::{Secret, SecretConstructorParams};
use encoding::{
    ConsumeEncodingParams, ConsumeEncodingPayload, CreateEncodingDepsOverrides,
    CreateEncodingParams, IDecoderAdapter, IEncoderAdapter, IEncodingConsumer,
    build_create_encoding_deps, build_create_encoding_params, build_create_encoding_payload,
    create_encoding, lookup_encoding_declaration,
};
use envelope::{
    ConsumeKeyAgreementParams, ConsumeKeyAgreementPayload, CreateKeyAgreementParams, EnvelopeCoins,
    EnvelopeComponentsParams, EnvelopeComponentsPayload, GenerateKeysParams, GenerateKeysPayload,
    IKeyAgreementAdapter, IKeyAgreementConsumer, KeyAgreementDeclaration, KeyPairPublicKeysParams,
    KeyPairPublicKeysPayload, LookupEnvelopeDeclarationParamsOverrides,
    PublicKeysFromComponentsParams, PublicKeysFromComponentsPayload, WrapToParams, WrapToPayload,
    build_create_key_agreement_deps, build_create_key_agreement_params,
    build_create_key_agreement_payload, build_lookup_envelope_declaration_deps,
    build_lookup_envelope_declaration_params, build_lookup_envelope_declaration_payload,
    create_key_agreement, lookup_envelope_declaration,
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
    CredentialComponentsParams, CredentialComponentsPayload, DeriveIdentityParams,
    DeriveIdentityPayload, ICredentialKemAdapter, IKemConsumer, IdentityElementComponentsParams,
    IdentityElementComponentsPayload, IdentityScope, IssueParams, IssuePayload, KemDeclaration,
    KemIdentity, LookupKemDeclarationParamsOverrides, MasterScalarComponents,
    MasterScalarComponentsParams, MasterScalarComponentsPayload, ParameterSetComponentsParams,
    ParameterSetComponentsPayload, SetupParams, SetupPayload, SetupScope, admit_kem_composition,
    build_create_kem_deps, build_create_kem_params, build_create_kem_payload,
    build_lookup_kem_declaration_deps, build_lookup_kem_declaration_params,
    build_lookup_kem_declaration_payload, create_kem, lookup_kem_declaration,
};
use pairing::{
    ADMIT_PAIRING_COMPOSITION_DEPS, ConsumePairingParams, ConsumePairingPayload,
    CreatePairingParams, CreatePairingParamsOverrides, IPairingAdapter, IPairingArithmetic,
    IPairingConsumer, IPairingReference, ISampleUniformScalar, PairingDeclaration,
    SampleUniformScalarParams, SampleUniformScalarPayload, admit_pairing_composition,
    build_create_pairing_deps, build_create_pairing_params, build_create_pairing_payload,
    create_pairing, lookup_pairing_declaration,
};
use proof::{
    ADMIT_PROOF_COMPOSITION_DEPS, AlgebraicMintStatement, ConsumeDeliveryProofParams,
    ConsumeDeliveryProofPayload, CreateDeliveryProofDepsOverrides, CreateDeliveryProofParams,
    CreateDeliveryProofPayload, DeliveryContext, DeliveryProofDeclaration, IDeliveryProofAdapter,
    IDeliveryProofConsumer, MintPurpose, ProveMintParams, ProveMintPayload,
    admit_proof_composition, build_create_delivery_proof_deps, build_create_delivery_proof_params,
    create_delivery_proof, lookup_proof_declaration,
};
use random::{
    ConsumeRandomSourceParams, ConsumeRandomSourcePayload, CreateRandomSourceParams,
    FillBytesErrorReturn, IRandomSourceAdapter, IRandomSourceConsumer,
    build_create_random_source_deps, build_create_random_source_params,
    build_create_random_source_payload, create_random_source,
};

use super::interface::{
    AdmittedKemIdentity, ConsumeMintCaseParams, ConsumeMintCasePayload, DeliveryHolder,
    IMintAdapter, IMintCaseConsumer, MintAdapterPayload, MintCaseDeps, MintCaseErrorReturn,
    MintCaseParams, MintCasePayload, MintCaseReturn, MintCaseSuccessReturn,
    MintChainFormsCaseParams, MintDelivery, MintDeps, MintErrorReturn, MintFn, MintParams,
    MintPayload, MintReturn, MintSuccessReturn, MintWitnesses, MockIMintAdapterFailureMode,
    RunMintCaseFn,
};

#[derive(Default)]
pub struct AdmittedKemIdentityOverrides<'a> {
    pub setup_scope: Option<SetupScope<'a>>,
    pub identity: Option<KemIdentity<'a>>,
}

pub fn build_admitted_kem_identity<'a>(
    overrides: AdmittedKemIdentityOverrides<'a>,
) -> AdmittedKemIdentity<'a> {
    AdmittedKemIdentity {
        setup_scope: overrides.setup_scope.unwrap_or(SetupScope::Entitlement),
        identity: overrides.identity.unwrap_or(KemIdentity::Entitlement {
            canonical: b"pkg@1.0.0#1",
        }),
    }
}

#[derive(Default)]
pub struct MintParamsOverrides;

pub fn build_mint_params(_overrides: MintParamsOverrides) -> MintParams {
    MintParams
}

#[derive(Default)]
pub struct MintPayloadOverrides<'a> {
    pub identity: Option<AdmittedKemIdentity<'a>>,
}

pub fn build_mint_payload<'a, F: IChainForms>(
    context: &'a DeliveryContext<F, MintPurpose>,
    overrides: MintPayloadOverrides<'a>,
) -> MintPayload<'a, F> {
    MintPayload {
        context,
        identity: overrides
            .identity
            .unwrap_or_else(|| build_admitted_kem_identity(Default::default())),
    }
}

#[derive(Default)]
pub struct MintDepsOverrides;

pub fn build_mint_deps<
    'a,
    K: ICredentialKemAdapter,
    A: IKeyAgreementAdapter<Pairing = K::Pairing>,
    D: IDeliveryProofAdapter<Pairing = K::Pairing>,
>(
    kem: &'a K,
    key_agreement: &'a A,
    delivery_proof: &'a D,
    random: &'a dyn IRandomSourceAdapter,
    _overrides: MintDepsOverrides,
) -> MintDeps<'a, K, A, D> {
    MintDeps {
        kem,
        key_agreement,
        delivery_proof,
        random,
    }
}

#[derive(Default)]
pub struct MintAdapterPayloadOverrides<'a> {
    pub identity: Option<AdmittedKemIdentity<'a>>,
}

pub fn build_mint_adapter_payload<
    'a,
    K: ICredentialKemAdapter,
    A: IKeyAgreementAdapter<Pairing = K::Pairing>,
    D: IDeliveryProofAdapter<Pairing = K::Pairing>,
    R: IRandomSourceAdapter,
>(
    kem: &'a K,
    key_agreement: &'a A,
    delivery_proof: &'a D,
    random: &'a R,
    context: &'a DeliveryContext<D::Forms, MintPurpose>,
    overrides: MintAdapterPayloadOverrides<'a>,
) -> MintAdapterPayload<'a, K, A, D, R> {
    MintAdapterPayload {
        kem,
        key_agreement,
        delivery_proof,
        random,
        context,
        identity: overrides
            .identity
            .unwrap_or_else(|| build_admitted_kem_identity(Default::default())),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MockIMintAdapter {
    failure_mode: MockIMintAdapterFailureMode,
}

#[derive(Default)]
pub struct MockIMintAdapterOverrides {
    pub failure_mode: Option<MockIMintAdapterFailureMode>,
}

pub fn build_mock_i_mint_adapter(overrides: MockIMintAdapterOverrides) -> MockIMintAdapter {
    MockIMintAdapter {
        failure_mode: overrides
            .failure_mode
            .unwrap_or(MockIMintAdapterFailureMode::NoFailure),
    }
}

impl IMintAdapter for MockIMintAdapter {
    fn mint_delivery<P, K, A, D, R>(
        &self,
        params: MintParams,
        payload: MintAdapterPayload<'_, K, A, D, R>,
    ) -> MintReturn<P, K, A, D>
    where
        P: IPairingAdapter,
        K: ICredentialKemAdapter<Pairing = P>,
        A: IKeyAgreementAdapter<Pairing = P>,
        D: IDeliveryProofAdapter<Pairing = P>,
        R: IRandomSourceAdapter,
    {
        match self.failure_mode {
            MockIMintAdapterFailureMode::RandomSourceRefused => Err(MintErrorReturn::RandomSource(
                FillBytesErrorReturn::MockIRandomSourceAdapter,
            )),
            MockIMintAdapterFailureMode::NoFailure => mock_mint(
                &MintDeps {
                    kem: payload.kem,
                    key_agreement: payload.key_agreement,
                    delivery_proof: payload.delivery_proof,
                    random: payload.random,
                },
                params,
                MintPayload {
                    context: payload.context,
                    identity: payload.identity,
                },
            ),
        }
    }
}

#[derive(Default)]
pub struct DeliveryHolderOverrides;

pub fn build_delivery_holder<A: IKeyAgreementAdapter>(
    key_pair: A::KeyPair,
    public_keys: A::PublicKeys,
    envelope: A::Envelope,
    _overrides: DeliveryHolderOverrides,
) -> DeliveryHolder<A> {
    DeliveryHolder {
        key_pair,
        public_keys,
        envelope,
    }
}

pub struct MintWitnessesOverrides<P: IPairingAdapter> {
    pub master_scalar: Option<MasterScalarComponents<P::Scalar>>,
    pub credential_randomness: Option<Secret<P::Scalar>>,
    pub coins: Option<EnvelopeCoins<P::Scalar>>,
}

impl<P: IPairingAdapter> Default for MintWitnessesOverrides<P> {
    fn default() -> Self {
        Self {
            master_scalar: None,
            credential_randomness: None,
            coins: None,
        }
    }
}

fn sampled_scalar<P: IPairingAdapter>(byte: u8) -> Secret<P::Scalar> {
    let Ok(uniform) = Secret::try_new(SecretConstructorParams {
        value: vec![byte; <P::Scalar as ISampleUniformScalar>::UNIFORM_BYTES_LENGTH],
    });
    P::Scalar::sample_from_uniform_bytes(
        SampleUniformScalarParams,
        SampleUniformScalarPayload { uniform },
    )
    .expect("constant bytes of the declared length are a valid scalar")
    .scalar
}

pub fn build_mint_witnesses<P: IPairingAdapter>(
    overrides: MintWitnessesOverrides<P>,
) -> MintWitnesses<P> {
    MintWitnesses {
        master_scalar: overrides
            .master_scalar
            .unwrap_or_else(|| MasterScalarComponents {
                value: sampled_scalar::<P>(0x01),
            }),
        credential_randomness: overrides
            .credential_randomness
            .unwrap_or_else(|| sampled_scalar::<P>(0x02)),
        coins: overrides.coins.unwrap_or_else(|| EnvelopeCoins {
            rho: sampled_scalar::<P>(0x03),
            sigma: sampled_scalar::<P>(0x04),
        }),
    }
}

#[derive(Default)]
pub struct MintDeliveryOverrides {
    pub draws: Option<Vec<u8>>,
}

pub fn build_mint_delivery<
    P: IPairingAdapter,
    K: ICredentialKemAdapter<Pairing = P>,
    A: IKeyAgreementAdapter<Pairing = P>,
    D: IDeliveryProofAdapter<Pairing = P>,
>(
    statement: AlgebraicMintStatement<D::Forms, P::G1, P::G2>,
    proof: D::Proof,
    parameter_set: K::ParameterSet,
    identity_element: K::IdentityElement,
    credential: K::Credential,
    witnesses: MintWitnesses<P>,
    recipient: DeliveryHolder<A>,
    overrides: MintDeliveryOverrides,
) -> MintDelivery<P, K, A, D> {
    MintDelivery {
        statement,
        proof,
        parameter_set,
        identity_element,
        credential,
        witnesses,
        recipient,
        draws: overrides.draws.unwrap_or_else(|| {
            (0x01u8..=0x06u8)
                .flat_map(|byte| {
                    vec![byte; <P::Scalar as ISampleUniformScalar>::UNIFORM_BYTES_LENGTH]
                })
                .collect()
        }),
    }
}

#[derive(Default)]
pub struct MintSuccessReturnOverrides;

pub fn build_mint_success_return<
    P: IPairingAdapter,
    K: ICredentialKemAdapter<Pairing = P>,
    A: IKeyAgreementAdapter<Pairing = P>,
    D: IDeliveryProofAdapter<Pairing = P>,
>(
    delivery: MintDelivery<P, K, A, D>,
    _overrides: MintSuccessReturnOverrides,
) -> MintSuccessReturn<P, K, A, D> {
    MintSuccessReturn { delivery }
}

fn uniform<S: ISampleUniformScalar>(byte: u8) -> Secret<Vec<u8>> {
    let Ok(uniform) = Secret::try_new(SecretConstructorParams {
        value: vec![byte; S::UNIFORM_BYTES_LENGTH],
    });
    uniform
}

fn copy_secret<P: IPairingAdapter>(secret: &Secret<P::Scalar>) -> Secret<P::Scalar> {
    let Ok(copy) = Secret::try_new(SecretConstructorParams {
        value: secret.expose().clone(),
    });
    copy
}

pub fn mock_mint<
    'a,
    P: IPairingAdapter,
    K: ICredentialKemAdapter<Pairing = P>,
    A: IKeyAgreementAdapter<Pairing = P>,
    D: IDeliveryProofAdapter<Pairing = P>,
>(
    deps: &MintDeps<'a, K, A, D>,
    _params: MintParams,
    payload: MintPayload<'_, D::Forms>,
) -> MintReturn<P, K, A, D> {
    let _: MintFn<'a, P, K, A, D> = mock_mint;
    let setup = match deps.kem.setup(
        SetupParams {
            scope: payload.identity.setup_scope,
        },
        SetupPayload {
            master_uniform: uniform::<P::Scalar>(0x01),
            u0_uniform: uniform::<P::Scalar>(0x02),
            u1_uniform: uniform::<P::Scalar>(0x03),
        },
    ) {
        Ok(success) => success,
        Err(error) => return Err(MintErrorReturn::KemSetup(error)),
    };
    let derived = match deps.kem.derive_identity(
        DeriveIdentityParams,
        DeriveIdentityPayload {
            parameter_set: &setup.parameter_set,
            identity: payload.identity.identity,
        },
    ) {
        Ok(success) => success,
        Err(error) => return Err(MintErrorReturn::KemDerivation(error)),
    };
    let issued = match deps.kem.issue(
        IssueParams,
        IssuePayload {
            parameter_set: &setup.parameter_set,
            master_scalar: &setup.master_scalar,
            identity_element: &derived.identity_element,
            uniform: uniform::<P::Scalar>(0x04),
        },
    ) {
        Ok(success) => success,
        Err(error) => return Err(MintErrorReturn::KemIssuance(error)),
    };
    let generated = match deps.key_agreement.generate_keys(
        GenerateKeysParams,
        GenerateKeysPayload {
            x_uniform: uniform::<P::Scalar>(0x05),
            y_uniform: uniform::<P::Scalar>(0x06),
        },
    ) {
        Ok(success) => success,
        Err(error) => return Err(MintErrorReturn::KeyAgreementKeys(error)),
    };
    let Ok(key_public_keys) = deps.key_agreement.key_pair_public_keys(
        KeyPairPublicKeysParams,
        KeyPairPublicKeysPayload {
            key_pair: &generated.key_pair,
        },
    );
    let admitted = match deps.key_agreement.public_keys_from_components(
        PublicKeysFromComponentsParams,
        PublicKeysFromComponentsPayload {
            components: key_public_keys.components,
            possession: &generated.possession,
        },
    ) {
        Ok(success) => success,
        Err(error) => return Err(MintErrorReturn::KeyAgreementPublicKeys(error)),
    };
    let Ok(credential) = deps.kem.credential_components(
        CredentialComponentsParams,
        CredentialComponentsPayload {
            credential: &issued.credential,
        },
    );
    let wrapped = match deps.key_agreement.wrap_to(
        WrapToParams,
        WrapToPayload {
            public_keys: &admitted.public_keys,
            credential: credential.components,
        },
    ) {
        Ok(success) => success,
        Err(error) => return Err(MintErrorReturn::KeyAgreementEnvelope(error)),
    };
    let Ok(parameter_set_components) = deps.kem.parameter_set_components(
        ParameterSetComponentsParams,
        ParameterSetComponentsPayload {
            parameter_set: &setup.parameter_set,
        },
    );
    let Ok(identity_element_components) = deps.kem.identity_element_components(
        IdentityElementComponentsParams,
        IdentityElementComponentsPayload {
            identity_element: &derived.identity_element,
        },
    );
    let Ok(buyer_public_keys) = deps.key_agreement.key_pair_public_keys(
        KeyPairPublicKeysParams,
        KeyPairPublicKeysPayload {
            key_pair: &generated.key_pair,
        },
    );
    let Ok(envelope_components) = deps.key_agreement.envelope_components(
        EnvelopeComponentsParams,
        EnvelopeComponentsPayload {
            envelope: &wrapped.envelope,
        },
    );
    let statement = AlgebraicMintStatement {
        context: payload.context.clone(),
        hpub: parameter_set_components.components.hpub,
        identity_element: identity_element_components.components.element,
        buyer_keys: buyer_public_keys.components,
        envelope: envelope_components.components,
    };
    let Ok(prover_master_scalar) = deps.kem.master_scalar_components(
        MasterScalarComponentsParams,
        MasterScalarComponentsPayload {
            master_scalar: &setup.master_scalar,
        },
    );
    let Ok(witness_master_scalar) = deps.kem.master_scalar_components(
        MasterScalarComponentsParams,
        MasterScalarComponentsPayload {
            master_scalar: &setup.master_scalar,
        },
    );
    let credential_randomness = copy_secret::<P>(&issued.randomness);
    let rho = copy_secret::<P>(&wrapped.coins.rho);
    let sigma = copy_secret::<P>(&wrapped.coins.sigma);
    let proved = match deps.delivery_proof.prove_mint(
        ProveMintParams,
        ProveMintPayload {
            master_scalar: prover_master_scalar.components,
            credential_randomness: issued.randomness,
            coins: wrapped.coins,
            statement: &statement,
        },
    ) {
        Ok(success) => success,
        Err(error) => return Err(MintErrorReturn::DeliveryProof(error)),
    };
    Ok(build_mint_success_return(
        build_mint_delivery(
            statement,
            proved.proof,
            setup.parameter_set,
            derived.identity_element,
            issued.credential,
            build_mint_witnesses::<P>(MintWitnessesOverrides {
                master_scalar: Some(witness_master_scalar.components),
                credential_randomness: Some(credential_randomness),
                coins: Some(EnvelopeCoins { rho, sigma }),
            }),
            build_delivery_holder(
                generated.key_pair,
                admitted.public_keys,
                wrapped.envelope,
                Default::default(),
            ),
            Default::default(),
        ),
        Default::default(),
    ))
}

#[derive(Default)]
pub struct MintCaseParamsOverrides {
    pub pairing: Option<CreatePairingParams>,
    pub hash_to_scalar: Option<CreateHashToScalarParams>,
    pub encoding: Option<CreateEncodingParams>,
    pub chain_forms: Option<MintChainFormsCaseParams>,
    pub kem: Option<CreateKemParams>,
    pub key_agreement: Option<CreateKeyAgreementParams>,
    pub delivery_proof: Option<CreateDeliveryProofParams>,
    pub random_source: Option<CreateRandomSourceParams>,
}

pub fn build_mint_case_params(overrides: MintCaseParamsOverrides) -> MintCaseParams {
    MintCaseParams {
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
            .unwrap_or_else(|| build_mint_chain_forms_case_params(Default::default())),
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
pub struct MintChainFormsCaseParamsOverrides {
    pub concrete: Option<ChainFormsConcrete>,
    pub identifier: Option<ChainFormsIdentifier>,
}

pub fn build_mint_chain_forms_case_params(
    overrides: MintChainFormsCaseParamsOverrides,
) -> MintChainFormsCaseParams {
    MintChainFormsCaseParams {
        concrete: overrides.concrete.unwrap_or(ChainFormsConcrete::Mock),
        identifier: overrides.identifier.unwrap_or(ChainFormsIdentifier::EvmV1),
    }
}

#[derive(Default)]
pub struct MintCaseDepsOverrides;

pub fn build_mint_case_deps<C: IMintCaseConsumer>(
    consumer: C,
    _overrides: MintCaseDepsOverrides,
) -> MintCaseDeps<C> {
    MintCaseDeps { consumer }
}

#[derive(Default)]
pub struct MintCasePayloadOverrides;

pub fn build_mint_case_payload<'a>(
    canonical: &'a [u8],
    root: &'a Root,
    _overrides: MintCasePayloadOverrides,
) -> MintCasePayload<'a> {
    MintCasePayload { canonical, root }
}

#[derive(Default)]
pub struct MintCaseSuccessReturnOverrides;

pub fn build_mint_case_success_return<O>(
    output: O,
    _overrides: MintCaseSuccessReturnOverrides,
) -> MintCaseSuccessReturn<O> {
    MintCaseSuccessReturn { output }
}

#[derive(Default)]
pub struct ConsumeMintCaseParamsOverrides;

pub fn build_consume_mint_case_params(
    _overrides: ConsumeMintCaseParamsOverrides,
) -> ConsumeMintCaseParams {
    ConsumeMintCaseParams
}

#[derive(Default)]
pub struct ConsumeMintCasePayloadOverrides;

pub fn build_consume_mint_case_payload<
    'a,
    P: IPairingArithmetic + IPairingReference,
    K: ICredentialKemAdapter<Pairing = P>,
    A: IKeyAgreementAdapter<Pairing = P>,
    D: IDeliveryProofAdapter<Pairing = P>,
    R: IRandomSourceAdapter,
>(
    pairing: &'a P,
    kem: &'a K,
    key_agreement: &'a A,
    delivery_proof: &'a D,
    random: &'a R,
    identity: AdmittedKemIdentity<'a>,
    pairing_declaration: PairingDeclaration,
    kem_declaration: KemDeclaration,
    envelope_declaration: KeyAgreementDeclaration,
    proof_declaration: DeliveryProofDeclaration,
    _overrides: ConsumeMintCasePayloadOverrides,
) -> ConsumeMintCasePayload<'a, P, K, A, D, R> {
    ConsumeMintCasePayload {
        pairing,
        kem,
        key_agreement,
        delivery_proof,
        random,
        identity,
        pairing_declaration,
        kem_declaration,
        envelope_declaration,
        proof_declaration,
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

struct CaseAtDeliveryProof<'a, P, F, K, A, R, C: IMintCaseConsumer> {
    consumer: &'a C,
    params: &'a MintCaseParams,
    pairing: &'a P,
    kem: &'a K,
    key_agreement: &'a A,
    random: &'a R,
    identity: AdmittedKemIdentity<'a>,
    pairing_declaration: PairingDeclaration,
    kem_declaration: KemDeclaration,
    envelope_declaration: KeyAgreementDeclaration,
    marker: PhantomData<F>,
}

impl<'a, P, F, K, A, R, C> IDeliveryProofConsumer<P, F>
    for CaseAtDeliveryProof<'a, P, F, K, A, R, C>
where
    P: IPairingArithmetic + IPairingReference,
    F: IChainForms,
    K: ICredentialKemAdapter<Pairing = P>,
    A: IKeyAgreementAdapter<Pairing = P>,
    R: IRandomSourceAdapter,
    C: IMintCaseConsumer,
{
    type Output = MintCaseReturn<C::Output>;

    fn consume_delivery_proof<D: IDeliveryProofAdapter<Pairing = P, Forms = F>>(
        &self,
        _params: ConsumeDeliveryProofParams,
        payload: ConsumeDeliveryProofPayload<D>,
    ) -> Self::Output {
        let output = self.consumer.consume_mint_case(
            build_consume_mint_case_params(Default::default()),
            build_consume_mint_case_payload(
                self.pairing,
                self.kem,
                self.key_agreement,
                &payload.adapter,
                self.random,
                self.identity,
                self.pairing_declaration,
                copy_kem_declaration(&self.kem_declaration),
                copy_key_agreement_declaration(&self.envelope_declaration),
                payload.declaration,
                Default::default(),
            ),
        );
        Ok(MintCaseSuccessReturn { output })
    }
}

struct CaseAtKeyAgreement<'a, P: IPairingArithmetic, E, F: IChainForms, K, R, C: IMintCaseConsumer>
{
    consumer: &'a C,
    params: &'a MintCaseParams,
    pairing: &'a P,
    pairing_declaration: PairingDeclaration,
    encoder: &'a E,
    hash_to_scalar: &'a dyn IHashToScalarAdapter<P::Scalar>,
    random: &'a R,
    kem: &'a K,
    identity: AdmittedKemIdentity<'a>,
    kem_declaration: KemDeclaration,
    marker: PhantomData<F>,
}

impl<'a, P, E, F, K, R, C> IKeyAgreementConsumer<P> for CaseAtKeyAgreement<'a, P, E, F, K, R, C>
where
    P: IPairingArithmetic + IPairingReference,
    E: IEncoderAdapter,
    F: IChainForms,
    K: ICredentialKemAdapter<Pairing = P>,
    R: IRandomSourceAdapter,
    C: IMintCaseConsumer,
{
    type Output = MintCaseReturn<C::Output>;

    fn consume_key_agreement<A: IKeyAgreementAdapter<Pairing = P>>(
        &self,
        _params: ConsumeKeyAgreementParams,
        payload: ConsumeKeyAgreementPayload<A>,
    ) -> Self::Output {
        let Ok(envelope_declaration) = lookup_envelope_declaration(
            &build_lookup_envelope_declaration_deps(Default::default()),
            build_lookup_envelope_declaration_params(LookupEnvelopeDeclarationParamsOverrides {
                concrete: Some(self.params.key_agreement.concrete),
            }),
            build_lookup_envelope_declaration_payload(Default::default()),
        );
        let proof_envelope_declaration =
            copy_key_agreement_declaration(&envelope_declaration.declaration);
        let carried_envelope_declaration =
            copy_key_agreement_declaration(&envelope_declaration.declaration);
        match create_delivery_proof(
            &build_create_delivery_proof_deps(
                self.pairing,
                self.hash_to_scalar,
                self.encoder,
                self.random,
                CaseAtDeliveryProof {
                    consumer: self.consumer,
                    params: self.params,
                    pairing: self.pairing,
                    kem: self.kem,
                    key_agreement: &payload.adapter,
                    random: self.random,
                    identity: self.identity,
                    pairing_declaration: self.pairing_declaration,
                    kem_declaration: copy_kem_declaration(&self.kem_declaration),
                    envelope_declaration: carried_envelope_declaration,
                    marker: PhantomData::<F>,
                },
                CreateDeliveryProofDepsOverrides {
                    lookup_proof_declaration: Some(lookup_proof_declaration),
                    admit_proof_composition: Some(admit_proof_composition),
                    admit_proof_composition_deps: Some(ADMIT_PROOF_COMPOSITION_DEPS),
                },
            ),
            CreateDeliveryProofParams {
                concrete: self.params.delivery_proof.concrete,
                statement_version: self.params.delivery_proof.statement_version,
            },
            CreateDeliveryProofPayload {
                envelope_declaration: proof_envelope_declaration,
                pairing_declaration: self.pairing_declaration,
            },
        ) {
            Ok(success) => success.output,
            Err(error) => Err(MintCaseErrorReturn::DeliveryProof(error)),
        }
    }
}

struct CaseAtHashToScalar<'a, P: IPairingArithmetic, E, F: IChainForms, C: IMintCaseConsumer> {
    consumer: &'a C,
    params: &'a MintCaseParams,
    case_payload: &'a MintCasePayload<'a>,
    pairing: &'a P,
    pairing_declaration: PairingDeclaration,
    encoder: &'a E,
    marker: PhantomData<F>,
}

impl<'a, P, E, F, C> IHashToScalarConsumer<P::Scalar> for CaseAtHashToScalar<'a, P, E, F, C>
where
    P: IPairingArithmetic + IPairingReference,
    E: IEncoderAdapter + IDecoderAdapter,
    F: IChainForms,
    C: IMintCaseConsumer,
{
    type Output = MintCaseReturn<C::Output>;

    fn consume_hash_to_scalar<H: IHashToScalarAdapter<P::Scalar>>(
        &self,
        _params: ConsumeHashToScalarParams,
        payload: ConsumeHashToScalarPayload<P::Scalar, H>,
    ) -> Self::Output {
        match create_random_source(
            &build_create_random_source_deps(
                CaseAtRandomSource {
                    consumer: self.consumer,
                    params: self.params,
                    case_payload: self.case_payload,
                    pairing: self.pairing,
                    pairing_declaration: self.pairing_declaration,
                    encoder: self.encoder,
                    hash_to_scalar: &payload.adapter,
                    marker: PhantomData::<F>,
                },
                Default::default(),
            ),
            CreateRandomSourceParams {
                kind: self.params.random_source.kind,
            },
            build_create_random_source_payload(Default::default()),
        ) {
            Ok(success) => success.output,
            Err(error) => Err(MintCaseErrorReturn::RandomSource(error)),
        }
    }
}

struct CaseAtRandomSource<'a, P: IPairingArithmetic, E, F: IChainForms, C: IMintCaseConsumer> {
    consumer: &'a C,
    params: &'a MintCaseParams,
    case_payload: &'a MintCasePayload<'a>,
    pairing: &'a P,
    pairing_declaration: PairingDeclaration,
    encoder: &'a E,
    hash_to_scalar: &'a dyn IHashToScalarAdapter<P::Scalar>,
    marker: PhantomData<F>,
}

impl<'a, P, E, F, C> IRandomSourceConsumer for CaseAtRandomSource<'a, P, E, F, C>
where
    P: IPairingArithmetic + IPairingReference,
    E: IEncoderAdapter + IDecoderAdapter,
    F: IChainForms,
    C: IMintCaseConsumer,
{
    type Output = MintCaseReturn<C::Output>;

    fn consume_random_source<R: IRandomSourceAdapter>(
        &self,
        _params: ConsumeRandomSourceParams,
        payload: ConsumeRandomSourcePayload<R>,
    ) -> Self::Output {
        let Ok(kem_declaration) = lookup_kem_declaration(
            &build_lookup_kem_declaration_deps(Default::default()),
            build_lookup_kem_declaration_params(LookupKemDeclarationParamsOverrides {
                concrete: Some(self.params.kem.concrete),
            }),
            build_lookup_kem_declaration_payload(Default::default()),
        );
        match create_kem(
            &build_create_kem_deps(
                self.pairing,
                self.hash_to_scalar,
                CaseAtKem {
                    consumer: self.consumer,
                    params: self.params,
                    case_payload: self.case_payload,
                    pairing: self.pairing,
                    pairing_declaration: self.pairing_declaration,
                    encoder: self.encoder,
                    hash_to_scalar: self.hash_to_scalar,
                    random: &payload.source,
                    kem_declaration: kem_declaration.declaration,
                    marker: PhantomData::<F>,
                },
                CreateKemDepsOverrides {
                    admit_kem_composition: Some(admit_kem_composition),
                    lookup_kem_declaration: Some(lookup_kem_declaration),
                },
            ),
            self.params.kem,
            build_create_kem_payload(Default::default()),
        ) {
            Ok(success) => success.output,
            Err(error) => Err(MintCaseErrorReturn::Kem(error)),
        }
    }
}

struct CaseAtKem<'a, P: IPairingArithmetic, E, F: IChainForms, R, C: IMintCaseConsumer> {
    consumer: &'a C,
    params: &'a MintCaseParams,
    case_payload: &'a MintCasePayload<'a>,
    pairing: &'a P,
    pairing_declaration: PairingDeclaration,
    encoder: &'a E,
    hash_to_scalar: &'a dyn IHashToScalarAdapter<P::Scalar>,
    random: &'a R,
    kem_declaration: KemDeclaration,
    marker: PhantomData<F>,
}

impl<'a, P, E, F, R, C> IKemConsumer<P> for CaseAtKem<'a, P, E, F, R, C>
where
    P: IPairingArithmetic + IPairingReference,
    E: IEncoderAdapter,
    F: IChainForms,
    R: IRandomSourceAdapter,
    C: IMintCaseConsumer,
{
    type Output = MintCaseReturn<C::Output>;

    fn consume_kem<K: ICredentialKemAdapter<Pairing = P>>(
        &self,
        _params: ConsumeKemParams,
        payload: ConsumeKemPayload<K>,
    ) -> Self::Output {
        let identity = match payload.scope() {
            IdentityScope::Entitlement => AdmittedKemIdentity {
                setup_scope: SetupScope::Entitlement,
                identity: KemIdentity::Entitlement {
                    canonical: self.case_payload.canonical,
                },
            },
            IdentityScope::Asset => AdmittedKemIdentity {
                setup_scope: SetupScope::Asset {
                    root: self.case_payload.root,
                },
                identity: KemIdentity::Asset {
                    root: self.case_payload.root,
                },
            },
        };
        match create_key_agreement(
            &build_create_key_agreement_deps(
                self.pairing,
                self.hash_to_scalar,
                self.encoder,
                self.random,
                CaseAtKeyAgreement {
                    consumer: self.consumer,
                    params: self.params,
                    pairing: self.pairing,
                    pairing_declaration: self.pairing_declaration,
                    encoder: self.encoder,
                    hash_to_scalar: self.hash_to_scalar,
                    random: self.random,
                    kem: &payload.adapter,
                    identity,
                    kem_declaration: copy_kem_declaration(&self.kem_declaration),
                    marker: PhantomData::<F>,
                },
                Default::default(),
            ),
            CreateKeyAgreementParams {
                concrete: self.params.key_agreement.concrete,
            },
            build_create_key_agreement_payload(Default::default()),
        ) {
            Ok(success) => success.output,
            Err(error) => Err(MintCaseErrorReturn::KeyAgreement(error)),
        }
    }
}

struct CaseAtChainForms<'a, P: IPairingArithmetic, E, C: IMintCaseConsumer> {
    consumer: &'a C,
    params: &'a MintCaseParams,
    case_payload: &'a MintCasePayload<'a>,
    pairing: &'a P,
    pairing_declaration: PairingDeclaration,
    encoder: &'a E,
}

impl<'a, P, E, C> IChainFormsConsumer for CaseAtChainForms<'a, P, E, C>
where
    P: IPairingArithmetic + IPairingReference,
    E: IEncoderAdapter + IDecoderAdapter,
    C: IMintCaseConsumer,
{
    type Output = MintCaseReturn<C::Output>;

    fn consume_chain_forms<F: IChainForms>(
        &self,
        _params: ConsumeChainFormsParams,
        _payload: ConsumeChainFormsPayload<F>,
    ) -> Self::Output {
        match create_hash_to_scalar(
            &build_create_hash_to_scalar_deps(
                CaseAtHashToScalar {
                    consumer: self.consumer,
                    params: self.params,
                    case_payload: self.case_payload,
                    pairing: self.pairing,
                    pairing_declaration: self.pairing_declaration,
                    encoder: self.encoder,
                    marker: PhantomData::<F>,
                },
                CreateHashToScalarDepsOverrides {
                    lookup: Some(lookup_hash_to_scalar_declaration),
                },
            ),
            self.params.hash_to_scalar,
            build_create_hash_to_scalar_payload(Default::default()),
        ) {
            Ok(success) => success.output,
            Err(error) => Err(MintCaseErrorReturn::HashToScalar(error)),
        }
    }
}

struct CaseAtEncoding<'a, P: IPairingArithmetic, C: IMintCaseConsumer> {
    consumer: &'a C,
    params: &'a MintCaseParams,
    case_payload: &'a MintCasePayload<'a>,
    pairing: &'a P,
    pairing_declaration: PairingDeclaration,
}

impl<'a, P, C> IEncodingConsumer for CaseAtEncoding<'a, P, C>
where
    P: IPairingArithmetic + IPairingReference,
    C: IMintCaseConsumer,
{
    type Output = MintCaseReturn<C::Output>;

    fn consume_encoding<E: IEncoderAdapter + IDecoderAdapter>(
        &self,
        _params: ConsumeEncodingParams,
        payload: ConsumeEncodingPayload<E>,
    ) -> Self::Output {
        match create_chain_forms(
            &build_create_chain_forms_deps(
                CaseAtChainForms {
                    consumer: self.consumer,
                    params: self.params,
                    case_payload: self.case_payload,
                    pairing: self.pairing,
                    pairing_declaration: self.pairing_declaration,
                    encoder: &payload.adapter,
                },
                &payload.adapter,
                CreateChainFormsDepsOverrides {
                    lookup_chain_forms_declaration: Some(lookup_chain_forms_declaration),
                    admit_chain_forms_composition: Some(admit_chain_forms_composition),
                    admit_chain_forms_composition_deps: Some(ADMIT_CHAIN_FORMS_COMPOSITION_DEPS),
                },
            ),
            build_create_chain_forms_params(CreateChainFormsParamsOverrides {
                concrete: Some(self.params.chain_forms.concrete),
                identifier: Some(self.params.chain_forms.identifier),
                encoder: Some(payload.declaration.concrete),
            }),
            build_create_chain_forms_payload(Default::default()),
        ) {
            Ok(success) => success.output,
            Err(error) => Err(MintCaseErrorReturn::ChainForms(error)),
        }
    }
}

struct CaseAtPairing<'a, C: IMintCaseConsumer> {
    consumer: &'a C,
    params: &'a MintCaseParams,
    case_payload: &'a MintCasePayload<'a>,
}

impl<C: IMintCaseConsumer> IPairingConsumer for CaseAtPairing<'_, C> {
    type Output = MintCaseReturn<C::Output>;

    fn consume_pairing<P: IPairingArithmetic + IPairingReference>(
        &self,
        _params: ConsumePairingParams,
        payload: ConsumePairingPayload<P>,
    ) -> Self::Output {
        match create_encoding(
            &build_create_encoding_deps(
                CaseAtEncoding {
                    consumer: self.consumer,
                    params: self.params,
                    case_payload: self.case_payload,
                    pairing: &payload.adapter,
                    pairing_declaration: payload.declaration,
                },
                CreateEncodingDepsOverrides {
                    lookup: Some(lookup_encoding_declaration),
                },
            ),
            CreateEncodingParams {
                selection: self.params.encoding.selection,
            },
            build_create_encoding_payload(Default::default()),
        ) {
            Ok(success) => success.output,
            Err(error) => Err(MintCaseErrorReturn::Encoding(error)),
        }
    }
}

pub fn run_mint_case<C: IMintCaseConsumer>(
    deps: &MintCaseDeps<C>,
    params: MintCaseParams,
    payload: MintCasePayload<'_>,
) -> MintCaseReturn<C::Output> {
    let _: RunMintCaseFn<C> = run_mint_case;
    match create_pairing(
        &build_create_pairing_deps(
            CaseAtPairing {
                consumer: &deps.consumer,
                params: &params,
                case_payload: &payload,
            },
            lookup_pairing_declaration,
            admit_pairing_composition,
            ADMIT_PAIRING_COMPOSITION_DEPS,
            Default::default(),
        ),
        build_create_pairing_params(CreatePairingParamsOverrides {
            concrete: Some(params.pairing.concrete),
            required_curve: Some(params.pairing.required_curve),
            required_verifier_group_arithmetic: Some(
                params.pairing.required_verifier_group_arithmetic,
            ),
            required_precompile_encodings: Some(
                params.pairing.required_precompile_encodings.clone(),
            ),
            required_target_group_encoding: Some(params.pairing.required_target_group_encoding),
        }),
        build_create_pairing_payload(Default::default()),
    ) {
        Ok(success) => success.output,
        Err(error) => Err(MintCaseErrorReturn::Pairing(error)),
    }
}
