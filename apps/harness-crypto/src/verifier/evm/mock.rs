#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_arguments
)]

use alloy::transports::mock::Asserter;
use chain::{
    AdmitChainCompositionFn, ConsumeChainParams, ConsumeChainPayload, CreateChainDepsOverrides,
    CreateChainParams, CreateChainPayload, IChainAdapter, IChainConsumer, IEntitlementStateAdapter,
    admit_chain_composition, build_create_chain_deps, build_create_chain_params, create_chain,
    lookup_chain_declaration,
};
use chain_forms::{
    ADMIT_CHAIN_FORMS_COMPOSITION_DEPS, ConsumeChainFormsParams, ConsumeChainFormsPayload,
    CreateChainFormsDepsOverrides, CreateChainFormsParams, CreateChainFormsParamsOverrides,
    IChainForms, IChainFormsConsumer, admit_chain_forms_composition, build_create_chain_forms_deps,
    build_create_chain_forms_params, build_create_chain_forms_payload, create_chain_forms,
    lookup_chain_forms_declaration,
};
use encoding::{
    CanonicalFieldValue, ConsumeEncodingParams, ConsumeEncodingPayload, CreateEncodingParams,
    IEncoderAdapter, IEncodingConsumer, build_create_encoding_deps, build_create_encoding_params,
    build_create_encoding_payload, create_encoding, lookup_encoding_declaration,
};
use hash_to_scalar::{
    ConsumeHashToScalarParams, ConsumeHashToScalarPayload, CreateHashToScalarParams,
    IHashToScalarAdapter, IHashToScalarConsumer, build_create_hash_to_scalar_deps,
    build_create_hash_to_scalar_params, build_create_hash_to_scalar_payload, create_hash_to_scalar,
    lookup_hash_to_scalar_declaration,
};
use pairing::{
    ADMIT_PAIRING_COMPOSITION_DEPS, ConsumePairingParams, ConsumePairingPayload,
    CreatePairingParams, IPairingAdapter, IPairingArithmetic, IPairingConsumer, IPairingReference,
    PairingDeclaration, VerifierGroupArithmetic, admit_pairing_composition,
    build_create_pairing_deps, build_create_pairing_params, build_create_pairing_payload,
    create_pairing, lookup_pairing_declaration,
};
use proof::{
    ADMIT_PROOF_COMPOSITION_DEPS, ConsumeDeliveryProofParams, ConsumeDeliveryProofPayload,
    CreateDeliveryProofDepsOverrides, CreateDeliveryProofParams,
    CreateDeliveryProofPayloadOverrides, IDeliveryProofAdapter, IDeliveryProofConsumer,
    admit_proof_composition, build_create_delivery_proof_deps, build_create_delivery_proof_params,
    build_create_delivery_proof_payload, create_delivery_proof, lookup_proof_declaration,
};
use random::{
    ConsumeRandomSourceParams, ConsumeRandomSourcePayload, CreateRandomSourceParams,
    CreateRandomSourcePayload, IRandomSourceAdapter, IRandomSourceConsumer,
    build_create_random_source_deps, build_create_random_source_params, create_random_source,
};

use super::interface::{
    ConsumeEvmVerifierCaseParams, ConsumeEvmVerifierCasePayload, EvmVerifier, EvmVerifierCaseDeps,
    EvmVerifierCaseErrorReturn, EvmVerifierCaseParams, EvmVerifierCasePayload,
    EvmVerifierCaseReturn, EvmVerifierCaseSuccessReturn, EvmVerifierConstructorParams,
    IEvmVerifierCaseConsumer, RunEvmVerifierCaseFn,
};

#[derive(Default)]
pub struct EvmVerifierConstructorParamsOverrides {
    pub verifier_address: Option<CanonicalFieldValue>,
}

pub(crate) fn build_evm_verifier_constructor_params<'a, P, C, D>(
    pairing: &'a P,
    chain: &'a C,
    delivery_proof: &'a D,
    overrides: EvmVerifierConstructorParamsOverrides,
) -> EvmVerifierConstructorParams<'a, P, C, D>
where
    P: IPairingAdapter,
    C: IChainAdapter,
    D: IDeliveryProofAdapter<Pairing = P, Forms = <C as IEntitlementStateAdapter>::Forms>,
{
    EvmVerifierConstructorParams {
        pairing,
        chain,
        delivery_proof,
        verifier_address: overrides
            .verifier_address
            .unwrap_or(CanonicalFieldValue::FixedBytes20([0x11; 20])),
    }
}

pub(crate) fn build_evm_verifier<'a, P, C, D>(
    pairing: &'a P,
    chain: &'a C,
    delivery_proof: &'a D,
    asserter: Asserter,
    overrides: EvmVerifierConstructorParamsOverrides,
) -> EvmVerifier<'a, P, C, D>
where
    P: IPairingAdapter,
    C: IChainAdapter,
    D: IDeliveryProofAdapter<Pairing = P, Forms = <C as IEntitlementStateAdapter>::Forms>,
{
    EvmVerifier::try_new_mocked(
        build_evm_verifier_constructor_params(pairing, chain, delivery_proof, overrides),
        asserter,
    )
    .expect("built params are admitted and the runtime builds")
}

#[derive(Default)]
pub struct EvmVerifierCaseParamsOverrides {
    pub pairing: Option<CreatePairingParams>,
    pub hash_to_scalar: Option<CreateHashToScalarParams>,
    pub encoding: Option<CreateEncodingParams>,
    pub chain_forms: Option<CreateChainFormsParams>,
    pub chain: Option<CreateChainParams>,
    pub delivery_proof: Option<CreateDeliveryProofParams>,
    pub random_source: Option<CreateRandomSourceParams>,
}

pub fn build_evm_verifier_case_params(
    overrides: EvmVerifierCaseParamsOverrides,
) -> EvmVerifierCaseParams {
    EvmVerifierCaseParams {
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
            .unwrap_or_else(|| build_create_chain_forms_params(Default::default())),
        chain: overrides
            .chain
            .unwrap_or_else(|| build_create_chain_params(Default::default())),
        delivery_proof: overrides
            .delivery_proof
            .unwrap_or_else(|| build_create_delivery_proof_params(Default::default())),
        random_source: overrides
            .random_source
            .unwrap_or_else(|| build_create_random_source_params(Default::default())),
    }
}

#[derive(Default)]
pub struct EvmVerifierCaseDepsOverrides;

pub fn build_evm_verifier_case_deps<C: IEvmVerifierCaseConsumer>(
    consumer: C,
    _overrides: EvmVerifierCaseDepsOverrides,
) -> EvmVerifierCaseDeps<C> {
    EvmVerifierCaseDeps { consumer }
}

#[derive(Default)]
pub struct EvmVerifierCasePayloadOverrides;

pub fn build_evm_verifier_case_payload(
    _overrides: EvmVerifierCasePayloadOverrides,
) -> EvmVerifierCasePayload {
    EvmVerifierCasePayload
}

#[derive(Default)]
pub struct EvmVerifierCaseSuccessReturnOverrides;

pub fn build_evm_verifier_case_success_return<O>(
    output: O,
    _overrides: EvmVerifierCaseSuccessReturnOverrides,
) -> EvmVerifierCaseSuccessReturn<O> {
    EvmVerifierCaseSuccessReturn { output }
}

#[derive(Default)]
pub struct ConsumeEvmVerifierCaseParamsOverrides;

pub fn build_consume_evm_verifier_case_params(
    _overrides: ConsumeEvmVerifierCaseParamsOverrides,
) -> ConsumeEvmVerifierCaseParams {
    ConsumeEvmVerifierCaseParams
}

#[derive(Default)]
pub struct ConsumeEvmVerifierCasePayloadOverrides;

pub fn build_consume_evm_verifier_case_payload<'a, P, C, D>(
    pairing: &'a P,
    verifier_form: VerifierGroupArithmetic,
    chain: &'a C,
    delivery_proof: &'a D,
    _overrides: ConsumeEvmVerifierCasePayloadOverrides,
) -> ConsumeEvmVerifierCasePayload<'a, P, C, D>
where
    P: IPairingArithmetic + IPairingReference,
    C: IChainAdapter,
    D: IDeliveryProofAdapter<Pairing = P, Forms = <C as IEntitlementStateAdapter>::Forms>,
{
    ConsumeEvmVerifierCasePayload {
        pairing,
        verifier_form,
        chain,
        delivery_proof,
    }
}

struct CaseAtDeliveryProof<'a, P: IPairingArithmetic, K: IChainAdapter, C: IEvmVerifierCaseConsumer>
{
    pairing: &'a P,
    pairing_declaration: PairingDeclaration,
    chain: &'a K,
    consumer: &'a C,
}

impl<'a, P, K, C> IDeliveryProofConsumer<P, K::Forms> for CaseAtDeliveryProof<'a, P, K, C>
where
    P: IPairingArithmetic + IPairingReference,
    K: IChainAdapter,
    C: IEvmVerifierCaseConsumer,
{
    type Output = EvmVerifierCaseReturn<C::Output>;

    fn consume_delivery_proof<D: IDeliveryProofAdapter<Pairing = P, Forms = K::Forms>>(
        &self,
        _params: ConsumeDeliveryProofParams,
        payload: ConsumeDeliveryProofPayload<D>,
    ) -> Self::Output {
        Ok(EvmVerifierCaseSuccessReturn {
            output: self.consumer.consume_evm_verifier_case(
                build_consume_evm_verifier_case_params(Default::default()),
                build_consume_evm_verifier_case_payload(
                    self.pairing,
                    self.pairing_declaration.verifier_group_arithmetic,
                    self.chain,
                    &payload.adapter,
                    Default::default(),
                ),
            ),
        })
    }
}

struct CaseAtChain<'a, P, E, C>
where
    P: IPairingArithmetic,
    E: IEncoderAdapter,
    C: IEvmVerifierCaseConsumer,
{
    pairing: &'a P,
    pairing_declaration: PairingDeclaration,
    hashing: &'a dyn IHashToScalarAdapter<P::Scalar>,
    encoder: &'a E,
    source: &'a dyn IRandomSourceAdapter,
    delivery_proof: &'a CreateDeliveryProofParams,
    consumer: &'a C,
}

impl<P, E, C> IChainConsumer for CaseAtChain<'_, P, E, C>
where
    P: IPairingArithmetic + IPairingReference,
    E: IEncoderAdapter,
    C: IEvmVerifierCaseConsumer,
{
    type Output = EvmVerifierCaseReturn<C::Output>;

    fn consume_chain<K: IChainAdapter>(
        &self,
        _params: ConsumeChainParams,
        payload: ConsumeChainPayload<K>,
    ) -> Self::Output {
        let delivery_proof_deps = build_create_delivery_proof_deps(
            self.pairing,
            self.hashing,
            self.encoder,
            self.source,
            CaseAtDeliveryProof {
                pairing: self.pairing,
                pairing_declaration: self.pairing_declaration,
                chain: &payload.adapter,
                consumer: self.consumer,
            },
            CreateDeliveryProofDepsOverrides {
                lookup_proof_declaration: Some(lookup_proof_declaration),
                admit_proof_composition: Some(admit_proof_composition),
                admit_proof_composition_deps: Some(ADMIT_PROOF_COMPOSITION_DEPS),
            },
        );
        match create_delivery_proof(
            &delivery_proof_deps,
            CreateDeliveryProofParams {
                concrete: self.delivery_proof.concrete,
                statement_version: self.delivery_proof.statement_version,
            },
            build_create_delivery_proof_payload(CreateDeliveryProofPayloadOverrides {
                pairing_declaration: Some(self.pairing_declaration),
                ..Default::default()
            }),
        ) {
            Ok(success) => success.output,
            Err(error) => Err(EvmVerifierCaseErrorReturn::DeliveryProof(error)),
        }
    }
}

struct CaseAtChainForms<'a, P, E, C>
where
    P: IPairingArithmetic,
    E: IEncoderAdapter,
    C: IEvmVerifierCaseConsumer,
{
    pairing: &'a P,
    pairing_declaration: PairingDeclaration,
    hashing: &'a dyn IHashToScalarAdapter<P::Scalar>,
    encoder: &'a E,
    source: &'a dyn IRandomSourceAdapter,
    chain: &'a CreateChainParams,
    delivery_proof: &'a CreateDeliveryProofParams,
    consumer: &'a C,
}

impl<P, E, C> IChainFormsConsumer for CaseAtChainForms<'_, P, E, C>
where
    P: IPairingArithmetic + IPairingReference,
    E: IEncoderAdapter,
    C: IEvmVerifierCaseConsumer,
{
    type Output = EvmVerifierCaseReturn<C::Output>;

    fn consume_chain_forms<F: IChainForms>(
        &self,
        _params: ConsumeChainFormsParams,
        payload: ConsumeChainFormsPayload<F>,
    ) -> Self::Output {
        let admit_chain_composition_fn: AdmitChainCompositionFn = admit_chain_composition;
        let chain_deps = build_create_chain_deps(
            admit_chain_composition_fn,
            CaseAtChain {
                pairing: self.pairing,
                pairing_declaration: self.pairing_declaration,
                hashing: self.hashing,
                encoder: self.encoder,
                source: self.source,
                delivery_proof: self.delivery_proof,
                consumer: self.consumer,
            },
            CreateChainDepsOverrides {
                lookup_chain_declaration: Some(lookup_chain_declaration),
            },
        );
        match create_chain::<F, _>(
            &chain_deps,
            self.chain.clone(),
            CreateChainPayload {
                forms: &payload.declaration,
            },
        ) {
            Ok(success) => success.output,
            Err(error) => Err(EvmVerifierCaseErrorReturn::Chain(error)),
        }
    }
}

struct CaseAtEncoding<'a, P, C>
where
    P: IPairingArithmetic,
    C: IEvmVerifierCaseConsumer,
{
    pairing: &'a P,
    pairing_declaration: PairingDeclaration,
    hashing: &'a dyn IHashToScalarAdapter<P::Scalar>,
    source: &'a dyn IRandomSourceAdapter,
    chain_forms: &'a CreateChainFormsParams,
    chain: &'a CreateChainParams,
    delivery_proof: &'a CreateDeliveryProofParams,
    consumer: &'a C,
}

impl<P, C> IEncodingConsumer for CaseAtEncoding<'_, P, C>
where
    P: IPairingArithmetic + IPairingReference,
    C: IEvmVerifierCaseConsumer,
{
    type Output = EvmVerifierCaseReturn<C::Output>;

    fn consume_encoding<E: IEncoderAdapter + encoding::IDecoderAdapter>(
        &self,
        _params: ConsumeEncodingParams,
        payload: ConsumeEncodingPayload<E>,
    ) -> Self::Output {
        let chain_forms_deps = build_create_chain_forms_deps(
            CaseAtChainForms {
                pairing: self.pairing,
                pairing_declaration: self.pairing_declaration,
                hashing: self.hashing,
                encoder: &payload.adapter,
                source: self.source,
                chain: self.chain,
                delivery_proof: self.delivery_proof,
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
            &chain_forms_deps,
            build_create_chain_forms_params(CreateChainFormsParamsOverrides {
                concrete: Some(self.chain_forms.concrete),
                identifier: Some(self.chain_forms.identifier),
                encoder: Some(payload.declaration.concrete),
            }),
            build_create_chain_forms_payload(Default::default()),
        ) {
            Ok(success) => success.output,
            Err(error) => Err(EvmVerifierCaseErrorReturn::ChainForms(error)),
        }
    }
}

struct CaseAtRandomSource<'a, P, C>
where
    P: IPairingArithmetic,
    C: IEvmVerifierCaseConsumer,
{
    pairing: &'a P,
    pairing_declaration: PairingDeclaration,
    hashing: &'a dyn IHashToScalarAdapter<P::Scalar>,
    encoding: &'a CreateEncodingParams,
    chain_forms: &'a CreateChainFormsParams,
    chain: &'a CreateChainParams,
    delivery_proof: &'a CreateDeliveryProofParams,
    consumer: &'a C,
}

impl<P, C> IRandomSourceConsumer for CaseAtRandomSource<'_, P, C>
where
    P: IPairingArithmetic + IPairingReference,
    C: IEvmVerifierCaseConsumer,
{
    type Output = EvmVerifierCaseReturn<C::Output>;

    fn consume_random_source<K: IRandomSourceAdapter>(
        &self,
        _params: ConsumeRandomSourceParams,
        payload: ConsumeRandomSourcePayload<K>,
    ) -> Self::Output {
        let encoding_deps = build_create_encoding_deps(
            CaseAtEncoding {
                pairing: self.pairing,
                pairing_declaration: self.pairing_declaration,
                hashing: self.hashing,
                source: &payload.source,
                chain_forms: self.chain_forms,
                chain: self.chain,
                delivery_proof: self.delivery_proof,
                consumer: self.consumer,
            },
            encoding::CreateEncodingDepsOverrides {
                lookup: Some(lookup_encoding_declaration),
            },
        );
        match create_encoding(
            &encoding_deps,
            CreateEncodingParams {
                selection: self.encoding.selection,
            },
            build_create_encoding_payload(Default::default()),
        ) {
            Ok(success) => success.output,
            Err(error) => Err(EvmVerifierCaseErrorReturn::Encoding(error)),
        }
    }
}

struct CaseAtHashToScalar<'a, P, C>
where
    P: IPairingArithmetic,
    C: IEvmVerifierCaseConsumer,
{
    pairing: &'a P,
    pairing_declaration: PairingDeclaration,
    random_source: &'a CreateRandomSourceParams,
    encoding: &'a CreateEncodingParams,
    chain_forms: &'a CreateChainFormsParams,
    chain: &'a CreateChainParams,
    delivery_proof: &'a CreateDeliveryProofParams,
    consumer: &'a C,
}

impl<P, C> IHashToScalarConsumer<P::Scalar> for CaseAtHashToScalar<'_, P, C>
where
    P: IPairingArithmetic + IPairingReference,
    C: IEvmVerifierCaseConsumer,
{
    type Output = EvmVerifierCaseReturn<C::Output>;

    fn consume_hash_to_scalar<K: IHashToScalarAdapter<P::Scalar>>(
        &self,
        _params: ConsumeHashToScalarParams,
        payload: ConsumeHashToScalarPayload<P::Scalar, K>,
    ) -> Self::Output {
        let random_source_deps = build_create_random_source_deps(
            CaseAtRandomSource {
                pairing: self.pairing,
                pairing_declaration: self.pairing_declaration,
                hashing: &payload.adapter,
                encoding: self.encoding,
                chain_forms: self.chain_forms,
                chain: self.chain,
                delivery_proof: self.delivery_proof,
                consumer: self.consumer,
            },
            Default::default(),
        );
        match create_random_source(
            &random_source_deps,
            CreateRandomSourceParams {
                kind: self.random_source.kind,
            },
            CreateRandomSourcePayload,
        ) {
            Ok(success) => success.output,
            Err(error) => Err(EvmVerifierCaseErrorReturn::RandomSource(error)),
        }
    }
}

struct CaseAtPairing<'a, C: IEvmVerifierCaseConsumer> {
    hash_to_scalar: &'a CreateHashToScalarParams,
    random_source: &'a CreateRandomSourceParams,
    encoding: &'a CreateEncodingParams,
    chain_forms: &'a CreateChainFormsParams,
    chain: &'a CreateChainParams,
    delivery_proof: &'a CreateDeliveryProofParams,
    consumer: &'a C,
}

impl<C: IEvmVerifierCaseConsumer> IPairingConsumer for CaseAtPairing<'_, C> {
    type Output = EvmVerifierCaseReturn<C::Output>;

    fn consume_pairing<P: IPairingArithmetic + IPairingReference>(
        &self,
        _params: ConsumePairingParams,
        payload: ConsumePairingPayload<P>,
    ) -> Self::Output {
        let hash_to_scalar_deps = build_create_hash_to_scalar_deps(
            CaseAtHashToScalar {
                pairing: &payload.adapter,
                pairing_declaration: payload.declaration,
                random_source: self.random_source,
                encoding: self.encoding,
                chain_forms: self.chain_forms,
                chain: self.chain,
                delivery_proof: self.delivery_proof,
                consumer: self.consumer,
            },
            hash_to_scalar::CreateHashToScalarDepsOverrides {
                lookup: Some(lookup_hash_to_scalar_declaration),
            },
        );
        match create_hash_to_scalar(
            &hash_to_scalar_deps,
            *self.hash_to_scalar,
            build_create_hash_to_scalar_payload(Default::default()),
        ) {
            Ok(success) => success.output,
            Err(error) => Err(EvmVerifierCaseErrorReturn::HashToScalar(error)),
        }
    }
}

pub fn run_evm_verifier_case<C: IEvmVerifierCaseConsumer>(
    deps: &EvmVerifierCaseDeps<C>,
    params: EvmVerifierCaseParams,
    _payload: EvmVerifierCasePayload,
) -> EvmVerifierCaseReturn<C::Output> {
    let _: RunEvmVerifierCaseFn<C> = run_evm_verifier_case;
    let pairing_deps = build_create_pairing_deps(
        CaseAtPairing {
            hash_to_scalar: &params.hash_to_scalar,
            random_source: &params.random_source,
            encoding: &params.encoding,
            chain_forms: &params.chain_forms,
            chain: &params.chain,
            delivery_proof: &params.delivery_proof,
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
        Err(error) => Err(EvmVerifierCaseErrorReturn::Pairing(error)),
    }
}
