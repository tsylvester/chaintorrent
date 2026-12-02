#![allow(dead_code, clippy::expect_used, clippy::too_many_arguments)]

use super::interface::{
    ConsumeMintStatementCaseParams, ConsumeMintStatementCasePayload, IMintStatementCaseConsumer,
    MintFirstMessages, MintPurpose, MintStatement, MintStatementCaseDeps,
    MintStatementCaseErrorReturn, MintStatementCaseParams, MintStatementCasePayload,
    MintStatementCaseReturn, MintStatementCaseSuccessReturn, MintStatementChainFormsCaseParams,
    MintStatementDescription, MintStatementDescriptionConstructorParams, RunMintStatementCaseFn,
    UndeclaredDeliveryPurposeCode,
};
use chain_forms::{
    ADMIT_CHAIN_FORMS_COMPOSITION_DEPS, ChainFormsConcrete, ChainFormsIdentifier,
    ConsumeChainFormsParams, ConsumeChainFormsPayload, CreateChainFormsDeps,
    CreateChainFormsDepsOverrides, CreateChainFormsParamsOverrides, IChainForms,
    IChainFormsConsumer, admit_chain_forms_composition, build_create_chain_forms_deps,
    build_create_chain_forms_params, build_create_chain_forms_payload, create_chain_forms,
    lookup_chain_forms_declaration,
};
use domain::{
    ParameterSetIdentifier, ParameterSetIdentifierConstructorParamsOverrides,
    SecretConstructorParamsOverrides, SuiteIdentifier, SuiteIdentifierConstructorParamsOverrides,
    build_parameter_set_identifier, build_secret, build_suite_identifier,
};
use encoding::{
    CanonicalFieldKind, CanonicalFieldValue, CanonicalFields, ConsumeEncodingParams,
    ConsumeEncodingPayload, CreateEncodingDepsOverrides, CreateEncodingParams,
    CreateEncodingParamsOverrides, FromFieldParamsOverrides, ICanonicalField, IDecoderAdapter,
    IEncoderAdapter, IEncodingConsumer, ToFieldParams, build_create_encoding_deps,
    build_create_encoding_params, build_create_encoding_payload, build_from_field_params,
    create_encoding, lookup_encoding_declaration,
};
use envelope::{
    EnvelopeComponents, EnvelopeComponentsOverrides, PublicKeysComponents,
    PublicKeysComponentsOverrides, build_envelope_components, build_public_keys_components,
};
use hashing::{Root, RootConstructorParamsOverrides, build_root};
use pairing::{
    ConsumePairingParams, ConsumePairingPayload, CreatePairingParams, EncodeG1Params,
    EncodeG1Payload, EncodeG2Params, EncodeG2Payload, G1GeneratorParams, G1GeneratorPayload,
    G2GeneratorParams, G2GeneratorPayload, IPairingAdapter, IPairingArithmetic, IPairingConsumer,
    IPairingReference, ISampleUniformScalar, MulG1Params, MulG1Payload, MulG2Params, MulG2Payload,
    SampleUniformScalarParams, SampleUniformScalarPayload, admit_pairing_composition,
    build_admit_pairing_composition_deps, build_create_pairing_deps, build_create_pairing_params,
    build_create_pairing_payload, create_pairing, lookup_pairing_declaration,
};

#[derive(Default)]
pub struct UndeclaredDeliveryPurposeCodeOverrides {
    pub code: Option<u16>,
}

pub fn build_undeclared_delivery_purpose_code(
    overrides: UndeclaredDeliveryPurposeCodeOverrides,
) -> UndeclaredDeliveryPurposeCode {
    UndeclaredDeliveryPurposeCode {
        code: overrides.code.unwrap_or(5),
    }
}

pub struct MintFirstMessagesOverrides<G1, G2> {
    pub hpub: Option<G2>,
    pub c1: Option<G1>,
    pub c2: Option<G1>,
    pub d1: Option<G2>,
    pub d2: Option<G2>,
}

impl<G1, G2> Default for MintFirstMessagesOverrides<G1, G2> {
    fn default() -> Self {
        Self {
            hpub: None,
            c1: None,
            c2: None,
            d1: None,
            d2: None,
        }
    }
}

pub fn build_mint_first_messages<P: IPairingAdapter>(
    pairing: &P,
    overrides: MintFirstMessagesOverrides<P::G1, P::G2>,
) -> MintFirstMessages<P::G1, P::G2> {
    MintFirstMessages {
        hpub: overrides.hpub.unwrap_or_else(|| g2_mul(pairing, 0x27)),
        c1: overrides.c1.unwrap_or_else(|| g1_mul(pairing, 0x28)),
        c2: overrides.c2.unwrap_or_else(|| g1_mul(pairing, 0x29)),
        d1: overrides.d1.unwrap_or_else(|| g2_mul(pairing, 0x2A)),
        d2: overrides.d2.unwrap_or_else(|| g2_mul(pairing, 0x2B)),
    }
}

pub struct MintStatementOverrides<P: IPairingAdapter, F: IChainForms> {
    pub suite_identifier: Option<SuiteIdentifier>,
    pub chain: Option<F::ChainIdentifier>,
    pub entitlement_contract: Option<F::Identity>,
    pub asset_root: Option<Root>,
    pub parameter_set_identifier: Option<ParameterSetIdentifier>,
    pub source_entitlement: Option<F::Entitlement>,
    pub target_entitlement: Option<F::Entitlement>,
    pub old_interval: Option<F::Interval>,
    pub new_interval: Option<F::Interval>,
    pub purpose: Option<MintPurpose>,
    pub seller: Option<F::Identity>,
    pub buyer: Option<F::Identity>,
    pub buyer_keys: Option<PublicKeysComponents<P::G1, P::G2>>,
    pub envelope: Option<EnvelopeComponents<P::G1, P::G2>>,
    pub expiry: Option<u64>,
    pub first_messages: Option<MintFirstMessages<P::G1, P::G2>>,
}

impl<P: IPairingAdapter, F: IChainForms> Default for MintStatementOverrides<P, F> {
    fn default() -> Self {
        Self {
            suite_identifier: None,
            chain: None,
            entitlement_contract: None,
            asset_root: None,
            parameter_set_identifier: None,
            source_entitlement: None,
            target_entitlement: None,
            old_interval: None,
            new_interval: None,
            purpose: None,
            seller: None,
            buyer: None,
            buyer_keys: None,
            envelope: None,
            expiry: None,
            first_messages: None,
        }
    }
}

pub fn build_mint_statement<P: IPairingAdapter, F: IChainForms>(
    pairing: &P,
    overrides: MintStatementOverrides<P, F>,
) -> MintStatement<P, F> {
    MintStatement {
        suite_identifier: overrides.suite_identifier.unwrap_or_else(|| {
            build_suite_identifier(SuiteIdentifierConstructorParamsOverrides::default())
        }),
        chain: overrides
            .chain
            .unwrap_or_else(|| form_from_seed::<F::ChainIdentifier>(0x11)),
        entitlement_contract: overrides
            .entitlement_contract
            .unwrap_or_else(|| form_from_seed::<F::Identity>(0x12)),
        asset_root: overrides
            .asset_root
            .unwrap_or_else(|| build_root(RootConstructorParamsOverrides::default())),
        parameter_set_identifier: overrides.parameter_set_identifier.unwrap_or_else(|| {
            build_parameter_set_identifier(
                ParameterSetIdentifierConstructorParamsOverrides::default(),
            )
        }),
        source_entitlement: overrides
            .source_entitlement
            .unwrap_or_else(|| form_from_seed::<F::Entitlement>(0x13)),
        target_entitlement: overrides
            .target_entitlement
            .unwrap_or_else(|| form_from_seed::<F::Entitlement>(0x14)),
        old_interval: overrides
            .old_interval
            .unwrap_or_else(|| form_from_seed::<F::Interval>(0x15)),
        new_interval: overrides
            .new_interval
            .unwrap_or_else(|| form_from_seed::<F::Interval>(0x16)),
        purpose: overrides.purpose.unwrap_or(MintPurpose::Mint),
        seller: overrides
            .seller
            .unwrap_or_else(|| form_from_seed::<F::Identity>(0x17)),
        buyer: overrides
            .buyer
            .unwrap_or_else(|| form_from_seed::<F::Identity>(0x18)),
        buyer_keys: overrides.buyer_keys.unwrap_or_else(|| {
            build_public_keys_components(
                pairing,
                PublicKeysComponentsOverrides {
                    pk1: Some(g1_mul(pairing, 0x21)),
                    pk2: Some(g2_mul(pairing, 0x22)),
                },
            )
        }),
        envelope: overrides.envelope.unwrap_or_else(|| {
            build_envelope_components(
                pairing,
                EnvelopeComponentsOverrides {
                    c1: Some(g1_mul(pairing, 0x23)),
                    c2: Some(g1_mul(pairing, 0x24)),
                    d1: Some(g2_mul(pairing, 0x25)),
                    d2: Some(g2_mul(pairing, 0x26)),
                },
            )
        }),
        expiry: overrides.expiry.unwrap_or(1_700_000_000),
        first_messages: overrides
            .first_messages
            .unwrap_or_else(|| build_mint_first_messages(pairing, Default::default())),
    }
}

#[derive(Default)]
pub struct MintStatementCorruptions {
    pub suite_identifier: Option<Vec<CanonicalFieldValue>>,
    pub chain: Option<Vec<CanonicalFieldValue>>,
    pub entitlement_contract: Option<Vec<CanonicalFieldValue>>,
    pub asset_root: Option<Vec<CanonicalFieldValue>>,
    pub parameter_set_identifier: Option<Vec<CanonicalFieldValue>>,
    pub source_entitlement: Option<Vec<CanonicalFieldValue>>,
    pub target_entitlement: Option<Vec<CanonicalFieldValue>>,
    pub old_interval: Option<Vec<CanonicalFieldValue>>,
    pub new_interval: Option<Vec<CanonicalFieldValue>>,
    pub purpose: Option<Vec<CanonicalFieldValue>>,
    pub seller: Option<Vec<CanonicalFieldValue>>,
    pub buyer: Option<Vec<CanonicalFieldValue>>,
    pub buyer_keys: Option<Vec<CanonicalFieldValue>>,
    pub envelope: Option<Vec<CanonicalFieldValue>>,
    pub expiry: Option<Vec<CanonicalFieldValue>>,
    pub first_messages: Option<Vec<CanonicalFieldValue>>,
}

pub fn invalidate_mint_statement<P: IPairingAdapter, F: IChainForms>(
    pairing: &P,
    corruptions: MintStatementCorruptions,
) -> CanonicalFields {
    let baseline: MintStatement<P, F> =
        build_mint_statement(pairing, MintStatementOverrides::default());
    let mut values: Vec<CanonicalFieldValue> = Vec::new();
    values.extend(corruptions.suite_identifier.unwrap_or_else(|| {
        vec![
            CanonicalFieldValue::FixedBytes32(*baseline.suite_identifier.identifier()),
            CanonicalFieldValue::Unsigned16(baseline.suite_identifier.version()),
        ]
    }));
    values.extend(
        corruptions
            .chain
            .unwrap_or_else(|| vec![render_form(&baseline.chain)]),
    );
    values.extend(
        corruptions
            .entitlement_contract
            .unwrap_or_else(|| vec![render_form(&baseline.entitlement_contract)]),
    );
    values.extend(corruptions.asset_root.unwrap_or_else(|| {
        vec![CanonicalFieldValue::FixedBytes32(
            *baseline.asset_root.as_bytes(),
        )]
    }));
    values.extend(corruptions.parameter_set_identifier.unwrap_or_else(|| {
        vec![CanonicalFieldValue::FixedBytes32(
            *baseline.parameter_set_identifier.as_bytes(),
        )]
    }));
    values.extend(
        corruptions
            .source_entitlement
            .unwrap_or_else(|| vec![render_form(&baseline.source_entitlement)]),
    );
    values.extend(
        corruptions
            .target_entitlement
            .unwrap_or_else(|| vec![render_form(&baseline.target_entitlement)]),
    );
    values.extend(
        corruptions
            .old_interval
            .unwrap_or_else(|| vec![render_form(&baseline.old_interval)]),
    );
    values.extend(
        corruptions
            .new_interval
            .unwrap_or_else(|| vec![render_form(&baseline.new_interval)]),
    );
    values.extend(
        corruptions
            .purpose
            .unwrap_or_else(|| vec![CanonicalFieldValue::Unsigned16(baseline.purpose.code())]),
    );
    values.extend(
        corruptions
            .seller
            .unwrap_or_else(|| vec![render_form(&baseline.seller)]),
    );
    values.extend(
        corruptions
            .buyer
            .unwrap_or_else(|| vec![render_form(&baseline.buyer)]),
    );
    values.extend(corruptions.buyer_keys.unwrap_or_else(|| {
        vec![
            encode_g1_field(pairing, &baseline.buyer_keys.pk1),
            encode_g2_field(pairing, &baseline.buyer_keys.pk2),
        ]
    }));
    values.extend(corruptions.envelope.unwrap_or_else(|| {
        vec![
            encode_g1_field(pairing, &baseline.envelope.c1),
            encode_g1_field(pairing, &baseline.envelope.c2),
            encode_g2_field(pairing, &baseline.envelope.d1),
            encode_g2_field(pairing, &baseline.envelope.d2),
        ]
    }));
    values.extend(
        corruptions
            .expiry
            .unwrap_or_else(|| vec![CanonicalFieldValue::Unsigned64(baseline.expiry)]),
    );
    values.extend(corruptions.first_messages.unwrap_or_else(|| {
        vec![
            encode_g2_field(pairing, &baseline.first_messages.hpub),
            encode_g1_field(pairing, &baseline.first_messages.c1),
            encode_g1_field(pairing, &baseline.first_messages.c2),
            encode_g2_field(pairing, &baseline.first_messages.d1),
            encode_g2_field(pairing, &baseline.first_messages.d2),
        ]
    }));
    CanonicalFields { values }
}

#[derive(Default)]
pub struct MintStatementDescriptionConstructorParamsOverrides;

pub fn build_mint_statement_description_constructor_params<'a, P: IPairingAdapter>(
    pairing: &'a P,
    _overrides: MintStatementDescriptionConstructorParamsOverrides,
) -> MintStatementDescriptionConstructorParams<'a, P> {
    MintStatementDescriptionConstructorParams { pairing }
}

pub fn build_mint_statement_description<'a, P: IPairingAdapter, F: IChainForms>(
    pairing: &'a P,
    overrides: MintStatementDescriptionConstructorParamsOverrides,
) -> MintStatementDescription<'a, P, F> {
    let Ok(description) = MintStatementDescription::try_new(
        build_mint_statement_description_constructor_params(pairing, overrides),
    );
    description
}

fn form_from_seed<T: ICanonicalField>(seed: u8) -> T {
    T::from_field(
        build_from_field_params(FromFieldParamsOverrides),
        seeded_field(T::KIND, seed),
    )
    .expect("a constant of the declared kind is admitted")
    .value
}

fn seeded_field(kind: CanonicalFieldKind, seed: u8) -> CanonicalFieldValue {
    match kind {
        CanonicalFieldKind::FixedBytes20 => CanonicalFieldValue::FixedBytes20([seed; 20]),
        CanonicalFieldKind::FixedBytes32 => CanonicalFieldValue::FixedBytes32([seed; 32]),
        CanonicalFieldKind::Unsigned16 => CanonicalFieldValue::Unsigned16(u16::from(seed)),
        CanonicalFieldKind::Unsigned32 => CanonicalFieldValue::Unsigned32(u32::from(seed)),
        CanonicalFieldKind::Unsigned64 => CanonicalFieldValue::Unsigned64(u64::from(seed)),
        CanonicalFieldKind::Unsigned256 => CanonicalFieldValue::Unsigned256([seed; 32]),
        CanonicalFieldKind::Bytes => CanonicalFieldValue::Bytes(vec![seed]),
        CanonicalFieldKind::Text => CanonicalFieldValue::Text(seed.to_string()),
    }
}

fn sampled_scalar<P: IPairingAdapter>(fill: u8) -> P::Scalar {
    P::Scalar::sample_from_uniform_bytes(
        SampleUniformScalarParams,
        SampleUniformScalarPayload {
            uniform: build_secret(
                vec![fill; <P::Scalar as ISampleUniformScalar>::UNIFORM_BYTES_LENGTH],
                SecretConstructorParamsOverrides,
            ),
        },
    )
    .expect("sampling from uniform bytes of the declared length always succeeds")
    .scalar
    .expose()
    .clone()
}

fn g1_mul<P: IPairingAdapter>(pairing: &P, fill: u8) -> P::G1 {
    let Ok(generator) = pairing.g1_generator(G1GeneratorParams, G1GeneratorPayload);
    let Ok(product) = pairing.mul_g1(
        MulG1Params,
        MulG1Payload {
            point: generator.point,
            scalar: sampled_scalar::<P>(fill),
        },
    );
    product.product
}

fn g2_mul<P: IPairingAdapter>(pairing: &P, fill: u8) -> P::G2 {
    let Ok(generator) = pairing.g2_generator(G2GeneratorParams, G2GeneratorPayload);
    let Ok(product) = pairing.mul_g2(
        MulG2Params,
        MulG2Payload {
            point: generator.point,
            scalar: sampled_scalar::<P>(fill),
        },
    );
    product.product
}

fn render_form<T: ICanonicalField>(form: &T) -> CanonicalFieldValue {
    let Ok(rendered) = T::to_field(ToFieldParams, form);
    rendered.field
}

fn encode_g1_field<P: IPairingAdapter>(pairing: &P, point: &P::G1) -> CanonicalFieldValue {
    let Ok(encoded) = pairing.encode_g1(
        EncodeG1Params,
        EncodeG1Payload {
            point: point.clone(),
        },
    );
    CanonicalFieldValue::Bytes(encoded.bytes.as_ref().to_vec())
}

fn encode_g2_field<P: IPairingAdapter>(pairing: &P, point: &P::G2) -> CanonicalFieldValue {
    let Ok(encoded) = pairing.encode_g2(
        EncodeG2Params,
        EncodeG2Payload {
            point: point.clone(),
        },
    );
    CanonicalFieldValue::Bytes(encoded.bytes.as_ref().to_vec())
}

#[derive(Default)]
pub struct ConsumeMintStatementCaseParamsOverrides;

pub fn build_consume_mint_statement_case_params(
    _overrides: ConsumeMintStatementCaseParamsOverrides,
) -> ConsumeMintStatementCaseParams {
    ConsumeMintStatementCaseParams
}

#[derive(Default)]
pub struct ConsumeMintStatementCasePayloadOverrides;

pub fn build_consume_mint_statement_case_payload<
    'a,
    P: IPairingAdapter,
    E: IEncoderAdapter,
    F: IChainForms,
>(
    pairing: &'a P,
    encoder: &'a E,
    forms: &'a F,
    _overrides: ConsumeMintStatementCasePayloadOverrides,
) -> ConsumeMintStatementCasePayload<'a, P, E, F> {
    ConsumeMintStatementCasePayload {
        pairing,
        encoder,
        forms,
    }
}

#[derive(Default)]
pub struct MintStatementChainFormsCaseParamsOverrides {
    pub concrete: Option<ChainFormsConcrete>,
    pub identifier: Option<ChainFormsIdentifier>,
}

pub fn build_mint_statement_chain_forms_case_params(
    overrides: MintStatementChainFormsCaseParamsOverrides,
) -> MintStatementChainFormsCaseParams {
    MintStatementChainFormsCaseParams {
        concrete: overrides.concrete.unwrap_or(ChainFormsConcrete::Mock),
        identifier: overrides.identifier.unwrap_or(ChainFormsIdentifier::EvmV1),
    }
}

#[derive(Default)]
pub struct MintStatementCaseDepsOverrides;

pub fn build_mint_statement_case_deps<C: IMintStatementCaseConsumer>(
    consumer: C,
    _overrides: MintStatementCaseDepsOverrides,
) -> MintStatementCaseDeps<C> {
    MintStatementCaseDeps { consumer }
}

#[derive(Default)]
pub struct MintStatementCaseParamsOverrides {
    pub pairing: Option<CreatePairingParams>,
    pub encoding: Option<CreateEncodingParams>,
    pub chain_forms: Option<MintStatementChainFormsCaseParams>,
}

pub fn build_mint_statement_case_params(
    overrides: MintStatementCaseParamsOverrides,
) -> MintStatementCaseParams {
    MintStatementCaseParams {
        pairing: overrides
            .pairing
            .unwrap_or_else(|| build_create_pairing_params(Default::default())),
        encoding: overrides
            .encoding
            .unwrap_or_else(|| build_create_encoding_params(Default::default())),
        chain_forms: overrides
            .chain_forms
            .unwrap_or_else(|| build_mint_statement_chain_forms_case_params(Default::default())),
    }
}

#[derive(Default)]
pub struct MintStatementCasePayloadOverrides;

pub fn build_mint_statement_case_payload(
    _overrides: MintStatementCasePayloadOverrides,
) -> MintStatementCasePayload {
    MintStatementCasePayload
}

#[derive(Default)]
pub struct MintStatementCaseSuccessReturnOverrides;

pub fn build_mint_statement_case_success_return<O>(
    output: O,
    _overrides: MintStatementCaseSuccessReturnOverrides,
) -> MintStatementCaseSuccessReturn<O> {
    MintStatementCaseSuccessReturn { output }
}

struct CaseAtPairing<'a, C: IMintStatementCaseConsumer> {
    pub consumer: &'a C,
    pub encoding: CreateEncodingParams,
    pub chain_forms: MintStatementChainFormsCaseParams,
}

impl<C: IMintStatementCaseConsumer> IPairingConsumer for CaseAtPairing<'_, C> {
    type Output = MintStatementCaseReturn<C::Output>;

    fn consume_pairing<P: IPairingArithmetic + IPairingReference>(
        &self,
        _params: ConsumePairingParams,
        payload: ConsumePairingPayload<P>,
    ) -> Self::Output {
        let encoding_deps = build_create_encoding_deps(
            CaseAtEncoding {
                consumer: self.consumer,
                pairing: &payload.adapter,
                chain_forms: self.chain_forms,
            },
            CreateEncodingDepsOverrides {
                lookup: Some(lookup_encoding_declaration),
            },
        );
        match create_encoding(
            &encoding_deps,
            build_create_encoding_params(CreateEncodingParamsOverrides {
                selection: Some(self.encoding.selection),
            }),
            build_create_encoding_payload(Default::default()),
        ) {
            Ok(success) => success.output,
            Err(error) => Err(MintStatementCaseErrorReturn::Encoding(error)),
        }
    }
}

struct CaseAtEncoding<
    'a,
    'p,
    C: IMintStatementCaseConsumer,
    P: IPairingArithmetic + IPairingReference,
> {
    pub consumer: &'a C,
    pub pairing: &'p P,
    pub chain_forms: MintStatementChainFormsCaseParams,
}

impl<C: IMintStatementCaseConsumer, P: IPairingArithmetic + IPairingReference> IEncodingConsumer
    for CaseAtEncoding<'_, '_, C, P>
{
    type Output = MintStatementCaseReturn<C::Output>;

    fn consume_encoding<E: IEncoderAdapter + IDecoderAdapter>(
        &self,
        _params: ConsumeEncodingParams,
        payload: ConsumeEncodingPayload<E>,
    ) -> Self::Output {
        let chain_forms_deps: CreateChainFormsDeps<'_, _, E> = build_create_chain_forms_deps(
            CaseAtChainForms {
                consumer: self.consumer,
                pairing: self.pairing,
                encoder: &payload.adapter,
            },
            &payload.adapter,
            CreateChainFormsDepsOverrides {
                lookup_chain_forms_declaration: Some(lookup_chain_forms_declaration),
                admit_chain_forms_composition: Some(admit_chain_forms_composition),
                admit_chain_forms_composition_deps: Some(ADMIT_CHAIN_FORMS_COMPOSITION_DEPS),
            },
        );
        let chain_forms_params = build_create_chain_forms_params(CreateChainFormsParamsOverrides {
            concrete: Some(self.chain_forms.concrete),
            identifier: Some(self.chain_forms.identifier),
            encoder: Some(payload.declaration.concrete),
        });
        match create_chain_forms(
            &chain_forms_deps,
            chain_forms_params,
            build_create_chain_forms_payload(Default::default()),
        ) {
            Ok(success) => success.output,
            Err(error) => Err(MintStatementCaseErrorReturn::ChainForms(error)),
        }
    }
}

struct CaseAtChainForms<
    'a,
    'p,
    C: IMintStatementCaseConsumer,
    P: IPairingArithmetic + IPairingReference,
    E: IEncoderAdapter + IDecoderAdapter,
> {
    pub consumer: &'a C,
    pub pairing: &'p P,
    pub encoder: &'a E,
}

impl<
    C: IMintStatementCaseConsumer,
    P: IPairingArithmetic + IPairingReference,
    E: IEncoderAdapter + IDecoderAdapter,
> IChainFormsConsumer for CaseAtChainForms<'_, '_, C, P, E>
{
    type Output = MintStatementCaseReturn<C::Output>;

    fn consume_chain_forms<F: IChainForms>(
        &self,
        _params: ConsumeChainFormsParams,
        payload: ConsumeChainFormsPayload<F>,
    ) -> Self::Output {
        Ok(MintStatementCaseSuccessReturn {
            output: self.consumer.consume_mint_statement_case(
                build_consume_mint_statement_case_params(Default::default()),
                build_consume_mint_statement_case_payload(
                    self.pairing,
                    self.encoder,
                    &payload.forms,
                    Default::default(),
                ),
            ),
        })
    }
}

pub fn run_mint_statement_case<C: IMintStatementCaseConsumer>(
    deps: &MintStatementCaseDeps<C>,
    params: MintStatementCaseParams,
    _payload: MintStatementCasePayload,
) -> MintStatementCaseReturn<C::Output> {
    let _: RunMintStatementCaseFn<C> = run_mint_statement_case::<C>;
    let pairing_deps = build_create_pairing_deps(
        CaseAtPairing {
            consumer: &deps.consumer,
            encoding: params.encoding,
            chain_forms: params.chain_forms,
        },
        lookup_pairing_declaration,
        admit_pairing_composition,
        build_admit_pairing_composition_deps(lookup_pairing_declaration, Default::default()),
        Default::default(),
    );
    match create_pairing(
        &pairing_deps,
        params.pairing,
        build_create_pairing_payload(Default::default()),
    ) {
        Ok(success) => success.output,
        Err(error) => Err(MintStatementCaseErrorReturn::Pairing(error)),
    }
}
