#![allow(dead_code, clippy::too_many_arguments)]

use chain_forms::{
    ADMIT_CHAIN_FORMS_COMPOSITION_DEPS, ChainFormsConcrete, ChainFormsDeclaration,
    ChainFormsIdentifier, ConsumeChainFormsParams, ConsumeChainFormsPayload,
    CreateChainFormsDepsOverrides, CreateChainFormsParams, IChainForms, IChainFormsConsumer,
    admit_chain_forms_composition, build_create_chain_forms_deps, build_create_chain_forms_payload,
    create_chain_forms, lookup_chain_forms_declaration,
};
use core::cell::Cell;
use domain::{
    ParameterSetIdentifier, SuiteIdentifier, build_parameter_set_identifier, build_suite_identifier,
};
use encoding::{
    CanonicalFieldValue, ConsumeEncodingParams, ConsumeEncodingPayload,
    CreateEncodingDepsOverrides, CreateEncodingParams, EncodingDeclaration, IDecoderAdapter,
    IEncoderAdapter, IEncodingConsumer, build_create_encoding_deps, build_create_encoding_params,
    build_create_encoding_payload, create_encoding, lookup_encoding_declaration,
};
use hash_to_scalar::{
    ConsumeHashToScalarParams, ConsumeHashToScalarPayload, CreateHashToScalarDepsOverrides,
    CreateHashToScalarParams, HashToScalarDeclaration, IHashToScalarAdapter, IHashToScalarConsumer,
    build_create_hash_to_scalar_deps, build_create_hash_to_scalar_params,
    build_create_hash_to_scalar_payload, create_hash_to_scalar, lookup_hash_to_scalar_declaration,
};
use hashing::{Root, build_root};
use pairing::{
    ADMIT_PAIRING_COMPOSITION_DEPS, ConsumePairingParams, ConsumePairingPayload,
    CreatePairingParams, IPairingAdapter, IPairingArithmetic, IPairingConsumer, IPairingReference,
    PairingDeclaration, admit_pairing_composition, build_create_pairing_deps,
    build_create_pairing_params, build_create_pairing_payload, create_pairing,
    lookup_pairing_declaration,
};
use proof::{
    DELIVERY_PURPOSE_MINT, DELIVERY_PURPOSE_TRANSFER, DeliveryContext, DeliveryProofConcrete,
    DeliveryProofDeclaration, LookupProofDeclarationDeps, LookupProofDeclarationParamsOverrides,
    LookupProofDeclarationPayload, MintPurpose, MockIDeliveryProofAdapterFailureMode,
    TransferPurpose, build_lookup_proof_declaration_params, lookup_proof_declaration,
};
use random::{
    ConsumeRandomSourceParams, ConsumeRandomSourcePayload, CreateRandomSourceParams,
    CreateRandomSourcePayload, IRandomSourceAdapter, IRandomSourceConsumer,
    build_create_random_source_deps, build_create_random_source_params, create_random_source,
};
use serde_json::{Map, Value};

use super::super::super::factory::provides::{VectorCount, build_vector_count};
use super::interface::{
    CanonicalDeliveryContext, ChallengeVector, ChallengeVectorDescription,
    ChallengeVectorDescriptionConstructorParams, ChallengeVectorsCaseDeps,
    ChallengeVectorsCaseErrorReturn, ChallengeVectorsCaseParams, ChallengeVectorsCasePayload,
    ChallengeVectorsCaseReturn, ChallengeVectorsCaseSuccessReturn,
    ChallengeVectorsChainFormsCaseParams, ChallengeVectorsDeps, ChallengeVectorsFn,
    ChallengeVectorsParams, ChallengeVectorsPayload, ChallengeVectorsReturn,
    ChallengeVectorsSuccessReturn, ConsumeChallengeVectorsCaseParams,
    ConsumeChallengeVectorsCasePayload, DeliveryContextField, IChallengeVectorsCaseConsumer,
    RunChallengeVectorsCaseFn,
};

fn byte_array(bytes: &[u8]) -> Value {
    Value::Array(bytes.iter().map(|byte| Value::from(*byte)).collect())
}

fn canonical_field_value(value: &CanonicalFieldValue) -> Value {
    let mut variant = Map::new();
    match value {
        CanonicalFieldValue::FixedBytes32(bytes) => {
            variant.insert("FixedBytes32".to_string(), byte_array(bytes));
        }
        CanonicalFieldValue::Unsigned16(value) => {
            variant.insert("Unsigned16".to_string(), Value::from(*value));
        }
        CanonicalFieldValue::Unsigned32(value) => {
            variant.insert("Unsigned32".to_string(), Value::from(*value));
        }
        CanonicalFieldValue::Unsigned64(value) => {
            variant.insert("Unsigned64".to_string(), Value::from(*value));
        }
        CanonicalFieldValue::Text(text) => {
            variant.insert("Text".to_string(), Value::from(text.clone()));
        }
        CanonicalFieldValue::Bytes(bytes) => {
            variant.insert("Bytes".to_string(), byte_array(bytes));
        }
        CanonicalFieldValue::FixedBytes20(bytes) => {
            variant.insert("FixedBytes20".to_string(), byte_array(bytes));
        }
        CanonicalFieldValue::Unsigned256(bytes) => {
            variant.insert("Unsigned256".to_string(), byte_array(bytes));
        }
    }
    Value::Object(variant)
}

#[derive(Default)]
pub struct CanonicalDeliveryContextOverrides {
    pub suite_identifier: Option<SuiteIdentifier>,
    pub asset_root: Option<Root>,
    pub parameter_set_identifier: Option<ParameterSetIdentifier>,
    pub source_entitlement: Option<CanonicalFieldValue>,
    pub target_entitlement: Option<CanonicalFieldValue>,
    pub old_interval: Option<CanonicalFieldValue>,
    pub new_interval: Option<CanonicalFieldValue>,
    pub seller: Option<CanonicalFieldValue>,
    pub buyer: Option<CanonicalFieldValue>,
    pub expiry: Option<u64>,
}

pub fn build_canonical_delivery_context(
    overrides: CanonicalDeliveryContextOverrides,
) -> CanonicalDeliveryContext {
    CanonicalDeliveryContext {
        suite_identifier: overrides
            .suite_identifier
            .unwrap_or_else(|| build_suite_identifier(Default::default())),
        asset_root: overrides
            .asset_root
            .unwrap_or_else(|| build_root(Default::default())),
        parameter_set_identifier: overrides
            .parameter_set_identifier
            .unwrap_or_else(|| build_parameter_set_identifier(Default::default())),
        source_entitlement: overrides
            .source_entitlement
            .unwrap_or(CanonicalFieldValue::Unsigned256([0x41; 32])),
        target_entitlement: overrides
            .target_entitlement
            .unwrap_or(CanonicalFieldValue::Unsigned256([0x42; 32])),
        old_interval: overrides
            .old_interval
            .unwrap_or(CanonicalFieldValue::Unsigned64(1)),
        new_interval: overrides
            .new_interval
            .unwrap_or(CanonicalFieldValue::Unsigned64(2)),
        seller: overrides
            .seller
            .unwrap_or(CanonicalFieldValue::FixedBytes20([0x61; 20])),
        buyer: overrides
            .buyer
            .unwrap_or(CanonicalFieldValue::FixedBytes20([0x62; 20])),
        expiry: overrides.expiry.unwrap_or(1_800_000_000),
    }
}

fn canonical_delivery_context_fields(context: &CanonicalDeliveryContext) -> Map<String, Value> {
    let mut fields = Map::new();
    let mut suite_identifier = Map::new();
    suite_identifier.insert(
        "identifier".to_string(),
        byte_array(context.suite_identifier.identifier()),
    );
    suite_identifier.insert(
        "version".to_string(),
        Value::from(context.suite_identifier.version()),
    );
    fields.insert(
        "suite_identifier".to_string(),
        Value::Object(suite_identifier),
    );
    fields.insert(
        "asset_root".to_string(),
        byte_array(context.asset_root.as_bytes()),
    );
    fields.insert(
        "parameter_set_identifier".to_string(),
        byte_array(context.parameter_set_identifier.as_bytes()),
    );
    fields.insert(
        DeliveryContextField::SourceEntitlement.name().to_string(),
        canonical_field_value(&context.source_entitlement),
    );
    fields.insert(
        DeliveryContextField::TargetEntitlement.name().to_string(),
        canonical_field_value(&context.target_entitlement),
    );
    fields.insert(
        DeliveryContextField::OldInterval.name().to_string(),
        canonical_field_value(&context.old_interval),
    );
    fields.insert(
        DeliveryContextField::NewInterval.name().to_string(),
        canonical_field_value(&context.new_interval),
    );
    fields.insert(
        DeliveryContextField::Seller.name().to_string(),
        canonical_field_value(&context.seller),
    );
    fields.insert(
        DeliveryContextField::Buyer.name().to_string(),
        canonical_field_value(&context.buyer),
    );
    fields.insert("expiry".to_string(), Value::from(context.expiry));
    fields
}

#[derive(Default)]
pub struct CanonicalDeliveryContextCorruptions {
    pub suite_identifier: Option<Value>,
    pub asset_root: Option<Value>,
    pub parameter_set_identifier: Option<Value>,
    pub source_entitlement: Option<Value>,
    pub target_entitlement: Option<Value>,
    pub old_interval: Option<Value>,
    pub new_interval: Option<Value>,
    pub seller: Option<Value>,
    pub buyer: Option<Value>,
    pub expiry: Option<Value>,
}

pub fn invalidate_canonical_delivery_context(
    corruptions: CanonicalDeliveryContextCorruptions,
) -> Value {
    let mut fields =
        canonical_delivery_context_fields(&build_canonical_delivery_context(Default::default()));
    if let Some(suite_identifier) = corruptions.suite_identifier {
        fields.insert("suite_identifier".to_string(), suite_identifier);
    }
    if let Some(asset_root) = corruptions.asset_root {
        fields.insert("asset_root".to_string(), asset_root);
    }
    if let Some(parameter_set_identifier) = corruptions.parameter_set_identifier {
        fields.insert(
            "parameter_set_identifier".to_string(),
            parameter_set_identifier,
        );
    }
    if let Some(source_entitlement) = corruptions.source_entitlement {
        fields.insert(
            DeliveryContextField::SourceEntitlement.name().to_string(),
            source_entitlement,
        );
    }
    if let Some(target_entitlement) = corruptions.target_entitlement {
        fields.insert(
            DeliveryContextField::TargetEntitlement.name().to_string(),
            target_entitlement,
        );
    }
    if let Some(old_interval) = corruptions.old_interval {
        fields.insert(
            DeliveryContextField::OldInterval.name().to_string(),
            old_interval,
        );
    }
    if let Some(new_interval) = corruptions.new_interval {
        fields.insert(
            DeliveryContextField::NewInterval.name().to_string(),
            new_interval,
        );
    }
    if let Some(seller) = corruptions.seller {
        fields.insert(DeliveryContextField::Seller.name().to_string(), seller);
    }
    if let Some(buyer) = corruptions.buyer {
        fields.insert(DeliveryContextField::Buyer.name().to_string(), buyer);
    }
    if let Some(expiry) = corruptions.expiry {
        fields.insert("expiry".to_string(), expiry);
    }
    Value::Object(fields)
}

#[derive(Default)]
pub struct ChallengeVectorOverrides {
    pub purpose: Option<u16>,
    pub draws: Option<Vec<u8>>,
    pub encoding: Option<Vec<u8>>,
    pub challenge: Option<[u8; 32]>,
}

pub fn build_challenge_vector(overrides: ChallengeVectorOverrides) -> ChallengeVector {
    ChallengeVector {
        purpose: overrides.purpose.unwrap_or(1),
        draws: overrides.draws.unwrap_or_else(|| vec![0x01; 32]),
        encoding: overrides.encoding.unwrap_or_else(|| vec![0x02; 64]),
        challenge: overrides.challenge.unwrap_or([0x03; 32]),
    }
}

fn challenge_vector_fields(vector: &ChallengeVector) -> Map<String, Value> {
    let mut fields = Map::new();
    fields.insert("purpose".to_string(), Value::from(vector.purpose));
    fields.insert("draws".to_string(), byte_array(&vector.draws));
    fields.insert("encoding".to_string(), byte_array(&vector.encoding));
    fields.insert("challenge".to_string(), byte_array(&vector.challenge));
    fields
}

#[derive(Default)]
pub struct ChallengeVectorCorruptions {
    pub purpose: Option<Value>,
    pub draws: Option<Value>,
    pub encoding: Option<Value>,
    pub challenge: Option<Value>,
}

pub fn invalidate_challenge_vector(corruptions: ChallengeVectorCorruptions) -> Value {
    let mut fields = challenge_vector_fields(&build_challenge_vector(Default::default()));
    if let Some(purpose) = corruptions.purpose {
        fields.insert("purpose".to_string(), purpose);
    }
    if let Some(draws) = corruptions.draws {
        fields.insert("draws".to_string(), draws);
    }
    if let Some(encoding) = corruptions.encoding {
        fields.insert("encoding".to_string(), encoding);
    }
    if let Some(challenge) = corruptions.challenge {
        fields.insert("challenge".to_string(), challenge);
    }
    Value::Object(fields)
}

#[derive(Default)]
pub struct ChallengeVectorsParamsOverrides {
    pub count: Option<VectorCount>,
}

pub fn build_challenge_vectors_params(
    overrides: ChallengeVectorsParamsOverrides,
) -> ChallengeVectorsParams {
    ChallengeVectorsParams {
        count: overrides
            .count
            .unwrap_or_else(|| build_vector_count(Default::default())),
    }
}

#[derive(Default)]
pub struct ChallengeVectorsParamsCorruptions {
    pub count: Option<Value>,
}

pub fn invalidate_challenge_vectors_params(
    corruptions: ChallengeVectorsParamsCorruptions,
) -> Value {
    let params = build_challenge_vectors_params(Default::default());
    let mut fields = Map::new();
    fields.insert("count".to_string(), Value::from(params.count.get()));
    if let Some(count) = corruptions.count {
        fields.insert("count".to_string(), count);
    }
    Value::Object(fields)
}

#[derive(Default)]
pub struct ChallengeVectorsSuccessReturnOverrides {
    pub records: Option<Vec<ChallengeVector>>,
}

pub fn build_challenge_vectors_success_return(
    overrides: ChallengeVectorsSuccessReturnOverrides,
) -> ChallengeVectorsSuccessReturn {
    ChallengeVectorsSuccessReturn {
        records: overrides
            .records
            .unwrap_or_else(|| vec![build_challenge_vector(Default::default())]),
    }
}

#[derive(Default)]
pub struct ChallengeVectorsSuccessReturnCorruptions {
    pub records: Option<Value>,
}

pub fn invalidate_challenge_vectors_success_return(
    corruptions: ChallengeVectorsSuccessReturnCorruptions,
) -> Value {
    let success = build_challenge_vectors_success_return(Default::default());
    let mut fields = Map::new();
    fields.insert(
        "records".to_string(),
        Value::Array(
            success
                .records
                .iter()
                .map(|record| Value::Object(challenge_vector_fields(record)))
                .collect(),
        ),
    );
    if let Some(records) = corruptions.records {
        fields.insert("records".to_string(), records);
    }
    Value::Object(fields)
}

#[derive(Default)]
pub struct ChallengeVectorsDepsOverrides;

pub fn build_challenge_vectors_deps<'a, P: IPairingAdapter, E: IEncoderAdapter>(
    pairing: &'a P,
    encoder: &'a E,
    hash_to_scalar: &'a dyn IHashToScalarAdapter<P::Scalar>,
    random: &'a dyn IRandomSourceAdapter,
    _overrides: ChallengeVectorsDepsOverrides,
) -> ChallengeVectorsDeps<'a, P, E> {
    ChallengeVectorsDeps {
        pairing,
        encoder,
        hash_to_scalar,
        random,
    }
}

#[derive(Default)]
pub struct ChallengeVectorsPayloadOverrides;

pub fn build_challenge_vectors_payload<'a, F: IChainForms>(
    delivery_proof: &'a DeliveryProofDeclaration,
    mint: &'a DeliveryContext<F, MintPurpose>,
    transfer: &'a DeliveryContext<F, TransferPurpose>,
    _overrides: ChallengeVectorsPayloadOverrides,
) -> ChallengeVectorsPayload<'a, F> {
    ChallengeVectorsPayload {
        delivery_proof,
        mint,
        transfer,
    }
}

#[derive(Default)]
pub struct ChallengeVectorDescriptionConstructorParamsOverrides;

pub fn build_challenge_vector_description_constructor_params(
    _overrides: ChallengeVectorDescriptionConstructorParamsOverrides,
) -> ChallengeVectorDescriptionConstructorParams {
    ChallengeVectorDescriptionConstructorParams
}

pub fn build_challenge_vector_description(
    overrides: ChallengeVectorDescriptionConstructorParamsOverrides,
) -> ChallengeVectorDescription {
    let Ok(description) = ChallengeVectorDescription::try_new(
        build_challenge_vector_description_constructor_params(overrides),
    );
    description
}

pub fn mock_challenge_vectors<'a, P: IPairingAdapter, E: IEncoderAdapter, F: IChainForms>(
    _deps: &ChallengeVectorsDeps<'a, P, E>,
    _params: ChallengeVectorsParams,
    _payload: ChallengeVectorsPayload<'_, F>,
) -> ChallengeVectorsReturn {
    let _: ChallengeVectorsFn<'a, P, E, F> = mock_challenge_vectors;
    Ok(build_challenge_vectors_success_return(Default::default()))
}

#[derive(Default)]
pub struct ChallengeVectorsChainFormsCaseParamsOverrides {
    pub concrete: Option<ChainFormsConcrete>,
    pub identifier: Option<ChainFormsIdentifier>,
}

pub fn build_challenge_vectors_chain_forms_case_params(
    overrides: ChallengeVectorsChainFormsCaseParamsOverrides,
) -> ChallengeVectorsChainFormsCaseParams {
    ChallengeVectorsChainFormsCaseParams {
        concrete: overrides.concrete.unwrap_or(ChainFormsConcrete::Mock),
        identifier: overrides.identifier.unwrap_or(ChainFormsIdentifier::EvmV1),
    }
}

#[derive(Default)]
pub struct ChallengeVectorsCaseParamsOverrides {
    pub pairing: Option<CreatePairingParams>,
    pub hash_to_scalar: Option<CreateHashToScalarParams>,
    pub encoding: Option<CreateEncodingParams>,
    pub chain_forms: Option<ChallengeVectorsChainFormsCaseParams>,
    pub random_source: Option<CreateRandomSourceParams>,
    pub delivery_proof: Option<DeliveryProofConcrete>,
}

pub fn build_challenge_vectors_case_params(
    overrides: ChallengeVectorsCaseParamsOverrides,
) -> ChallengeVectorsCaseParams {
    ChallengeVectorsCaseParams {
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
            .unwrap_or_else(|| build_challenge_vectors_chain_forms_case_params(Default::default())),
        random_source: overrides
            .random_source
            .unwrap_or_else(|| build_create_random_source_params(Default::default())),
        delivery_proof: overrides
            .delivery_proof
            .unwrap_or(DeliveryProofConcrete::Mock(
                MockIDeliveryProofAdapterFailureMode::NoFailure,
            )),
    }
}

#[derive(Default)]
pub struct ConsumeChallengeVectorsCaseParamsOverrides;

pub fn build_consume_challenge_vectors_case_params(
    _overrides: ConsumeChallengeVectorsCaseParamsOverrides,
) -> ConsumeChallengeVectorsCaseParams {
    ConsumeChallengeVectorsCaseParams
}

#[derive(Default)]
pub struct ConsumeChallengeVectorsCasePayloadOverrides;

pub fn build_consume_challenge_vectors_case_payload<
    'a,
    P: IPairingArithmetic + IPairingReference,
    E: IEncoderAdapter + IDecoderAdapter,
    F: IChainForms,
>(
    pairing: &'a P,
    hash_to_scalar: &'a dyn IHashToScalarAdapter<P::Scalar>,
    encoder: &'a E,
    random: &'a dyn IRandomSourceAdapter,
    forms: &'a F,
    delivery_proof: DeliveryProofDeclaration,
    chain: CanonicalFieldValue,
    entitlement_contract: CanonicalFieldValue,
    mint: CanonicalDeliveryContext,
    mint_purpose: MintPurpose,
    transfer: CanonicalDeliveryContext,
    transfer_purpose: TransferPurpose,
    _overrides: ConsumeChallengeVectorsCasePayloadOverrides,
) -> ConsumeChallengeVectorsCasePayload<'a, P, E, F> {
    ConsumeChallengeVectorsCasePayload {
        pairing,
        hash_to_scalar,
        encoder,
        random,
        forms,
        delivery_proof,
        chain,
        entitlement_contract,
        mint,
        mint_purpose,
        transfer,
        transfer_purpose,
    }
}

#[derive(Default)]
pub struct ChallengeVectorsCaseDepsOverrides;

pub fn build_challenge_vectors_case_deps<C: IChallengeVectorsCaseConsumer>(
    consumer: C,
    _overrides: ChallengeVectorsCaseDepsOverrides,
) -> ChallengeVectorsCaseDeps<C> {
    ChallengeVectorsCaseDeps { consumer }
}

#[derive(Default)]
pub struct ChallengeVectorsCasePayloadOverrides {
    pub chain: Option<CanonicalFieldValue>,
    pub entitlement_contract: Option<CanonicalFieldValue>,
    pub mint: Option<CanonicalDeliveryContext>,
    pub mint_purpose: Option<MintPurpose>,
    pub transfer: Option<CanonicalDeliveryContext>,
    pub transfer_purpose: Option<TransferPurpose>,
}

pub fn build_challenge_vectors_case_payload(
    overrides: ChallengeVectorsCasePayloadOverrides,
) -> ChallengeVectorsCasePayload {
    ChallengeVectorsCasePayload {
        chain: overrides
            .chain
            .unwrap_or(CanonicalFieldValue::Unsigned256([0x21; 32])),
        entitlement_contract: overrides
            .entitlement_contract
            .unwrap_or(CanonicalFieldValue::FixedBytes20([0x31; 20])),
        mint: overrides
            .mint
            .unwrap_or_else(|| build_canonical_delivery_context(Default::default())),
        mint_purpose: overrides.mint_purpose.unwrap_or(DELIVERY_PURPOSE_MINT),
        transfer: overrides
            .transfer
            .unwrap_or_else(|| build_canonical_delivery_context(Default::default())),
        transfer_purpose: overrides
            .transfer_purpose
            .unwrap_or(DELIVERY_PURPOSE_TRANSFER),
    }
}

#[derive(Default)]
pub struct ChallengeVectorsCaseSuccessReturnOverrides;

pub fn build_challenge_vectors_case_success_return<O>(
    output: O,
    _overrides: ChallengeVectorsCaseSuccessReturnOverrides,
) -> ChallengeVectorsCaseSuccessReturn<O> {
    ChallengeVectorsCaseSuccessReturn { output }
}

struct CaseAtPairing<'a, C: IChallengeVectorsCaseConsumer> {
    consumer: &'a C,
    encoding: Cell<Option<CreateEncodingParams>>,
    chain_forms: Cell<Option<ChallengeVectorsChainFormsCaseParams>>,
    hash_to_scalar: CreateHashToScalarParams,
    random_source: Cell<Option<CreateRandomSourceParams>>,
    delivery_proof: DeliveryProofConcrete,
    case_payload: &'a ChallengeVectorsCasePayload,
}

impl<C: IChallengeVectorsCaseConsumer> IPairingConsumer for CaseAtPairing<'_, C> {
    type Output = ChallengeVectorsCaseReturn<C::Output>;

    fn consume_pairing<P: IPairingArithmetic + IPairingReference>(
        &self,
        _params: ConsumePairingParams,
        payload: ConsumePairingPayload<P>,
    ) -> Self::Output {
        let encoding = self
            .encoding
            .take()
            .unwrap_or_else(|| build_create_encoding_params(Default::default()));
        let chain_forms = self
            .chain_forms
            .take()
            .unwrap_or_else(|| build_challenge_vectors_chain_forms_case_params(Default::default()));
        let random_source = self
            .random_source
            .take()
            .unwrap_or_else(|| build_create_random_source_params(Default::default()));
        let encoding_deps = build_create_encoding_deps(
            CaseAtEncoding {
                consumer: self.consumer,
                pairing: &payload.adapter,
                pairing_declaration: &payload.declaration,
                chain_forms: Cell::new(Some(chain_forms)),
                hash_to_scalar: self.hash_to_scalar,
                random_source: Cell::new(Some(random_source)),
                delivery_proof: self.delivery_proof,
                case_payload: self.case_payload,
            },
            CreateEncodingDepsOverrides {
                lookup: Some(lookup_encoding_declaration),
            },
        );
        match create_encoding(
            &encoding_deps,
            encoding,
            build_create_encoding_payload(Default::default()),
        ) {
            Ok(success) => success.output,
            Err(error) => Err(ChallengeVectorsCaseErrorReturn::Encoding(error)),
        }
    }
}

struct CaseAtEncoding<
    'a,
    P: IPairingArithmetic + IPairingReference,
    C: IChallengeVectorsCaseConsumer,
> {
    consumer: &'a C,
    pairing: &'a P,
    pairing_declaration: &'a PairingDeclaration,
    chain_forms: Cell<Option<ChallengeVectorsChainFormsCaseParams>>,
    hash_to_scalar: CreateHashToScalarParams,
    random_source: Cell<Option<CreateRandomSourceParams>>,
    delivery_proof: DeliveryProofConcrete,
    case_payload: &'a ChallengeVectorsCasePayload,
}

impl<P, C> IEncodingConsumer for CaseAtEncoding<'_, P, C>
where
    P: IPairingArithmetic + IPairingReference,
    C: IChallengeVectorsCaseConsumer,
{
    type Output = ChallengeVectorsCaseReturn<C::Output>;

    fn consume_encoding<E: IEncoderAdapter + IDecoderAdapter>(
        &self,
        _params: ConsumeEncodingParams,
        payload: ConsumeEncodingPayload<E>,
    ) -> Self::Output {
        let chain_forms = self
            .chain_forms
            .take()
            .unwrap_or_else(|| build_challenge_vectors_chain_forms_case_params(Default::default()));
        let random_source = self
            .random_source
            .take()
            .unwrap_or_else(|| build_create_random_source_params(Default::default()));
        let chain_forms_params = CreateChainFormsParams {
            concrete: chain_forms.concrete,
            identifier: chain_forms.identifier,
            encoder: payload.declaration.concrete,
        };
        let chain_forms_deps = build_create_chain_forms_deps(
            CaseAtChainForms {
                consumer: self.consumer,
                pairing: self.pairing,
                pairing_declaration: self.pairing_declaration,
                encoder: &payload.adapter,
                encoding_declaration: &payload.declaration,
                hash_to_scalar: self.hash_to_scalar,
                random_source: Cell::new(Some(random_source)),
                delivery_proof: self.delivery_proof,
                case_payload: self.case_payload,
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
            chain_forms_params,
            build_create_chain_forms_payload(Default::default()),
        ) {
            Ok(success) => success.output,
            Err(error) => Err(ChallengeVectorsCaseErrorReturn::ChainForms(error)),
        }
    }
}

struct CaseAtChainForms<
    'a,
    P: IPairingArithmetic + IPairingReference,
    E: IEncoderAdapter + IDecoderAdapter,
    C: IChallengeVectorsCaseConsumer,
> {
    consumer: &'a C,
    pairing: &'a P,
    pairing_declaration: &'a PairingDeclaration,
    encoder: &'a E,
    encoding_declaration: &'a EncodingDeclaration,
    hash_to_scalar: CreateHashToScalarParams,
    random_source: Cell<Option<CreateRandomSourceParams>>,
    delivery_proof: DeliveryProofConcrete,
    case_payload: &'a ChallengeVectorsCasePayload,
}

impl<P, E, C> IChainFormsConsumer for CaseAtChainForms<'_, P, E, C>
where
    P: IPairingArithmetic + IPairingReference,
    E: IEncoderAdapter + IDecoderAdapter,
    C: IChallengeVectorsCaseConsumer,
{
    type Output = ChallengeVectorsCaseReturn<C::Output>;

    fn consume_chain_forms<F: IChainForms>(
        &self,
        _params: ConsumeChainFormsParams,
        payload: ConsumeChainFormsPayload<F>,
    ) -> Self::Output {
        let random_source = self
            .random_source
            .take()
            .unwrap_or_else(|| build_create_random_source_params(Default::default()));
        let hash_to_scalar_deps = build_create_hash_to_scalar_deps(
            CaseAtHashToScalar {
                consumer: self.consumer,
                pairing: self.pairing,
                pairing_declaration: self.pairing_declaration,
                encoder: self.encoder,
                encoding_declaration: self.encoding_declaration,
                forms: &payload.forms,
                chain_forms_declaration: &payload.declaration,
                random_source: Cell::new(Some(random_source)),
                delivery_proof: self.delivery_proof,
                case_payload: self.case_payload,
            },
            CreateHashToScalarDepsOverrides {
                lookup: Some(lookup_hash_to_scalar_declaration),
            },
        );
        match create_hash_to_scalar::<P::Scalar, _>(
            &hash_to_scalar_deps,
            self.hash_to_scalar,
            build_create_hash_to_scalar_payload(Default::default()),
        ) {
            Ok(success) => success.output,
            Err(error) => Err(ChallengeVectorsCaseErrorReturn::HashToScalar(error)),
        }
    }
}

struct CaseAtHashToScalar<
    'a,
    P: IPairingArithmetic + IPairingReference,
    E: IEncoderAdapter + IDecoderAdapter,
    F: IChainForms,
    C: IChallengeVectorsCaseConsumer,
> {
    consumer: &'a C,
    pairing: &'a P,
    pairing_declaration: &'a PairingDeclaration,
    encoder: &'a E,
    encoding_declaration: &'a EncodingDeclaration,
    forms: &'a F,
    chain_forms_declaration: &'a ChainFormsDeclaration,
    random_source: Cell<Option<CreateRandomSourceParams>>,
    delivery_proof: DeliveryProofConcrete,
    case_payload: &'a ChallengeVectorsCasePayload,
}

impl<P, E, F, C> IHashToScalarConsumer<P::Scalar> for CaseAtHashToScalar<'_, P, E, F, C>
where
    P: IPairingArithmetic + IPairingReference,
    E: IEncoderAdapter + IDecoderAdapter,
    F: IChainForms,
    C: IChallengeVectorsCaseConsumer,
{
    type Output = ChallengeVectorsCaseReturn<C::Output>;

    fn consume_hash_to_scalar<K: IHashToScalarAdapter<P::Scalar>>(
        &self,
        _params: ConsumeHashToScalarParams,
        payload: ConsumeHashToScalarPayload<P::Scalar, K>,
    ) -> Self::Output {
        let random_source = self
            .random_source
            .take()
            .unwrap_or_else(|| build_create_random_source_params(Default::default()));
        let random_source_deps = build_create_random_source_deps(
            CaseAtRandomSource {
                consumer: self.consumer,
                pairing: self.pairing,
                pairing_declaration: self.pairing_declaration,
                hash_to_scalar: &payload.adapter,
                hash_to_scalar_declaration: &payload.declaration,
                encoder: self.encoder,
                encoding_declaration: self.encoding_declaration,
                forms: self.forms,
                chain_forms_declaration: self.chain_forms_declaration,
                delivery_proof: self.delivery_proof,
                case_payload: self.case_payload,
            },
            Default::default(),
        );
        match create_random_source(
            &random_source_deps,
            random_source,
            CreateRandomSourcePayload,
        ) {
            Ok(success) => success.output,
            Err(error) => Err(ChallengeVectorsCaseErrorReturn::RandomSource(error)),
        }
    }
}

struct CaseAtRandomSource<
    'a,
    P: IPairingArithmetic + IPairingReference,
    E: IEncoderAdapter + IDecoderAdapter,
    F: IChainForms,
    C: IChallengeVectorsCaseConsumer,
> {
    consumer: &'a C,
    pairing: &'a P,
    pairing_declaration: &'a PairingDeclaration,
    hash_to_scalar: &'a dyn IHashToScalarAdapter<P::Scalar>,
    hash_to_scalar_declaration: &'a HashToScalarDeclaration,
    encoder: &'a E,
    encoding_declaration: &'a EncodingDeclaration,
    forms: &'a F,
    chain_forms_declaration: &'a ChainFormsDeclaration,
    delivery_proof: DeliveryProofConcrete,
    case_payload: &'a ChallengeVectorsCasePayload,
}

impl<P, E, F, C> IRandomSourceConsumer for CaseAtRandomSource<'_, P, E, F, C>
where
    P: IPairingArithmetic + IPairingReference,
    E: IEncoderAdapter + IDecoderAdapter,
    F: IChainForms,
    C: IChallengeVectorsCaseConsumer,
{
    type Output = ChallengeVectorsCaseReturn<C::Output>;

    fn consume_random_source<K: IRandomSourceAdapter>(
        &self,
        _params: ConsumeRandomSourceParams,
        payload: ConsumeRandomSourcePayload<K>,
    ) -> Self::Output {
        let lookup_params =
            build_lookup_proof_declaration_params(LookupProofDeclarationParamsOverrides {
                identifier: Some(self.delivery_proof),
            });
        let Ok(looked_up) = lookup_proof_declaration(
            &LookupProofDeclarationDeps,
            lookup_params,
            LookupProofDeclarationPayload,
        );
        CaseAtDeliveryProof {
            consumer: self.consumer,
            pairing: self.pairing,
            pairing_declaration: self.pairing_declaration,
            hash_to_scalar: self.hash_to_scalar,
            hash_to_scalar_declaration: self.hash_to_scalar_declaration,
            encoder: self.encoder,
            encoding_declaration: self.encoding_declaration,
            random: &payload.source,
            forms: self.forms,
            chain_forms_declaration: self.chain_forms_declaration,
            delivery_proof: looked_up.declaration,
            case_payload: self.case_payload,
        }
        .consume_delivery_proof()
    }
}

struct CaseAtDeliveryProof<
    'a,
    P: IPairingArithmetic + IPairingReference,
    E: IEncoderAdapter + IDecoderAdapter,
    F: IChainForms,
    C: IChallengeVectorsCaseConsumer,
> {
    consumer: &'a C,
    pairing: &'a P,
    pairing_declaration: &'a PairingDeclaration,
    hash_to_scalar: &'a dyn IHashToScalarAdapter<P::Scalar>,
    hash_to_scalar_declaration: &'a HashToScalarDeclaration,
    encoder: &'a E,
    encoding_declaration: &'a EncodingDeclaration,
    random: &'a dyn IRandomSourceAdapter,
    forms: &'a F,
    chain_forms_declaration: &'a ChainFormsDeclaration,
    delivery_proof: DeliveryProofDeclaration,
    case_payload: &'a ChallengeVectorsCasePayload,
}

trait ICaseAtDeliveryProofConsumer {
    type Output;

    fn consume_delivery_proof(&self) -> Self::Output;
}

impl<P, E, F, C> ICaseAtDeliveryProofConsumer for CaseAtDeliveryProof<'_, P, E, F, C>
where
    P: IPairingArithmetic + IPairingReference,
    E: IEncoderAdapter + IDecoderAdapter,
    F: IChainForms,
    C: IChallengeVectorsCaseConsumer,
{
    type Output = ChallengeVectorsCaseReturn<C::Output>;

    fn consume_delivery_proof(&self) -> Self::Output {
        let output = self.consumer.consume_challenge_vectors_case(
            build_consume_challenge_vectors_case_params(Default::default()),
            build_consume_challenge_vectors_case_payload(
                self.pairing,
                self.hash_to_scalar,
                self.encoder,
                self.random,
                self.forms,
                self.delivery_proof,
                self.case_payload.chain.clone(),
                self.case_payload.entitlement_contract.clone(),
                self.case_payload.mint.clone(),
                self.case_payload.mint_purpose,
                self.case_payload.transfer.clone(),
                self.case_payload.transfer_purpose,
                Default::default(),
            ),
        );
        Ok(ChallengeVectorsCaseSuccessReturn { output })
    }
}

pub fn run_challenge_vectors_case<C: IChallengeVectorsCaseConsumer>(
    deps: &ChallengeVectorsCaseDeps<C>,
    params: ChallengeVectorsCaseParams,
    payload: ChallengeVectorsCasePayload,
) -> ChallengeVectorsCaseReturn<C::Output> {
    let _: RunChallengeVectorsCaseFn<C> = run_challenge_vectors_case;
    match create_pairing(
        &build_create_pairing_deps(
            CaseAtPairing {
                consumer: &deps.consumer,
                encoding: Cell::new(Some(params.encoding)),
                chain_forms: Cell::new(Some(params.chain_forms)),
                hash_to_scalar: params.hash_to_scalar,
                random_source: Cell::new(Some(params.random_source)),
                delivery_proof: params.delivery_proof,
                case_payload: &payload,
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
        Err(error) => Err(ChallengeVectorsCaseErrorReturn::Pairing(error)),
    }
}
