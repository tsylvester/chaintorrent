#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_arguments
)]

use core::cell::RefCell;
use core::marker::PhantomData;
use envelope::KeyAgreementDeclaration;
use hash_to_scalar::{
    ConsumeHashToScalarParams, ConsumeHashToScalarPayload, CreateHashToScalarDepsOverrides,
    CreateHashToScalarParams, HashToScalarDeclaration, IHashToScalarAdapter, IHashToScalarConsumer,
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
    ADMIT_PAIRING_COMPOSITION_DEPS, AdmitPairingCompositionParamsOverrides, ConsumePairingParams,
    ConsumePairingPayload, CreatePairingErrorReturn, CreatePairingParams, IPairingArithmetic,
    IPairingConsumer, IPairingReference, LookupPairingDeclarationParamsOverrides,
    PairingDeclaration, admit_pairing_composition, build_admit_pairing_composition_params,
    build_admit_pairing_composition_payload, build_create_pairing_deps,
    build_create_pairing_params, build_create_pairing_payload,
    build_lookup_pairing_declaration_deps, build_lookup_pairing_declaration_params,
    build_lookup_pairing_declaration_payload, create_pairing, lookup_pairing_declaration,
};
use proof::DeliveryProofDeclaration;
use random::{
    ConsumeRandomSourceParams, ConsumeRandomSourcePayload, CreateRandomSourceParams,
    CreateRandomSourcePayload, IRandomSourceAdapter, IRandomSourceConsumer,
    build_create_random_source_deps, build_create_random_source_params, create_random_source,
};
use serde_json::{Map, Value};

use super::super::super::factory::provides::{VectorCount, build_vector_count};
use super::interface::{
    ConsumeMappingVectorsCaseParams, ConsumeMappingVectorsCasePayload, HashToScalarVector,
    HashToScalarVectorDescription, HashToScalarVectorDescriptionConstructorParams,
    IMappingVectorsCaseConsumer, IdentityMappingVector, IdentityMappingVectorDescription,
    IdentityMappingVectorDescriptionConstructorParams, MappingVectorsCaseDeps,
    MappingVectorsCaseErrorReturn, MappingVectorsCaseParams, MappingVectorsCasePayload,
    MappingVectorsCaseReturn, MappingVectorsCaseSuccessReturn, MappingVectorsDeps,
    MappingVectorsFn, MappingVectorsParams, MappingVectorsPayload, MappingVectorsReturn,
    MappingVectorsSuccessReturn, RunMappingVectorsCaseFn,
};
use crate::delivery::provides::AdmittedKemIdentity;

#[derive(Default)]
pub struct HashToScalarVectorOverrides {
    pub tag: Option<Vec<u8>>,
    pub message: Option<Vec<u8>>,
    pub scalar: Option<[u8; 32]>,
}

pub fn build_hash_to_scalar_vector(overrides: HashToScalarVectorOverrides) -> HashToScalarVector {
    HashToScalarVector {
        tag: overrides.tag.unwrap_or_else(|| b"test-tag".to_vec()),
        message: overrides.message.unwrap_or_else(|| vec![0x01; 32]),
        scalar: overrides.scalar.unwrap_or([0x02; 32]),
    }
}

#[derive(Default)]
pub struct IdentityMappingVectorOverrides {
    pub identity: Option<Vec<u8>>,
    pub scalar: Option<[u8; 32]>,
}

pub fn build_identity_mapping_vector(
    overrides: IdentityMappingVectorOverrides,
) -> IdentityMappingVector {
    IdentityMappingVector {
        identity: overrides.identity.unwrap_or_else(|| vec![0x03; 32]),
        scalar: overrides.scalar.unwrap_or([0x04; 32]),
    }
}

#[derive(Default)]
pub struct MappingVectorsParamsOverrides {
    pub hash_to_scalar_count: Option<VectorCount>,
    pub message_length: Option<usize>,
}

pub fn build_mapping_vectors_params(
    overrides: MappingVectorsParamsOverrides,
) -> MappingVectorsParams {
    MappingVectorsParams {
        hash_to_scalar_count: overrides
            .hash_to_scalar_count
            .unwrap_or_else(|| build_vector_count(Default::default())),
        message_length: overrides.message_length.unwrap_or(32),
    }
}

#[derive(Default)]
pub struct HashToScalarVectorDescriptionConstructorParamsOverrides;

pub fn build_hash_to_scalar_vector_description_constructor_params(
    _overrides: HashToScalarVectorDescriptionConstructorParamsOverrides,
) -> HashToScalarVectorDescriptionConstructorParams {
    HashToScalarVectorDescriptionConstructorParams
}

pub fn build_hash_to_scalar_vector_description(
    overrides: HashToScalarVectorDescriptionConstructorParamsOverrides,
) -> HashToScalarVectorDescription {
    let Ok(description) = HashToScalarVectorDescription::try_new(
        build_hash_to_scalar_vector_description_constructor_params(overrides),
    );
    description
}

#[derive(Default)]
pub struct IdentityMappingVectorDescriptionConstructorParamsOverrides;

pub fn build_identity_mapping_vector_description_constructor_params(
    _overrides: IdentityMappingVectorDescriptionConstructorParamsOverrides,
) -> IdentityMappingVectorDescriptionConstructorParams {
    IdentityMappingVectorDescriptionConstructorParams
}

pub fn build_identity_mapping_vector_description(
    overrides: IdentityMappingVectorDescriptionConstructorParamsOverrides,
) -> IdentityMappingVectorDescription {
    let Ok(description) = IdentityMappingVectorDescription::try_new(
        build_identity_mapping_vector_description_constructor_params(overrides),
    );
    description
}

#[derive(Default)]
pub struct MappingVectorsSuccessReturnOverrides {
    pub hash_to_scalar: Option<Vec<HashToScalarVector>>,
    pub identity_mapping: Option<Vec<IdentityMappingVector>>,
}

pub fn build_mapping_vectors_success_return(
    overrides: MappingVectorsSuccessReturnOverrides,
) -> MappingVectorsSuccessReturn {
    MappingVectorsSuccessReturn {
        hash_to_scalar: overrides
            .hash_to_scalar
            .unwrap_or_else(|| vec![build_hash_to_scalar_vector(Default::default())]),
        identity_mapping: overrides
            .identity_mapping
            .unwrap_or_else(|| vec![build_identity_mapping_vector(Default::default())]),
    }
}

fn byte_array(bytes: &[u8]) -> Value {
    Value::Array(bytes.iter().map(|byte| Value::from(*byte)).collect())
}

fn hash_to_scalar_vector_value(vector: &HashToScalarVector) -> Value {
    let mut fields = Map::new();
    fields.insert("tag".to_string(), byte_array(&vector.tag));
    fields.insert("message".to_string(), byte_array(&vector.message));
    fields.insert("scalar".to_string(), byte_array(&vector.scalar));
    Value::Object(fields)
}

fn identity_mapping_vector_value(vector: &IdentityMappingVector) -> Value {
    let mut fields = Map::new();
    fields.insert("identity".to_string(), byte_array(&vector.identity));
    fields.insert("scalar".to_string(), byte_array(&vector.scalar));
    Value::Object(fields)
}

#[derive(Default)]
pub struct HashToScalarVectorCorruptions {
    pub tag: Option<Value>,
    pub message: Option<Value>,
    pub scalar: Option<Value>,
}

pub fn invalidate_hash_to_scalar_vector(corruptions: HashToScalarVectorCorruptions) -> Value {
    let vector = build_hash_to_scalar_vector(Default::default());
    let mut fields = Map::new();
    fields.insert("tag".to_string(), byte_array(&vector.tag));
    fields.insert("message".to_string(), byte_array(&vector.message));
    fields.insert("scalar".to_string(), byte_array(&vector.scalar));
    if let Some(tag) = corruptions.tag {
        fields.insert("tag".to_string(), tag);
    }
    if let Some(message) = corruptions.message {
        fields.insert("message".to_string(), message);
    }
    if let Some(scalar) = corruptions.scalar {
        fields.insert("scalar".to_string(), scalar);
    }
    Value::Object(fields)
}

#[derive(Default)]
pub struct IdentityMappingVectorCorruptions {
    pub identity: Option<Value>,
    pub scalar: Option<Value>,
}

pub fn invalidate_identity_mapping_vector(corruptions: IdentityMappingVectorCorruptions) -> Value {
    let vector = build_identity_mapping_vector(Default::default());
    let mut fields = Map::new();
    fields.insert("identity".to_string(), byte_array(&vector.identity));
    fields.insert("scalar".to_string(), byte_array(&vector.scalar));
    if let Some(identity) = corruptions.identity {
        fields.insert("identity".to_string(), identity);
    }
    if let Some(scalar) = corruptions.scalar {
        fields.insert("scalar".to_string(), scalar);
    }
    Value::Object(fields)
}

#[derive(Default)]
pub struct MappingVectorsParamsCorruptions {
    pub hash_to_scalar_count: Option<Value>,
    pub message_length: Option<Value>,
}

pub fn invalidate_mapping_vectors_params(corruptions: MappingVectorsParamsCorruptions) -> Value {
    let params = build_mapping_vectors_params(Default::default());
    let mut fields = Map::new();
    fields.insert(
        "hash_to_scalar_count".to_string(),
        Value::from(params.hash_to_scalar_count.get()),
    );
    fields.insert(
        "message_length".to_string(),
        Value::from(params.message_length),
    );
    if let Some(hash_to_scalar_count) = corruptions.hash_to_scalar_count {
        fields.insert("hash_to_scalar_count".to_string(), hash_to_scalar_count);
    }
    if let Some(message_length) = corruptions.message_length {
        fields.insert("message_length".to_string(), message_length);
    }
    Value::Object(fields)
}

#[derive(Default)]
pub struct MappingVectorsSuccessReturnCorruptions {
    pub hash_to_scalar: Option<Value>,
    pub identity_mapping: Option<Value>,
}

pub fn invalidate_mapping_vectors_success_return(
    corruptions: MappingVectorsSuccessReturnCorruptions,
) -> Value {
    let success = build_mapping_vectors_success_return(Default::default());
    let mut fields = Map::new();
    fields.insert(
        "hash_to_scalar".to_string(),
        Value::Array(
            success
                .hash_to_scalar
                .iter()
                .map(hash_to_scalar_vector_value)
                .collect(),
        ),
    );
    fields.insert(
        "identity_mapping".to_string(),
        Value::Array(
            success
                .identity_mapping
                .iter()
                .map(identity_mapping_vector_value)
                .collect(),
        ),
    );
    if let Some(hash_to_scalar) = corruptions.hash_to_scalar {
        fields.insert("hash_to_scalar".to_string(), hash_to_scalar);
    }
    if let Some(identity_mapping) = corruptions.identity_mapping {
        fields.insert("identity_mapping".to_string(), identity_mapping);
    }
    Value::Object(fields)
}

pub fn mock_mapping_vectors<'a, P: IPairingArithmetic, K: ICredentialKemAdapter<Pairing = P>>(
    _deps: &MappingVectorsDeps<'a, P, K>,
    _params: MappingVectorsParams,
    _payload: MappingVectorsPayload<'_>,
) -> MappingVectorsReturn {
    let _: MappingVectorsFn<'a, P, K> = mock_mapping_vectors;
    Ok(build_mapping_vectors_success_return(Default::default()))
}

#[derive(Default)]
pub struct MappingVectorsDepsOverrides;

pub fn build_mapping_vectors_deps<
    'a,
    P: IPairingArithmetic,
    K: ICredentialKemAdapter<Pairing = P>,
>(
    pairing: &'a P,
    hash_to_scalar: &'a dyn IHashToScalarAdapter<P::Scalar>,
    kem: &'a K,
    random: &'a dyn IRandomSourceAdapter,
    _overrides: MappingVectorsDepsOverrides,
) -> MappingVectorsDeps<'a, P, K> {
    MappingVectorsDeps {
        pairing,
        hash_to_scalar,
        kem,
        random,
    }
}

#[derive(Default)]
pub struct MappingVectorsPayloadOverrides;

pub fn build_mapping_vectors_payload<'a>(
    key_agreement: &'a KeyAgreementDeclaration,
    delivery_proof: &'a DeliveryProofDeclaration,
    kem_declaration: &'a KemDeclaration,
    identities: &'a [AdmittedKemIdentity<'a>],
    _overrides: MappingVectorsPayloadOverrides,
) -> MappingVectorsPayload<'a> {
    MappingVectorsPayload {
        key_agreement,
        delivery_proof,
        kem_declaration,
        identities,
    }
}

#[derive(Default)]
pub struct MappingVectorsCaseDepsOverrides;

pub fn build_mapping_vectors_case_deps<C: IMappingVectorsCaseConsumer>(
    consumer: C,
    _overrides: MappingVectorsCaseDepsOverrides,
) -> MappingVectorsCaseDeps<C> {
    MappingVectorsCaseDeps { consumer }
}

#[derive(Default)]
pub struct MappingVectorsCaseParamsOverrides {
    pub pairing: Option<CreatePairingParams>,
    pub hash_to_scalar: Option<CreateHashToScalarParams>,
    pub kem_hash_to_scalar: Option<CreateHashToScalarParams>,
    pub kem: Option<CreateKemParams>,
    pub random_source: Option<CreateRandomSourceParams>,
}

pub fn build_mapping_vectors_case_params(
    overrides: MappingVectorsCaseParamsOverrides,
) -> MappingVectorsCaseParams {
    MappingVectorsCaseParams {
        pairing: overrides
            .pairing
            .unwrap_or_else(|| build_create_pairing_params(Default::default())),
        hash_to_scalar: overrides
            .hash_to_scalar
            .unwrap_or_else(|| build_create_hash_to_scalar_params(Default::default())),
        kem_hash_to_scalar: overrides
            .kem_hash_to_scalar
            .unwrap_or_else(|| build_create_hash_to_scalar_params(Default::default())),
        kem: overrides
            .kem
            .unwrap_or_else(|| build_create_kem_params(Default::default())),
        random_source: overrides
            .random_source
            .unwrap_or_else(|| build_create_random_source_params(Default::default())),
    }
}

#[derive(Default)]
pub struct MappingVectorsCasePayloadOverrides<'a> {
    marker: PhantomData<&'a ()>,
}

pub fn build_mapping_vectors_case_payload<'a>(
    canonicals: &'a [&'a [u8]],
    roots: &'a [&'a Root],
    _overrides: MappingVectorsCasePayloadOverrides<'a>,
) -> MappingVectorsCasePayload<'a> {
    MappingVectorsCasePayload { canonicals, roots }
}

#[derive(Default)]
pub struct MappingVectorsCaseSuccessReturnOverrides;

pub fn build_mapping_vectors_case_success_return<O>(
    output: O,
    _overrides: MappingVectorsCaseSuccessReturnOverrides,
) -> MappingVectorsCaseSuccessReturn<O> {
    MappingVectorsCaseSuccessReturn { output }
}

#[derive(Default)]
pub struct ConsumeMappingVectorsCaseParamsOverrides;

pub fn build_consume_mapping_vectors_case_params(
    _overrides: ConsumeMappingVectorsCaseParamsOverrides,
) -> ConsumeMappingVectorsCaseParams {
    ConsumeMappingVectorsCaseParams
}

#[derive(Default)]
pub struct ConsumeMappingVectorsCasePayloadOverrides;

pub fn build_consume_mapping_vectors_case_payload<
    'a,
    P: IPairingArithmetic,
    K: ICredentialKemAdapter<Pairing = P>,
>(
    pairing: &'a P,
    hash_to_scalar: &'a dyn IHashToScalarAdapter<P::Scalar>,
    kem: &'a K,
    random: &'a dyn IRandomSourceAdapter,
    kem_declaration: &'a KemDeclaration,
    identities: Vec<AdmittedKemIdentity<'a>>,
    _overrides: ConsumeMappingVectorsCasePayloadOverrides,
) -> ConsumeMappingVectorsCasePayload<'a, P, K> {
    ConsumeMappingVectorsCasePayload {
        pairing,
        hash_to_scalar,
        kem,
        random,
        kem_declaration,
        identities,
    }
}

struct CaseAtKem<'a, P: IPairingArithmetic, C: IMappingVectorsCaseConsumer> {
    pairing: &'a P,
    hashing: &'a dyn IHashToScalarAdapter<P::Scalar>,
    source: &'a dyn IRandomSourceAdapter,
    kem_declaration: &'a KemDeclaration,
    payload: &'a MappingVectorsCasePayload<'a>,
    consumer: &'a C,
}

impl<'a, P, C> IKemConsumer<P> for CaseAtKem<'a, P, C>
where
    P: IPairingArithmetic + IPairingReference,
    C: IMappingVectorsCaseConsumer,
{
    type Output = MappingVectorsCaseReturn<C::Output>;

    fn consume_kem<K: ICredentialKemAdapter<Pairing = P>>(
        &self,
        _params: ConsumeKemParams,
        payload: ConsumeKemPayload<K>,
    ) -> Self::Output {
        let identities = match payload.scope() {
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
        Ok(MappingVectorsCaseSuccessReturn {
            output: self.consumer.consume_mapping_vectors_case(
                build_consume_mapping_vectors_case_params(Default::default()),
                build_consume_mapping_vectors_case_payload(
                    self.pairing,
                    self.hashing,
                    &payload.adapter,
                    self.source,
                    self.kem_declaration,
                    identities,
                    Default::default(),
                ),
            ),
        })
    }
}

struct CaseAtRandomSource<'a, P: IPairingArithmetic, C: IMappingVectorsCaseConsumer> {
    pairing: &'a P,
    pairing_declaration: &'a PairingDeclaration,
    hashing: &'a dyn IHashToScalarAdapter<P::Scalar>,
    hash_to_scalar_declaration: &'a HashToScalarDeclaration,
    kem_hashing: &'a dyn IHashToScalarAdapter<P::Scalar>,
    kem_hash_to_scalar_declaration: &'a HashToScalarDeclaration,
    kem: &'a CreateKemParams,
    payload: &'a MappingVectorsCasePayload<'a>,
    consumer: &'a C,
}

impl<'a, P, C> IRandomSourceConsumer for CaseAtRandomSource<'a, P, C>
where
    P: IPairingArithmetic + IPairingReference,
    C: IMappingVectorsCaseConsumer,
{
    type Output = MappingVectorsCaseReturn<C::Output>;

    fn consume_random_source<R: IRandomSourceAdapter>(
        &self,
        _params: ConsumeRandomSourceParams,
        payload: ConsumeRandomSourcePayload<R>,
    ) -> Self::Output {
        let lookup_deps = build_lookup_kem_declaration_deps(Default::default());
        let lookup_params =
            build_lookup_kem_declaration_params(LookupKemDeclarationParamsOverrides {
                concrete: Some(self.kem.concrete),
            });
        let Ok(lookup) = lookup_kem_declaration(
            &lookup_deps,
            lookup_params,
            build_lookup_kem_declaration_payload(Default::default()),
        );
        let kem_deps = build_create_kem_deps(
            self.pairing,
            self.kem_hashing,
            CaseAtKem {
                pairing: self.pairing,
                hashing: self.hashing,
                source: &payload.source,
                kem_declaration: &lookup.declaration,
                payload: self.payload,
                consumer: self.consumer,
            },
            CreateKemDepsOverrides {
                admit_kem_composition: Some(admit_kem_composition),
                lookup_kem_declaration: Some(lookup_kem_declaration),
            },
        );
        match create_kem(
            &kem_deps,
            *self.kem,
            build_create_kem_payload(Default::default()),
        ) {
            Ok(success) => success.output,
            Err(error) => Err(MappingVectorsCaseErrorReturn::Kem(error)),
        }
    }
}

struct CaseAtKemHashToScalar<'a, P: IPairingArithmetic, C: IMappingVectorsCaseConsumer> {
    pairing: &'a P,
    pairing_declaration: &'a PairingDeclaration,
    hashing: &'a dyn IHashToScalarAdapter<P::Scalar>,
    hash_to_scalar_declaration: &'a HashToScalarDeclaration,
    kem: &'a CreateKemParams,
    random_source: &'a RefCell<Option<CreateRandomSourceParams>>,
    payload: &'a MappingVectorsCasePayload<'a>,
    consumer: &'a C,
}

impl<'a, P, C> IHashToScalarConsumer<P::Scalar> for CaseAtKemHashToScalar<'a, P, C>
where
    P: IPairingArithmetic + IPairingReference,
    C: IMappingVectorsCaseConsumer,
{
    type Output = MappingVectorsCaseReturn<C::Output>;

    fn consume_hash_to_scalar<H: IHashToScalarAdapter<P::Scalar>>(
        &self,
        _params: ConsumeHashToScalarParams,
        payload: ConsumeHashToScalarPayload<P::Scalar, H>,
    ) -> Self::Output {
        let random_deps = build_create_random_source_deps(
            CaseAtRandomSource {
                pairing: self.pairing,
                pairing_declaration: self.pairing_declaration,
                hashing: self.hashing,
                hash_to_scalar_declaration: self.hash_to_scalar_declaration,
                kem_hashing: &payload.adapter,
                kem_hash_to_scalar_declaration: &payload.declaration,
                kem: self.kem,
                payload: self.payload,
                consumer: self.consumer,
            },
            Default::default(),
        );
        let random_source_params = self
            .random_source
            .borrow_mut()
            .take()
            .expect("the random-source selection is consumed exactly once");
        match create_random_source(
            &random_deps,
            random_source_params,
            CreateRandomSourcePayload,
        ) {
            Ok(success) => success.output,
            Err(error) => Err(MappingVectorsCaseErrorReturn::RandomSource(error)),
        }
    }
}

struct CaseAtHashToScalar<'a, P: IPairingArithmetic, C: IMappingVectorsCaseConsumer> {
    pairing: &'a P,
    pairing_declaration: &'a PairingDeclaration,
    kem_hash_to_scalar: &'a CreateHashToScalarParams,
    kem: &'a CreateKemParams,
    random_source: &'a RefCell<Option<CreateRandomSourceParams>>,
    payload: &'a MappingVectorsCasePayload<'a>,
    consumer: &'a C,
}

impl<'a, P, C> IHashToScalarConsumer<P::Scalar> for CaseAtHashToScalar<'a, P, C>
where
    P: IPairingArithmetic + IPairingReference,
    C: IMappingVectorsCaseConsumer,
{
    type Output = MappingVectorsCaseReturn<C::Output>;

    fn consume_hash_to_scalar<H: IHashToScalarAdapter<P::Scalar>>(
        &self,
        _params: ConsumeHashToScalarParams,
        payload: ConsumeHashToScalarPayload<P::Scalar, H>,
    ) -> Self::Output {
        let kem_hash_deps = build_create_hash_to_scalar_deps(
            CaseAtKemHashToScalar {
                pairing: self.pairing,
                pairing_declaration: self.pairing_declaration,
                hashing: &payload.adapter,
                hash_to_scalar_declaration: &payload.declaration,
                kem: self.kem,
                random_source: self.random_source,
                payload: self.payload,
                consumer: self.consumer,
            },
            CreateHashToScalarDepsOverrides {
                lookup: Some(lookup_hash_to_scalar_declaration),
            },
        );
        match create_hash_to_scalar::<P::Scalar, _>(
            &kem_hash_deps,
            *self.kem_hash_to_scalar,
            build_create_hash_to_scalar_payload(Default::default()),
        ) {
            Ok(success) => success.output,
            Err(error) => Err(MappingVectorsCaseErrorReturn::HashToScalar(error)),
        }
    }
}

struct CaseAtPairing<'a, C: IMappingVectorsCaseConsumer> {
    pairing_selection: CreatePairingParams,
    hash_to_scalar: &'a CreateHashToScalarParams,
    kem_hash_to_scalar: &'a CreateHashToScalarParams,
    kem: &'a CreateKemParams,
    random_source: &'a RefCell<Option<CreateRandomSourceParams>>,
    payload: &'a MappingVectorsCasePayload<'a>,
    consumer: &'a C,
}

impl<C: IMappingVectorsCaseConsumer> IPairingConsumer for CaseAtPairing<'_, C> {
    type Output = MappingVectorsCaseReturn<C::Output>;

    fn consume_pairing<P: IPairingArithmetic + IPairingReference>(
        &self,
        _params: ConsumePairingParams,
        payload: ConsumePairingPayload<P>,
    ) -> Self::Output {
        let admission_params =
            build_admit_pairing_composition_params(AdmitPairingCompositionParamsOverrides {
                identifier: Some(self.pairing_selection.concrete),
                required_curve: Some(self.pairing_selection.required_curve),
                required_verifier_group_arithmetic: Some(
                    self.pairing_selection.required_verifier_group_arithmetic,
                ),
                required_precompile_encodings: Some(
                    self.pairing_selection.required_precompile_encodings.clone(),
                ),
                required_target_group_encoding: Some(
                    self.pairing_selection.required_target_group_encoding,
                ),
            });
        if let Err(error) = admit_pairing_composition(
            &ADMIT_PAIRING_COMPOSITION_DEPS,
            admission_params,
            build_admit_pairing_composition_payload(Default::default()),
        ) {
            return Err(MappingVectorsCaseErrorReturn::Pairing(
                CreatePairingErrorReturn::Composition(error),
            ));
        }
        let lookup_deps = build_lookup_pairing_declaration_deps(Default::default());
        let lookup_params =
            build_lookup_pairing_declaration_params(LookupPairingDeclarationParamsOverrides {
                concrete: Some(self.pairing_selection.concrete),
            });
        let _ = lookup_pairing_declaration(
            &lookup_deps,
            lookup_params,
            build_lookup_pairing_declaration_payload(Default::default()),
        );
        let hash_deps = build_create_hash_to_scalar_deps(
            CaseAtHashToScalar {
                pairing: &payload.adapter,
                pairing_declaration: &payload.declaration,
                kem_hash_to_scalar: self.kem_hash_to_scalar,
                kem: self.kem,
                random_source: self.random_source,
                payload: self.payload,
                consumer: self.consumer,
            },
            CreateHashToScalarDepsOverrides {
                lookup: Some(lookup_hash_to_scalar_declaration),
            },
        );
        match create_hash_to_scalar::<P::Scalar, _>(
            &hash_deps,
            *self.hash_to_scalar,
            build_create_hash_to_scalar_payload(Default::default()),
        ) {
            Ok(success) => success.output,
            Err(error) => Err(MappingVectorsCaseErrorReturn::HashToScalar(error)),
        }
    }
}

pub fn run_mapping_vectors_case<C: IMappingVectorsCaseConsumer>(
    deps: &MappingVectorsCaseDeps<C>,
    params: MappingVectorsCaseParams,
    payload: MappingVectorsCasePayload<'_>,
) -> MappingVectorsCaseReturn<C::Output> {
    let _: RunMappingVectorsCaseFn<C> = run_mapping_vectors_case;
    let pairing_selection = CreatePairingParams {
        concrete: params.pairing.concrete,
        required_curve: params.pairing.required_curve,
        required_verifier_group_arithmetic: params.pairing.required_verifier_group_arithmetic,
        required_precompile_encodings: params.pairing.required_precompile_encodings.clone(),
        required_target_group_encoding: params.pairing.required_target_group_encoding,
    };
    let random_source = RefCell::new(Some(params.random_source));
    let pairing_deps = build_create_pairing_deps(
        CaseAtPairing {
            pairing_selection,
            hash_to_scalar: &params.hash_to_scalar,
            kem_hash_to_scalar: &params.kem_hash_to_scalar,
            kem: &params.kem,
            random_source: &random_source,
            payload: &payload,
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
        Err(error) => Err(MappingVectorsCaseErrorReturn::Pairing(error)),
    }
}
