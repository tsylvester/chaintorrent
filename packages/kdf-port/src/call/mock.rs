//! Reusable `test-support` owned-object `*Overrides`, `build_*` builders, and standalone function mocks (`mock_call_kdf`, `mock_run_kdf_producer_contract`, and `mock_run_kdf_consumer_contract`) for [`super`].

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};
use protocol_products::capsule_and_key_forms::{
    EncapsulatedKeyFormDescriptor, EncapsulatedKeyProductConstructorParamsOverrides,
    PieceGroupKeyProductConstructorParamsOverrides,
    SingleUseEncapsulatedKeyProductConstructorParamsOverrides,
    SingleUsePieceGroupKeyProductConstructorParamsOverrides, build_encapsulated_key_product,
    build_piece_group_key_product, build_single_use_encapsulated_key_product,
    build_single_use_piece_group_key_product,
};
use protocol_products::deployment_identity::{
    ParameterSetDigest, ParameterSetDigestConstructorParamsOverrides, build_parameter_set_digest,
};

use crate::declaration::{
    KDF_OUTPUT_512_BYTES, KdfIdentifier, KdfKeyInputFormDescriptor, KdfMemberDeclaration,
    KdfMemberDeclarationConstructorParamsOverrides, KdfOutputFormDescriptor, KdfPlanParams,
    KdfPlanParamsConstructorParamsOverrides, build_kdf_member_declaration, build_kdf_plan_params,
};
use crate::port::{
    BoundedPublicTranscriptContextOverrides, KdfContextInput, KdfOutput, KdfPayload,
    build_bounded_public_transcript_context,
};

use super::interface::{
    KdfCallDeps, KdfCallParams, KdfCallReturn, KdfConsumerContractDeps, KdfConsumerContractParams,
    KdfConsumerContractPayload, KdfConsumerContractReturn, KdfConsumerContractSuccessReturn,
    KdfContractEnvelopeSample, KdfContractFreshSample, KdfContractInvocationSample,
    KdfContractKeySample, KdfContractRegressionCase, KdfMemberMap, KdfProducerContractDeps,
    KdfProducerContractParams, KdfProducerContractPayload, KdfProducerContractReturn,
    KdfProducerContractSuccessReturn, KdfPublicSingleUseKeySample, KdfSecretKeySample,
    KdfSeededMalformedKeySample,
};

const DEFAULT_PUBLIC_SAMPLE_BYTES: usize = 32;
const DEFAULT_PUBLIC_SAMPLE_FILL: u8 = 0x5A;
const DEFAULT_MALFORMED_KEY_SEED_FILL: u8 = 0x37;
const DEFAULT_CONTRACT_SEED_FILL: u8 = 0x73;
const DEFAULT_PROPTEST_CASES: u32 = 8;
const DEFAULT_REGRESSION_LABEL: &str = "persisted_kdf_contract_regression_case";

/// Fieldless overrides record for [`build_kdf_call_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KdfCallDepsOverrides;

/// Builds a [`KdfCallDeps`] collaborator record taking the explicit `members` map as a leading handed parameter.
#[must_use]
pub const fn build_kdf_call_deps(
    members: KdfMemberMap,
    _overrides: KdfCallDepsOverrides,
) -> KdfCallDeps {
    KdfCallDeps { members }
}

/// Optional field overrides for [`build_kdf_call_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KdfCallParamsOverrides {
    /// Optional replacement [`KdfIdentifier`] member (defaults to [`KdfIdentifier::Kmac256`]).
    pub identifier: Option<KdfIdentifier>,
    /// Optional replacement [`KdfPlanParams`].
    pub plan_params: Option<KdfPlanParams>,
}

/// Builds a valid [`KdfCallParams`] defaulting to `Kmac256` `PublisherRoot` `512`-bit single-key seed derivation.
#[must_use]
pub fn build_kdf_call_params(overrides: KdfCallParamsOverrides) -> KdfCallParams {
    KdfCallParams {
        identifier: overrides.identifier.unwrap_or(KdfIdentifier::Kmac256),
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_kdf_plan_params(KdfPlanParamsConstructorParamsOverrides::default())
        }),
    }
}

/// Builds a valid [`KdfOutput`] matching `output_form` through the owning wrapper and product builders.
#[must_use]
pub(super) fn build_default_output_for_form(output_form: KdfOutputFormDescriptor) -> KdfOutput {
    match output_form {
        KdfOutputFormDescriptor::MultiUseSecret { secret_form } => KdfOutput::MultiUseSecret(
            build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: None,
            }),
        ),
        KdfOutputFormDescriptor::SingleUseSecret { single_use_form } => KdfOutput::SingleUseSecret(
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(single_use_form),
                material: None,
            }),
        ),
        KdfOutputFormDescriptor::MultiUsePieceGroupKey {
            piece_group_key_form,
        } => KdfOutput::MultiUsePieceGroupKey(build_piece_group_key_product(
            PieceGroupKeyProductConstructorParamsOverrides {
                form_descriptor: Some(piece_group_key_form),
                view: None,
            },
        )),
        KdfOutputFormDescriptor::SingleUsePieceGroupKey {
            piece_group_key_form,
        } => KdfOutput::SingleUsePieceGroupKey(build_single_use_piece_group_key_product(
            SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                form_descriptor: Some(piece_group_key_form),
                view: None,
            },
        )),
        KdfOutputFormDescriptor::MultiUseEncapsulatedKey {
            encapsulated_key_form,
        } => KdfOutput::MultiUseEncapsulatedKey(build_encapsulated_key_product(
            EncapsulatedKeyProductConstructorParamsOverrides {
                form_descriptor: Some(encapsulated_key_form),
                view: None,
            },
        )),
        KdfOutputFormDescriptor::SingleUseEncapsulatedKey {
            encapsulated_key_form,
        } => KdfOutput::SingleUseEncapsulatedKey(build_single_use_encapsulated_key_product(
            SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                form_descriptor: Some(encapsulated_key_form),
                view: None,
            },
        )),
    }
}

/// Standalone function mock implementing [`super::KdfCallFn`] with identical signature and zero extra parameters, returning a built `Ok(KdfOutput)` matching `params.plan_params.target_output_form()`.
pub fn mock_call_kdf(
    _deps: &KdfCallDeps,
    params: KdfCallParams,
    _payload: KdfPayload,
) -> KdfCallReturn {
    Ok(build_default_output_for_form(
        params.plan_params.target_output_form(),
    ))
}

/// Optional field overrides for [`build_kdf_secret_key_sample`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KdfSecretKeySampleOverrides {
    /// Optional replacement [`KdfKeyInputFormDescriptor`].
    pub form_descriptor: Option<KdfKeyInputFormDescriptor>,
    /// Optional replacement nullable [`ParameterSetDigest`] (`Some` for encapsulated-key descriptors; `None` for raw secret wrappers).
    pub parameter_set_digest: Option<Option<ParameterSetDigest>>,
    /// Optional replacement zeroize-on-drop [`SecretWrapper`] key bytes.
    pub key_material: Option<SecretWrapper>,
}

/// Builds a valid [`KdfSecretKeySample`] aligning default `parameter_set_digest` and `key_material` with `form_descriptor`.
#[must_use]
pub fn build_kdf_secret_key_sample(overrides: KdfSecretKeySampleOverrides) -> KdfSecretKeySample {
    let default_secret_form = SecretFormDescriptor::PublisherDerivationSeed {
        declared_byte_length: KDF_OUTPUT_512_BYTES,
    };
    let form_descriptor =
        overrides
            .form_descriptor
            .unwrap_or(KdfKeyInputFormDescriptor::MultiUseSecret {
                secret_form: default_secret_form,
            });
    let (default_digest, aligned_secret_form) = match form_descriptor {
        KdfKeyInputFormDescriptor::MultiUseSecret { secret_form } => (None, secret_form),
        KdfKeyInputFormDescriptor::SingleUseSecret { single_use_form } => {
            let secret_form = single_use_form.secret_form().unwrap_or(default_secret_form);
            (None, secret_form)
        }
        KdfKeyInputFormDescriptor::MultiUseEncapsulatedKey {
            encapsulated_key_form,
        }
        | KdfKeyInputFormDescriptor::SingleUseEncapsulatedKey {
            encapsulated_key_form,
        } => (
            Some(build_parameter_set_digest(
                ParameterSetDigestConstructorParamsOverrides::default(),
            )),
            SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: encapsulated_key_form.key_byte_length(),
            },
        ),
    };
    KdfSecretKeySample {
        form_descriptor,
        parameter_set_digest: overrides.parameter_set_digest.unwrap_or(default_digest),
        key_material: overrides.key_material.unwrap_or_else(|| {
            build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(aligned_secret_form),
                secret_bytes: None,
            })
        }),
    }
}

/// Optional field overrides for [`build_kdf_public_single_use_key_sample`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KdfPublicSingleUseKeySampleOverrides {
    /// Optional replacement [`PublicSingleUseMaterialKind`].
    pub material_kind: Option<PublicSingleUseMaterialKind>,
    /// Optional replacement public byte vector.
    pub public_bytes: Option<Vec<u8>>,
}

/// Builds a valid [`KdfPublicSingleUseKeySample`] defaulting to `32`-byte `SignedIntent` public bytes.
#[must_use]
pub fn build_kdf_public_single_use_key_sample(
    overrides: KdfPublicSingleUseKeySampleOverrides,
) -> KdfPublicSingleUseKeySample {
    KdfPublicSingleUseKeySample {
        material_kind: overrides
            .material_kind
            .unwrap_or(PublicSingleUseMaterialKind::SignedIntent),
        public_bytes: overrides
            .public_bytes
            .unwrap_or_else(|| vec![DEFAULT_PUBLIC_SAMPLE_FILL; DEFAULT_PUBLIC_SAMPLE_BYTES]),
    }
}

/// Optional field overrides for [`build_kdf_seeded_malformed_key_sample`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KdfSeededMalformedKeySampleOverrides {
    /// Optional replacement `single_use` flag (defaults to `false`).
    pub single_use: Option<bool>,
    /// Optional replacement [`EncapsulatedKeyFormDescriptor`] (defaults to [`EncapsulatedKeyFormDescriptor::C12MpCat5Asset`]).
    pub accepted_form: Option<EncapsulatedKeyFormDescriptor>,
    /// Optional replacement `32`-byte generator seed.
    pub generator_seed: Option<[u8; 32]>,
    /// Optional replacement `ValueTree::simplify` shrink-step count (defaults to `0`).
    pub shrink_steps: Option<u32>,
}

/// Builds a deterministic [`KdfSeededMalformedKeySample`].
#[must_use]
pub const fn build_kdf_seeded_malformed_key_sample(
    overrides: KdfSeededMalformedKeySampleOverrides,
) -> KdfSeededMalformedKeySample {
    KdfSeededMalformedKeySample {
        single_use: match overrides.single_use {
            Some(flag) => flag,
            None => false,
        },
        accepted_form: match overrides.accepted_form {
            Some(form) => form,
            None => EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
        },
        generator_seed: match overrides.generator_seed {
            Some(seed) => seed,
            None => [DEFAULT_MALFORMED_KEY_SEED_FILL; 32],
        },
        shrink_steps: match overrides.shrink_steps {
            Some(steps) => steps,
            None => 0_u32,
        },
    }
}

/// Optional field overrides for [`build_kdf_contract_fresh_sample`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KdfContractFreshSampleOverrides {
    /// Optional replacement primary-key sample.
    pub primary_key: Option<KdfContractKeySample>,
    /// Optional replacement nullable secondary-key sample.
    pub secondary_key: Option<Option<KdfContractKeySample>>,
    /// Optional replacement [`KdfContextInput`].
    pub derivation_context: Option<KdfContextInput>,
}

/// Builds a valid [`KdfContractFreshSample`] defaulting to `512`-bit `PublisherDerivationSeed` over `BoundedPublicTranscript`.
#[must_use]
pub fn build_kdf_contract_fresh_sample(
    overrides: KdfContractFreshSampleOverrides,
) -> KdfContractFreshSample {
    KdfContractFreshSample {
        primary_key: overrides.primary_key.unwrap_or_else(|| {
            KdfContractKeySample::SecretMaterial(build_kdf_secret_key_sample(
                KdfSecretKeySampleOverrides::default(),
            ))
        }),
        secondary_key: overrides.secondary_key.unwrap_or(None),
        derivation_context: overrides.derivation_context.unwrap_or_else(|| {
            KdfContextInput::BoundedPublicTranscript(build_bounded_public_transcript_context(
                BoundedPublicTranscriptContextOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_kdf_contract_invocation_sample`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KdfContractInvocationSampleOverrides {
    /// Optional replacement [`KdfPlanParams`].
    pub plan_params: Option<KdfPlanParams>,
    /// Optional replacement [`StageIdempotencyKey`].
    pub stage_key: Option<StageIdempotencyKey>,
    /// Optional replacement [`KdfContractEnvelopeSample`].
    pub envelope: Option<KdfContractEnvelopeSample>,
}

/// Builds a valid [`KdfContractInvocationSample`] defaulting to an accepted `PublisherRoot` `Fresh` invocation.
#[must_use]
pub fn build_kdf_contract_invocation_sample(
    overrides: KdfContractInvocationSampleOverrides,
) -> KdfContractInvocationSample {
    KdfContractInvocationSample {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_kdf_plan_params(KdfPlanParamsConstructorParamsOverrides::default())
        }),
        stage_key: overrides.stage_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
        }),
        envelope: overrides.envelope.unwrap_or_else(|| {
            KdfContractEnvelopeSample::Fresh(Box::new(build_kdf_contract_fresh_sample(
                KdfContractFreshSampleOverrides::default(),
            )))
        }),
    }
}

/// Optional field overrides for [`build_kdf_contract_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KdfContractRegressionCaseOverrides {
    /// Optional replacement non-secret diagnostic case label.
    pub case_label: Option<String>,
    /// Optional replacement [`KdfContractInvocationSample`].
    pub sample: Option<KdfContractInvocationSample>,
}

/// Builds a valid [`KdfContractRegressionCase`].
#[must_use]
pub fn build_kdf_contract_regression_case(
    overrides: KdfContractRegressionCaseOverrides,
) -> KdfContractRegressionCase {
    KdfContractRegressionCase {
        case_label: overrides
            .case_label
            .unwrap_or_else(|| DEFAULT_REGRESSION_LABEL.to_owned()),
        sample: overrides.sample.unwrap_or_else(|| {
            build_kdf_contract_invocation_sample(KdfContractInvocationSampleOverrides::default())
        }),
    }
}

/// Fieldless overrides record for [`build_kdf_producer_contract_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KdfProducerContractDepsOverrides;

/// Builds a [`KdfProducerContractDeps`] collaborator record taking the explicit `call_deps` as a leading handed parameter.
#[must_use]
pub const fn build_kdf_producer_contract_deps(
    call_deps: KdfCallDeps,
    _overrides: KdfProducerContractDepsOverrides,
) -> KdfProducerContractDeps {
    KdfProducerContractDeps { call_deps }
}

/// Optional field overrides for [`build_kdf_producer_contract_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KdfProducerContractParamsOverrides {
    /// Optional replacement target [`KdfIdentifier`] member (defaults to [`KdfIdentifier::Kmac256`]).
    pub member: Option<KdfIdentifier>,
    /// Optional replacement [`KdfMemberDeclaration`] (defaults to the canonical declaration of `member`).
    pub declaration: Option<KdfMemberDeclaration>,
    /// Optional replacement seeded `proptest` case count per accepted domain profile.
    pub proptest_cases_per_profile: Option<u32>,
    /// Optional replacement `32`-byte deterministic `ChaCha` RNG seed.
    pub deterministic_seed: Option<[u8; 32]>,
}

/// Builds a valid [`KdfProducerContractParams`] aligning default `declaration` with `member`.
#[must_use]
pub fn build_kdf_producer_contract_params(
    overrides: KdfProducerContractParamsOverrides,
) -> KdfProducerContractParams {
    let member = overrides.member.unwrap_or(KdfIdentifier::Kmac256);
    KdfProducerContractParams {
        member,
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_kdf_member_declaration(KdfMemberDeclarationConstructorParamsOverrides {
                member: Some(member),
                ..KdfMemberDeclarationConstructorParamsOverrides::default()
            })
        }),
        proptest_cases_per_profile: overrides
            .proptest_cases_per_profile
            .unwrap_or(DEFAULT_PROPTEST_CASES),
        deterministic_seed: overrides
            .deterministic_seed
            .unwrap_or([DEFAULT_CONTRACT_SEED_FILL; 32]),
    }
}

/// Optional field overrides for [`build_kdf_producer_contract_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KdfProducerContractPayloadOverrides {
    /// Optional replacement persisted regression fixture list (defaults to empty).
    pub persisted_regressions: Option<Vec<KdfContractRegressionCase>>,
}

/// Builds a valid [`KdfProducerContractPayload`].
#[must_use]
pub fn build_kdf_producer_contract_payload(
    overrides: KdfProducerContractPayloadOverrides,
) -> KdfProducerContractPayload {
    KdfProducerContractPayload {
        persisted_regressions: overrides.persisted_regressions.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_kdf_producer_contract_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KdfProducerContractSuccessReturnOverrides {
    /// Optional replacement verified [`KdfIdentifier`] member.
    pub member: Option<KdfIdentifier>,
    /// Optional replacement `profiles_verified` count.
    pub profiles_verified: Option<usize>,
    /// Optional replacement `samples_verified` count.
    pub samples_verified: Option<usize>,
}

/// Builds a valid [`KdfProducerContractSuccessReturn`].
#[must_use]
pub const fn build_kdf_producer_contract_success_return(
    overrides: KdfProducerContractSuccessReturnOverrides,
) -> KdfProducerContractSuccessReturn {
    KdfProducerContractSuccessReturn {
        member: match overrides.member {
            Some(member) => member,
            None => KdfIdentifier::Kmac256,
        },
        profiles_verified: match overrides.profiles_verified {
            Some(count) => count,
            None => 17_usize,
        },
        samples_verified: match overrides.samples_verified {
            Some(count) => count,
            None => 136_usize,
        },
    }
}

/// Standalone function mock implementing [`super::KdfProducerContractFn`] with identical signature and zero extra parameters.
pub fn mock_run_kdf_producer_contract(
    _deps: &KdfProducerContractDeps,
    params: KdfProducerContractParams,
    _payload: KdfProducerContractPayload,
) -> KdfProducerContractReturn {
    Ok(build_kdf_producer_contract_success_return(
        KdfProducerContractSuccessReturnOverrides {
            member: Some(params.member),
            profiles_verified: Some(params.declaration.accepted_domain_profiles().len()),
            samples_verified: None,
        },
    ))
}

/// Fieldless overrides record for [`build_kdf_consumer_contract_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KdfConsumerContractDepsOverrides;

/// Builds a [`KdfConsumerContractDeps`] collaborator record taking the explicit `call_deps` as a leading handed parameter.
#[must_use]
pub const fn build_kdf_consumer_contract_deps(
    call_deps: KdfCallDeps,
    _overrides: KdfConsumerContractDepsOverrides,
) -> KdfConsumerContractDeps {
    KdfConsumerContractDeps { call_deps }
}

/// Optional field overrides for [`build_kdf_consumer_contract_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KdfConsumerContractParamsOverrides {
    /// Optional replacement target [`KdfIdentifier`] member (defaults to [`KdfIdentifier::Kmac256`]).
    pub member: Option<KdfIdentifier>,
    /// Optional replacement [`KdfMemberDeclaration`] (defaults to the canonical declaration of `member`).
    pub declaration: Option<KdfMemberDeclaration>,
    /// Optional replacement seeded `proptest` case count per consumer check.
    pub proptest_cases_per_check: Option<u32>,
    /// Optional replacement `32`-byte deterministic `ChaCha` RNG seed.
    pub deterministic_seed: Option<[u8; 32]>,
}

/// Builds a valid [`KdfConsumerContractParams`] aligning default `declaration` with `member`.
#[must_use]
pub fn build_kdf_consumer_contract_params(
    overrides: KdfConsumerContractParamsOverrides,
) -> KdfConsumerContractParams {
    let member = overrides.member.unwrap_or(KdfIdentifier::Kmac256);
    KdfConsumerContractParams {
        member,
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_kdf_member_declaration(KdfMemberDeclarationConstructorParamsOverrides {
                member: Some(member),
                ..KdfMemberDeclarationConstructorParamsOverrides::default()
            })
        }),
        proptest_cases_per_check: overrides
            .proptest_cases_per_check
            .unwrap_or(DEFAULT_PROPTEST_CASES),
        deterministic_seed: overrides
            .deterministic_seed
            .unwrap_or([DEFAULT_CONTRACT_SEED_FILL; 32]),
    }
}

/// Optional field overrides for [`build_kdf_consumer_contract_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KdfConsumerContractPayloadOverrides {
    /// Optional replacement persisted regression fixture list (defaults to empty).
    pub persisted_regressions: Option<Vec<KdfContractRegressionCase>>,
}

/// Builds a valid [`KdfConsumerContractPayload`].
#[must_use]
pub fn build_kdf_consumer_contract_payload(
    overrides: KdfConsumerContractPayloadOverrides,
) -> KdfConsumerContractPayload {
    KdfConsumerContractPayload {
        persisted_regressions: overrides.persisted_regressions.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_kdf_consumer_contract_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KdfConsumerContractSuccessReturnOverrides {
    /// Optional replacement verified [`KdfIdentifier`] member.
    pub member: Option<KdfIdentifier>,
    /// Optional replacement `accepted_combinations_verified` count.
    pub accepted_combinations_verified: Option<usize>,
    /// Optional replacement `unaccepted_variants_refused` count.
    pub unaccepted_variants_refused: Option<usize>,
    /// Optional replacement `boundary_cases_verified` count.
    pub boundary_cases_verified: Option<usize>,
    /// Optional replacement `malformed_cases_refused` count.
    pub malformed_cases_refused: Option<usize>,
}

/// Builds a valid [`KdfConsumerContractSuccessReturn`].
#[must_use]
pub const fn build_kdf_consumer_contract_success_return(
    overrides: KdfConsumerContractSuccessReturnOverrides,
) -> KdfConsumerContractSuccessReturn {
    KdfConsumerContractSuccessReturn {
        member: match overrides.member {
            Some(member) => member,
            None => KdfIdentifier::Kmac256,
        },
        accepted_combinations_verified: match overrides.accepted_combinations_verified {
            Some(count) => count,
            None => 17_usize,
        },
        unaccepted_variants_refused: match overrides.unaccepted_variants_refused {
            Some(count) => count,
            None => 8_usize,
        },
        boundary_cases_verified: match overrides.boundary_cases_verified {
            Some(count) => count,
            None => 8_usize,
        },
        malformed_cases_refused: match overrides.malformed_cases_refused {
            Some(count) => count,
            None => 8_usize,
        },
    }
}

/// Standalone function mock implementing [`super::KdfConsumerContractFn`] with identical signature and zero extra parameters.
pub fn mock_run_kdf_consumer_contract(
    _deps: &KdfConsumerContractDeps,
    params: KdfConsumerContractParams,
    _payload: KdfConsumerContractPayload,
) -> KdfConsumerContractReturn {
    Ok(build_kdf_consumer_contract_success_return(
        KdfConsumerContractSuccessReturnOverrides {
            member: Some(params.member),
            ..KdfConsumerContractSuccessReturnOverrides::default()
        },
    ))
}
