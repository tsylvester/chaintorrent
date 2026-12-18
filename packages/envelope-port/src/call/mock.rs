//! Reusable `test-support` builders, `mock_call_envelope`, closed contract-check `ALL`/`name` projections, `proptest` generators, and producer/consumer contract runners for [`super`].

#![allow(clippy::expect_used)]

use std::fmt;
use std::future::ready;

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdFormDescriptor, arb_malformed_compatibility_suite_id,
};

use crate::acceptance::EnvelopeCompositionRefusal;
use crate::declaration::{
    EnvelopeIdentifier, EnvelopeInputSlot, EnvelopeOperation, EnvelopeStagePlanParams,
    MIN_KEY_GENERATION_SEED_BYTES, RecipientGenerateKeysPlanParamsOverrides,
    build_recipient_generate_keys_plan_params,
};
use crate::port::{
    EnvelopeGenerateKeysInput, EnvelopeGenerateKeysOutput, RecipientGenerateKeysInputOverrides,
    RecipientGenerateKeysOutputOverrides, build_recipient_generate_keys_input,
    build_recipient_generate_keys_output,
};

use super::interface::{
    EnvelopeAcceptedStageFixture, EnvelopeCallDeps, EnvelopeCallFuture, EnvelopeCallInput,
    EnvelopeCallInvocation, EnvelopeCallOutput, EnvelopeCallParams, EnvelopeCallPayload,
    EnvelopeConsumerContractCheck, EnvelopeConsumerRegressionCase,
    EnvelopeConsumerRegressionSample, EnvelopeMalformedCallCase, EnvelopeMemberMap,
    EnvelopeProducerContractCheck, EnvelopeProducerRegressionCase, EnvelopeUnacceptedCallCase,
};

impl EnvelopeProducerContractCheck {
    /// Complete ordered slice of all six closed [`EnvelopeProducerContractCheck`] variants.
    pub const ALL: [Self; 6] = [
        Self::PersistedRegressionReplay,
        Self::AcceptedFixtureCoverage,
        Self::GenerateKeysReceiptDecode,
        Self::VerifyPopWitnessBinding,
        Self::WrapEnvelopeAndCommitReceipt,
        Self::UnwrapMaterialCustody,
    ];

    /// Total canonical lowercase snake-case spelling for this producer contract check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PersistedRegressionReplay => "persisted_regression_replay",
            Self::AcceptedFixtureCoverage => "accepted_fixture_coverage",
            Self::GenerateKeysReceiptDecode => "generate_keys_receipt_decode",
            Self::VerifyPopWitnessBinding => "verify_pop_witness_binding",
            Self::WrapEnvelopeAndCommitReceipt => "wrap_envelope_and_commit_receipt",
            Self::UnwrapMaterialCustody => "unwrap_material_custody",
        }
    }
}

impl EnvelopeConsumerContractCheck {
    /// Complete ordered slice of all eight closed [`EnvelopeConsumerContractCheck`] variants.
    pub const ALL: [Self; 8] = [
        Self::PersistedRegressionReplay,
        Self::AcceptedFormsAndBoundsSucceed,
        Self::UnselectedIdentifierRefused,
        Self::OperationMismatchRefused,
        Self::KeyOnlyResumeRefused,
        Self::UnacceptedDescriptorVariantsRefused,
        Self::OutsideDeclaredBoundsRefused,
        Self::MalformedEncodingValueRefusal,
    ];

    /// Total canonical lowercase snake-case spelling for this consumer contract check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PersistedRegressionReplay => "persisted_regression_replay",
            Self::AcceptedFormsAndBoundsSucceed => "accepted_forms_and_bounds_succeed",
            Self::UnselectedIdentifierRefused => "unselected_identifier_refused",
            Self::OperationMismatchRefused => "operation_mismatch_refused",
            Self::KeyOnlyResumeRefused => "key_only_resume_refused",
            Self::UnacceptedDescriptorVariantsRefused => "unaccepted_descriptor_variants_refused",
            Self::OutsideDeclaredBoundsRefused => "outside_declared_bounds_refused",
            Self::MalformedEncodingValueRefusal => "malformed_encoding_value_refusal",
        }
    }
}

/// Optional field overrides for [`build_envelope_call_deps`] implementing secret-free identifier-only [`fmt::Debug`].
#[derive(Clone, Default)]
pub struct EnvelopeCallDepsOverrides {
    /// Optional replacement [`EnvelopeMemberMap`] (defaults to an empty map).
    pub members: Option<EnvelopeMemberMap>,
}

impl fmt::Debug for EnvelopeCallDepsOverrides {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let member_names: Option<Vec<&'static str>> = self
            .members
            .as_ref()
            .map(|map| map.keys().copied().map(EnvelopeIdentifier::name).collect());
        f.debug_struct("EnvelopeCallDepsOverrides")
            .field("members", &member_names)
            .finish()
    }
}

/// Builds a valid [`EnvelopeCallDeps`] instance defaulting `members` to an empty [`EnvelopeMemberMap`].
#[must_use]
pub fn build_envelope_call_deps(overrides: EnvelopeCallDepsOverrides) -> EnvelopeCallDeps {
    EnvelopeCallDeps {
        members: overrides.members.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_envelope_call_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EnvelopeCallParamsOverrides {
    /// Optional replacement [`EnvelopeIdentifier`] (defaults to [`EnvelopeIdentifier::MlweCat5`]).
    pub identifier: Option<EnvelopeIdentifier>,
    /// Optional replacement [`EnvelopeStagePlanParams`] (defaults to `RecipientGenerateKeys`).
    pub plan_params: Option<EnvelopeStagePlanParams>,
}

/// Builds a valid [`EnvelopeCallParams`] instance with `MlweCat5` and `RecipientGenerateKeys` defaults.
#[must_use]
pub fn build_envelope_call_params(overrides: EnvelopeCallParamsOverrides) -> EnvelopeCallParams {
    EnvelopeCallParams {
        identifier: overrides.identifier.unwrap_or(EnvelopeIdentifier::MlweCat5),
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            EnvelopeStagePlanParams::RecipientGenerateKeys(
                build_recipient_generate_keys_plan_params(
                    RecipientGenerateKeysPlanParamsOverrides::default(),
                ),
            )
        }),
    }
}

/// Optional field overrides for [`build_envelope_call_payload`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct EnvelopeCallPayloadOverrides {
    /// Optional replacement [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement move-only [`EnvelopeCallInvocation`].
    pub invocation: Option<EnvelopeCallInvocation>,
}

/// Builds a valid move-only [`EnvelopeCallPayload`] composing [`build_stage_idempotency_key`] and [`build_recipient_generate_keys_input`].
#[must_use]
pub fn build_envelope_call_payload(overrides: EnvelopeCallPayloadOverrides) -> EnvelopeCallPayload {
    EnvelopeCallPayload {
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
        }),
        invocation: overrides.invocation.unwrap_or_else(|| {
            EnvelopeCallInvocation::Fresh(Box::new(EnvelopeCallInput::GenerateKeys(
                EnvelopeGenerateKeysInput::RecipientDelivery(build_recipient_generate_keys_input(
                    RecipientGenerateKeysInputOverrides::default(),
                )),
            )))
        }),
    }
}

/// Production-typed function mock matching [`super::CallEnvelopeFn`] with zero extra parameters.
pub fn mock_call_envelope<'a>(
    _deps: &'a EnvelopeCallDeps,
    _params: EnvelopeCallParams,
    _payload: EnvelopeCallPayload,
) -> EnvelopeCallFuture<'a> {
    Box::pin(ready(Ok(EnvelopeCallOutput::GenerateKeys(
        EnvelopeGenerateKeysOutput::RecipientDelivery(build_recipient_generate_keys_output(
            RecipientGenerateKeysOutputOverrides::default(),
        )),
    ))))
}

/// Optional field overrides for [`build_envelope_accepted_stage_fixture`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct EnvelopeAcceptedStageFixtureOverrides {
    /// Optional replacement [`EnvelopeStagePlanParams`].
    pub plan_params: Option<EnvelopeStagePlanParams>,
    /// Optional replacement [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement move-only [`EnvelopeCallInput`].
    pub input: Option<EnvelopeCallInput>,
}

/// Builds a valid move-only [`EnvelopeAcceptedStageFixture`] with `RecipientGenerateKeys` defaults.
#[must_use]
pub fn build_envelope_accepted_stage_fixture(
    overrides: EnvelopeAcceptedStageFixtureOverrides,
) -> EnvelopeAcceptedStageFixture {
    EnvelopeAcceptedStageFixture {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            EnvelopeStagePlanParams::RecipientGenerateKeys(
                build_recipient_generate_keys_plan_params(
                    RecipientGenerateKeysPlanParamsOverrides::default(),
                ),
            )
        }),
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
        }),
        input: overrides.input.unwrap_or_else(|| {
            EnvelopeCallInput::GenerateKeys(EnvelopeGenerateKeysInput::RecipientDelivery(
                build_recipient_generate_keys_input(RecipientGenerateKeysInputOverrides::default()),
            ))
        }),
    }
}

/// Optional field overrides for [`build_envelope_unaccepted_call_case`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct EnvelopeUnacceptedCallCaseOverrides {
    /// Optional replacement [`EnvelopeStagePlanParams`].
    pub plan_params: Option<EnvelopeStagePlanParams>,
    /// Optional replacement [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement move-only [`EnvelopeCallInput`].
    pub input: Option<EnvelopeCallInput>,
    /// Optional replacement [`EnvelopeCompositionRefusal`].
    pub expected_composition_refusal: Option<EnvelopeCompositionRefusal>,
}

/// Builds a valid move-only [`EnvelopeUnacceptedCallCase`] defaulting to a disallowed `HolderSeed` `RecipientGenerateKeys` refusal for `MlweCat5`.
#[must_use]
pub fn build_envelope_unaccepted_call_case(
    overrides: EnvelopeUnacceptedCallCaseOverrides,
) -> EnvelopeUnacceptedCallCase {
    EnvelopeUnacceptedCallCase {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            EnvelopeStagePlanParams::RecipientGenerateKeys(
                build_recipient_generate_keys_plan_params(
                    RecipientGenerateKeysPlanParamsOverrides::default(),
                ),
            )
        }),
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
        }),
        input: overrides.input.unwrap_or_else(|| {
            let disallowed_seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::HolderSeed {
                    declared_byte_length: MIN_KEY_GENERATION_SEED_BYTES,
                }),
                secret_bytes: None,
            });
            EnvelopeCallInput::GenerateKeys(EnvelopeGenerateKeysInput::RecipientDelivery(
                build_recipient_generate_keys_input(RecipientGenerateKeysInputOverrides {
                    key_generation_seed: Some(disallowed_seed),
                    ..RecipientGenerateKeysInputOverrides::default()
                }),
            ))
        }),
        expected_composition_refusal: overrides.expected_composition_refusal.unwrap_or(
            EnvelopeCompositionRefusal::DisallowedSeedMaterialKind {
                member: EnvelopeIdentifier::MlweCat5,
                operation: EnvelopeOperation::GenerateKeys,
                slot: EnvelopeInputSlot::KeyGenerationSeed,
                attempted_material_kind: SecretMaterialKind::HolderSeed,
            },
        ),
    }
}

/// Optional field overrides for [`build_envelope_malformed_call_case`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct EnvelopeMalformedCallCaseOverrides {
    /// Optional replacement [`EnvelopeStagePlanParams`].
    pub plan_params: Option<EnvelopeStagePlanParams>,
    /// Optional replacement target [`EnvelopeInputSlot`].
    pub target_slot: Option<EnvelopeInputSlot>,
    /// Optional replacement [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement move-only [`EnvelopeCallInput`].
    pub input: Option<EnvelopeCallInput>,
}

/// Builds a valid move-only [`EnvelopeMalformedCallCase`] defaulting to a corrupt `CompatibilitySuiteId` encoding under accepted `RecipientGenerateKeys` descriptors.
#[must_use]
pub fn build_envelope_malformed_call_case(
    overrides: EnvelopeMalformedCallCaseOverrides,
) -> EnvelopeMalformedCallCase {
    let input = overrides.input.unwrap_or_else(|| {
        let mut runner = TestRunner::new_with_rng(
            Config::default(),
            TestRng::from_seed(RngAlgorithm::ChaCha, &[0x5C_u8; 32]),
        );
        let malformed_suite = arb_malformed_compatibility_suite_id(
            CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        )
        .new_tree(&mut runner)
        .expect("seeded malformed CompatibilitySuiteId strategy produces a sample")
        .current();
        EnvelopeCallInput::GenerateKeys(EnvelopeGenerateKeysInput::RecipientDelivery(
            build_recipient_generate_keys_input(RecipientGenerateKeysInputOverrides {
                compatibility_suite: Some(malformed_suite),
                ..RecipientGenerateKeysInputOverrides::default()
            }),
        ))
    });
    EnvelopeMalformedCallCase {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            EnvelopeStagePlanParams::RecipientGenerateKeys(
                build_recipient_generate_keys_plan_params(
                    RecipientGenerateKeysPlanParamsOverrides::default(),
                ),
            )
        }),
        target_slot: overrides
            .target_slot
            .unwrap_or(EnvelopeInputSlot::CompatibilitySuite),
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
        }),
        input,
    }
}

/// Optional field overrides for [`build_envelope_producer_regression_case`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct EnvelopeProducerRegressionCaseOverrides {
    /// Optional replacement [`EnvelopeProducerContractCheck`].
    pub check: Option<EnvelopeProducerContractCheck>,
    /// Optional replacement move-only [`EnvelopeAcceptedStageFixture`].
    pub fixture: Option<EnvelopeAcceptedStageFixture>,
}

/// Builds a valid move-only [`EnvelopeProducerRegressionCase`] with `GenerateKeysReceiptDecode` defaults.
#[must_use]
pub fn build_envelope_producer_regression_case(
    overrides: EnvelopeProducerRegressionCaseOverrides,
) -> EnvelopeProducerRegressionCase {
    EnvelopeProducerRegressionCase {
        check: overrides
            .check
            .unwrap_or(EnvelopeProducerContractCheck::GenerateKeysReceiptDecode),
        fixture: overrides.fixture.unwrap_or_else(|| {
            build_envelope_accepted_stage_fixture(EnvelopeAcceptedStageFixtureOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_envelope_consumer_regression_case`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct EnvelopeConsumerRegressionCaseOverrides {
    /// Optional replacement [`EnvelopeConsumerContractCheck`].
    pub check: Option<EnvelopeConsumerContractCheck>,
    /// Optional replacement move-only [`EnvelopeConsumerRegressionSample`].
    pub sample: Option<EnvelopeConsumerRegressionSample>,
}

/// Builds a valid move-only [`EnvelopeConsumerRegressionCase`] with `AcceptedFormsAndBoundsSucceed` defaults.
#[must_use]
pub fn build_envelope_consumer_regression_case(
    overrides: EnvelopeConsumerRegressionCaseOverrides,
) -> EnvelopeConsumerRegressionCase {
    EnvelopeConsumerRegressionCase {
        check: overrides
            .check
            .unwrap_or(EnvelopeConsumerContractCheck::AcceptedFormsAndBoundsSucceed),
        sample: overrides.sample.unwrap_or_else(|| {
            EnvelopeConsumerRegressionSample::AcceptedStage(build_envelope_accepted_stage_fixture(
                EnvelopeAcceptedStageFixtureOverrides::default(),
            ))
        }),
    }
}

pub use super::mock_consumer_runner::run_envelope_consumer_contract;
pub use super::mock_contract_builders::{
    EnvelopeConsumerContractDepsOverrides, EnvelopeConsumerContractParamsOverrides,
    EnvelopeConsumerContractPayloadOverrides, EnvelopeConsumerContractSuccessReturnOverrides,
    EnvelopeProducerContractDepsOverrides, EnvelopeProducerContractParamsOverrides,
    EnvelopeProducerContractPayloadOverrides, EnvelopeProducerContractSuccessReturnOverrides,
    build_envelope_consumer_contract_deps, build_envelope_consumer_contract_params,
    build_envelope_consumer_contract_payload, build_envelope_consumer_contract_success_return,
    build_envelope_producer_contract_deps, build_envelope_producer_contract_params,
    build_envelope_producer_contract_payload, build_envelope_producer_contract_success_return,
    mock_run_envelope_consumer_contract, mock_run_envelope_producer_contract,
};
pub use super::mock_producer_runner::run_envelope_producer_contract;
pub use super::mock_proptest_malformed::arb_malformed_envelope_call_case;
pub use super::mock_proptest_strategies::{
    arb_accepted_envelope_call_input_for_plan, arb_accepted_envelope_stage_plan_params,
    arb_accepted_generate_keys_stage_fixture, arb_key_generation_seed_secret,
    arb_key_generation_seed_secret_for_material, arb_out_of_bounds_key_generation_seed_secret,
    arb_out_of_bounds_pairwise_secrets_payload_secret, arb_pairwise_secrets_payload_secret,
};
pub use super::mock_proptest_unaccepted_bounds::arb_unaccepted_envelope_call_case;
