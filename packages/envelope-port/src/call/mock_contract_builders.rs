//! Reusable `test-support` builders and function mocks for four-slot [`super::run_envelope_producer_contract`] and [`super::run_envelope_consumer_contract`] types, plus complete declared-bound stage-fixture assembly.

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::SecretMaterialKind;

use crate::acceptance::{
    EnvelopeAcceptanceDeps, EnvelopeAcceptanceDepsOverrides, build_envelope_acceptance_deps,
};
use crate::declaration::{
    EnvelopeChannelRole, EnvelopeIdentifier, EnvelopeMemberDeclaration,
    EnvelopeMemberDeclarationConstructorParamsOverrides, EnvelopeOperation,
    build_envelope_member_declaration,
};
use crate::port::{EnvelopeGenerateKeysInput, EnvelopeWrapInput};

use super::interface::{
    DEFAULT_GENERATED_CONTRACT_CASES_PER_CHECK, EnvelopeAcceptedStageFixture, EnvelopeCallDeps,
    EnvelopeCallInput, EnvelopeConsumerContractCheck, EnvelopeConsumerContractDeps,
    EnvelopeConsumerContractParams, EnvelopeConsumerContractPayload,
    EnvelopeConsumerContractReturn, EnvelopeConsumerContractSuccessReturn,
    EnvelopeConsumerRegressionCase, EnvelopeProducerContractCheck, EnvelopeProducerContractDeps,
    EnvelopeProducerContractParams, EnvelopeProducerContractPayload,
    EnvelopeProducerContractReturn, EnvelopeProducerContractSuccessReturn,
    EnvelopeProducerRegressionCase,
};
use super::mock::{EnvelopeCallDepsOverrides, build_envelope_call_deps};
use super::mock_proptest_accepted::{
    build_valid_call_input_for_plan, required_accepted_stage_plans, wrap_secret_with_fill,
};

/// Assembles a complete [`EnvelopeAcceptedStageFixture`] vector covering every accepted [`crate::declaration::EnvelopeStagePlanParams`] and exact declared byte-length bound of `declaration`.
pub(super) fn build_complete_accepted_stage_fixtures_for_declaration(
    declaration: &EnvelopeMemberDeclaration,
) -> Vec<EnvelopeAcceptedStageFixture> {
    let plans = required_accepted_stage_plans(declaration);
    let mut fixtures: Vec<EnvelopeAcceptedStageFixture> = plans
        .iter()
        .copied()
        .map(|plan_params| EnvelopeAcceptedStageFixture {
            plan_params,
            idempotency_key: build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides::default(),
            ),
            input: build_valid_call_input_for_plan(declaration, plan_params),
        })
        .collect();

    let first_gen_plan = plans
        .iter()
        .copied()
        .find(|p| p.operation() == EnvelopeOperation::GenerateKeys)
        .expect("every member declaration admits GenerateKeys");
    for (material_kind, byte_len) in [
        (
            SecretMaterialKind::DerivedKeyMaterial,
            declaration.min_seed_bytes(),
        ),
        (
            SecretMaterialKind::DerivedKeyMaterial,
            declaration.max_seed_bytes(),
        ),
        (
            SecretMaterialKind::EntropyDraw,
            declaration.min_seed_bytes(),
        ),
        (
            SecretMaterialKind::EntropyDraw,
            declaration.max_seed_bytes(),
        ),
    ] {
        let seed = wrap_secret_with_fill(material_kind, byte_len, 0x57);
        let input = match build_valid_call_input_for_plan(declaration, first_gen_plan) {
            EnvelopeCallInput::GenerateKeys(EnvelopeGenerateKeysInput::RecipientDelivery(
                mut rec,
            )) => {
                rec.key_generation_seed = seed;
                EnvelopeCallInput::GenerateKeys(EnvelopeGenerateKeysInput::RecipientDelivery(rec))
            }
            EnvelopeCallInput::GenerateKeys(EnvelopeGenerateKeysInput::PairwiseDevicePairing(
                mut pw,
            )) => {
                pw.key_generation_seed = seed;
                EnvelopeCallInput::GenerateKeys(EnvelopeGenerateKeysInput::PairwiseDevicePairing(
                    pw,
                ))
            }
            other @ (EnvelopeCallInput::VerifyPop(_)
            | EnvelopeCallInput::Wrap(_)
            | EnvelopeCallInput::Unwrap(_)) => other,
        };
        fixtures.push(EnvelopeAcceptedStageFixture {
            plan_params: first_gen_plan,
            idempotency_key: build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides::default(),
            ),
            input,
        });
    }

    if declaration.channel_role() == EnvelopeChannelRole::PairwiseDevicePairing {
        let first_wrap_plan = plans
            .iter()
            .copied()
            .find(|p| p.operation() == EnvelopeOperation::Wrap)
            .expect("pairwise member declaration admits PairwiseWrap");
        for byte_len in [
            declaration.min_pairwise_plaintext_secrets_bytes(),
            declaration.max_pairwise_plaintext_secrets_bytes(),
        ] {
            let secrets =
                wrap_secret_with_fill(SecretMaterialKind::RecipientEnvelopeSecret, byte_len, 0x6B);
            let input = match build_valid_call_input_for_plan(declaration, first_wrap_plan) {
                EnvelopeCallInput::Wrap(mut boxed) => {
                    if let EnvelopeWrapInput::PairwiseDevicePairing(pw) = &mut *boxed {
                        pw.pairwise_secrets_payload = secrets;
                    }
                    EnvelopeCallInput::Wrap(boxed)
                }
                other @ (EnvelopeCallInput::GenerateKeys(_)
                | EnvelopeCallInput::VerifyPop(_)
                | EnvelopeCallInput::Unwrap(_)) => other,
            };
            fixtures.push(EnvelopeAcceptedStageFixture {
                plan_params: first_wrap_plan,
                idempotency_key: build_stage_idempotency_key(
                    StageIdempotencyKeyConstructorParamsOverrides::default(),
                ),
                input,
            });
        }
    }

    fixtures
}

/// Optional field overrides for [`build_envelope_producer_contract_deps`].
#[derive(Clone, Debug, Default)]
pub struct EnvelopeProducerContractDepsOverrides {
    /// Optional replacement [`EnvelopeCallDeps`].
    pub call_deps: Option<EnvelopeCallDeps>,
    /// Optional replacement [`EnvelopeAcceptanceDeps`].
    pub acceptance_deps: Option<EnvelopeAcceptanceDeps>,
}

/// Builds a valid [`EnvelopeProducerContractDeps`] instance.
#[must_use]
pub fn build_envelope_producer_contract_deps(
    overrides: EnvelopeProducerContractDepsOverrides,
) -> EnvelopeProducerContractDeps {
    EnvelopeProducerContractDeps {
        call_deps: overrides
            .call_deps
            .unwrap_or_else(|| build_envelope_call_deps(EnvelopeCallDepsOverrides::default())),
        acceptance_deps: overrides
            .acceptance_deps
            .unwrap_or_else(|| build_envelope_acceptance_deps(EnvelopeAcceptanceDepsOverrides)),
    }
}

/// Optional field overrides for [`build_envelope_producer_contract_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct EnvelopeProducerContractParamsOverrides {
    /// Optional replacement validated [`EnvelopeMemberDeclaration`] (defaults to `MlweCat5`).
    pub declaration: Option<EnvelopeMemberDeclaration>,
    /// Optional replacement `generated_cases_per_plan` (defaults to [`DEFAULT_GENERATED_CONTRACT_CASES_PER_CHECK`]).
    pub generated_cases_per_plan: Option<u32>,
}

/// Builds valid [`EnvelopeProducerContractParams`] with `MlweCat5` and [`DEFAULT_GENERATED_CONTRACT_CASES_PER_CHECK`] defaults.
#[must_use]
pub fn build_envelope_producer_contract_params(
    overrides: EnvelopeProducerContractParamsOverrides,
) -> EnvelopeProducerContractParams {
    EnvelopeProducerContractParams {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_envelope_member_declaration(
                EnvelopeMemberDeclarationConstructorParamsOverrides::default(),
            )
        }),
        generated_cases_per_plan: overrides
            .generated_cases_per_plan
            .unwrap_or(DEFAULT_GENERATED_CONTRACT_CASES_PER_CHECK),
    }
}

/// Optional field overrides for [`build_envelope_producer_contract_payload`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct EnvelopeProducerContractPayloadOverrides {
    /// Optional replacement `Vec<EnvelopeProducerRegressionCase>`.
    pub persisted_regressions: Option<Vec<EnvelopeProducerRegressionCase>>,
    /// Optional replacement `Vec<EnvelopeAcceptedStageFixture>`.
    pub accepted_stage_fixtures: Option<Vec<EnvelopeAcceptedStageFixture>>,
}

/// Builds a valid [`EnvelopeProducerContractPayload`] covering every accepted `MlweCat5` stage plan and exact declared seed bound by default.
#[must_use]
pub fn build_envelope_producer_contract_payload(
    overrides: EnvelopeProducerContractPayloadOverrides,
) -> EnvelopeProducerContractPayload {
    EnvelopeProducerContractPayload {
        persisted_regressions: overrides.persisted_regressions.unwrap_or_default(),
        accepted_stage_fixtures: overrides.accepted_stage_fixtures.unwrap_or_else(|| {
            let default_decl = build_envelope_member_declaration(
                EnvelopeMemberDeclarationConstructorParamsOverrides::default(),
            );
            build_complete_accepted_stage_fixtures_for_declaration(&default_decl)
        }),
    }
}

/// Optional field overrides for [`build_envelope_producer_contract_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EnvelopeProducerContractSuccessReturnOverrides {
    /// Optional replacement [`EnvelopeIdentifier`].
    pub member: Option<EnvelopeIdentifier>,
    /// Optional replacement `verified_checks_count`.
    pub verified_checks_count: Option<usize>,
    /// Optional replacement `verified_cases_count`.
    pub verified_cases_count: Option<usize>,
}

/// Builds a valid [`EnvelopeProducerContractSuccessReturn`] instance.
#[must_use]
pub fn build_envelope_producer_contract_success_return(
    overrides: EnvelopeProducerContractSuccessReturnOverrides,
) -> EnvelopeProducerContractSuccessReturn {
    EnvelopeProducerContractSuccessReturn {
        member: overrides.member.unwrap_or(EnvelopeIdentifier::MlweCat5),
        verified_checks_count: overrides
            .verified_checks_count
            .unwrap_or(EnvelopeProducerContractCheck::ALL.len()),
        verified_cases_count: overrides.verified_cases_count.unwrap_or(1),
    }
}

/// Production-typed function mock matching [`super::EnvelopeProducerContractFn`] with zero extra parameters.
pub fn mock_run_envelope_producer_contract(
    _deps: &EnvelopeProducerContractDeps,
    _params: EnvelopeProducerContractParams,
    _payload: EnvelopeProducerContractPayload,
) -> EnvelopeProducerContractReturn {
    Ok(build_envelope_producer_contract_success_return(
        EnvelopeProducerContractSuccessReturnOverrides::default(),
    ))
}

/// Optional field overrides for [`build_envelope_consumer_contract_deps`].
#[derive(Clone, Debug, Default)]
pub struct EnvelopeConsumerContractDepsOverrides {
    /// Optional replacement [`EnvelopeCallDeps`].
    pub call_deps: Option<EnvelopeCallDeps>,
    /// Optional replacement [`EnvelopeAcceptanceDeps`].
    pub acceptance_deps: Option<EnvelopeAcceptanceDeps>,
}

/// Builds a valid [`EnvelopeConsumerContractDeps`] instance.
#[must_use]
pub fn build_envelope_consumer_contract_deps(
    overrides: EnvelopeConsumerContractDepsOverrides,
) -> EnvelopeConsumerContractDeps {
    EnvelopeConsumerContractDeps {
        call_deps: overrides
            .call_deps
            .unwrap_or_else(|| build_envelope_call_deps(EnvelopeCallDepsOverrides::default())),
        acceptance_deps: overrides
            .acceptance_deps
            .unwrap_or_else(|| build_envelope_acceptance_deps(EnvelopeAcceptanceDepsOverrides)),
    }
}

/// Optional field overrides for [`build_envelope_consumer_contract_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct EnvelopeConsumerContractParamsOverrides {
    /// Optional replacement validated [`EnvelopeMemberDeclaration`] (defaults to `MlweCat5`).
    pub declaration: Option<EnvelopeMemberDeclaration>,
    /// Optional replacement `generated_cases_per_slot` (defaults to [`DEFAULT_GENERATED_CONTRACT_CASES_PER_CHECK`]).
    pub generated_cases_per_slot: Option<u32>,
}

/// Builds valid [`EnvelopeConsumerContractParams`] with `MlweCat5` and [`DEFAULT_GENERATED_CONTRACT_CASES_PER_CHECK`] defaults.
#[must_use]
pub fn build_envelope_consumer_contract_params(
    overrides: EnvelopeConsumerContractParamsOverrides,
) -> EnvelopeConsumerContractParams {
    EnvelopeConsumerContractParams {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_envelope_member_declaration(
                EnvelopeMemberDeclarationConstructorParamsOverrides::default(),
            )
        }),
        generated_cases_per_slot: overrides
            .generated_cases_per_slot
            .unwrap_or(DEFAULT_GENERATED_CONTRACT_CASES_PER_CHECK),
    }
}

/// Optional field overrides for [`build_envelope_consumer_contract_payload`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct EnvelopeConsumerContractPayloadOverrides {
    /// Optional replacement `Vec<EnvelopeConsumerRegressionCase>`.
    pub persisted_regressions: Option<Vec<EnvelopeConsumerRegressionCase>>,
    /// Optional replacement `Vec<EnvelopeAcceptedStageFixture>`.
    pub accepted_stage_fixtures: Option<Vec<EnvelopeAcceptedStageFixture>>,
}

/// Builds a valid [`EnvelopeConsumerContractPayload`] covering every accepted `MlweCat5` stage plan and exact declared seed bound by default.
#[must_use]
pub fn build_envelope_consumer_contract_payload(
    overrides: EnvelopeConsumerContractPayloadOverrides,
) -> EnvelopeConsumerContractPayload {
    EnvelopeConsumerContractPayload {
        persisted_regressions: overrides.persisted_regressions.unwrap_or_default(),
        accepted_stage_fixtures: overrides.accepted_stage_fixtures.unwrap_or_else(|| {
            let default_decl = build_envelope_member_declaration(
                EnvelopeMemberDeclarationConstructorParamsOverrides::default(),
            );
            build_complete_accepted_stage_fixtures_for_declaration(&default_decl)
        }),
    }
}

/// Optional field overrides for [`build_envelope_consumer_contract_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EnvelopeConsumerContractSuccessReturnOverrides {
    /// Optional replacement [`EnvelopeIdentifier`].
    pub member: Option<EnvelopeIdentifier>,
    /// Optional replacement `verified_checks_count`.
    pub verified_checks_count: Option<usize>,
    /// Optional replacement `verified_cases_count`.
    pub verified_cases_count: Option<usize>,
}

/// Builds a valid [`EnvelopeConsumerContractSuccessReturn`] instance.
#[must_use]
pub fn build_envelope_consumer_contract_success_return(
    overrides: EnvelopeConsumerContractSuccessReturnOverrides,
) -> EnvelopeConsumerContractSuccessReturn {
    EnvelopeConsumerContractSuccessReturn {
        member: overrides.member.unwrap_or(EnvelopeIdentifier::MlweCat5),
        verified_checks_count: overrides
            .verified_checks_count
            .unwrap_or(EnvelopeConsumerContractCheck::ALL.len()),
        verified_cases_count: overrides.verified_cases_count.unwrap_or(1),
    }
}

/// Production-typed function mock matching [`super::EnvelopeConsumerContractFn`] with zero extra parameters.
pub fn mock_run_envelope_consumer_contract(
    _deps: &EnvelopeConsumerContractDeps,
    _params: EnvelopeConsumerContractParams,
    _payload: EnvelopeConsumerContractPayload,
) -> EnvelopeConsumerContractReturn {
    Ok(build_envelope_consumer_contract_success_return(
        EnvelopeConsumerContractSuccessReturnOverrides::default(),
    ))
}
