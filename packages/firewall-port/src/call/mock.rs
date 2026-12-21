//! Reusable `test-support` owned-object `Overrides`, `build_*` builders, and production-typed standalone function mocks for [`super`].

#![allow(clippy::expect_used)]

use std::fmt::{Debug, Formatter};
use std::future::ready;

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};

use crate::declaration::{
    FIREWALL_PRESENCE_NONCE_BYTES, FIREWALL_PRESENCE_NONCE_WIDE_BYTES, FirewallActivePresenceForm,
    FirewallIdentifier, FirewallMemberDeclaration,
    FirewallMemberDeclarationConstructorParamsOverrides, FirewallRuleSpec,
    FirewallRuleSpecConstructorParamsOverrides, FirewallStagePlanParams,
    FirewallStagePlanParamsConstructorParamsOverrides, build_firewall_member_declaration,
    build_firewall_rule_spec, build_firewall_stage_plan_params,
};
use crate::port::{
    FirewallInputPartsOverrides, FirewallInvocationEnvelope,
    FirewallOutputConstructorParamsOverrides, build_firewall_input, build_firewall_output,
};

use super::interface::{
    FIREWALL_CONTRACT_DEFAULT_SEED, FirewallBoundaryProbeKind, FirewallCallDeps,
    FirewallCallDepsConstructorParams, FirewallCallFuture, FirewallCallParams, FirewallCallPayload,
    FirewallConsumerContractCheck, FirewallConsumerContractDeps,
    FirewallConsumerContractFailureDetail, FirewallConsumerContractFuture,
    FirewallConsumerContractParams, FirewallConsumerContractPayload,
    FirewallConsumerContractSuccessReturn, FirewallConsumerRegressionCase,
    FirewallConsumerRegressionSubject, FirewallPortHandle, FirewallPresenceNonceSample,
    FirewallProducerContractCheck, FirewallProducerContractDeps,
    FirewallProducerContractFailureDetail, FirewallProducerContractFuture,
    FirewallProducerContractParams, FirewallProducerContractPayload,
    FirewallProducerContractSuccessReturn, FirewallProducerRegressionCase,
    FirewallRegisteredMember, FirewallRegisteredMemberMap, FirewallRegisteredMemberParams,
};

const DEFAULT_SAMPLE_NONCE_BYTE: u8 = 0x5A_u8;
const DEFAULT_SAMPLES_PER_FORM: usize = 2_usize;
const DEFAULT_PRODUCER_FAILURE_DIAGNOSTIC: &str = "default producer contract failure diagnostic";
const DEFAULT_CONSUMER_FAILURE_DIAGNOSTIC: &str = "default consumer contract failure diagnostic";

/// Optional field overrides for [`build_firewall_registered_member_params`] and [`build_firewall_registered_member`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct FirewallRegisteredMemberParamsOverrides {
    /// Optional replacement [`FirewallMemberDeclaration`].
    pub declaration: Option<FirewallMemberDeclaration>,
}

/// Builds valid [`FirewallRegisteredMemberParams`], taking handed `port` ahead of `overrides`.
#[must_use]
pub fn build_firewall_registered_member_params(
    port: FirewallPortHandle,
    overrides: FirewallRegisteredMemberParamsOverrides,
) -> FirewallRegisteredMemberParams {
    FirewallRegisteredMemberParams {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_firewall_member_declaration(
                FirewallMemberDeclarationConstructorParamsOverrides::default(),
            )
        }),
        port,
    }
}

/// Builds a validated [`FirewallRegisteredMember`], taking handed `port` ahead of `overrides`.
#[must_use]
pub fn build_firewall_registered_member(
    port: FirewallPortHandle,
    overrides: FirewallRegisteredMemberParamsOverrides,
) -> FirewallRegisteredMember {
    FirewallRegisteredMember::new(build_firewall_registered_member_params(port, overrides))
}

/// Fieldless overrides struct for [`build_firewall_call_deps_constructor_params`] and [`build_firewall_call_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirewallCallDepsConstructorParamsOverrides;

/// Builds valid [`FirewallCallDepsConstructorParams`], taking handed `members` ahead of `_overrides`.
#[must_use]
pub fn build_firewall_call_deps_constructor_params(
    members: FirewallRegisteredMemberMap,
    _overrides: FirewallCallDepsConstructorParamsOverrides,
) -> FirewallCallDepsConstructorParams {
    FirewallCallDepsConstructorParams { members }
}

/// Builds a real validated [`FirewallCallDeps`] via [`FirewallCallDeps::try_new`], taking handed `members` ahead of `overrides`.
#[must_use]
pub fn build_firewall_call_deps(
    members: FirewallRegisteredMemberMap,
    overrides: FirewallCallDepsConstructorParamsOverrides,
) -> FirewallCallDeps {
    FirewallCallDeps::try_new(build_firewall_call_deps_constructor_params(
        members, overrides,
    ))
    .expect("handed FirewallRegisteredMemberMap satisfies FirewallCallDeps::try_new invariants")
}

/// Fieldless overrides struct for [`build_firewall_producer_contract_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirewallProducerContractDepsOverrides;

/// Builds valid [`FirewallProducerContractDeps`], taking handed `call_deps` ahead of `_overrides`.
#[must_use]
pub fn build_firewall_producer_contract_deps(
    call_deps: FirewallCallDeps,
    _overrides: FirewallProducerContractDepsOverrides,
) -> FirewallProducerContractDeps {
    FirewallProducerContractDeps { call_deps }
}

/// Fieldless overrides struct for [`build_firewall_consumer_contract_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirewallConsumerContractDepsOverrides;

/// Builds valid [`FirewallConsumerContractDeps`], taking handed `call_deps` ahead of `_overrides`.
#[must_use]
pub fn build_firewall_consumer_contract_deps(
    call_deps: FirewallCallDeps,
    _overrides: FirewallConsumerContractDepsOverrides,
) -> FirewallConsumerContractDeps {
    FirewallConsumerContractDeps { call_deps }
}

/// Optional field overrides for [`build_firewall_call_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FirewallCallParamsOverrides {
    /// Optional replacement [`FirewallIdentifier`].
    pub identifier: Option<FirewallIdentifier>,
    /// Optional replacement [`FirewallStagePlanParams`].
    pub plan_params: Option<FirewallStagePlanParams>,
}

/// Builds valid [`FirewallCallParams`] defaulting to `Linux` and default `Compensable` `ApplyRule` stage plan parameters.
#[must_use]
pub fn build_firewall_call_params(overrides: FirewallCallParamsOverrides) -> FirewallCallParams {
    FirewallCallParams {
        identifier: overrides.identifier.unwrap_or(FirewallIdentifier::Linux),
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_firewall_stage_plan_params(
                FirewallStagePlanParamsConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_firewall_call_payload`].
#[derive(Default)]
pub struct FirewallCallPayloadOverrides {
    /// Optional replacement [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement [`FirewallInvocationEnvelope`].
    pub envelope: Option<FirewallInvocationEnvelope>,
}

impl Debug for FirewallCallPayloadOverrides {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FirewallCallPayloadOverrides")
            .field("idempotency_key", &self.idempotency_key)
            .field("envelope", &self.envelope)
            .finish()
    }
}

/// Builds a valid move-only [`FirewallCallPayload`] defaulting to `StageExecution` key and `Fresh` mutating input.
#[must_use]
pub fn build_firewall_call_payload(overrides: FirewallCallPayloadOverrides) -> FirewallCallPayload {
    FirewallCallPayload {
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
        }),
        envelope: overrides.envelope.unwrap_or_else(|| {
            FirewallInvocationEnvelope::Fresh(build_firewall_input(
                FirewallInputPartsOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_firewall_presence_nonce_sample`].
#[derive(Clone, Default, PartialEq, Eq, Hash)]
pub struct FirewallPresenceNonceSampleOverrides {
    /// Optional replacement [`FirewallActivePresenceForm`].
    pub active_form: Option<FirewallActivePresenceForm>,
    /// Optional replacement nonce byte buffer.
    pub nonce_bytes: Option<Vec<u8>>,
}

impl Debug for FirewallPresenceNonceSampleOverrides {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FirewallPresenceNonceSampleOverrides")
            .field("active_form", &self.active_form)
            .field("nonce_bytes_len", &self.nonce_bytes.as_ref().map(Vec::len))
            .finish()
    }
}

/// Builds a valid [`FirewallPresenceNonceSample`], aligning default byte width to `active_form` when `nonce_bytes` is omitted.
#[must_use]
pub fn build_firewall_presence_nonce_sample(
    overrides: FirewallPresenceNonceSampleOverrides,
) -> FirewallPresenceNonceSample {
    let active_form = overrides
        .active_form
        .unwrap_or(FirewallActivePresenceForm::SingleUsePresenceNonce32);
    let default_len = match active_form {
        FirewallActivePresenceForm::SingleUsePresenceNonce32 => FIREWALL_PRESENCE_NONCE_BYTES,
        FirewallActivePresenceForm::SingleUsePresenceNonce64 => FIREWALL_PRESENCE_NONCE_WIDE_BYTES,
    };
    FirewallPresenceNonceSample {
        active_form,
        nonce_bytes: overrides
            .nonce_bytes
            .unwrap_or_else(|| vec![DEFAULT_SAMPLE_NONCE_BYTE; default_len]),
    }
}

/// Optional field overrides for [`build_firewall_producer_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FirewallProducerRegressionCaseOverrides {
    /// Optional replacement [`FirewallStagePlanParams`].
    pub plan_params: Option<FirewallStagePlanParams>,
    /// Optional replacement [`FirewallRuleSpec`].
    pub rule_spec: Option<FirewallRuleSpec>,
    /// Optional replacement `presence_sample` (`Some(None)` clears it for read-only cases).
    pub presence_sample: Option<Option<FirewallPresenceNonceSample>>,
    /// Optional replacement [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
}

/// Builds a valid [`FirewallProducerRegressionCase`] aligning default presence sample to `rule_spec.rule_form().performs_irreversible_effect()`.
#[must_use]
pub fn build_firewall_producer_regression_case(
    overrides: FirewallProducerRegressionCaseOverrides,
) -> FirewallProducerRegressionCase {
    let plan_params = overrides.plan_params.unwrap_or_else(|| {
        build_firewall_stage_plan_params(
            FirewallStagePlanParamsConstructorParamsOverrides::default(),
        )
    });
    let rule_spec = overrides.rule_spec.unwrap_or_else(|| {
        build_firewall_rule_spec(FirewallRuleSpecConstructorParamsOverrides::default())
    });
    let presence_sample = overrides.presence_sample.unwrap_or_else(|| {
        if rule_spec.rule_form().performs_irreversible_effect() {
            Some(build_firewall_presence_nonce_sample(
                FirewallPresenceNonceSampleOverrides::default(),
            ))
        } else {
            None
        }
    });
    let idempotency_key = overrides.idempotency_key.unwrap_or_else(|| {
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
    });
    FirewallProducerRegressionCase {
        plan_params,
        rule_spec,
        presence_sample,
        idempotency_key,
    }
}

/// Optional field overrides for [`build_firewall_consumer_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FirewallConsumerRegressionCaseOverrides {
    /// Optional replacement [`FirewallConsumerContractCheck`].
    pub check: Option<FirewallConsumerContractCheck>,
    /// Optional replacement [`FirewallConsumerRegressionSubject`].
    pub subject: Option<FirewallConsumerRegressionSubject>,
}

/// Builds a valid [`FirewallConsumerRegressionCase`] defaulting to an accepted fresh case.
#[must_use]
pub fn build_firewall_consumer_regression_case(
    overrides: FirewallConsumerRegressionCaseOverrides,
) -> FirewallConsumerRegressionCase {
    let default_case =
        build_firewall_producer_regression_case(FirewallProducerRegressionCaseOverrides::default());
    FirewallConsumerRegressionCase {
        check: overrides
            .check
            .unwrap_or(FirewallConsumerContractCheck::AcceptedCombinationSucceeds),
        subject: overrides
            .subject
            .unwrap_or(FirewallConsumerRegressionSubject::AcceptedFresh {
                plan_params: default_case.plan_params,
                rule_spec: default_case.rule_spec,
                presence_sample: default_case.presence_sample,
                idempotency_key: default_case.idempotency_key,
            }),
    }
}

/// Optional field overrides for [`build_firewall_producer_contract_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FirewallProducerContractParamsOverrides {
    /// Optional replacement target [`FirewallIdentifier`].
    pub identifier: Option<FirewallIdentifier>,
    /// Optional replacement `samples_per_form`.
    pub samples_per_form: Option<usize>,
    /// Optional replacement `rng_seed`.
    pub rng_seed: Option<[u8; 32]>,
    /// Optional replacement `verify_settled_resume_by_key`.
    pub verify_settled_resume_by_key: Option<bool>,
}

/// Builds valid [`FirewallProducerContractParams`].
#[must_use]
pub fn build_firewall_producer_contract_params(
    overrides: FirewallProducerContractParamsOverrides,
) -> FirewallProducerContractParams {
    FirewallProducerContractParams {
        identifier: overrides.identifier.unwrap_or(FirewallIdentifier::Linux),
        samples_per_form: overrides
            .samples_per_form
            .unwrap_or(DEFAULT_SAMPLES_PER_FORM),
        rng_seed: overrides.rng_seed.unwrap_or(FIREWALL_CONTRACT_DEFAULT_SEED),
        verify_settled_resume_by_key: overrides.verify_settled_resume_by_key.unwrap_or(true),
    }
}

/// Optional field overrides for [`build_firewall_producer_contract_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FirewallProducerContractPayloadOverrides {
    /// Optional replacement `regression_cases`.
    pub regression_cases: Option<Vec<FirewallProducerRegressionCase>>,
}

/// Builds valid [`FirewallProducerContractPayload`] with an empty regression list by default.
#[must_use]
pub fn build_firewall_producer_contract_payload(
    overrides: FirewallProducerContractPayloadOverrides,
) -> FirewallProducerContractPayload {
    FirewallProducerContractPayload {
        regression_cases: overrides.regression_cases.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_firewall_producer_contract_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FirewallProducerContractSuccessReturnOverrides {
    pub identifier: Option<FirewallIdentifier>,
    pub replayed_regression_cases: Option<usize>,
    pub verified_accepted_combinations: Option<usize>,
    pub verified_fresh_invocations: Option<usize>,
    pub verified_resume_replays: Option<usize>,
}

/// Builds valid [`FirewallProducerContractSuccessReturn`].
#[must_use]
pub fn build_firewall_producer_contract_success_return(
    overrides: FirewallProducerContractSuccessReturnOverrides,
) -> FirewallProducerContractSuccessReturn {
    FirewallProducerContractSuccessReturn {
        identifier: overrides.identifier.unwrap_or(FirewallIdentifier::Linux),
        replayed_regression_cases: overrides.replayed_regression_cases.unwrap_or(0_usize),
        verified_accepted_combinations: overrides.verified_accepted_combinations.unwrap_or(1_usize),
        verified_fresh_invocations: overrides.verified_fresh_invocations.unwrap_or(1_usize),
        verified_resume_replays: overrides.verified_resume_replays.unwrap_or(1_usize),
    }
}

/// Optional field overrides for [`build_firewall_producer_contract_failure_detail`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FirewallProducerContractFailureDetailOverrides {
    pub check: Option<FirewallProducerContractCheck>,
    pub regression_case: Option<FirewallProducerRegressionCase>,
    pub diagnostic: Option<String>,
}

/// Builds valid [`FirewallProducerContractFailureDetail`].
#[must_use]
pub fn build_firewall_producer_contract_failure_detail(
    overrides: FirewallProducerContractFailureDetailOverrides,
) -> FirewallProducerContractFailureDetail {
    FirewallProducerContractFailureDetail {
        check: overrides
            .check
            .unwrap_or(FirewallProducerContractCheck::AcceptedFreshConformity),
        regression_case: overrides.regression_case.unwrap_or_else(|| {
            build_firewall_producer_regression_case(
                FirewallProducerRegressionCaseOverrides::default(),
            )
        }),
        diagnostic: overrides
            .diagnostic
            .unwrap_or_else(|| DEFAULT_PRODUCER_FAILURE_DIAGNOSTIC.to_owned()),
    }
}

/// Optional field overrides for [`build_firewall_consumer_contract_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FirewallConsumerContractParamsOverrides {
    /// Optional replacement target [`FirewallIdentifier`].
    pub identifier: Option<FirewallIdentifier>,
    /// Optional replacement `samples_per_form`.
    pub samples_per_form: Option<usize>,
    /// Optional replacement `rng_seed`.
    pub rng_seed: Option<[u8; 32]>,
}

/// Builds valid [`FirewallConsumerContractParams`].
#[must_use]
pub fn build_firewall_consumer_contract_params(
    overrides: FirewallConsumerContractParamsOverrides,
) -> FirewallConsumerContractParams {
    FirewallConsumerContractParams {
        identifier: overrides.identifier.unwrap_or(FirewallIdentifier::Linux),
        samples_per_form: overrides
            .samples_per_form
            .unwrap_or(DEFAULT_SAMPLES_PER_FORM),
        rng_seed: overrides.rng_seed.unwrap_or(FIREWALL_CONTRACT_DEFAULT_SEED),
    }
}

/// Optional field overrides for [`build_firewall_consumer_contract_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FirewallConsumerContractPayloadOverrides {
    /// Optional replacement `regression_cases`.
    pub regression_cases: Option<Vec<FirewallConsumerRegressionCase>>,
}

/// Builds valid [`FirewallConsumerContractPayload`] with an empty regression list by default.
#[must_use]
pub fn build_firewall_consumer_contract_payload(
    overrides: FirewallConsumerContractPayloadOverrides,
) -> FirewallConsumerContractPayload {
    FirewallConsumerContractPayload {
        regression_cases: overrides.regression_cases.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_firewall_consumer_contract_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FirewallConsumerContractSuccessReturnOverrides {
    pub identifier: Option<FirewallIdentifier>,
    pub replayed_regression_cases: Option<usize>,
    pub verified_accepted_cases: Option<usize>,
    pub verified_unaccepted_descriptor_refusals: Option<usize>,
    pub verified_boundary_probes: Option<usize>,
    pub verified_malformed_value_refusals: Option<usize>,
}

/// Builds valid [`FirewallConsumerContractSuccessReturn`].
#[must_use]
pub fn build_firewall_consumer_contract_success_return(
    overrides: FirewallConsumerContractSuccessReturnOverrides,
) -> FirewallConsumerContractSuccessReturn {
    FirewallConsumerContractSuccessReturn {
        identifier: overrides.identifier.unwrap_or(FirewallIdentifier::Linux),
        replayed_regression_cases: overrides.replayed_regression_cases.unwrap_or(0_usize),
        verified_accepted_cases: overrides.verified_accepted_cases.unwrap_or(1_usize),
        verified_unaccepted_descriptor_refusals: overrides
            .verified_unaccepted_descriptor_refusals
            .unwrap_or(1_usize),
        verified_boundary_probes: overrides.verified_boundary_probes.unwrap_or(1_usize),
        verified_malformed_value_refusals: overrides
            .verified_malformed_value_refusals
            .unwrap_or(1_usize),
    }
}

/// Optional field overrides for [`build_firewall_consumer_contract_failure_detail`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FirewallConsumerContractFailureDetailOverrides {
    pub check: Option<FirewallConsumerContractCheck>,
    pub boundary_probe: Option<Option<FirewallBoundaryProbeKind>>,
    pub regression_case: Option<FirewallConsumerRegressionCase>,
    pub diagnostic: Option<String>,
}

/// Builds valid [`FirewallConsumerContractFailureDetail`].
#[must_use]
pub fn build_firewall_consumer_contract_failure_detail(
    overrides: FirewallConsumerContractFailureDetailOverrides,
) -> FirewallConsumerContractFailureDetail {
    FirewallConsumerContractFailureDetail {
        check: overrides
            .check
            .unwrap_or(FirewallConsumerContractCheck::AcceptedCombinationSucceeds),
        boundary_probe: overrides.boundary_probe.unwrap_or(None),
        regression_case: overrides.regression_case.unwrap_or_else(|| {
            build_firewall_consumer_regression_case(
                FirewallConsumerRegressionCaseOverrides::default(),
            )
        }),
        diagnostic: overrides
            .diagnostic
            .unwrap_or_else(|| DEFAULT_CONSUMER_FAILURE_DIAGNOSTIC.to_owned()),
    }
}

/// Production-typed standalone function mock implementing [`super::InvokeFirewallFn`] with zero extra parameters or state.
pub fn mock_invoke_firewall<'a>(
    _deps: &'a FirewallCallDeps,
    _params: FirewallCallParams,
    _payload: FirewallCallPayload,
) -> FirewallCallFuture<'a> {
    Box::pin(ready(Ok(build_firewall_output(
        FirewallOutputConstructorParamsOverrides::default(),
    ))))
}

/// Production-typed standalone function mock implementing [`super::RunFirewallProducerContractFn`] with zero extra parameters or state.
pub fn mock_run_firewall_producer_contract<'a>(
    _deps: &'a FirewallProducerContractDeps,
    params: FirewallProducerContractParams,
    _payload: FirewallProducerContractPayload,
) -> FirewallProducerContractFuture<'a> {
    Box::pin(ready(Ok(build_firewall_producer_contract_success_return(
        FirewallProducerContractSuccessReturnOverrides {
            identifier: Some(params.identifier),
            ..Default::default()
        },
    ))))
}

/// Production-typed standalone function mock implementing [`super::RunFirewallConsumerContractFn`] with zero extra parameters or state.
pub fn mock_run_firewall_consumer_contract<'a>(
    _deps: &'a FirewallConsumerContractDeps,
    params: FirewallConsumerContractParams,
    _payload: FirewallConsumerContractPayload,
) -> FirewallConsumerContractFuture<'a> {
    Box::pin(ready(Ok(build_firewall_consumer_contract_success_return(
        FirewallConsumerContractSuccessReturnOverrides {
            identifier: Some(params.identifier),
            ..Default::default()
        },
    ))))
}
