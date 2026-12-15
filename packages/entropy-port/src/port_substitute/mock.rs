//! Reusable `test-support` builders for [`EntropyPortSubstitute`], secret-free call-history observation records, and [`super::run_entropy_port_contract`] collaborator/parameter/payload/outcome slots plus [`mock_run_entropy_port_contract`].

#![allow(clippy::expect_used)]

use std::future::ready;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};

use crate::declaration::{
    EntropyDeclaration, EntropyDeclarationConstructorParamsOverrides,
    EntropyDrawFormDescriptorOverrides, EntropyHandleScope,
    EntropyHandleScopeConstructorParamsOverrides, EntropyPlanParams, EntropyPlanParamsOverrides,
    EntropyRequestFormDescriptor, EntropyRequestFormDescriptorOverrides, build_entropy_declaration,
    build_entropy_draw_form_descriptor, build_entropy_handle_scope, build_entropy_plan_params,
    build_entropy_request_form_descriptor,
};
use crate::port::IEntropyPort;

use super::interface::{
    DEFAULT_ENTROPY_SUBSTITUTE_SEED, EntropyPortContractDeps, EntropyPortContractFuture,
    EntropyPortContractParams, EntropyPortContractPayload, EntropyPortContractSuccessReturn,
    EntropyPortDeterminismMode, EntropyPortFaultContractMode, EntropyPortSubstitute,
    EntropyPortSubstituteConstructorParams, EntropySubstituteActiveMode,
    EntropySubstituteCallRecord, EntropySubstituteInitialState, EntropySubstituteRecordedOutcome,
    EntropySubstituteSnapshot,
};

const DEFAULT_PORT_CONTRACT_INTERIOR_SAMPLE_COUNT: usize = 8;
const DEFAULT_VERIFIED_PRODUCER_SAMPLE_COUNT: usize = 10;
const DEFAULT_VERIFIED_CONSUMER_ACCEPTED_COUNT: usize = 10;
const DEFAULT_VERIFIED_CONSUMER_BOUNDARY_REFUSAL_COUNT: usize = 3;
const DEFAULT_VERIFIED_CONSUMER_MALFORMED_REFUSAL_COUNT: usize = 13;
const DEFAULT_VERIFIED_NON_REPETITION_WINDOW_DRAWS: usize = 2;

/// Optional field overrides for [`build_entropy_port_substitute_constructor_params`] and [`build_entropy_port_substitute`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EntropyPortSubstituteConstructorParamsOverrides {
    /// Optional replacement member [`EntropyDeclaration`].
    pub declaration: Option<EntropyDeclaration>,
    /// Optional replacement holder [`EntropyHandleScope`].
    pub handle_scope: Option<EntropyHandleScope>,
    /// Optional replacement explicit [`EntropySubstituteInitialState`].
    pub initial_state: Option<EntropySubstituteInitialState>,
}

/// Builds a valid [`EntropyPortSubstituteConstructorParams`], defaulting `handle_scope` from the resolved `declaration.draw_bounds()` whenever `overrides.handle_scope` is `None` and `initial_state` to `SeededHealthy { seed: DEFAULT_ENTROPY_SUBSTITUTE_SEED }`.
#[must_use]
pub fn build_entropy_port_substitute_constructor_params(
    overrides: EntropyPortSubstituteConstructorParamsOverrides,
) -> EntropyPortSubstituteConstructorParams {
    let declaration = overrides.declaration.unwrap_or_else(|| {
        build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides::default())
    });
    let declaration_bounds = declaration.draw_bounds();
    let handle_scope = overrides.handle_scope.unwrap_or_else(|| {
        build_entropy_handle_scope(EntropyHandleScopeConstructorParamsOverrides {
            member_draw_bounds: Some(declaration_bounds),
            holder_draw_bounds: Some(declaration_bounds),
        })
    });
    let initial_state =
        overrides
            .initial_state
            .unwrap_or(EntropySubstituteInitialState::SeededHealthy {
                seed: DEFAULT_ENTROPY_SUBSTITUTE_SEED,
            });
    EntropyPortSubstituteConstructorParams {
        declaration,
        handle_scope,
        initial_state,
    }
}

/// Builds a real validated [`EntropyPortSubstitute`] instance via [`EntropyPortSubstitute::try_new`].
#[must_use]
pub fn build_entropy_port_substitute(
    overrides: EntropyPortSubstituteConstructorParamsOverrides,
) -> EntropyPortSubstitute {
    EntropyPortSubstitute::try_new(build_entropy_port_substitute_constructor_params(overrides))
        .expect("built EntropyPortSubstituteConstructorParams satisfy handle-scope bounds")
}

/// Optional field overrides for [`build_entropy_substitute_call_record`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EntropySubstituteCallRecordOverrides {
    /// Optional replacement zero-based invocation index.
    pub call_index: Option<u64>,
    /// Optional replacement per-run [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement stage [`EntropyPlanParams`].
    pub plan_params: Option<EntropyPlanParams>,
    /// Optional replacement projected [`EntropyRequestFormDescriptor`].
    pub request_form: Option<EntropyRequestFormDescriptor>,
    /// Optional replacement secret-free [`EntropySubstituteRecordedOutcome`].
    pub outcome: Option<EntropySubstituteRecordedOutcome>,
}

/// Builds a valid secret-free [`EntropySubstituteCallRecord`] defaulting to call index `0` and an emitted `32`-byte draw outcome.
#[must_use]
pub fn build_entropy_substitute_call_record(
    overrides: EntropySubstituteCallRecordOverrides,
) -> EntropySubstituteCallRecord {
    let plan_params = overrides
        .plan_params
        .unwrap_or_else(|| build_entropy_plan_params(EntropyPlanParamsOverrides::default()));
    let request_form = overrides.request_form.unwrap_or_else(|| {
        build_entropy_request_form_descriptor(EntropyRequestFormDescriptorOverrides {
            draw_byte_length: Some(plan_params.draw_byte_length),
        })
    });
    let outcome =
        overrides
            .outcome
            .unwrap_or_else(|| EntropySubstituteRecordedOutcome::EmittedDraw {
                draw_sequence: 0,
                output_form: build_entropy_draw_form_descriptor(
                    EntropyDrawFormDescriptorOverrides {
                        draw_byte_length: Some(plan_params.draw_byte_length),
                    },
                ),
            });
    EntropySubstituteCallRecord {
        call_index: overrides.call_index.unwrap_or(0),
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
        }),
        plan_params,
        request_form,
        outcome,
    }
}

/// Optional field overrides for [`build_entropy_substitute_snapshot`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EntropySubstituteSnapshotOverrides {
    /// Optional replacement holder-scoped [`EntropyDeclaration`].
    pub effective_declaration: Option<EntropyDeclaration>,
    /// Optional replacement holder [`EntropyHandleScope`].
    pub handle_scope: Option<EntropyHandleScope>,
    /// Optional replacement `64`-bit stream seed.
    pub seed: Option<u64>,
    /// Optional replacement total recorded invocation count.
    pub total_call_count: Option<u64>,
    /// Optional replacement emitted deterministic draw count.
    pub emitted_draw_count: Option<u64>,
    /// Optional replacement next zero-based draw sequence counter.
    pub next_draw_sequence: Option<u64>,
    /// Optional replacement [`EntropySubstituteActiveMode`].
    pub active_mode: Option<EntropySubstituteActiveMode>,
    /// Optional replacement ordered call-history vector.
    pub recorded_calls: Option<Vec<EntropySubstituteCallRecord>>,
}

/// Builds a valid secret-free [`EntropySubstituteSnapshot`] defaulting to a freshly initialized healthy seeded substitute state.
#[must_use]
pub fn build_entropy_substitute_snapshot(
    overrides: EntropySubstituteSnapshotOverrides,
) -> EntropySubstituteSnapshot {
    let effective_declaration = overrides.effective_declaration.unwrap_or_else(|| {
        build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides::default())
    });
    let effective_bounds = effective_declaration.draw_bounds();
    let handle_scope = overrides.handle_scope.unwrap_or_else(|| {
        build_entropy_handle_scope(EntropyHandleScopeConstructorParamsOverrides {
            member_draw_bounds: Some(effective_bounds),
            holder_draw_bounds: Some(effective_bounds),
        })
    });
    EntropySubstituteSnapshot {
        effective_declaration,
        handle_scope,
        seed: overrides.seed.unwrap_or(DEFAULT_ENTROPY_SUBSTITUTE_SEED),
        total_call_count: overrides.total_call_count.unwrap_or(0),
        emitted_draw_count: overrides.emitted_draw_count.unwrap_or(0),
        next_draw_sequence: overrides.next_draw_sequence.unwrap_or(0),
        active_mode: overrides
            .active_mode
            .unwrap_or(EntropySubstituteActiveMode::Healthy),
        recorded_calls: overrides.recorded_calls.unwrap_or_default(),
    }
}

/// Optional collaborator overrides for [`build_entropy_port_contract_deps`] (handed `active_member` taken as leading parameter).
#[derive(Clone, Default)]
pub struct EntropyPortContractDepsOverrides {
    /// Optional holder-scoped [`IEntropyPort`] handle defaulting to `None`.
    pub narrowed_scope_member: Option<Arc<dyn IEntropyPort>>,
    /// Optional outer-edge faulted [`IEntropyPort`] handle defaulting to `None`.
    pub pre_effect_fault_member: Option<Arc<dyn IEntropyPort>>,
    /// Optional independent identically seeded [`IEntropyPort`] replay peer defaulting to `None`.
    pub deterministic_replay_peer: Option<Arc<dyn IEntropyPort>>,
}

/// Builds an [`EntropyPortContractDeps`] collaborator slot over handed `active_member` and optional auxiliary handles.
#[must_use]
pub fn build_entropy_port_contract_deps(
    active_member: Arc<dyn IEntropyPort>,
    overrides: EntropyPortContractDepsOverrides,
) -> EntropyPortContractDeps {
    EntropyPortContractDeps {
        active_member,
        narrowed_scope_member: overrides.narrowed_scope_member,
        pre_effect_fault_member: overrides.pre_effect_fault_member,
        deterministic_replay_peer: overrides.deterministic_replay_peer,
    }
}

/// Optional field overrides for [`build_entropy_port_contract_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EntropyPortContractParamsOverrides {
    /// Optional replacement member [`EntropyDeclaration`].
    pub declaration: Option<EntropyDeclaration>,
    /// Optional replacement deterministic sample `seed`.
    pub seed: Option<u64>,
    /// Optional replacement bounded `interior_sample_count`.
    pub interior_sample_count: Option<usize>,
    /// Optional narrowed [`EntropyHandleScope`] defaulting to `None` to align with [`EntropyPortContractDepsOverrides::default`].
    pub narrowed_handle_scope: Option<EntropyHandleScope>,
    /// Optional replacement [`EntropyPortDeterminismMode`] defaulting to [`EntropyPortDeterminismMode::LiveNonRepeatingEntropy`].
    pub determinism_mode: Option<EntropyPortDeterminismMode>,
    /// Optional replacement [`EntropyPortFaultContractMode`] defaulting to [`EntropyPortFaultContractMode::OmitLiveFaultInjection`].
    pub fault_mode: Option<EntropyPortFaultContractMode>,
}

/// Builds a valid [`EntropyPortContractParams`] aligned with [`EntropyPortContractDepsOverrides::default`] (`LiveNonRepeatingEntropy`, `OmitLiveFaultInjection`, `narrowed_handle_scope: None`).
#[must_use]
pub fn build_entropy_port_contract_params(
    overrides: EntropyPortContractParamsOverrides,
) -> EntropyPortContractParams {
    EntropyPortContractParams {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides::default())
        }),
        seed: overrides.seed.unwrap_or(DEFAULT_ENTROPY_SUBSTITUTE_SEED),
        interior_sample_count: overrides
            .interior_sample_count
            .unwrap_or(DEFAULT_PORT_CONTRACT_INTERIOR_SAMPLE_COUNT),
        narrowed_handle_scope: overrides.narrowed_handle_scope,
        determinism_mode: overrides
            .determinism_mode
            .unwrap_or(EntropyPortDeterminismMode::LiveNonRepeatingEntropy),
        fault_mode: overrides
            .fault_mode
            .unwrap_or(EntropyPortFaultContractMode::OmitLiveFaultInjection),
    }
}

/// Optional field overrides for [`build_entropy_port_contract_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EntropyPortContractPayloadOverrides {
    /// Optional replacement per-run [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
}

/// Builds a valid [`EntropyPortContractPayload`] delegating default idempotency-key creation to [`build_stage_idempotency_key`].
#[must_use]
pub fn build_entropy_port_contract_payload(
    overrides: EntropyPortContractPayloadOverrides,
) -> EntropyPortContractPayload {
    EntropyPortContractPayload {
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_entropy_port_contract_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EntropyPortContractSuccessReturnOverrides {
    /// Optional replacement verified producer sample count.
    pub verified_producer_sample_count: Option<usize>,
    /// Optional replacement verified consumer accepted sample count.
    pub verified_consumer_accepted_count: Option<usize>,
    /// Optional replacement verified consumer boundary refusal count.
    pub verified_consumer_boundary_refusal_count: Option<usize>,
    /// Optional replacement verified consumer malformed refusal count.
    pub verified_consumer_malformed_refusal_count: Option<usize>,
    /// Optional replacement verified non-repetition window draw count.
    pub verified_non_repetition_window_draws: Option<usize>,
    /// Optional replacement verified narrowed-scope check count.
    pub verified_narrowed_scope_checks: Option<usize>,
    /// Optional replacement verified pre-effect fault check count.
    pub verified_pre_effect_fault_checks: Option<usize>,
    /// Optional replacement verified replay-parity draw count.
    pub verified_replay_parity_draws: Option<usize>,
}

/// Builds a valid [`EntropyPortContractSuccessReturn`] matching [`build_entropy_port_contract_params`] default counts `(10, 10, 3, 13, 2, 0, 0, 0)`.
#[must_use]
pub fn build_entropy_port_contract_success_return(
    overrides: EntropyPortContractSuccessReturnOverrides,
) -> EntropyPortContractSuccessReturn {
    EntropyPortContractSuccessReturn {
        verified_producer_sample_count: overrides
            .verified_producer_sample_count
            .unwrap_or(DEFAULT_VERIFIED_PRODUCER_SAMPLE_COUNT),
        verified_consumer_accepted_count: overrides
            .verified_consumer_accepted_count
            .unwrap_or(DEFAULT_VERIFIED_CONSUMER_ACCEPTED_COUNT),
        verified_consumer_boundary_refusal_count: overrides
            .verified_consumer_boundary_refusal_count
            .unwrap_or(DEFAULT_VERIFIED_CONSUMER_BOUNDARY_REFUSAL_COUNT),
        verified_consumer_malformed_refusal_count: overrides
            .verified_consumer_malformed_refusal_count
            .unwrap_or(DEFAULT_VERIFIED_CONSUMER_MALFORMED_REFUSAL_COUNT),
        verified_non_repetition_window_draws: overrides
            .verified_non_repetition_window_draws
            .unwrap_or(DEFAULT_VERIFIED_NON_REPETITION_WINDOW_DRAWS),
        verified_narrowed_scope_checks: overrides.verified_narrowed_scope_checks.unwrap_or(0),
        verified_pre_effect_fault_checks: overrides.verified_pre_effect_fault_checks.unwrap_or(0),
        verified_replay_parity_draws: overrides.verified_replay_parity_draws.unwrap_or(0),
    }
}

/// Standalone function mock matching [`super::EntropyPortContractFn`] and resolving to built default [`EntropyPortContractSuccessReturn`].
#[must_use]
pub fn mock_run_entropy_port_contract<'a>(
    _deps: &'a EntropyPortContractDeps,
    _params: EntropyPortContractParams,
    _payload: EntropyPortContractPayload,
) -> EntropyPortContractFuture<'a> {
    Box::pin(ready(Ok(build_entropy_port_contract_success_return(
        EntropyPortContractSuccessReturnOverrides::default(),
    ))))
}
