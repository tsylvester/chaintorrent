//! Reusable `entropy-port` port-contract test runner [`run_entropy_port_contract`] and collaborator-presence `Debug` formatting for [`EntropyPortContractDeps`].

use std::future::ready;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use boundary_wrappers::secret_wrapper::SecretWrapper;

use crate::call::{
    EntropyCallDeps, EntropyCallParams, EntropyContractParams, EntropyContractPayload,
    EntropyMemberMap, MAX_ENTROPY_CONTRACT_INTERIOR_SAMPLE_COUNT, call_entropy,
    run_entropy_consumer_contract, run_entropy_producer_contract,
};
use crate::declaration::{
    EncodeEntropyRequestParams, EntropyDeclaration, EntropyIdentifier, EntropyInput,
    EntropyPlanParams, EntropyRequestFormDescriptor, EntropyRequestProduct, EntropyRequestView,
};
use crate::error::{EntropyDisposition, EntropyRefusalDetail};
use crate::port::{EntropyInvocationEnvelope, EntropyPortPayload, IEntropyPort};

use super::interface::{
    ENTROPY_PORT_CONTRACT_CHILD_LABEL, ENTROPY_PORT_CONTRACT_FINGERPRINT_KEY,
    EntropyPortContractDeps, EntropyPortContractErrorReturn, EntropyPortContractFuture,
    EntropyPortContractParams, EntropyPortContractPayload, EntropyPortContractSuccessReturn,
    EntropyPortDeterminismMode, EntropyPortFaultContractMode,
    MIN_NON_REPETITION_WINDOW_BYTE_LENGTH,
};
use super::interface_contract::{
    CountUpdateReturn, PortContractExecutionConfig, PreflightCheckReturn,
    ProbeRequestProductReturn, UnselectedDispatchCheckReturn,
};
use super::port_contract_checks::{verify_narrowed_handle_scope, verify_pre_effect_fault_member};
use super::port_contract_probes::{
    verify_child_key_custody_and_fingerprints, verify_non_repetition_windows, verify_replay_parity,
};

impl std::fmt::Debug for EntropyPortContractDeps {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EntropyPortContractDeps")
            .field("has_active_member", &true)
            .field(
                "has_narrowed_scope_member",
                &self.narrowed_scope_member.is_some(),
            )
            .field(
                "has_pre_effect_fault_member",
                &self.pre_effect_fault_member.is_some(),
            )
            .field(
                "has_deterministic_replay_peer",
                &self.deterministic_replay_peer.is_some(),
            )
            .finish()
    }
}

pub(super) const fn canonical_port_contract_execution_config() -> PortContractExecutionConfig {
    PortContractExecutionConfig {
        dispatch_call: call_entropy,
        inspect_custody: SecretWrapper::expose_for_custody,
        probe_encode_width_override: None,
        child_identity_label: ENTROPY_PORT_CONTRACT_CHILD_LABEL,
        draw_digest_key: ENTROPY_PORT_CONTRACT_FINGERPRINT_KEY,
        fingerprint_digest_key: ENTROPY_PORT_CONTRACT_FINGERPRINT_KEY,
        window_min_byte_length: MIN_NON_REPETITION_WINDOW_BYTE_LENGTH,
        initial_counter_offset: 0,
    }
}

pub(super) fn add_checked_count(base: usize, delta: usize) -> CountUpdateReturn {
    base.checked_add(delta)
        .ok_or(EntropyPortContractErrorReturn::SampleCounterOverflow)
}

pub(super) fn build_single_member_call_deps(
    identifier: EntropyIdentifier,
    member: &Arc<dyn IEntropyPort>,
) -> EntropyCallDeps {
    let mut members = EntropyMemberMap::new();
    members.insert(identifier, Arc::clone(member));
    EntropyCallDeps { members }
}

pub(super) fn encode_probe_request(
    draw_byte_length: usize,
    width_override: Option<usize>,
) -> ProbeRequestProductReturn {
    let effective_width = width_override.unwrap_or(draw_byte_length);
    EntropyRequestProduct::encode(EncodeEntropyRequestParams {
        form_descriptor: EntropyRequestFormDescriptor::FreshDraw {
            draw_byte_length: effective_width,
        },
        view: EntropyRequestView {
            draw_byte_length: effective_width,
        },
    })
    .map_err(EntropyPortContractErrorReturn::ProbeFixtureEncoding)
}

fn validate_preflight(
    deps: &EntropyPortContractDeps,
    params: EntropyPortContractParams,
) -> PreflightCheckReturn {
    if params.interior_sample_count > MAX_ENTROPY_CONTRACT_INTERIOR_SAMPLE_COUNT {
        return Err(
            EntropyPortContractErrorReturn::InteriorSampleCountExceedsMaximum {
                requested_count: params.interior_sample_count,
                max_count: MAX_ENTROPY_CONTRACT_INTERIOR_SAMPLE_COUNT,
            },
        );
    }

    match (params.narrowed_handle_scope, &deps.narrowed_scope_member) {
        (Some(narrowed_scope), maybe_narrowed_member) => {
            params
                .declaration
                .try_with_handle_scope(narrowed_scope)
                .map_err(EntropyPortContractErrorReturn::InvalidNarrowedHandleScope)?;
            if narrowed_scope.allowed_draw_bounds() == params.declaration.draw_bounds() {
                return Err(
                    EntropyPortContractErrorReturn::NarrowedScopeDoesNotRestrictDeclaration {
                        declaration_bounds: params.declaration.draw_bounds(),
                    },
                );
            }
            if maybe_narrowed_member.is_none() {
                return Err(EntropyPortContractErrorReturn::MissingNarrowedScopeMember);
            }
        }
        (None, Some(_)) => {
            return Err(EntropyPortContractErrorReturn::UnexpectedNarrowedScopeMember);
        }
        (None, None) => {}
    }

    match (params.determinism_mode, &deps.deterministic_replay_peer) {
        (EntropyPortDeterminismMode::VerifySeededReplayParity, None) => {
            return Err(EntropyPortContractErrorReturn::MissingReplayPeerMember);
        }
        (EntropyPortDeterminismMode::VerifySeededReplayParity, Some(peer)) => {
            if Arc::ptr_eq(&deps.active_member, peer) {
                return Err(EntropyPortContractErrorReturn::AliasedReplayPeerHandle);
            }
        }
        (EntropyPortDeterminismMode::LiveNonRepeatingEntropy, Some(_)) => {
            return Err(EntropyPortContractErrorReturn::UnexpectedReplayPeerForLiveMode);
        }
        (EntropyPortDeterminismMode::LiveNonRepeatingEntropy, None) => {}
    }

    match (params.fault_mode, &deps.pre_effect_fault_member) {
        (EntropyPortFaultContractMode::VerifyPreEffectMemberFault, None) => {
            return Err(EntropyPortContractErrorReturn::MissingPreEffectFaultMember);
        }
        (EntropyPortFaultContractMode::OmitLiveFaultInjection, Some(_)) => {
            return Err(EntropyPortContractErrorReturn::UnexpectedFaultMemberWhenOmitted);
        }
        (EntropyPortFaultContractMode::VerifyPreEffectMemberFault, Some(_))
        | (EntropyPortFaultContractMode::OmitLiveFaultInjection, None) => {}
    }

    Ok(())
}

async fn verify_unselected_dispatch(
    declaration: EntropyDeclaration,
    idempotency_key: StageIdempotencyKey,
    config: PortContractExecutionConfig,
) -> UnselectedDispatchCheckReturn {
    let identifier = declaration.identifier();
    let min_width = declaration.draw_bounds().min_draw_byte_length();
    let request = encode_probe_request(min_width, config.probe_encode_width_override)?;
    let empty_deps = EntropyCallDeps {
        members: EntropyMemberMap::new(),
    };
    let dispatch_fn = config.dispatch_call;
    let outcome = dispatch_fn(
        &empty_deps,
        EntropyCallParams {
            identifier,
            plan_params: EntropyPlanParams {
                draw_byte_length: min_width,
            },
        },
        EntropyPortPayload {
            idempotency_key,
            envelope: EntropyInvocationEnvelope::Fresh(EntropyInput { request }),
        },
    )
    .await;

    match outcome {
        Ok(output) => {
            let output_forms = output.output_forms();
            drop(output);
            Err(EntropyPortContractErrorReturn::UnselectedDispatchAccepted {
                identifier,
                output_forms,
            })
        }
        Err(error) => {
            if error.disposition() != EntropyDisposition::PreEffectFailure
                || error.refusal_detail()
                    != Some(&EntropyRefusalDetail::UnselectedIdentifier { identifier })
            {
                return Err(
                    EntropyPortContractErrorReturn::UnexpectedUnselectedDispatchError {
                        identifier,
                        error,
                    },
                );
            }
            Ok(())
        }
    }
}

pub(super) fn execute_entropy_port_contract<'a>(
    deps: &'a EntropyPortContractDeps,
    params: EntropyPortContractParams,
    payload: EntropyPortContractPayload,
    config: PortContractExecutionConfig,
) -> EntropyPortContractFuture<'a> {
    if let Err(preflight_error) = validate_preflight(deps, params) {
        return Box::pin(ready(Err(preflight_error)));
    }

    Box::pin(async move {
        verify_unselected_dispatch(params.declaration, payload.idempotency_key, config).await?;

        let active_call_deps =
            build_single_member_call_deps(params.declaration.identifier(), &deps.active_member);

        let verified_replay_parity_draws =
            match (params.determinism_mode, &deps.deterministic_replay_peer) {
                (EntropyPortDeterminismMode::VerifySeededReplayParity, Some(peer)) => {
                    verify_replay_parity(
                        &active_call_deps,
                        peer,
                        params.declaration,
                        payload.idempotency_key,
                        config,
                    )
                    .await?
                }
                (EntropyPortDeterminismMode::VerifySeededReplayParity, None) => {
                    return Err(EntropyPortContractErrorReturn::MissingReplayPeerMember);
                }
                (EntropyPortDeterminismMode::LiveNonRepeatingEntropy, Some(_)) => {
                    return Err(EntropyPortContractErrorReturn::UnexpectedReplayPeerForLiveMode);
                }
                (EntropyPortDeterminismMode::LiveNonRepeatingEntropy, None) => 0,
            };

        let shared_contract_params = EntropyContractParams {
            declaration: params.declaration,
            seed: params.seed,
            interior_sample_count: params.interior_sample_count,
        };
        let shared_contract_payload = EntropyContractPayload {
            idempotency_key: payload.idempotency_key,
        };

        let producer_summary = run_entropy_producer_contract(
            &active_call_deps,
            shared_contract_params,
            shared_contract_payload,
        )
        .await
        .map_err(EntropyPortContractErrorReturn::ProducerContract)?;

        let consumer_summary = run_entropy_consumer_contract(
            &active_call_deps,
            shared_contract_params,
            shared_contract_payload,
        )
        .await
        .map_err(EntropyPortContractErrorReturn::ConsumerContract)?;

        verify_child_key_custody_and_fingerprints(
            &active_call_deps,
            params.declaration,
            payload.idempotency_key,
            config,
        )
        .await?;

        let verified_non_repetition_window_draws = verify_non_repetition_windows(
            &active_call_deps,
            params.declaration,
            payload.idempotency_key,
            config,
        )
        .await?;

        let verified_narrowed_scope_checks =
            match (params.narrowed_handle_scope, &deps.narrowed_scope_member) {
                (Some(narrowed_scope), Some(narrowed_member)) => {
                    verify_narrowed_handle_scope(
                        narrowed_member,
                        params.declaration,
                        narrowed_scope,
                        payload.idempotency_key,
                        config,
                    )
                    .await?
                }
                (Some(_), None) => {
                    return Err(EntropyPortContractErrorReturn::MissingNarrowedScopeMember);
                }
                (None, Some(_)) => {
                    return Err(EntropyPortContractErrorReturn::UnexpectedNarrowedScopeMember);
                }
                (None, None) => 0,
            };

        let verified_pre_effect_fault_checks =
            match (params.fault_mode, &deps.pre_effect_fault_member) {
                (EntropyPortFaultContractMode::VerifyPreEffectMemberFault, Some(fault_member)) => {
                    verify_pre_effect_fault_member(
                        fault_member,
                        params.declaration,
                        payload.idempotency_key,
                        config,
                    )
                    .await?
                }
                (EntropyPortFaultContractMode::VerifyPreEffectMemberFault, None) => {
                    return Err(EntropyPortContractErrorReturn::MissingPreEffectFaultMember);
                }
                (EntropyPortFaultContractMode::OmitLiveFaultInjection, Some(_)) => {
                    return Err(EntropyPortContractErrorReturn::UnexpectedFaultMemberWhenOmitted);
                }
                (EntropyPortFaultContractMode::OmitLiveFaultInjection, None) => 0,
            };

        Ok(EntropyPortContractSuccessReturn {
            verified_producer_sample_count: producer_summary.verified_sample_count,
            verified_consumer_accepted_count: consumer_summary.verified_accepted_sample_count,
            verified_consumer_boundary_refusal_count: consumer_summary
                .verified_boundary_refusal_count,
            verified_consumer_malformed_refusal_count: consumer_summary
                .verified_malformed_refusal_count,
            verified_non_repetition_window_draws,
            verified_narrowed_scope_checks,
            verified_pre_effect_fault_checks,
            verified_replay_parity_draws,
        })
    })
}

/// Executes the reusable `entropy-port` port-contract test runner across pre-flight collaborator validation, unselected-identifier refusal, optional lockstep seeded replay parity, producer and consumer contract runners, child-key `MemoryOnly` secret-custody and `KMAC256` fingerprinting checks, `128+`-bit consecutive non-repetition windows, optional narrowed [`crate::declaration::EntropyHandleScope`] least-authority checks, and optional outer-edge `PreEffectFailure` opaque member-source checks.
///
/// # Examples
///
/// ```
/// // Covers: CR-05, BRANCH-PORT-CONTRACT-ALL-CHECKS-VERIFIED
/// // Contract: run_entropy_port_contract verifies lockstep seeded replay parity, producer/consumer conformance, MemoryOnly custody refusal, KMAC256 draw fingerprinting, consecutive non-repetition windows, narrowed handle-scope least authority, and outer-edge PreEffectFailure opaque member-source preservation over EntropyPortSubstitute collaborators.
/// // Arrange: identically seeded active and replay-peer EntropyPortSubstitute handles over [1, 4096], a [32, 64] narrowed-scope substitute handle, an AlwaysUnavailable pre-effect fault substitute handle, and aligned EntropyPortContractParams and EntropyPortContractPayload.
/// // Act: poll run_entropy_port_contract to completion.
/// // Assert: resolves to Ok(EntropyPortContractSuccessReturn) with exact tallies (10, 10, 3, 13, 2, 4, 2, 2).
/// use std::sync::Arc;
/// use std::task::{Context, Poll, Waker};
/// use entropy_port::declaration::{
///     EntropyDeclarationConstructorParamsOverrides,
///     EntropyDrawBoundsConstructorParamsOverrides,
///     EntropyHandleScopeConstructorParamsOverrides, build_entropy_declaration,
///     build_entropy_draw_bounds, build_entropy_handle_scope,
/// };
/// use entropy_port::port::IEntropyPort;
/// use entropy_port::port_substitute::{
///     EntropyPortContractDepsOverrides, EntropyPortContractParamsOverrides,
///     EntropyPortContractPayloadOverrides, EntropyPortContractSuccessReturnOverrides,
///     EntropyPortDeterminismMode, EntropyPortFaultContractMode,
///     EntropyPortSubstituteConstructorParamsOverrides, EntropySubstituteInitialState,
///     build_entropy_port_contract_deps, build_entropy_port_contract_params,
///     build_entropy_port_contract_payload, build_entropy_port_contract_success_return,
///     build_entropy_port_substitute, run_entropy_port_contract,
/// };
///
/// // Arrange
/// let declaration = build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides::default());
/// let narrowed_bounds = build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
///     min_draw_byte_length: Some(32),
///     max_draw_byte_length: Some(64),
/// });
/// let narrowed_scope = build_entropy_handle_scope(EntropyHandleScopeConstructorParamsOverrides {
///     member_draw_bounds: Some(declaration.draw_bounds()),
///     holder_draw_bounds: Some(narrowed_bounds),
/// });
/// let active: Arc<dyn IEntropyPort> = Arc::new(build_entropy_port_substitute(
///     EntropyPortSubstituteConstructorParamsOverrides {
///         initial_state: Some(EntropySubstituteInitialState::SeededHealthy { seed: 42 }),
///         ..Default::default()
///     },
/// ));
/// let peer: Arc<dyn IEntropyPort> = Arc::new(build_entropy_port_substitute(
///     EntropyPortSubstituteConstructorParamsOverrides {
///         initial_state: Some(EntropySubstituteInitialState::SeededHealthy { seed: 42 }),
///         ..Default::default()
///     },
/// ));
/// let narrowed: Arc<dyn IEntropyPort> = Arc::new(build_entropy_port_substitute(
///     EntropyPortSubstituteConstructorParamsOverrides {
///         declaration: Some(declaration),
///         handle_scope: Some(narrowed_scope),
///         ..Default::default()
///     },
/// ));
/// let faulted: Arc<dyn IEntropyPort> = Arc::new(build_entropy_port_substitute(
///     EntropyPortSubstituteConstructorParamsOverrides {
///         initial_state: Some(EntropySubstituteInitialState::AlwaysUnavailable),
///         ..Default::default()
///     },
/// ));
/// let deps = build_entropy_port_contract_deps(
///     active,
///     EntropyPortContractDepsOverrides {
///         narrowed_scope_member: Some(narrowed),
///         pre_effect_fault_member: Some(faulted),
///         deterministic_replay_peer: Some(peer),
///     },
/// );
/// let params = build_entropy_port_contract_params(EntropyPortContractParamsOverrides {
///     declaration: Some(declaration),
///     narrowed_handle_scope: Some(narrowed_scope),
///     determinism_mode: Some(EntropyPortDeterminismMode::VerifySeededReplayParity),
///     fault_mode: Some(EntropyPortFaultContractMode::VerifyPreEffectMemberFault),
///     ..Default::default()
/// });
/// let payload = build_entropy_port_contract_payload(EntropyPortContractPayloadOverrides::default());
///
/// // Act
/// let mut cx = Context::from_waker(Waker::noop());
/// let poll_result = run_entropy_port_contract(&deps, params, payload)
///     .as_mut()
///     .poll(&mut cx);
///
/// // Assert
/// assert_eq!(
///     poll_result,
///     Poll::Ready(Ok(build_entropy_port_contract_success_return(
///         EntropyPortContractSuccessReturnOverrides {
///             verified_narrowed_scope_checks: Some(4),
///             verified_pre_effect_fault_checks: Some(2),
///             verified_replay_parity_draws: Some(2),
///             ..Default::default()
///         }
///     )))
/// );
/// ```
#[must_use]
pub fn run_entropy_port_contract<'a>(
    deps: &'a EntropyPortContractDeps,
    params: EntropyPortContractParams,
    payload: EntropyPortContractPayload,
) -> EntropyPortContractFuture<'a> {
    execute_entropy_port_contract(
        deps,
        params,
        payload,
        canonical_port_contract_execution_config(),
    )
}
