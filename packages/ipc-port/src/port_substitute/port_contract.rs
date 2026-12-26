//! Reusable `test-support` port-contract runner ([`run_ipc_port_contract`]) over [`crate::call`] and [`super::IpcPortContractDeps`].

use std::error::Error;

use crate::call::{
    IpcCallDeps, IpcContractFixturePayload, IpcContractRunnerParams, call_ipc,
    run_ipc_consumer_contract, run_ipc_producer_contract,
};
use crate::declaration::{
    IPC_FRAME_ENVELOPE_BASE_HEADER_BYTES, IPC_FRAME_ENVELOPE_MAX_HEADER_BYTES, IpcDeclarationError,
    IpcFrameBoundFormDescriptor, IpcFrameDirection, IpcFrameEnvelopeConstructorParams,
    IpcFrameEnvelopeFormDescriptor, IpcFrameEnvelopeProduct, IpcFrameEnvelopeView,
    IpcMemberDeclaration, IpcPlanParameters, IpcPlanParametersConstructorParams,
    IpcPrincipalAuthMechanism, MAX_PRE_PARSE_FRAME_BYTES, MIN_PRE_PARSE_FRAME_BYTES,
};
use crate::error::{IpcDisposition, IpcRefusalDetail};

use super::interface::{
    IpcPortContractDeps, IpcPortContractFuture, IpcPortContractReport, IpcPortContractViolation,
    IpcSubstituteServiceState,
};
use super::interface_contract::{PortContractCountResult, ScenarioTemplate};
use super::port_contract_presence::{
    RefusalExpectation, check_pre_effect_recovery, checked_inc, verify_presence_state_transitions,
    verify_refusal,
};
use super::port_contract_scenarios::{
    PORT_CONTRACT_DEADLINE_MILLIS, build_scenario_call, find_baseline_template,
    find_peer_creds_template,
};

async fn verify_outer_edge_and_fault_scenarios(
    deps: &IpcPortContractDeps,
    declaration: &IpcMemberDeclaration,
    fixture: &IpcContractFixturePayload,
) -> PortContractCountResult {
    let member_id = declaration.member_id();
    let mut verified: usize = 0;

    let normal_deps = deps
        .scenarios
        .get(&IpcSubstituteServiceState::Normal)
        .ok_or(IpcPortContractViolation::MissingScenario {
            state: IpcSubstituteServiceState::Normal,
        })?;
    let baseline_template =
        find_baseline_template(declaration, fixture, IpcSubstituteServiceState::Normal)?;

    // 1. Pre-parse PreParseFrameBoundExceeded on Normal.
    verified = verify_pre_parse_oversized_on_normal(
        normal_deps,
        declaration,
        &baseline_template,
        fixture,
        verified,
    )
    .await?;

    // 2. InboundQueueSaturated.
    let queue_deps = deps
        .scenarios
        .get(&IpcSubstituteServiceState::InboundQueueSaturated)
        .ok_or(IpcPortContractViolation::MissingScenario {
            state: IpcSubstituteServiceState::InboundQueueSaturated,
        })?;
    let queue_call = build_scenario_call(
        declaration,
        &baseline_template,
        fixture,
        IpcSubstituteServiceState::InboundQueueSaturated,
        0xB2_u8,
    )?;
    let IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
        max_inbound_queue_depth,
        ..
    } = baseline_template.frame_bound;
    let queue_result = call_ipc(queue_deps, queue_call.call_params, queue_call.call_payload).await;
    verify_refusal(
        RefusalExpectation {
            state: IpcSubstituteServiceState::InboundQueueSaturated,
            member_id,
            operation: queue_call.operation,
            expected_disposition: IpcDisposition::ValueRefusal,
            expected_detail: &IpcRefusalDetail::InboundQueueSaturated {
                max_queue_depth: max_inbound_queue_depth,
            },
            expected_principal: &queue_call.expected_principal,
            expected_nonce: queue_call.expected_nonce.as_ref(),
        },
        queue_result,
    )?;
    verified = checked_inc(IpcSubstituteServiceState::InboundQueueSaturated, verified)?;

    // 3. DeadlineExceeded.
    let deadline_deps = deps
        .scenarios
        .get(&IpcSubstituteServiceState::DeadlineExceeded)
        .ok_or(IpcPortContractViolation::MissingScenario {
            state: IpcSubstituteServiceState::DeadlineExceeded,
        })?;
    let deadline_call = build_scenario_call(
        declaration,
        &baseline_template,
        fixture,
        IpcSubstituteServiceState::DeadlineExceeded,
        0xB3_u8,
    )?;
    let deadline_result = call_ipc(
        deadline_deps,
        deadline_call.call_params,
        deadline_call.call_payload,
    )
    .await;
    verify_refusal(
        RefusalExpectation {
            state: IpcSubstituteServiceState::DeadlineExceeded,
            member_id,
            operation: deadline_call.operation,
            expected_disposition: IpcDisposition::PreEffectFailure,
            expected_detail: &IpcRefusalDetail::DeadlineExceeded {
                deadline_millis: PORT_CONTRACT_DEADLINE_MILLIS,
            },
            expected_principal: &deadline_call.expected_principal,
            expected_nonce: deadline_call.expected_nonce.as_ref(),
        },
        deadline_result,
    )?;
    verified = checked_inc(IpcSubstituteServiceState::DeadlineExceeded, verified)?;

    // 4. PeerCredentialsRejected over OsPeerCredentials (when declared).
    if let Some(peer_template_res) = find_peer_creds_template(declaration, fixture) {
        let peer_template = peer_template_res?;
        let peer_deps = deps
            .scenarios
            .get(&IpcSubstituteServiceState::PeerCredentialsRejected)
            .ok_or(IpcPortContractViolation::MissingScenario {
                state: IpcSubstituteServiceState::PeerCredentialsRejected,
            })?;
        let peer_call = build_scenario_call(
            declaration,
            &peer_template,
            fixture,
            IpcSubstituteServiceState::PeerCredentialsRejected,
            0xB4_u8,
        )?;
        let peer_result = call_ipc(peer_deps, peer_call.call_params, peer_call.call_payload).await;
        verify_refusal(
            RefusalExpectation {
                state: IpcSubstituteServiceState::PeerCredentialsRejected,
                member_id,
                operation: peer_call.operation,
                expected_disposition: IpcDisposition::ValueRefusal,
                expected_detail: &IpcRefusalDetail::ControlPrincipalAuthenticationFailed {
                    mechanism: IpcPrincipalAuthMechanism::OsPeerCredentials,
                },
                expected_principal: &peer_call.expected_principal,
                expected_nonce: peer_call.expected_nonce.as_ref(),
            },
            peer_result,
        )?;
        verified = checked_inc(IpcSubstituteServiceState::PeerCredentialsRejected, verified)?;
    }

    // 5. PreEffectTransportFault.
    let pre_fault_deps = deps
        .scenarios
        .get(&IpcSubstituteServiceState::PreEffectTransportFault)
        .ok_or(IpcPortContractViolation::MissingScenario {
            state: IpcSubstituteServiceState::PreEffectTransportFault,
        })?;
    let pre_call = build_scenario_call(
        declaration,
        &baseline_template,
        fixture,
        IpcSubstituteServiceState::PreEffectTransportFault,
        0xB5_u8,
    )?;
    let pre_result = call_ipc(pre_fault_deps, pre_call.call_params, pre_call.call_payload).await;
    let Err(pre_err) = pre_result else {
        return Err(IpcPortContractViolation::UnexpectedScenarioSuccess {
            state: IpcSubstituteServiceState::PreEffectTransportFault,
            operation: pre_call.operation,
        });
    };
    if pre_err.disposition() != IpcDisposition::PreEffectFailure {
        return Err(IpcPortContractViolation::ScenarioDispositionMismatch {
            state: IpcSubstituteServiceState::PreEffectTransportFault,
            expected: IpcDisposition::PreEffectFailure,
            actual: pre_err.disposition(),
        });
    }
    if pre_err.member_id() != Some(member_id)
        || pre_err.refusal_detail().is_some()
        || pre_err.member_source().is_none()
        || pre_err.source().is_none()
    {
        return Err(IpcPortContractViolation::ScenarioErrorCauseMismatch {
            state: IpcSubstituteServiceState::PreEffectTransportFault,
            member_id,
        });
    }
    check_pre_effect_recovery(
        IpcSubstituteServiceState::PreEffectTransportFault,
        member_id,
        pre_err,
        &pre_call.expected_principal,
        pre_call.expected_nonce.as_ref(),
    )?;
    verified = checked_inc(IpcSubstituteServiceState::PreEffectTransportFault, verified)?;

    // 6. PostCustodyTransportFault.
    let post_fault_deps = deps
        .scenarios
        .get(&IpcSubstituteServiceState::PostCustodyTransportFault)
        .ok_or(IpcPortContractViolation::MissingScenario {
            state: IpcSubstituteServiceState::PostCustodyTransportFault,
        })?;
    let post_call = build_scenario_call(
        declaration,
        &baseline_template,
        fixture,
        IpcSubstituteServiceState::PostCustodyTransportFault,
        0xB6_u8,
    )?;
    let post_result = call_ipc(
        post_fault_deps,
        post_call.call_params,
        post_call.call_payload,
    )
    .await;
    let Err(post_err) = post_result else {
        return Err(IpcPortContractViolation::UnexpectedScenarioSuccess {
            state: IpcSubstituteServiceState::PostCustodyTransportFault,
            operation: post_call.operation,
        });
    };
    if post_err.disposition() != IpcDisposition::SettledPostEffectFailure {
        return Err(IpcPortContractViolation::ScenarioDispositionMismatch {
            state: IpcSubstituteServiceState::PostCustodyTransportFault,
            expected: IpcDisposition::SettledPostEffectFailure,
            actual: post_err.disposition(),
        });
    }
    if post_err.member_id() != Some(member_id)
        || post_err.refusal_detail().is_some()
        || post_err.member_source().is_none()
        || post_err.source().is_none()
    {
        return Err(IpcPortContractViolation::ScenarioErrorCauseMismatch {
            state: IpcSubstituteServiceState::PostCustodyTransportFault,
            member_id,
        });
    }
    if post_err.has_unconsumed_inputs() || !post_err.into_unconsumed_inputs().is_empty() {
        return Err(IpcPortContractViolation::ScenarioInputRecoveryMismatch {
            state: IpcSubstituteServiceState::PostCustodyTransportFault,
            member_id,
        });
    }
    verified = checked_inc(
        IpcSubstituteServiceState::PostCustodyTransportFault,
        verified,
    )?;

    Ok(verified)
}

async fn verify_pre_parse_oversized_on_normal(
    normal_deps: &IpcCallDeps,
    declaration: &IpcMemberDeclaration,
    baseline_template: &ScenarioTemplate,
    fixture: &IpcContractFixturePayload,
    verified: usize,
) -> PortContractCountResult {
    let state = IpcSubstituteServiceState::Normal;
    let member_id = declaration.member_id();
    let IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
        max_inbound_frame_bytes: base_in,
        max_outbound_frame_bytes: base_out,
        max_inbound_queue_depth: base_q,
    } = baseline_template.frame_bound;

    let (plan_bound, oversized_target_bytes) = if base_in < MAX_PRE_PARSE_FRAME_BYTES {
        (
            baseline_template.frame_bound,
            base_in.checked_add(1_u32).ok_or(
                IpcPortContractViolation::ScenarioFixtureEncoding {
                    state,
                    source: IpcDeclarationError::ArithmeticOverflow,
                },
            )?,
        )
    } else {
        (
            IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
                max_inbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES,
                max_outbound_frame_bytes: base_out,
                max_inbound_queue_depth: base_q,
            },
            MIN_PRE_PARSE_FRAME_BYTES.checked_add(1_u32).ok_or(
                IpcPortContractViolation::ScenarioFixtureEncoding {
                    state,
                    source: IpcDeclarationError::ArithmeticOverflow,
                },
            )?,
        )
    };
    let IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
        max_inbound_frame_bytes: plan_max_in,
        ..
    } = plan_bound;

    let mut oversized_call =
        build_scenario_call(declaration, baseline_template, fixture, state, 0xB1_u8)?;
    let header_width = if baseline_template
        .inbound_frame_form
        .requires_idempotency_key()
    {
        IPC_FRAME_ENVELOPE_MAX_HEADER_BYTES
    } else {
        IPC_FRAME_ENVELOPE_BASE_HEADER_BYTES
    };
    let target_usize = usize::try_from(oversized_target_bytes).map_err(|_| {
        IpcPortContractViolation::ScenarioFixtureEncoding {
            state,
            source: IpcDeclarationError::ArithmeticOverflow,
        }
    })?;
    let body_len = target_usize.checked_sub(header_width).ok_or(
        IpcPortContractViolation::ScenarioFixtureEncoding {
            state,
            source: IpcDeclarationError::ArithmeticOverflow,
        },
    )?;
    let big_bound = IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
        max_inbound_frame_bytes: oversized_target_bytes,
        max_outbound_frame_bytes: base_out,
        max_inbound_queue_depth: base_q,
    };
    let big_form = IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
        direction: IpcFrameDirection::Inbound,
        frame_bound: big_bound,
        authority_tier: baseline_template.inbound_frame_form.authority_tier(),
        requires_idempotency_key: baseline_template
            .inbound_frame_form
            .requires_idempotency_key(),
    };
    let big_frame = IpcFrameEnvelopeProduct::try_new(IpcFrameEnvelopeConstructorParams {
        form_descriptor: big_form,
        view: IpcFrameEnvelopeView {
            direction: IpcFrameDirection::Inbound,
            operation: oversized_call.operation,
            correlation_id: oversized_call.correlation_id,
            idempotency_key: baseline_template
                .inbound_frame_form
                .requires_idempotency_key()
                .then_some(oversized_call.idempotency_key),
            payload_body: vec![0xAC_u8; body_len],
        },
    })
    .map_err(|source| IpcPortContractViolation::ScenarioFixtureEncoding { state, source })?;
    let actual_bytes = u32::try_from(big_frame.encoded_byte_length()).map_err(|_| {
        IpcPortContractViolation::ScenarioFixtureEncoding {
            state,
            source: IpcDeclarationError::ArithmeticOverflow,
        }
    })?;

    oversized_call.call_params.port_params.plan_params =
        IpcPlanParameters::try_new(IpcPlanParametersConstructorParams {
            endpoint_label: baseline_template.plan_params.endpoint_label().clone(),
            frame_bound: plan_bound,
            allowed_operations: baseline_template.plan_params.allowed_operations().clone(),
            max_caller_authority_tier: baseline_template.plan_params.max_caller_authority_tier(),
            required_presence_surfaces: baseline_template
                .plan_params
                .required_presence_surfaces()
                .clone(),
            presence_ttl_millis: baseline_template.plan_params.presence_ttl_millis(),
            request_deadline_millis: baseline_template.plan_params.request_deadline_millis(),
        })
        .map_err(|source| IpcPortContractViolation::ScenarioFixtureEncoding { state, source })?;
    oversized_call.call_payload.input.inbound_frame = big_frame;

    let result = call_ipc(
        normal_deps,
        oversized_call.call_params,
        oversized_call.call_payload,
    )
    .await;
    verify_refusal(
        RefusalExpectation {
            state,
            member_id,
            operation: oversized_call.operation,
            expected_disposition: IpcDisposition::ValueRefusal,
            expected_detail: &IpcRefusalDetail::PreParseFrameBoundExceeded {
                direction: IpcFrameDirection::Inbound,
                actual_bytes,
                max_bound_bytes: plan_max_in,
            },
            expected_principal: &oversized_call.expected_principal,
            expected_nonce: oversized_call.expected_nonce.as_ref(),
        },
        result,
    )?;
    checked_inc(state, verified)
}

/// Reusable `test-support` port-contract runner verifying `IpcSubstituteServiceState::ALL` scenario coverage, producer and consumer contracts, outer-edge refusals/transport faults, and three-step `XA-02` presence confirmation and replay prevention (`XA-01`, `XA-02`, `XA-09`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01@v2, XA-02@v2, XA-09@v2, BRANCH-PORT-CONTRACT-ALL-OBLIGATIONS-CONFORM
/// // Contract: run_ipc_port_contract verifies all seven service-state scenarios over IpcPortSubstitute and returns a conforming IpcPortContractReport.
/// // Arrange: default IpcPortContractDeps, IpcContractRunnerParams (1 sample per form), and IpcContractFixturePayload.
/// // Act: invoke run_ipc_port_contract and poll the returned Send future.
/// // Assert: returns Ok with UnixSocket member_id, at least 5 outer-edge refusals, and 3 verified presence state transitions.
/// use std::future::Future;
/// use std::task::{Context, Poll, Waker};
/// use ipc_port::call::{
///     IpcContractFixturePayloadOverrides, IpcContractRunnerParamsOverrides,
///     build_ipc_contract_fixture_payload, build_ipc_contract_runner_params,
/// };
/// use ipc_port::declaration::IpcIdentifier;
/// use ipc_port::port_substitute::{
///     IpcPortContractDepsOverrides, build_ipc_port_contract_deps, run_ipc_port_contract,
/// };
///
/// // Arrange
/// let deps = build_ipc_port_contract_deps(IpcPortContractDepsOverrides::default());
/// let params = build_ipc_contract_runner_params(IpcContractRunnerParamsOverrides {
///     sample_count_per_form: Some(1),
///     ..IpcContractRunnerParamsOverrides::default()
/// });
/// let payload = build_ipc_contract_fixture_payload(IpcContractFixturePayloadOverrides::default());
///
/// // Act
/// let mut cx = Context::from_waker(Waker::noop());
/// let mut fut = run_ipc_port_contract(&deps, params, payload);
/// let Poll::Ready(result) = fut.as_mut().poll(&mut cx) else {
///     return Err("port contract future must resolve immediately".into());
/// };
/// let report = result?;
///
/// // Assert
/// assert_eq!(report.member_id, IpcIdentifier::UnixSocket);
/// assert!(report.verified_outer_edge_refusals >= 5);
/// assert_eq!(report.verified_presence_state_transitions, 3);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[must_use]
pub fn run_ipc_port_contract<'a>(
    deps: &'a IpcPortContractDeps,
    params: IpcContractRunnerParams,
    payload: IpcContractFixturePayload,
) -> IpcPortContractFuture<'a> {
    Box::pin(async move {
        let member_id = params.declaration.member_id();
        for state in IpcSubstituteServiceState::ALL {
            let Some(scenario_deps) = deps.scenarios.get(&state) else {
                return Err(IpcPortContractViolation::MissingScenario { state });
            };
            if !scenario_deps.members.contains_key(&member_id) {
                return Err(IpcPortContractViolation::UnregisteredScenarioMember {
                    state,
                    member_id,
                });
            }
        }

        let normal_deps = deps
            .scenarios
            .get(&IpcSubstituteServiceState::Normal)
            .ok_or(IpcPortContractViolation::MissingScenario {
                state: IpcSubstituteServiceState::Normal,
            })?;

        let producer_report =
            run_ipc_producer_contract(normal_deps, params.clone(), payload.clone())
                .await
                .map_err(IpcPortContractViolation::ProducerContract)?;
        let consumer_report =
            run_ipc_consumer_contract(normal_deps, params.clone(), payload.clone())
                .await
                .map_err(IpcPortContractViolation::ConsumerContract)?;

        let verified_outer_edge_refusals =
            verify_outer_edge_and_fault_scenarios(deps, &params.declaration, &payload).await?;
        let verified_presence_state_transitions =
            verify_presence_state_transitions(deps, &params.declaration, &payload).await?;

        Ok(IpcPortContractReport {
            member_id,
            producer_report,
            consumer_report,
            verified_outer_edge_refusals,
            verified_presence_state_transitions,
        })
    })
}
