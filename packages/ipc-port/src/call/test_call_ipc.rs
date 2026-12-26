//! Unit tests for [`super::call_ipc`] dispatch branches (unselected identifier, zero timestamp, member refusal/opaque source propagation, and non-presence/confirmed-presence success).

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::declaration::{
    IpcDeclarationError, IpcFrameDirection, IpcIdentifier,
    IpcMemberDeclarationConstructorParamsOverrides, build_ipc_member_declaration,
};
use crate::error::{
    IpcDisposition, IpcError, IpcLiveRefusalDetail, IpcPreEffectDisposition, IpcUnconsumedInputs,
    PreEffectMemberSourceErrorParams, PreEffectRefusalErrorParams, SampleIpcMemberError,
    SampleIpcMemberErrorOverrides, build_sample_ipc_member_error,
};
use crate::port::{
    IIpcPort, IpcCallFuture, IpcConfirmedPresenceOutputOverrides, IpcOutput, IpcOutputOverrides,
    IpcPortParams, IpcPortPayload, IpcPresenceConfirmationOutcome,
    build_ipc_confirmed_presence_output, build_ipc_output,
};

use super::call_ipc;
use super::interface::SharedIpcPort;
use super::mock::{
    IpcCallDepsOverrides, IpcCallParamsOverrides, IpcCallPayloadOverrides,
    IpcContractFixturePayloadOverrides, build_ipc_call_deps, build_ipc_call_params,
    build_ipc_call_payload, build_ipc_contract_fixture_payload,
};
use super::test_harness::{ConformingTestPort, HarnessFault, poll_ready};

pub(super) struct ScriptedPort {
    outcome: std::sync::Mutex<Option<Result<IpcOutput, IpcError>>>,
}

impl ScriptedPort {
    pub(super) fn returning(result: Result<IpcOutput, IpcError>) -> Self {
        Self {
            outcome: std::sync::Mutex::new(Some(result)),
        }
    }
}

impl IIpcPort for ScriptedPort {
    fn invoke<'a>(&'a self, _params: IpcPortParams, _payload: IpcPortPayload) -> IpcCallFuture<'a> {
        let result = match self.outcome.lock() {
            Ok(mut guard) => guard.take().unwrap_or_else(|| {
                Err(IpcError::from_pre_effect_refusal(
                    PreEffectRefusalErrorParams {
                        disposition: IpcPreEffectDisposition::ValueRefusal,
                        member_id: Some(IpcIdentifier::UnixSocket),
                        refusal_detail: IpcLiveRefusalDetail::LiveLeaseConflict,
                        unconsumed_inputs: IpcUnconsumedInputs::empty(),
                    },
                ))
            }),
            Err(_) => Err(IpcError::from_pre_effect_refusal(
                PreEffectRefusalErrorParams {
                    disposition: IpcPreEffectDisposition::ValueRefusal,
                    member_id: Some(IpcIdentifier::UnixSocket),
                    refusal_detail: IpcLiveRefusalDetail::LiveLeaseConflict,
                    unconsumed_inputs: IpcUnconsumedInputs::empty(),
                },
            )),
        };
        Box::pin(async move { result })
    }
}

/// Covers: XA-01@v2, XA-09@v2, BRANCH-CALL-UNSELECTED-IDENTIFIER@v2
/// Contract: call_ipc refuses unregistered IpcIdentifier values fail-closed with ValueRefusal, member_id None, UnselectedIdentifier, and intact move-only input recovery.
/// Arrange: an empty IpcCallDeps, NamedPipe IpcCallParams, and two identical move-only IpcCallPayload values (one dispatched, one held as expected recovery baseline).
/// Act: poll call_ipc(&deps, params, payload) and extract unconsumed inputs by move.
/// Assert: returned error equals the exact expected whole IpcError and recovered control_principal and presence_nonce equal the baseline inputs.
#[test]
fn call_ipc_refuses_unselected_identifier_and_recovers_unconsumed_inputs() -> Result<(), String> {
    // Arrange
    let deps = build_ipc_call_deps(IpcCallDepsOverrides::default());
    let params = build_ipc_call_params(IpcCallParamsOverrides {
        identifier: Some(IpcIdentifier::NamedPipe),
        ..Default::default()
    });
    let payload = build_ipc_call_payload(IpcCallPayloadOverrides::default());
    let expected_payload = build_ipc_call_payload(IpcCallPayloadOverrides::default());
    let expected_error = IpcError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
        disposition: IpcPreEffectDisposition::ValueRefusal,
        member_id: None,
        refusal_detail: IpcLiveRefusalDetail::UnselectedIdentifier {
            identifier: IpcIdentifier::NamedPipe,
        },
        unconsumed_inputs: IpcUnconsumedInputs {
            control_principal: Some(expected_payload.input.caller_principal),
            presence_nonce: expected_payload.input.presence_nonce,
        },
    });
    let recovery_baseline = build_ipc_call_payload(IpcCallPayloadOverrides::default());

    // Act
    let result = poll_ready(call_ipc(&deps, params, payload))?;

    // Assert
    let Err(actual_error) = result else {
        return Err("expected UnselectedIdentifier refusal".to_owned());
    };
    assert_eq!(actual_error, expected_error);
    assert_eq!(actual_error.disposition(), IpcDisposition::ValueRefusal);
    assert_eq!(actual_error.member_id(), None);
    let recovered = actual_error.into_unconsumed_inputs();
    assert_eq!(
        recovered.control_principal,
        Some(recovery_baseline.input.caller_principal)
    );
    assert_eq!(
        recovered.presence_nonce,
        recovery_baseline.input.presence_nonce
    );
    Ok(())
} // call_ipc_refuses_unselected_identifier_and_recovers_unconsumed_inputs

/// Covers: XA-01@v2, XA-09@v2, BRANCH-CALL-ZERO-OBSERVED-TIMESTAMP@v2
/// Contract: call_ipc refuses observed_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS prior to calling IIpcPort::invoke with ValueRefusal, member_id Some(identifier), BoundaryDeclaration(ZeroTimestamp), and intact unconsumed inputs.
/// Arrange: a registered ConformingTestPort for UnixSocket and an IpcCallPayload carrying observed_at_unix_millis == 0.
/// Act: poll call_ipc(&deps, params, payload) and inspect both the returned IpcError and the port's invoke_count.
/// Assert: returned error equals the exact expected whole IpcError, invoke_count remains 0, and recovered move-only inputs equal the original inputs.
#[test]
fn call_ipc_refuses_zero_observed_timestamp_before_invoking_member() -> Result<(), String> {
    // Arrange
    let declaration =
        build_ipc_member_declaration(IpcMemberDeclarationConstructorParamsOverrides::default());
    let fixture = build_ipc_contract_fixture_payload(IpcContractFixturePayloadOverrides::default());
    let port = Arc::new(ConformingTestPort::new(
        declaration,
        &fixture,
        HarnessFault::None,
    ));
    let port_clone = Arc::clone(&port);
    let shared_port: SharedIpcPort = port_clone;
    let deps = build_ipc_call_deps(IpcCallDepsOverrides {
        members: Some(BTreeMap::from([(IpcIdentifier::UnixSocket, shared_port)])),
    });
    let params = build_ipc_call_params(IpcCallParamsOverrides {
        identifier: Some(IpcIdentifier::UnixSocket),
        ..Default::default()
    });
    let payload = build_ipc_call_payload(IpcCallPayloadOverrides {
        observed_at_unix_millis: Some(0),
        ..Default::default()
    });
    let expected_payload = build_ipc_call_payload(IpcCallPayloadOverrides {
        observed_at_unix_millis: Some(0),
        ..Default::default()
    });
    let expected_error = IpcError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
        disposition: IpcPreEffectDisposition::ValueRefusal,
        member_id: Some(IpcIdentifier::UnixSocket),
        refusal_detail: IpcLiveRefusalDetail::BoundaryDeclaration(
            IpcDeclarationError::ZeroTimestamp,
        ),
        unconsumed_inputs: IpcUnconsumedInputs {
            control_principal: Some(expected_payload.input.caller_principal),
            presence_nonce: expected_payload.input.presence_nonce,
        },
    });
    let baseline = build_ipc_call_payload(IpcCallPayloadOverrides {
        observed_at_unix_millis: Some(0),
        ..Default::default()
    });

    // Act
    let result = poll_ready(call_ipc(&deps, params, payload))?;

    // Assert
    let Err(actual_error) = result else {
        return Err("expected ZeroTimestamp refusal".to_owned());
    };
    assert_eq!(port.invoke_count(), 0);
    assert_eq!(actual_error, expected_error);
    let recovered = actual_error.into_unconsumed_inputs();
    assert_eq!(
        recovered.control_principal,
        Some(baseline.input.caller_principal)
    );
    assert_eq!(recovered.presence_nonce, baseline.input.presence_nonce);
    Ok(())
} // call_ipc_refuses_zero_observed_timestamp_before_invoking_member

/// Covers: XA-01@v2, XA-02@v2, XA-09@v2, BRANCH-CALL-MEMBER-REFUSAL-OR-FAILURE-PROPAGATED@v2
/// Contract: call_ipc surfaces member family refusals and opaque MemberSource failures unchanged, preserving downcast_member_source::<E>() and move-only into_unconsumed_inputs() recovery.
/// Arrange: two registered ScriptedPort members, one returning PreParseFrameBoundExceeded with unconsumed inputs and one returning an opaque SampleIpcMemberError with unconsumed inputs.
/// Act: poll call_ipc against both members, downcast the opaque member source, and extract unconsumed inputs from each error.
/// Assert: both errors equal their exact expected IpcErrors, downcast_member_source::<SampleIpcMemberError>() recovers the exact member error, and both errors preserve move-only unconsumed inputs intact.
#[test]
fn call_ipc_propagates_member_refusal_and_opaque_member_source_unchanged() -> Result<(), String> {
    // Arrange
    let refusal_baseline = build_ipc_call_payload(IpcCallPayloadOverrides::default());
    let refusal_error = IpcError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
        disposition: IpcPreEffectDisposition::ValueRefusal,
        member_id: Some(IpcIdentifier::UnixSocket),
        refusal_detail: IpcLiveRefusalDetail::PreParseFrameBoundExceeded {
            direction: IpcFrameDirection::Inbound,
            actual_bytes: 70_000,
            max_bound_bytes: 65_536,
        },
        unconsumed_inputs: IpcUnconsumedInputs {
            control_principal: Some(refusal_baseline.input.caller_principal),
            presence_nonce: refusal_baseline.input.presence_nonce,
        },
    });
    let expected_refusal_baseline = build_ipc_call_payload(IpcCallPayloadOverrides::default());
    let expected_refusal = IpcError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
        disposition: IpcPreEffectDisposition::ValueRefusal,
        member_id: Some(IpcIdentifier::UnixSocket),
        refusal_detail: IpcLiveRefusalDetail::PreParseFrameBoundExceeded {
            direction: IpcFrameDirection::Inbound,
            actual_bytes: 70_000,
            max_bound_bytes: 65_536,
        },
        unconsumed_inputs: IpcUnconsumedInputs {
            control_principal: Some(expected_refusal_baseline.input.caller_principal),
            presence_nonce: expected_refusal_baseline.input.presence_nonce,
        },
    });

    let sample_member_err = build_sample_ipc_member_error(SampleIpcMemberErrorOverrides {
        member_id: Some(IpcIdentifier::NamedPipe),
        detail_code: Some(404),
    });
    let member_baseline = build_ipc_call_payload(IpcCallPayloadOverrides::default());
    let member_error = IpcError::from_pre_effect_member_source(PreEffectMemberSourceErrorParams {
        disposition: IpcPreEffectDisposition::PreEffectFailure,
        member_id: IpcIdentifier::NamedPipe,
        source: Box::new(sample_member_err),
        unconsumed_inputs: IpcUnconsumedInputs {
            control_principal: Some(member_baseline.input.caller_principal),
            presence_nonce: member_baseline.input.presence_nonce,
        },
    });
    let expected_member_baseline = build_ipc_call_payload(IpcCallPayloadOverrides::default());
    let expected_member =
        IpcError::from_pre_effect_member_source(PreEffectMemberSourceErrorParams {
            disposition: IpcPreEffectDisposition::PreEffectFailure,
            member_id: IpcIdentifier::NamedPipe,
            source: Box::new(sample_member_err),
            unconsumed_inputs: IpcUnconsumedInputs {
                control_principal: Some(expected_member_baseline.input.caller_principal),
                presence_nonce: expected_member_baseline.input.presence_nonce,
            },
        });

    let refusal_port: SharedIpcPort = Arc::new(ScriptedPort::returning(Err(refusal_error)));
    let member_port: SharedIpcPort = Arc::new(ScriptedPort::returning(Err(member_error)));
    let deps = build_ipc_call_deps(IpcCallDepsOverrides {
        members: Some(BTreeMap::from([
            (IpcIdentifier::UnixSocket, refusal_port),
            (IpcIdentifier::NamedPipe, member_port),
        ])),
    });
    let recovery_check_a = build_ipc_call_payload(IpcCallPayloadOverrides::default());
    let recovery_check_b = build_ipc_call_payload(IpcCallPayloadOverrides::default());

    // Act
    let refusal_out = poll_ready(call_ipc(
        &deps,
        build_ipc_call_params(IpcCallParamsOverrides {
            identifier: Some(IpcIdentifier::UnixSocket),
            ..Default::default()
        }),
        build_ipc_call_payload(IpcCallPayloadOverrides::default()),
    ))?;
    let member_out = poll_ready(call_ipc(
        &deps,
        build_ipc_call_params(IpcCallParamsOverrides {
            identifier: Some(IpcIdentifier::NamedPipe),
            ..Default::default()
        }),
        build_ipc_call_payload(IpcCallPayloadOverrides::default()),
    ))?;

    // Assert
    let Err(actual_refusal) = refusal_out else {
        return Err("expected member refusal error".to_owned());
    };
    assert_eq!(actual_refusal, expected_refusal);
    assert_eq!(
        actual_refusal.into_unconsumed_inputs().control_principal,
        Some(recovery_check_a.input.caller_principal)
    );

    let Err(actual_member) = member_out else {
        return Err("expected opaque member source error".to_owned());
    };
    assert_eq!(actual_member, expected_member);
    assert_eq!(
        actual_member.downcast_member_source::<SampleIpcMemberError>(),
        Some(&sample_member_err)
    );
    let recovered_member_inputs = actual_member.into_unconsumed_inputs();
    assert_eq!(
        recovered_member_inputs.control_principal,
        Some(recovery_check_b.input.caller_principal)
    );
    assert_eq!(
        recovered_member_inputs.presence_nonce,
        recovery_check_b.input.presence_nonce
    );
    Ok(())
} // call_ipc_propagates_member_refusal_and_opaque_member_source_unchanged

/// Covers: XA-01@v2, XA-02@v2, XA-09@v2, BRANCH-CALL-MEMBER-SUCCESS-NON-PRESENCE@v2, BRANCH-CALL-MEMBER-SUCCESS-CONFIRMED-PRESENCE@v2
/// Contract: call_ipc returns Ok(IpcOutput) directly for both NotRequired and Confirmed presence outcomes with zero per-function return wrapper.
/// Arrange: two registered ScriptedPort members returning NotRequired and Confirmed IpcOutput values respectively.
/// Act: poll call_ipc for each registered member.
/// Assert: both invocations resolve to Ok matching the exact expected IpcOutput values.
#[test]
fn call_ipc_returns_non_presence_and_confirmed_presence_outputs_directly() -> Result<(), String> {
    // Arrange
    let non_presence_output = build_ipc_output(IpcOutputOverrides {
        presence_outcome: Some(IpcPresenceConfirmationOutcome::NotRequired),
        ..Default::default()
    });
    let confirmed_output = build_ipc_output(IpcOutputOverrides {
        presence_outcome: Some(IpcPresenceConfirmationOutcome::Confirmed(
            build_ipc_confirmed_presence_output(IpcConfirmedPresenceOutputOverrides::default()),
        )),
        ..Default::default()
    });
    let non_presence_port: SharedIpcPort =
        Arc::new(ScriptedPort::returning(Ok(non_presence_output.clone())));
    let confirmed_port: SharedIpcPort =
        Arc::new(ScriptedPort::returning(Ok(confirmed_output.clone())));
    let deps = build_ipc_call_deps(IpcCallDepsOverrides {
        members: Some(BTreeMap::from([
            (IpcIdentifier::UnixSocket, non_presence_port),
            (IpcIdentifier::NamedPipe, confirmed_port),
        ])),
    });

    // Act
    let non_presence_result = poll_ready(call_ipc(
        &deps,
        build_ipc_call_params(IpcCallParamsOverrides {
            identifier: Some(IpcIdentifier::UnixSocket),
            ..Default::default()
        }),
        build_ipc_call_payload(IpcCallPayloadOverrides::default()),
    ))?;
    let confirmed_result = poll_ready(call_ipc(
        &deps,
        build_ipc_call_params(IpcCallParamsOverrides {
            identifier: Some(IpcIdentifier::NamedPipe),
            ..Default::default()
        }),
        build_ipc_call_payload(IpcCallPayloadOverrides::default()),
    ))?;

    // Assert
    assert_eq!(non_presence_result, Ok(non_presence_output));
    assert_eq!(confirmed_result, Ok(confirmed_output));
    Ok(())
} // call_ipc_returns_non_presence_and_confirmed_presence_outputs_directly
