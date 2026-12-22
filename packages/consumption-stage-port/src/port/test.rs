//! In-folder unit tests verifying `dyn`-compatibility, `Send + Sync` bounds, direct three-operation dispatch, and `ConsumptionStagePortParams` builders for [`super`].

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::future::{Future, ready};
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use crate::declaration::{
    AttemptAuthorizationOutputOverrides, AuthorizeAttemptInputOverrides, ConsumptionOperationKind,
    ConsumptionStageIdentifier, ConsumptionStageInput, ConsumptionStageOutput,
    ConsumptionStagePayload, ConsumptionStagePayloadOverrides,
    ConsumptionStagePlanParamsConstructorParamsOverrides, DecryptedPieceGroupOutputOverrides,
    EvaluateIntervalZeroizationInputOverrides, IntervalZeroizationOutput,
    PendingSettlementBackoffParamsOverrides, QuorumViewPolicyConstructorParamsOverrides,
    UnwrapAndDecryptGroupInputOverrides, build_attempt_authorization_output,
    build_authorize_attempt_input, build_consumption_stage_payload,
    build_consumption_stage_plan_params, build_decrypted_piece_group_output,
    build_evaluate_interval_zeroization_input, build_pending_settlement_backoff_bounds,
    build_quorum_view_policy, build_unwrap_and_decrypt_group_input,
};

use super::interface::{
    ConsumptionStageCallFuture, ConsumptionStageCallReturn, ConsumptionStagePortParams,
    IConsumptionStagePort,
};
use super::mock::{ConsumptionStagePortParamsOverrides, build_consumption_stage_port_params};

fn assert_send<T: Send + ?Sized>() {}

fn assert_sync<T: Sync + ?Sized>() {}

fn assert_static<T: 'static>() {}

fn assert_send_value<T: Send>(_value: &T) {}

fn poll_once(mut fut: ConsumptionStageCallFuture<'_>) -> Poll<ConsumptionStageCallReturn> {
    let mut cx = Context::from_waker(Waker::noop());
    Future::poll(fut.as_mut(), &mut cx)
}

struct ThreeOperationPort;

impl IConsumptionStagePort for ThreeOperationPort {
    fn invoke<'a>(
        &'a self,
        _params: ConsumptionStagePortParams,
        payload: ConsumptionStagePayload,
    ) -> ConsumptionStageCallFuture<'a> {
        let output = match payload.input {
            ConsumptionStageInput::AuthorizeAttempt(_) => {
                ConsumptionStageOutput::AttemptAuthorization(build_attempt_authorization_output(
                    AttemptAuthorizationOutputOverrides::default(),
                ))
            }
            ConsumptionStageInput::UnwrapCredentialAndDecryptGroup(_) => {
                ConsumptionStageOutput::DecryptedPieceGroup(build_decrypted_piece_group_output(
                    DecryptedPieceGroupOutputOverrides::default(),
                ))
            }
            ConsumptionStageInput::EvaluateIntervalZeroization(input) => {
                ConsumptionStageOutput::IntervalZeroization(IntervalZeroizationOutput::Continued {
                    retained_single_use_inputs: input.live_single_use_inputs,
                })
            }
        };
        Box::pin(ready(Ok(output)))
    }
}

/// Covers: EC-03, EC-04, EC-05, EC-06, EC-07, EC-08, CR-01, CR-04, CR-07, CR-08, XA-06, XA-10
/// Contract: IConsumptionStagePort is dyn-compatible and Send + Sync across &, Box, Arc, and BTreeMap trait objects, returns Send ConsumptionStageCallFuture directly, and dispatches all three read-path operations.
/// Arrange: ThreeOperationPort coerced to &dyn, Box<dyn>, Arc<dyn>, and registered in BTreeMap<ConsumptionStageIdentifier, Box<dyn IConsumptionStagePort>>, plus payloads for AuthorizeAttempt, UnwrapCredentialAndDecryptGroup, and EvaluateIntervalZeroization.
/// Act: verify compile-time Send/Sync/'static bounds and invoke each operation through a distinct trait-object form, checking Send on each returned future and polling once.
/// Assert: every bound holds, fat-pointer sizes match across &dyn/Box<dyn>/Arc<dyn>, and each invocation resolves Poll::Ready(Ok(output)) with the matching ConsumptionStageOutput variant.
#[test]
fn port_types_satisfy_dyn_compatibility_send_sync_and_three_operation_dispatch() {
    // Arrange
    let concrete = ThreeOperationPort;
    let ref_port: &dyn IConsumptionStagePort = &concrete;
    let boxed_port: Box<dyn IConsumptionStagePort> = Box::new(ThreeOperationPort);
    let arc_port: Arc<dyn IConsumptionStagePort> = Arc::new(ThreeOperationPort);
    let mut member_map: BTreeMap<ConsumptionStageIdentifier, Box<dyn IConsumptionStagePort>> =
        BTreeMap::new();
    member_map.insert(
        ConsumptionStageIdentifier::ReadPath,
        Box::new(ThreeOperationPort),
    );

    let auth_params = build_consumption_stage_port_params(ConsumptionStagePortParamsOverrides {
        plan_params: Some(build_consumption_stage_plan_params(
            ConsumptionStagePlanParamsConstructorParamsOverrides {
                operation: Some(ConsumptionOperationKind::AuthorizeAttempt),
                ..Default::default()
            },
        )),
    });
    let auth_payload = build_consumption_stage_payload(ConsumptionStagePayloadOverrides {
        execution_context: None,
        input: Some(ConsumptionStageInput::AuthorizeAttempt(
            build_authorize_attempt_input(AuthorizeAttemptInputOverrides::default()),
        )),
    });

    let decrypt_params =
        build_consumption_stage_port_params(ConsumptionStagePortParamsOverrides::default());
    let decrypt_payload = build_consumption_stage_payload(ConsumptionStagePayloadOverrides {
        execution_context: None,
        input: Some(ConsumptionStageInput::UnwrapCredentialAndDecryptGroup(
            Box::new(build_unwrap_and_decrypt_group_input(
                UnwrapAndDecryptGroupInputOverrides::default(),
            )),
        )),
    });

    let zeroize_params = build_consumption_stage_port_params(ConsumptionStagePortParamsOverrides {
        plan_params: Some(build_consumption_stage_plan_params(
            ConsumptionStagePlanParamsConstructorParamsOverrides {
                operation: Some(ConsumptionOperationKind::EvaluateIntervalZeroization),
                ..Default::default()
            },
        )),
    });
    let zeroize_payload = build_consumption_stage_payload(ConsumptionStagePayloadOverrides {
        execution_context: None,
        input: Some(ConsumptionStageInput::EvaluateIntervalZeroization(
            Box::new(build_evaluate_interval_zeroization_input(
                EvaluateIntervalZeroizationInputOverrides::default(),
            )),
        )),
    });

    // Act
    assert_send::<dyn IConsumptionStagePort>();
    assert_sync::<dyn IConsumptionStagePort>();
    assert_send::<&dyn IConsumptionStagePort>();
    assert_sync::<&dyn IConsumptionStagePort>();
    assert_send::<Box<dyn IConsumptionStagePort>>();
    assert_sync::<Box<dyn IConsumptionStagePort>>();
    assert_send::<Arc<dyn IConsumptionStagePort>>();
    assert_sync::<Arc<dyn IConsumptionStagePort>>();
    assert_send::<ConsumptionStagePortParams>();
    assert_sync::<ConsumptionStagePortParams>();
    assert_static::<ConsumptionStagePortParams>();
    assert_send::<ConsumptionStageCallReturn>();
    assert_sync::<ConsumptionStageCallReturn>();
    assert_send::<ConsumptionStageCallFuture<'static>>();

    let auth_fut = ref_port.invoke(auth_params, auth_payload);
    assert_send_value(&auth_fut);
    let auth_outcome = poll_once(auth_fut);

    let decrypt_fut = match member_map.get(&ConsumptionStageIdentifier::ReadPath) {
        Some(port) => port.invoke(decrypt_params, decrypt_payload),
        None => boxed_port.invoke(decrypt_params, decrypt_payload),
    };
    assert_send_value(&decrypt_fut);
    let decrypt_outcome = poll_once(decrypt_fut);

    let zeroize_fut = arc_port.invoke(zeroize_params, zeroize_payload);
    assert_send_value(&zeroize_fut);
    let zeroize_outcome = poll_once(zeroize_fut);

    // Assert
    assert_eq!(
        std::mem::size_of::<&dyn IConsumptionStagePort>(),
        std::mem::size_of::<Box<dyn IConsumptionStagePort>>()
    );
    assert_eq!(
        std::mem::size_of::<Box<dyn IConsumptionStagePort>>(),
        std::mem::size_of::<Arc<dyn IConsumptionStagePort>>()
    );
    assert!(matches!(
        auth_outcome,
        Poll::Ready(Ok(ConsumptionStageOutput::AttemptAuthorization(output))) if output.results.len() == 1
    ));
    assert!(matches!(
        decrypt_outcome,
        Poll::Ready(Ok(ConsumptionStageOutput::DecryptedPieceGroup(output))) if output.decrypted_piece_range_count == 1
    ));
    assert!(matches!(
        zeroize_outcome,
        Poll::Ready(Ok(ConsumptionStageOutput::IntervalZeroization(
            IntervalZeroizationOutput::Continued {
                retained_single_use_inputs
            }
        ))) if retained_single_use_inputs.len() == 1
    ));
} // port_types_satisfy_dyn_compatibility_send_sync_and_three_operation_dispatch

/// Covers: EC-03, EC-04, EC-05, EC-06, EC-07, EC-08, CR-01, CR-04, CR-08, XA-06, XA-10
/// Contract: build_consumption_stage_port_params delegates omitted plan_params to build_consumption_stage_plan_params(Default::default()), applies explicit overrides verbatim, and preserves Clone, Debug, PartialEq, Eq, Ord, and Hash.
/// Arrange: default ConsumptionStagePortParamsOverrides and an explicit override changing operation, quorum_policy, pending_settlement_backoff, and max_batch_size.
/// Act: construct default and overridden ConsumptionStagePortParams, clone the default, format Debug, and insert into BTreeSet and HashSet.
/// Assert: default matches build_consumption_stage_plan_params(Default::default()), clone equals default, override matches custom plan_params, BTreeSet orders deterministically, HashSet deduplicates the clone, and Debug contains ConsumptionStagePortParams.
#[test]
fn port_params_builder_delegates_defaults_applies_overrides_and_preserves_ord_hash_clone() {
    // Arrange
    let expected_default_plan = build_consumption_stage_plan_params(
        ConsumptionStagePlanParamsConstructorParamsOverrides::default(),
    );
    let custom_quorum = build_quorum_view_policy(QuorumViewPolicyConstructorParamsOverrides {
        configured_node_count: Some(5),
        required_agreement_count: Some(3),
        tau_soft_seconds: Some(90),
        tau_wallet_seconds: Some(180),
        require_chain_pq_proofs: Some(true),
    });
    let custom_backoff =
        build_pending_settlement_backoff_bounds(PendingSettlementBackoffParamsOverrides {
            max_attempts: Some(4),
            initial_delay_millis: Some(500),
            max_delay_millis: Some(8_000),
            total_deadline_millis: Some(45_000),
            jitter_basis_points: Some(1_000),
        });
    let custom_plan =
        build_consumption_stage_plan_params(ConsumptionStagePlanParamsConstructorParamsOverrides {
            operation: Some(ConsumptionOperationKind::AuthorizeAttempt),
            quorum_policy: Some(custom_quorum),
            pending_settlement_backoff: Some(custom_backoff),
            max_batch_size: Some(64),
            ..Default::default()
        });

    // Act
    let built_default =
        build_consumption_stage_port_params(ConsumptionStagePortParamsOverrides::default());
    let built_override = build_consumption_stage_port_params(ConsumptionStagePortParamsOverrides {
        plan_params: Some(custom_plan.clone()),
    });
    let cloned_default = built_default.clone();
    let ordered: BTreeSet<ConsumptionStagePortParams> =
        BTreeSet::from([built_default.clone(), built_override.clone()]);
    let hashed: HashSet<ConsumptionStagePortParams> = HashSet::from([
        built_default.clone(),
        cloned_default.clone(),
        built_override.clone(),
    ]);
    let debug_text = format!("{built_default:?}");

    // Assert
    assert_eq!(built_default.plan_params, expected_default_plan);
    assert_eq!(built_default, cloned_default);
    assert_eq!(built_override.plan_params, custom_plan);
    assert_ne!(built_default, built_override);
    assert_eq!(
        ordered.into_iter().collect::<Vec<_>>(),
        vec![built_override, built_default]
    );
    assert_eq!(hashed.len(), 2);
    assert!(debug_text.contains("ConsumptionStagePortParams"));
} // port_params_builder_delegates_defaults_applies_overrides_and_preserves_ord_hash_clone
