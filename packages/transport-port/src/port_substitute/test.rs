//! Shared bounded future driver and secret-free `Debug` unit tests for `transport-port::port_substitute` (`SW-01`, `EC-02`).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    ObservedServiceSettlementConstructorParamsOverrides,
    ObservedSettlementOutcomeConstructorParamsOverrides, build_observed_service_settlement,
    build_observed_settlement_outcome,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};

use crate::call::{TransportCallDepsOverrides, build_transport_call_deps};
use crate::declaration::{
    TransportExecutionContextOverrides, TransportIdentifier, build_transport_execution_context,
    build_transport_holder_scope,
};
use crate::port::SharedTransportPort;

use super::interface::TestDrivenFuture;
use super::{
    RunTransportPortContractDepsOverrides, RunTransportPortContractParamsOverrides,
    RunTransportPortContractPayloadOverrides, TransportPortSubstitute,
    TransportPortSubstituteConstructorParamsOverrides,
    TransportReplayedFailureFaultConfigOverrides,
    TransportSimulatedSwarmConstructorParamsOverrides, TransportSubstituteServiceState,
    build_run_transport_port_contract_deps, build_run_transport_port_contract_params,
    build_run_transport_port_contract_payload, build_transport_port_substitute,
    build_transport_port_substitute_constructor_params,
    build_transport_replayed_failure_fault_config, build_transport_simulated_swarm,
    mock_run_transport_port_contract,
};

pub(super) fn drive_bounded_future<T>(mut future: TestDrivenFuture<'_, T>) -> T {
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0_u8..32_u8 {
        if let Poll::Ready(outcome) = future.as_mut().poll(&mut cx) {
            return outcome;
        }
    }
    panic!("bounded test future did not resolve within 32 polls");
}

/// Covers: SW-01@v4, EC-02@v4, BRANCH-SUBSTITUTE-SECRET-FREE-DEBUG
/// Contract: TransportSimulatedSwarm, TransportPortSubstituteConstructorParams, TransportPortSubstitute, RunTransportPortContractDeps, and RunTransportPortContractDepsOverrides format deterministic secret-free metadata via Debug without exposing raw bytes or requiring Debug on dyn ITransportPort, and mock_run_transport_port_contract resolves to a built RunTransportPortContractSuccessReturn.
/// Arrange: a TransportSimulatedSwarm, a ReplayedFailureFault carrying sentinel fact bytes, a TransportPortSubstitute, RunTransportPortContractDeps with wired Rqbit and collaborator handles, and a SecretWrapper carrying raw secret bytes in RunTransportPortContractPayload.
/// Act: format all four owned types and RunTransportPortContractDepsOverrides via Debug, and invoke mock_run_transport_port_contract.
/// Assert: Debug outputs report staged-object/locator counts, member spelling "rqbit", holder-scope presence, active service-state metadata, invocation count, and collaborator boolean flags with zero sentinel fact or secret bytes leaked, and mock_run_transport_port_contract returns Ok.
#[test]
fn debug_formatting_across_swarm_substitute_and_contract_deps_is_secret_free() {
    // Arrange
    let sentinel_fact = b"DO_NOT_EMIT_OBSERVED_FACT_BYTES_IN_DEBUG";
    let observation =
        build_observed_service_settlement(ObservedServiceSettlementConstructorParamsOverrides {
            observed_fact_bytes: Some(sentinel_fact.to_vec()),
            ..Default::default()
        });
    let outcome =
        build_observed_settlement_outcome(ObservedSettlementOutcomeConstructorParamsOverrides {
            observation: Some(observation),
            ..Default::default()
        });
    let replayed_state = TransportSubstituteServiceState::ReplayedFailureFault(
        build_transport_replayed_failure_fault_config(
            TransportReplayedFailureFaultConfigOverrides {
                outcome: Some(outcome),
                ..Default::default()
            },
        ),
    );
    let swarm = build_transport_simulated_swarm(TransportSimulatedSwarmConstructorParamsOverrides);
    let ctor_params = build_transport_port_substitute_constructor_params(
        TransportPortSubstituteConstructorParamsOverrides {
            holder_scope: Some(Some(build_transport_holder_scope(Default::default()))),
            initial_state: Some(replayed_state),
            simulated_swarm: Some(swarm.clone()),
            ..Default::default()
        },
    );
    let substitute = TransportPortSubstitute::new(ctor_params.clone());
    let shared_port: SharedTransportPort = Arc::new(build_transport_port_substitute(
        TransportPortSubstituteConstructorParamsOverrides::default(),
    ));
    let call_deps = build_transport_call_deps(
        BTreeMap::from([(TransportIdentifier::Rqbit, Arc::clone(&shared_port))]),
        TransportCallDepsOverrides,
    );
    let deps_overrides = RunTransportPortContractDepsOverrides {
        peer_seed_port: Some(Some(Arc::clone(&shared_port))),
    };
    let contract_deps = build_run_transport_port_contract_deps(
        call_deps,
        Arc::clone(&shared_port),
        Arc::clone(&shared_port),
        shared_port,
        deps_overrides.clone(),
    );
    let raw_secret = b"RAW_FINGERPRINT_SECRET_MATERIAL!";
    let secret_wrapper = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::VerificationSecret {
            declared_byte_length: 32,
        }),
        secret_bytes: Some(raw_secret.to_vec()),
    });
    let contract_params = build_run_transport_port_contract_params(
        RunTransportPortContractParamsOverrides::default(),
    );
    let contract_payload =
        build_run_transport_port_contract_payload(RunTransportPortContractPayloadOverrides {
            execution_context: Some(build_transport_execution_context(
                TransportExecutionContextOverrides::default(),
            )),
            fingerprint_secret_context: Some(Some(secret_wrapper)),
            ..Default::default()
        });

    // Act
    let swarm_debug = format!("{swarm:?}");
    let ctor_debug = format!("{ctor_params:?}");
    let sub_debug = format!("{substitute:?}");
    let overrides_debug = format!("{deps_overrides:?}");
    let deps_debug = format!("{contract_deps:?}");
    let payload_debug = format!("{contract_payload:?}");
    let mock_outcome = drive_bounded_future(mock_run_transport_port_contract(
        &contract_deps,
        contract_params,
        contract_payload,
    ));

    // Assert
    assert!(swarm_debug.contains("TransportSimulatedSwarm"));
    assert!(swarm_debug.contains("staged_object_count: 0"));
    assert!(swarm_debug.contains("total_registered_locator_count: 0"));
    assert!(ctor_debug.contains("TransportPortSubstituteConstructorParams"));
    assert!(ctor_debug.contains("rqbit"));
    assert!(ctor_debug.contains("has_holder_scope: true"));
    assert!(ctor_debug.contains("replayed_failure_fault"));
    assert!(ctor_debug.contains("one_shot"));
    assert!(!ctor_debug.contains("DO_NOT_EMIT_OBSERVED_FACT_BYTES_IN_DEBUG"));
    assert!(sub_debug.contains("TransportPortSubstitute"));
    assert!(sub_debug.contains("rqbit"));
    assert!(sub_debug.contains("replayed_failure_fault"));
    assert!(sub_debug.contains("one_shot"));
    assert!(sub_debug.contains("recorded_invocation_count: 0"));
    assert!(!sub_debug.contains("DO_NOT_EMIT_OBSERVED_FACT_BYTES_IN_DEBUG"));
    assert!(overrides_debug.contains("Some(true)"));
    assert!(deps_debug.contains("RunTransportPortContractDeps"));
    assert!(deps_debug.contains("rqbit"));
    assert!(deps_debug.contains("has_peer_seed_port: true"));
    assert!(!payload_debug.contains("RAW_FINGERPRINT_SECRET_MATERIAL!"));
    let summary = mock_outcome.expect("mock_run_transport_port_contract returns built Ok summary");
    assert_eq!(summary.identifier, TransportIdentifier::Rqbit);
    assert!(summary.verified_translation_determinism_count >= 1);
} // debug_formatting_across_swarm_substitute_and_contract_deps_is_secret_free
