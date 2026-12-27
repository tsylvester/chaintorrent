//! Unit tests covering `mock.rs` builder defaults and variant overrides for [`super`].

use super::{
    DhtBootstrapUnreachableErrorParamsOverrides, DhtCallDeadlineExpiredErrorParamsOverrides,
    DhtClockDependencyErrorParamsOverrides, DhtDeclarationInvariantErrorParamsOverrides,
    DhtDiscoveryErrorOverrides, DhtDiscoveryFailureKind,
    DhtKrpcProtocolRefusalErrorParamsOverrides, DhtRetryBudgetExhaustedErrorParamsOverrides,
    DhtUdpSocketIoErrorParamsOverrides, build_dht_bootstrap_unreachable_error_params,
    build_dht_call_deadline_expired_error_params, build_dht_clock_dependency_error_params,
    build_dht_declaration_invariant_error_params, build_dht_discovery_error,
    build_dht_krpc_protocol_refusal_error_params, build_dht_retry_budget_exhausted_error_params,
    build_dht_udp_socket_io_error_params,
};

/// Covers: SW-02@v2, XA-04@v4, BRANCH-ERROR-FROM-CLOCK, BRANCH-ERROR-FROM-DECLARATION, BRANCH-ERROR-FROM-UDP-SOCKET-IO, BRANCH-ERROR-FROM-KRPC-REFUSAL, BRANCH-ERROR-FROM-BOOTSTRAP-DEADLINE-OR-RETRY
/// Contract: build_dht_discovery_error constructs valid DhtDiscoveryError instances for default and every variant override.
/// Arrange: default DhtDiscoveryErrorOverrides and explicit overrides selecting each of the seven DhtDiscoveryError variants.
/// Act: invoke build_dht_discovery_error on each overrides struct.
/// Assert: each built DhtDiscoveryError reports its expected DhtDiscoveryFailureKind.
#[test]
fn mock_builders_construct_valid_fixtures_with_overrides() {
    // Arrange
    let default_err = build_dht_discovery_error(DhtDiscoveryErrorOverrides::default());
    let clock_err = build_dht_discovery_error(DhtDiscoveryErrorOverrides {
        clock_dependency: Some(build_dht_clock_dependency_error_params(
            DhtClockDependencyErrorParamsOverrides::default(),
        )),
        ..Default::default()
    });
    let decl_err = build_dht_discovery_error(DhtDiscoveryErrorOverrides {
        declaration_invariant: Some(build_dht_declaration_invariant_error_params(
            DhtDeclarationInvariantErrorParamsOverrides::default(),
        )),
        ..Default::default()
    });
    let udp_err = build_dht_discovery_error(DhtDiscoveryErrorOverrides {
        udp_socket_io: Some(build_dht_udp_socket_io_error_params(
            DhtUdpSocketIoErrorParamsOverrides::default(),
        )),
        ..Default::default()
    });
    let krpc_err = build_dht_discovery_error(DhtDiscoveryErrorOverrides {
        krpc_protocol_refusal: Some(build_dht_krpc_protocol_refusal_error_params(
            DhtKrpcProtocolRefusalErrorParamsOverrides::default(),
        )),
        ..Default::default()
    });
    let boot_err = build_dht_discovery_error(DhtDiscoveryErrorOverrides {
        bootstrap_unreachable: Some(build_dht_bootstrap_unreachable_error_params(
            DhtBootstrapUnreachableErrorParamsOverrides::default(),
        )),
        ..Default::default()
    });
    let deadline_err = build_dht_discovery_error(DhtDiscoveryErrorOverrides {
        call_deadline_expired: Some(build_dht_call_deadline_expired_error_params(
            DhtCallDeadlineExpiredErrorParamsOverrides::default(),
        )),
        ..Default::default()
    });
    let retry_err = build_dht_discovery_error(DhtDiscoveryErrorOverrides {
        retry_budget_exhausted: Some(build_dht_retry_budget_exhausted_error_params(
            DhtRetryBudgetExhaustedErrorParamsOverrides::default(),
        )),
        ..Default::default()
    });

    // Act
    let kinds = [
        default_err.kind(),
        clock_err.kind(),
        decl_err.kind(),
        udp_err.kind(),
        krpc_err.kind(),
        boot_err.kind(),
        deadline_err.kind(),
        retry_err.kind(),
    ];

    // Assert
    assert_eq!(
        kinds,
        [
            DhtDiscoveryFailureKind::CallDeadlineExpired,
            DhtDiscoveryFailureKind::ClockDependency,
            DhtDiscoveryFailureKind::DeclarationInvariant,
            DhtDiscoveryFailureKind::UdpSocketIo,
            DhtDiscoveryFailureKind::KrpcProtocolRefusal,
            DhtDiscoveryFailureKind::BootstrapUnreachable,
            DhtDiscoveryFailureKind::CallDeadlineExpired,
            DhtDiscoveryFailureKind::RetryBudgetExhausted,
        ]
    );
} // mock_builders_construct_valid_fixtures_with_overrides
