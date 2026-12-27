//! Unit tests covering closed identifiers, `RqbitTransportSettings::try_new`, and canonical
//! ordering for [`super`].

use std::collections::BTreeSet;

use protocol_products::swarm_locators::{CandidatePeerPolicy, SwarmLocatorKind};
use transport_port::declaration::{
    AdmittedTransportHolderScopeParams, TransportDialingOperationKind,
    TransportHolderOperationScope, TransportHolderScope, TransportObjectKind,
    TransportOperationKind, TransportPeerDialPolicy,
};

use super::interface::{
    ListenInterfaceScope, ListenPortPolicy, MAX_CALL_DEADLINE_MILLIS, MAX_FIXED_LISTEN_PORT,
    MAX_PEER_CONNECTIONS_PER_OBJECT, MAX_RETRY_ATTEMPTS, MAX_RETRY_BACKOFF_CEILING_MILLIS,
    MAX_RETRY_INITIAL_BACKOFF_MILLIS, MAX_TOTAL_PEER_CONNECTIONS, MIN_CALL_DEADLINE_MILLIS,
    MIN_FIXED_LISTEN_PORT, MIN_PEER_CONNECTIONS_PER_OBJECT, MIN_RETRY_ATTEMPTS,
    MIN_RETRY_BACKOFF_CEILING_MILLIS, MIN_RETRY_INITIAL_BACKOFF_MILLIS, MIN_TOTAL_PEER_CONNECTIONS,
    PeerEncryptionPolicy, RqbitSettingField, RqbitSettingsDomain, RqbitSettingsSchemaVersion,
    RqbitTransportSettings, RqbitTransportSettingsError,
};
use super::mock::{
    RqbitTransportSettingsConstructorParamsOverrides,
    build_rqbit_transport_settings_constructor_params,
};

fn assert_closed_identifier_round_trip<T>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    wire_code_fn: fn(T) -> u8,
    from_name_fn: fn(&str) -> Result<T, RqbitTransportSettingsError>,
    from_code_fn: fn(u8) -> Result<T, RqbitTransportSettingsError>,
    domain: RqbitSettingsDomain,
) where
    T: Copy
        + Ord
        + std::fmt::Debug
        + TryFrom<&'static str, Error = RqbitTransportSettingsError>
        + TryFrom<u8, Error = RqbitTransportSettingsError>,
{
    let mut seen_names = BTreeSet::new();
    let mut seen_codes = BTreeSet::new();
    for (index, &variant) in all.iter().enumerate() {
        let spelling = name_fn(variant);
        let code = wire_code_fn(variant);
        assert!(seen_names.insert(spelling));
        assert!(seen_codes.insert(code));
        assert_ne!(code, 0_u8);
        assert_eq!(from_name_fn(spelling), Ok(variant));
        assert_eq!(T::try_from(spelling), Ok(variant));
        assert_eq!(from_code_fn(code), Ok(variant));
        assert_eq!(T::try_from(code), Ok(variant));
        if let Some(prev_index) = index.checked_sub(1)
            && let Some(&prev_variant) = all.get(prev_index)
        {
            assert!(prev_variant < variant);
            assert!(wire_code_fn(prev_variant) < code);
        }
    }
    assert_eq!(
        from_name_fn("unrecognized_spelling"),
        Err(RqbitTransportSettingsError::UnknownIdentifierName {
            domain,
            unrecognized_name: String::from("unrecognized_spelling"),
        })
    );
    assert_eq!(
        T::try_from("unrecognized_spelling"),
        Err(RqbitTransportSettingsError::UnknownIdentifierName {
            domain,
            unrecognized_name: String::from("unrecognized_spelling"),
        })
    );
    assert_eq!(
        from_code_fn(0_u8),
        Err(RqbitTransportSettingsError::UnknownWireCode {
            domain,
            wire_code: 0_u8
        })
    );
    assert_eq!(
        T::try_from(255_u8),
        Err(RqbitTransportSettingsError::UnknownWireCode {
            domain,
            wire_code: 255_u8
        })
    );
}

/// Covers: XA-01, BRANCH-SETTINGS-IDENTIFIER-SPELLING, BRANCH-SETTINGS-IDENTIFIER-WIRE-CODE, BRANCH-SETTINGS-IDENTIFIER-ADMIT-NAME, BRANCH-SETTINGS-IDENTIFIER-REFUSE-NAME, BRANCH-SETTINGS-IDENTIFIER-ADMIT-WIRE-CODE, BRANCH-SETTINGS-IDENTIFIER-REFUSE-WIRE-CODE, BRANCH-SETTINGS-CLOSED-SET-ORDER
/// Contract: all five closed identifier enums expose distinct canonical spellings, nonzero ascending wire codes, round-trip boundary admission, fail-closed refusals, and strict ALL ordering.
/// Arrange: ALL slices of RqbitSettingsDomain, RqbitSettingsSchemaVersion, RqbitSettingField, ListenInterfaceScope, and PeerEncryptionPolicy.
/// Act: project name and wire_code, invoke try_from_name/TryFrom<&str> and try_from_wire_code/TryFrom<u8>, and compare adjacent ALL entries.
/// Assert: every variant round-trips, wire codes are nonzero and strictly ascending matching Ord, and unknown spellings and wire codes return typed UnknownIdentifierName and UnknownWireCode errors.
#[test]
fn closed_identifiers_round_trip_refuse_unknowns_and_order_strictly() {
    // Arrange
    let domains = RqbitSettingsDomain::ALL;
    let versions = RqbitSettingsSchemaVersion::ALL;
    let fields = RqbitSettingField::ALL;
    let scopes = ListenInterfaceScope::ALL;
    let encryptions = PeerEncryptionPolicy::ALL;

    // Act
    let domain_count = domains.len();
    let version_count = versions.len();
    let field_count = fields.len();
    let scope_count = scopes.len();
    let encryption_count = encryptions.len();

    // Assert
    assert_eq!(domain_count, 5);
    assert_eq!(version_count, 1);
    assert_eq!(field_count, 16);
    assert_eq!(scope_count, 4);
    assert_eq!(encryption_count, 2);

    assert_closed_identifier_round_trip(
        RqbitSettingsDomain::ALL,
        RqbitSettingsDomain::name,
        RqbitSettingsDomain::wire_code,
        RqbitSettingsDomain::try_from_name,
        RqbitSettingsDomain::try_from_wire_code,
        RqbitSettingsDomain::Domain,
    );
    assert_closed_identifier_round_trip(
        RqbitSettingsSchemaVersion::ALL,
        RqbitSettingsSchemaVersion::name,
        RqbitSettingsSchemaVersion::wire_code,
        RqbitSettingsSchemaVersion::try_from_name,
        RqbitSettingsSchemaVersion::try_from_wire_code,
        RqbitSettingsDomain::SchemaVersion,
    );
    assert_closed_identifier_round_trip(
        RqbitSettingField::ALL,
        RqbitSettingField::name,
        RqbitSettingField::wire_code,
        RqbitSettingField::try_from_name,
        RqbitSettingField::try_from_wire_code,
        RqbitSettingsDomain::SettingField,
    );
    assert_closed_identifier_round_trip(
        ListenInterfaceScope::ALL,
        ListenInterfaceScope::name,
        ListenInterfaceScope::wire_code,
        ListenInterfaceScope::try_from_name,
        ListenInterfaceScope::try_from_wire_code,
        RqbitSettingsDomain::ListenInterfaceScope,
    );
    assert_closed_identifier_round_trip(
        PeerEncryptionPolicy::ALL,
        PeerEncryptionPolicy::name,
        PeerEncryptionPolicy::wire_code,
        PeerEncryptionPolicy::try_from_name,
        PeerEncryptionPolicy::try_from_wire_code,
        RqbitSettingsDomain::PeerEncryptionPolicy,
    );
} // closed_identifiers_round_trip_refuse_unknowns_and_order_strictly

/// Covers: SW-01@v3, BRANCH-SETTINGS-LOCATOR-KIND-UNSUPPORTED
/// Contract: RqbitTransportSettings::try_new refuses any holder_scope permitting SwarmLocatorKind::MerkleStreamNative.
/// Arrange: valid constructor params overridden with a TransportHolderScope allowing MerkleStreamNative.
/// Act: invoke RqbitTransportSettings::try_new.
/// Assert: returns Err(UnsupportedLocatorKindForRqbit { locator_kind: SwarmLocatorKind::MerkleStreamNative }).
#[test]
fn try_new_refuses_merkle_stream_native_locator_kind() {
    // Arrange
    let scope_with_native =
        TransportHolderScope::from_admitted(AdmittedTransportHolderScopeParams {
            operation_scope: TransportHolderOperationScope::Dialing {
                first_dialing_operation: TransportDialingOperationKind::AcquireVerifiedPieces,
                additional_operations: BTreeSet::new(),
                first_peer_dial_policy: TransportPeerDialPolicy::GlobalUnicastAdmitted,
                additional_peer_dial_policies: BTreeSet::new(),
            },
            first_object_kind: TransportObjectKind::DeploymentCiphertext,
            additional_object_kinds: BTreeSet::new(),
            first_locator_kind: SwarmLocatorKind::BitTorrentV1,
            additional_locator_kinds: BTreeSet::from([SwarmLocatorKind::MerkleStreamNative]),
        });
    let params = build_rqbit_transport_settings_constructor_params(
        RqbitTransportSettingsConstructorParamsOverrides {
            holder_scope: Some(scope_with_native),
            ..Default::default()
        },
    );

    // Act
    let result = RqbitTransportSettings::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(
            RqbitTransportSettingsError::UnsupportedLocatorKindForRqbit {
                locator_kind: SwarmLocatorKind::MerkleStreamNative,
            }
        )
    );
} // try_new_refuses_merkle_stream_native_locator_kind

/// Covers: XA-01, BRANCH-SETTINGS-LISTEN-OR-UPNP-REFUSAL
/// Contract: RqbitTransportSettings::try_new refuses privileged fixed ports below 1024 and refuses UPnP enabled on LoopbackOnly.
/// Arrange: params with FixedPort { port: 0 }, FixedPort { port: 1023 }, and LoopbackOnly with enable_upnp_port_mapping = true.
/// Act: invoke RqbitTransportSettings::try_new on each invalid configuration.
/// Assert: returns FixedListenPortOutOfRange for ports 0 and 1023 and UpnpForbiddenOnLoopbackInterface for loopback UPnP.
#[test]
fn try_new_refuses_privileged_listen_port_and_upnp_on_loopback() {
    // Arrange
    let zero_port_params = build_rqbit_transport_settings_constructor_params(
        RqbitTransportSettingsConstructorParamsOverrides {
            listen_port: Some(ListenPortPolicy::FixedPort { port: 0 }),
            ..Default::default()
        },
    );
    let privileged_port_params = build_rqbit_transport_settings_constructor_params(
        RqbitTransportSettingsConstructorParamsOverrides {
            listen_port: Some(ListenPortPolicy::FixedPort { port: 1_023 }),
            ..Default::default()
        },
    );
    let loopback_upnp_params = build_rqbit_transport_settings_constructor_params(
        RqbitTransportSettingsConstructorParamsOverrides {
            listen_interface: Some(ListenInterfaceScope::LoopbackOnly),
            enable_upnp_port_mapping: Some(true),
            ..Default::default()
        },
    );

    // Act
    let zero_port_result = RqbitTransportSettings::try_new(zero_port_params);
    let privileged_result = RqbitTransportSettings::try_new(privileged_port_params);
    let loopback_upnp_result = RqbitTransportSettings::try_new(loopback_upnp_params);

    // Assert
    assert_eq!(
        zero_port_result,
        Err(RqbitTransportSettingsError::FixedListenPortOutOfRange {
            actual_port: 0,
            min_port: MIN_FIXED_LISTEN_PORT,
            max_port: MAX_FIXED_LISTEN_PORT,
        })
    );
    assert_eq!(
        privileged_result,
        Err(RqbitTransportSettingsError::FixedListenPortOutOfRange {
            actual_port: 1_023,
            min_port: MIN_FIXED_LISTEN_PORT,
            max_port: MAX_FIXED_LISTEN_PORT,
        })
    );
    assert_eq!(
        loopback_upnp_result,
        Err(RqbitTransportSettingsError::UpnpForbiddenOnLoopbackInterface)
    );
} // try_new_refuses_privileged_listen_port_and_upnp_on_loopback

/// Covers: XA-01, BRANCH-SETTINGS-PEER-LIMITS-REFUSAL
/// Contract: RqbitTransportSettings::try_new enforces per-object and total peer limits and requires total >= per_object.
/// Arrange: params violating per-object min/max, total min/max, and total < per_object.
/// Act: invoke RqbitTransportSettings::try_new on each invalid peer-limit configuration.
/// Assert: returns exact PeerConnectionsPerObjectOutOfRange, TotalPeerConnectionsOutOfRange, and TotalPeerConnectionsBelowPerObject errors.
#[test]
fn try_new_refuses_out_of_range_and_inverted_peer_limits() {
    // Arrange
    let cases = [
        (
            RqbitTransportSettingsConstructorParamsOverrides {
                max_peer_connections_per_object: Some(0),
                ..Default::default()
            },
            RqbitTransportSettingsError::PeerConnectionsPerObjectOutOfRange {
                actual: 0,
                min: MIN_PEER_CONNECTIONS_PER_OBJECT,
                max: MAX_PEER_CONNECTIONS_PER_OBJECT,
            },
        ),
        (
            RqbitTransportSettingsConstructorParamsOverrides {
                max_peer_connections_per_object: Some(257),
                max_total_peer_connections: Some(512),
                ..Default::default()
            },
            RqbitTransportSettingsError::PeerConnectionsPerObjectOutOfRange {
                actual: 257,
                min: MIN_PEER_CONNECTIONS_PER_OBJECT,
                max: MAX_PEER_CONNECTIONS_PER_OBJECT,
            },
        ),
        (
            RqbitTransportSettingsConstructorParamsOverrides {
                max_peer_connections_per_object: Some(1),
                max_total_peer_connections: Some(0),
                ..Default::default()
            },
            RqbitTransportSettingsError::TotalPeerConnectionsOutOfRange {
                actual: 0,
                min: MIN_TOTAL_PEER_CONNECTIONS,
                max: MAX_TOTAL_PEER_CONNECTIONS,
            },
        ),
        (
            RqbitTransportSettingsConstructorParamsOverrides {
                max_total_peer_connections: Some(1_025),
                ..Default::default()
            },
            RqbitTransportSettingsError::TotalPeerConnectionsOutOfRange {
                actual: 1_025,
                min: MIN_TOTAL_PEER_CONNECTIONS,
                max: MAX_TOTAL_PEER_CONNECTIONS,
            },
        ),
        (
            RqbitTransportSettingsConstructorParamsOverrides {
                max_peer_connections_per_object: Some(64),
                max_total_peer_connections: Some(32),
                ..Default::default()
            },
            RqbitTransportSettingsError::TotalPeerConnectionsBelowPerObject {
                per_object: 64,
                total: 32,
            },
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(overrides, expected_error)| {
            let params = build_rqbit_transport_settings_constructor_params(overrides);
            (RqbitTransportSettings::try_new(params), expected_error)
        })
        .collect();

    // Assert
    for (actual, expected_error) in results {
        assert_eq!(actual, Err(expected_error));
    }
} // try_new_refuses_out_of_range_and_inverted_peer_limits

/// Covers: XA-10@v3, BRANCH-SETTINGS-DEADLINE-OR-BACKOFF-REFUSAL
/// Contract: RqbitTransportSettings::try_new enforces call deadline, initial backoff, backoff ceiling, cross-field ordering, and retry attempt ceilings.
/// Arrange: params violating each XA-10@v3 bound and ordering relation.
/// Act: invoke RqbitTransportSettings::try_new on each invalid timing configuration.
/// Assert: returns exact whole-error equality match for every deadline, backoff, and retry-attempt refusal variant.
#[test]
fn try_new_refuses_invalid_deadline_backoff_and_retry_bounds() {
    // Arrange
    let cases = [
        (
            RqbitTransportSettingsConstructorParamsOverrides {
                call_deadline_millis: Some(999),
                ..Default::default()
            },
            RqbitTransportSettingsError::CallDeadlineOutOfRange {
                actual_millis: 999,
                min_millis: MIN_CALL_DEADLINE_MILLIS,
                max_millis: MAX_CALL_DEADLINE_MILLIS,
            },
        ),
        (
            RqbitTransportSettingsConstructorParamsOverrides {
                call_deadline_millis: Some(300_001),
                ..Default::default()
            },
            RqbitTransportSettingsError::CallDeadlineOutOfRange {
                actual_millis: 300_001,
                min_millis: MIN_CALL_DEADLINE_MILLIS,
                max_millis: MAX_CALL_DEADLINE_MILLIS,
            },
        ),
        (
            RqbitTransportSettingsConstructorParamsOverrides {
                retry_initial_backoff_millis: Some(49),
                ..Default::default()
            },
            RqbitTransportSettingsError::RetryInitialBackoffOutOfRange {
                actual_millis: 49,
                min_millis: MIN_RETRY_INITIAL_BACKOFF_MILLIS,
                max_millis: MAX_RETRY_INITIAL_BACKOFF_MILLIS,
            },
        ),
        (
            RqbitTransportSettingsConstructorParamsOverrides {
                retry_initial_backoff_millis: Some(30_001),
                ..Default::default()
            },
            RqbitTransportSettingsError::RetryInitialBackoffOutOfRange {
                actual_millis: 30_001,
                min_millis: MIN_RETRY_INITIAL_BACKOFF_MILLIS,
                max_millis: MAX_RETRY_INITIAL_BACKOFF_MILLIS,
            },
        ),
        (
            RqbitTransportSettingsConstructorParamsOverrides {
                retry_backoff_ceiling_millis: Some(99),
                ..Default::default()
            },
            RqbitTransportSettingsError::RetryBackoffCeilingOutOfRange {
                actual_millis: 99,
                min_millis: MIN_RETRY_BACKOFF_CEILING_MILLIS,
                max_millis: MAX_RETRY_BACKOFF_CEILING_MILLIS,
            },
        ),
        (
            RqbitTransportSettingsConstructorParamsOverrides {
                retry_backoff_ceiling_millis: Some(60_001),
                ..Default::default()
            },
            RqbitTransportSettingsError::RetryBackoffCeilingOutOfRange {
                actual_millis: 60_001,
                min_millis: MIN_RETRY_BACKOFF_CEILING_MILLIS,
                max_millis: MAX_RETRY_BACKOFF_CEILING_MILLIS,
            },
        ),
        (
            RqbitTransportSettingsConstructorParamsOverrides {
                retry_initial_backoff_millis: Some(500),
                retry_backoff_ceiling_millis: Some(250),
                ..Default::default()
            },
            RqbitTransportSettingsError::RetryBackoffCeilingBelowInitial {
                initial_millis: 500,
                ceiling_millis: 250,
            },
        ),
        (
            RqbitTransportSettingsConstructorParamsOverrides {
                call_deadline_millis: Some(1_000),
                retry_backoff_ceiling_millis: Some(2_000),
                ..Default::default()
            },
            RqbitTransportSettingsError::RetryBackoffCeilingExceedsCallDeadline {
                ceiling_millis: 2_000,
                deadline_millis: 1_000,
            },
        ),
        (
            RqbitTransportSettingsConstructorParamsOverrides {
                max_retry_attempts: Some(17),
                ..Default::default()
            },
            RqbitTransportSettingsError::RetryAttemptsOutOfRange {
                actual: 17,
                min: MIN_RETRY_ATTEMPTS,
                max: MAX_RETRY_ATTEMPTS,
            },
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(overrides, expected_error)| {
            let params = build_rqbit_transport_settings_constructor_params(overrides);
            (RqbitTransportSettings::try_new(params), expected_error)
        })
        .collect();

    // Assert
    for (actual, expected_error) in results {
        assert_eq!(actual, Err(expected_error));
    }
} // try_new_refuses_invalid_deadline_backoff_and_retry_bounds

/// Covers: XA-01, SW-01@v3, XA-10@v3, BRANCH-SETTINGS-TRY-NEW-VALID, BRANCH-SETTINGS-CLOSED-SET-ORDER
/// Contract: RqbitTransportSettings::try_new admits valid boundary configurations, exposes accurate read-only getters, and orders deterministically.
/// Arrange: two valid RqbitTransportSettingsConstructorParams at lower and upper boundary extremes (including LoopbackOnly with UPnP disabled).
/// Act: construct both RqbitTransportSettings values via try_new and inspect getters and Ord ordering.
/// Assert: both return Ok, every getter matches its configured value, and ListenPortPolicy and RqbitTransportSettings order deterministically.
#[test]
fn try_new_constructs_valid_boundary_settings_and_orders_deterministically() {
    // Arrange
    let low_params = build_rqbit_transport_settings_constructor_params(
        RqbitTransportSettingsConstructorParamsOverrides {
            listen_interface: Some(ListenInterfaceScope::LoopbackOnly),
            listen_port: Some(ListenPortPolicy::FixedPort {
                port: MIN_FIXED_LISTEN_PORT,
            }),
            enable_upnp_port_mapping: Some(false),
            max_peer_connections_per_object: Some(MIN_PEER_CONNECTIONS_PER_OBJECT),
            max_total_peer_connections: Some(MIN_TOTAL_PEER_CONNECTIONS),
            peer_encryption_policy: Some(PeerEncryptionPolicy::Required),
            call_deadline_millis: Some(MIN_CALL_DEADLINE_MILLIS),
            retry_initial_backoff_millis: Some(MIN_RETRY_INITIAL_BACKOFF_MILLIS),
            retry_backoff_ceiling_millis: Some(MIN_RETRY_BACKOFF_CEILING_MILLIS),
            max_retry_attempts: Some(MIN_RETRY_ATTEMPTS),
            ..Default::default()
        },
    );
    let high_params = build_rqbit_transport_settings_constructor_params(
        RqbitTransportSettingsConstructorParamsOverrides {
            listen_interface: Some(ListenInterfaceScope::UnspecifiedV6),
            listen_port: Some(ListenPortPolicy::FixedPort {
                port: MAX_FIXED_LISTEN_PORT,
            }),
            enable_upnp_port_mapping: Some(true),
            max_peer_connections_per_object: Some(MAX_PEER_CONNECTIONS_PER_OBJECT),
            max_total_peer_connections: Some(MAX_TOTAL_PEER_CONNECTIONS),
            peer_encryption_policy: Some(PeerEncryptionPolicy::Preferred),
            call_deadline_millis: Some(MAX_CALL_DEADLINE_MILLIS),
            retry_initial_backoff_millis: Some(MAX_RETRY_INITIAL_BACKOFF_MILLIS),
            retry_backoff_ceiling_millis: Some(MAX_RETRY_BACKOFF_CEILING_MILLIS),
            max_retry_attempts: Some(MAX_RETRY_ATTEMPTS),
            ..Default::default()
        },
    );

    // Act
    let low_result = RqbitTransportSettings::try_new(low_params);
    let high_result = RqbitTransportSettings::try_new(high_params);

    // Assert
    let Ok(low) = low_result else {
        assert_eq!(low_result.err(), None);
        return;
    };
    let Ok(high) = high_result else {
        assert_eq!(high_result.err(), None);
        return;
    };
    assert_eq!(low.schema_version(), RqbitSettingsSchemaVersion::V1);
    assert_eq!(low.listen_interface(), ListenInterfaceScope::LoopbackOnly);
    assert_eq!(
        low.listen_port(),
        ListenPortPolicy::FixedPort {
            port: MIN_FIXED_LISTEN_PORT
        }
    );
    assert!(!low.enable_upnp_port_mapping());
    assert_eq!(
        low.max_peer_connections_per_object(),
        MIN_PEER_CONNECTIONS_PER_OBJECT
    );
    assert_eq!(low.max_total_peer_connections(), MIN_TOTAL_PEER_CONNECTIONS);
    assert_eq!(low.peer_encryption_policy(), PeerEncryptionPolicy::Required);
    assert_eq!(low.call_deadline_millis(), MIN_CALL_DEADLINE_MILLIS);
    assert_eq!(
        low.retry_initial_backoff_millis(),
        MIN_RETRY_INITIAL_BACKOFF_MILLIS
    );
    assert_eq!(
        low.retry_backoff_ceiling_millis(),
        MIN_RETRY_BACKOFF_CEILING_MILLIS
    );
    assert_eq!(low.max_retry_attempts(), MIN_RETRY_ATTEMPTS);
    assert!(
        low.holder_scope()
            .allowed_peer_dial_policies()
            .contains(&CandidatePeerPolicy::GlobalUnicastAdmitted)
    );
    assert!(
        low.holder_scope()
            .allowed_operations()
            .contains(&TransportOperationKind::AcquireVerifiedPieces)
    );
    assert!(
        ListenPortPolicy::RandomEphemeral
            < ListenPortPolicy::FixedPort {
                port: MIN_FIXED_LISTEN_PORT
            }
    );
    assert!(low < high);
} // try_new_constructs_valid_boundary_settings_and_orders_deterministically
