//! Unit tests for `UnixSocketIpcSettings::try_new` and read-only accessors.

#[path = "test_admit.rs"]
mod test_admit;
#[path = "test_identifiers.rs"]
mod test_identifiers;

use std::collections::BTreeSet;

use ipc_port::declaration::{
    IpcCallerAuthorityTier, IpcDeclarationError, IpcFrameBoundFormDescriptor, IpcFrameDirection,
    IpcIdentifier, IpcOperationIdentifier, IpcPresenceConfirmationSurface,
    IpcPrincipalAuthMechanism, MAX_CONTROL_AUTH_TOKEN_BYTES, MAX_IPC_DEADLINE_MILLIS,
    MAX_PRESENCE_NONCE_BYTES, MIN_CONTROL_AUTH_TOKEN_BYTES, MIN_IPC_DEADLINE_MILLIS,
    MIN_PRE_PARSE_FRAME_BYTES, MIN_PRESENCE_NONCE_BYTES,
};

use super::interface::{
    DEFAULT_MAX_INBOUND_FRAME_BYTES, DEFAULT_MAX_INBOUND_QUEUE_DEPTH,
    DEFAULT_MAX_OUTBOUND_FRAME_BYTES, DEFAULT_PRESENCE_CONFIRMATION_TTL_MILLIS,
    DEFAULT_PRESENCE_NONCE_BYTES, DEFAULT_REQUEST_DEADLINE_MILLIS,
    DEFAULT_UNIX_SOCKET_CONCURRENT_CONNECTIONS, DEFAULT_UNIX_SOCKET_ENDPOINT_LABEL,
    DEFAULT_UNIX_SOCKET_PENDING_PRESENCE_NONCES, MAX_UNIX_SOCKET_CONCURRENT_CONNECTIONS,
    MAX_UNIX_SOCKET_PENDING_PRESENCE_NONCES, MIN_UNIX_SOCKET_CONCURRENT_CONNECTIONS,
    MIN_UNIX_SOCKET_PENDING_PRESENCE_NONCES, UNIX_SOCKET_OWNER_ONLY_DIR_MODE,
    UNIX_SOCKET_OWNER_ONLY_FILE_MODE, UnixSocketIpcSettings, UnixSocketIpcSettingsError,
    UnixSocketSettingsSchemaVersion,
};
use super::mock::{
    UnixSocketIpcSettingsConstructorParamsOverrides,
    build_unix_socket_ipc_settings_constructor_params,
};

/// Covers: XA-02@v2, XA-09@v2, BRANCH-TRY-NEW-AUTH-MECHANISM-REFUSES-TIER
/// Contract: try_new refuses UnauthenticatedLocal when paired with ControlPrincipal or ControlPrincipalWithLocalPresence.
/// Arrange: constructor params with UnauthenticatedLocal paired with ControlPrincipal and with ControlPrincipalWithLocalPresence.
/// Act: call UnixSocketIpcSettings::try_new for both pairings.
/// Assert: both return AuthMechanismRefusesAuthorityTier with exact mechanism and tier.
#[test]
fn try_new_refuses_unauthenticated_local_for_control_and_presence_tiers() {
    // Arrange
    let control_params = build_unix_socket_ipc_settings_constructor_params(
        UnixSocketIpcSettingsConstructorParamsOverrides {
            max_caller_authority_tier: Some(IpcCallerAuthorityTier::ControlPrincipal),
            control_auth_mechanism: Some(IpcPrincipalAuthMechanism::UnauthenticatedLocal),
            ..Default::default()
        },
    );
    let presence_params = build_unix_socket_ipc_settings_constructor_params(
        UnixSocketIpcSettingsConstructorParamsOverrides {
            max_caller_authority_tier: Some(
                IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
            ),
            control_auth_mechanism: Some(IpcPrincipalAuthMechanism::UnauthenticatedLocal),
            ..Default::default()
        },
    );

    // Act
    let control_res = UnixSocketIpcSettings::try_new(control_params);
    let presence_res = UnixSocketIpcSettings::try_new(presence_params);

    // Assert
    assert_eq!(
        control_res,
        Err(
            UnixSocketIpcSettingsError::AuthMechanismRefusesAuthorityTier {
                mechanism: IpcPrincipalAuthMechanism::UnauthenticatedLocal,
                tier: IpcCallerAuthorityTier::ControlPrincipal,
            }
        )
    );
    assert_eq!(
        presence_res,
        Err(
            UnixSocketIpcSettingsError::AuthMechanismRefusesAuthorityTier {
                mechanism: IpcPrincipalAuthMechanism::UnauthenticatedLocal,
                tier: IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
            }
        )
    );
}

/// Covers: XA-02@v2, BRANCH-TRY-NEW-TOKEN-LENGTH-POLICY
/// Contract: try_new requires control_auth_token_bytes in 32..=64 iff UserOnlyTokenFile is selected.
/// Arrange: missing token length for UserOnlyTokenFile, below-min (31) and above-max (65) lengths, and unexpected Some(32) for OsPeerCredentials and UnauthenticatedLocal.
/// Act: call UnixSocketIpcSettings::try_new on each invalid configuration.
/// Assert: each case returns the exact expected token-length policy error variant.
#[test]
fn try_new_enforces_control_auth_token_length_policy() {
    // Arrange
    let missing = build_unix_socket_ipc_settings_constructor_params(
        UnixSocketIpcSettingsConstructorParamsOverrides {
            control_auth_mechanism: Some(IpcPrincipalAuthMechanism::UserOnlyTokenFile),
            control_auth_token_bytes: Some(None),
            ..Default::default()
        },
    );
    let too_short = build_unix_socket_ipc_settings_constructor_params(
        UnixSocketIpcSettingsConstructorParamsOverrides {
            control_auth_mechanism: Some(IpcPrincipalAuthMechanism::UserOnlyTokenFile),
            control_auth_token_bytes: Some(Some(31)),
            ..Default::default()
        },
    );
    let too_long = build_unix_socket_ipc_settings_constructor_params(
        UnixSocketIpcSettingsConstructorParamsOverrides {
            control_auth_mechanism: Some(IpcPrincipalAuthMechanism::UserOnlyTokenFile),
            control_auth_token_bytes: Some(Some(65)),
            ..Default::default()
        },
    );
    let unexpected_peer = build_unix_socket_ipc_settings_constructor_params(
        UnixSocketIpcSettingsConstructorParamsOverrides {
            control_auth_mechanism: Some(IpcPrincipalAuthMechanism::OsPeerCredentials),
            control_auth_token_bytes: Some(Some(32)),
            ..Default::default()
        },
    );
    let unexpected_unauth = build_unix_socket_ipc_settings_constructor_params(
        UnixSocketIpcSettingsConstructorParamsOverrides {
            max_caller_authority_tier: Some(IpcCallerAuthorityTier::AnyLocalCaller),
            control_auth_mechanism: Some(IpcPrincipalAuthMechanism::UnauthenticatedLocal),
            control_auth_token_bytes: Some(Some(32)),
            ..Default::default()
        },
    );

    // Act & Assert
    assert_eq!(
        UnixSocketIpcSettings::try_new(missing),
        Err(UnixSocketIpcSettingsError::MissingControlAuthTokenLengthForTokenFile)
    );
    assert_eq!(
        UnixSocketIpcSettings::try_new(too_short),
        Err(
            UnixSocketIpcSettingsError::ControlAuthTokenLengthOutOfRange {
                declared_bytes: 31,
                min_bytes: MIN_CONTROL_AUTH_TOKEN_BYTES,
                max_bytes: MAX_CONTROL_AUTH_TOKEN_BYTES,
            }
        )
    );
    assert_eq!(
        UnixSocketIpcSettings::try_new(too_long),
        Err(
            UnixSocketIpcSettingsError::ControlAuthTokenLengthOutOfRange {
                declared_bytes: 65,
                min_bytes: MIN_CONTROL_AUTH_TOKEN_BYTES,
                max_bytes: MAX_CONTROL_AUTH_TOKEN_BYTES,
            }
        )
    );
    assert_eq!(
        UnixSocketIpcSettings::try_new(unexpected_peer),
        Err(
            UnixSocketIpcSettingsError::UnexpectedControlAuthTokenLengthForMechanism {
                mechanism: IpcPrincipalAuthMechanism::OsPeerCredentials,
            }
        )
    );
    assert_eq!(
        UnixSocketIpcSettings::try_new(unexpected_unauth),
        Err(
            UnixSocketIpcSettingsError::UnexpectedControlAuthTokenLengthForMechanism {
                mechanism: IpcPrincipalAuthMechanism::UnauthenticatedLocal,
            }
        )
    );
}

/// Covers: XA-02@v2, XA-09@v2, BRANCH-TRY-NEW-PRESENCE-NONCE-AND-PENDING-POLICY
/// Contract: try_new requires presence_nonce_bytes (32..=64) and max_pending_presence_nonces (1..=64) iff ControlPrincipalWithLocalPresence is selected.
/// Arrange: missing/out-of-range presence nonce and pending count with escalation, plus unexpected Some values without escalation.
/// Act: call UnixSocketIpcSettings::try_new on each invalid configuration.
/// Assert: each case returns the exact expected presence-policy error variant.
#[test]
fn try_new_enforces_presence_nonce_and_pending_nonce_policy() {
    // Arrange
    let missing_nonce = build_unix_socket_ipc_settings_constructor_params(
        UnixSocketIpcSettingsConstructorParamsOverrides {
            presence_nonce_bytes: Some(None),
            ..Default::default()
        },
    );
    let nonce_too_small = build_unix_socket_ipc_settings_constructor_params(
        UnixSocketIpcSettingsConstructorParamsOverrides {
            presence_nonce_bytes: Some(Some(31)),
            ..Default::default()
        },
    );
    let nonce_too_large = build_unix_socket_ipc_settings_constructor_params(
        UnixSocketIpcSettingsConstructorParamsOverrides {
            presence_nonce_bytes: Some(Some(65)),
            ..Default::default()
        },
    );
    let missing_pending = build_unix_socket_ipc_settings_constructor_params(
        UnixSocketIpcSettingsConstructorParamsOverrides {
            max_pending_presence_nonces: Some(None),
            ..Default::default()
        },
    );
    let pending_zero = build_unix_socket_ipc_settings_constructor_params(
        UnixSocketIpcSettingsConstructorParamsOverrides {
            max_pending_presence_nonces: Some(Some(0)),
            ..Default::default()
        },
    );
    let pending_too_high = build_unix_socket_ipc_settings_constructor_params(
        UnixSocketIpcSettingsConstructorParamsOverrides {
            max_pending_presence_nonces: Some(Some(65)),
            ..Default::default()
        },
    );
    let unexpected_nonce = build_unix_socket_ipc_settings_constructor_params(
        UnixSocketIpcSettingsConstructorParamsOverrides {
            max_caller_authority_tier: Some(IpcCallerAuthorityTier::ControlPrincipal),
            presence_nonce_bytes: Some(Some(32)),
            ..Default::default()
        },
    );
    let unexpected_pending = build_unix_socket_ipc_settings_constructor_params(
        UnixSocketIpcSettingsConstructorParamsOverrides {
            max_caller_authority_tier: Some(IpcCallerAuthorityTier::AnyLocalCaller),
            max_pending_presence_nonces: Some(Some(4)),
            ..Default::default()
        },
    );

    // Act & Assert
    assert_eq!(
        UnixSocketIpcSettings::try_new(missing_nonce),
        Err(UnixSocketIpcSettingsError::MissingPresenceNonceLengthForEscalation)
    );
    assert_eq!(
        UnixSocketIpcSettings::try_new(nonce_too_small),
        Err(UnixSocketIpcSettingsError::PresenceNonceLengthOutOfRange {
            declared_bytes: 31,
            min_bytes: MIN_PRESENCE_NONCE_BYTES,
            max_bytes: MAX_PRESENCE_NONCE_BYTES,
        })
    );
    assert_eq!(
        UnixSocketIpcSettings::try_new(nonce_too_large),
        Err(UnixSocketIpcSettingsError::PresenceNonceLengthOutOfRange {
            declared_bytes: 65,
            min_bytes: MIN_PRESENCE_NONCE_BYTES,
            max_bytes: MAX_PRESENCE_NONCE_BYTES,
        })
    );
    assert_eq!(
        UnixSocketIpcSettings::try_new(missing_pending),
        Err(UnixSocketIpcSettingsError::MissingPendingPresenceNoncesForEscalation)
    );
    assert_eq!(
        UnixSocketIpcSettings::try_new(pending_zero),
        Err(
            UnixSocketIpcSettingsError::PendingPresenceNoncesOutOfRange {
                count: 0,
                min_count: MIN_UNIX_SOCKET_PENDING_PRESENCE_NONCES,
                max_count: MAX_UNIX_SOCKET_PENDING_PRESENCE_NONCES,
            }
        )
    );
    assert_eq!(
        UnixSocketIpcSettings::try_new(pending_too_high),
        Err(
            UnixSocketIpcSettingsError::PendingPresenceNoncesOutOfRange {
                count: 65,
                min_count: MIN_UNIX_SOCKET_PENDING_PRESENCE_NONCES,
                max_count: MAX_UNIX_SOCKET_PENDING_PRESENCE_NONCES,
            }
        )
    );
    assert_eq!(
        UnixSocketIpcSettings::try_new(unexpected_nonce),
        Err(UnixSocketIpcSettingsError::UnexpectedPresenceNonceLengthWithoutEscalation)
    );
    assert_eq!(
        UnixSocketIpcSettings::try_new(unexpected_pending),
        Err(UnixSocketIpcSettingsError::UnexpectedPendingPresenceNoncesWithoutEscalation)
    );
}

/// Covers: XA-01@v2, XA-09@v2, BRANCH-TRY-NEW-CONCURRENT-CONNECTIONS-OUT-OF-RANGE
/// Contract: try_new refuses max_concurrent_connections outside 1..=64 fail-closed.
/// Arrange: params with max_concurrent_connections set to 0 and to 65.
/// Act: call UnixSocketIpcSettings::try_new on both.
/// Assert: both return ConcurrentConnectionsOutOfRange with exact count and bounds.
#[test]
fn try_new_refuses_concurrent_connections_out_of_range() {
    // Arrange
    let zero_conns = build_unix_socket_ipc_settings_constructor_params(
        UnixSocketIpcSettingsConstructorParamsOverrides {
            max_concurrent_connections: Some(0),
            ..Default::default()
        },
    );
    let too_many_conns = build_unix_socket_ipc_settings_constructor_params(
        UnixSocketIpcSettingsConstructorParamsOverrides {
            max_concurrent_connections: Some(65),
            ..Default::default()
        },
    );

    // Act
    let zero_res = UnixSocketIpcSettings::try_new(zero_conns);
    let high_res = UnixSocketIpcSettings::try_new(too_many_conns);

    // Assert
    assert_eq!(
        zero_res,
        Err(
            UnixSocketIpcSettingsError::ConcurrentConnectionsOutOfRange {
                count: 0,
                min_count: MIN_UNIX_SOCKET_CONCURRENT_CONNECTIONS,
                max_count: MAX_UNIX_SOCKET_CONCURRENT_CONNECTIONS,
            }
        )
    );
    assert_eq!(
        high_res,
        Err(
            UnixSocketIpcSettingsError::ConcurrentConnectionsOutOfRange {
                count: 65,
                min_count: MIN_UNIX_SOCKET_CONCURRENT_CONNECTIONS,
                max_count: MAX_UNIX_SOCKET_CONCURRENT_CONNECTIONS,
            }
        )
    );
}

/// Covers: XA-01@v2, XA-02@v2, XA-09@v2, BRANCH-TRY-NEW-DECLARATION-REFUSAL
/// Contract: try_new delegates endpoint-label and plan-parameter validation to ipc_port::declaration and wraps IpcDeclarationError unchanged.
/// Arrange: params with traversal endpoint label, out-of-range inbound frame bound, and out-of-range deadline.
/// Act: call UnixSocketIpcSettings::try_new on each.
/// Assert: each returns UnixSocketIpcSettingsError::Declaration wrapping the exact upstream IpcDeclarationError.
#[test]
fn try_new_propagates_declaration_errors_unchanged() {
    // Arrange
    let bad_label = build_unix_socket_ipc_settings_constructor_params(
        UnixSocketIpcSettingsConstructorParamsOverrides {
            endpoint_label: Some("daemon..ipc".to_owned()),
            ..Default::default()
        },
    );
    let bad_frame = build_unix_socket_ipc_settings_constructor_params(
        UnixSocketIpcSettingsConstructorParamsOverrides {
            max_inbound_frame_bytes: Some(128),
            ..Default::default()
        },
    );
    let bad_deadline = build_unix_socket_ipc_settings_constructor_params(
        UnixSocketIpcSettingsConstructorParamsOverrides {
            request_deadline_millis: Some(99),
            ..Default::default()
        },
    );

    // Act & Assert
    assert_eq!(
        UnixSocketIpcSettings::try_new(bad_label),
        Err(UnixSocketIpcSettingsError::Declaration(
            IpcDeclarationError::EndpointLabelTraversalRefused
        ))
    );
    assert_eq!(
        UnixSocketIpcSettings::try_new(bad_frame),
        Err(UnixSocketIpcSettingsError::Declaration(
            IpcDeclarationError::FrameBoundOutOfRange {
                direction: IpcFrameDirection::Inbound,
                bound_bytes: 128,
                min_bytes: MIN_PRE_PARSE_FRAME_BYTES,
                max_bytes: ipc_port::declaration::MAX_PRE_PARSE_FRAME_BYTES,
            }
        ))
    );
    assert_eq!(
        UnixSocketIpcSettings::try_new(bad_deadline),
        Err(UnixSocketIpcSettingsError::Declaration(
            IpcDeclarationError::RequestDeadlineOutOfRange {
                deadline_millis: 99,
                min_millis: MIN_IPC_DEADLINE_MILLIS,
                max_millis: MAX_IPC_DEADLINE_MILLIS,
            }
        ))
    );
}

/// Covers: XA-01@v2, XA-02@v2, XA-09@v2, BRANCH-TRY-NEW-VALID
/// Contract: try_new seals valid parameters and every read-only accessor returns exact admitted values plus fixed UnixSocket and owner-only modes.
/// Arrange: default valid constructor params for ControlPrincipalWithLocalPresence with UserOnlyTokenFile.
/// Act: call UnixSocketIpcSettings::try_new and inspect all 17 accessors.
/// Assert: every accessor returns the exact admitted value, member_id is UnixSocket, and POSIX modes are 0o600 / 0o700.
#[test]
fn try_new_valid_exposes_exact_values_and_owner_only_posix_modes() {
    // Arrange
    let params = build_unix_socket_ipc_settings_constructor_params(
        UnixSocketIpcSettingsConstructorParamsOverrides {
            control_auth_mechanism: Some(IpcPrincipalAuthMechanism::UserOnlyTokenFile),
            ..Default::default()
        },
    );

    // Act
    let settings = UnixSocketIpcSettings::try_new(params);

    // Assert
    let Ok(settings) = settings else {
        panic!("expected valid settings construction");
    };
    assert_eq!(settings.member_id(), IpcIdentifier::UnixSocket);
    assert_eq!(
        settings.schema_version(),
        UnixSocketSettingsSchemaVersion::V1
    );
    assert_eq!(
        settings.endpoint_label().as_str(),
        DEFAULT_UNIX_SOCKET_ENDPOINT_LABEL
    );
    assert_eq!(
        settings.frame_bound(),
        IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
            max_inbound_frame_bytes: DEFAULT_MAX_INBOUND_FRAME_BYTES,
            max_outbound_frame_bytes: DEFAULT_MAX_OUTBOUND_FRAME_BYTES,
            max_inbound_queue_depth: DEFAULT_MAX_INBOUND_QUEUE_DEPTH,
        }
    );
    assert_eq!(
        settings.plan_parameters().endpoint_label(),
        settings.endpoint_label()
    );
    assert_eq!(
        settings.max_caller_authority_tier(),
        IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence
    );
    assert_eq!(
        settings.control_auth_mechanism(),
        IpcPrincipalAuthMechanism::UserOnlyTokenFile
    );
    assert_eq!(settings.control_auth_token_bytes(), Some(32));
    assert_eq!(
        settings.allowed_operations().len(),
        IpcOperationIdentifier::ALL.len()
    );
    assert_eq!(
        settings.required_presence_surfaces(),
        &IpcPresenceConfirmationSurface::ALL
            .into_iter()
            .collect::<BTreeSet<_>>()
    );
    assert_eq!(
        settings.presence_nonce_bytes(),
        Some(DEFAULT_PRESENCE_NONCE_BYTES)
    );
    assert_eq!(
        settings.presence_ttl_millis(),
        Some(DEFAULT_PRESENCE_CONFIRMATION_TTL_MILLIS)
    );
    assert_eq!(
        settings.max_pending_presence_nonces(),
        Some(DEFAULT_UNIX_SOCKET_PENDING_PRESENCE_NONCES)
    );
    assert_eq!(
        settings.request_deadline_millis(),
        DEFAULT_REQUEST_DEADLINE_MILLIS
    );
    assert_eq!(
        settings.max_concurrent_connections(),
        DEFAULT_UNIX_SOCKET_CONCURRENT_CONNECTIONS
    );
    assert_eq!(
        settings.socket_file_mode(),
        UNIX_SOCKET_OWNER_ONLY_FILE_MODE
    );
    assert_eq!(settings.socket_dir_mode(), UNIX_SOCKET_OWNER_ONLY_DIR_MODE);
}
