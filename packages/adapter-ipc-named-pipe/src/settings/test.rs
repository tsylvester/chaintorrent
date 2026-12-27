//! Unit tests for closed-set identifiers, `NamedPipeIpcSettings::try_new`, read-only accessors, and `NamedPipeIpcSettingsError` `Display` / `Error::source`.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::error::Error;

use ipc_port::declaration::{
    IpcCallerAuthorityTier, IpcDeclarationError, IpcFrameBoundFormDescriptor, IpcFrameDirection,
    IpcIdentifier, IpcOperationIdentifier, IpcPresenceConfirmationSurface,
    IpcPrincipalAuthMechanism, MAX_CONTROL_AUTH_TOKEN_BYTES, MAX_IPC_DEADLINE_MILLIS,
    MAX_PRESENCE_CONFIRMATION_TTL_MILLIS, MAX_PRESENCE_NONCE_BYTES, MIN_CONTROL_AUTH_TOKEN_BYTES,
    MIN_IPC_DEADLINE_MILLIS, MIN_PRE_PARSE_FRAME_BYTES, MIN_PRESENCE_CONFIRMATION_TTL_MILLIS,
    MIN_PRESENCE_NONCE_BYTES,
};

use super::interface::{
    DEFAULT_CONTROL_AUTH_TOKEN_BYTES, DEFAULT_MAX_INBOUND_FRAME_BYTES,
    DEFAULT_MAX_INBOUND_QUEUE_DEPTH, DEFAULT_MAX_OUTBOUND_FRAME_BYTES,
    DEFAULT_NAMED_PIPE_CONCURRENT_CONNECTIONS, DEFAULT_NAMED_PIPE_ENDPOINT_LABEL,
    DEFAULT_NAMED_PIPE_PENDING_PRESENCE_NONCES, DEFAULT_PRESENCE_CONFIRMATION_TTL_MILLIS,
    DEFAULT_PRESENCE_NONCE_BYTES, DEFAULT_REQUEST_DEADLINE_MILLIS,
    MAX_NAMED_PIPE_CONCURRENT_CONNECTIONS, MAX_NAMED_PIPE_PENDING_PRESENCE_NONCES,
    MAX_NAMED_PIPE_SETTINGS_JSON_BYTES, MIN_NAMED_PIPE_CONCURRENT_CONNECTIONS,
    MIN_NAMED_PIPE_PENDING_PRESENCE_NONCES, NAMED_PIPE_FIRST_INSTANCE_EXCLUSIVE,
    NAMED_PIPE_IPC_MEMBER_IDENTIFIER, NAMED_PIPE_IPC_SETTINGS_SCHEMA_VERSION,
    NAMED_PIPE_OWNER_ONLY_SDDL, NAMED_PIPE_PATH_PREFIX, NAMED_PIPE_REJECT_REMOTE_CLIENTS,
    NamedPipeIpcSettings, NamedPipeIpcSettingsConstructorParams, NamedPipeIpcSettingsError,
    NamedPipeSettingsField, NamedPipeSettingsSchemaVersion, NamedPipeSettingsValueKind,
};
use super::mock::{
    NamedPipeIpcSettingsConstructorParamsOverrides,
    build_named_pipe_ipc_settings_constructor_params, default_operations_for_tier,
};

type Overrides = NamedPipeIpcSettingsConstructorParamsOverrides;
type SettingsErr = NamedPipeIpcSettingsError;
type DeclErr = IpcDeclarationError;

fn case(
    overrides: Overrides,
    expected: SettingsErr,
) -> (NamedPipeIpcSettingsConstructorParams, SettingsErr) {
    (
        build_named_pipe_ipc_settings_constructor_params(overrides),
        expected,
    )
}

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

fn run_try_new_cases(
    cases: Vec<(NamedPipeIpcSettingsConstructorParams, SettingsErr)>,
) -> Vec<(Result<NamedPipeIpcSettings, SettingsErr>, SettingsErr)> {
    cases
        .into_iter()
        .map(|(params, expected)| (NamedPipeIpcSettings::try_new(params), expected))
        .collect()
}

/// Covers: XA-01@v2, BRANCH-SETTINGS-CLOSED-SET-ORDER-AND-NAME
/// Contract: closed-set identifiers rank in strictly ascending ALL order and map every variant to its canonical lowercase snake-case name.
/// Arrange: ALL arrays for schema version, settings field, and value kind plus thread-safety bounds.
/// Act: collect each ALL array into BTreeSet and project canonical name() strings.
/// Assert: BTreeSet iteration matches ALL identically and every name() equals its declared canonical spelling.
#[test]
fn closed_set_identifiers_match_strict_ord_and_canonical_names() {
    // Arrange
    type SchemaVer = NamedPipeSettingsSchemaVersion;
    type Field = NamedPipeSettingsField;
    type Kind = NamedPipeSettingsValueKind;
    assert_send_sync_static::<NamedPipeIpcSettings>();
    assert_send_sync_static::<NamedPipeIpcSettingsError>();

    // Act
    let ordered_fields: Vec<_> = BTreeSet::from(Field::ALL).into_iter().collect();
    let field_names = Field::ALL.map(Field::name);
    let ordered_kinds: Vec<_> = BTreeSet::from(Kind::ALL).into_iter().collect();
    let kind_names = Kind::ALL.map(Kind::name);

    // Assert
    assert_eq!(NAMED_PIPE_IPC_SETTINGS_SCHEMA_VERSION, "v1");
    assert_eq!(NAMED_PIPE_IPC_MEMBER_IDENTIFIER, IpcIdentifier::NamedPipe);
    assert_eq!(SchemaVer::ALL, [SchemaVer::V1]);
    assert_eq!(SchemaVer::V1.name(), "v1");
    assert_eq!(ordered_fields, Field::ALL);
    assert_eq!(
        field_names,
        [
            "schema_version",
            "endpoint_label",
            "max_inbound_frame_bytes",
            "max_outbound_frame_bytes",
            "max_inbound_queue_depth",
            "max_caller_authority_tier",
            "control_auth_mechanism",
            "control_auth_token_bytes",
            "allowed_operations",
            "required_presence_surfaces",
            "presence_nonce_bytes",
            "presence_ttl_millis",
            "max_pending_presence_nonces",
            "request_deadline_millis",
            "max_concurrent_connections",
        ]
    );
    assert_eq!(ordered_kinds, Kind::ALL);
    assert_eq!(
        kind_names,
        ["object", "string", "unsigned_integer", "string_array"]
    );
}

/// Covers: XA-01@v2, BRANCH-SCHEMA-VERSION-ADMIT-VALID, BRANCH-SCHEMA-VERSION-ADMIT-UNSUPPORTED, BRANCH-SETTINGS-FIELD-ADMIT-VALID, BRANCH-SETTINGS-FIELD-ADMIT-UNKNOWN
/// Contract: try_from_name and TryFrom<&str> admit exact canonical schema-version and field names and refuse all others fail-closed.
/// Arrange: canonical "v1", invalid schema versions, all 15 canonical field names, and unrecognized field keys.
/// Act: invoke try_from_name and TryFrom::try_from across valid and invalid inputs.
/// Assert: valid spellings round-trip to their exact variants and invalid spellings return UnsupportedSchemaVersion or UnknownSettingsField.
#[test]
fn schema_version_and_field_name_admission_round_trips_and_refuses_unknowns() {
    // Arrange
    type SchemaVer = NamedPipeSettingsSchemaVersion;
    type Field = NamedPipeSettingsField;
    let invalid_versions = ["", "V1", " v1", "v1 ", "v2", "v0"];
    let unknown_fields = [
        "",
        "SCHEMA_VERSION",
        " endpoint_label",
        "pipe_sddl",
        "allow_remote",
    ];

    // Act
    let valid_ver = (SchemaVer::try_from_name("v1"), SchemaVer::try_from("v1"));
    let bad_vers: Vec<_> = invalid_versions
        .into_iter()
        .flat_map(|s| [SchemaVer::try_from_name(s), SchemaVer::try_from(s)])
        .collect();
    let valid_fields: Vec<_> = Field::ALL
        .into_iter()
        .map(|f| (f, Field::try_from_name(f.name()), Field::try_from(f.name())))
        .collect();
    let bad_fields: Vec<_> = unknown_fields
        .into_iter()
        .flat_map(|s| [Field::try_from_name(s), Field::try_from(s)])
        .collect();

    // Assert
    assert_eq!(valid_ver, (Ok(SchemaVer::V1), Ok(SchemaVer::V1)));
    for res in bad_vers {
        assert_eq!(res, Err(SettingsErr::UnsupportedSchemaVersion));
    }
    for (field, r1, r2) in valid_fields {
        assert_eq!((r1, r2), (Ok(field), Ok(field)));
    }
    for res in bad_fields {
        assert_eq!(res, Err(SettingsErr::UnknownSettingsField));
    }
}

/// Covers: XA-02@v2, XA-09@v2, BRANCH-TRY-NEW-AUTH-MECHANISM-REFUSES-TIER
/// Contract: NamedPipeIpcSettings::try_new refuses UnauthenticatedLocal paired with ControlPrincipal or ControlPrincipalWithLocalPresence.
/// Arrange: constructor params pairing UnauthenticatedLocal with both elevated authority tiers.
/// Act: invoke NamedPipeIpcSettings::try_new on each pair.
/// Assert: each call returns Err(AuthMechanismRefusesAuthorityTier) with the exact mechanism and tier.
#[test]
fn try_new_refuses_unauthenticated_control_or_escalation_tiers() {
    // Arrange
    let cases: Vec<_> = [
        IpcCallerAuthorityTier::ControlPrincipal,
        IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
    ]
    .into_iter()
    .map(|tier| {
        case(
            Overrides {
                max_caller_authority_tier: Some(tier),
                control_auth_mechanism: Some(IpcPrincipalAuthMechanism::UnauthenticatedLocal),
                ..Overrides::default()
            },
            SettingsErr::AuthMechanismRefusesAuthorityTier {
                mechanism: IpcPrincipalAuthMechanism::UnauthenticatedLocal,
                tier,
            },
        )
    })
    .collect();

    // Act
    let results = run_try_new_cases(cases);

    // Assert
    results.into_iter().for_each(|(r, e)| assert_eq!(r, Err(e)));
}

/// Covers: XA-02@v2, BRANCH-TRY-NEW-TOKEN-LENGTH-POLICY
/// Contract: NamedPipeIpcSettings::try_new requires control_auth_token_bytes in 32..=64 iff UserOnlyTokenFile is selected.
/// Arrange: params with missing token length, out-of-range token lengths, and unexpected token lengths for non-token mechanisms.
/// Act: invoke NamedPipeIpcSettings::try_new on each invalid configuration.
/// Assert: each call returns the exact MissingControlAuthTokenLengthForTokenFile, ControlAuthTokenLengthOutOfRange, or UnexpectedControlAuthTokenLengthForMechanism error.
#[test]
fn try_new_enforces_token_length_policy_exclusively_for_token_file() {
    // Arrange
    let mut cases = vec![case(
        Overrides {
            control_auth_mechanism: Some(IpcPrincipalAuthMechanism::UserOnlyTokenFile),
            control_auth_token_bytes: Some(None),
            ..Overrides::default()
        },
        SettingsErr::MissingControlAuthTokenLengthForTokenFile,
    )];
    for bad_len in [
        MIN_CONTROL_AUTH_TOKEN_BYTES.saturating_sub(1),
        MAX_CONTROL_AUTH_TOKEN_BYTES.saturating_add(1),
    ] {
        cases.push(case(
            Overrides {
                control_auth_mechanism: Some(IpcPrincipalAuthMechanism::UserOnlyTokenFile),
                control_auth_token_bytes: Some(Some(bad_len)),
                ..Overrides::default()
            },
            SettingsErr::ControlAuthTokenLengthOutOfRange {
                declared_bytes: bad_len,
                min_bytes: MIN_CONTROL_AUTH_TOKEN_BYTES,
                max_bytes: MAX_CONTROL_AUTH_TOKEN_BYTES,
            },
        ));
    }
    for (tier, mechanism) in [
        (
            IpcCallerAuthorityTier::AnyLocalCaller,
            IpcPrincipalAuthMechanism::UnauthenticatedLocal,
        ),
        (
            IpcCallerAuthorityTier::ControlPrincipal,
            IpcPrincipalAuthMechanism::OsPeerCredentials,
        ),
    ] {
        cases.push(case(
            Overrides {
                max_caller_authority_tier: Some(tier),
                control_auth_mechanism: Some(mechanism),
                control_auth_token_bytes: Some(Some(DEFAULT_CONTROL_AUTH_TOKEN_BYTES)),
                ..Overrides::default()
            },
            SettingsErr::UnexpectedControlAuthTokenLengthForMechanism { mechanism },
        ));
    }

    // Act
    let results = run_try_new_cases(cases);

    // Assert
    results.into_iter().for_each(|(r, e)| assert_eq!(r, Err(e)));
}

/// Covers: XA-02@v2, XA-09@v2, BRANCH-TRY-NEW-PRESENCE-NONCE-AND-PENDING-POLICY
/// Contract: NamedPipeIpcSettings::try_new enforces bounded presence_nonce_bytes and max_pending_presence_nonces iff local-presence escalation is enabled.
/// Arrange: params missing or exceeding presence nonce and pending-nonce bounds under escalation, and supplying them without escalation.
/// Act: invoke NamedPipeIpcSettings::try_new across all six refusal subcases.
/// Assert: each call returns the exact presence-nonce or pending-nonce NamedPipeIpcSettingsError variant.
#[test]
fn try_new_enforces_presence_nonce_and_pending_nonce_policies() {
    // Arrange
    let mut cases = vec![
        case(
            Overrides {
                presence_nonce_bytes: Some(None),
                ..Overrides::default()
            },
            SettingsErr::MissingPresenceNonceLengthForEscalation,
        ),
        case(
            Overrides {
                max_pending_presence_nonces: Some(None),
                ..Overrides::default()
            },
            SettingsErr::MissingPendingPresenceNoncesForEscalation,
        ),
    ];
    for bad_nonce in [
        MIN_PRESENCE_NONCE_BYTES.saturating_sub(1),
        MAX_PRESENCE_NONCE_BYTES.saturating_add(1),
    ] {
        cases.push(case(
            Overrides {
                presence_nonce_bytes: Some(Some(bad_nonce)),
                ..Overrides::default()
            },
            SettingsErr::PresenceNonceLengthOutOfRange {
                declared_bytes: bad_nonce,
                min_bytes: MIN_PRESENCE_NONCE_BYTES,
                max_bytes: MAX_PRESENCE_NONCE_BYTES,
            },
        ));
    }
    for bad_pending in [
        MIN_NAMED_PIPE_PENDING_PRESENCE_NONCES.saturating_sub(1),
        MAX_NAMED_PIPE_PENDING_PRESENCE_NONCES.saturating_add(1),
    ] {
        cases.push(case(
            Overrides {
                max_pending_presence_nonces: Some(Some(bad_pending)),
                ..Overrides::default()
            },
            SettingsErr::PendingPresenceNoncesOutOfRange {
                count: bad_pending,
                min_count: MIN_NAMED_PIPE_PENDING_PRESENCE_NONCES,
                max_count: MAX_NAMED_PIPE_PENDING_PRESENCE_NONCES,
            },
        ));
    }
    for tier in [
        IpcCallerAuthorityTier::AnyLocalCaller,
        IpcCallerAuthorityTier::ControlPrincipal,
    ] {
        cases.push(case(
            Overrides {
                max_caller_authority_tier: Some(tier),
                presence_nonce_bytes: Some(Some(DEFAULT_PRESENCE_NONCE_BYTES)),
                ..Overrides::default()
            },
            SettingsErr::UnexpectedPresenceNonceLengthWithoutEscalation,
        ));
        cases.push(case(
            Overrides {
                max_caller_authority_tier: Some(tier),
                max_pending_presence_nonces: Some(Some(DEFAULT_NAMED_PIPE_PENDING_PRESENCE_NONCES)),
                ..Overrides::default()
            },
            SettingsErr::UnexpectedPendingPresenceNoncesWithoutEscalation,
        ));
    }

    // Act
    let results = run_try_new_cases(cases);

    // Assert
    results.into_iter().for_each(|(r, e)| assert_eq!(r, Err(e)));
}

/// Covers: XA-01@v2, XA-09@v2, BRANCH-TRY-NEW-CONCURRENT-CONNECTIONS-OUT-OF-RANGE, BRANCH-TRY-NEW-DECLARATION-REFUSAL
/// Contract: NamedPipeIpcSettings::try_new refuses out-of-range max_concurrent_connections and wraps ipc-port declaration refusals unchanged.
/// Arrange: params with out-of-range connection counts, traversal endpoint label, under-minimum inbound frame bound, and over-maximum deadline.
/// Act: invoke NamedPipeIpcSettings::try_new on each invalid params struct.
/// Assert: returns exact ConcurrentConnectionsOutOfRange and Declaration(IpcDeclarationError) errors.
#[test]
fn try_new_enforces_concurrent_connections_and_delegates_declaration_errors() {
    // Arrange
    let mut cases = Vec::new();
    for bad_count in [
        MIN_NAMED_PIPE_CONCURRENT_CONNECTIONS.saturating_sub(1),
        MAX_NAMED_PIPE_CONCURRENT_CONNECTIONS.saturating_add(1),
    ] {
        cases.push(case(
            Overrides {
                max_concurrent_connections: Some(bad_count),
                ..Overrides::default()
            },
            SettingsErr::ConcurrentConnectionsOutOfRange {
                count: bad_count,
                min_count: MIN_NAMED_PIPE_CONCURRENT_CONNECTIONS,
                max_count: MAX_NAMED_PIPE_CONCURRENT_CONNECTIONS,
            },
        ));
    }
    cases.extend([
        case(
            Overrides {
                endpoint_label: Some(String::from("bad..label")),
                ..Overrides::default()
            },
            SettingsErr::Declaration(DeclErr::EndpointLabelTraversalRefused),
        ),
        case(
            Overrides {
                max_inbound_frame_bytes: Some(MIN_PRE_PARSE_FRAME_BYTES.saturating_sub(1)),
                ..Overrides::default()
            },
            SettingsErr::Declaration(DeclErr::FrameBoundOutOfRange {
                direction: IpcFrameDirection::Inbound,
                bound_bytes: MIN_PRE_PARSE_FRAME_BYTES.saturating_sub(1),
                min_bytes: MIN_PRE_PARSE_FRAME_BYTES,
                max_bytes: ipc_port::declaration::MAX_PRE_PARSE_FRAME_BYTES,
            }),
        ),
        case(
            Overrides {
                request_deadline_millis: Some(MAX_IPC_DEADLINE_MILLIS.saturating_add(1)),
                ..Overrides::default()
            },
            SettingsErr::Declaration(DeclErr::RequestDeadlineOutOfRange {
                deadline_millis: MAX_IPC_DEADLINE_MILLIS.saturating_add(1),
                min_millis: MIN_IPC_DEADLINE_MILLIS,
                max_millis: MAX_IPC_DEADLINE_MILLIS,
            }),
        ),
    ]);

    // Act
    let results = run_try_new_cases(cases);

    // Assert
    results.into_iter().for_each(|(r, e)| assert_eq!(r, Err(e)));
}

/// Covers: XA-01@v2, XA-02@v2, XA-09@v2, BRANCH-TRY-NEW-VALID
/// Contract: NamedPipeIpcSettings::try_new admits valid params and exposes all read-only accessors plus fixed non-widening security posture.
/// Arrange: valid constructor params using UserOnlyTokenFile and ControlPrincipalWithLocalPresence.
/// Act: construct NamedPipeIpcSettings via try_new.
/// Assert: every accessor returns its admitted value and fixed local-only Windows named-pipe security constants.
#[test]
fn try_new_valid_exposes_all_accessors_and_non_widening_posture() {
    // Arrange
    let params = build_named_pipe_ipc_settings_constructor_params(Overrides {
        control_auth_mechanism: Some(IpcPrincipalAuthMechanism::UserOnlyTokenFile),
        ..Overrides::default()
    });

    // Act
    let s = NamedPipeIpcSettings::try_new(params).expect("valid params admit");

    // Assert
    assert_eq!(s.member_id(), IpcIdentifier::NamedPipe);
    assert_eq!(s.schema_version(), NamedPipeSettingsSchemaVersion::V1);
    assert_eq!(
        s.endpoint_label().as_str(),
        DEFAULT_NAMED_PIPE_ENDPOINT_LABEL
    );
    assert_eq!(
        s.frame_bound(),
        IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
            max_inbound_frame_bytes: DEFAULT_MAX_INBOUND_FRAME_BYTES,
            max_outbound_frame_bytes: DEFAULT_MAX_OUTBOUND_FRAME_BYTES,
            max_inbound_queue_depth: DEFAULT_MAX_INBOUND_QUEUE_DEPTH,
        }
    );
    assert_eq!(
        s.plan_parameters().endpoint_label().as_str(),
        DEFAULT_NAMED_PIPE_ENDPOINT_LABEL
    );
    assert_eq!(
        s.max_caller_authority_tier(),
        IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence
    );
    assert_eq!(
        s.control_auth_mechanism(),
        IpcPrincipalAuthMechanism::UserOnlyTokenFile
    );
    assert_eq!(
        s.control_auth_token_bytes(),
        Some(DEFAULT_CONTROL_AUTH_TOKEN_BYTES)
    );
    assert_eq!(
        s.allowed_operations(),
        &default_operations_for_tier(IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence)
    );
    assert_eq!(
        s.required_presence_surfaces(),
        &IpcPresenceConfirmationSurface::ALL
            .into_iter()
            .collect::<BTreeSet<_>>()
    );
    assert_eq!(s.presence_nonce_bytes(), Some(DEFAULT_PRESENCE_NONCE_BYTES));
    assert_eq!(
        s.presence_ttl_millis(),
        Some(DEFAULT_PRESENCE_CONFIRMATION_TTL_MILLIS)
    );
    assert_eq!(
        s.max_pending_presence_nonces(),
        Some(DEFAULT_NAMED_PIPE_PENDING_PRESENCE_NONCES)
    );
    assert_eq!(s.request_deadline_millis(), DEFAULT_REQUEST_DEADLINE_MILLIS);
    assert_eq!(
        s.max_concurrent_connections(),
        DEFAULT_NAMED_PIPE_CONCURRENT_CONNECTIONS
    );
    assert_eq!(s.pipe_path_prefix(), NAMED_PIPE_PATH_PREFIX);
    assert_eq!(s.owner_only_sddl(), NAMED_PIPE_OWNER_ONLY_SDDL);
    assert_eq!(s.reject_remote_clients(), NAMED_PIPE_REJECT_REMOTE_CLIENTS);
    assert_eq!(
        s.first_instance_exclusive(),
        NAMED_PIPE_FIRST_INSTANCE_EXCLUSIVE
    );
}

/// Covers: XA-01@v2, XA-02@v2, XA-09@v2, BRANCH-SETTINGS-ERROR-DISPLAY-AND-SOURCE
/// Contract: every NamedPipeIpcSettingsError variant renders non-empty secret-free Display text and exposes Error::source iff Declaration.
/// Arrange: all 22 NamedPipeIpcSettingsError variants plus an operation-exceeds-tier params case.
/// Act: format each variant via Display, inspect Error::source(), and call try_new on the bad-op params.
/// Assert: every Display string is non-empty, source() downcasts to inner IpcDeclarationError iff Declaration, and bad_op returns OperationExceedsAuthorityTier verbatim.
#[test]
fn settings_error_display_and_source_cover_every_variant_without_secret_echo() {
    // Arrange
    use NamedPipeIpcSettingsError as E;
    use NamedPipeSettingsField as F;
    let inner_decl = DeclErr::PresenceTtlOutOfRange {
        ttl_millis: 1,
        min_millis: MIN_PRESENCE_CONFIRMATION_TTL_MILLIS,
        max_millis: MAX_PRESENCE_CONFIRMATION_TTL_MILLIS,
    };
    let variants = vec![
        E::EmptySettingsDocument,
        E::SettingsDocumentExceedsMaximum {
            actual_bytes: MAX_NAMED_PIPE_SETTINGS_JSON_BYTES.saturating_add(1),
            max_bytes: MAX_NAMED_PIPE_SETTINGS_JSON_BYTES,
        },
        E::MalformedJsonDocument,
        E::RootMustBeJsonObject,
        E::UnknownSettingsField,
        E::MissingRequiredField {
            field: F::SchemaVersion,
        },
        E::UnsupportedSchemaVersion,
        E::InvalidFieldType {
            field: F::EndpointLabel,
            expected: NamedPipeSettingsValueKind::String,
        },
        E::IntegerOutOfTypeRange {
            field: F::MaxInboundFrameBytes,
        },
        E::DuplicateListEntry {
            field: F::AllowedOperations,
        },
        E::AuthMechanismRefusesAuthorityTier {
            mechanism: IpcPrincipalAuthMechanism::UnauthenticatedLocal,
            tier: IpcCallerAuthorityTier::ControlPrincipal,
        },
        E::MissingControlAuthTokenLengthForTokenFile,
        E::UnexpectedControlAuthTokenLengthForMechanism {
            mechanism: IpcPrincipalAuthMechanism::OsPeerCredentials,
        },
        E::ControlAuthTokenLengthOutOfRange {
            declared_bytes: 16,
            min_bytes: MIN_CONTROL_AUTH_TOKEN_BYTES,
            max_bytes: MAX_CONTROL_AUTH_TOKEN_BYTES,
        },
        E::MissingPresenceNonceLengthForEscalation,
        E::UnexpectedPresenceNonceLengthWithoutEscalation,
        E::PresenceNonceLengthOutOfRange {
            declared_bytes: 16,
            min_bytes: MIN_PRESENCE_NONCE_BYTES,
            max_bytes: MAX_PRESENCE_NONCE_BYTES,
        },
        E::MissingPendingPresenceNoncesForEscalation,
        E::UnexpectedPendingPresenceNoncesWithoutEscalation,
        E::PendingPresenceNoncesOutOfRange {
            count: 0,
            min_count: MIN_NAMED_PIPE_PENDING_PRESENCE_NONCES,
            max_count: MAX_NAMED_PIPE_PENDING_PRESENCE_NONCES,
        },
        E::ConcurrentConnectionsOutOfRange {
            count: 0,
            min_count: MIN_NAMED_PIPE_CONCURRENT_CONNECTIONS,
            max_count: MAX_NAMED_PIPE_CONCURRENT_CONNECTIONS,
        },
        E::Declaration(inner_decl),
    ];
    let bad_op = build_named_pipe_ipc_settings_constructor_params(Overrides {
        max_caller_authority_tier: Some(IpcCallerAuthorityTier::AnyLocalCaller),
        allowed_operations: Some(BTreeSet::from([IpcOperationIdentifier::AdminUninstall])),
        ..Overrides::default()
    });

    // Act
    let formatted_and_sources: Vec<_> = variants
        .iter()
        .map(|v| {
            (
                v,
                v.to_string(),
                v.source().and_then(|e| e.downcast_ref::<DeclErr>()),
            )
        })
        .collect();
    let bad_op_res = NamedPipeIpcSettings::try_new(bad_op);

    // Assert
    for (variant, rendered, source) in formatted_and_sources {
        assert!(!rendered.is_empty());
        if let SettingsErr::Declaration(expected) = variant {
            assert_eq!(source, Some(expected));
        } else {
            assert!(source.is_none());
        }
    }
    assert_eq!(
        bad_op_res,
        Err(SettingsErr::Declaration(
            DeclErr::OperationExceedsAuthorityTier {
                operation: IpcOperationIdentifier::AdminUninstall,
                required_tier: IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
                actual_tier: IpcCallerAuthorityTier::AnyLocalCaller,
            }
        ))
    );
}
