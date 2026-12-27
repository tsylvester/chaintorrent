//! Unit tests covering static Unix domain socket declaration constants, pre-fold entropy refusal branches, and non-escalating `build_unix_socket_ipc_declaration` assembly.

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use entropy_port::declaration::{
    EntropyDeclarationConstructorParamsOverrides, EntropyDeclarationError, EntropyDrawBounds,
    EntropyDrawBoundsConstructorParams, EntropyIdentifier, build_entropy_declaration,
};
use ipc_port::declaration::{
    IpcCallerAuthorityTier, IpcControlPrincipalFormDescriptor, IpcCrossSlotRelation,
    IpcFrameDirection, IpcFrameEnvelopeFormDescriptor, IpcIdentifier, IpcPrincipalAuthMechanism,
    IpcSupplyChainThreatKind,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::settings::{
    UNIX_SOCKET_IPC_MEMBER_IDENTIFIER, UNIX_SOCKET_OWNER_ONLY_DIR_MODE,
    UNIX_SOCKET_OWNER_ONLY_FILE_MODE, UnixSocketIpcSettingsOverrides,
    build_unix_socket_ipc_settings,
};

use super::{
    UNIX_SOCKET_CAN_RAISE_RUNTIME_REFUSAL, UNIX_SOCKET_COUNTERED_THREATS,
    UNIX_SOCKET_INNER_ENTROPY_IDENTIFIER, UNIX_SOCKET_IPC_IDENTIFIER,
    UNIX_SOCKET_OUTPUT_INHERITANCE_RULES, UNIX_SOCKET_PERFORMS_IRREVERSIBLE_EFFECT,
    UNIX_SOCKET_REFUSAL_CAN_FOLLOW_OWN_EFFECT, UNIX_SOCKET_REQUIRED_CORRELATION_ID_BYTES,
    UNIX_SOCKET_REQUIRED_CROSS_SLOT_RELATIONS, UNIX_SOCKET_SUPPORTED_IDEMPOTENCY_SCOPES,
    UNIX_SOCKET_SUPPORTED_PRINCIPAL_ID_FORMS, UnixSocketInnerEntropySelection,
    UnixSocketIpcDeclarationDepsOverrides, UnixSocketIpcDeclarationError,
    UnixSocketIpcDeclarationParamsOverrides, UnixSocketIpcDeclarationPayloadOverrides,
    build_unix_socket_ipc_declaration, build_unix_socket_ipc_declaration_deps,
    build_unix_socket_ipc_declaration_params, build_unix_socket_ipc_declaration_payload,
};

/// Covers: XA-01@v2, XA-02@v2, XA-09@v2, BRANCH-DECL-BUNDLE-ACCESSORS-AND-ORDER
/// Contract: static Unix domain socket declaration constants match documented member policy and UNIX_SOCKET_OUTPUT_INHERITANCE_RULES is strictly ascending under Ord.
/// Arrange: inspect all static declaration constants and pairwise adjacent rules in UNIX_SOCKET_OUTPUT_INHERITANCE_RULES.
/// Act: compare each constant against its upstream definition and check strict Ord ascent across all 9 rules.
/// Assert: every constant equals its documented value and every adjacent pair in UNIX_SOCKET_OUTPUT_INHERITANCE_RULES satisfies left < right.
#[test]
fn constants_match_documented_policy_and_strict_ord_order() {
    // Arrange
    let rules = UNIX_SOCKET_OUTPUT_INHERITANCE_RULES;

    // Act
    let strictly_ascending = rules.windows(2).all(|pair| pair[0] < pair[1]);
    let unique_rules: BTreeSet<_> = rules.into_iter().collect();

    // Assert
    assert_eq!(UNIX_SOCKET_IPC_IDENTIFIER, IpcIdentifier::UnixSocket);
    assert_eq!(
        UNIX_SOCKET_IPC_IDENTIFIER,
        UNIX_SOCKET_IPC_MEMBER_IDENTIFIER
    );
    const {
        assert!(!UNIX_SOCKET_PERFORMS_IRREVERSIBLE_EFFECT);
        assert!(UNIX_SOCKET_CAN_RAISE_RUNTIME_REFUSAL);
        assert!(!UNIX_SOCKET_REFUSAL_CAN_FOLLOW_OWN_EFFECT);
    }
    assert_eq!(UNIX_SOCKET_INNER_ENTROPY_IDENTIFIER, EntropyIdentifier::Os);
    assert_eq!(
        UNIX_SOCKET_REQUIRED_CORRELATION_ID_BYTES,
        CORRELATION_ID_BYTE_LENGTH
    );
    assert_eq!(
        UNIX_SOCKET_SUPPORTED_IDEMPOTENCY_SCOPES,
        IdempotencyScopeKind::ALL
    );
    assert_eq!(
        UNIX_SOCKET_SUPPORTED_PRINCIPAL_ID_FORMS,
        PrincipalIdFormDescriptor::ALL
    );
    assert_eq!(
        UNIX_SOCKET_REQUIRED_CROSS_SLOT_RELATIONS,
        IpcCrossSlotRelation::ALL
    );
    assert_eq!(UNIX_SOCKET_COUNTERED_THREATS, IpcSupplyChainThreatKind::ALL);
    assert_eq!(rules.len(), 9);
    assert_eq!(unique_rules.len(), 9);
    assert!(strictly_ascending);
}

/// Covers: XA-02@v2, XA-09@v2, BRANCH-DECL-MISSING-INNER-ENTROPY-FOR-ESCALATION
/// Contract: build_unix_socket_ipc_declaration refuses ControlPrincipalWithLocalPresence settings when inner_entropy_declaration is None.
/// Arrange: default ControlPrincipalWithLocalPresence settings paired with inner_entropy_declaration set to None.
/// Act: call build_unix_socket_ipc_declaration.
/// Assert: returns exact Err(UnixSocketIpcDeclarationError::MissingInnerEntropyDeclarationForEscalation).
#[test]
fn refuses_missing_inner_entropy_declaration_for_escalation() {
    // Arrange
    let deps = build_unix_socket_ipc_declaration_deps(UnixSocketIpcDeclarationDepsOverrides {});
    let params =
        build_unix_socket_ipc_declaration_params(UnixSocketIpcDeclarationParamsOverrides {});
    let payload =
        build_unix_socket_ipc_declaration_payload(UnixSocketIpcDeclarationPayloadOverrides {
            settings: None,
            inner_entropy_declaration: Some(None),
        });

    // Act
    let result = build_unix_socket_ipc_declaration(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(UnixSocketIpcDeclarationError::MissingInnerEntropyDeclarationForEscalation)
    );
}

/// Covers: XA-02@v2, XA-09@v2, BRANCH-DECL-UNEXPECTED-INNER-ENTROPY-WITHOUT-ESCALATION
/// Contract: build_unix_socket_ipc_declaration refuses wiring an inner EntropyDeclaration onto AnyLocalCaller or ControlPrincipal handles.
/// Arrange: AnyLocalCaller and ControlPrincipal settings each paired with Some(EntropyDeclaration).
/// Act: call build_unix_socket_ipc_declaration for both non-escalating tiers.
/// Assert: both return exact Err(UnexpectedInnerEntropyDeclarationWithoutEscalation { authority_tier }).
#[test]
fn refuses_unexpected_inner_entropy_declaration_without_escalation() {
    // Arrange
    let deps = build_unix_socket_ipc_declaration_deps(UnixSocketIpcDeclarationDepsOverrides {});
    let params =
        build_unix_socket_ipc_declaration_params(UnixSocketIpcDeclarationParamsOverrides {});
    let entropy_decl =
        build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides::default());
    let any_local_settings = build_unix_socket_ipc_settings(UnixSocketIpcSettingsOverrides {
        max_caller_authority_tier: Some(IpcCallerAuthorityTier::AnyLocalCaller),
        ..UnixSocketIpcSettingsOverrides::default()
    });
    let control_settings = build_unix_socket_ipc_settings(UnixSocketIpcSettingsOverrides {
        max_caller_authority_tier: Some(IpcCallerAuthorityTier::ControlPrincipal),
        ..UnixSocketIpcSettingsOverrides::default()
    });
    let any_local_payload =
        build_unix_socket_ipc_declaration_payload(UnixSocketIpcDeclarationPayloadOverrides {
            settings: Some(any_local_settings),
            inner_entropy_declaration: Some(Some(entropy_decl)),
        });
    let control_payload =
        build_unix_socket_ipc_declaration_payload(UnixSocketIpcDeclarationPayloadOverrides {
            settings: Some(control_settings),
            inner_entropy_declaration: Some(Some(entropy_decl)),
        });

    // Act
    let any_local_result = build_unix_socket_ipc_declaration(&deps, params, any_local_payload);
    let control_result = build_unix_socket_ipc_declaration(&deps, params, control_payload);

    // Assert
    assert_eq!(
        any_local_result,
        Err(
            UnixSocketIpcDeclarationError::UnexpectedInnerEntropyDeclarationWithoutEscalation {
                authority_tier: IpcCallerAuthorityTier::AnyLocalCaller,
            }
        )
    );
    assert_eq!(
        control_result,
        Err(
            UnixSocketIpcDeclarationError::UnexpectedInnerEntropyDeclarationWithoutEscalation {
                authority_tier: IpcCallerAuthorityTier::ControlPrincipal,
            }
        )
    );
}

/// Covers: XA-02@v2, BRANCH-DECL-INNER-ENTROPY-SCOPE-REFUSED
/// Contract: build_unix_socket_ipc_declaration refuses an inner EntropyDeclaration whose draw_bounds do not enclose [presence_nonce_bytes, presence_nonce_bytes] and propagates EntropyDeclarationError unchanged.
/// Arrange: ControlPrincipalWithLocalPresence settings requiring 32-byte nonces paired with inner EntropyDeclaration narrowed to [48, 64] and [1, 31].
/// Act: call build_unix_socket_ipc_declaration for both non-enclosing inner declarations.
/// Assert: both return exact Err(UnixSocketIpcDeclarationError::EntropyDeclaration(EntropyDeclarationError::HandleScopeExceedsBounds { allowed_bounds, requested_bounds })).
#[test]
fn refuses_inner_entropy_declaration_not_enclosing_nonce_width() {
    // Arrange
    let deps = build_unix_socket_ipc_declaration_deps(UnixSocketIpcDeclarationDepsOverrides {});
    let params =
        build_unix_socket_ipc_declaration_params(UnixSocketIpcDeclarationParamsOverrides {});
    let settings = build_unix_socket_ipc_settings(UnixSocketIpcSettingsOverrides {
        presence_nonce_bytes: Some(Some(32)),
        ..UnixSocketIpcSettingsOverrides::default()
    });
    let too_high_decl = build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides {
        min_draw_byte_length: Some(48),
        max_draw_byte_length: Some(64),
        ..EntropyDeclarationConstructorParamsOverrides::default()
    });
    let too_low_decl = build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides {
        min_draw_byte_length: Some(1),
        max_draw_byte_length: Some(31),
        ..EntropyDeclarationConstructorParamsOverrides::default()
    });
    let Ok(requested_bounds) = EntropyDrawBounds::try_new(EntropyDrawBoundsConstructorParams {
        min_draw_byte_length: 32,
        max_draw_byte_length: 32,
    }) else {
        panic!("32..=32 must be valid EntropyDrawBounds");
    };
    let payload_high =
        build_unix_socket_ipc_declaration_payload(UnixSocketIpcDeclarationPayloadOverrides {
            settings: Some(settings.clone()),
            inner_entropy_declaration: Some(Some(too_high_decl)),
        });
    let payload_low =
        build_unix_socket_ipc_declaration_payload(UnixSocketIpcDeclarationPayloadOverrides {
            settings: Some(settings),
            inner_entropy_declaration: Some(Some(too_low_decl)),
        });

    // Act
    let high_result = build_unix_socket_ipc_declaration(&deps, params, payload_high);
    let low_result = build_unix_socket_ipc_declaration(&deps, params, payload_low);

    // Assert
    assert_eq!(
        high_result,
        Err(UnixSocketIpcDeclarationError::EntropyDeclaration(
            EntropyDeclarationError::HandleScopeExceedsBounds {
                allowed_bounds: too_high_decl.draw_bounds(),
                requested_bounds,
            }
        ))
    );
    assert_eq!(
        low_result,
        Err(UnixSocketIpcDeclarationError::EntropyDeclaration(
            EntropyDeclarationError::HandleScopeExceedsBounds {
                allowed_bounds: too_low_decl.draw_bounds(),
                requested_bounds,
            }
        ))
    );
}

/// Covers: XA-01@v2, XA-02@v2, XA-09@v2, BRANCH-DECL-CONSTRUCT-NON-ESCALATING, BRANCH-DECL-BUNDLE-ACCESSORS-AND-ORDER
/// Contract: build_unix_socket_ipc_declaration constructs a least-authority AnyLocalCaller bundle with PackageCallerOnly, 1 outbound frame form, NotRequired inner entropy, empty presence sets, and 0o600/0o700 POSIX modes.
/// Arrange: AnyLocalCaller settings with UnauthenticatedLocal and inner_entropy_declaration set to None.
/// Act: invoke build_unix_socket_ipc_declaration and inspect every bundle accessor.
/// Assert: member_declaration, plan_parameters, inner_entropy_selection, single_use_presence_nonce_forms, control_auth_mechanism, token secret form, and POSIX modes match exact expected values.
#[test]
fn constructs_non_escalating_any_local_caller_declaration() {
    // Arrange
    let deps = build_unix_socket_ipc_declaration_deps(UnixSocketIpcDeclarationDepsOverrides {});
    let params =
        build_unix_socket_ipc_declaration_params(UnixSocketIpcDeclarationParamsOverrides {});
    let settings = build_unix_socket_ipc_settings(UnixSocketIpcSettingsOverrides {
        max_caller_authority_tier: Some(IpcCallerAuthorityTier::AnyLocalCaller),
        control_auth_mechanism: Some(IpcPrincipalAuthMechanism::UnauthenticatedLocal),
        ..UnixSocketIpcSettingsOverrides::default()
    });
    let expected_plan_params = settings.plan_parameters().clone();
    let expected_frame_bound = settings.frame_bound();
    let expected_ops = settings.allowed_operations().clone();
    let payload =
        build_unix_socket_ipc_declaration_payload(UnixSocketIpcDeclarationPayloadOverrides {
            settings: Some(settings),
            inner_entropy_declaration: Some(None),
        });

    // Act
    let result = build_unix_socket_ipc_declaration(&deps, params, payload);

    // Assert
    let Ok(bundle) = result else {
        assert!(result.is_ok(), "expected Ok(bundle), got {result:?}");
        return;
    };
    let member = bundle.member_declaration();
    assert_eq!(member.member_id(), IpcIdentifier::UnixSocket);
    assert!(!member.performs_irreversible_effect());
    assert!(member.can_raise_runtime_refusal());
    assert!(!member.refusal_can_follow_own_effect());
    assert_eq!(
        member.accepted_frame_bounds(),
        &BTreeSet::from([expected_frame_bound])
    );
    assert_eq!(
        member.accepted_principal_forms(),
        &BTreeSet::from([IpcControlPrincipalFormDescriptor::PackageCallerOnly])
    );
    assert!(member.accepted_presence_nonce_forms().is_empty());
    assert!(member.accepted_presence_receipt_forms().is_empty());
    assert_eq!(
        member.emitted_outbound_frame_forms(),
        &BTreeSet::from([IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
            direction: IpcFrameDirection::Outbound,
            frame_bound: expected_frame_bound,
            authority_tier: IpcCallerAuthorityTier::AnyLocalCaller,
            requires_idempotency_key: false,
        }])
    );
    assert_eq!(member.supported_operations(), &expected_ops);
    assert_eq!(
        member.required_cross_slot_relations(),
        &BTreeSet::from(UNIX_SOCKET_REQUIRED_CROSS_SLOT_RELATIONS)
    );
    assert_eq!(
        member.output_inheritance_rules(),
        &BTreeSet::from(UNIX_SOCKET_OUTPUT_INHERITANCE_RULES)
    );
    assert_eq!(
        member.countered_threats(),
        &BTreeSet::from(UNIX_SOCKET_COUNTERED_THREATS)
    );
    assert_eq!(bundle.plan_parameters(), &expected_plan_params);
    assert_eq!(
        bundle.inner_entropy_selection(),
        &UnixSocketInnerEntropySelection::NotRequired
    );
    assert!(bundle.single_use_presence_nonce_forms().is_empty());
    assert_eq!(
        bundle.control_auth_mechanism(),
        IpcPrincipalAuthMechanism::UnauthenticatedLocal
    );
    assert_eq!(bundle.control_auth_token_secret_form(), None);
    assert_eq!(bundle.socket_file_mode(), UNIX_SOCKET_OWNER_ONLY_FILE_MODE);
    assert_eq!(bundle.socket_dir_mode(), UNIX_SOCKET_OWNER_ONLY_DIR_MODE);
}

/// Covers: XA-01@v2, XA-02@v2, XA-09@v2, BRANCH-DECL-CONSTRUCT-NON-ESCALATING, BRANCH-DECL-BUNDLE-ACCESSORS-AND-ORDER
/// Contract: build_unix_socket_ipc_declaration constructs non-escalating ControlPrincipal bundles for both OsPeerCredentials and UserOnlyTokenFile with 3 outbound forms, allows_local_presence_escalation == false, and NotRequired inner entropy.
/// Arrange: ControlPrincipal settings for OsPeerCredentials and UserOnlyTokenFile (48-byte token) with inner_entropy_declaration set to None.
/// Act: call build_unix_socket_ipc_declaration for both auth mechanisms.
/// Assert: principal forms, token secret form, 3 outbound frame forms, NotRequired entropy, and empty presence sets match exact specifications.
#[test]
fn constructs_non_escalating_control_principal_peer_creds_and_token_file() {
    // Arrange
    let deps = build_unix_socket_ipc_declaration_deps(UnixSocketIpcDeclarationDepsOverrides {});
    let params =
        build_unix_socket_ipc_declaration_params(UnixSocketIpcDeclarationParamsOverrides {});
    let peer_settings = build_unix_socket_ipc_settings(UnixSocketIpcSettingsOverrides {
        max_caller_authority_tier: Some(IpcCallerAuthorityTier::ControlPrincipal),
        control_auth_mechanism: Some(IpcPrincipalAuthMechanism::OsPeerCredentials),
        ..UnixSocketIpcSettingsOverrides::default()
    });
    let token_settings = build_unix_socket_ipc_settings(UnixSocketIpcSettingsOverrides {
        max_caller_authority_tier: Some(IpcCallerAuthorityTier::ControlPrincipal),
        control_auth_mechanism: Some(IpcPrincipalAuthMechanism::UserOnlyTokenFile),
        control_auth_token_bytes: Some(Some(48)),
        ..UnixSocketIpcSettingsOverrides::default()
    });
    let frame_bound = peer_settings.frame_bound();
    let expected_outbound = BTreeSet::from([
        IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
            direction: IpcFrameDirection::Outbound,
            frame_bound,
            authority_tier: IpcCallerAuthorityTier::AnyLocalCaller,
            requires_idempotency_key: false,
        },
        IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
            direction: IpcFrameDirection::Outbound,
            frame_bound,
            authority_tier: IpcCallerAuthorityTier::ControlPrincipal,
            requires_idempotency_key: false,
        },
        IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
            direction: IpcFrameDirection::Outbound,
            frame_bound,
            authority_tier: IpcCallerAuthorityTier::ControlPrincipal,
            requires_idempotency_key: true,
        },
    ]);
    let expected_token_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: 48,
    };

    // Act
    let peer_result = build_unix_socket_ipc_declaration(
        &deps,
        params,
        build_unix_socket_ipc_declaration_payload(UnixSocketIpcDeclarationPayloadOverrides {
            settings: Some(peer_settings),
            inner_entropy_declaration: Some(None),
        }),
    );
    let token_result = build_unix_socket_ipc_declaration(
        &deps,
        params,
        build_unix_socket_ipc_declaration_payload(UnixSocketIpcDeclarationPayloadOverrides {
            settings: Some(token_settings),
            inner_entropy_declaration: Some(None),
        }),
    );

    // Assert
    let (Ok(peer_bundle), Ok(token_bundle)) = (peer_result, token_result) else {
        panic!("expected both ControlPrincipal declarations to succeed");
    };
    let expected_peer_principals: BTreeSet<_> = PrincipalIdFormDescriptor::ALL
        .into_iter()
        .map(
            |principal_form| IpcControlPrincipalFormDescriptor::ControlPrincipalPeerCreds {
                principal_form,
                allows_local_presence_escalation: false,
            },
        )
        .collect();
    let expected_token_principals: BTreeSet<_> = PrincipalIdFormDescriptor::ALL
        .into_iter()
        .map(
            |principal_form| IpcControlPrincipalFormDescriptor::ControlPrincipalTokenFile {
                principal_form,
                token_secret_form: expected_token_form,
                allows_local_presence_escalation: false,
            },
        )
        .collect();
    assert_eq!(
        peer_bundle.member_declaration().accepted_principal_forms(),
        &expected_peer_principals
    );
    assert_eq!(peer_bundle.control_auth_token_secret_form(), None);
    assert_eq!(
        peer_bundle
            .member_declaration()
            .emitted_outbound_frame_forms(),
        &expected_outbound
    );
    assert_eq!(
        peer_bundle.inner_entropy_selection(),
        &UnixSocketInnerEntropySelection::NotRequired
    );
    assert!(peer_bundle.single_use_presence_nonce_forms().is_empty());

    assert_eq!(
        token_bundle.member_declaration().accepted_principal_forms(),
        &expected_token_principals
    );
    assert_eq!(
        token_bundle.control_auth_mechanism(),
        IpcPrincipalAuthMechanism::UserOnlyTokenFile
    );
    assert_eq!(
        token_bundle.control_auth_token_secret_form(),
        Some(expected_token_form)
    );
    assert_eq!(
        token_bundle
            .member_declaration()
            .emitted_outbound_frame_forms(),
        &expected_outbound
    );
    assert_eq!(
        token_bundle.inner_entropy_selection(),
        &UnixSocketInnerEntropySelection::NotRequired
    );
    assert!(token_bundle.single_use_presence_nonce_forms().is_empty());
}
