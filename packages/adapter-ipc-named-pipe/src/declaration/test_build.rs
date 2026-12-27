//! Unit tests covering [`super::build_named_pipe_ipc_declaration`] across all authority tiers and authentication mechanisms.

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, IdempotencyScopeKind,
};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use ipc_port::declaration::{
    IpcCallerAuthorityTier, IpcControlPrincipalFormDescriptor, IpcCrossSlotRelation,
    IpcFrameDirection, IpcFrameEnvelopeFormDescriptor, IpcIdentifier, IpcOperationIdentifier,
    IpcPresenceConfirmationSurface, IpcPresenceNonceFormDescriptor,
    IpcPresenceReceiptFormDescriptor, IpcPrincipalAuthMechanism, IpcSupplyChainThreatKind,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::settings::{NamedPipeIpcSettingsOverrides, build_named_pipe_ipc_settings};

use super::{
    BuildNamedPipeIpcDeclarationDeps, BuildNamedPipeIpcDeclarationDepsOverrides,
    BuildNamedPipeIpcDeclarationFn, BuildNamedPipeIpcDeclarationParams,
    BuildNamedPipeIpcDeclarationParamsOverrides, NAMED_PIPE_BASE_OUTPUT_INHERITANCE_RULES,
    NAMED_PIPE_CAN_RAISE_RUNTIME_REFUSAL, NAMED_PIPE_DECLARATION_FIRST_INSTANCE_EXCLUSIVE,
    NAMED_PIPE_DECLARATION_MEMBER_IDENTIFIER, NAMED_PIPE_DECLARATION_OWNER_ONLY_SDDL,
    NAMED_PIPE_DECLARATION_PATH_PREFIX, NAMED_PIPE_DECLARATION_REJECT_REMOTE_CLIENTS,
    NAMED_PIPE_PERFORMS_IRREVERSIBLE_EFFECT, NAMED_PIPE_PRESENCE_OUTPUT_INHERITANCE_RULES,
    NAMED_PIPE_REFUSAL_CAN_FOLLOW_OWN_EFFECT, NamedPipeInnerEntropyRequirement,
    NamedPipeInnerEntropySelectionConstructorParamsOverrides, NamedPipeIpcDeclaration,
    build_build_named_pipe_ipc_declaration_deps, build_build_named_pipe_ipc_declaration_params,
    build_named_pipe_inner_entropy_selection, build_named_pipe_ipc_declaration,
    build_named_pipe_ipc_declaration_fixture, build_named_pipe_ipc_declaration_for_settings,
    mock_build_named_pipe_ipc_declaration,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

fn expected_mutation_scopes() -> BTreeSet<IdempotencyScopeKind> {
    ExecutionIdempotencyScopeKind::ALL
        .into_iter()
        .map(ExecutionIdempotencyScopeKind::into_scope_kind)
        .collect()
}

// Covers: XA-01@v2, XA-02@v2, XA-09@v2, BRANCH-BUILD-DECL-ANY-LOCAL-CALLER
// Contract: build_named_pipe_ipc_declaration projects AnyLocalCaller settings across UnauthenticatedLocal, OsPeerCredentials, and UserOnlyTokenFile with NotRequired inner entropy, empty presence/mutation sets, base inheritance rules, and fixed Windows named-pipe security constants.
// Arrange: three admitted AnyLocalCaller NamedPipeIpcSettings (UnauthenticatedLocal, OsPeerCredentials, and UserOnlyTokenFile with 48-byte token) plus fieldless deps/params.
// Act: invoke build_named_pipe_ipc_declaration on each settings variant and verify BuildNamedPipeIpcDeclarationFn pointer compatibility.
// Assert: each declaration binds NamedPipe, sets non-irreversibility and Windows security posture, matches exact principal forms for its auth mechanism, emits AnyLocalCaller read-only outbound envelopes, and leaves presence and mutation sets empty.
#[test]
fn build_declaration_for_any_local_caller_across_auth_mechanisms() {
    // Arrange
    assert_send_sync_static::<NamedPipeIpcDeclaration>();
    let deps = build_build_named_pipe_ipc_declaration_deps(
        BuildNamedPipeIpcDeclarationDepsOverrides::default(),
    );
    let params = build_build_named_pipe_ipc_declaration_params(
        BuildNamedPipeIpcDeclarationParamsOverrides::default(),
    );
    let build_fn: BuildNamedPipeIpcDeclarationFn = build_named_pipe_ipc_declaration;
    let mock_fn: BuildNamedPipeIpcDeclarationFn = mock_build_named_pipe_ipc_declaration;

    let unauth_settings = build_named_pipe_ipc_settings(NamedPipeIpcSettingsOverrides {
        max_caller_authority_tier: Some(IpcCallerAuthorityTier::AnyLocalCaller),
        control_auth_mechanism: Some(IpcPrincipalAuthMechanism::UnauthenticatedLocal),
        ..NamedPipeIpcSettingsOverrides::default()
    });
    let peer_settings = build_named_pipe_ipc_settings(NamedPipeIpcSettingsOverrides {
        max_caller_authority_tier: Some(IpcCallerAuthorityTier::AnyLocalCaller),
        control_auth_mechanism: Some(IpcPrincipalAuthMechanism::OsPeerCredentials),
        ..NamedPipeIpcSettingsOverrides::default()
    });
    let token_settings = build_named_pipe_ipc_settings(NamedPipeIpcSettingsOverrides {
        max_caller_authority_tier: Some(IpcCallerAuthorityTier::AnyLocalCaller),
        control_auth_mechanism: Some(IpcPrincipalAuthMechanism::UserOnlyTokenFile),
        control_auth_token_bytes: Some(Some(48)),
        ..NamedPipeIpcSettingsOverrides::default()
    });

    // Act
    let unauth_decl = build_fn(&deps, params, &unauth_settings)
        .expect("AnyLocalCaller + UnauthenticatedLocal projects cleanly");
    let peer_decl = build_fn(&deps, params, &peer_settings)
        .expect("AnyLocalCaller + OsPeerCredentials projects cleanly");
    let token_decl = build_fn(&deps, params, &token_settings)
        .expect("AnyLocalCaller + UserOnlyTokenFile projects cleanly");
    let mock_decl = mock_fn(&deps, params, &unauth_settings)
        .expect("mock_build_named_pipe_ipc_declaration returns Ok");

    // Assert
    assert_eq!(mock_decl, build_named_pipe_ipc_declaration_fixture());
    assert_eq!(
        unauth_decl.member_declaration().accepted_principal_forms(),
        &BTreeSet::from([IpcControlPrincipalFormDescriptor::PackageCallerOnly])
    );
    assert_eq!(
        peer_decl.member_declaration().accepted_principal_forms(),
        &PrincipalIdFormDescriptor::ALL
            .into_iter()
            .map(|principal_form| {
                IpcControlPrincipalFormDescriptor::ControlPrincipalPeerCreds {
                    principal_form,
                    allows_local_presence_escalation: false,
                }
            })
            .collect::<BTreeSet<_>>()
    );
    assert_eq!(
        token_decl.member_declaration().accepted_principal_forms(),
        &PrincipalIdFormDescriptor::ALL
            .into_iter()
            .map(|principal_form| {
                IpcControlPrincipalFormDescriptor::ControlPrincipalTokenFile {
                    principal_form,
                    token_secret_form: SecretFormDescriptor::VerificationSecret {
                        declared_byte_length: 48,
                    },
                    allows_local_presence_escalation: false,
                }
            })
            .collect::<BTreeSet<_>>()
    );

    for (settings, decl) in [
        (&unauth_settings, &unauth_decl),
        (&peer_settings, &peer_decl),
        (&token_settings, &token_decl),
    ] {
        let member = decl.member_declaration();
        assert_eq!(decl.member_id(), NAMED_PIPE_DECLARATION_MEMBER_IDENTIFIER);
        assert_eq!(decl.member_id(), IpcIdentifier::NamedPipe);
        assert_eq!(member.member_id(), IpcIdentifier::NamedPipe);
        assert_eq!(
            decl.performs_irreversible_effect(),
            NAMED_PIPE_PERFORMS_IRREVERSIBLE_EFFECT
        );
        assert!(!member.performs_irreversible_effect());
        assert_eq!(
            member.can_raise_runtime_refusal(),
            NAMED_PIPE_CAN_RAISE_RUNTIME_REFUSAL
        );
        assert_eq!(
            member.refusal_can_follow_own_effect(),
            NAMED_PIPE_REFUSAL_CAN_FOLLOW_OWN_EFFECT
        );
        assert_eq!(decl.pipe_path_prefix(), NAMED_PIPE_DECLARATION_PATH_PREFIX);
        assert_eq!(
            decl.owner_only_sddl(),
            NAMED_PIPE_DECLARATION_OWNER_ONLY_SDDL
        );
        assert_eq!(
            decl.reject_remote_clients(),
            NAMED_PIPE_DECLARATION_REJECT_REMOTE_CLIENTS
        );
        assert_eq!(
            decl.first_instance_exclusive(),
            NAMED_PIPE_DECLARATION_FIRST_INSTANCE_EXCLUSIVE
        );
        assert_eq!(
            decl.inner_entropy(),
            NamedPipeInnerEntropyRequirement::NotRequired
        );
        assert_eq!(
            member.accepted_frame_bounds(),
            &BTreeSet::from([settings.frame_bound()])
        );
        assert!(member.accepted_presence_nonce_forms().is_empty());
        assert!(member.accepted_presence_receipt_forms().is_empty());
        assert!(decl.accepted_presence_single_use_forms().is_empty());
        assert!(decl.accepted_mutation_idempotency_scopes().is_empty());
        assert_eq!(
            member.emitted_outbound_frame_forms(),
            &BTreeSet::from([IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
                direction: IpcFrameDirection::Outbound,
                frame_bound: settings.frame_bound(),
                authority_tier: IpcCallerAuthorityTier::AnyLocalCaller,
                requires_idempotency_key: false,
            }])
        );
        assert_eq!(member.supported_operations(), settings.allowed_operations());
        assert_eq!(
            member.required_cross_slot_relations(),
            &IpcCrossSlotRelation::ALL.into_iter().collect()
        );
        assert_eq!(
            member.output_inheritance_rules(),
            &NAMED_PIPE_BASE_OUTPUT_INHERITANCE_RULES
                .into_iter()
                .collect()
        );
        assert_eq!(
            member.countered_threats(),
            &IpcSupplyChainThreatKind::ALL.into_iter().collect()
        );
    }
}

// Covers: XA-01@v2, XA-02@v2, XA-09@v2, BRANCH-BUILD-DECL-CONTROL-PRINCIPAL
// Contract: build_named_pipe_ipc_declaration projects ControlPrincipal settings with NotRequired inner entropy, base inheritance rules, exact outbound frame envelopes across admissible (tier, is_mutating) pairs, and non-SagaRun mutation idempotency scopes iff any operation is mutating.
// Arrange: one ControlPrincipal + OsPeerCredentials settings with mutating and read-only ops, and one ControlPrincipal + UserOnlyTokenFile (32 bytes) settings with read-only ops only.
// Act: project both settings via build_named_pipe_ipc_declaration.
// Assert: mutating settings populates all four ExecutionIdempotencyScopeKind scopes (excluding SagaRun) and emits mutating+read-only outbound forms, while read-only settings leaves mutation scopes empty and emits only read-only outbound forms.
#[test]
fn build_declaration_for_control_principal_mutating_and_read_only() {
    // Arrange
    let mutating_settings = build_named_pipe_ipc_settings(NamedPipeIpcSettingsOverrides {
        max_caller_authority_tier: Some(IpcCallerAuthorityTier::ControlPrincipal),
        control_auth_mechanism: Some(IpcPrincipalAuthMechanism::OsPeerCredentials),
        allowed_operations: Some(BTreeSet::from([
            IpcOperationIdentifier::PackageResolve,
            IpcOperationIdentifier::StatusHealth,
            IpcOperationIdentifier::JobRepair,
        ])),
        ..NamedPipeIpcSettingsOverrides::default()
    });
    let readonly_settings = build_named_pipe_ipc_settings(NamedPipeIpcSettingsOverrides {
        max_caller_authority_tier: Some(IpcCallerAuthorityTier::ControlPrincipal),
        control_auth_mechanism: Some(IpcPrincipalAuthMechanism::UserOnlyTokenFile),
        control_auth_token_bytes: Some(Some(32)),
        allowed_operations: Some(BTreeSet::from([IpcOperationIdentifier::StatusHealth])),
        ..NamedPipeIpcSettingsOverrides::default()
    });

    // Act
    let mutating_decl = build_named_pipe_ipc_declaration(
        &BuildNamedPipeIpcDeclarationDeps {},
        BuildNamedPipeIpcDeclarationParams {},
        &mutating_settings,
    )
    .expect("ControlPrincipal mutating settings project cleanly");
    let readonly_decl = build_named_pipe_ipc_declaration(
        &BuildNamedPipeIpcDeclarationDeps {},
        BuildNamedPipeIpcDeclarationParams {},
        &readonly_settings,
    )
    .expect("ControlPrincipal read-only settings project cleanly");

    // Assert
    assert_eq!(
        mutating_decl.inner_entropy(),
        NamedPipeInnerEntropyRequirement::NotRequired
    );
    assert_eq!(
        mutating_decl.accepted_mutation_idempotency_scopes(),
        &expected_mutation_scopes()
    );
    assert!(
        !mutating_decl
            .accepted_mutation_idempotency_scopes()
            .contains(&IdempotencyScopeKind::SagaRun)
    );
    assert_eq!(
        mutating_decl
            .member_declaration()
            .emitted_outbound_frame_forms(),
        &BTreeSet::from([
            IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
                direction: IpcFrameDirection::Outbound,
                frame_bound: mutating_settings.frame_bound(),
                authority_tier: IpcCallerAuthorityTier::AnyLocalCaller,
                requires_idempotency_key: false,
            },
            IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
                direction: IpcFrameDirection::Outbound,
                frame_bound: mutating_settings.frame_bound(),
                authority_tier: IpcCallerAuthorityTier::ControlPrincipal,
                requires_idempotency_key: false,
            },
            IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
                direction: IpcFrameDirection::Outbound,
                frame_bound: mutating_settings.frame_bound(),
                authority_tier: IpcCallerAuthorityTier::ControlPrincipal,
                requires_idempotency_key: true,
            },
        ])
    );
    assert!(
        mutating_decl
            .accepted_presence_single_use_forms()
            .is_empty()
    );
    assert_eq!(
        mutating_decl
            .member_declaration()
            .output_inheritance_rules(),
        &NAMED_PIPE_BASE_OUTPUT_INHERITANCE_RULES
            .into_iter()
            .collect()
    );

    assert_eq!(
        readonly_decl.inner_entropy(),
        NamedPipeInnerEntropyRequirement::NotRequired
    );
    assert!(
        readonly_decl
            .accepted_mutation_idempotency_scopes()
            .is_empty()
    );
    assert_eq!(
        readonly_decl
            .member_declaration()
            .emitted_outbound_frame_forms(),
        &BTreeSet::from([IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
            direction: IpcFrameDirection::Outbound,
            frame_bound: readonly_settings.frame_bound(),
            authority_tier: IpcCallerAuthorityTier::ControlPrincipal,
            requires_idempotency_key: false,
        }])
    );
    assert_eq!(
        readonly_decl
            .member_declaration()
            .accepted_principal_forms(),
        &PrincipalIdFormDescriptor::ALL
            .into_iter()
            .map(|principal_form| {
                IpcControlPrincipalFormDescriptor::ControlPrincipalTokenFile {
                    principal_form,
                    token_secret_form: SecretFormDescriptor::VerificationSecret {
                        declared_byte_length: 32,
                    },
                    allows_local_presence_escalation: false,
                }
            })
            .collect::<BTreeSet<_>>()
    );
}

// Covers: XA-01@v2, XA-02@v2, XA-09@v2, BRANCH-BUILD-DECL-CONTROL-WITH-LOCAL-PRESENCE
// Contract: build_named_pipe_ipc_declaration projects ControlPrincipalWithLocalPresence settings with Required inner entropy selection, complete presence nonce/receipt/single-use form sets, all six base+presence inheritance rules, and mutation scopes iff mutating operations exist.
// Arrange: one ControlPrincipalWithLocalPresence + OsPeerCredentials settings (48-byte nonce, both surfaces, mutating ops) and one ControlPrincipalWithLocalPresence + UserOnlyTokenFile settings (64-byte nonce, DaemonDesktopDialog only, read-only op only).
// Act: project both settings via build_named_pipe_ipc_declaration and inspect presence and mutation sets.
// Assert: both carry Required inner entropy matching nonce_byte_length, exact presence nonce/receipt/single-use sets, and all six inheritance rules; mutating carries four non-SagaRun scopes while read-only carries empty mutation scopes.
#[test]
fn build_declaration_for_control_with_local_presence() {
    // Arrange
    let full_settings = build_named_pipe_ipc_settings(NamedPipeIpcSettingsOverrides {
        max_caller_authority_tier: Some(IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence),
        control_auth_mechanism: Some(IpcPrincipalAuthMechanism::OsPeerCredentials),
        presence_nonce_bytes: Some(Some(48)),
        presence_ttl_millis: Some(Some(90_000)),
        required_presence_surfaces: Some(IpcPresenceConfirmationSurface::ALL.into_iter().collect()),
        ..NamedPipeIpcSettingsOverrides::default()
    });
    let readonly_presence_settings = build_named_pipe_ipc_settings(NamedPipeIpcSettingsOverrides {
        max_caller_authority_tier: Some(IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence),
        control_auth_mechanism: Some(IpcPrincipalAuthMechanism::UserOnlyTokenFile),
        control_auth_token_bytes: Some(Some(64)),
        allowed_operations: Some(BTreeSet::from([IpcOperationIdentifier::StatusHealth])),
        required_presence_surfaces: Some(BTreeSet::from([
            IpcPresenceConfirmationSurface::DaemonDesktopDialog,
        ])),
        presence_nonce_bytes: Some(Some(64)),
        presence_ttl_millis: Some(Some(15_000)),
        ..NamedPipeIpcSettingsOverrides::default()
    });

    // Act
    let full_decl = build_named_pipe_ipc_declaration_for_settings(&full_settings);
    let readonly_decl = build_named_pipe_ipc_declaration(
        &BuildNamedPipeIpcDeclarationDeps {},
        BuildNamedPipeIpcDeclarationParams {},
        &readonly_presence_settings,
    )
    .expect("read-only ControlPrincipalWithLocalPresence settings project cleanly");

    // Assert
    let expected_sel_48 = build_named_pipe_inner_entropy_selection(
        NamedPipeInnerEntropySelectionConstructorParamsOverrides {
            nonce_byte_length: Some(48),
        },
    );
    assert_eq!(
        full_decl.inner_entropy(),
        NamedPipeInnerEntropyRequirement::Required(expected_sel_48)
    );
    assert_eq!(
        full_decl.accepted_mutation_idempotency_scopes(),
        &expected_mutation_scopes()
    );
    let expected_rules: BTreeSet<_> = NAMED_PIPE_BASE_OUTPUT_INHERITANCE_RULES
        .into_iter()
        .chain(NAMED_PIPE_PRESENCE_OUTPUT_INHERITANCE_RULES)
        .collect();
    assert_eq!(
        full_decl.member_declaration().output_inheritance_rules(),
        &expected_rules
    );
    assert_eq!(
        full_decl.member_declaration().accepted_principal_forms(),
        &PrincipalIdFormDescriptor::ALL
            .into_iter()
            .map(|principal_form| {
                IpcControlPrincipalFormDescriptor::ControlPrincipalPeerCreds {
                    principal_form,
                    allows_local_presence_escalation: true,
                }
            })
            .collect::<BTreeSet<_>>()
    );

    let mut expected_nonces = BTreeSet::new();
    let mut expected_receipts = BTreeSet::new();
    let mut expected_single_use = BTreeSet::new();
    for principal_form in PrincipalIdFormDescriptor::ALL {
        for surface in IpcPresenceConfirmationSurface::ALL {
            let nonce_form = IpcPresenceNonceFormDescriptor::DaemonIssuedPendingNonce {
                nonce_byte_length: 48,
                max_ttl_millis: 90_000,
                principal_form,
                allowed_surface: surface,
            };
            expected_nonces.insert(nonce_form);
            expected_receipts.insert(
                IpcPresenceReceiptFormDescriptor::DaemonConfirmedPresenceReceipt {
                    principal_form,
                    confirmation_surface: surface,
                },
            );
            expected_single_use.insert(
                nonce_form
                    .single_use_form_descriptor()
                    .expect("valid nonce form projects to SingleUseFormDescriptor"),
            );
        }
    }
    assert_eq!(
        full_decl
            .member_declaration()
            .accepted_presence_nonce_forms(),
        &expected_nonces
    );
    assert_eq!(
        full_decl
            .member_declaration()
            .accepted_presence_receipt_forms(),
        &expected_receipts
    );
    assert_eq!(
        full_decl.accepted_presence_single_use_forms(),
        &expected_single_use
    );
    for form in full_decl.accepted_presence_single_use_forms() {
        assert!(matches!(
            form,
            SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                ..
            }
        ));
    }

    let expected_sel_64 = build_named_pipe_inner_entropy_selection(
        NamedPipeInnerEntropySelectionConstructorParamsOverrides {
            nonce_byte_length: Some(64),
        },
    );
    assert_eq!(
        readonly_decl.inner_entropy(),
        NamedPipeInnerEntropyRequirement::Required(expected_sel_64)
    );
    assert!(
        readonly_decl
            .accepted_mutation_idempotency_scopes()
            .is_empty()
    );
    assert_eq!(
        readonly_decl
            .member_declaration()
            .output_inheritance_rules(),
        &expected_rules
    );
    assert_eq!(
        readonly_decl
            .member_declaration()
            .accepted_presence_nonce_forms()
            .len(),
        PrincipalIdFormDescriptor::ALL.len()
    );
}
