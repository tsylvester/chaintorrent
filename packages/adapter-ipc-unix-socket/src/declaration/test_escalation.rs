//! Unit tests covering local-presence escalation declaration assembly, `UnixSocketInnerEntropySelection` ordering, `UnixSocketIpcDeclarationError` `Display`/`Error::source`, and `test-support` builders/mocks.

use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use entropy_port::declaration::{
    EntropyDeclarationConstructorParamsOverrides, EntropyDeclarationError, EntropyDrawBounds,
    EntropyDrawBoundsConstructorParams, EntropyDrawFormDescriptor, EntropyHandleScope,
    EntropyHandleScopeConstructorParams, EntropyRequestFormDescriptor, build_entropy_declaration,
};
use ipc_port::declaration::{
    IpcCallerAuthorityTier, IpcDeclarationError, IpcFrameDirection, IpcFrameEnvelopeFormDescriptor,
    IpcPresenceConfirmationSurface, IpcPresenceNonceFormDescriptor,
    IpcPresenceReceiptFormDescriptor, IpcPrincipalAuthMechanism,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::settings::{
    UNIX_SOCKET_OWNER_ONLY_DIR_MODE, UNIX_SOCKET_OWNER_ONLY_FILE_MODE,
    UnixSocketIpcSettingsOverrides, build_unix_socket_ipc_settings,
};

use super::{
    UnixSocketInnerEntropySelection, UnixSocketIpcDeclarationBundle,
    UnixSocketIpcDeclarationDepsOverrides, UnixSocketIpcDeclarationError,
    UnixSocketIpcDeclarationFn, UnixSocketIpcDeclarationParamsOverrides,
    UnixSocketIpcDeclarationPayloadOverrides, build_unix_socket_ipc_declaration,
    build_unix_socket_ipc_declaration_bundle, build_unix_socket_ipc_declaration_deps,
    build_unix_socket_ipc_declaration_params, build_unix_socket_ipc_declaration_payload,
    mock_build_unix_socket_ipc_declaration,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: XA-01@v2, XA-02@v2, XA-09@v2, BRANCH-DECL-CONSTRUCT-WITH-LOCAL-PRESENCE, BRANCH-DECL-BUNDLE-ACCESSORS-AND-ORDER
/// Contract: build_unix_socket_ipc_declaration constructs ControlPrincipalWithLocalPresence bundles narrowing inner EntropyDeclaration strictly to [nonce_bytes, nonce_bytes], populating escalating principals, presence nonce/receipt forms, single-use nonce forms, and all 4 outbound frame forms.
/// Arrange: ControlPrincipalWithLocalPresence settings for OsPeerCredentials (32B nonce, both surfaces) and UserOnlyTokenFile (48B token, 64B nonce, DaemonDesktopDialog only) paired with enclosing EntropyDeclaration.
/// Act: invoke build_unix_socket_ipc_declaration on both configurations.
/// Assert: inner_entropy_selection holds PresenceNonceDraw narrowed to exact [nonce_bytes, nonce_bytes], single_use_presence_nonce_forms matches projected PublicUnscoped PresenceConfirmationNonce descriptors, and all 4 outbound frame forms are emitted.
#[test]
fn constructs_local_presence_escalation_declaration_peer_creds_and_token_file() {
    // Arrange
    let deps = build_unix_socket_ipc_declaration_deps(UnixSocketIpcDeclarationDepsOverrides {});
    let params =
        build_unix_socket_ipc_declaration_params(UnixSocketIpcDeclarationParamsOverrides {});
    let entropy_decl =
        build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides::default());
    let peer_settings = build_unix_socket_ipc_settings(UnixSocketIpcSettingsOverrides::default());
    let token_settings = build_unix_socket_ipc_settings(UnixSocketIpcSettingsOverrides {
        max_caller_authority_tier: Some(IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence),
        control_auth_mechanism: Some(IpcPrincipalAuthMechanism::UserOnlyTokenFile),
        control_auth_token_bytes: Some(Some(48)),
        required_presence_surfaces: Some(BTreeSet::from([
            IpcPresenceConfirmationSurface::DaemonDesktopDialog,
        ])),
        presence_nonce_bytes: Some(Some(64)),
        presence_ttl_millis: Some(Some(30_000)),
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
        IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
            direction: IpcFrameDirection::Outbound,
            frame_bound,
            authority_tier: IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
            requires_idempotency_key: true,
        },
    ]);

    // Act
    let peer_result = build_unix_socket_ipc_declaration(
        &deps,
        params,
        build_unix_socket_ipc_declaration_payload(UnixSocketIpcDeclarationPayloadOverrides {
            settings: Some(peer_settings),
            inner_entropy_declaration: Some(Some(entropy_decl)),
        }),
    );
    let token_result = build_unix_socket_ipc_declaration(
        &deps,
        params,
        build_unix_socket_ipc_declaration_payload(UnixSocketIpcDeclarationPayloadOverrides {
            settings: Some(token_settings.clone()),
            inner_entropy_declaration: Some(Some(entropy_decl)),
        }),
    );

    // Assert
    let (Ok(peer_bundle), Ok(token_bundle)) = (peer_result, token_result) else {
        panic!("expected both escalating declarations to succeed");
    };
    let Ok(bounds_32) = EntropyDrawBounds::try_new(EntropyDrawBoundsConstructorParams {
        min_draw_byte_length: 32,
        max_draw_byte_length: 32,
    }) else {
        panic!("32..=32 bounds must be valid");
    };
    let Ok(scope_32) = EntropyHandleScope::try_new(EntropyHandleScopeConstructorParams {
        member_draw_bounds: entropy_decl.draw_bounds(),
        holder_draw_bounds: bounds_32,
    }) else {
        panic!("scope_32 must be valid");
    };
    let Ok(scoped_32) = entropy_decl.try_with_handle_scope(scope_32) else {
        panic!("scoped_32 must be valid");
    };
    assert_eq!(
        peer_bundle.inner_entropy_selection(),
        &UnixSocketInnerEntropySelection::PresenceNonceDraw {
            scoped_declaration: scoped_32,
            handle_scope: scope_32,
            request_form: EntropyRequestFormDescriptor::FreshDraw {
                draw_byte_length: 32,
            },
            draw_form: EntropyDrawFormDescriptor::SecretRandomBytes {
                draw_byte_length: 32,
            },
            draw_secret_form: SecretFormDescriptor::EntropyDraw {
                declared_byte_length: 32,
            },
        }
    );
    assert_eq!(
        peer_bundle
            .member_declaration()
            .accepted_presence_nonce_forms()
            .len(),
        4
    );
    assert_eq!(
        peer_bundle
            .member_declaration()
            .accepted_presence_receipt_forms()
            .len(),
        4
    );
    assert_eq!(
        peer_bundle
            .member_declaration()
            .emitted_outbound_frame_forms(),
        &expected_outbound
    );
    assert_eq!(
        peer_bundle.single_use_presence_nonce_forms(),
        &BTreeSet::from([
            SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                declared_byte_length: 105,
            },
            SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                declared_byte_length: 149,
            },
        ])
    );

    let expected_token_nonce_forms = BTreeSet::from([
        IpcPresenceNonceFormDescriptor::DaemonIssuedPendingNonce {
            nonce_byte_length: 64,
            max_ttl_millis: 30_000,
            principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            allowed_surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
        },
        IpcPresenceNonceFormDescriptor::DaemonIssuedPendingNonce {
            nonce_byte_length: 64,
            max_ttl_millis: 30_000,
            principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            allowed_surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
        },
    ]);
    let expected_token_receipt_forms = BTreeSet::from([
        IpcPresenceReceiptFormDescriptor::DaemonConfirmedPresenceReceipt {
            principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            confirmation_surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
        },
        IpcPresenceReceiptFormDescriptor::DaemonConfirmedPresenceReceipt {
            principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            confirmation_surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
        },
    ]);
    assert_eq!(
        token_bundle
            .member_declaration()
            .accepted_presence_nonce_forms(),
        &expected_token_nonce_forms
    );
    assert_eq!(
        token_bundle
            .member_declaration()
            .accepted_presence_receipt_forms(),
        &expected_token_receipt_forms
    );
    assert_eq!(
        token_bundle.control_auth_token_secret_form(),
        Some(SecretFormDescriptor::VerificationSecret {
            declared_byte_length: 48,
        })
    );
    assert_eq!(
        token_bundle.plan_parameters(),
        token_settings.plan_parameters()
    );
    assert_eq!(
        token_bundle.socket_file_mode(),
        UNIX_SOCKET_OWNER_ONLY_FILE_MODE
    );
    assert_eq!(
        token_bundle.socket_dir_mode(),
        UNIX_SOCKET_OWNER_ONLY_DIR_MODE
    );
}

/// Covers: XA-02@v2, XA-09@v2, BRANCH-DECL-BUNDLE-ACCESSORS-AND-ORDER
/// Contract: UnixSocketInnerEntropySelection ranks NotRequired ahead of PresenceNonceDraw and orders PresenceNonceDraw deterministically by fields, and public types are Send + Sync + 'static.
/// Arrange: construct NotRequired, 32-byte PresenceNonceDraw, and 64-byte PresenceNonceDraw bundles.
/// Act: compare inner_entropy_selection values via Ord and verify Send + Sync + 'static bounds.
/// Assert: NotRequired < PresenceNonceDraw(32) < PresenceNonceDraw(64) and bundles order deterministically in BTreeSet.
#[test]
fn inner_entropy_selection_ord_and_bundle_accessors_are_deterministic() {
    // Arrange
    assert_send_sync_static::<UnixSocketInnerEntropySelection>();
    assert_send_sync_static::<UnixSocketIpcDeclarationBundle>();
    assert_send_sync_static::<UnixSocketIpcDeclarationError>();

    let non_escalating =
        build_unix_socket_ipc_declaration_bundle(UnixSocketIpcDeclarationPayloadOverrides {
            settings: Some(build_unix_socket_ipc_settings(
                UnixSocketIpcSettingsOverrides {
                    max_caller_authority_tier: Some(IpcCallerAuthorityTier::AnyLocalCaller),
                    ..UnixSocketIpcSettingsOverrides::default()
                },
            )),
            inner_entropy_declaration: Some(None),
        });
    let draw_32 = build_unix_socket_ipc_declaration_bundle(
        UnixSocketIpcDeclarationPayloadOverrides::default(),
    );
    let draw_64 =
        build_unix_socket_ipc_declaration_bundle(UnixSocketIpcDeclarationPayloadOverrides {
            settings: Some(build_unix_socket_ipc_settings(
                UnixSocketIpcSettingsOverrides {
                    presence_nonce_bytes: Some(Some(64)),
                    ..UnixSocketIpcSettingsOverrides::default()
                },
            )),
            inner_entropy_declaration: None,
        });

    // Act
    let ordered_selections = [
        *non_escalating.inner_entropy_selection(),
        *draw_32.inner_entropy_selection(),
        *draw_64.inner_entropy_selection(),
    ];
    let selection_set: BTreeSet<_> = ordered_selections.into_iter().collect();
    let bundle_set = BTreeSet::from([non_escalating, draw_32, draw_64]);

    // Assert
    assert!(ordered_selections[0] < ordered_selections[1]);
    assert!(ordered_selections[1] < ordered_selections[2]);
    assert_eq!(selection_set.len(), 3);
    assert_eq!(bundle_set.len(), 3);
}

/// Covers: XA-01@v2, XA-02@v2, XA-09@v2, BRANCH-DECL-ERROR-DISPLAY-AND-SOURCE
/// Contract: UnixSocketIpcDeclarationError renders secret-free Display text with canonical authority_tier.name() or upstream error summaries and exposes Error::source strictly for EntropyDeclaration and IpcDeclaration.
/// Arrange: construct all four closed UnixSocketIpcDeclarationError variants.
/// Act: format each variant via Display and inspect std::error::Error::source with downcasting.
/// Assert: Display strings contain canonical spellings/upstream messages and source() downcasts to inner EntropyDeclarationError / IpcDeclarationError or returns None for direct variants.
#[test]
fn error_display_and_source_cover_every_variant_without_secrets() {
    // Arrange
    let missing = UnixSocketIpcDeclarationError::MissingInnerEntropyDeclarationForEscalation;
    let unexpected_any =
        UnixSocketIpcDeclarationError::UnexpectedInnerEntropyDeclarationWithoutEscalation {
            authority_tier: IpcCallerAuthorityTier::AnyLocalCaller,
        };
    let unexpected_ctrl =
        UnixSocketIpcDeclarationError::UnexpectedInnerEntropyDeclarationWithoutEscalation {
            authority_tier: IpcCallerAuthorityTier::ControlPrincipal,
        };
    let inner_entropy = EntropyDeclarationError::ZeroMinDrawByteLength;
    let wrapped_entropy = UnixSocketIpcDeclarationError::EntropyDeclaration(inner_entropy);
    let inner_ipc = IpcDeclarationError::IrreversibleEffectForbiddenOnIpc;
    let wrapped_ipc = UnixSocketIpcDeclarationError::IpcDeclaration(inner_ipc.clone());

    // Act
    let missing_text = missing.to_string();
    let unexpected_any_text = unexpected_any.to_string();
    let unexpected_ctrl_text = unexpected_ctrl.to_string();
    let wrapped_entropy_text = wrapped_entropy.to_string();
    let wrapped_ipc_text = wrapped_ipc.to_string();

    // Assert
    assert!(!missing_text.is_empty());
    assert!(missing.source().is_none());
    assert!(unexpected_any_text.contains(IpcCallerAuthorityTier::AnyLocalCaller.name()));
    assert!(unexpected_any.source().is_none());
    assert!(unexpected_ctrl_text.contains(IpcCallerAuthorityTier::ControlPrincipal.name()));
    assert!(unexpected_ctrl.source().is_none());
    assert!(wrapped_entropy_text.contains(&inner_entropy.to_string()));
    assert_eq!(
        wrapped_entropy
            .source()
            .and_then(|err| err.downcast_ref::<EntropyDeclarationError>()),
        Some(&inner_entropy)
    );
    assert!(wrapped_ipc_text.contains(&inner_ipc.to_string()));
    assert_eq!(
        wrapped_ipc
            .source()
            .and_then(|err| err.downcast_ref::<IpcDeclarationError>()),
        Some(&inner_ipc)
    );
}

/// Covers: XA-01@v2, XA-02@v2, XA-09@v2, BRANCH-DECL-CONSTRUCT-WITH-LOCAL-PRESENCE
/// Contract: build_unix_socket_ipc_declaration and mock_build_unix_socket_ipc_declaration both conform to UnixSocketIpcDeclarationFn and test-support builders construct valid bundles.
/// Arrange: coerce both production and mock functions to UnixSocketIpcDeclarationFn and construct default deps, params, and payload.
/// Act: invoke both function pointers and build_unix_socket_ipc_declaration_bundle.
/// Assert: all three return equal validated UnixSocketIpcDeclarationBundle values for IpcIdentifier::UnixSocket.
#[test]
fn test_support_builders_and_function_mock_conform_to_signature() {
    // Arrange
    let real_fn: UnixSocketIpcDeclarationFn = build_unix_socket_ipc_declaration;
    let mock_fn: UnixSocketIpcDeclarationFn = mock_build_unix_socket_ipc_declaration;
    let deps = build_unix_socket_ipc_declaration_deps(UnixSocketIpcDeclarationDepsOverrides {});
    let params =
        build_unix_socket_ipc_declaration_params(UnixSocketIpcDeclarationParamsOverrides {});
    let payload = build_unix_socket_ipc_declaration_payload(
        UnixSocketIpcDeclarationPayloadOverrides::default(),
    );

    // Act
    let real_result = real_fn(&deps, params, payload.clone());
    let mock_result = mock_fn(&deps, params, payload);
    let built_bundle = build_unix_socket_ipc_declaration_bundle(
        UnixSocketIpcDeclarationPayloadOverrides::default(),
    );

    // Assert
    assert_eq!(real_result, Ok(built_bundle.clone()));
    assert_eq!(mock_result, Ok(built_bundle));
}
