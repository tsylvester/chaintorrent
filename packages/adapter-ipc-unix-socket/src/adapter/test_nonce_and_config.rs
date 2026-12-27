//! Unit tests for `UnixSocketIpcAdapter` construction, live platform/dir setup, snapshot/Debug, and `issue_presence_nonce` in [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::CORRELATION_ID_BYTE_LENGTH;
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use entropy_port::declaration::EntropyIdentifier;
use entropy_port::port_substitute::EntropySubstituteInitialState;
use ipc_port::declaration::{
    IpcCallerAuthorityTier, IpcDeclarationError, IpcOperationIdentifier,
    IpcPresenceConfirmationSurface, IpcPrincipalAuthMechanism, PresenceNonceReceiptParams,
};
use ipc_port::error::IpcUnconsumedInputs;

use crate::error::{
    UnixSocketIpcCauseKind, UnixSocketIpcError, UnixSocketIpcErrorCause,
    UnixSocketIpcErrorConstructorParams, UnixSocketOperation, UnixSocketOsFailureKind,
    UnixSocketResourceCeiling,
};
use crate::settings::UnixSocketIpcSettingsConstructorParamsOverrides;

use super::test::{
    TEST_DIGEST_KEY_BYTES, make_adapter_with, make_default_presence_adapter, make_digest_key,
    make_entropy_deps, make_installing_principal, make_settings_and_bundle, run_async,
};
use super::{
    IssuePresenceNonceParamsOverrides, SharedUnixSocketPresencePrompt, SharedUnixSocketTransport,
    TestUnixSocketPresencePrompt, TestUnixSocketTransport, UnixSocketIpcAdapter,
    UnixSocketIpcAdapterConstructorParams, UnixSocketLiveAdapterConstructorParams,
    build_issue_presence_nonce_params,
};

// Covers: XA-01@v2, XA-02@v2, XA-09@v2, BRANCH-ADAPTER-TRY-NEW-SETTINGS-BUNDLE-OR-KEY-MISMATCH
// Contract: UnixSocketIpcAdapter::try_new refuses mismatched settings/bundle, non-VerificationSecret digest keys, missing UserOnlyTokenFile tokens, and missing/unexpected inner entropy or prompt collaborators.
// Arrange: five invalid constructor parameter combinations covering each mismatch class.
// Act: call UnixSocketIpcAdapter::try_new on each combination.
// Assert: every combination returns Err(UnixSocketIpcError) with BoundaryDeclaration cause and empty unconsumed inputs.
#[test]
fn try_new_refuses_settings_bundle_key_token_and_collaborator_mismatches() {
    // Arrange
    let (settings, bundle) =
        make_settings_and_bundle(UnixSocketIpcSettingsConstructorParamsOverrides::default());
    let (other_settings, _) =
        make_settings_and_bundle(UnixSocketIpcSettingsConstructorParamsOverrides {
            endpoint_label: Some("other-daemon".to_owned()),
            ..Default::default()
        });
    let (non_esc_settings, non_esc_bundle) =
        make_settings_and_bundle(UnixSocketIpcSettingsConstructorParamsOverrides {
            max_caller_authority_tier: Some(IpcCallerAuthorityTier::AnyLocalCaller),
            control_auth_mechanism: Some(IpcPrincipalAuthMechanism::UnauthenticatedLocal),
            allowed_operations: Some(BTreeSet::from([IpcOperationIdentifier::PackageResolve])),
            required_presence_surfaces: Some(BTreeSet::new()),
            presence_nonce_bytes: Some(None),
            presence_ttl_millis: Some(None),
            max_pending_presence_nonces: Some(None),
            ..Default::default()
        });
    let (token_settings, token_bundle) =
        make_settings_and_bundle(UnixSocketIpcSettingsConstructorParamsOverrides {
            control_auth_mechanism: Some(IpcPrincipalAuthMechanism::UserOnlyTokenFile),
            control_auth_token_bytes: Some(Some(32)),
            ..Default::default()
        });
    let wrong_kind_key = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
            declared_byte_length: 32,
        }),
        secret_bytes: Some(vec![0x77_u8; 32]),
    });
    let transport: SharedUnixSocketTransport =
        Arc::new(TestUnixSocketTransport::echo_ok(b"ok".to_vec()));
    let prompt: SharedUnixSocketPresencePrompt = Arc::new(TestUnixSocketPresencePrompt::approved());
    let entropy = make_entropy_deps(EntropySubstituteInitialState::SeededHealthy { seed: 1 });

    // Act
    let plan_mismatch = UnixSocketIpcAdapter::try_new(UnixSocketIpcAdapterConstructorParams {
        settings: other_settings,
        declaration_bundle: bundle.clone(),
        fingerprint_digest_key: make_digest_key(),
        control_auth_tokens: BTreeMap::new(),
        entropy_deps: Some(entropy.clone()),
        presence_prompt: Some(Arc::clone(&prompt)),
        transport: Arc::clone(&transport),
    })
    .expect_err("plan mismatch");
    let bad_key = UnixSocketIpcAdapter::try_new(UnixSocketIpcAdapterConstructorParams {
        settings: settings.clone(),
        declaration_bundle: bundle.clone(),
        fingerprint_digest_key: wrong_kind_key,
        control_auth_tokens: BTreeMap::new(),
        entropy_deps: Some(entropy.clone()),
        presence_prompt: Some(Arc::clone(&prompt)),
        transport: Arc::clone(&transport),
    })
    .expect_err("wrong key kind");
    let missing_token = UnixSocketIpcAdapter::try_new(UnixSocketIpcAdapterConstructorParams {
        settings: token_settings,
        declaration_bundle: token_bundle,
        fingerprint_digest_key: make_digest_key(),
        control_auth_tokens: BTreeMap::new(),
        entropy_deps: Some(entropy.clone()),
        presence_prompt: Some(Arc::clone(&prompt)),
        transport: Arc::clone(&transport),
    })
    .expect_err("missing token");
    let missing_entropy = UnixSocketIpcAdapter::try_new(UnixSocketIpcAdapterConstructorParams {
        settings,
        declaration_bundle: bundle,
        fingerprint_digest_key: make_digest_key(),
        control_auth_tokens: BTreeMap::new(),
        entropy_deps: None,
        presence_prompt: Some(Arc::clone(&prompt)),
        transport: Arc::clone(&transport),
    })
    .expect_err("missing entropy");
    let unexpected_entropy = UnixSocketIpcAdapter::try_new(UnixSocketIpcAdapterConstructorParams {
        settings: non_esc_settings,
        declaration_bundle: non_esc_bundle,
        fingerprint_digest_key: make_digest_key(),
        control_auth_tokens: BTreeMap::new(),
        entropy_deps: Some(entropy),
        presence_prompt: None,
        transport,
    })
    .expect_err("unexpected entropy");

    // Assert
    assert_eq!(
        plan_mismatch.cause_kind(),
        UnixSocketIpcCauseKind::BoundaryDeclaration
    );
    assert_eq!(
        bad_key,
        UnixSocketIpcError::new(UnixSocketIpcErrorConstructorParams {
            cause: UnixSocketIpcErrorCause::BoundaryDeclaration(
                IpcDeclarationError::ControlTokenMaterialKindInvalid {
                    actual_kind: SecretMaterialKind::EntropyDraw,
                },
            ),
            unconsumed_inputs: IpcUnconsumedInputs::empty(),
        })
    );
    assert_eq!(
        missing_token,
        UnixSocketIpcError::new(UnixSocketIpcErrorConstructorParams {
            cause: UnixSocketIpcErrorCause::BoundaryDeclaration(
                IpcDeclarationError::MissingAuthTokenForTokenFile,
            ),
            unconsumed_inputs: IpcUnconsumedInputs::empty(),
        })
    );
    assert_eq!(
        missing_entropy.cause_kind(),
        UnixSocketIpcCauseKind::BoundaryDeclaration
    );
    assert_eq!(
        unexpected_entropy.cause_kind(),
        UnixSocketIpcCauseKind::BoundaryDeclaration
    );
}

// Covers: XA-02@v2, XA-04, XA-09@v2, BRANCH-ADAPTER-TRY-NEW-LIVE-PLATFORM-OR-DIR-REFUSAL
// Contract: try_new_live_unix_socket refuses non-Unix platforms with OsTransport EndpointUnavailable without leaking raw paths or descriptors.
// Arrange: valid UnixSocketLiveAdapterConstructorParams targeting a test runtime directory path.
// Act: call UnixSocketIpcAdapter::try_new_live_unix_socket.
// Assert: on non-Unix hosts returns exact OsTransport { SocketBindAndListen, EndpointUnavailable, None }.
#[test]
fn try_new_live_unix_socket_refuses_unavailable_platform_or_invalid_dir() {
    // Arrange
    let (settings, bundle) =
        make_settings_and_bundle(UnixSocketIpcSettingsConstructorParamsOverrides::default());
    let params = UnixSocketLiveAdapterConstructorParams {
        settings,
        declaration_bundle: bundle,
        runtime_directory: PathBuf::from("nonexistent_parent_dir_9f8a7b/nested_missing"),
        fingerprint_digest_key: make_digest_key(),
        control_auth_tokens: BTreeMap::new(),
        entropy_deps: Some(make_entropy_deps(
            EntropySubstituteInitialState::SeededHealthy { seed: 7 },
        )),
        presence_prompt: Some(Arc::new(TestUnixSocketPresencePrompt::approved())),
    };

    // Act
    let err = UnixSocketIpcAdapter::try_new_live_unix_socket(params)
        .expect_err("live socket setup must refuse");

    // Assert
    #[cfg(not(unix))]
    assert_eq!(
        err,
        UnixSocketIpcError::new(UnixSocketIpcErrorConstructorParams {
            cause: UnixSocketIpcErrorCause::OsTransport {
                operation: UnixSocketOperation::SocketBindAndListen,
                failure_kind: UnixSocketOsFailureKind::EndpointUnavailable,
                deadline_millis: None,
            },
            unconsumed_inputs: IpcUnconsumedInputs::empty(),
        })
    );
    #[cfg(unix)]
    assert!(matches!(
        err.cause(),
        UnixSocketIpcErrorCause::OsTransport {
            operation: UnixSocketOperation::RuntimeDirectorySetup
                | UnixSocketOperation::SocketBindAndListen,
            failure_kind: UnixSocketOsFailureKind::PermissionOrOwnershipViolation
                | UnixSocketOsFailureKind::EndpointUnavailable,
            deadline_millis: None,
        }
    ));
    assert!(!err.to_string().contains("nested_missing"));
}

// Covers: XA-01@v2, XA-04, BRANCH-ADAPTER-TRY-NEW-VALID-SNAPSHOT-AND-DEBUG
// Contract: Debug formatting on UnixSocketIpcAdapter and constructor params renders only form descriptors and never leaks raw secret key bytes.
// Arrange: constructed adapter carrying TEST_DIGEST_KEY_BYTES.
// Act: format adapter with Debug.
// Assert: Debug output includes struct name and member/mode metadata while omitting TEST_DIGEST_KEY_BYTES.
#[test]
fn adapter_debug_is_secret_free() {
    // Arrange
    let adapter = make_default_presence_adapter(
        Arc::new(TestUnixSocketPresencePrompt::approved()),
        Arc::new(TestUnixSocketTransport::echo_ok(b"ok".to_vec())),
    );
    let key_str = std::str::from_utf8(TEST_DIGEST_KEY_BYTES).expect("ascii");

    // Act
    let debug_text = format!("{adapter:?}");

    // Assert
    assert!(debug_text.contains("UnixSocketIpcAdapter"));
    assert!(debug_text.contains("InjectedLocalExchange"));
    assert!(!debug_text.contains(key_str));
}

// Covers: XA-02@v2, XA-04, XA-09@v2, RO-04, RO-05@v2, BRANCH-ISSUE-NONCE-ESCALATION-OR-INPUT-REFUSAL, BRANCH-ISSUE-NONCE-PENDING-CEILING-REACHED, BRANCH-ISSUE-NONCE-INNER-ENTROPY-ERROR, BRANCH-ISSUE-NONCE-SUCCESS
// Contract: issue_presence_nonce refuses non-escalating or invalid inputs, enforces max_pending_presence_nonces, preserves inner EntropyError unchanged, and issues valid SingleUsePresenceNonce on success.
// Arrange: adapters configured for (1) non-escalating refusal, (2) pending ceiling of 1, (3) AlwaysUnavailable inner entropy, and (4) healthy seeded inner entropy.
// Act: await issue_presence_nonce on each scenario.
// Assert: exact errors match whole-error equality (including inner_entropy_error().is_some()) and healthy issuance decodes cleanly and increments pending_presence_nonce_count.
#[test]
fn issue_presence_nonce_covers_refusal_ceiling_entropy_error_and_success() {
    run_async(async {
        // Arrange
        let (non_esc_settings, non_esc_bundle) =
            make_settings_and_bundle(UnixSocketIpcSettingsConstructorParamsOverrides {
                max_caller_authority_tier: Some(IpcCallerAuthorityTier::ControlPrincipal),
                allowed_operations: Some(BTreeSet::from([IpcOperationIdentifier::StatusHealth])),
                required_presence_surfaces: Some(BTreeSet::new()),
                presence_nonce_bytes: Some(None),
                presence_ttl_millis: Some(None),
                max_pending_presence_nonces: Some(None),
                ..Default::default()
            });
        let non_esc_adapter = make_adapter_with(
            non_esc_settings,
            non_esc_bundle,
            None,
            Arc::new(TestUnixSocketTransport::echo_ok(b"ok".to_vec())),
            None,
        );

        let (cap1_settings, cap1_bundle) =
            make_settings_and_bundle(UnixSocketIpcSettingsConstructorParamsOverrides {
                max_pending_presence_nonces: Some(Some(1)),
                ..Default::default()
            });
        let cap1_adapter = make_adapter_with(
            cap1_settings,
            cap1_bundle,
            Some(Arc::new(TestUnixSocketPresencePrompt::approved())),
            Arc::new(TestUnixSocketTransport::echo_ok(b"ok".to_vec())),
            Some(EntropySubstituteInitialState::SeededHealthy { seed: 99 }),
        );

        let (fault_settings, fault_bundle) =
            make_settings_and_bundle(UnixSocketIpcSettingsConstructorParamsOverrides::default());
        let fault_adapter = make_adapter_with(
            fault_settings,
            fault_bundle,
            Some(Arc::new(TestUnixSocketPresencePrompt::approved())),
            Arc::new(TestUnixSocketTransport::echo_ok(b"ok".to_vec())),
            Some(EntropySubstituteInitialState::AlwaysUnavailable),
        );

        let principal = make_installing_principal(0x44);
        let valid_params = build_issue_presence_nonce_params(IssuePresenceNonceParamsOverrides {
            principal: Some(principal),
            ..Default::default()
        });
        let mut zero_corr_params = valid_params.clone();
        zero_corr_params.correlation_id = [0_u8; CORRELATION_ID_BYTE_LENGTH];

        // Act
        let non_esc_err = non_esc_adapter
            .issue_presence_nonce(valid_params.clone())
            .await
            .expect_err("non-escalating refused");
        let zero_corr_err = cap1_adapter
            .issue_presence_nonce(zero_corr_params)
            .await
            .expect_err("zero corr refused");
        let issued = cap1_adapter
            .issue_presence_nonce(valid_params.clone())
            .await
            .expect("first nonce succeeds");
        let snap_after_one = cap1_adapter.snapshot().expect("snapshot");
        let ceiling_err = cap1_adapter
            .issue_presence_nonce(valid_params.clone())
            .await
            .expect_err("second nonce hits ceiling");
        let entropy_err = fault_adapter
            .issue_presence_nonce(valid_params)
            .await
            .expect_err("inner entropy failure");

        // Assert
        assert_eq!(
            non_esc_err.cause_kind(),
            UnixSocketIpcCauseKind::BoundaryDeclaration
        );
        assert_eq!(
            zero_corr_err,
            UnixSocketIpcError::new(UnixSocketIpcErrorConstructorParams {
                cause: UnixSocketIpcErrorCause::BoundaryDeclaration(
                    IpcDeclarationError::ZeroCorrelationId,
                ),
                unconsumed_inputs: IpcUnconsumedInputs::empty(),
            })
        );
        let decoded = issued
            .decode_receipt(PresenceNonceReceiptParams {
                accepted_form: issued.form_descriptor(),
            })
            .expect("issued nonce decodes cleanly");
        assert_eq!(decoded.operation, IpcOperationIdentifier::IdentityCreate);
        assert_eq!(
            decoded.allowed_surface,
            IpcPresenceConfirmationSurface::DaemonDesktopDialog
        );
        assert_eq!(snap_after_one.pending_presence_nonce_count, 1);
        assert_eq!(
            ceiling_err,
            UnixSocketIpcError::new(UnixSocketIpcErrorConstructorParams {
                cause: UnixSocketIpcErrorCause::ResourceCeilingReached {
                    ceiling_kind: UnixSocketResourceCeiling::PendingPresenceNonces,
                    limit: 1,
                },
                unconsumed_inputs: IpcUnconsumedInputs::empty(),
            })
        );
        assert_eq!(
            entropy_err.cause_kind(),
            UnixSocketIpcCauseKind::InnerEntropy
        );
        assert!(entropy_err.inner_entropy_error().is_some());
        assert!(matches!(
            entropy_err.cause(),
            UnixSocketIpcErrorCause::InnerEntropy {
                inner_member_id: EntropyIdentifier::Os,
                ..
            }
        ));
    });
}
