//! Unit tests for `NamedPipeIpcAdapter::try_new`, `ledger_snapshot`, `issue_presence_nonce`, and `NamedPipeIpcAdapterInitError` Display/source.

#![allow(clippy::expect_used)]

use std::error::Error;
use std::sync::Arc;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapper, SecretWrapperConstructorParams,
};
use entropy_port::call::{EntropyCallDeps, EntropyMemberMap};
use entropy_port::declaration::{
    EntropyDeclaration, EntropyDeclarationConstructorParams, EntropyDeclarationOrigin,
    EntropyEffectProfile, EntropyIdentifier, EntropyInnerSelections, EntropyOutputInheritance,
    EntropyPostAdmissionFailureCapability, EntropySlotRelation,
};
use entropy_port::error::{EntropyDisposition, EntropyError};
use entropy_port::port_substitute::{
    EntropyPortSubstitute, EntropyPortSubstituteConstructorParamsOverrides,
    EntropySubstituteInitialState, build_entropy_port_substitute_constructor_params,
};
use ipc_port::declaration::{
    IpcCallerAuthorityTier, IpcOperationIdentifier, IpcPresenceConfirmationSurface,
    IpcPrincipalAuthMechanism, MAX_IPC_PAYLOAD_BODY_BYTES, MIN_CONTROL_AUTH_TOKEN_BYTES,
};
use ipc_port::error::{IpcDisposition, IpcRefusalDetail};

use crate::declaration::NamedPipeIpcDeclarationError;
use crate::error::{NamedPipeErrorKind, NamedPipeIpcError};
use crate::settings::{NamedPipeIpcSettingsOverrides, build_named_pipe_ipc_settings};

use super::{
    NamedPipeIpcAdapter, NamedPipeIpcAdapterConstructorParamsOverrides,
    NamedPipeIpcAdapterInitError, NamedPipePresenceNonceIssueParamsOverrides,
    build_named_pipe_ipc_adapter, build_named_pipe_ipc_adapter_constructor_params,
    build_named_pipe_presence_nonce_issue_params, default_os_entropy_call_deps,
    default_os_entropy_declaration, empty_control_auth_tokens,
};

/// Covers: XA-01@v2, XA-02@v2, XA-04, RO-05@v2, BRANCH-ADAPTER-TRY-NEW-DECLARATION-OR-ENTROPY-WIRING-REFUSAL, BRANCH-ADAPTER-TRY-NEW-SECRET-OR-RESPONSE-CEILING-REFUSAL, BRANCH-ADAPTER-INIT-ERROR-DISPLAY-AND-SOURCE
/// Contract: NamedPipeIpcAdapter::try_new refuses missing/unexpected inner entropy collaborators, unregistered Os member, narrow upstream entropy declaration, invalid digest key/tokens, missing declared token, and oversized response payload with secret-free Display and exact Error::source.
/// Arrange: constructor parameter variants violating each try_new precondition.
/// Act: call NamedPipeIpcAdapter::try_new on each variant and inspect Display and Error::source.
/// Assert: each variant yields the exact NamedPipeIpcAdapterInitError variant with secret-free Display and Some(source) only for Declaration.
#[test]
fn adapter_try_new_entropy_wiring_and_secret_refusals() {
    // Arrange / Act / Assert
    let missing_entropy =
        NamedPipeIpcAdapter::try_new(build_named_pipe_ipc_adapter_constructor_params(
            NamedPipeIpcAdapterConstructorParamsOverrides {
                entropy_deps: Some(None),
                ..Default::default()
            },
        ))
        .expect_err("missing entropy_deps must fail");
    assert_eq!(
        missing_entropy,
        NamedPipeIpcAdapterInitError::MissingInnerEntropyCollaborator
    );
    assert!(missing_entropy.source().is_none());
    assert!(!missing_entropy.to_string().is_empty());

    let any_local_settings = build_named_pipe_ipc_settings(NamedPipeIpcSettingsOverrides {
        max_caller_authority_tier: Some(IpcCallerAuthorityTier::AnyLocalCaller),
        ..Default::default()
    });
    let unexpected_entropy =
        NamedPipeIpcAdapter::try_new(build_named_pipe_ipc_adapter_constructor_params(
            NamedPipeIpcAdapterConstructorParamsOverrides {
                settings: Some(any_local_settings),
                entropy_deps: Some(Some(default_os_entropy_call_deps(1))),
                entropy_declaration: Some(Some(default_os_entropy_declaration())),
                ..Default::default()
            },
        ))
        .expect_err("unexpected entropy collaborator must fail");
    assert_eq!(
        unexpected_entropy,
        NamedPipeIpcAdapterInitError::UnexpectedInnerEntropyCollaborator
    );
    assert!(unexpected_entropy.source().is_none());

    let unregistered_os =
        NamedPipeIpcAdapter::try_new(build_named_pipe_ipc_adapter_constructor_params(
            NamedPipeIpcAdapterConstructorParamsOverrides {
                entropy_deps: Some(Some(EntropyCallDeps {
                    members: EntropyMemberMap::new(),
                })),
                ..Default::default()
            },
        ))
        .expect_err("unregistered Os member must fail");
    assert_eq!(
        unregistered_os,
        NamedPipeIpcAdapterInitError::EntropyMemberNotRegistered {
            member_id: EntropyIdentifier::Os,
        }
    );
    assert!(unregistered_os.to_string().contains("os"));

    let too_narrow_entropy = EntropyDeclaration::try_new(EntropyDeclarationConstructorParams {
        identifier: EntropyIdentifier::Os,
        min_draw_byte_length: 1,
        max_draw_byte_length: 16,
        slot_relation: EntropySlotRelation::RequestWidthMatchesPlanDrawWidth,
        output_inheritance: EntropyOutputInheritance::DrawWidthFromRequestAndPlanParams,
        inner_selections: EntropyInnerSelections::None,
        effect_profile: EntropyEffectProfile::NoIrreversibleEffect,
        post_admission_failure:
            EntropyPostAdmissionFailureCapability::MayFailPreEffectOrRefuseReceipt,
        origin: EntropyDeclarationOrigin::Static,
    })
    .expect("narrow entropy declaration constructs");
    let scope_err = NamedPipeIpcAdapter::try_new(build_named_pipe_ipc_adapter_constructor_params(
        NamedPipeIpcAdapterConstructorParamsOverrides {
            entropy_declaration: Some(Some(too_narrow_entropy)),
            ..Default::default()
        },
    ))
    .expect_err("narrow entropy declaration must fail handle-scope narrowing");
    assert!(matches!(
        scope_err,
        NamedPipeIpcAdapterInitError::Declaration(_)
    ));
    assert!(
        scope_err
            .source()
            .and_then(|s| s.downcast_ref::<NamedPipeIpcDeclarationError>())
            .is_some()
    );

    let bad_digest_key = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::EntropyDraw {
            declared_byte_length: 32,
        },
        secret_bytes: vec![0x11_u8; 32],
    })
    .expect("entropy draw secret constructs");
    let key_err = NamedPipeIpcAdapter::try_new(build_named_pipe_ipc_adapter_constructor_params(
        NamedPipeIpcAdapterConstructorParamsOverrides {
            fingerprint_digest_key: Some(bad_digest_key),
            ..Default::default()
        },
    ))
    .expect_err("non-VerificationSecret digest key must fail");
    assert_eq!(
        key_err,
        NamedPipeIpcAdapterInitError::InvalidFingerprintDigestKeyMaterial {
            actual_kind: SecretMaterialKind::EntropyDraw,
        }
    );

    let bad_token_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: 16,
    };
    let bad_token = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: bad_token_form,
        secret_bytes: vec![0x22_u8; 16],
    })
    .expect("16-byte secret constructs");
    let mut invalid_tokens = empty_control_auth_tokens();
    let _ = invalid_tokens.insert(bad_token_form, bad_token);
    let token_form_err =
        NamedPipeIpcAdapter::try_new(build_named_pipe_ipc_adapter_constructor_params(
            NamedPipeIpcAdapterConstructorParamsOverrides {
                control_auth_tokens: Some(invalid_tokens),
                ..Default::default()
            },
        ))
        .expect_err("out-of-range control token form must fail");
    assert_eq!(
        token_form_err,
        NamedPipeIpcAdapterInitError::InvalidControlAuthTokenForm {
            form: bad_token_form,
        }
    );

    let key_form_32 = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: MIN_CONTROL_AUTH_TOKEN_BYTES,
    };
    let wrapper_form_64 = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: 64,
    };
    let wrapper_64 = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: wrapper_form_64,
        secret_bytes: vec![0x33_u8; 64],
    })
    .expect("64-byte secret constructs");
    let mut mismatch_tokens = empty_control_auth_tokens();
    let _ = mismatch_tokens.insert(key_form_32, wrapper_64);
    let mismatch_err =
        NamedPipeIpcAdapter::try_new(build_named_pipe_ipc_adapter_constructor_params(
            NamedPipeIpcAdapterConstructorParamsOverrides {
                control_auth_tokens: Some(mismatch_tokens),
                ..Default::default()
            },
        ))
        .expect_err("mismatched token wrapper form must fail");
    assert_eq!(
        mismatch_err,
        NamedPipeIpcAdapterInitError::ControlAuthTokenFormMismatch {
            key_form: key_form_32,
            wrapper_form: wrapper_form_64,
        }
    );

    let token_settings = build_named_pipe_ipc_settings(NamedPipeIpcSettingsOverrides {
        control_auth_mechanism: Some(IpcPrincipalAuthMechanism::UserOnlyTokenFile),
        ..Default::default()
    });
    let missing_token_err =
        NamedPipeIpcAdapter::try_new(build_named_pipe_ipc_adapter_constructor_params(
            NamedPipeIpcAdapterConstructorParamsOverrides {
                settings: Some(token_settings),
                control_auth_tokens: Some(empty_control_auth_tokens()),
                ..Default::default()
            },
        ))
        .expect_err("missing declared token must fail");
    assert_eq!(
        missing_token_err,
        NamedPipeIpcAdapterInitError::MissingDeclaredControlAuthToken {
            expected_form: key_form_32,
        }
    );

    let big_resp_err =
        NamedPipeIpcAdapter::try_new(build_named_pipe_ipc_adapter_constructor_params(
            NamedPipeIpcAdapterConstructorParamsOverrides {
                response_payload_body: Some(vec![0_u8; MAX_IPC_PAYLOAD_BODY_BYTES + 1]),
                ..Default::default()
            },
        ))
        .expect_err("oversized response payload must fail");
    assert_eq!(
        big_resp_err,
        NamedPipeIpcAdapterInitError::ResponsePayloadExceedsCeiling {
            actual_bytes: MAX_IPC_PAYLOAD_BODY_BYTES + 1,
            max_bytes: MAX_IPC_PAYLOAD_BODY_BYTES,
        }
    );
    assert!(
        NamedPipeIpcAdapterInitError::RuntimeStateLockPoisoned
            .source()
            .is_none()
    );
    assert!(
        NamedPipeIpcAdapterInitError::RuntimeStateLockPoisoned
            .to_string()
            .contains("poisoned")
    );
}

/// Covers: XA-02@v2, XA-04, XA-09@v2, RO-04, RO-05@v2, BRANCH-ISSUE-NONCE-NOT-CONFIGURED-OR-INVALID-PARAMS, BRANCH-ISSUE-NONCE-PENDING-CAP-REACHED, BRANCH-ISSUE-NONCE-INNER-ENTROPY-FAILURE, BRANCH-ISSUE-NONCE-SUCCESS, BRANCH-ADAPTER-LEDGER-SNAPSHOT-POISONED-OR-VALID
/// Contract: issue_presence_nonce refuses unconfigured/invalid params, enforces max_pending_presence_nonces, propagates inner EntropyError unchanged inside NamedPipeIpcError, and records pending nonce digests on success.
/// Arrange: an adapter with max_pending_presence_nonces = 1, a ControlPrincipal-only adapter, and an adapter backed by an AlwaysUnavailable EntropyPortSubstitute.
/// Act: issue nonces across invalid params, success, cap-reached, and inner-entropy-failure cases.
/// Assert: each branch returns the exact expected Ok/Err disposition, downcastable inner error, and pending_presence_nonce_count.
#[test]
fn issue_presence_nonce_success_cap_invalid_params_and_inner_entropy_failure() {
    // Arrange
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio current_thread runtime builds");
    rt.block_on(async {
        let no_presence_settings = build_named_pipe_ipc_settings(NamedPipeIpcSettingsOverrides {
            max_caller_authority_tier: Some(IpcCallerAuthorityTier::ControlPrincipal),
            ..Default::default()
        });
        let no_presence_adapter =
            build_named_pipe_ipc_adapter(NamedPipeIpcAdapterConstructorParamsOverrides {
                settings: Some(no_presence_settings),
                ..Default::default()
            });

        // Act / Assert
        let unconfigured_err = no_presence_adapter
            .issue_presence_nonce(build_named_pipe_presence_nonce_issue_params(
                Default::default(),
            ))
            .await
            .expect_err("adapter without presence escalation must refuse nonce issuance");
        assert_eq!(unconfigured_err.disposition(), IpcDisposition::ValueRefusal);

        let cap1_settings = build_named_pipe_ipc_settings(NamedPipeIpcSettingsOverrides {
            max_pending_presence_nonces: Some(Some(1)),
            required_presence_surfaces: Some(std::collections::BTreeSet::from([
                IpcPresenceConfirmationSurface::DaemonDesktopDialog,
            ])),
            ..Default::default()
        });
        let cap1_adapter =
            build_named_pipe_ipc_adapter(NamedPipeIpcAdapterConstructorParamsOverrides {
                settings: Some(cap1_settings),
                ..Default::default()
            });

        let bad_op_err = cap1_adapter
            .issue_presence_nonce(build_named_pipe_presence_nonce_issue_params(
                NamedPipePresenceNonceIssueParamsOverrides {
                    operation: Some(IpcOperationIdentifier::PackageResolve),
                    ..Default::default()
                },
            ))
            .await
            .expect_err("non-presence operation must fail");
        assert_eq!(bad_op_err.disposition(), IpcDisposition::ValueRefusal);

        let bad_surface_err = cap1_adapter
            .issue_presence_nonce(build_named_pipe_presence_nonce_issue_params(
                NamedPipePresenceNonceIssueParamsOverrides {
                    allowed_surface: Some(IpcPresenceConfirmationSurface::PlatformNativePrompt),
                    ..Default::default()
                },
            ))
            .await
            .expect_err("unadmitted surface must fail");
        assert_eq!(bad_surface_err.disposition(), IpcDisposition::ValueRefusal);

        let bad_ttl_err = cap1_adapter
            .issue_presence_nonce(build_named_pipe_presence_nonce_issue_params(
                NamedPipePresenceNonceIssueParamsOverrides {
                    ttl_millis: Some(100),
                    ..Default::default()
                },
            ))
            .await
            .expect_err("ttl below min must fail");
        assert_eq!(bad_ttl_err.disposition(), IpcDisposition::ValueRefusal);

        let overflow_err = cap1_adapter
            .issue_presence_nonce(build_named_pipe_presence_nonce_issue_params(
                NamedPipePresenceNonceIssueParamsOverrides {
                    issued_at_unix_millis: Some(u64::MAX),
                    ..Default::default()
                },
            ))
            .await
            .expect_err("expiry overflow must fail");
        assert_eq!(overflow_err.disposition(), IpcDisposition::ValueRefusal);

        let issued = cap1_adapter
            .issue_presence_nonce(build_named_pipe_presence_nonce_issue_params(
                Default::default(),
            ))
            .await
            .expect("first presence nonce issues cleanly");
        assert_eq!(
            cap1_adapter
                .ledger_snapshot()
                .expect("snapshot succeeds")
                .pending_presence_nonce_count,
            1
        );
        drop(issued);

        let cap_err = cap1_adapter
            .issue_presence_nonce(build_named_pipe_presence_nonce_issue_params(
                Default::default(),
            ))
            .await
            .expect_err("second pending nonce must hit max_pending_presence_nonces");
        assert_eq!(cap_err.disposition(), IpcDisposition::ValueRefusal);
        assert_eq!(
            cap_err.refusal_detail(),
            Some(&IpcRefusalDetail::InboundQueueSaturated { max_queue_depth: 1 })
        );

        let failing_entropy =
            EntropyPortSubstitute::try_new(build_entropy_port_substitute_constructor_params(
                EntropyPortSubstituteConstructorParamsOverrides {
                    declaration: Some(default_os_entropy_declaration()),
                    handle_scope: None,
                    initial_state: Some(EntropySubstituteInitialState::AlwaysUnavailable),
                },
            ))
            .expect("AlwaysUnavailable substitute constructs");
        let mut failing_members = EntropyMemberMap::new();
        let _ = failing_members.insert(EntropyIdentifier::Os, Arc::new(failing_entropy));
        let failing_adapter =
            build_named_pipe_ipc_adapter(NamedPipeIpcAdapterConstructorParamsOverrides {
                entropy_deps: Some(Some(EntropyCallDeps {
                    members: failing_members,
                })),
                ..Default::default()
            });
        let inner_err = failing_adapter
            .issue_presence_nonce(build_named_pipe_presence_nonce_issue_params(
                Default::default(),
            ))
            .await
            .expect_err("inner entropy failure must propagate");
        assert_eq!(inner_err.disposition(), IpcDisposition::PreEffectFailure);
        let downcast = inner_err
            .downcast_member_source::<NamedPipeIpcError>()
            .expect("member source downcasts to NamedPipeIpcError");
        assert_eq!(downcast.kind(), NamedPipeErrorKind::InnerEntropyFailure);
        let inner_entropy = downcast
            .source()
            .and_then(|s| s.downcast_ref::<EntropyError>())
            .expect("Error::source downcasts to EntropyError");
        assert_eq!(
            inner_entropy.disposition(),
            EntropyDisposition::PreEffectFailure
        );
    });
}
