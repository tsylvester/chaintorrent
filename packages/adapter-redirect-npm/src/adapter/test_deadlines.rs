//! Deadline-elapsed telemetry and inner `FilesystemError` source-chain preservation tests for [`super`].

use std::error::Error;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, FencingToken, FencingTokenConstructorParams, InputFingerprint,
    InputFingerprintConstructorParams,
};
use boundary_wrappers::secret_wrapper::{KEYED_DIGEST_BYTE_LENGTH, KeyedDigest};
use filesystem_port::error::FilesystemError;
use filesystem_port::port::{
    FilesystemPortCallFuture, FilesystemPortCallParams, FilesystemPortCallPayload, IFilesystemPort,
};
use filesystem_port::port_substitute::{
    FilesystemSubstituteState, TransitionFilesystemSubstituteStateParams,
    TransitionFilesystemSubstituteStatePayload,
};
use redirect_port::declaration::{
    RedirectConsentInput, RedirectExecutionPayload, RedirectInput, RedirectInvocationEnvelope,
    RedirectOperationKind, RedirectScopedBinding,
};
use redirect_port::error::RedirectDisposition;
use redirect_port::port::{
    IRedirectPort, RedirectObserveParams, RedirectObservePayload, RedirectPortParams,
};
use telemetry_capture::capture::{ArmCaptureParams, arm};

use crate::settings::{
    NpmRedirectCallDeadlinesParams, NpmRedirectSettings, NpmRedirectSettingsParamsOverrides,
    build_npm_redirect_settings_params,
};

use super::interface::NPM_REDIRECT_TRACING_TARGET;
use super::mock::{
    NpmRedirectAdapterParamsOverrides, NpmRedirectFilesystemCollaboratorOverrides,
    build_npm_redirect_adapter, build_npm_redirect_filesystem_collaborator,
};
use super::test::{
    make_fs_sub_and_collab, make_key, make_nonce, make_plan, make_principal, make_store_deps,
    make_user_scope_form,
};

struct HangingFilesystemPort;

impl IFilesystemPort for HangingFilesystemPort {
    fn invoke<'a>(
        &'a self,
        _params: FilesystemPortCallParams,
        _payload: FilesystemPortCallPayload,
    ) -> FilesystemPortCallFuture<'a> {
        Box::pin(std::future::pending())
    }
}

/// Covers: XA-04, RO-04, RO-05@v2, BRANCH-INVOKE-DEADLINE-ELAPSED, BRANCH-OBSERVE-FILESYSTEM-OR-DEADLINE-FAILURE
/// Contract: hanging filesystem port triggers bounded tokio::time::timeout emitting deadline_elapsed naming the governing settings field with zero measured duration, and filesystem failures preserve FilesystemError via Error::source.
/// Arrange: an NpmRedirectAdapter with 100ms call deadlines over a hanging IFilesystemPort, a second adapter over a PreEffectIoUnavailable FilesystemPortSubstitute, and armed telemetry capture.
/// Act: invoke BackupAndApply and observe_settlement on the hanging adapter under paused virtual time, and invoke observe_settlement on the failing substitute adapter.
/// Assert: invoke times out with AmbiguousInFlightFailure, observe times out with PreEffectFailure, failing filesystem preserves FilesystemError via Error::source, and telemetry records apply_deadline_millis and observe_deadline_millis deadline_elapsed events with zero duration fields.
#[test]
fn deadline_elapsed_and_filesystem_error_source_chain() -> Result<(), Box<dyn Error>> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()?;
    rt.block_on(async {
        // Arrange
        let short_deadlines = NpmRedirectCallDeadlinesParams {
            apply_deadline_millis: 100,
            restore_deadline_millis: 100,
            finalize_deadline_millis: 100,
            observe_deadline_millis: 100,
        };
        let settings = NpmRedirectSettings::try_new(build_npm_redirect_settings_params(
            NpmRedirectSettingsParamsOverrides {
                call_deadlines: Some(short_deadlines),
                ..Default::default()
            },
        ))?;
        let hanging_collab = build_npm_redirect_filesystem_collaborator(
            Arc::new(HangingFilesystemPort),
            NpmRedirectFilesystemCollaboratorOverrides::default(),
        );
        let hanging_adapter = build_npm_redirect_adapter(
            hanging_collab,
            make_store_deps(),
            NpmRedirectAdapterParamsOverrides {
                settings: Some(settings),
                ..Default::default()
            },
        );
        let (fs_sub, fs_collab) = make_fs_sub_and_collab();
        let _ = fs_sub.transition_service_state(
            TransitionFilesystemSubstituteStateParams {
                target_state: FilesystemSubstituteState::PreEffectIoUnavailable,
            },
            TransitionFilesystemSubstituteStatePayload,
        );
        let failing_adapter = build_npm_redirect_adapter(
            fs_collab,
            make_store_deps(),
            NpmRedirectAdapterParamsOverrides::default(),
        );
        let scope_form = make_user_scope_form();
        let apply_plan = make_plan(RedirectOperationKind::BackupAndApply, 4_873)?;
        let principal = make_principal()?;
        let token = FencingToken::try_new(FencingTokenConstructorParams { sequence: 1 })?;
        let guard = arm(ArmCaptureParams {
            targets: vec![NPM_REDIRECT_TRACING_TARGET.to_owned()],
            max_records: 32,
        });

        // Act
        let invoke_timeout = hanging_adapter
            .invoke(
                RedirectPortParams {
                    plan_params: apply_plan,
                    reclaimed_lease_token: None,
                },
                RedirectExecutionPayload {
                    idempotency_key: make_key(ExecutionIdempotencyScopeKind::StageExecution, 0x77)?,
                    envelope: RedirectInvocationEnvelope::Fresh(Box::new(RedirectInput {
                        scope_form,
                        authorizing_principal: principal.clone(),
                        scoped_binding: RedirectScopedBinding::User,
                        loopback_port: apply_plan.loopback_port,
                        consent: RedirectConsentInput::PresenceConfirmed {
                            presence_nonce: make_nonce(b"DEADLINE_NONCE_16")?,
                        },
                        prior_snapshot: None,
                    })),
                },
            )
            .await;
        let observe_timeout = hanging_adapter
            .observe_settlement(
                RedirectObserveParams {
                    plan_params: apply_plan,
                    expected_active_scope_form: scope_form,
                    reclaimed_lease_token: token,
                },
                RedirectObservePayload {
                    idempotency_key: make_key(ExecutionIdempotencyScopeKind::StageExecution, 0x88)?,
                    recorded_input_fingerprint: InputFingerprint::try_new(
                        InputFingerprintConstructorParams {
                            digest: KeyedDigest {
                                bytes: [0x44_u8; KEYED_DIGEST_BYTE_LENGTH],
                            },
                        },
                    )?,
                    authorizing_principal: principal.clone(),
                    scoped_binding: RedirectScopedBinding::User,
                    prior_snapshot: None,
                },
            )
            .await;
        let observe_fs_err = failing_adapter
            .observe_settlement(
                RedirectObserveParams {
                    plan_params: apply_plan,
                    expected_active_scope_form: scope_form,
                    reclaimed_lease_token: token,
                },
                RedirectObservePayload {
                    idempotency_key: make_key(ExecutionIdempotencyScopeKind::StageExecution, 0x99)?,
                    recorded_input_fingerprint: InputFingerprint::try_new(
                        InputFingerprintConstructorParams {
                            digest: KeyedDigest {
                                bytes: [0x55_u8; KEYED_DIGEST_BYTE_LENGTH],
                            },
                        },
                    )?,
                    authorizing_principal: principal,
                    scoped_binding: RedirectScopedBinding::User,
                    prior_snapshot: None,
                },
            )
            .await;
        let captured = guard.finish();

        // Assert
        let inv_err = match invoke_timeout {
            Err(err) => err,
            Ok(_) => return Err("expected invoke timeout error".into()),
        };
        assert_eq!(
            inv_err.disposition(),
            RedirectDisposition::AmbiguousInFlightFailure
        );
        let obs_t_err = match observe_timeout {
            Err(err) => err,
            Ok(_) => return Err("expected observe timeout error".into()),
        };
        assert_eq!(
            obs_t_err.disposition(),
            RedirectDisposition::PreEffectFailure
        );
        let fs_err = match observe_fs_err {
            Err(err) => err,
            Ok(_) => return Err("expected observe filesystem error".into()),
        };
        assert!(fs_err.find_source_in_chain::<FilesystemError>().is_some());
        assert!(captured.events.iter().any(|e| {
            e.field("event") == Some("deadline_elapsed")
                && e.field("deadline_field") == Some("apply_deadline_millis")
        }));
        assert!(captured.events.iter().any(|e| {
            e.field("event") == Some("deadline_elapsed")
                && e.field("deadline_field") == Some("observe_deadline_millis")
        }));
        for event in &captured.events {
            assert!(!event.fields.contains_key("duration_micros"));
            assert!(!event.fields.contains_key("duration_millis"));
        }
        Ok(())
    })
} // deadline_elapsed_and_filesystem_error_source_chain
