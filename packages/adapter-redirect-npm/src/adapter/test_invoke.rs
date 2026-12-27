//! Lifecycle, settings-bound refusal, `observe_settlement`, and `telemetry_capture::capture` verification tests for [`super`].

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, FencingToken, FencingTokenConstructorParams, InputFingerprint,
    InputFingerprintConstructorParams,
};
use boundary_wrappers::secret_wrapper::{KEYED_DIGEST_BYTE_LENGTH, KeyedDigest};
use redirect_port::declaration::{
    RedirectConsentInput, RedirectExecutionPayload, RedirectInput, RedirectInvocationEnvelope,
    RedirectLoopbackPort, RedirectLoopbackPortConstructorParams, RedirectOperationKind,
    RedirectScopedBinding, RedirectSnapshotLifecycleState,
};
use redirect_port::error::{RedirectDisposition, RedirectRefusalKind};
use redirect_port::port::{
    IRedirectPort, RedirectObserveParams, RedirectObservePayload, RedirectPortParams,
    RedirectSettlementObservationKind,
};
use telemetry_capture::capture::{ArmCaptureParams, arm};

use crate::error::{NpmRedirectError, NpmRedirectFailureCategory};
use crate::settings::{
    NpmLoopbackPortBoundsParams, NpmRedirectSettings, NpmRedirectSettingsParamsOverrides,
    build_npm_redirect_settings_params,
};

use super::interface::NPM_REDIRECT_TRACING_TARGET;
use super::mock::{NpmRedirectAdapterParamsOverrides, build_npm_redirect_adapter};
use super::test::{
    make_fs_sub_and_collab, make_key, make_nonce, make_plan, make_principal, make_store_deps,
    make_user_scope_form,
};

/// Covers: SI-07@v3, IC-06@v4, XA-03@v4, XA-04, RO-04, RO-05@v2, BRANCH-INVOKE-PRE-CUSTODY-PORT-ACCEPTANCE-OR-SETTINGS-REFUSED, BRANCH-INVOKE-FRESH-LEASE-ACQUIRE-REPLAY-OR-REFUSED, BRANCH-INVOKE-FRESH-BACKUP-AND-APPLY-SUCCESS-OR-FAILURE, BRANCH-INVOKE-FRESH-COMPENSATE-RESTORE-SUCCESS-OR-FAILURE, BRANCH-INVOKE-FRESH-FINALIZE-REDIRECT-SUCCESS-OR-FAILURE, BRANCH-INVOKE-RESUME-BY-KEY-REPLAY-OR-FENCED-EXECUTE, BRANCH-OBSERVE-PAYLOAD-VALIDATION-REFUSED, BRANCH-OBSERVE-HOST-SETTLEMENT-CLASSIFIED
/// Contract: full apply/finalize/restore lifecycle, settings-bound refusal, observe_settlement classification, and telemetry capture verify spans, outcome events, zero measured durations, and zero secret or presence-nonce leakage.
/// Arrange: an NpmRedirectAdapter with loopback port bounds 4000..=5000 over filesystem and store substitutes, a sentinel presence-confirmation nonce, and armed telemetry capture.
/// Act: invoke with out-of-range port 6000, apply on port 4873, replay via ResumeByKey, observe settled state, invoke invalid observe payload, finalize, and restore.
/// Assert: out-of-range port returns ValueRefusal recovering the nonce, replay matches apply, observe classifies CommittedOutput and refuses invalid payloads, finalize/restore emit FinalizedActive/CompensatedRestored, and telemetry records spans/outcomes with zero durations and zero nonce leakage.
#[test]
fn invoke_lifecycle_settings_refusal_observe_and_telemetry() -> Result<(), Box<dyn Error>> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()?;
    rt.block_on(async {
        // Arrange
        let (_, collab) = make_fs_sub_and_collab();
        let store_deps = make_store_deps();
        let min_port =
            RedirectLoopbackPort::try_new(RedirectLoopbackPortConstructorParams { port: 4_000 })?;
        let max_port =
            RedirectLoopbackPort::try_new(RedirectLoopbackPortConstructorParams { port: 5_000 })?;
        let narrowed_params =
            build_npm_redirect_settings_params(NpmRedirectSettingsParamsOverrides {
                loopback_port_bounds: Some(NpmLoopbackPortBoundsParams { min_port, max_port }),
                ..Default::default()
            });
        let settings = NpmRedirectSettings::try_new(narrowed_params)?;
        let adapter = build_npm_redirect_adapter(
            collab,
            store_deps,
            NpmRedirectAdapterParamsOverrides {
                settings: Some(settings),
                ..Default::default()
            },
        );
        let scope_form = make_user_scope_form();
        let principal = make_principal()?;
        let nonce_sentinel = b"SENTINEL_NONCE_32_BYTES_01234567";
        let guard = arm(ArmCaptureParams {
            targets: vec![NPM_REDIRECT_TRACING_TARGET.to_owned()],
            max_records: 64,
        });

        // Act
        let bad_port_plan = make_plan(RedirectOperationKind::BackupAndApply, 6_000)?;
        let bad_port_res = adapter
            .invoke(
                RedirectPortParams {
                    plan_params: bad_port_plan,
                    reclaimed_lease_token: None,
                },
                RedirectExecutionPayload {
                    idempotency_key: make_key(ExecutionIdempotencyScopeKind::StageExecution, 0x11)?,
                    envelope: RedirectInvocationEnvelope::Fresh(Box::new(RedirectInput {
                        scope_form,
                        authorizing_principal: principal.clone(),
                        scoped_binding: RedirectScopedBinding::User,
                        loopback_port: bad_port_plan.loopback_port,
                        consent: RedirectConsentInput::PresenceConfirmed {
                            presence_nonce: make_nonce(nonce_sentinel)?,
                        },
                        prior_snapshot: None,
                    })),
                },
            )
            .await;

        let apply_plan = make_plan(RedirectOperationKind::BackupAndApply, 4_873)?;
        let apply_key = make_key(ExecutionIdempotencyScopeKind::StageExecution, 0x22)?;
        let apply_out = adapter
            .invoke(
                RedirectPortParams {
                    plan_params: apply_plan,
                    reclaimed_lease_token: None,
                },
                RedirectExecutionPayload {
                    idempotency_key: apply_key,
                    envelope: RedirectInvocationEnvelope::Fresh(Box::new(RedirectInput {
                        scope_form,
                        authorizing_principal: principal.clone(),
                        scoped_binding: RedirectScopedBinding::User,
                        loopback_port: apply_plan.loopback_port,
                        consent: RedirectConsentInput::PresenceConfirmed {
                            presence_nonce: make_nonce(nonce_sentinel)?,
                        },
                        prior_snapshot: None,
                    })),
                },
            )
            .await?;

        let replayed_out = adapter
            .invoke(
                RedirectPortParams {
                    plan_params: apply_plan,
                    reclaimed_lease_token: None,
                },
                RedirectExecutionPayload {
                    idempotency_key: apply_key,
                    envelope: RedirectInvocationEnvelope::ResumeByKey,
                },
            )
            .await?;

        let token = FencingToken::try_new(FencingTokenConstructorParams { sequence: 2 })?;
        let obs_committed = adapter
            .observe_settlement(
                RedirectObserveParams {
                    plan_params: apply_plan,
                    expected_active_scope_form: scope_form,
                    reclaimed_lease_token: token,
                },
                RedirectObservePayload {
                    idempotency_key: apply_key,
                    recorded_input_fingerprint: InputFingerprint::try_new(
                        InputFingerprintConstructorParams {
                            digest: KeyedDigest {
                                bytes: [0x33_u8; KEYED_DIGEST_BYTE_LENGTH],
                            },
                        },
                    )?,
                    authorizing_principal: principal.clone(),
                    scoped_binding: RedirectScopedBinding::User,
                    prior_snapshot: None,
                },
            )
            .await?;

        let bad_observe = adapter
            .observe_settlement(
                RedirectObserveParams {
                    plan_params: make_plan(RedirectOperationKind::FinalizeRedirect, 4_873)?,
                    expected_active_scope_form: scope_form,
                    reclaimed_lease_token: token,
                },
                RedirectObservePayload {
                    idempotency_key: make_key(ExecutionIdempotencyScopeKind::StageExecution, 0x44)?,
                    recorded_input_fingerprint: InputFingerprint::try_new(
                        InputFingerprintConstructorParams {
                            digest: KeyedDigest {
                                bytes: [0x33_u8; KEYED_DIGEST_BYTE_LENGTH],
                            },
                        },
                    )?,
                    authorizing_principal: principal.clone(),
                    scoped_binding: RedirectScopedBinding::User,
                    prior_snapshot: None,
                },
            )
            .await;

        let fin_plan = make_plan(RedirectOperationKind::FinalizeRedirect, 4_873)?;
        let fin_out = adapter
            .invoke(
                RedirectPortParams {
                    plan_params: fin_plan,
                    reclaimed_lease_token: None,
                },
                RedirectExecutionPayload {
                    idempotency_key: make_key(ExecutionIdempotencyScopeKind::SagaFinalizer, 0x55)?,
                    envelope: RedirectInvocationEnvelope::Fresh(Box::new(RedirectInput {
                        scope_form,
                        authorizing_principal: principal.clone(),
                        scoped_binding: RedirectScopedBinding::User,
                        loopback_port: fin_plan.loopback_port,
                        consent: RedirectConsentInput::SagaGoverned,
                        prior_snapshot: Some(apply_out.backup_snapshot.clone()),
                    })),
                },
            )
            .await?;

        let restore_plan = make_plan(RedirectOperationKind::CompensateRestore, 4_873)?;
        let restore_out = adapter
            .invoke(
                RedirectPortParams {
                    plan_params: restore_plan,
                    reclaimed_lease_token: None,
                },
                RedirectExecutionPayload {
                    idempotency_key: make_key(
                        ExecutionIdempotencyScopeKind::SagaCompensation,
                        0x66,
                    )?,
                    envelope: RedirectInvocationEnvelope::Fresh(Box::new(RedirectInput {
                        scope_form,
                        authorizing_principal: principal,
                        scoped_binding: RedirectScopedBinding::User,
                        loopback_port: restore_plan.loopback_port,
                        consent: RedirectConsentInput::SagaGoverned,
                        prior_snapshot: Some(fin_out.backup_snapshot.clone()),
                    })),
                },
            )
            .await?;

        let captured = guard.finish();

        // Assert
        let bad_port_err = match bad_port_res {
            Err(err) => err,
            Ok(_) => return Err("expected settings bound refusal".into()),
        };
        assert_eq!(
            bad_port_err.disposition(),
            RedirectDisposition::ValueRefusal
        );
        assert_eq!(
            bad_port_err
                .downcast_member_source::<NpmRedirectError>()
                .map(NpmRedirectError::category),
            Some(NpmRedirectFailureCategory::TargetConfinement)
        );
        assert!(bad_port_err.into_unconsumed_single_use().is_some());
        assert_eq!(replayed_out, apply_out);
        assert_eq!(
            obs_committed.kind(),
            RedirectSettlementObservationKind::CommittedOutput
        );
        let bad_obs_err = match bad_observe {
            Err(err) => err,
            Ok(_) => return Err("expected observe validation refusal".into()),
        };
        assert_eq!(bad_obs_err.disposition(), RedirectDisposition::ValueRefusal);
        assert_eq!(
            bad_obs_err.refusal_detail().map(|d| d.kind()),
            Some(RedirectRefusalKind::ReceiptFormRefusal)
        );
        assert_eq!(
            fin_out.backup_snapshot.form().lifecycle_state,
            RedirectSnapshotLifecycleState::FinalizedActive
        );
        assert_eq!(
            restore_out.backup_snapshot.form().lifecycle_state,
            RedirectSnapshotLifecycleState::CompensatedRestored
        );
        assert!(
            captured
                .spans
                .iter()
                .any(|s| s.name == "redirect_npm.invoke" && s.field("member") == Some("npm"))
        );
        assert!(
            captured
                .spans
                .iter()
                .any(|s| s.name == "redirect_npm.observe_settlement")
        );
        assert!(
            captured
                .events
                .iter()
                .any(|e| e.field("outcome") == Some("ok"))
        );
        assert!(
            captured
                .events
                .iter()
                .any(|e| e.field("outcome") == Some("err"))
        );
        for event in &captured.events {
            assert!(!event.fields.contains_key("duration_micros"));
            assert!(!event.fields.contains_key("duration_millis"));
            for val in event.fields.values() {
                assert!(!val.contains("SENTINEL_NONCE_32_BYTES"));
            }
        }
        Ok(())
    })
} // invoke_lifecycle_settings_refusal_observe_and_telemetry
