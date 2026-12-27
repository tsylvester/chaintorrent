//! Private `IArtifactVerifierPort::verify_artifact` async orchestration, bounded `spawn_blocking`/`timeout` execution, and deterministic retry backoff for [`super`] (`SI-04@v2`, `IC-02`, `XA-04`, `XA-08@v2`, `S30@v2`, `RO-04`, `RO-05@v2`).

#[cfg(any(test, feature = "test-support"))]
use std::sync::atomic::Ordering;
use std::time::Duration;

use artifact_verifier_port::acceptance::{
    ArtifactVerifierAcceptanceDeps, ArtifactVerifierAcceptanceParams,
    ArtifactVerifierAcceptancePayload, admit_artifact_verifier_composition,
};
use artifact_verifier_port::declaration::{
    ArtifactProvenanceBundleView, ArtifactVerifierOutput, SignedArtifactBundleView,
    VerifiedArtifactAttestation, VerifiedArtifactAttestationConstructorParams,
    VerifiedArtifactAttestationView,
};
use artifact_verifier_port::error::{
    ArtifactVerifierError, ArtifactVerifierRecoveryAction, ArtifactVerifierSlotForm,
    PreEffectArtifactVerifierDisposition, PreEffectMemberSourceErrorParams,
    PreEffectRefusalDetailErrorParams, RecoverableArtifactVerifierRefusalDetail,
    ValidatedArtifactVerifierErrorParams, ValidatedArtifactVerifierErrorSpec,
};
use artifact_verifier_port::port::{
    ArtifactVerifierCallFuture, ArtifactVerifierPortParams, ArtifactVerifierPortPayload,
};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use tracing::Instrument;

use crate::declaration::APPLE_NOTARIZATION_VERIFIER_IDENTIFIER;
use crate::error::{AppleNotarizationFailureDetail, SecurityFrameworkFailureReason};
use crate::settings::AppleNotarizationVerifierSettings;

use super::crypto::CryptoVerifyError;
use super::crypto_ticket::verify_apple_notarization_crypto;
use super::interface::{
    APPLE_NOTARIZATION_ADAPTER_TRACING_TARGET, AppleNotarizationBackend,
    AppleNotarizationVerifierAdapter,
};
use super::verify_checks::{
    check_platform_downgrade_and_cross_slot, check_pre_parse_ceilings,
    check_signer_lifecycle_and_rotation, decode_all_receipts, emit_crypto_bound_hit,
    lift_local_error,
};

fn compute_deterministic_backoff_millis(
    settings: &AppleNotarizationVerifierSettings,
    fingerprint_bytes: &[u8; 64],
    attempt: u8,
) -> u64 {
    let initial = settings.retry_initial_backoff_millis();
    let max_backoff = settings.retry_max_backoff_millis();
    let shift = u32::from(attempt).min(16);
    let multiplier = 1_u64.checked_shl(shift).unwrap_or(u64::MAX);
    let clamped_base = initial
        .saturating_mul(multiplier)
        .clamp(initial, max_backoff);
    let jitter_bps = u64::from(settings.retry_jitter_ratio_bps());
    let max_jitter = clamped_base
        .saturating_mul(jitter_bps)
        .checked_div(10_000_u64)
        .unwrap_or(0);
    if max_jitter == 0 {
        return clamped_base;
    }
    let idx0 = usize::from(attempt)
        .saturating_mul(2)
        .checked_rem(64)
        .unwrap_or(0);
    let idx1 = idx0.saturating_add(1).checked_rem(64).unwrap_or(0);
    let b0 = fingerprint_bytes.get(idx0).copied().unwrap_or(0);
    let b1 = fingerprint_bytes.get(idx1).copied().unwrap_or(0);
    let seed = u64::from(u16::from_be_bytes([b0, b1]));
    let span = max_jitter.saturating_mul(2).saturating_add(1);
    let offset = seed.checked_rem(span).unwrap_or(0);
    clamped_base
        .saturating_sub(max_jitter)
        .saturating_add(offset)
        .clamp(initial, max_backoff)
}

const fn is_transient_security_framework_reason(reason: SecurityFrameworkFailureReason) -> bool {
    match reason {
        SecurityFrameworkFailureReason::TrustEvaluationUnavailable
        | SecurityFrameworkFailureReason::VerificationDeadlineExceeded => true,
        SecurityFrameworkFailureReason::CodeSignatureApiRejected
        | SecurityFrameworkFailureReason::NotarizationTicketApiRejected => false,
    }
}

fn check_backend_fault_injection(
    backend: &AppleNotarizationBackend,
) -> Option<AppleNotarizationFailureDetail> {
    match backend {
        AppleNotarizationBackend::Production => None,
        #[cfg(any(test, feature = "test-support"))]
        AppleNotarizationBackend::TransientThenOperational {
            remaining_failures,
            reason,
        } => {
            let prev = remaining_failures
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |v| v.checked_sub(1));
            if prev.is_ok() {
                Some(AppleNotarizationFailureDetail::SecurityFrameworkBoundary {
                    reason: *reason,
                    os_status: None,
                })
            } else {
                None
            }
        }
        #[cfg(any(test, feature = "test-support"))]
        AppleNotarizationBackend::PermanentSecurityFrameworkFailure { reason, os_status } => {
            Some(AppleNotarizationFailureDetail::SecurityFrameworkBoundary {
                reason: *reason,
                os_status: *os_status,
            })
        }
    }
}

async fn run_bounded_crypto_with_retries(
    adapter: &AppleNotarizationVerifierAdapter,
    fingerprint_bytes: [u8; 64],
    bundle_view: &SignedArtifactBundleView,
    provenance_view: &ArtifactProvenanceBundleView,
) -> Result<(), AppleNotarizationFailureDetail> {
    let settings = adapter.settings();
    let max_attempts = settings.max_retry_attempts();
    let deadline_millis = settings.call_deadline_millis();

    for attempt in 0_u8..=max_attempts {
        let attempt_result: Result<(), CryptoVerifyError> = if let Some(injected_detail) =
            check_backend_fault_injection(&adapter.backend)
        {
            Err(CryptoVerifyError::without_bound(injected_detail))
        } else {
            let settings_owned = settings.clone();
            let bundle_owned = bundle_view.clone();
            let provenance_owned = provenance_view.clone();
            let join_handle = tokio::task::spawn_blocking(move || {
                verify_apple_notarization_crypto(&settings_owned, &bundle_owned, &provenance_owned)
            });
            match tokio::time::timeout(Duration::from_millis(deadline_millis), join_handle).await {
                Ok(Ok(res)) => res,
                Ok(Err(_join_err)) => Err(CryptoVerifyError::without_bound(
                    AppleNotarizationFailureDetail::SecurityFrameworkBoundary {
                        reason: SecurityFrameworkFailureReason::TrustEvaluationUnavailable,
                        os_status: None,
                    },
                )),
                Err(_elapsed) => Err(CryptoVerifyError::without_bound(
                    AppleNotarizationFailureDetail::SecurityFrameworkBoundary {
                        reason: SecurityFrameworkFailureReason::VerificationDeadlineExceeded,
                        os_status: None,
                    },
                )),
            }
        };

        match attempt_result {
            Ok(()) => return Ok(()),
            Err(err) => {
                if let Some(hit) = err.bound_hit {
                    emit_crypto_bound_hit(hit);
                }
                if let AppleNotarizationFailureDetail::SecurityFrameworkBoundary {
                    reason, ..
                } = err.detail
                {
                    if reason == SecurityFrameworkFailureReason::VerificationDeadlineExceeded {
                        tracing::warn!(
                            target: APPLE_NOTARIZATION_ADAPTER_TRACING_TARGET,
                            setting = "call_deadline_millis",
                            call_deadline_millis = deadline_millis,
                            attempt = attempt,
                            "apple_notarization_deadline_elapsed",
                        );
                    }
                    if is_transient_security_framework_reason(reason) && attempt < max_attempts {
                        let backoff_millis = compute_deterministic_backoff_millis(
                            settings,
                            &fingerprint_bytes,
                            attempt,
                        );
                        tracing::warn!(
                            target: APPLE_NOTARIZATION_ADAPTER_TRACING_TARGET,
                            attempt = attempt,
                            max_retry_attempts = max_attempts,
                            retry_initial_backoff_millis = settings.retry_initial_backoff_millis(),
                            retry_max_backoff_millis = settings.retry_max_backoff_millis(),
                            retry_jitter_ratio_bps = settings.retry_jitter_ratio_bps(),
                            backoff_millis = backoff_millis,
                            reason = reason.name(),
                            "apple_notarization_transient_retry",
                        );
                        tokio::time::sleep(Duration::from_millis(backoff_millis)).await;
                        continue;
                    }
                }
                return Err(err.detail);
            }
        }
    }
    Err(AppleNotarizationFailureDetail::SecurityFrameworkBoundary {
        reason: SecurityFrameworkFailureReason::TrustEvaluationUnavailable,
        os_status: None,
    })
}

async fn verify_artifact_boxed(
    adapter: &AppleNotarizationVerifierAdapter,
    params: ArtifactVerifierPortParams,
    payload: ArtifactVerifierPortPayload,
) -> Result<ArtifactVerifierOutput, Box<ArtifactVerifierError>> {
    let input_forms = payload.input.input_forms();
    let execution_scope = payload
        .execution_context
        .execution_idempotency_key()
        .scope_kind();

    let acceptance_res = admit_artifact_verifier_composition(
        &ArtifactVerifierAcceptanceDeps {},
        ArtifactVerifierAcceptanceParams {
            declaration: adapter.declaration().clone(),
            plan_params: params.plan_params.clone(),
        },
        ArtifactVerifierAcceptancePayload {
            input_forms,
            execution_scope,
            declared_provenance: None,
        },
    );
    if let Err(refusal) = acceptance_res {
        let ticket = payload.input.single_use_ticket;
        return match refusal.failed_slot() {
            Some(offending_slot) => {
                let slot_form =
                    ArtifactVerifierSlotForm::from_input_forms(input_forms, offending_slot);
                tracing::warn!(
                    target: APPLE_NOTARIZATION_ADAPTER_TRACING_TARGET,
                    outcome = "refused",
                    disposition = "value_refusal",
                    refusal_detail = "receipt_form",
                    offending_slot = offending_slot.name(),
                    recovery_action = ArtifactVerifierRecoveryAction::FetchAuthenticCompatibleArtifact.name(),
                    "apple_notarization_receipt_form_refused",
                );
                Err(Box::new(ArtifactVerifierError::from_validated(
                    ValidatedArtifactVerifierErrorParams {
                        spec: ValidatedArtifactVerifierErrorSpec::PreEffectRefusalDetail(
                            PreEffectRefusalDetailErrorParams {
                                disposition: PreEffectArtifactVerifierDisposition::ValueRefusal,
                                detail:
                                    RecoverableArtifactVerifierRefusalDetail::ReceiptFormRefusal {
                                        verifier: Some(APPLE_NOTARIZATION_VERIFIER_IDENTIFIER),
                                        slot_form,
                                    },
                                unconsumed_single_use_ticket: ticket,
                            },
                        ),
                    },
                )))
            }
            None => {
                tracing::warn!(
                    target: APPLE_NOTARIZATION_ADAPTER_TRACING_TARGET,
                    outcome = "refused",
                    disposition = "value_refusal",
                    refusal_detail = "stage_policy",
                    recovery_action = ArtifactVerifierRecoveryAction::FetchAuthenticCompatibleArtifact.name(),
                    "apple_notarization_stage_policy_refused",
                );
                Err(Box::new(ArtifactVerifierError::from_validated(
                    ValidatedArtifactVerifierErrorParams {
                        spec: ValidatedArtifactVerifierErrorSpec::PreEffectMemberSource(
                            PreEffectMemberSourceErrorParams {
                                disposition: PreEffectArtifactVerifierDisposition::ValueRefusal,
                                verifier: APPLE_NOTARIZATION_VERIFIER_IDENTIFIER,
                                source: Box::new(refusal),
                                unconsumed_single_use_ticket: ticket,
                            },
                        ),
                    },
                )))
            }
        };
    }

    let decoded = match decode_all_receipts(&params.plan_params, &payload.input) {
        Ok(d) => d,
        Err(detail) => return Err(lift_local_error(detail, payload.input.single_use_ticket)),
    };
    let ticket = payload.input.single_use_ticket;

    if let Err(detail) = check_pre_parse_ceilings(
        adapter.settings(),
        &params.plan_params,
        &decoded.bundle_view,
        &decoded.provenance_view,
    ) {
        return Err(lift_local_error(detail, ticket));
    }

    if let Err(detail) = check_platform_downgrade_and_cross_slot(&params.plan_params, &decoded) {
        return Err(lift_local_error(detail, ticket));
    }

    let lifecycle_state = match check_signer_lifecycle_and_rotation(
        adapter.settings(),
        &params.plan_params,
        &decoded,
    ) {
        Ok(state) => state,
        Err(detail) => return Err(lift_local_error(detail, ticket)),
    };

    let fingerprint_bytes = *payload.execution_context.input_fingerprint().as_bytes();
    if let Err(detail) = run_bounded_crypto_with_retries(
        adapter,
        fingerprint_bytes,
        &decoded.bundle_view,
        &decoded.provenance_view,
    )
    .await
    {
        return Err(lift_local_error(detail, ticket));
    }

    let verified_at_unix_millis = decoded.provenance_view.signed_at_unix_millis.max(
        payload
            .execution_context
            .execution_idempotency_key()
            .issued_at_unix_millis(),
    );
    let expected_attestation_form = params.plan_params.expected_output_attestation_form();
    let verified_attestation =
        match VerifiedArtifactAttestation::try_new(VerifiedArtifactAttestationConstructorParams {
            form_descriptor: expected_attestation_form,
            view: VerifiedArtifactAttestationView {
                verifier: APPLE_NOTARIZATION_VERIFIER_IDENTIFIER,
                target_os: decoded.bundle_view.target_os,
                target_arch: decoded.bundle_view.target_arch,
                artifact_role: decoded.bundle_view.artifact_role,
                update_channel: decoded.bundle_view.update_channel,
                release_version: decoded.bundle_view.release_version,
                artifact_byte_length: decoded.bundle_view.artifact_byte_length,
                artifact_sha512_digest: decoded.bundle_view.artifact_sha512_digest,
                verified_signer_scheme: decoded.bundle_view.signer_scheme,
                verified_signer_key_commitment: decoded.bundle_view.signer_key_commitment,
                signer_lifecycle_state: lifecycle_state,
                compatibility_suite_digest: decoded.compatibility_suite_view.bytes,
                verified_at_unix_millis,
            },
        }) {
            Ok(att) => att,
            Err(err) => {
                return Err(lift_local_error(
                    AppleNotarizationFailureDetail::DeclarationBoundary(err),
                    ticket,
                ));
            }
        };

    let single_use_commit_receipt = match ticket {
        Some(t) => match t.commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::OutputEmission,
        }) {
            Ok(receipt) => Some(receipt),
            Err(commit_err) => {
                let reason = commit_err.reason;
                let recovered = commit_err.into_unconsumed();
                return Err(lift_local_error(
                    AppleNotarizationFailureDetail::SingleUseWrapper(reason),
                    Some(recovered),
                ));
            }
        },
        None => None,
    };

    tracing::info!(
        target: APPLE_NOTARIZATION_ADAPTER_TRACING_TARGET,
        outcome = "verified",
        attestation_form = expected_attestation_form.name(),
        signer_lifecycle_state = lifecycle_state.name(),
        "apple_notarization_verification_succeeded",
    );

    Ok(ArtifactVerifierOutput {
        verified_attestation,
        single_use_commit_receipt,
    })
}

/// Entrypoint invoked by `IArtifactVerifierPort::verify_artifact` on [`AppleNotarizationVerifierAdapter`].
pub(super) fn verify_artifact_impl<'a>(
    adapter: &'a AppleNotarizationVerifierAdapter,
    params: ArtifactVerifierPortParams,
    payload: ArtifactVerifierPortPayload,
) -> ArtifactVerifierCallFuture<'a> {
    let input_forms = payload.input.input_forms();
    let execution_scope = payload
        .execution_context
        .execution_idempotency_key()
        .scope_kind();
    let ticket_form_text = match input_forms.single_use_ticket_form {
        Some(form) => format!("{form}"),
        None => "none".to_owned(),
    };
    let span = tracing::info_span!(
        target: APPLE_NOTARIZATION_ADAPTER_TRACING_TARGET,
        "verify_artifact",
        verifier = APPLE_NOTARIZATION_VERIFIER_IDENTIFIER.name(),
        execution_scope = execution_scope.name(),
        target_os = params.plan_params.target_os().name(),
        target_arch = params.plan_params.target_arch().name(),
        artifact_role = params.plan_params.expected_artifact_role().name(),
        update_channel = params.plan_params.required_update_channel().name(),
        bundle_form = input_forms.bundle_form.name(),
        provenance_form = input_forms.provenance_form.name(),
        single_use_ticket_form = ticket_form_text.as_str(),
    );
    Box::pin(
        async move {
            verify_artifact_boxed(adapter, params, payload)
                .await
                .map_err(|err| *err)
        }
        .instrument(span),
    )
}
