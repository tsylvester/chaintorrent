//! `IPlatformPathsPort` implementation for [`WindowsPlatformPathsAdapter`] covering pre-decode acceptance, input receipt decoding, bounded non-blocking KnownFolders lookup with deterministic retry backoff and deadline enforcement, and direct secret-free `tracing` spans/events.

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use boundary_wrappers::idempotency_primitives::ExecutionStageIdempotencyKey;
use platform_paths_port::acceptance::{
    PlatformPathsAcceptanceDeps, PlatformPathsAcceptanceParams, PlatformPathsAcceptancePayload,
    PlatformPathsCompositionRefusal, accept_platform_paths,
};
use platform_paths_port::declaration::{
    PlatformPathsTransientFailureClass, PrincipalPermissionScope, ST02_STORE_ROOT_COUNT,
};
use platform_paths_port::error::{
    NonReplayPlatformPathsRefusalDetail, PlatformPathsDisposition, PlatformPathsError,
    PlatformPathsFailedCapability, PlatformPathsFailureContext, PlatformPathsRecoveryAction,
    PreEffectMemberSourceRecoveryParams, PreEffectPlatformPathsDisposition,
    PreEffectRefusalRecoveryParams,
};
use platform_paths_port::port::{
    IPlatformPathsPort, PlatformPathsCallFuture, PlatformPathsCallReturn,
    PlatformPathsDiscoveryInput, PlatformPathsDiscoveryInputReceiptParams, PlatformPathsPortParams,
    PlatformPathsPortPayload, ProductErrorToFamilyErrorParams,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::declaration::WINDOWS_PLATFORM_PATHS_MEMBER;
use crate::error::{WindowsKnownFolderKind, WindowsPlatformPathsError};

#[cfg(any(test, feature = "test-support"))]
use super::interface::WindowsKnownFolderLookupOutcome;
use super::interface::{
    WINDOWS_COMPACT_SLUG_FNV_OFFSET_BASIS, WINDOWS_COMPACT_SLUG_FNV_PRIME,
    WINDOWS_PLATFORM_PATHS_DISCOVER_SPAN_NAME, WINDOWS_PLATFORM_PATHS_TRACING_TARGET,
    WindowsKnownFolderBackend, WindowsPlatformPathsAdapter,
};
use super::paths::{ResolveSixRootsParams, resolve_and_encode_six_roots};

struct SpanInstrumentedFuture<'a> {
    span: tracing::Span,
    future: PlatformPathsCallFuture<'a>,
}

impl Future for SpanInstrumentedFuture<'_> {
    type Output = PlatformPathsCallReturn;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = &mut *self;
        let _entered = this.span.enter();
        this.future.as_mut().poll(cx)
    }
}

enum LookupStepOutcome {
    ResolvedPath(String),
    TransientFailure {
        transient_class: PlatformPathsTransientFailureClass,
        win32_error_code: Option<u32>,
    },
    PermanentFailure(WindowsPlatformPathsError),
}

const fn known_folder_for_scope(scope: PrincipalPermissionScope) -> WindowsKnownFolderKind {
    match scope {
        PrincipalPermissionScope::HolderUserExclusive => WindowsKnownFolderKind::LocalAppData,
        PrincipalPermissionScope::ServicePrincipalExclusive => WindowsKnownFolderKind::ProgramData,
    }
}

const fn classify_composition_refusal(
    refusal: &PlatformPathsCompositionRefusal,
) -> (PlatformPathsFailedCapability, PlatformPathsRecoveryAction) {
    match refusal {
        PlatformPathsCompositionRefusal::UnadmittedExecutionScope { .. } => (
            PlatformPathsFailedCapability::ExecutionIdempotencyGuard,
            PlatformPathsRecoveryAction::InspectExecutionStateWithFreshKey,
        ),
        PlatformPathsCompositionRefusal::UnsupportedHolderPrincipalForm { .. }
        | PlatformPathsCompositionRefusal::UnsupportedPlanPermissionScope { .. }
        | PlatformPathsCompositionRefusal::UnsupportedHostTargetPermissionScope { .. }
        | PlatformPathsCompositionRefusal::HostTargetPermissionScopeMismatch { .. } => (
            PlatformPathsFailedCapability::HolderPrincipalScope,
            PlatformPathsRecoveryAction::VerifyHolderPrincipalPermissions,
        ),
        PlatformPathsCompositionRefusal::PlanPathSyntaxMismatch { .. }
        | PlatformPathsCompositionRefusal::HostTargetPathSyntaxMismatch { .. }
        | PlatformPathsCompositionRefusal::UnsupportedPlanArchitecture { .. }
        | PlatformPathsCompositionRefusal::UnsupportedHostTargetArchitecture { .. }
        | PlatformPathsCompositionRefusal::HostTargetArchitectureMismatch { .. } => (
            PlatformPathsFailedCapability::AdapterSelectionAndHostDetection,
            PlatformPathsRecoveryAction::SelectSupportedPlatformMember,
        ),
        PlatformPathsCompositionRefusal::PathByteLimitExceedsMemberMaximum { .. } => (
            PlatformPathsFailedCapability::StoreRootDirectoryLayout,
            PlatformPathsRecoveryAction::ConfigureDistinctBoundedStoreRoots,
        ),
    }
}

fn compute_deterministic_retry_backoff_millis(
    base_backoff_millis: u64,
    attempt: u8,
    execution_key: &ExecutionStageIdempotencyKey,
) -> u64 {
    let shift = u32::from(attempt.min(6_u8));
    let exp_multiplier = 1_u64.checked_shl(shift).unwrap_or(u64::MAX);
    let exp_backoff = base_backoff_millis.saturating_mul(exp_multiplier);
    let jitter_modulus = base_backoff_millis.max(1_u64);
    let mut mix: u64 = WINDOWS_COMPACT_SLUG_FNV_OFFSET_BASIS;
    mix ^= u64::from(attempt);
    mix = mix.wrapping_mul(WINDOWS_COMPACT_SLUG_FNV_PRIME);
    for byte in execution_key.correlation_id() {
        mix ^= u64::from(*byte);
        mix = mix.wrapping_mul(WINDOWS_COMPACT_SLUG_FNV_PRIME);
    }
    let jitter = mix.checked_rem(jitter_modulus).unwrap_or(0_u64);
    exp_backoff.saturating_add(jitter)
}

fn read_live_windows_known_folder(folder: WindowsKnownFolderKind) -> LookupStepOutcome {
    let env_name = match folder {
        WindowsKnownFolderKind::LocalAppData => "LOCALAPPDATA",
        WindowsKnownFolderKind::ProgramData => "PROGRAMDATA",
    };
    match std::env::var_os(env_name) {
        Some(raw_os) => match raw_os.into_string() {
            Ok(path) if !path.is_empty() => LookupStepOutcome::ResolvedPath(path),
            Ok(_) | Err(_) => LookupStepOutcome::PermanentFailure(
                WindowsPlatformPathsError::KnownFolderUnavailable {
                    folder,
                    store_root: None,
                    win32_error_code: None,
                },
            ),
        },
        None => {
            LookupStepOutcome::PermanentFailure(WindowsPlatformPathsError::KnownFolderUnavailable {
                folder,
                store_root: None,
                win32_error_code: None,
            })
        }
    }
}

async fn query_known_folder_once(
    backend: &WindowsKnownFolderBackend,
    folder: WindowsKnownFolderKind,
) -> LookupStepOutcome {
    match backend {
        WindowsKnownFolderBackend::LiveOsKnownFolderEnv => {
            match tokio::task::spawn_blocking(move || read_live_windows_known_folder(folder)).await
            {
                Ok(outcome) => outcome,
                Err(_) => LookupStepOutcome::TransientFailure {
                    transient_class: PlatformPathsTransientFailureClass::OsEnvironmentLookupBusy,
                    win32_error_code: None,
                },
            }
        }
        #[cfg(any(test, feature = "test-support"))]
        WindowsKnownFolderBackend::DeterministicFixture(fixture) => {
            let next_outcome = {
                let mut guard = fixture
                    .scripted_outcomes
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.pop_front()
            };
            let outcome = next_outcome.unwrap_or_else(|| match folder {
                WindowsKnownFolderKind::LocalAppData => fixture.local_app_data_outcome.clone(),
                WindowsKnownFolderKind::ProgramData => fixture.program_data_outcome.clone(),
            });
            match outcome {
                WindowsKnownFolderLookupOutcome::ResolvedPath(path) => {
                    LookupStepOutcome::ResolvedPath(path)
                }
                WindowsKnownFolderLookupOutcome::TransientFailure {
                    transient_class,
                    win32_error_code,
                } => LookupStepOutcome::TransientFailure {
                    transient_class,
                    win32_error_code,
                },
                WindowsKnownFolderLookupOutcome::PermanentFailure(err) => {
                    LookupStepOutcome::PermanentFailure(err)
                }
                WindowsKnownFolderLookupOutcome::PendingUntilCancelled => {
                    std::future::pending::<()>().await;
                    LookupStepOutcome::PermanentFailure(
                        WindowsPlatformPathsError::KnownFolderUnavailable {
                            folder,
                            store_root: None,
                            win32_error_code: None,
                        },
                    )
                }
            }
        }
    }
}

fn emit_member_error_outcome_event(error: &WindowsPlatformPathsError) {
    let disposition = error.disposition().name();
    let error_kind = error.kind().name();
    let failed_capability = error.failed_capability().name();
    let recovery_action = error.recovery_action().name();
    let store_root = error.store_root().map(|root| root.name());
    let known_folder = error.known_folder().map(|folder| folder.name());
    let transient_class = error.transient_failure_class().map(|class| class.name());
    let win32_error_code = error.win32_error_code();
    if let WindowsPlatformPathsError::CoincidentStoreRoots {
        first_root,
        second_root,
    } = error
    {
        tracing::error!(
            target: WINDOWS_PLATFORM_PATHS_TRACING_TARGET,
            outcome = "error",
            disposition = disposition,
            error_kind = error_kind,
            first_root = first_root.name(),
            second_root = second_root.name(),
            failed_capability = failed_capability,
            recovery_action = recovery_action,
            "platform_paths_windows_discover_failed",
        );
    } else {
        tracing::error!(
            target: WINDOWS_PLATFORM_PATHS_TRACING_TARGET,
            outcome = "error",
            disposition = disposition,
            error_kind = error_kind,
            store_root = store_root,
            known_folder = known_folder,
            transient_class = transient_class,
            win32_error_code = win32_error_code,
            failed_capability = failed_capability,
            recovery_action = recovery_action,
            "platform_paths_windows_discover_failed",
        );
    }
}

fn map_member_error_with_context(
    error: WindowsPlatformPathsError,
    execution_key: ExecutionStageIdempotencyKey,
    principal_form: PrincipalIdFormDescriptor,
) -> PlatformPathsError {
    let context = PlatformPathsFailureContext {
        execution_key: Some(execution_key),
        member: Some(WINDOWS_PLATFORM_PATHS_MEMBER),
        principal_form: Some(principal_form),
        store_root: error.store_root(),
        failed_capability: error.failed_capability(),
        recovery_action: error.recovery_action(),
    };
    error.into_platform_paths_error_with_context(context)
}

async fn lookup_known_folder_with_retry(
    adapter: &WindowsPlatformPathsAdapter,
    folder: WindowsKnownFolderKind,
    execution_key: ExecutionStageIdempotencyKey,
) -> Result<String, WindowsPlatformPathsError> {
    let bounds = adapter.settings.call_bounds();
    let max_retry_attempts = bounds.max_retry_attempts();
    let base_backoff_millis = bounds.retry_base_backoff_millis();
    let retryable_classes = bounds.retryable_transient_failures();
    let mut attempt: u8 = 0;

    loop {
        match query_known_folder_once(&adapter.backend, folder).await {
            LookupStepOutcome::ResolvedPath(path) => return Ok(path),
            LookupStepOutcome::PermanentFailure(member_error) => return Err(member_error),
            LookupStepOutcome::TransientFailure {
                transient_class,
                win32_error_code,
            } => {
                if retryable_classes.contains(&transient_class) && attempt < max_retry_attempts {
                    let backoff_millis = compute_deterministic_retry_backoff_millis(
                        base_backoff_millis,
                        attempt,
                        &execution_key,
                    );
                    attempt = attempt.saturating_add(1);
                    tracing::warn!(
                        target: WINDOWS_PLATFORM_PATHS_TRACING_TARGET,
                        setting = "max_retry_attempts",
                        retry_base_backoff_millis = base_backoff_millis,
                        attempt = attempt,
                        transient_class = transient_class.name(),
                        known_folder = folder.name(),
                        "platform_paths_windows_discover_retry",
                    );
                    tokio::time::sleep(Duration::from_millis(backoff_millis)).await;
                } else {
                    return Err(WindowsPlatformPathsError::TransientOsDiscoveryFailure {
                        transient_class,
                        folder,
                        store_root: None,
                        win32_error_code,
                    });
                }
            }
        }
    }
}

fn discover_inner<'a>(
    adapter: &'a WindowsPlatformPathsAdapter,
    params: PlatformPathsPortParams,
    payload: PlatformPathsPortPayload,
) -> PlatformPathsCallFuture<'a> {
    Box::pin(async move {
        let input_forms = payload.input_forms();
        let execution_scope = payload.execution_scope_kind();
        let execution_key = payload.execution_key;
        let plan = params.plan_parameters;

        let expected_output_forms = match accept_platform_paths(
            &PlatformPathsAcceptanceDeps {},
            PlatformPathsAcceptanceParams {
                declaration: adapter.declaration.clone(),
                plan_parameters: plan,
            },
            PlatformPathsAcceptancePayload {
                execution_scope,
                input_forms,
            },
        ) {
            Ok(forms) => forms,
            Err(composition_refusal) => {
                let (failed_capability, recovery_action) =
                    classify_composition_refusal(&composition_refusal);
                let context = PlatformPathsFailureContext {
                    execution_key: Some(execution_key),
                    member: Some(WINDOWS_PLATFORM_PATHS_MEMBER),
                    principal_form: Some(input_forms.holder_principal),
                    store_root: None,
                    failed_capability,
                    recovery_action,
                };
                if let Some(expected_slot) = composition_refusal.failed_slot() {
                    tracing::error!(
                        target: WINDOWS_PLATFORM_PATHS_TRACING_TARGET,
                        outcome = "error",
                        disposition = PlatformPathsDisposition::ValueRefusal.name(),
                        refusal_detail = "receipt_form_refusal",
                        expected_slot = expected_slot.name(),
                        failed_capability = failed_capability.name(),
                        recovery_action = recovery_action.name(),
                        "platform_paths_windows_discover_failed",
                    );
                    return Err(PlatformPathsError::from_pre_effect_refusal_with_recovery(
                        PreEffectRefusalRecoveryParams {
                            disposition: PreEffectPlatformPathsDisposition::ValueRefusal,
                            context,
                            detail: NonReplayPlatformPathsRefusalDetail::ReceiptFormRefusal {
                                expected_slot,
                            },
                            unconsumed_single_use_inputs:
                                PlatformPathsDiscoveryInput::empty_single_use_recovery(),
                        },
                    ));
                }
                if matches!(
                    composition_refusal,
                    PlatformPathsCompositionRefusal::PathByteLimitExceedsMemberMaximum { .. }
                ) {
                    tracing::warn!(
                        target: WINDOWS_PLATFORM_PATHS_TRACING_TARGET,
                        setting = "max_path_bytes",
                        max_path_bytes = plan.max_path_bytes(),
                        member_max_path_bytes = adapter.declaration.max_supported_path_bytes_u16(),
                        "platform_paths_windows_path_byte_limit_reached",
                    );
                }
                tracing::error!(
                    target: WINDOWS_PLATFORM_PATHS_TRACING_TARGET,
                    outcome = "error",
                    disposition = PlatformPathsDisposition::ValueRefusal.name(),
                    failed_capability = failed_capability.name(),
                    recovery_action = recovery_action.name(),
                    "platform_paths_windows_discover_failed",
                );
                return Err(
                    PlatformPathsError::from_pre_effect_member_source_with_recovery(
                        PreEffectMemberSourceRecoveryParams {
                            disposition: PreEffectPlatformPathsDisposition::ValueRefusal,
                            context,
                            source: Box::new(composition_refusal),
                            unconsumed_single_use_inputs:
                                PlatformPathsDiscoveryInput::empty_single_use_recovery(),
                        },
                    ),
                );
            }
        };

        let decoded_input =
            match payload
                .input()
                .decode_receipt(PlatformPathsDiscoveryInputReceiptParams {
                    accepted_forms: input_forms,
                }) {
                Ok(view) => view,
                Err(product_error) => {
                    let family_error =
                        product_error.into_platform_paths_error(ProductErrorToFamilyErrorParams {
                            execution_key: Some(execution_key),
                            member: Some(WINDOWS_PLATFORM_PATHS_MEMBER),
                            principal_form: Some(input_forms.holder_principal),
                        });
                    tracing::error!(
                        target: WINDOWS_PLATFORM_PATHS_TRACING_TARGET,
                        outcome = "error",
                        disposition = family_error.disposition().name(),
                        failed_capability = family_error.context().failed_capability.name(),
                        recovery_action = family_error.context().recovery_action.name(),
                        "platform_paths_windows_discover_failed",
                    );
                    return Err(family_error);
                }
            };

        let known_folder = known_folder_for_scope(decoded_input.host_target.permission_scope);
        let deadline_millis = adapter.settings.call_bounds().deadline_millis();
        let lookup_result = tokio::time::timeout(
            Duration::from_millis(deadline_millis),
            lookup_known_folder_with_retry(adapter, known_folder, execution_key),
        )
        .await;

        let raw_base_path = match lookup_result {
            Ok(Ok(path)) => path,
            Ok(Err(member_error)) => {
                emit_member_error_outcome_event(&member_error);
                return Err(map_member_error_with_context(
                    member_error,
                    execution_key,
                    input_forms.holder_principal,
                ));
            }
            Err(_) => {
                tracing::warn!(
                    target: WINDOWS_PLATFORM_PATHS_TRACING_TARGET,
                    setting = "deadline_millis",
                    deadline_millis = deadline_millis,
                    known_folder = known_folder.name(),
                    "platform_paths_windows_discover_deadline_exceeded",
                );
                let member_error = WindowsPlatformPathsError::DiscoveryDeadlineExceeded {
                    deadline_millis,
                    store_root: None,
                };
                emit_member_error_outcome_event(&member_error);
                return Err(map_member_error_with_context(
                    member_error,
                    execution_key,
                    input_forms.holder_principal,
                ));
            }
        };

        let discovered = match resolve_and_encode_six_roots(ResolveSixRootsParams {
            settings: &adapter.settings,
            raw_base_path,
            holder_principal: &decoded_input.holder_principal,
            holder_principal_form: input_forms.holder_principal,
            permission_scope: decoded_input.host_target.permission_scope,
            plan_parameters: plan,
            expected_output_forms,
        }) {
            Ok(bundle) => bundle,
            Err(member_error) => {
                emit_member_error_outcome_event(&member_error);
                return Err(map_member_error_with_context(
                    member_error,
                    execution_key,
                    input_forms.holder_principal,
                ));
            }
        };

        tracing::info!(
            target: WINDOWS_PLATFORM_PATHS_TRACING_TARGET,
            outcome = "ok",
            member = WINDOWS_PLATFORM_PATHS_MEMBER.name(),
            permission_scope = decoded_input.host_target.permission_scope.name(),
            known_folder = known_folder.name(),
            store_root_count = ST02_STORE_ROOT_COUNT,
            "platform_paths_windows_discover_succeeded",
        );

        Ok(discovered)
    })
}

impl IPlatformPathsPort for WindowsPlatformPathsAdapter {
    fn discover<'a>(
        &'a self,
        params: PlatformPathsPortParams,
        payload: PlatformPathsPortPayload,
    ) -> PlatformPathsCallFuture<'a> {
        let input_forms = payload.input_forms();
        let plan = params.plan_parameters;
        let execution_scope = payload.execution_scope_kind();
        let span = tracing::info_span!(
            target: WINDOWS_PLATFORM_PATHS_TRACING_TARGET,
            WINDOWS_PLATFORM_PATHS_DISCOVER_SPAN_NAME,
            member = WINDOWS_PLATFORM_PATHS_MEMBER.name(),
            execution_scope = execution_scope.name(),
            principal_form = input_forms.holder_principal.name(),
            path_syntax = plan.target_path_syntax().name(),
            architecture = plan.target_architecture().name(),
            permission_scope = plan.permission_scope().name(),
            max_path_bytes = plan.max_path_bytes(),
        );
        let future = discover_inner(self, params, payload);
        Box::pin(SpanInstrumentedFuture { span, future })
    }
}
