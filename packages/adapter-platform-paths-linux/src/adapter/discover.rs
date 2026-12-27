//! Private `IPlatformPathsPort::discover` acceptance mapping, bounded retry/deadline execution, and structured `tracing` event helpers for [`super`].

use std::collections::BTreeMap;
#[cfg(any(test, feature = "test-support"))]
use std::sync::atomic::Ordering;
use std::time::Duration;

use boundary_wrappers::idempotency_primitives::ExecutionStageIdempotencyKey;
use platform_paths_port::acceptance::{
    PlatformPathsAcceptanceDeps, PlatformPathsAcceptanceParams, PlatformPathsAcceptancePayload,
    PlatformPathsCompositionRefusal, accept_platform_paths,
};
#[cfg(any(test, feature = "test-support"))]
use platform_paths_port::declaration::PlatformPathsTransientFailureClass;
use platform_paths_port::declaration::{PrincipalPermissionScope, StoreRootKind};
use platform_paths_port::error::{
    NonReplayPlatformPathsRefusalDetail, PlatformPathsDisposition, PlatformPathsError,
    PlatformPathsFailedCapability, PlatformPathsFailureContext, PlatformPathsRecoveryAction,
    PreEffectMemberSourceRecoveryParams, PreEffectPlatformPathsDisposition,
    PreEffectRefusalRecoveryParams,
};
use platform_paths_port::port::{
    DiscoveredPlatformPaths, DiscoveredPlatformPathsConstructorParams, PlatformPathsCallFuture,
    PlatformPathsDiscoveryInput, PlatformPathsDiscoveryInputReceiptParams, PlatformPathsPortParams,
    PlatformPathsPortPayload, ProductErrorToFamilyErrorParams, StoreRootDirectoryProduct,
    StoreRootDirectoryProductConstructorParams, StoreRootDirectoryView,
};
use protocol_products::deployment_identity::{PrincipalIdFormDescriptor, PrincipalIdView};
use tracing::Instrument as _;

use crate::declaration::LINUX_PLATFORM_PATHS_IDENTIFIER;
use crate::error::{LinuxPlatformPathsError, LinuxPlatformPathsErrorMappingParams};

#[cfg(any(test, feature = "test-support"))]
use super::interface::LinuxTestHostFault;
use super::interface::{
    LINUX_PLATFORM_PATHS_TELEMETRY_TARGET, LinuxEnvironmentBackend, LinuxPlatformPathsAdapter,
};
use super::resolve::resolve_six_roots;

#[cfg(any(test, feature = "test-support"))]
enum AttemptFailure {
    Permanent(LinuxPlatformPathsError),
    Transient {
        transient_class: PlatformPathsTransientFailureClass,
        store_root: Option<StoreRootKind>,
    },
}

fn classify_composition_refusal(
    refusal: PlatformPathsCompositionRefusal,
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

fn map_composition_refusal(
    composition_refusal: PlatformPathsCompositionRefusal,
    execution_key: ExecutionStageIdempotencyKey,
    principal_form: PrincipalIdFormDescriptor,
) -> PlatformPathsError {
    let (failed_capability, recovery_action) = classify_composition_refusal(composition_refusal);
    let context = PlatformPathsFailureContext {
        execution_key: Some(execution_key),
        member: Some(LINUX_PLATFORM_PATHS_IDENTIFIER),
        principal_form: Some(principal_form),
        store_root: None,
        failed_capability,
        recovery_action,
    };
    match composition_refusal.failed_slot() {
        Some(expected_slot) => {
            tracing::warn!(
                target: LINUX_PLATFORM_PATHS_TELEMETRY_TARGET,
                outcome = "refused",
                disposition = PlatformPathsDisposition::ValueRefusal.name(),
                failed_capability = failed_capability.name(),
                recovery_action = recovery_action.name(),
                expected_slot = expected_slot.name(),
                "platform paths discovery refused unaccepted input slot form"
            );
            PlatformPathsError::from_pre_effect_refusal_with_recovery(
                PreEffectRefusalRecoveryParams {
                    disposition: PreEffectPlatformPathsDisposition::ValueRefusal,
                    context,
                    detail: NonReplayPlatformPathsRefusalDetail::ReceiptFormRefusal {
                        expected_slot,
                    },
                    unconsumed_single_use_inputs:
                        PlatformPathsDiscoveryInput::empty_single_use_recovery(),
                },
            )
        }
        None => {
            tracing::warn!(
                target: LINUX_PLATFORM_PATHS_TELEMETRY_TARGET,
                outcome = "refused",
                disposition = PlatformPathsDisposition::ValueRefusal.name(),
                failed_capability = failed_capability.name(),
                recovery_action = recovery_action.name(),
                "platform paths discovery refused stage acceptance mismatch"
            );
            PlatformPathsError::from_pre_effect_member_source_with_recovery(
                PreEffectMemberSourceRecoveryParams {
                    disposition: PreEffectPlatformPathsDisposition::ValueRefusal,
                    context,
                    source: Box::new(composition_refusal),
                    unconsumed_single_use_inputs:
                        PlatformPathsDiscoveryInput::empty_single_use_recovery(),
                },
            )
        }
    }
}

fn emit_refusal_event(error: &PlatformPathsError) {
    let context = error.context();
    tracing::warn!(
        target: LINUX_PLATFORM_PATHS_TELEMETRY_TARGET,
        outcome = "refused",
        disposition = error.disposition().name(),
        failed_capability = context.failed_capability.name(),
        recovery_action = context.recovery_action.name(),
        "platform paths discovery refused"
    );
}

impl LinuxPlatformPathsAdapter {
    fn deadline_attributed_store_root(&self) -> Option<StoreRootKind> {
        match &self.env_backend {
            LinuxEnvironmentBackend::HostOs => None,
            #[cfg(any(test, feature = "test-support"))]
            LinuxEnvironmentBackend::TestEnv(state) => match state.fault {
                Some(LinuxTestHostFault::DelayMillis { store_root, .. }) => store_root,
                Some(
                    LinuxTestHostFault::UnsupportedPathSyntax { .. }
                    | LinuxTestHostFault::UnsupportedHostArchitecture { .. }
                    | LinuxTestHostFault::PrincipalPermissionBoundaryViolation { .. }
                    | LinuxTestHostFault::CoincidentStoreRoots { .. }
                    | LinuxTestHostFault::TransientFailure { .. },
                )
                | None => None,
            },
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    async fn attempt_host_probe_and_resolve(
        &self,
        principal: &PrincipalIdView,
        permission_scope: PrincipalPermissionScope,
        max_path_bytes: u16,
    ) -> Result<BTreeMap<StoreRootKind, String>, AttemptFailure> {
        if let LinuxEnvironmentBackend::TestEnv(state) = &self.env_backend {
            match state.fault {
                Some(LinuxTestHostFault::UnsupportedPathSyntax { requested_syntax }) => {
                    return Err(AttemptFailure::Permanent(
                        LinuxPlatformPathsError::UnsupportedPathSyntax { requested_syntax },
                    ));
                }
                Some(LinuxTestHostFault::UnsupportedHostArchitecture {
                    requested_architecture,
                }) => {
                    return Err(AttemptFailure::Permanent(
                        LinuxPlatformPathsError::UnsupportedHostArchitecture {
                            requested_architecture,
                        },
                    ));
                }
                Some(LinuxTestHostFault::PrincipalPermissionBoundaryViolation { store_root }) => {
                    return Err(AttemptFailure::Permanent(
                        LinuxPlatformPathsError::PrincipalPermissionBoundaryViolation {
                            store_root,
                            permission_scope,
                        },
                    ));
                }
                Some(LinuxTestHostFault::TransientFailure {
                    transient_class,
                    store_root,
                    ..
                }) => {
                    let decremented = state.remaining_transient_failures.fetch_update(
                        Ordering::AcqRel,
                        Ordering::Acquire,
                        |current| current.checked_sub(1_u8),
                    );
                    if decremented.is_ok() {
                        return Err(AttemptFailure::Transient {
                            transient_class,
                            store_root,
                        });
                    }
                }
                Some(LinuxTestHostFault::DelayMillis { delay_millis, .. }) => {
                    tokio::time::sleep(Duration::from_millis(delay_millis)).await;
                }
                Some(LinuxTestHostFault::CoincidentStoreRoots { .. }) | None => {}
            }
        }

        resolve_six_roots(
            &self.env_backend,
            &self.settings,
            principal,
            permission_scope,
            max_path_bytes,
        )
        .map_err(AttemptFailure::Permanent)
    }

    #[cfg(any(test, feature = "test-support"))]
    async fn resolve_with_retries(
        &self,
        principal: &PrincipalIdView,
        permission_scope: PrincipalPermissionScope,
        max_path_bytes: u16,
    ) -> Result<BTreeMap<StoreRootKind, String>, LinuxPlatformPathsError> {
        let call_bounds = self.settings.call_bounds();
        let max_retry_attempts = call_bounds.max_retry_attempts();
        let retry_base_backoff_millis = call_bounds.retry_base_backoff_millis();
        let mut attempts_done: u8 = 0_u8;

        loop {
            attempts_done = attempts_done.saturating_add(1_u8);
            match self
                .attempt_host_probe_and_resolve(principal, permission_scope, max_path_bytes)
                .await
            {
                Ok(resolved) => return Ok(resolved),
                Err(AttemptFailure::Permanent(err)) => return Err(err),
                Err(AttemptFailure::Transient {
                    transient_class,
                    store_root,
                }) => {
                    let is_retryable = call_bounds
                        .retryable_transient_failures()
                        .contains(&transient_class);
                    if is_retryable && attempts_done <= max_retry_attempts {
                        let shift = u32::from(attempts_done.saturating_sub(1_u8)).min(16_u32);
                        let factor = 1_u64.checked_shl(shift).unwrap_or(u64::MAX);
                        let backoff_millis = retry_base_backoff_millis.saturating_mul(factor);
                        tracing::warn!(
                            target: LINUX_PLATFORM_PATHS_TELEMETRY_TARGET,
                            event_kind = "retry",
                            max_retry_attempts = max_retry_attempts,
                            retry_base_backoff_millis = retry_base_backoff_millis,
                            transient_class = transient_class.name(),
                            attempt = attempts_done,
                            "platform paths discovery retrying transient OS lookup failure"
                        );
                        tokio::time::sleep(Duration::from_millis(backoff_millis)).await;
                        continue;
                    }
                    tracing::warn!(
                        target: LINUX_PLATFORM_PATHS_TELEMETRY_TARGET,
                        event_kind = "retry_bound_reached",
                        max_retry_attempts = max_retry_attempts,
                        attempts_exhausted = attempts_done,
                        transient_class = transient_class.name(),
                        "platform paths discovery exhausted retry bound"
                    );
                    return Err(LinuxPlatformPathsError::TransientOsLookupFailure {
                        transient_class,
                        store_root,
                        attempts_exhausted: attempts_done,
                    });
                }
            }
        }
    }

    #[cfg(not(any(test, feature = "test-support")))]
    async fn resolve_with_retries(
        &self,
        principal: &PrincipalIdView,
        permission_scope: PrincipalPermissionScope,
        max_path_bytes: u16,
    ) -> Result<BTreeMap<StoreRootKind, String>, LinuxPlatformPathsError> {
        resolve_six_roots(
            &self.env_backend,
            &self.settings,
            principal,
            permission_scope,
            max_path_bytes,
        )
    }

    pub(super) fn discover_future<'a>(
        &'a self,
        params: PlatformPathsPortParams,
        payload: PlatformPathsPortPayload,
        span: tracing::Span,
    ) -> PlatformPathsCallFuture<'a> {
        Box::pin(
            async move {
                let input_forms = payload.input_forms();
                let execution_scope = payload.execution_scope_kind();
                let expected_output_forms = match accept_platform_paths(
                    &PlatformPathsAcceptanceDeps {},
                    PlatformPathsAcceptanceParams {
                        declaration: self.declaration.clone(),
                        plan_parameters: params.plan_parameters,
                    },
                    PlatformPathsAcceptancePayload {
                        execution_scope,
                        input_forms,
                    },
                ) {
                    Ok(forms) => forms,
                    Err(composition_refusal) => {
                        return Err(map_composition_refusal(
                            composition_refusal,
                            payload.execution_key,
                            input_forms.holder_principal,
                        ));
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
                            let family_error = product_error.into_platform_paths_error(
                                ProductErrorToFamilyErrorParams {
                                    execution_key: Some(payload.execution_key),
                                    member: Some(LINUX_PLATFORM_PATHS_IDENTIFIER),
                                    principal_form: Some(input_forms.holder_principal),
                                },
                            );
                            emit_refusal_event(&family_error);
                            return Err(family_error);
                        }
                    };

                let base_context = PlatformPathsFailureContext {
                    execution_key: Some(payload.execution_key),
                    member: Some(LINUX_PLATFORM_PATHS_IDENTIFIER),
                    principal_form: Some(input_forms.holder_principal),
                    store_root: None,
                    failed_capability: PlatformPathsFailedCapability::OsDirectoryDiscoveryBoundary,
                    recovery_action: PlatformPathsRecoveryAction::RetryDiscoveryOrRunRepair,
                };
                let deadline_millis = self.settings.call_bounds().deadline_millis();
                let resolution_result = match tokio::time::timeout(
                    Duration::from_millis(deadline_millis),
                    self.resolve_with_retries(
                        &decoded_input.holder_principal,
                        decoded_input.host_target.permission_scope,
                        params.plan_parameters.max_path_bytes(),
                    ),
                )
                .await
                {
                    Ok(inner) => inner,
                    Err(_elapsed) => {
                        let store_root = self.deadline_attributed_store_root();
                        tracing::warn!(
                            target: LINUX_PLATFORM_PATHS_TELEMETRY_TARGET,
                            event_kind = "deadline_elapsed",
                            deadline_millis = deadline_millis,
                            "platform paths discovery deadline elapsed"
                        );
                        Err(LinuxPlatformPathsError::DiscoveryDeadlineExceeded {
                            deadline_millis,
                            store_root,
                        })
                    }
                };

                let mut resolved_paths = match resolution_result {
                    Ok(paths) => paths,
                    Err(linux_error) => {
                        let family_error = linux_error.into_platform_paths_error(
                            LinuxPlatformPathsErrorMappingParams {
                                base_context: Some(base_context),
                            },
                        );
                        emit_refusal_event(&family_error);
                        return Err(family_error);
                    }
                };

                let mut store_roots = BTreeMap::new();
                for kind in StoreRootKind::ALL {
                    let Some(directory_path) = resolved_paths.remove(&kind) else {
                        let family_error = LinuxPlatformPathsError::RelativeOrNonCanonicalPath {
                            store_root: kind,
                        }
                        .into_platform_paths_error(
                            LinuxPlatformPathsErrorMappingParams {
                                base_context: Some(base_context),
                            },
                        );
                        emit_refusal_event(&family_error);
                        return Err(family_error);
                    };
                    let form_descriptor = expected_output_forms.store_root(kind);
                    let view = StoreRootDirectoryView {
                        store_root_kind: kind,
                        holder_principal_form: input_forms.holder_principal,
                        path_syntax: self.declaration.path_syntax(),
                        permission_scope: decoded_input.host_target.permission_scope,
                        path_byte_limit: params.plan_parameters.path_byte_limit(),
                        directory_path,
                    };
                    let product = match StoreRootDirectoryProduct::try_new(
                        StoreRootDirectoryProductConstructorParams {
                            form_descriptor,
                            view,
                        },
                    ) {
                        Ok(product) => product,
                        Err(product_error) => {
                            let family_error = product_error.into_platform_paths_error(
                                ProductErrorToFamilyErrorParams {
                                    execution_key: Some(payload.execution_key),
                                    member: Some(LINUX_PLATFORM_PATHS_IDENTIFIER),
                                    principal_form: Some(input_forms.holder_principal),
                                },
                            );
                            emit_refusal_event(&family_error);
                            return Err(family_error);
                        }
                    };
                    let _ = store_roots.insert(kind, product);
                }

                let discovered = match DiscoveredPlatformPaths::try_new(
                    DiscoveredPlatformPathsConstructorParams {
                        output_forms: expected_output_forms,
                        store_roots,
                    },
                ) {
                    Ok(bundle) => bundle,
                    Err(product_error) => {
                        let family_error = product_error.into_platform_paths_error(
                            ProductErrorToFamilyErrorParams {
                                execution_key: Some(payload.execution_key),
                                member: Some(LINUX_PLATFORM_PATHS_IDENTIFIER),
                                principal_form: Some(input_forms.holder_principal),
                            },
                        );
                        emit_refusal_event(&family_error);
                        return Err(family_error);
                    }
                };

                tracing::info!(
                    target: LINUX_PLATFORM_PATHS_TELEMETRY_TARGET,
                    outcome = "ok",
                    member = self.declaration.member().name(),
                    permission_scope = decoded_input.host_target.permission_scope.name(),
                    "platform paths discovery succeeded"
                );
                Ok(discovered)
            }
            .instrument(span),
        )
    }
}
