//! Private Windows Service Control Manager (SCM) and Event Log supervisor boundary confined strictly inside `adapter` (zero leaked Win32 handles, zero `unsafe`, zero lock guards held across `.await`).

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard};

use boundary_wrappers::idempotency_primitives::{FencingToken, ObservedSettlementFactKind};
use lifecycle_port::declaration::{
    LifecycleDeclarationError, LifecycleEncodingVersion, LifecycleFinalityMode, LifecycleLockScope,
    LifecycleOperationKind, LifecycleRestartPolicy, LifecycleServiceCommandView,
    LifecycleServiceOutcomeView, LifecycleServiceRegistrationState, LifecycleServiceRuntimeState,
    LifecycleTargetKind, LifecycleUnitName,
};
use lifecycle_port::reconcile::OBSERVED_LIFECYCLE_FACT_BYTE_LENGTH;
use protocol_products::deployment_identity::{
    CompatibilitySuiteId, PrincipalId, PrincipalIdFormDescriptor,
};
use protocol_products::merkle_commitment::{
    CtMerkle512Root, DecodeMerkleRootParams, MerkleCodecKind, MerkleRootForm, MerkleRootNarrowing,
    MerkleRootProduct, MerkleRootView,
};

use crate::error::WindowsServiceSupervisorFailureKind;
use crate::settings::{
    WINDOWS_SERVICE_FORBID_INTERACTIVE_DESKTOP, WINDOWS_SERVICE_FORBID_SHELL_EXECUTION,
    WINDOWS_SERVICE_REQUIRE_QUOTED_BINARY_PATH, WindowsServiceLifecycleSettings,
};

use super::scm_ops::{
    apply_service_mutation_locked, check_service_conflict_locked, inspect_service_locked,
};

pub(super) const DEFAULT_SCM_INITIAL_UNIX_MILLIS: u64 = 1_700_000_000_000_u64;
#[cfg(test)]
const WIN32_ERROR_ACCESS_DENIED: u32 = 5_u32;
#[cfg(test)]
const WIN32_ERROR_SERVICE_DATABASE_LOCKED: u32 = 1_055_u32;
#[cfg(test)]
const WIN32_ERROR_SERVICE_REQUEST_TIMEOUT: u32 = 1_053_u32;
pub(super) const WIN32_ERROR_SERVICE_DOES_NOT_EXIST: u32 = 1_060_u32;
pub(super) const WIN32_ERROR_SERVICE_EXISTS: u32 = 1_073_u32;
#[cfg(test)]
const WIN32_ERROR_SERVICE_MARKED_FOR_DELETE: u32 = 1_072_u32;

/// Closed local supervisor failure returned by [`WindowsScmSupervisor`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ScmSupervisorError {
    pub(super) failure_kind: WindowsServiceSupervisorFailureKind,
    pub(super) win32_status_code: Option<u32>,
    pub(super) retryable: bool,
    pub(super) is_pre_custody_value_refusal: bool,
    pub(super) is_ambiguous_in_flight: bool,
    pub(super) is_shutdown_grace_timeout: bool,
}

/// Pre-effect host service conflict observation carrying data-only `13`-byte settlement fact.
#[derive(Clone, Debug)]
pub(super) struct ScmConflictObservation {
    pub(super) fact_kind: ObservedSettlementFactKind,
    pub(super) observed_at_unix_millis: u64,
    pub(super) observed_fact_bytes: Vec<u8>,
    pub(super) failure_kind: WindowsServiceSupervisorFailureKind,
    pub(super) win32_status_code: Option<u32>,
}

/// Parameters for applying a Windows SCM service state mutation.
pub(super) struct ScmServiceMutationParams<'a> {
    pub(super) operation: LifecycleOperationKind,
    pub(super) finality_mode: Option<LifecycleFinalityMode>,
    pub(super) active_fencing_token: FencingToken,
    pub(super) provisional: bool,
    pub(super) binary_root_codec: MerkleCodecKind,
    pub(super) cmd: &'a LifecycleServiceCommandView,
}

/// Private internal Windows SCM and Event Log supervisor boundary.
pub(super) trait WindowsScmSupervisor: Send + Sync {
    fn current_unix_millis(&self) -> u64;

    fn check_pre_custody_gate(
        &self,
        operation: LifecycleOperationKind,
    ) -> Result<(), ScmSupervisorError>;

    fn check_post_custody_before_effect_gate(
        &self,
        operation: LifecycleOperationKind,
    ) -> Result<(), ScmSupervisorError>;

    fn check_service_conflict(
        &self,
        operation: LifecycleOperationKind,
        finality_mode: Option<LifecycleFinalityMode>,
        cmd: &LifecycleServiceCommandView,
    ) -> Option<ScmConflictObservation>;

    fn inspect_service(
        &self,
        cmd: &LifecycleServiceCommandView,
        binary_root_codec: MerkleCodecKind,
    ) -> Result<LifecycleServiceOutcomeView, ScmSupervisorError>;

    fn apply_service_mutation(
        &self,
        params: ScmServiceMutationParams<'_>,
    ) -> Result<LifecycleServiceOutcomeView, ScmSupervisorError>;

    fn check_post_effect_before_settle_gate(
        &self,
        operation: LifecycleOperationKind,
    ) -> Result<(), ScmSupervisorError>;

    fn check_post_settle_gate(
        &self,
        operation: LifecycleOperationKind,
    ) -> Result<(), ScmSupervisorError>;

    fn shutdown(&self);
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct ScmServiceKey {
    pub(super) lock_scope: LifecycleLockScope,
    pub(super) principal_id_form: PrincipalIdFormDescriptor,
    pub(super) service_unit_id: LifecycleUnitName,
}

#[derive(Clone, Debug)]
pub(super) struct ScmServiceRecord {
    pub(super) scm_service_name: String,
    pub(super) quoted_binary_command: String,
    pub(super) non_interactive_session_zero: bool,
    pub(super) owner_principal: PrincipalId,
    pub(super) compatibility_suite_id: CompatibilitySuiteId,
    pub(super) registration_state: LifecycleServiceRegistrationState,
    pub(super) runtime_state: LifecycleServiceRuntimeState,
    pub(super) restart_policy: LifecycleRestartPolicy,
    pub(super) active_binary_root: Option<CtMerkle512Root>,
    pub(super) observed_fencing_token: FencingToken,
    pub(super) updated_at_unix_millis: u64,
}

/// Fault posture injected strictly in `#[cfg(test)]` builds to verify contract and telemetry branches.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum LocalScmFaultMode {
    Normal,
    PreCustodyUnavailable,
    PreCustodyAccessDenied,
    PreCustodyDeadlineTimeout,
    StrictPrerequisite,
    PostCustodyCrashBeforeEffect,
    PostEffectCrashBeforeSettle,
    PostSettlementVerificationFailed,
    StopShutdownGraceTimeout,
    MarkedForDeletion,
}

pub(super) struct LocalScmState {
    pub(super) current_unix_millis: u64,
    pub(super) services: BTreeMap<ScmServiceKey, ScmServiceRecord>,
    pub(super) shutdown_called: bool,
    #[cfg(test)]
    pub(super) fault_mode: LocalScmFaultMode,
    #[cfg(test)]
    pub(super) wedged_unit: Option<ScmServiceKey>,
    #[cfg(test)]
    pub(super) wedged_all: bool,
    #[cfg(test)]
    pub(super) transient_inspect_failures_remaining: u8,
    #[cfg(test)]
    pub(super) event_log_unavailable: bool,
}

/// Default thread-safe Windows SCM supervisor state machine confining all service metadata locally.
pub(super) struct LocalWindowsScmSupervisor {
    settings: WindowsServiceLifecycleSettings,
    state: Mutex<LocalScmState>,
}

impl LocalWindowsScmSupervisor {
    pub(super) fn new(settings: WindowsServiceLifecycleSettings) -> Self {
        Self::new_at(settings, DEFAULT_SCM_INITIAL_UNIX_MILLIS)
    }

    pub(super) fn new_at(
        settings: WindowsServiceLifecycleSettings,
        initial_unix_millis: u64,
    ) -> Self {
        Self {
            settings,
            state: Mutex::new(LocalScmState {
                current_unix_millis: initial_unix_millis,
                services: BTreeMap::new(),
                shutdown_called: false,
                #[cfg(test)]
                fault_mode: LocalScmFaultMode::Normal,
                #[cfg(test)]
                wedged_unit: None,
                #[cfg(test)]
                wedged_all: false,
                #[cfg(test)]
                transient_inspect_failures_remaining: 0,
                #[cfg(test)]
                event_log_unavailable: false,
            }),
        }
    }

    fn lock(&self) -> MutexGuard<'_, LocalScmState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn format_scm_service_name(&self, unit: &LifecycleUnitName) -> String {
        format!(
            "{}.{}",
            self.settings.service_name_prefix().as_str(),
            unit.as_str()
        )
    }

    fn format_quoted_binary_command(&self, scm_service_name: &str) -> String {
        const {
            assert!(WINDOWS_SERVICE_FORBID_INTERACTIVE_DESKTOP);
            assert!(WINDOWS_SERVICE_REQUIRE_QUOTED_BINARY_PATH);
            assert!(WINDOWS_SERVICE_FORBID_SHELL_EXECUTION);
        }
        format!(
            "\"C:\\Program Files\\ChainTorrent\\chaintorrent-daemon.exe\" --service-name \"{scm_service_name}\""
        )
    }

    #[cfg(test)]
    pub(super) fn advance_clock(&self, delta_millis: u64) -> Option<u64> {
        let mut guard = self.lock();
        let next = guard.current_unix_millis.checked_add(delta_millis)?;
        guard.current_unix_millis = next;
        Some(next)
    }

    #[cfg(test)]
    pub(super) fn set_fault_mode(
        &self,
        mode: LocalScmFaultMode,
        wedged_unit: Option<ScmServiceKey>,
        wedged_all: bool,
    ) {
        let mut guard = self.lock();
        guard.fault_mode = mode;
        guard.wedged_unit = wedged_unit;
        guard.wedged_all = wedged_all;
    }

    #[cfg(test)]
    pub(super) fn set_transient_inspect_failures(&self, count: u8) {
        let mut guard = self.lock();
        guard.transient_inspect_failures_remaining = count;
    }

    #[cfg(test)]
    pub(super) fn set_event_log_unavailable(&self, unavailable: bool) {
        let mut guard = self.lock();
        guard.event_log_unavailable = unavailable;
    }
}

pub(super) fn encode_observed_lifecycle_fact_bytes(
    operation: LifecycleOperationKind,
    target_kind: LifecycleTargetKind,
    status_or_reg_wire: u8,
    runtime_or_zero_wire: u8,
    fencing_token: FencingToken,
) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(OBSERVED_LIFECYCLE_FACT_BYTE_LENGTH);
    bytes.push(LifecycleEncodingVersion::V1.wire_code());
    bytes.push(operation.wire_code());
    bytes.push(target_kind.wire_code());
    bytes.push(status_or_reg_wire);
    bytes.push(runtime_or_zero_wire);
    bytes.extend_from_slice(&fencing_token.sequence().to_be_bytes());
    bytes
}

pub(super) fn extract_ct_merkle_root(
    product: &MerkleRootProduct,
    codec_kind: MerkleCodecKind,
) -> Result<CtMerkle512Root, LifecycleDeclarationError> {
    let decoded = product
        .decode_receipt(DecodeMerkleRootParams {
            accepted_form: MerkleRootForm::PlaintextPublic { codec_kind },
        })
        .map_err(LifecycleDeclarationError::MerkleCommitment)?;
    match decoded.view {
        MerkleRootView::PlaintextPublic { root } => match root.into_narrowing() {
            MerkleRootNarrowing::CtMerkle512_4kV1(ct_root) => Ok(ct_root),
            MerkleRootNarrowing::Blake3Bao1k(_) => {
                Err(LifecycleDeclarationError::UnsupportedBinaryMerkleRootForm {
                    actual_form: product.form(),
                })
            }
        },
        MerkleRootView::PlaintextKeyed { .. }
        | MerkleRootView::PlaintextAbsent
        | MerkleRootView::Ciphertext { .. }
        | MerkleRootView::Sidecar { .. }
        | MerkleRootView::ClaimSet { .. } => {
            Err(LifecycleDeclarationError::UnsupportedBinaryMerkleRootForm {
                actual_form: product.form(),
            })
        }
    }
}

impl WindowsScmSupervisor for LocalWindowsScmSupervisor {
    fn current_unix_millis(&self) -> u64 {
        self.lock().current_unix_millis
    }

    fn check_pre_custody_gate(
        &self,
        _operation: LifecycleOperationKind,
    ) -> Result<(), ScmSupervisorError> {
        #[cfg(test)]
        {
            let guard = self.lock();
            match guard.fault_mode {
                LocalScmFaultMode::PreCustodyUnavailable => {
                    return Err(ScmSupervisorError {
                        failure_kind: WindowsServiceSupervisorFailureKind::ScmDatabaseLocked,
                        win32_status_code: Some(WIN32_ERROR_SERVICE_DATABASE_LOCKED),
                        retryable: true,
                        is_pre_custody_value_refusal: false,
                        is_ambiguous_in_flight: false,
                        is_shutdown_grace_timeout: false,
                    });
                }
                LocalScmFaultMode::PreCustodyAccessDenied => {
                    return Err(ScmSupervisorError {
                        failure_kind: WindowsServiceSupervisorFailureKind::ScmAccessDenied,
                        win32_status_code: Some(WIN32_ERROR_ACCESS_DENIED),
                        retryable: false,
                        is_pre_custody_value_refusal: true,
                        is_ambiguous_in_flight: false,
                        is_shutdown_grace_timeout: false,
                    });
                }
                LocalScmFaultMode::PreCustodyDeadlineTimeout => {
                    return Err(ScmSupervisorError {
                        failure_kind: WindowsServiceSupervisorFailureKind::ControlDispatchTimedOut,
                        win32_status_code: Some(WIN32_ERROR_SERVICE_REQUEST_TIMEOUT),
                        retryable: false,
                        is_pre_custody_value_refusal: false,
                        is_ambiguous_in_flight: false,
                        is_shutdown_grace_timeout: false,
                    });
                }
                LocalScmFaultMode::Normal
                | LocalScmFaultMode::StrictPrerequisite
                | LocalScmFaultMode::PostCustodyCrashBeforeEffect
                | LocalScmFaultMode::PostEffectCrashBeforeSettle
                | LocalScmFaultMode::PostSettlementVerificationFailed
                | LocalScmFaultMode::StopShutdownGraceTimeout
                | LocalScmFaultMode::MarkedForDeletion => {}
            }
        }
        Ok(())
    }

    fn check_post_custody_before_effect_gate(
        &self,
        _operation: LifecycleOperationKind,
    ) -> Result<(), ScmSupervisorError> {
        #[cfg(test)]
        {
            let guard = self.lock();
            if guard.fault_mode == LocalScmFaultMode::PostCustodyCrashBeforeEffect {
                return Err(ScmSupervisorError {
                    failure_kind: WindowsServiceSupervisorFailureKind::ServiceTransitionFailed,
                    win32_status_code: None,
                    retryable: false,
                    is_pre_custody_value_refusal: false,
                    is_ambiguous_in_flight: true,
                    is_shutdown_grace_timeout: false,
                });
            }
            if guard.fault_mode == LocalScmFaultMode::MarkedForDeletion {
                return Err(ScmSupervisorError {
                    failure_kind: WindowsServiceSupervisorFailureKind::ServiceMarkedForDeletion,
                    win32_status_code: Some(WIN32_ERROR_SERVICE_MARKED_FOR_DELETE),
                    retryable: false,
                    is_pre_custody_value_refusal: false,
                    is_ambiguous_in_flight: true,
                    is_shutdown_grace_timeout: false,
                });
            }
        }
        Ok(())
    }

    fn check_service_conflict(
        &self,
        operation: LifecycleOperationKind,
        finality_mode: Option<LifecycleFinalityMode>,
        cmd: &LifecycleServiceCommandView,
    ) -> Option<ScmConflictObservation> {
        let guard = self.lock();
        check_service_conflict_locked(&guard, operation, finality_mode, cmd)
    }

    fn inspect_service(
        &self,
        cmd: &LifecycleServiceCommandView,
        binary_root_codec: MerkleCodecKind,
    ) -> Result<LifecycleServiceOutcomeView, ScmSupervisorError> {
        #[cfg(test)]
        {
            let mut guard = self.lock();
            if guard.event_log_unavailable {
                return Err(ScmSupervisorError {
                    failure_kind: WindowsServiceSupervisorFailureKind::EventLogUnavailable,
                    win32_status_code: None,
                    retryable: false,
                    is_pre_custody_value_refusal: false,
                    is_ambiguous_in_flight: false,
                    is_shutdown_grace_timeout: false,
                });
            }
            if guard.transient_inspect_failures_remaining > 0 {
                guard.transient_inspect_failures_remaining =
                    guard.transient_inspect_failures_remaining.saturating_sub(1);
                return Err(ScmSupervisorError {
                    failure_kind: WindowsServiceSupervisorFailureKind::ScmDatabaseLocked,
                    win32_status_code: Some(WIN32_ERROR_SERVICE_DATABASE_LOCKED),
                    retryable: true,
                    is_pre_custody_value_refusal: false,
                    is_ambiguous_in_flight: false,
                    is_shutdown_grace_timeout: false,
                });
            }
        }
        let guard = self.lock();
        inspect_service_locked(&guard, cmd, binary_root_codec)
    }

    fn apply_service_mutation(
        &self,
        params: ScmServiceMutationParams<'_>,
    ) -> Result<LifecycleServiceOutcomeView, ScmSupervisorError> {
        let mut guard = self.lock();
        #[cfg(test)]
        if guard.fault_mode == LocalScmFaultMode::StopShutdownGraceTimeout
            && params.operation == LifecycleOperationKind::StopService
        {
            return Err(ScmSupervisorError {
                failure_kind: WindowsServiceSupervisorFailureKind::ControlDispatchTimedOut,
                win32_status_code: Some(WIN32_ERROR_SERVICE_REQUEST_TIMEOUT),
                retryable: false,
                is_pre_custody_value_refusal: false,
                is_ambiguous_in_flight: true,
                is_shutdown_grace_timeout: true,
            });
        }
        let scm_service_name = self.format_scm_service_name(&params.cmd.service_unit_id);
        let quoted_binary_command = self.format_quoted_binary_command(&scm_service_name);
        apply_service_mutation_locked(&mut guard, scm_service_name, quoted_binary_command, params)
    }

    fn check_post_effect_before_settle_gate(
        &self,
        _operation: LifecycleOperationKind,
    ) -> Result<(), ScmSupervisorError> {
        #[cfg(test)]
        {
            if self.lock().fault_mode == LocalScmFaultMode::PostEffectCrashBeforeSettle {
                return Err(ScmSupervisorError {
                    failure_kind: WindowsServiceSupervisorFailureKind::ServiceTransitionFailed,
                    win32_status_code: None,
                    retryable: false,
                    is_pre_custody_value_refusal: false,
                    is_ambiguous_in_flight: true,
                    is_shutdown_grace_timeout: false,
                });
            }
        }
        Ok(())
    }

    fn check_post_settle_gate(
        &self,
        _operation: LifecycleOperationKind,
    ) -> Result<(), ScmSupervisorError> {
        #[cfg(test)]
        {
            if self.lock().fault_mode == LocalScmFaultMode::PostSettlementVerificationFailed {
                return Err(ScmSupervisorError {
                    failure_kind: WindowsServiceSupervisorFailureKind::ServiceTransitionFailed,
                    win32_status_code: None,
                    retryable: false,
                    is_pre_custody_value_refusal: false,
                    is_ambiguous_in_flight: false,
                    is_shutdown_grace_timeout: false,
                });
            }
        }
        Ok(())
    }

    fn shutdown(&self) {
        let mut guard = self.lock();
        guard.shutdown_called = true;
    }
}
