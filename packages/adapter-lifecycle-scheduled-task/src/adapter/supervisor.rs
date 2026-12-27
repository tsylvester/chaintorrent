//! Private Windows Task Scheduler supervisor state machine, deterministic `test-support` host fixture, and read-only task inspection for [`super`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, MIN_ISSUED_AT_UNIX_MILLIS,
    ObservedSettlementFactKind,
};
use idempotency_store_port::declaration::IdempotencyNamespace;
use lifecycle_port::declaration::{
    LifecycleCommandProduct, LifecycleDeclarationError, LifecycleEncodingVersion,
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
    MerkleRootProduct, MerkleRootProductConstructorParams, MerkleRootView,
};

use crate::error::ScheduledTaskSupervisorFailureKind;
use crate::settings::ScheduledTaskLifecycleSettings;

use super::interface::ScheduledTaskSupervisorDriver;

#[cfg(any(test, feature = "test-support"))]
use lifecycle_port::declaration::{
    LifecycleHostPlatform, LifecycleLockScope, LifecyclePrivilegeScope,
};
#[cfg(any(test, feature = "test-support"))]
use lifecycle_port::port_substitute::{LifecycleHostUnitKey, LifecyclePortContractFaultMode};

/// Totally ordered key identifying a Windows Task Scheduler task under `(task_folder_prefix, unit_name)`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct ScheduledTaskUnitKey {
    pub(super) principal_id_form: PrincipalIdFormDescriptor,
    pub(super) service_unit_id: LifecycleUnitName,
}

impl ScheduledTaskUnitKey {
    pub(super) fn from_service_cmd(cmd: &LifecycleServiceCommandView) -> Self {
        Self {
            principal_id_form: cmd.owner_principal.form_descriptor(),
            service_unit_id: cmd.service_unit_id.clone(),
        }
    }
}

/// Private registered Windows Task Scheduler task entry.
#[derive(Clone, Debug)]
pub(super) struct RegisteredScheduledTask {
    pub(super) owner_principal: PrincipalId,
    pub(super) compatibility_suite: CompatibilitySuiteId,
    pub(super) registration_state: LifecycleServiceRegistrationState,
    pub(super) runtime_state: LifecycleServiceRuntimeState,
    pub(super) restart_policy: LifecycleRestartPolicy,
    pub(super) active_binary_root: Option<CtMerkle512Root>,
    pub(super) observed_fencing_token: FencingToken,
    pub(super) updated_at_unix_millis: u64,
}

/// Private local Windows Task Scheduler driver state scoped strictly to `(task_folder_prefix, task_name, lock_root)`.
pub(super) struct LocalScheduledTaskState {
    pub(super) task_folder_prefix: String,
    pub(super) default_task_name: String,
    pub(super) lock_root: String,
    pub(super) current_unix_millis: u64,
    pub(super) tasks: BTreeMap<ScheduledTaskUnitKey, RegisteredScheduledTask>,
    pub(super) staged_commands:
        BTreeMap<(IdempotencyNamespace, ExecutionStageIdempotencyKey), LifecycleCommandProduct>,
}

impl LocalScheduledTaskState {
    pub(super) fn new(settings: &ScheduledTaskLifecycleSettings) -> Self {
        Self {
            task_folder_prefix: settings.task_folder_prefix().as_str().to_owned(),
            default_task_name: settings.task_name().as_str().to_owned(),
            lock_root: settings.lock_root().as_str().to_owned(),
            current_unix_millis: MIN_ISSUED_AT_UNIX_MILLIS,
            tasks: BTreeMap::new(),
            staged_commands: BTreeMap::new(),
        }
    }
}

/// Private deterministic in-process host fixture shared across `call_port`, `shared_port`, and `competing_port` in `test-support`.
#[cfg(any(test, feature = "test-support"))]
pub(super) struct FixtureScheduledTaskHost {
    pub(super) current_unix_millis: u64,
    pub(super) fault_mode: LifecyclePortContractFaultMode,
    pub(super) wedged_fault_unit: Option<LifecycleHostUnitKey>,
    pub(super) wedged_all_daemon_units: bool,
    pub(super) transient_inspect_failures_remaining: u32,
    pub(super) stall_inspect_for_deadline: bool,
    pub(super) tasks: BTreeMap<ScheduledTaskUnitKey, RegisteredScheduledTask>,
    pub(super) staged_commands:
        BTreeMap<(IdempotencyNamespace, ExecutionStageIdempotencyKey), LifecycleCommandProduct>,
}

#[cfg(any(test, feature = "test-support"))]
impl FixtureScheduledTaskHost {
    pub(super) fn new(initial_unix_millis: u64) -> Self {
        Self {
            current_unix_millis: initial_unix_millis,
            fault_mode: LifecyclePortContractFaultMode::Normal,
            wedged_fault_unit: None,
            wedged_all_daemon_units: false,
            transient_inspect_failures_remaining: 0,
            stall_inspect_for_deadline: false,
            tasks: BTreeMap::new(),
            staged_commands: BTreeMap::new(),
        }
    }

    pub(super) fn apply_fault_mode(
        &mut self,
        fault_mode: LifecyclePortContractFaultMode,
        target_unit: Option<LifecycleHostUnitKey>,
    ) {
        self.fault_mode = fault_mode;
        match fault_mode {
            LifecyclePortContractFaultMode::WedgedFailedRuntimeForEscalation => {
                if let Some(unit) = target_unit {
                    self.wedged_fault_unit = Some(unit);
                    self.wedged_all_daemon_units = false;
                } else {
                    self.wedged_fault_unit = None;
                    self.wedged_all_daemon_units = true;
                }
            }
            LifecyclePortContractFaultMode::Normal => {
                self.wedged_fault_unit = None;
                self.wedged_all_daemon_units = false;
                self.transient_inspect_failures_remaining = 0;
                self.stall_inspect_for_deadline = false;
            }
            LifecyclePortContractFaultMode::SupervisorUnavailableBeforeCustody
            | LifecyclePortContractFaultMode::PrivilegeRefusedBeforeCustody
            | LifecyclePortContractFaultMode::StrictPrerequisiteBeforeEffect
            | LifecyclePortContractFaultMode::CrashAfterCustodyBeforeEffect
            | LifecyclePortContractFaultMode::CrashAfterEffectBeforeSettle
            | LifecyclePortContractFaultMode::VerificationFailedAfterSettle => {}
        }
    }

    pub(super) fn is_wedged(&self, key: &ScheduledTaskUnitKey) -> bool {
        if self.wedged_all_daemon_units {
            return true;
        }
        self.wedged_fault_unit.as_ref().is_some_and(|target| {
            target.host_platform == LifecycleHostPlatform::Windows
                && target.privilege_scope == LifecyclePrivilegeScope::UserPersistent
                && target.lock_scope == LifecycleLockScope::UserPrincipalSingleInstance
                && target.principal_id_form == key.principal_id_form
                && target.service_unit_id == key.service_unit_id
        })
    }
}

/// Closed pre-custody outer-edge posture snapshot read ahead of durable store custody.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SupervisorPreCustodyPosture {
    Healthy,
    #[cfg(any(test, feature = "test-support"))]
    Unavailable,
    #[cfg(any(test, feature = "test-support"))]
    PrivilegeRefused,
}

/// Closed post-custody fault posture snapshot read after durable store lease grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SupervisorPostCustodyPosture {
    Normal,
    #[cfg(any(test, feature = "test-support"))]
    CrashAfterCustodyBeforeEffect,
    #[cfg(any(test, feature = "test-support"))]
    CrashAfterEffectBeforeSettle,
    #[cfg(any(test, feature = "test-support"))]
    VerificationFailedAfterSettle,
}

/// Observed pre-mutation host conflict ready for data-only `ObservedServiceSettlement`.
pub(super) struct ObservedHostConflict {
    pub(super) fact_kind: ObservedSettlementFactKind,
    pub(super) observed_at_unix_millis: u64,
    pub(super) observed_fact_bytes: Vec<u8>,
    pub(super) failure_kind: ScheduledTaskSupervisorFailureKind,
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

fn encode_ct_merkle_root(
    ct_root: CtMerkle512Root,
    codec_kind: MerkleCodecKind,
) -> Result<MerkleRootProduct, LifecycleDeclarationError> {
    MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
        form: MerkleRootForm::PlaintextPublic { codec_kind },
        view: MerkleRootView::PlaintextPublic {
            root: ct_root.into_merkle_root(),
        },
    })
    .map_err(LifecycleDeclarationError::MerkleCommitment)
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

impl ScheduledTaskSupervisorDriver {
    pub(super) fn instance_id(&self) -> u64 {
        match self {
            Self::Local(_) => 1_u64,
            #[cfg(any(test, feature = "test-support"))]
            Self::Fixture { instance_id, .. } => *instance_id,
        }
    }

    pub(super) fn current_unix_millis(&self) -> u64 {
        match self {
            Self::Local(state) => {
                let guard = state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let _ = (
                    &guard.task_folder_prefix,
                    &guard.default_task_name,
                    &guard.lock_root,
                );
                guard.current_unix_millis
            }
            #[cfg(any(test, feature = "test-support"))]
            Self::Fixture { shared, .. } => {
                shared
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .current_unix_millis
            }
        }
    }

    pub(super) fn pre_custody_posture(&self) -> SupervisorPreCustodyPosture {
        match self {
            Self::Local(_) => SupervisorPreCustodyPosture::Healthy,
            #[cfg(any(test, feature = "test-support"))]
            Self::Fixture { shared, .. } => {
                let guard = shared
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                match guard.fault_mode {
                    LifecyclePortContractFaultMode::SupervisorUnavailableBeforeCustody => {
                        SupervisorPreCustodyPosture::Unavailable
                    }
                    LifecyclePortContractFaultMode::PrivilegeRefusedBeforeCustody => {
                        SupervisorPreCustodyPosture::PrivilegeRefused
                    }
                    LifecyclePortContractFaultMode::Normal
                    | LifecyclePortContractFaultMode::StrictPrerequisiteBeforeEffect
                    | LifecyclePortContractFaultMode::CrashAfterCustodyBeforeEffect
                    | LifecyclePortContractFaultMode::CrashAfterEffectBeforeSettle
                    | LifecyclePortContractFaultMode::VerificationFailedAfterSettle
                    | LifecyclePortContractFaultMode::WedgedFailedRuntimeForEscalation => {
                        SupervisorPreCustodyPosture::Healthy
                    }
                }
            }
        }
    }

    pub(super) fn post_custody_posture(&self) -> SupervisorPostCustodyPosture {
        match self {
            Self::Local(_) => SupervisorPostCustodyPosture::Normal,
            #[cfg(any(test, feature = "test-support"))]
            Self::Fixture { shared, .. } => {
                let guard = shared
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                match guard.fault_mode {
                    LifecyclePortContractFaultMode::CrashAfterCustodyBeforeEffect => {
                        SupervisorPostCustodyPosture::CrashAfterCustodyBeforeEffect
                    }
                    LifecyclePortContractFaultMode::CrashAfterEffectBeforeSettle => {
                        SupervisorPostCustodyPosture::CrashAfterEffectBeforeSettle
                    }
                    LifecyclePortContractFaultMode::VerificationFailedAfterSettle => {
                        SupervisorPostCustodyPosture::VerificationFailedAfterSettle
                    }
                    LifecyclePortContractFaultMode::Normal
                    | LifecyclePortContractFaultMode::StrictPrerequisiteBeforeEffect
                    | LifecyclePortContractFaultMode::SupervisorUnavailableBeforeCustody
                    | LifecyclePortContractFaultMode::PrivilegeRefusedBeforeCustody
                    | LifecyclePortContractFaultMode::WedgedFailedRuntimeForEscalation => {
                        SupervisorPostCustodyPosture::Normal
                    }
                }
            }
        }
    }

    pub(super) fn stage_command(
        &self,
        key: (IdempotencyNamespace, ExecutionStageIdempotencyKey),
        command: LifecycleCommandProduct,
    ) {
        match self {
            Self::Local(state) => {
                state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .staged_commands
                    .insert(key, command);
            }
            #[cfg(any(test, feature = "test-support"))]
            Self::Fixture { shared, .. } => {
                shared
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .staged_commands
                    .insert(key, command);
            }
        }
    }

    pub(super) fn get_staged_command(
        &self,
        key: &(IdempotencyNamespace, ExecutionStageIdempotencyKey),
    ) -> Option<LifecycleCommandProduct> {
        match self {
            Self::Local(state) => state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .staged_commands
                .get(key)
                .cloned(),
            #[cfg(any(test, feature = "test-support"))]
            Self::Fixture { shared, .. } => shared
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .staged_commands
                .get(key)
                .cloned(),
        }
    }

    pub(super) fn remove_staged_command(
        &self,
        key: &(IdempotencyNamespace, ExecutionStageIdempotencyKey),
    ) {
        match self {
            Self::Local(state) => {
                state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .staged_commands
                    .remove(key);
            }
            #[cfg(any(test, feature = "test-support"))]
            Self::Fixture { shared, .. } => {
                shared
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .staged_commands
                    .remove(key);
            }
        }
    }

    pub(super) fn check_inspect_fault(&self) -> (bool, bool) {
        match self {
            Self::Local(_) => (false, false),
            #[cfg(any(test, feature = "test-support"))]
            Self::Fixture { shared, .. } => {
                let mut guard = shared
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if guard.stall_inspect_for_deadline {
                    return (false, true);
                }
                if guard.transient_inspect_failures_remaining > 0 {
                    guard.transient_inspect_failures_remaining =
                        guard.transient_inspect_failures_remaining.saturating_sub(1);
                    return (true, false);
                }
                (false, false)
            }
        }
    }

    pub(super) fn inspect_service(
        &self,
        cmd: &LifecycleServiceCommandView,
        binary_root_codec: MerkleCodecKind,
    ) -> Result<LifecycleServiceOutcomeView, LifecycleDeclarationError> {
        let key = ScheduledTaskUnitKey::from_service_cmd(cmd);
        let (now, entry, wedged) = match self {
            Self::Local(state) => {
                let guard = state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                (
                    guard.current_unix_millis,
                    guard.tasks.get(&key).cloned(),
                    false,
                )
            }
            #[cfg(any(test, feature = "test-support"))]
            Self::Fixture { shared, .. } => {
                let guard = shared
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                (
                    guard.current_unix_millis,
                    guard.tasks.get(&key).cloned(),
                    guard.is_wedged(&key),
                )
            }
        };
        match entry {
            Some(existing) => {
                let runtime_state = if wedged {
                    LifecycleServiceRuntimeState::Failed
                } else {
                    existing.runtime_state
                };
                let active_binary_commitment = match existing.active_binary_root {
                    Some(ct_root) => Some(encode_ct_merkle_root(ct_root, binary_root_codec)?),
                    None => None,
                };
                Ok(LifecycleServiceOutcomeView {
                    host_platform: cmd.host_platform,
                    privilege_scope: cmd.privilege_scope,
                    lock_scope: cmd.lock_scope,
                    provisional: false,
                    owner_principal: existing.owner_principal,
                    service_unit_id: cmd.service_unit_id.clone(),
                    compatibility_suite_id: existing.compatibility_suite,
                    binary_root_codec,
                    registration_state: existing.registration_state,
                    runtime_state,
                    restart_policy: existing.restart_policy,
                    active_binary_commitment,
                    fencing_token: existing.observed_fencing_token,
                    observed_at_unix_millis: now.max(existing.updated_at_unix_millis),
                })
            }
            None => Ok(LifecycleServiceOutcomeView {
                host_platform: cmd.host_platform,
                privilege_scope: cmd.privilege_scope,
                lock_scope: cmd.lock_scope,
                provisional: false,
                owner_principal: cmd.owner_principal.clone(),
                service_unit_id: cmd.service_unit_id.clone(),
                compatibility_suite_id: cmd.compatibility_suite_id.clone(),
                binary_root_codec,
                registration_state: LifecycleServiceRegistrationState::NotInstalled,
                runtime_state: if wedged {
                    LifecycleServiceRuntimeState::Failed
                } else {
                    LifecycleServiceRuntimeState::Stopped
                },
                restart_policy: cmd.restart_policy,
                active_binary_commitment: None,
                fencing_token: cmd.fencing_token,
                observed_at_unix_millis: now,
            }),
        }
    }
}
