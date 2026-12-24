//! Cancel-safe atomic mutation gate, async drop guard, poll-scoped `tracing::Span` wrapper, and blocking-task request/response types for [`super`].

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::task::{Context, Poll};

use boundary_wrappers::idempotency_primitives::OutputSlotCustodyMode;
use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretWrapper};
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use filesystem_port::declaration::{
    AtomicTargetReplacementPolicy, AtomicWriteFormDescriptor, FilesystemOutputFormDescriptor,
    PrincipalPermissionFormDescriptor, StagingTempKeyDescriptor,
};
use filesystem_port::error::{
    FilesystemError, FilesystemPostCustodyDisposition, FilesystemPreCustodyDisposition,
    FilesystemStageErrorContext,
};
use filesystem_port::port::{
    CompensableRollbackMode, FilesystemAtomicWriteSettlement, FilesystemMissingEntryPolicy,
    FilesystemPortCallFuture, FilesystemPortCallResult, FilesystemReadContent,
    FilesystemSingleUseToken, FilesystemTargetPath, ProvisionalBackupOutcome,
};
use protocol_products::merkle_commitment::{MerkleRootForm, MerkleRootProduct};
use zeroize::Zeroizing;

use crate::error::OsFilesystemFailureDetail;

const GATE_PENDING: u8 = 0_u8;
const GATE_IN_FLIGHT: u8 = 1_u8;
const GATE_CANCELLED: u8 = 2_u8;

/// Cancel-safe three-state atomic gate coordinating `Pending -> InFlight` vs `Pending -> Cancelled` across `spawn_blocking` and `tokio::time::timeout`.
#[derive(Clone)]
pub(super) struct MutationGate {
    state: Arc<AtomicU8>,
}

impl MutationGate {
    pub(super) fn new() -> Self {
        Self {
            state: Arc::new(AtomicU8::new(GATE_PENDING)),
        }
    }

    /// Atomically transitions `Pending -> InFlight` immediately ahead of the initial disk mutation; returns `false` if already cancelled.
    pub(super) fn try_enter_in_flight(&self) -> bool {
        self.state
            .compare_exchange(
                GATE_PENDING,
                GATE_IN_FLIGHT,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    /// Atomically transitions `Pending -> Cancelled`; returns `true` iff no disk mutation has entered `InFlight`.
    pub(super) fn try_cancel_before_mutation(&self) -> bool {
        self.state
            .compare_exchange(
                GATE_PENDING,
                GATE_CANCELLED,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }
}

/// Async-frame RAII drop guard cancelling a queued or pre-mutation `spawn_blocking` closure when the outer future is dropped.
pub(super) struct CancellationDropGuard {
    gate: MutationGate,
    armed: bool,
}

impl CancellationDropGuard {
    pub(super) const fn new(gate: MutationGate) -> Self {
        Self { gate, armed: true }
    }

    pub(super) const fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for CancellationDropGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = self.gate.try_cancel_before_mutation();
        }
    }
}

/// Future poll wrapper entering a `tracing::Span` strictly during each `poll` without holding an `Entered` guard across `.await`.
pub(super) struct InstrumentedFuture<'a> {
    pub(super) span: tracing::Span,
    pub(super) inner: FilesystemPortCallFuture<'a>,
}

impl Future for InstrumentedFuture<'_> {
    type Output = FilesystemPortCallResult;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let _entered = this.span.enter();
        this.inner.as_mut().poll(cx)
    }
}

/// Setting-threshold event returned from `spawn_blocking` so `tracing` emits strictly on the async polling thread.
#[derive(Clone, Copy, Debug)]
pub(super) struct SettingThresholdEvent {
    pub(super) setting: &'static str,
    pub(super) actual_value: u64,
    pub(super) declared_limit: u64,
}

/// Disposition classification returned from a blocking filesystem operation.
#[derive(Clone, Copy, Debug)]
pub(super) enum BlockingFailureDisposition {
    PreCustody(FilesystemPreCustodyDisposition),
    PostCustody(FilesystemPostCustodyDisposition),
}

/// Structured failure returned from a blocking filesystem operation.
#[derive(Debug)]
pub(super) struct BlockingFailure {
    pub(super) disposition: BlockingFailureDisposition,
    pub(super) detail: OsFilesystemFailureDetail,
    pub(super) optional_setting_event: Option<SettingThresholdEvent>,
}

impl BlockingFailure {
    pub(super) const fn value_refusal(detail: OsFilesystemFailureDetail) -> Self {
        Self {
            disposition: BlockingFailureDisposition::PreCustody(
                FilesystemPreCustodyDisposition::ValueRefusal,
            ),
            detail,
            optional_setting_event: None,
        }
    }

    pub(super) const fn value_refusal_with_setting(
        detail: OsFilesystemFailureDetail,
        setting: &'static str,
        actual_value: u64,
        declared_limit: u64,
    ) -> Self {
        Self {
            disposition: BlockingFailureDisposition::PreCustody(
                FilesystemPreCustodyDisposition::ValueRefusal,
            ),
            detail,
            optional_setting_event: Some(SettingThresholdEvent {
                setting,
                actual_value,
                declared_limit,
            }),
        }
    }

    pub(super) const fn pre_effect(detail: OsFilesystemFailureDetail) -> Self {
        Self {
            disposition: BlockingFailureDisposition::PreCustody(
                FilesystemPreCustodyDisposition::PreEffectFailure,
            ),
            detail,
            optional_setting_event: None,
        }
    }

    pub(super) const fn ambiguous_in_flight(detail: OsFilesystemFailureDetail) -> Self {
        Self {
            disposition: BlockingFailureDisposition::PostCustody(
                FilesystemPostCustodyDisposition::AmbiguousInFlight,
            ),
            detail,
            optional_setting_event: None,
        }
    }

    pub(super) const fn settled_post_effect(detail: OsFilesystemFailureDetail) -> Self {
        Self {
            disposition: BlockingFailureDisposition::PostCustody(
                FilesystemPostCustodyDisposition::SettledPostEffect,
            ),
            detail,
            optional_setting_event: None,
        }
    }
}

/// Structured success returned from a blocking filesystem operation.
pub(super) enum BlockingSuccess {
    DirectoryEnsured {
        created_directory: bool,
        staging_directory_ensured: bool,
    },
    ReadAbsent,
    ReadDirectory {
        observed_permission: PrincipalPermissionFormDescriptor,
    },
    ReadRegularFile {
        observed_permission: PrincipalPermissionFormDescriptor,
        byte_length: u64,
        content: FilesystemReadContent,
        optional_verified_merkle_root: Option<MerkleRootProduct>,
    },
    AtomicWriteCommitted {
        staging_key: StagingTempKeyDescriptor,
        committed_byte_length: u64,
        settlement_kind: FilesystemAtomicWriteSettlement,
        provisional_backup_state: ProvisionalBackupOutcome,
        settled_output_custody: OutputSlotCustodyMode,
        optional_verified_merkle_root: Option<MerkleRootProduct>,
    },
    ProvisionalWriteFinalized {
        provisional_staging_key: StagingTempKeyDescriptor,
        retired_backup_file: bool,
    },
    ProvisionalWriteCompensated {
        provisional_staging_key: StagingTempKeyDescriptor,
        rollback_mode: CompensableRollbackMode,
        restored_or_removed: bool,
    },
    ScopedEntryRemoved {
        existed_prior_to_removal: bool,
    },
}

pub(super) type BlockingOpReturn = Result<BlockingSuccess, BlockingFailure>;

/// Operation payload moved into `tokio::task::spawn_blocking` (carrying zero unconsumed single-use or custody-secret wrappers).
pub(super) enum BlockingOperationPlan {
    EnsureDirectory {
        includes_staging_dir: bool,
    },
    ReadEntry {
        missing_entry_policy: FilesystemMissingEntryPolicy,
        optional_expected_secret_form: Option<SecretFormDescriptor>,
        expected_merkle_root_form: Option<MerkleRootForm>,
        expected_merkle_root: Option<MerkleRootProduct>,
        plan_max_io_bytes: u64,
        settings_max_io_bytes: u64,
    },
    FreshAtomicWrite {
        staging_key: StagingTempKeyDescriptor,
        write_form: AtomicWriteFormDescriptor,
        payload_bytes: Zeroizing<Vec<u8>>,
        optional_merkle_root: Option<MerkleRootProduct>,
    },
    ResumeAtomicWrite {
        prior_staging_key: StagingTempKeyDescriptor,
        write_form: AtomicWriteFormDescriptor,
        replacement_policy: AtomicTargetReplacementPolicy,
        settled_output_custody: OutputSlotCustodyMode,
        optional_expected_byte_length: Option<u64>,
        optional_merkle_root: Option<MerkleRootProduct>,
        plan_max_io_bytes: u64,
        settings_max_io_bytes: u64,
    },
    FinalizeProvisional {
        provisional_staging_key: StagingTempKeyDescriptor,
    },
    CompensateProvisional {
        provisional_staging_key: StagingTempKeyDescriptor,
        rollback_mode: CompensableRollbackMode,
        is_resume: bool,
    },
    RemoveEntry,
}

/// Validated pre-effect intake package ready for off-executor execution while preserving move-only wrappers on the async frame.
pub(super) struct ValidatedIntake {
    pub(super) stage_context: FilesystemStageErrorContext,
    pub(super) expected_output_form: FilesystemOutputFormDescriptor,
    pub(super) target_path: FilesystemTargetPath,
    pub(super) principal_permission: PrincipalPermissionFormDescriptor,
    pub(super) is_fresh: bool,
    pub(super) effective_deadline_millis: u64,
    pub(super) optional_single_use_token: Option<FilesystemSingleUseToken>,
    pub(super) optional_custody_secret: Option<SecretWrapper>,
    pub(super) single_use_input_form: Option<SingleUseFormDescriptor>,
    pub(super) blocking_plan: BlockingOperationPlan,
}

pub(super) type IntakeValidationReturn = Result<ValidatedIntake, Box<FilesystemError>>;
