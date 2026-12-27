//! `test-support` builders for gate, continuity, pre-binding, signer-audit, and crash-resume types in [`super`].

use chain_port::ledger_views::{
    BFreezeContinuityPosture, ChainAccountStateView, CtJmtStateProofPacket, SettlementReference,
};
use custody_port::declaration::{CustodyRecoveryMode, DeviceRole};
use custody_port::reconcile::{
    CustodyReconcileDeps, CustodyReconcileParams, CustodyReconcilePayload,
    build_custody_reconcile_params, build_custody_reconcile_payload,
    build_custody_settled_replay_outcome,
};
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, PrincipalIdFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::Caip2ChainId;
use protocol_products::key_commitment::HandshakeKeyCommitment;

use crate::backup_policy::{BackupProfileMode, BackupStatus, FreshProfileOnboardingChoice};
use crate::error::RestoreFsmState;
use crate::recovery_bundle::{RecoveryBundleAadHeader, RecoveryBundleBindingStatus};

use super::identifiers::{
    RestoreCrashResumeOutcome, RestoreProfilePresence, RestoreSignerAuditDisposition,
};
use super::interface::{
    ActiveSignerAuditParams, ActiveSignerAuditReport, LocalContinuityCheckParams,
    LocalContinuitySummary, PreBindingGateParams, RestoreCrashResumeDeps, RestoreCrashResumeOutput,
    RestoreCrashResumeParams, RestoreCrashResumePayload, RestoreEntryGateParams,
};

pub use super::mock_fsm::{
    RestoreFsmDepsOverrides, RestoreFsmOutputOverrides, RestoreFsmParamsOverrides,
    RestoreFsmPayloadOverrides, build_restore_fsm_deps, build_restore_fsm_output,
    build_restore_fsm_params, build_restore_fsm_payload,
};

const DEFAULT_EVM_PRINCIPAL_BYTES: [u8; EVM_PRINCIPAL_ID_BYTES] = [0x11_u8; EVM_PRINCIPAL_ID_BYTES];
const DEFAULT_HANDSHAKE_COMMIT: [u8; BYTES64_IDENTIFIER_BYTES] =
    [0x22_u8; BYTES64_IDENTIFIER_BYTES];
const DEFAULT_PQ_ANCHOR_COMMIT: [u8; BYTES64_IDENTIFIER_BYTES] =
    [0x33_u8; BYTES64_IDENTIFIER_BYTES];

/// Optional field overrides for [`build_restore_entry_gate_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RestoreEntryGateParamsOverrides {
    /// Optional replacement profile mode.
    pub profile_mode: Option<BackupProfileMode>,
    /// Optional replacement device role.
    pub device_role: Option<DeviceRole>,
    /// Optional replacement profile presence.
    pub profile_presence: Option<RestoreProfilePresence>,
    /// Optional replacement explicit onboarding choice.
    pub explicit_choice: Option<Option<FreshProfileOnboardingChoice>>,
}

/// Builds a valid [`RestoreEntryGateParams`] fixture.
#[must_use]
pub fn build_restore_entry_gate_params(
    overrides: RestoreEntryGateParamsOverrides,
) -> RestoreEntryGateParams {
    RestoreEntryGateParams {
        profile_mode: overrides
            .profile_mode
            .unwrap_or(BackupProfileMode::FullNetworked),
        device_role: overrides.device_role.unwrap_or(DeviceRole::Root),
        profile_presence: overrides
            .profile_presence
            .unwrap_or(RestoreProfilePresence::FreshUnpopulated),
        explicit_choice: overrides
            .explicit_choice
            .unwrap_or(Some(FreshProfileOnboardingChoice::RestoreExistingIdentity)),
    }
}

/// Optional field overrides for [`build_local_continuity_check_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LocalContinuityCheckParamsOverrides<'a> {
    /// Optional replacement target chain forms.
    pub target_chain_forms: Option<SuiteChainFormsIdentifier>,
    /// Optional replacement `B_freeze` continuity posture.
    pub b_freeze_continuity: Option<BFreezeContinuityPosture>,
    /// Optional replacement derived principal form.
    pub derived_principal_form: Option<PrincipalIdFormDescriptor>,
    /// Optional replacement derived principal bytes.
    pub derived_principal_bytes: Option<&'a [u8]>,
    /// Optional replacement derived handshake commitment.
    pub derived_handshake_commitment: Option<&'a [u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement derived PQ anchor commitment.
    pub derived_pq_anchor_commitment: Option<&'a [u8; BYTES64_IDENTIFIER_BYTES]>,
}

/// Builds a valid [`LocalContinuityCheckParams`] fixture from handed header and `CAIP-2` chain ID references.
#[must_use]
pub fn build_local_continuity_check_params<'a>(
    bundle_header: &'a RecoveryBundleAadHeader,
    target_caip2_chain_id: &'a Caip2ChainId,
    overrides: LocalContinuityCheckParamsOverrides<'a>,
) -> LocalContinuityCheckParams<'a> {
    LocalContinuityCheckParams {
        bundle_header,
        target_chain_forms: overrides
            .target_chain_forms
            .unwrap_or(SuiteChainFormsIdentifier::Evm),
        target_caip2_chain_id,
        b_freeze_continuity: overrides
            .b_freeze_continuity
            .unwrap_or(BFreezeContinuityPosture::PreCutoverBaseLive),
        derived_principal_form: overrides
            .derived_principal_form
            .unwrap_or_else(|| bundle_header.principal_id_form()),
        derived_principal_bytes: overrides
            .derived_principal_bytes
            .unwrap_or_else(|| bundle_header.principal_id()),
        derived_handshake_commitment: overrides
            .derived_handshake_commitment
            .unwrap_or_else(|| bundle_header.handshake_commitment()),
        derived_pq_anchor_commitment: overrides
            .derived_pq_anchor_commitment
            .unwrap_or_else(|| bundle_header.pq_anchor_commitment()),
    }
}

/// Optional field overrides for [`build_local_continuity_summary`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LocalContinuitySummaryOverrides {
    /// Optional replacement `B_freeze` migration flag.
    pub b_freeze_migrated: Option<bool>,
    /// Optional replacement target chain forms.
    pub target_chain_forms: Option<SuiteChainFormsIdentifier>,
    /// Optional replacement principal ID form.
    pub principal_id_form: Option<PrincipalIdFormDescriptor>,
    /// Optional replacement `64`-byte PQ anchor commitment.
    pub pq_anchor_commitment: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
}

/// Builds a valid [`LocalContinuitySummary`] fixture.
#[must_use]
pub fn build_local_continuity_summary(
    overrides: LocalContinuitySummaryOverrides,
) -> LocalContinuitySummary {
    let _ = DEFAULT_EVM_PRINCIPAL_BYTES;
    let _ = DEFAULT_HANDSHAKE_COMMIT;
    LocalContinuitySummary {
        b_freeze_migrated: overrides.b_freeze_migrated.unwrap_or(false),
        target_chain_forms: overrides
            .target_chain_forms
            .unwrap_or(SuiteChainFormsIdentifier::Evm),
        principal_id_form: overrides
            .principal_id_form
            .unwrap_or(PrincipalIdFormDescriptor::EvmBytes20),
        pq_anchor_commitment: overrides
            .pq_anchor_commitment
            .unwrap_or(DEFAULT_PQ_ANCHOR_COMMIT),
    }
}

/// Optional field overrides for [`build_pre_binding_gate_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PreBindingGateParamsOverrides<'a> {
    /// Optional replacement target chain forms.
    pub target_chain_forms: Option<SuiteChainFormsIdentifier>,
    /// Optional replacement backup binding status.
    pub binding_status_at_backup: Option<RecoveryBundleBindingStatus>,
    /// Optional replacement non-inclusion proof reference.
    pub non_inclusion_proof: Option<Option<&'a CtJmtStateProofPacket>>,
    /// Optional replacement high-friction confirmation flag.
    pub high_friction_confirmed: Option<bool>,
    /// Optional replacement `XA-02` presence confirmation flag.
    pub xa02_presence_confirmed: Option<bool>,
}

/// Builds a valid [`PreBindingGateParams`] fixture from a handed quorum [`SettlementReference`].
#[must_use]
pub fn build_pre_binding_gate_params<'a>(
    quorum_reference: &'a SettlementReference,
    overrides: PreBindingGateParamsOverrides<'a>,
) -> PreBindingGateParams<'a> {
    PreBindingGateParams {
        target_chain_forms: overrides
            .target_chain_forms
            .unwrap_or(SuiteChainFormsIdentifier::ChainPq),
        binding_status_at_backup: overrides
            .binding_status_at_backup
            .unwrap_or(RecoveryBundleBindingStatus::UnboundAtExport),
        quorum_reference,
        non_inclusion_proof: overrides.non_inclusion_proof.unwrap_or(None),
        high_friction_confirmed: overrides.high_friction_confirmed.unwrap_or(true),
        xa02_presence_confirmed: overrides.xa02_presence_confirmed.unwrap_or(true),
    }
}

/// Optional field overrides for [`build_active_signer_audit_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ActiveSignerAuditParamsOverrides<'a> {
    /// Optional replacement requested revocation commitments slice.
    pub requested_revocation_commitments: Option<&'a [HandshakeKeyCommitment]>,
}

/// Builds a valid [`ActiveSignerAuditParams`] fixture from a handed [`ChainAccountStateView`].
#[must_use]
pub fn build_active_signer_audit_params<'a>(
    account_state: &'a ChainAccountStateView,
    overrides: ActiveSignerAuditParamsOverrides<'a>,
) -> ActiveSignerAuditParams<'a> {
    ActiveSignerAuditParams {
        account_state,
        requested_revocation_commitments: overrides.requested_revocation_commitments.unwrap_or(&[]),
    }
}

/// Optional field overrides for [`build_active_signer_audit_report`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ActiveSignerAuditReportOverrides {
    /// Optional replacement audit disposition.
    pub disposition: Option<RestoreSignerAuditDisposition>,
    /// Optional replacement active signer count.
    pub active_signer_count: Option<usize>,
    /// Optional replacement active control branch count.
    pub active_control_branch_count: Option<usize>,
    /// Optional replacement remaining control branch count after revocations.
    pub remaining_control_branch_count_after_revocations: Option<usize>,
    /// Optional replacement revocable signer commitments.
    pub revocable_signer_commitments: Option<Vec<HandshakeKeyCommitment>>,
    /// Optional replacement compromise disclosure flag.
    pub compromise_disclosure_required: Option<bool>,
}

/// Builds a valid [`ActiveSignerAuditReport`] fixture.
#[must_use]
pub fn build_active_signer_audit_report(
    overrides: ActiveSignerAuditReportOverrides,
) -> ActiveSignerAuditReport {
    ActiveSignerAuditReport {
        disposition: overrides
            .disposition
            .unwrap_or(RestoreSignerAuditDisposition::CleanActiveControl),
        active_signer_count: overrides.active_signer_count.unwrap_or(1_usize),
        active_control_branch_count: overrides.active_control_branch_count.unwrap_or(1_usize),
        remaining_control_branch_count_after_revocations: overrides
            .remaining_control_branch_count_after_revocations
            .unwrap_or(1_usize),
        revocable_signer_commitments: overrides.revocable_signer_commitments.unwrap_or_default(),
        compromise_disclosure_required: overrides.compromise_disclosure_required.unwrap_or(true),
    }
}

/// Fieldless overrides struct for [`build_restore_crash_resume_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RestoreCrashResumeDepsOverrides;

/// Builds [`RestoreCrashResumeDeps`] from a handed [`CustodyReconcileDeps`] reference.
#[must_use]
pub fn build_restore_crash_resume_deps<'a>(
    custody_reconcile: &'a CustodyReconcileDeps,
    _overrides: RestoreCrashResumeDepsOverrides,
) -> RestoreCrashResumeDeps<'a> {
    RestoreCrashResumeDeps { custody_reconcile }
}

/// Optional field overrides for [`build_restore_crash_resume_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RestoreCrashResumeParamsOverrides {
    /// Optional replacement profile mode.
    pub profile_mode: Option<BackupProfileMode>,
    /// Optional replacement device role.
    pub device_role: Option<DeviceRole>,
    /// Optional replacement `custody-port/reconcile` params.
    pub reconcile_params: Option<CustodyReconcileParams>,
    /// Optional replacement expected recovery mode.
    pub expected_recovery_mode: Option<CustodyRecoveryMode>,
}

/// Builds a valid [`RestoreCrashResumeParams`] fixture.
#[must_use]
pub fn build_restore_crash_resume_params(
    overrides: RestoreCrashResumeParamsOverrides,
) -> RestoreCrashResumeParams {
    RestoreCrashResumeParams {
        profile_mode: overrides
            .profile_mode
            .unwrap_or(BackupProfileMode::FullNetworked),
        device_role: overrides.device_role.unwrap_or(DeviceRole::Root),
        reconcile_params: overrides
            .reconcile_params
            .unwrap_or_else(|| build_custody_reconcile_params(Default::default())),
        expected_recovery_mode: overrides
            .expected_recovery_mode
            .unwrap_or(CustodyRecoveryMode::PreserveBindings),
    }
}

/// Optional field overrides for [`build_restore_crash_resume_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RestoreCrashResumePayloadOverrides {
    /// Optional replacement `custody-port/reconcile` payload.
    pub reconcile_payload: Option<CustodyReconcilePayload>,
}

/// Builds a valid [`RestoreCrashResumePayload`] fixture.
#[must_use]
pub fn build_restore_crash_resume_payload(
    overrides: RestoreCrashResumePayloadOverrides,
) -> RestoreCrashResumePayload {
    RestoreCrashResumePayload {
        reconcile_payload: overrides
            .reconcile_payload
            .unwrap_or_else(|| build_custody_reconcile_payload(Default::default())),
    }
}

/// Optional field overrides for [`build_restore_crash_resume_output`].
#[derive(Default)]
pub struct RestoreCrashResumeOutputOverrides {
    /// Optional replacement crash-resume outcome.
    pub outcome: Option<RestoreCrashResumeOutcome>,
    /// Optional replacement resulting backup status.
    pub resulting_backup_status: Option<BackupStatus>,
    /// Optional replacement final FSM state.
    pub final_state: Option<RestoreFsmState>,
}

/// Builds a valid [`RestoreCrashResumeOutput`] fixture.
#[must_use]
pub fn build_restore_crash_resume_output(
    overrides: RestoreCrashResumeOutputOverrides,
) -> RestoreCrashResumeOutput {
    RestoreCrashResumeOutput {
        outcome: overrides.outcome.unwrap_or_else(|| {
            RestoreCrashResumeOutcome::AlreadySettledReplay(Box::new(
                build_custody_settled_replay_outcome(Default::default()),
            ))
        }),
        resulting_backup_status: overrides
            .resulting_backup_status
            .unwrap_or(BackupStatus::Verified),
        final_state: overrides
            .final_state
            .unwrap_or(RestoreFsmState::ActiveSignerAudit),
    }
}
