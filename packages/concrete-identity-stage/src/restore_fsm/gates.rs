//! Synchronous pure FSM transition, entry-gate, local continuity, `S4B` pre-binding, and `LC-13` active-signer audit entrypoints for [`super`].

use chain_port::ledger_views::BFreezeContinuityPosture;
use custody_port::declaration::DeviceRole;
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, PrincipalIdFormDescriptor};
use protocol_products::key_commitment::HandshakeKeyCommitment;
use subtle::ConstantTimeEq;

use crate::backup_policy::{BackupProfileMode, FreshProfileOnboardingChoice};
use crate::error::{IdentityLifecycleError, RestoreFsmRefusal, RestoreFsmState};
use crate::recovery_bundle::RecoveryBundleBindingStatus;

use super::identifiers::{
    PreBindingGateDecision, RestoreEntryDecision, RestoreProfilePresence,
    RestoreSignerAuditDisposition,
};
use super::interface::{
    ActiveSignerAuditParams, ActiveSignerAuditReport, ActiveSignerAuditReturn,
    LocalContinuityCheckParams, LocalContinuityCheckReturn, LocalContinuitySummary,
    PreBindingGateParams, PreBindingGateReturn, RestoreEntryGateParams, RestoreEntryGateReturn,
    RestoreFsmTransitionReturn,
};

/// Advances the monotonic `S0`–`S9` restore FSM strictly along declared forward edges, refusing self-loops, backward steps, and skipped gates fail-closed (`IW-05`).
pub fn advance_restore_fsm_state(
    current: RestoreFsmState,
    target: RestoreFsmState,
) -> RestoreFsmTransitionReturn {
    let admitted = matches!(
        (current, target),
        (
            RestoreFsmState::ProfileEntry,
            RestoreFsmState::CacheAndHealthGate
        ) | (
            RestoreFsmState::CacheAndHealthGate,
            RestoreFsmState::CrashResumeAndRoleGate
        ) | (
            RestoreFsmState::CrashResumeAndRoleGate,
            RestoreFsmState::FreshProfileBranch | RestoreFsmState::ActiveSignerAudit
        ) | (
            RestoreFsmState::FreshProfileBranch,
            RestoreFsmState::LocalContinuityAndPreBinding
        ) | (
            RestoreFsmState::LocalContinuityAndPreBinding,
            RestoreFsmState::QuorumPreflight
        ) | (
            RestoreFsmState::QuorumPreflight,
            RestoreFsmState::BindingOrRotation
        ) | (
            RestoreFsmState::BindingOrRotation,
            RestoreFsmState::RootSeedRecovery
        ) | (
            RestoreFsmState::RootSeedRecovery,
            RestoreFsmState::OverflowBackfill
        ) | (
            RestoreFsmState::OverflowBackfill,
            RestoreFsmState::ActiveSignerAudit
        )
    );
    if admitted {
        Ok(target)
    } else {
        Err(RestoreFsmRefusal::InvalidStateTransition {
            from_state: current,
            to_state: target,
        })
    }
}

/// Evaluates `S0`–`S1` entry preconditions: `SI-20` cache-only isolation, Layer-1 `DeviceRole::Reader` confinement, `SI-14` healthy-profile preservation, `SI-15` crash-resume routing, and explicit two-branch fresh-profile selection (`IW-05`, `SI-14`, `SI-15`, `SI-20`, `XA-03`).
pub fn evaluate_restore_entry_gate(params: RestoreEntryGateParams) -> RestoreEntryGateReturn {
    match params.profile_mode {
        BackupProfileMode::CacheOnly => {
            return Err(IdentityLifecycleError::RestoreFsm(
                RestoreFsmRefusal::CacheOnlyModeForbidden,
            ));
        }
        BackupProfileMode::FullNetworked => {}
    }

    match params.device_role {
        DeviceRole::Reader => {
            return Err(IdentityLifecycleError::RestoreFsm(
                RestoreFsmRefusal::ReaderRoleForbidden,
            ));
        }
        DeviceRole::Root => {}
    }

    match params.profile_presence {
        RestoreProfilePresence::HealthyPopulatedRoot => Err(IdentityLifecycleError::RestoreFsm(
            RestoreFsmRefusal::HealthyProfilePreserved,
        )),
        RestoreProfilePresence::InterruptedRestoreLease => {
            Ok(RestoreEntryDecision::ResumeInFlightCustody)
        }
        RestoreProfilePresence::FreshUnpopulated => match params.explicit_choice {
            Some(FreshProfileOnboardingChoice::RestoreExistingIdentity) => {
                Ok(RestoreEntryDecision::ProceedFreshRestore)
            }
            Some(FreshProfileOnboardingChoice::CreateNewLocalIdentity) | None => Err(
                IdentityLifecycleError::RestoreFsm(RestoreFsmRefusal::FreshProfileBranchUnselected),
            ),
        },
    }
}

/// Verifies local `CT-KEY-COMMIT-V1` commitment parity, `CAIP-2` chain binding, and `B_freeze` `Base -> Chain_PQ` migration continuity in constant time (`IW-05`, `LC-01`, `X33`).
pub fn verify_local_bundle_continuity(
    params: LocalContinuityCheckParams<'_>,
) -> LocalContinuityCheckReturn {
    let pq_matches = bool::from(
        params
            .derived_pq_anchor_commitment
            .as_slice()
            .ct_eq(params.bundle_header.pq_anchor_commitment().as_slice()),
    );
    let handshake_matches = bool::from(
        params
            .derived_handshake_commitment
            .as_slice()
            .ct_eq(params.bundle_header.handshake_commitment().as_slice()),
    );
    if !pq_matches || !handshake_matches {
        return Err(IdentityLifecycleError::RestoreFsm(
            RestoreFsmRefusal::LocalContinuityFailed,
        ));
    }

    let b_freeze_migrated = match params.b_freeze_continuity {
        BFreezeContinuityPosture::PreCutoverBaseLive => {
            let chain_matches = params.bundle_header.caip2_chain_id()
                == params.target_caip2_chain_id.as_caip2_text();
            let form_matches =
                params.bundle_header.principal_id_form() == params.derived_principal_form;
            let principal_matches = params.derived_principal_bytes.len()
                == params.bundle_header.principal_id().len()
                && bool::from(
                    params
                        .derived_principal_bytes
                        .ct_eq(params.bundle_header.principal_id()),
                );
            if !chain_matches || !form_matches || !principal_matches {
                return Err(IdentityLifecycleError::RestoreFsm(
                    RestoreFsmRefusal::LocalContinuityFailed,
                ));
            }
            false
        }
        BFreezeContinuityPosture::ImportedHardBFreezeSnapshot => {
            let valid_migration_target = params.target_chain_forms
                == SuiteChainFormsIdentifier::ChainPq
                && params.derived_principal_form == PrincipalIdFormDescriptor::ProtocolBytes64
                && params.derived_principal_bytes.len() == BYTES64_IDENTIFIER_BYTES;
            if !valid_migration_target {
                return Err(IdentityLifecycleError::RestoreFsm(
                    RestoreFsmRefusal::LocalContinuityFailed,
                ));
            }
            true
        }
    };

    Ok(LocalContinuitySummary {
        b_freeze_migrated,
        target_chain_forms: params.target_chain_forms,
        principal_id_form: params.derived_principal_form,
        pq_anchor_commitment: *params.derived_pq_anchor_commitment,
    })
}

/// Evaluates `S4B` pre-binding restore admission: Stage-1 `Base` always fails closed pending `D-CHAIN-PORT-UNBOUND-ACCOUNT-VIEW`; native `Chain_PQ` requires `UnboundAtExport`, matching `CtJmtStateProofPacket { is_inclusion: false, proved_leaf_value_64b: None }`, high-friction confirmation, and `XA-02` local presence (`IW-05`, `XA-02`, `XA-06`).
pub fn evaluate_pre_binding_gate(params: PreBindingGateParams<'_>) -> PreBindingGateReturn {
    match params.target_chain_forms {
        SuiteChainFormsIdentifier::Evm => Err(IdentityLifecycleError::RestoreFsm(
            RestoreFsmRefusal::PreBindingGateRefused {
                chain_forms: SuiteChainFormsIdentifier::Evm,
            },
        )),
        SuiteChainFormsIdentifier::ChainPq => {
            if params.binding_status_at_backup == RecoveryBundleBindingStatus::BoundAtExport {
                return Err(IdentityLifecycleError::RestoreFsm(
                    RestoreFsmRefusal::PreBindingGateRefused {
                        chain_forms: SuiteChainFormsIdentifier::ChainPq,
                    },
                ));
            }
            let Some(proof) = params.non_inclusion_proof else {
                return Err(IdentityLifecycleError::RestoreFsm(
                    RestoreFsmRefusal::PreBindingGateRefused {
                        chain_forms: SuiteChainFormsIdentifier::ChainPq,
                    },
                ));
            };
            if proof.is_inclusion()
                || proof.proved_leaf_value_64b().is_some()
                || proof.settlement_reference() != params.quorum_reference
            {
                return Err(IdentityLifecycleError::RestoreFsm(
                    RestoreFsmRefusal::PreBindingGateRefused {
                        chain_forms: SuiteChainFormsIdentifier::ChainPq,
                    },
                ));
            }
            if !params.high_friction_confirmed || !params.xa02_presence_confirmed {
                return Err(IdentityLifecycleError::RestoreFsm(
                    RestoreFsmRefusal::PreBindingGateRefused {
                        chain_forms: SuiteChainFormsIdentifier::ChainPq,
                    },
                ));
            }
            Ok(PreBindingGateDecision::AdmitUnboundChainPqRestore)
        }
    }
}

/// Audits active on-chain device signers during `S9`, protecting the last active `ControlBranch` signer against self-lockout revocation and always requiring honest `PCN-KEY-CUSTODY` compromise disclosure (`LC-13`, `IW-05`).
pub fn audit_active_device_signers(params: ActiveSignerAuditParams<'_>) -> ActiveSignerAuditReturn {
    let primary_key = params.account_state.primary_handshake_key();
    let mut active_signer_count: usize = 0_usize;
    let mut active_control_branch_count: usize = 0_usize;
    let mut remaining_control_branch_count: usize = 0_usize;
    let mut revocable_signer_commitments: Vec<HandshakeKeyCommitment> = Vec::new();

    for signer in params.account_state.device_signers() {
        if !signer.is_currently_active() {
            continue;
        }
        active_signer_count = active_signer_count.saturating_add(1_usize);
        let commitment = signer.handshake_key_commitment();
        let is_requested_revocation = params
            .requested_revocation_commitments
            .iter()
            .any(|req| req == commitment);

        if signer.has_control_branch_permission() {
            active_control_branch_count = active_control_branch_count.saturating_add(1_usize);
            if !is_requested_revocation {
                remaining_control_branch_count =
                    remaining_control_branch_count.saturating_add(1_usize);
            }
        }

        let is_non_primary = commitment != primary_key;
        if (is_requested_revocation || is_non_primary)
            && !revocable_signer_commitments
                .iter()
                .any(|existing| existing == commitment)
        {
            revocable_signer_commitments.push(commitment.clone());
        }
    }

    if active_control_branch_count == 0_usize || remaining_control_branch_count == 0_usize {
        return Err(IdentityLifecycleError::RestoreFsm(
            RestoreFsmRefusal::LastControlBranchProtected,
        ));
    }

    let disposition = if revocable_signer_commitments.is_empty() {
        RestoreSignerAuditDisposition::CleanActiveControl
    } else {
        RestoreSignerAuditDisposition::RevocableSignersFlagged
    };

    Ok(ActiveSignerAuditReport {
        disposition,
        active_signer_count,
        active_control_branch_count,
        remaining_control_branch_count_after_revocations: remaining_control_branch_count,
        revocable_signer_commitments,
        compromise_disclosure_required: true,
    })
}
