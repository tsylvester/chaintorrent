//! Pure deterministic backup-status derivation, lifecycle transitions, fresh-profile onboarding gate, and four-tier progressive gate evaluation for [`super`].

use custody_port::declaration::CustodyRecoveryMode;
use subtle::ConstantTimeEq;

use crate::error::BackupPolicyRefusal;

use super::identifiers::{
    BackupProfileMode, BackupStalenessReason, FreshProfileOnboardingChoice, ProgressiveGateAction,
    ProgressiveGateTier,
};
use super::interface::{
    BackupLifecycleEvent, BackupStatus, DeriveBackupStatusParams, EvaluateProgressiveGateParams,
    FreshProfileOnboardingDecision, FreshProfileOnboardingGateParams, FreshProfileOnboardingReturn,
    ProgressiveGateDecision, ProgressiveGateReturn, RECOVERY_CONFIRMATION_SHOWN_AT_INSTALL,
};

/// Derives the deterministic four-state [`BackupStatus`] from profile mode, persisted `ST-04` receipt, and active local `Root` metadata (`IW-05`, `SI-20`, `ST-04`, `PC-01`, `LC-01`).
#[must_use]
pub fn derive_backup_status(params: DeriveBackupStatusParams<'_>) -> BackupStatus {
    if params.profile_mode == BackupProfileMode::CacheOnly {
        return BackupStatus::NotApplicableCacheOnly;
    }

    let (
        Some(receipt),
        Some(active_form),
        Some(active_principal_bytes),
        Some(active_pq_anchor_commitment),
    ) = (
        params.persisted_receipt,
        params.active_principal_form,
        params.active_principal_bytes,
        params.active_pq_anchor_commitment,
    )
    else {
        return BackupStatus::Unbacked;
    };

    if receipt
        .verify_principal_binding(active_form, active_principal_bytes)
        .is_err()
    {
        return BackupStatus::Unbacked;
    }

    let pq_matches = bool::from(
        receipt
            .pq_anchor_commitment()
            .as_slice()
            .ct_eq(active_pq_anchor_commitment.as_slice()),
    );
    if !pq_matches {
        return BackupStatus::StaleNeedsRebackup(BackupStalenessReason::PqAnchorRotated);
    }

    if params.has_active_publisher_derivation_seed && !receipt.includes_publisher_derivation_seed()
    {
        return BackupStatus::StaleNeedsRebackup(BackupStalenessReason::PublisherSeedAdded);
    }

    BackupStatus::Verified
}

/// Applies one deterministic [`BackupLifecycleEvent`] transition to `current` [`BackupStatus`] (`SI-14`, `SI-15`, `SI-18`, `SI-20`, `IW-05`, `IW-06`, `LC-01`, `PC-01`).
#[must_use]
pub const fn transition_backup_status(
    current: BackupStatus,
    event: BackupLifecycleEvent,
) -> BackupStatus {
    match event {
        BackupLifecycleEvent::InstallOrReinstallPreserve => current,
        BackupLifecycleEvent::SwitchToCacheOnly => BackupStatus::NotApplicableCacheOnly,
        BackupLifecycleEvent::SwitchToFullNetworked => match current {
            BackupStatus::NotApplicableCacheOnly => BackupStatus::Unbacked,
            BackupStatus::Unbacked
            | BackupStatus::StaleNeedsRebackup(_)
            | BackupStatus::Verified => current,
        },
        BackupLifecycleEvent::PqAnchorRotated => match current {
            BackupStatus::NotApplicableCacheOnly => BackupStatus::NotApplicableCacheOnly,
            BackupStatus::Unbacked => BackupStatus::Unbacked,
            BackupStatus::StaleNeedsRebackup(_) | BackupStatus::Verified => {
                BackupStatus::StaleNeedsRebackup(BackupStalenessReason::PqAnchorRotated)
            }
        },
        BackupLifecycleEvent::PublisherSeedAdded => match current {
            BackupStatus::NotApplicableCacheOnly => BackupStatus::NotApplicableCacheOnly,
            BackupStatus::Unbacked => BackupStatus::Unbacked,
            BackupStatus::StaleNeedsRebackup(reason) => BackupStatus::StaleNeedsRebackup(reason),
            BackupStatus::Verified => {
                BackupStatus::StaleNeedsRebackup(BackupStalenessReason::PublisherSeedAdded)
            }
        },
        BackupLifecycleEvent::RestoreCompleted { recovery_mode } => match current {
            BackupStatus::NotApplicableCacheOnly => BackupStatus::NotApplicableCacheOnly,
            BackupStatus::Unbacked
            | BackupStatus::StaleNeedsRebackup(_)
            | BackupStatus::Verified => match recovery_mode {
                CustodyRecoveryMode::PreserveBindings => BackupStatus::Verified,
                CustodyRecoveryMode::ExplicitRotation => {
                    BackupStatus::StaleNeedsRebackup(BackupStalenessReason::PqAnchorRotated)
                }
            },
        },
        BackupLifecycleEvent::ExplicitIdentityRemoved => match current {
            BackupStatus::NotApplicableCacheOnly => BackupStatus::NotApplicableCacheOnly,
            BackupStatus::Unbacked
            | BackupStatus::StaleNeedsRebackup(_)
            | BackupStatus::Verified => BackupStatus::Unbacked,
        },
    }
}

/// Evaluates the explicit two-branch fresh-profile onboarding gate without silent auto-creation (`SI-11`, `SI-19`, `SI-20`, `IW-05`).
///
/// # Errors
/// Returns [`BackupPolicyRefusal::ReceiptStaleOrMissing`] when `FullNetworked` onboarding has no explicit user-selected choice.
pub const fn admit_fresh_profile_onboarding_gate(
    params: FreshProfileOnboardingGateParams,
) -> FreshProfileOnboardingReturn {
    match params.profile_mode {
        BackupProfileMode::CacheOnly => Ok(FreshProfileOnboardingDecision::CacheOnlySilent),
        BackupProfileMode::FullNetworked => match params.explicit_choice {
            None => Err(BackupPolicyRefusal::ReceiptStaleOrMissing),
            Some(FreshProfileOnboardingChoice::CreateNewLocalIdentity) => Ok(
                FreshProfileOnboardingDecision::ProceedCreateNewLocalIdentity {
                    show_backup_prompt_at_install: RECOVERY_CONFIRMATION_SHOWN_AT_INSTALL,
                },
            ),
            Some(FreshProfileOnboardingChoice::RestoreExistingIdentity) => {
                Ok(FreshProfileOnboardingDecision::ProceedRestoreExistingIdentity)
            }
        },
    }
}

/// Evaluates the four-tier progressive backup gate across `Tier0CacheOnlySilence`, `Tier1NonBlockingReminder`, `Tier2BlockingVerified`, and `Tier3ExplicitRemovalConfirm` (`IW-05`, `SI-11`, `SI-18`, `SI-19`, `SI-20`, `XA-02`, `PC-01`, `PC-03`, `RO-02`, `LC-01`, `LC-05`).
///
/// # Errors
/// Returns [`BackupPolicyRefusal::Tier2GateBlocked`] when a Tier 2 action lacks `Verified` status (or publisher-seed coverage on `ExplicitPublish`), and [`BackupPolicyRefusal::Tier3RemovalConfirmationRequired`] when `ExplicitIdentityRemoval` runs under `CacheOnly` or lacks `XA-02` presence, explicit confirmation, or the one-click backup escape hatch.
pub const fn evaluate_progressive_gate(
    params: EvaluateProgressiveGateParams,
) -> ProgressiveGateReturn {
    if matches!(params.action, ProgressiveGateAction::CacheOnlyOperation) {
        return Ok(ProgressiveGateDecision::AllowSilentCacheOnly);
    }

    if params.backup_status.is_cache_only() {
        return match params.action.tier() {
            ProgressiveGateTier::Tier0CacheOnlySilence
            | ProgressiveGateTier::Tier1NonBlockingReminder => {
                Ok(ProgressiveGateDecision::AllowSilentCacheOnly)
            }
            ProgressiveGateTier::Tier2BlockingVerified => {
                Err(BackupPolicyRefusal::Tier2GateBlocked {
                    gate_name: params.action.name(),
                })
            }
            ProgressiveGateTier::Tier3ExplicitRemovalConfirm => {
                Err(BackupPolicyRefusal::Tier3RemovalConfirmationRequired)
            }
        };
    }

    match params.action.tier() {
        ProgressiveGateTier::Tier0CacheOnlySilence => {
            Ok(ProgressiveGateDecision::AllowSilentCacheOnly)
        }
        ProgressiveGateTier::Tier1NonBlockingReminder => {
            Ok(ProgressiveGateDecision::AllowNonBlocking {
                show_non_blocking_reminder: !params.backup_status.is_verified(),
            })
        }
        ProgressiveGateTier::Tier2BlockingVerified => {
            let publisher_seed_missing =
                params.action.requires_publisher_derivation_seed_in_backup()
                    && !params.receipt_includes_publisher_derivation_seed;
            if !params.backup_status.is_verified() || publisher_seed_missing {
                return Err(BackupPolicyRefusal::Tier2GateBlocked {
                    gate_name: params.action.name(),
                });
            }
            Ok(ProgressiveGateDecision::AllowVerified)
        }
        ProgressiveGateTier::Tier3ExplicitRemovalConfirm => {
            if !params.xa02_presence_confirmed
                || !params.removal_explicitly_confirmed
                || !params.backup_escape_hatch_offered
            {
                return Err(BackupPolicyRefusal::Tier3RemovalConfirmationRequired);
            }
            Ok(ProgressiveGateDecision::AllowExplicitRemovalConfirmed {
                backup_status: params.backup_status,
                entitlement_count: params.entitlement_count,
                backup_escape_hatch_offered: true,
            })
        }
    }
}
