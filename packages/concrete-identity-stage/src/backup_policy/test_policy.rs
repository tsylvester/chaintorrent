//! Unit tests covering `derive_backup_status`, `transition_backup_status`, `admit_fresh_profile_onboarding_gate`, and `evaluate_progressive_gate` in [`super`].

use custody_port::declaration::CustodyRecoveryMode;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, PrincipalIdFormDescriptor,
};

use crate::error::BackupPolicyRefusal;

use super::{
    BackupLifecycleEvent, BackupProfileMode, BackupStalenessReason, BackupStatus,
    BackupVerificationReceiptConstructorParamsOverrides, BackupVerificationReceiptOverrides,
    DeriveBackupStatusParamsOverrides, EvaluateProgressiveGateParamsOverrides,
    FreshProfileOnboardingChoice, FreshProfileOnboardingDecision,
    FreshProfileOnboardingGateParamsOverrides, ProgressiveGateAction, ProgressiveGateDecision,
    admit_fresh_profile_onboarding_gate, build_backup_verification_receipt,
    build_derive_backup_status_params, build_evaluate_progressive_gate_params,
    build_fresh_profile_onboarding_gate_params, derive_backup_status, evaluate_progressive_gate,
    transition_backup_status,
};

/// Covers: IW-05, SI-20, ST-04, PC-01, LC-01, BRANCH-DERIVE-STATUS-CACHE-ONLY, BRANCH-DERIVE-STATUS-UNBACKED-MISSING-OR-PRINCIPAL-MISMATCH, BRANCH-DERIVE-STATUS-STALE-PQ-ANCHOR-ROTATED, BRANCH-DERIVE-STATUS-STALE-PUBLISHER-SEED-ADDED, BRANCH-DERIVE-STATUS-VERIFIED
/// Contract: derive_backup_status isolates CacheOnly as NotApplicableCacheOnly, treats missing receipts or principal-mismatched receipts as Unbacked, marks PQ-anchor drift as StaleNeedsRebackup(PqAnchorRotated), marks missing publisher-seed coverage as StaleNeedsRebackup(PublisherSeedAdded), and confirms Verified when all invariants match.
/// Arrange: a validated receipt and DeriveBackupStatusParams variants covering CacheOnly, missing receipt, mismatched principal, rotated PQ anchor, added publisher seed, and full match.
/// Act: invoke derive_backup_status on each parameter set.
/// Assert: each scenario returns the exact expected BackupStatus variant.
#[test]
fn derive_backup_status_covers_all_five_branches() {
    // Arrange
    let receipt = build_backup_verification_receipt(BackupVerificationReceiptOverrides::default());
    let wrong_principal = [0x99_u8; EVM_PRINCIPAL_ID_BYTES];
    let rotated_pq = [0x88_u8; BYTES64_IDENTIFIER_BYTES];

    let p_cache = build_derive_backup_status_params(DeriveBackupStatusParamsOverrides {
        profile_mode: Some(BackupProfileMode::CacheOnly),
        persisted_receipt: Some(Some(&receipt)),
        ..Default::default()
    });
    let p_missing = build_derive_backup_status_params(DeriveBackupStatusParamsOverrides {
        persisted_receipt: Some(None),
        ..Default::default()
    });
    let p_mismatch = build_derive_backup_status_params(DeriveBackupStatusParamsOverrides {
        persisted_receipt: Some(Some(&receipt)),
        active_principal_bytes: Some(Some(&wrong_principal)),
        ..Default::default()
    });
    let p_pq_stale = build_derive_backup_status_params(DeriveBackupStatusParamsOverrides {
        persisted_receipt: Some(Some(&receipt)),
        active_pq_anchor_commitment: Some(Some(rotated_pq)),
        ..Default::default()
    });
    let p_pub_stale = build_derive_backup_status_params(DeriveBackupStatusParamsOverrides {
        persisted_receipt: Some(Some(&receipt)),
        has_active_publisher_derivation_seed: Some(true),
        ..Default::default()
    });
    let receipt_with_pub = build_backup_verification_receipt(BackupVerificationReceiptOverrides {
        params: BackupVerificationReceiptConstructorParamsOverrides {
            includes_publisher_derivation_seed: Some(true),
            ..Default::default()
        },
    });
    let p_verified = build_derive_backup_status_params(DeriveBackupStatusParamsOverrides {
        persisted_receipt: Some(Some(&receipt_with_pub)),
        active_principal_form: Some(Some(PrincipalIdFormDescriptor::EvmBytes20)),
        has_active_publisher_derivation_seed: Some(true),
        ..Default::default()
    });

    // Act
    let s_cache = derive_backup_status(p_cache);
    let s_missing = derive_backup_status(p_missing);
    let s_mismatch = derive_backup_status(p_mismatch);
    let s_pq_stale = derive_backup_status(p_pq_stale);
    let s_pub_stale = derive_backup_status(p_pub_stale);
    let s_verified = derive_backup_status(p_verified);

    // Assert
    assert_eq!(s_cache, BackupStatus::NotApplicableCacheOnly);
    assert_eq!(s_missing, BackupStatus::Unbacked);
    assert_eq!(s_mismatch, BackupStatus::Unbacked);
    assert_eq!(
        s_pq_stale,
        BackupStatus::StaleNeedsRebackup(BackupStalenessReason::PqAnchorRotated)
    );
    assert_eq!(
        s_pub_stale,
        BackupStatus::StaleNeedsRebackup(BackupStalenessReason::PublisherSeedAdded)
    );
    assert_eq!(s_verified, BackupStatus::Verified);
} // derive_backup_status_covers_all_five_branches

/// Covers: SI-14, SI-15, SI-18, SI-20, IW-05, LC-01, PC-01, BRANCH-TRANSITION-PRESERVE-INSTALL-REINSTALL-UNINSTALL, BRANCH-TRANSITION-MODE-SWITCH, BRANCH-TRANSITION-ROTATION-AND-PUBLISHER-SEED, BRANCH-TRANSITION-RESTORE-COMPLETED, BRANCH-TRANSITION-EXPLICIT-IDENTITY-REMOVED
/// Contract: transition_backup_status preserves status across InstallOrReinstallPreserve, applies CacheOnly/FullNetworked mode switches, marks rotation and publisher-seed staleness, maps RestoreCompleted by CustodyRecoveryMode, and clears Verified/Stale back to Unbacked on ExplicitIdentityRemoved.
/// Arrange: representative current BackupStatus values and all BackupLifecycleEvent variants.
/// Act: evaluate transition_backup_status across every lifecycle event.
/// Assert: every resulting BackupStatus matches the exact transition specification.
#[test]
fn transition_backup_status_covers_all_lifecycle_events() {
    // Arrange
    let verified = BackupStatus::Verified;
    let cache = BackupStatus::NotApplicableCacheOnly;
    let unbacked = BackupStatus::Unbacked;
    let stale_pub = BackupStatus::StaleNeedsRebackup(BackupStalenessReason::PublisherSeedAdded);

    // Act
    let preserved =
        transition_backup_status(verified, BackupLifecycleEvent::InstallOrReinstallPreserve);
    let to_cache = transition_backup_status(verified, BackupLifecycleEvent::SwitchToCacheOnly);
    let cache_to_full =
        transition_backup_status(cache, BackupLifecycleEvent::SwitchToFullNetworked);
    let verified_stay_full =
        transition_backup_status(verified, BackupLifecycleEvent::SwitchToFullNetworked);
    let pq_from_verified =
        transition_backup_status(verified, BackupLifecycleEvent::PqAnchorRotated);
    let pq_from_stale_pub =
        transition_backup_status(stale_pub, BackupLifecycleEvent::PqAnchorRotated);
    let pq_from_unbacked =
        transition_backup_status(unbacked, BackupLifecycleEvent::PqAnchorRotated);
    let pub_from_verified =
        transition_backup_status(verified, BackupLifecycleEvent::PublisherSeedAdded);
    let restore_preserve = transition_backup_status(
        unbacked,
        BackupLifecycleEvent::RestoreCompleted {
            recovery_mode: CustodyRecoveryMode::PreserveBindings,
        },
    );
    let restore_rotate = transition_backup_status(
        unbacked,
        BackupLifecycleEvent::RestoreCompleted {
            recovery_mode: CustodyRecoveryMode::ExplicitRotation,
        },
    );
    let restore_cache = transition_backup_status(
        cache,
        BackupLifecycleEvent::RestoreCompleted {
            recovery_mode: CustodyRecoveryMode::PreserveBindings,
        },
    );
    let removed_verified =
        transition_backup_status(verified, BackupLifecycleEvent::ExplicitIdentityRemoved);
    let removed_cache =
        transition_backup_status(cache, BackupLifecycleEvent::ExplicitIdentityRemoved);

    // Assert
    assert_eq!(preserved, BackupStatus::Verified);
    assert_eq!(to_cache, BackupStatus::NotApplicableCacheOnly);
    assert_eq!(cache_to_full, BackupStatus::Unbacked);
    assert_eq!(verified_stay_full, BackupStatus::Verified);
    assert_eq!(
        pq_from_verified,
        BackupStatus::StaleNeedsRebackup(BackupStalenessReason::PqAnchorRotated)
    );
    assert_eq!(
        pq_from_stale_pub,
        BackupStatus::StaleNeedsRebackup(BackupStalenessReason::PqAnchorRotated)
    );
    assert_eq!(pq_from_unbacked, BackupStatus::Unbacked);
    assert_eq!(
        pub_from_verified,
        BackupStatus::StaleNeedsRebackup(BackupStalenessReason::PublisherSeedAdded)
    );
    assert_eq!(restore_preserve, BackupStatus::Verified);
    assert_eq!(
        restore_rotate,
        BackupStatus::StaleNeedsRebackup(BackupStalenessReason::PqAnchorRotated)
    );
    assert_eq!(restore_cache, BackupStatus::NotApplicableCacheOnly);
    assert_eq!(removed_verified, BackupStatus::Unbacked);
    assert_eq!(removed_cache, BackupStatus::NotApplicableCacheOnly);
} // transition_backup_status_covers_all_lifecycle_events

/// Covers: SI-11, SI-19, SI-20, IW-05, BRANCH-ONBOARDING-CACHE-ONLY-SILENT, BRANCH-ONBOARDING-REFUSE-UNSELECTED-BRANCH, BRANCH-ONBOARDING-EXPLICIT-CREATE-OR-RESTORE
/// Contract: admit_fresh_profile_onboarding_gate returns CacheOnlySilent on CacheOnly, refuses unselected FullNetworked onboarding with ReceiptStaleOrMissing, and admits explicit Create (with show_backup_prompt_at_install = false) or Restore choices.
/// Arrange: CacheOnly params, FullNetworked None choice, CreateNewLocalIdentity choice, and RestoreExistingIdentity choice.
/// Act: invoke admit_fresh_profile_onboarding_gate on all four cases.
/// Assert: each case returns the exact expected FreshProfileOnboardingDecision or ReceiptStaleOrMissing refusal.
#[test]
fn fresh_profile_onboarding_gate_covers_all_branches() {
    // Arrange
    let p_cache =
        build_fresh_profile_onboarding_gate_params(FreshProfileOnboardingGateParamsOverrides {
            profile_mode: Some(BackupProfileMode::CacheOnly),
            explicit_choice: Some(None),
        });
    let p_none =
        build_fresh_profile_onboarding_gate_params(FreshProfileOnboardingGateParamsOverrides {
            profile_mode: Some(BackupProfileMode::FullNetworked),
            explicit_choice: Some(None),
        });
    let p_create =
        build_fresh_profile_onboarding_gate_params(FreshProfileOnboardingGateParamsOverrides {
            profile_mode: Some(BackupProfileMode::FullNetworked),
            explicit_choice: Some(Some(FreshProfileOnboardingChoice::CreateNewLocalIdentity)),
        });
    let p_restore =
        build_fresh_profile_onboarding_gate_params(FreshProfileOnboardingGateParamsOverrides {
            profile_mode: Some(BackupProfileMode::FullNetworked),
            explicit_choice: Some(Some(FreshProfileOnboardingChoice::RestoreExistingIdentity)),
        });

    // Act
    let r_cache = admit_fresh_profile_onboarding_gate(p_cache);
    let r_none = admit_fresh_profile_onboarding_gate(p_none);
    let r_create = admit_fresh_profile_onboarding_gate(p_create);
    let r_restore = admit_fresh_profile_onboarding_gate(p_restore);

    // Assert
    assert_eq!(r_cache, Ok(FreshProfileOnboardingDecision::CacheOnlySilent));
    assert_eq!(r_none, Err(BackupPolicyRefusal::ReceiptStaleOrMissing));
    assert_eq!(
        r_create,
        Ok(
            FreshProfileOnboardingDecision::ProceedCreateNewLocalIdentity {
                show_backup_prompt_at_install: false,
            }
        )
    );
    assert_eq!(
        r_restore,
        Ok(FreshProfileOnboardingDecision::ProceedRestoreExistingIdentity)
    );
} // fresh_profile_onboarding_gate_covers_all_branches

/// Covers: IW-05, SI-11, SI-18, SI-19, SI-20, XA-02, PC-01, PC-03, RO-02, LC-01, LC-05, BRANCH-GATE-TIER0-CACHE-ONLY, BRANCH-GATE-TIER1-NON-BLOCKING, BRANCH-GATE-TIER2-BLOCKED, BRANCH-GATE-TIER2-VERIFIED-ALLOWED, BRANCH-GATE-TIER3-EXPLICIT-REMOVAL-REFUSED, BRANCH-GATE-TIER3-EXPLICIT-REMOVAL-CONFIRMED
/// Contract: evaluate_progressive_gate enforces Tier 0 cache-only silence and refusal of Tier 2/3 mutations under CacheOnly, Tier 1 non-blocking allowance with reminder iff unverified, Tier 2 blocking unless Verified (and publisher seed covered on ExplicitPublish), and Tier 3 removal confirmation requiring XA-02 presence, explicit confirm, and escape hatch.
/// Arrange: EvaluateProgressiveGateParams fixtures spanning Tier 0, Tier 1 (unbacked vs verified), Tier 2 (unbacked, publish without publisher seed, publish with publisher seed, paid acquisition verified), and Tier 3 (missing confirm vs all flags confirmed).
/// Act: evaluate evaluate_progressive_gate across every scenario.
/// Assert: each scenario produces the exact ProgressiveGateDecision or BackupPolicyRefusal.
#[test]
fn evaluate_progressive_gate_covers_all_four_tiers() {
    // Arrange
    let cache_tier0 =
        build_evaluate_progressive_gate_params(EvaluateProgressiveGateParamsOverrides {
            backup_status: Some(BackupStatus::NotApplicableCacheOnly),
            action: Some(ProgressiveGateAction::CacheOnlyOperation),
            ..Default::default()
        });
    let cache_tier1 =
        build_evaluate_progressive_gate_params(EvaluateProgressiveGateParamsOverrides {
            backup_status: Some(BackupStatus::NotApplicableCacheOnly),
            action: Some(ProgressiveGateAction::FreePackageInstall),
            ..Default::default()
        });
    let cache_tier2 =
        build_evaluate_progressive_gate_params(EvaluateProgressiveGateParamsOverrides {
            backup_status: Some(BackupStatus::NotApplicableCacheOnly),
            action: Some(ProgressiveGateAction::PaidAcquisition),
            ..Default::default()
        });
    let cache_tier3 =
        build_evaluate_progressive_gate_params(EvaluateProgressiveGateParamsOverrides {
            backup_status: Some(BackupStatus::NotApplicableCacheOnly),
            action: Some(ProgressiveGateAction::ExplicitIdentityRemoval),
            xa02_presence_confirmed: Some(true),
            removal_explicitly_confirmed: Some(true),
            backup_escape_hatch_offered: Some(true),
            ..Default::default()
        });
    let tier1_unbacked =
        build_evaluate_progressive_gate_params(EvaluateProgressiveGateParamsOverrides {
            backup_status: Some(BackupStatus::Unbacked),
            action: Some(ProgressiveGateAction::FirstFinderAsyncEscrowBootstrap),
            ..Default::default()
        });
    let tier1_verified =
        build_evaluate_progressive_gate_params(EvaluateProgressiveGateParamsOverrides {
            backup_status: Some(BackupStatus::Verified),
            action: Some(ProgressiveGateAction::FreePackageInstall),
            ..Default::default()
        });
    let tier2_unbacked =
        build_evaluate_progressive_gate_params(EvaluateProgressiveGateParamsOverrides {
            backup_status: Some(BackupStatus::Unbacked),
            action: Some(ProgressiveGateAction::ReaderDevicePairing),
            ..Default::default()
        });
    let tier2_publish_no_pub_seed =
        build_evaluate_progressive_gate_params(EvaluateProgressiveGateParamsOverrides {
            backup_status: Some(BackupStatus::Verified),
            action: Some(ProgressiveGateAction::ExplicitPublish),
            receipt_includes_publisher_derivation_seed: Some(false),
            ..Default::default()
        });
    let tier2_publish_with_pub_seed =
        build_evaluate_progressive_gate_params(EvaluateProgressiveGateParamsOverrides {
            backup_status: Some(BackupStatus::Verified),
            action: Some(ProgressiveGateAction::ExplicitPublish),
            receipt_includes_publisher_derivation_seed: Some(true),
            ..Default::default()
        });
    let tier3_missing_flag =
        build_evaluate_progressive_gate_params(EvaluateProgressiveGateParamsOverrides {
            backup_status: Some(BackupStatus::Unbacked),
            action: Some(ProgressiveGateAction::ExplicitIdentityRemoval),
            xa02_presence_confirmed: Some(true),
            removal_explicitly_confirmed: Some(true),
            backup_escape_hatch_offered: Some(false),
            entitlement_count: Some(3_u32),
            ..Default::default()
        });
    let tier3_confirmed =
        build_evaluate_progressive_gate_params(EvaluateProgressiveGateParamsOverrides {
            backup_status: Some(BackupStatus::Verified),
            action: Some(ProgressiveGateAction::ExplicitIdentityRemoval),
            xa02_presence_confirmed: Some(true),
            removal_explicitly_confirmed: Some(true),
            backup_escape_hatch_offered: Some(true),
            entitlement_count: Some(7_u32),
            ..Default::default()
        });

    // Act
    let r_cache_t0 = evaluate_progressive_gate(cache_tier0);
    let r_cache_t1 = evaluate_progressive_gate(cache_tier1);
    let r_cache_t2 = evaluate_progressive_gate(cache_tier2);
    let r_cache_t3 = evaluate_progressive_gate(cache_tier3);
    let r_t1_unbacked = evaluate_progressive_gate(tier1_unbacked);
    let r_t1_verified = evaluate_progressive_gate(tier1_verified);
    let r_t2_unbacked = evaluate_progressive_gate(tier2_unbacked);
    let r_t2_pub_no_seed = evaluate_progressive_gate(tier2_publish_no_pub_seed);
    let r_t2_pub_ok = evaluate_progressive_gate(tier2_publish_with_pub_seed);
    let r_t3_refused = evaluate_progressive_gate(tier3_missing_flag);
    let r_t3_ok = evaluate_progressive_gate(tier3_confirmed);

    // Assert
    assert_eq!(
        r_cache_t0,
        Ok(ProgressiveGateDecision::AllowSilentCacheOnly)
    );
    assert_eq!(
        r_cache_t1,
        Ok(ProgressiveGateDecision::AllowSilentCacheOnly)
    );
    assert_eq!(
        r_cache_t2,
        Err(BackupPolicyRefusal::Tier2GateBlocked {
            gate_name: "paid_acquisition",
        })
    );
    assert_eq!(
        r_cache_t3,
        Err(BackupPolicyRefusal::Tier3RemovalConfirmationRequired)
    );
    assert_eq!(
        r_t1_unbacked,
        Ok(ProgressiveGateDecision::AllowNonBlocking {
            show_non_blocking_reminder: true,
        })
    );
    assert_eq!(
        r_t1_verified,
        Ok(ProgressiveGateDecision::AllowNonBlocking {
            show_non_blocking_reminder: false,
        })
    );
    assert_eq!(
        r_t2_unbacked,
        Err(BackupPolicyRefusal::Tier2GateBlocked {
            gate_name: "reader_device_pairing",
        })
    );
    assert_eq!(
        r_t2_pub_no_seed,
        Err(BackupPolicyRefusal::Tier2GateBlocked {
            gate_name: "explicit_publish",
        })
    );
    assert_eq!(r_t2_pub_ok, Ok(ProgressiveGateDecision::AllowVerified));
    assert_eq!(
        r_t3_refused,
        Err(BackupPolicyRefusal::Tier3RemovalConfirmationRequired)
    );
    assert_eq!(
        r_t3_ok,
        Ok(ProgressiveGateDecision::AllowExplicitRemovalConfirmed {
            backup_status: BackupStatus::Verified,
            entitlement_count: 7_u32,
            backup_escape_hatch_offered: true,
        })
    );
} // evaluate_progressive_gate_covers_all_four_tiers
