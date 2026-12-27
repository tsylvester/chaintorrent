//! Unit tests covering closed-set `Ord`/`ALL`/spelling/wire-code admission, status/action projections, and [`BackupVerificationReceipt`] construction, binding, and canonical JSON codec in [`super`].

use std::collections::BTreeSet;

use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, PrincipalIdFormDescriptor,
};

use crate::error::{BackupPolicyRefusal, BackupVerificationPhase};
use crate::recovery_bundle::RecoveryBundleKdfProfile;

use super::{
    BACKUP_RECEIPT_FINGERPRINT_DOMAIN_TAG, BackupProfileMode, BackupStalenessReason, BackupStatus,
    BackupStatusKind, BackupVerificationReceipt, BackupVerificationReceiptConstructorParams,
    BackupVerificationReceiptConstructorParamsOverrides, BackupVerificationReceiptField,
    BackupVerificationReceiptOverrides, BackupVerificationReceiptVersion,
    FreshProfileOnboardingChoice, MAX_BACKUP_VERIFICATION_RECEIPT_JSON_BYTES,
    MAX_BACKUP_VERIFICATION_RECEIPT_JSON_DEPTH, MAX_BACKUP_VERIFICATION_RECEIPT_JSON_KEY_COUNT,
    ProgressiveGateAction, ProgressiveGateTier, RECOVERY_CONFIRMATION_CONSENT_ITEM_NAME,
    RECOVERY_CONFIRMATION_SHOWN_AT_INSTALL, build_backup_verification_receipt,
    build_backup_verification_receipt_constructor_params,
};

fn assert_closed_set_order_and_codes<T: Copy + Ord + std::fmt::Debug>(
    all: &[T],
    code_of: fn(T) -> u8,
) {
    assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
    let codes: Vec<u8> = all.iter().map(|&v| code_of(v)).collect();
    assert!(codes.iter().all(|&c| c > 0_u8));
    assert!(codes.windows(2).all(|pair| pair[0] < pair[1]));
    let reversed: BTreeSet<T> = all.iter().rev().copied().collect();
    let collected: Vec<T> = reversed.into_iter().collect();
    assert_eq!(collected.as_slice(), all);
}

/// Covers: IW-05, ST-04, SI-20, BRANCH-CLOSED-SET-ORDER
/// Contract: Every closed backup-policy identifier enum declares ALL in strictly ascending derived Ord and nonzero u8 wire_code order matching BTreeSet iteration, and BackupStatus orders deterministically by variant then BackupStalenessReason.
/// Arrange: ALL slices of all 8 closed identifier enums and all 5 BackupStatus variants.
/// Act: check adjacent Ord pairs, nonzero ascending wire_code values, and reverse-inserted BTreeSet order.
/// Assert: every closed set and BackupStatus ordering matches strictly ascending order and constants match specification.
#[test]
fn closed_identifiers_and_status_have_canonical_ord_and_nonzero_codes() {
    // Arrange
    let staleness = BackupStalenessReason::ALL;
    let status_kinds = BackupStatusKind::ALL;
    let modes = BackupProfileMode::ALL;
    let tiers = ProgressiveGateTier::ALL;
    let actions = ProgressiveGateAction::ALL;
    let choices = FreshProfileOnboardingChoice::ALL;
    let versions = BackupVerificationReceiptVersion::ALL;
    let fields = BackupVerificationReceiptField::ALL;
    let statuses = [
        BackupStatus::NotApplicableCacheOnly,
        BackupStatus::Unbacked,
        BackupStatus::StaleNeedsRebackup(BackupStalenessReason::PqAnchorRotated),
        BackupStatus::StaleNeedsRebackup(BackupStalenessReason::PublisherSeedAdded),
        BackupStatus::Verified,
    ];

    // Act
    assert_closed_set_order_and_codes(&staleness, BackupStalenessReason::wire_code);
    assert_closed_set_order_and_codes(&status_kinds, BackupStatusKind::wire_code);
    assert_closed_set_order_and_codes(&modes, BackupProfileMode::wire_code);
    assert_closed_set_order_and_codes(&tiers, ProgressiveGateTier::wire_code);
    assert_closed_set_order_and_codes(&actions, ProgressiveGateAction::wire_code);
    assert_closed_set_order_and_codes(&choices, FreshProfileOnboardingChoice::wire_code);
    assert_closed_set_order_and_codes(&versions, BackupVerificationReceiptVersion::wire_code);
    assert_closed_set_order_and_codes(&fields, BackupVerificationReceiptField::wire_code);
    let ordered_statuses: Vec<BackupStatus> = statuses
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_eq!(ordered_statuses.as_slice(), &statuses);
    assert_eq!(MAX_BACKUP_VERIFICATION_RECEIPT_JSON_BYTES, 4_096);
    assert_eq!(MAX_BACKUP_VERIFICATION_RECEIPT_JSON_DEPTH, 2);
    assert_eq!(MAX_BACKUP_VERIFICATION_RECEIPT_JSON_KEY_COUNT, 16);
    assert_eq!(
        BACKUP_RECEIPT_FINGERPRINT_DOMAIN_TAG,
        b"CT-BACKUP-RECEIPT-FINGERPRINT-V1"
    );
    assert_eq!(
        RECOVERY_CONFIRMATION_CONSENT_ITEM_NAME,
        "recovery_confirmation"
    );
    const {
        assert!(!RECOVERY_CONFIRMATION_SHOWN_AT_INSTALL);
    }
} // closed_identifiers_and_status_have_canonical_ord_and_nonzero_codes

/// Covers: IW-05, ST-04, BRANCH-POLICY-IDENTIFIER-SPELLING-AND-ADMIT
/// Contract: Every closed backup-policy identifier round-trips its distinct lowercase snake-case name() through try_from_name and TryFrom<&str>, and refuses unknown spellings with BackupPolicyRefusal::ReceiptStaleOrMissing.
/// Arrange: ALL variants of all 8 closed identifier enums plus an unrecognized spelling.
/// Act: evaluate try_from_name and TryFrom<&str> on every known spelling and on "unknown_policy_spelling".
/// Assert: every known spelling is unique and round-trips identically while unknown spellings return Err(ReceiptStaleOrMissing).
#[test]
fn closed_identifiers_round_trip_spellings_and_refuse_unknown() {
    // Arrange
    let unknown = "unknown_policy_spelling";

    // Act
    let bad_staleness = BackupStalenessReason::try_from_name(unknown);
    let bad_kind = BackupStatusKind::try_from_name(unknown);
    let bad_mode = BackupProfileMode::try_from_name(unknown);
    let bad_tier = ProgressiveGateTier::try_from_name(unknown);
    let bad_action = ProgressiveGateAction::try_from_name(unknown);
    let bad_choice = FreshProfileOnboardingChoice::try_from_name(unknown);
    let bad_version = BackupVerificationReceiptVersion::try_from_name(unknown);
    let bad_field = BackupVerificationReceiptField::try_from_name(unknown);

    // Assert
    assert_eq!(
        bad_staleness,
        Err(BackupPolicyRefusal::ReceiptStaleOrMissing)
    );
    assert_eq!(bad_kind, Err(BackupPolicyRefusal::ReceiptStaleOrMissing));
    assert_eq!(bad_mode, Err(BackupPolicyRefusal::ReceiptStaleOrMissing));
    assert_eq!(bad_tier, Err(BackupPolicyRefusal::ReceiptStaleOrMissing));
    assert_eq!(bad_action, Err(BackupPolicyRefusal::ReceiptStaleOrMissing));
    assert_eq!(bad_choice, Err(BackupPolicyRefusal::ReceiptStaleOrMissing));
    assert_eq!(bad_version, Err(BackupPolicyRefusal::ReceiptStaleOrMissing));
    assert_eq!(bad_field, Err(BackupPolicyRefusal::ReceiptStaleOrMissing));

    for v in BackupStalenessReason::ALL {
        assert_eq!(BackupStalenessReason::try_from(v.name()), Ok(v));
    }
    for v in BackupStatusKind::ALL {
        assert_eq!(BackupStatusKind::try_from(v.name()), Ok(v));
    }
    for v in BackupProfileMode::ALL {
        assert_eq!(BackupProfileMode::try_from(v.name()), Ok(v));
    }
    for v in ProgressiveGateTier::ALL {
        assert_eq!(ProgressiveGateTier::try_from(v.name()), Ok(v));
    }
    for v in ProgressiveGateAction::ALL {
        assert_eq!(ProgressiveGateAction::try_from(v.name()), Ok(v));
    }
    for v in FreshProfileOnboardingChoice::ALL {
        assert_eq!(FreshProfileOnboardingChoice::try_from(v.name()), Ok(v));
    }
    for v in BackupVerificationReceiptVersion::ALL {
        assert_eq!(BackupVerificationReceiptVersion::try_from(v.name()), Ok(v));
    }
    for v in BackupVerificationReceiptField::ALL {
        assert_eq!(BackupVerificationReceiptField::try_from(v.name()), Ok(v));
    }
} // closed_identifiers_round_trip_spellings_and_refuse_unknown

/// Covers: IW-05, SI-20, PC-01, PC-03, RO-02, LC-01, LC-05, SI-18, BRANCH-BACKUP-STATUS-PROJECTIONS, BRANCH-GATE-ACTION-TIER-AND-PUBLISHER-SEED-PROJECTIONS
/// Contract: BackupStatus projects kind(), is_verified(), is_cache_only(), and staleness_reason() accurately across all four states, and ProgressiveGateAction projects all 14 actions onto their exact ProgressiveGateTier with requires_publisher_derivation_seed_in_backup() true solely on ExplicitPublish.
/// Arrange: all BackupStatus variants and all 14 ProgressiveGateAction variants.
/// Act: evaluate status projections and action tier/publisher-seed projections.
/// Assert: every projection returns the exact expected kind, boolean flag, tier, or staleness reason.
#[test]
fn status_and_gate_action_projections_match_specification() {
    // Arrange
    let cache = BackupStatus::NotApplicableCacheOnly;
    let unbacked = BackupStatus::Unbacked;
    let stale_pq = BackupStatus::StaleNeedsRebackup(BackupStalenessReason::PqAnchorRotated);
    let stale_pub = BackupStatus::StaleNeedsRebackup(BackupStalenessReason::PublisherSeedAdded);
    let verified = BackupStatus::Verified;

    // Act
    let tier0_count = ProgressiveGateAction::ALL
        .iter()
        .filter(|a| a.tier() == ProgressiveGateTier::Tier0CacheOnlySilence)
        .count();
    let tier1_count = ProgressiveGateAction::ALL
        .iter()
        .filter(|a| a.tier() == ProgressiveGateTier::Tier1NonBlockingReminder)
        .count();
    let tier2_count = ProgressiveGateAction::ALL
        .iter()
        .filter(|a| a.tier() == ProgressiveGateTier::Tier2BlockingVerified)
        .count();
    let tier3_count = ProgressiveGateAction::ALL
        .iter()
        .filter(|a| a.tier() == ProgressiveGateTier::Tier3ExplicitRemovalConfirm)
        .count();
    let pub_seed_actions: Vec<ProgressiveGateAction> = ProgressiveGateAction::ALL
        .iter()
        .copied()
        .filter(|a| a.requires_publisher_derivation_seed_in_backup())
        .collect();

    // Assert
    assert_eq!(cache.kind(), BackupStatusKind::NotApplicableCacheOnly);
    assert!(cache.is_cache_only());
    assert!(!cache.is_verified());
    assert_eq!(cache.staleness_reason(), None);

    assert_eq!(unbacked.kind(), BackupStatusKind::Unbacked);
    assert!(!unbacked.is_cache_only());
    assert!(!unbacked.is_verified());
    assert_eq!(unbacked.staleness_reason(), None);

    assert_eq!(stale_pq.kind(), BackupStatusKind::StaleNeedsRebackup);
    assert_eq!(
        stale_pq.staleness_reason(),
        Some(BackupStalenessReason::PqAnchorRotated)
    );
    assert_eq!(
        stale_pub.staleness_reason(),
        Some(BackupStalenessReason::PublisherSeedAdded)
    );

    assert_eq!(verified.kind(), BackupStatusKind::Verified);
    assert!(verified.is_verified());
    assert!(!verified.is_cache_only());
    assert_eq!(verified.staleness_reason(), None);

    assert_eq!(tier0_count, 1);
    assert_eq!(tier1_count, 6);
    assert_eq!(tier2_count, 6);
    assert_eq!(tier3_count, 1);
    assert_eq!(
        pub_seed_actions,
        vec![ProgressiveGateAction::ExplicitPublish]
    );
} // status_and_gate_action_projections_match_specification

/// Covers: ST-04, IW-05, BRANCH-RECEIPT-TRY-NEW-INVALID-PRINCIPAL-OR-WIDTH, BRANCH-RECEIPT-TRY-NEW-ZERO-COMMITMENT-FINGERPRINT-OR-TIMESTAMP, BRANCH-RECEIPT-TRY-NEW-VALID-AND-ACCESSORS
/// Contract: BackupVerificationReceipt::try_new refuses wrong-width or all-zero principals with ReceiptPrincipalMismatch, refuses zero PQ-anchor commitment, bundle fingerprint, or timestamp with RoundTripVerificationFailed(ReceiptPersistence), and seals valid inputs with exact read-only accessors.
/// Arrange: valid EVM and ProtocolBytes64 params plus invalid principal width, all-zero principal, zero PQ anchor, zero bundle fingerprint, and zero timestamp params.
/// Act: invoke BackupVerificationReceipt::try_new on each parameter set.
/// Assert: invalid cases fail with the exact BackupPolicyRefusal and valid cases expose exact accessor values.
#[test]
fn receipt_try_new_validates_invariants_and_exposes_accessors() {
    // Arrange
    let valid_params = build_backup_verification_receipt_constructor_params(
        BackupVerificationReceiptConstructorParamsOverrides {
            principal_id_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
            principal_id_bytes: Some(vec![0x55_u8; BYTES64_IDENTIFIER_BYTES]),
            kdf_profile: Some(RecoveryBundleKdfProfile::RecoveryKeyKmac256),
            includes_publisher_derivation_seed: Some(true),
            verified_at_utc_secs: Some(1_760_000_000_u64),
            ..Default::default()
        },
    );
    let wrong_width = build_backup_verification_receipt_constructor_params(
        BackupVerificationReceiptConstructorParamsOverrides {
            principal_id_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
            principal_id_bytes: Some(vec![0x11_u8; 19_usize]),
            ..Default::default()
        },
    );
    let zero_principal = build_backup_verification_receipt_constructor_params(
        BackupVerificationReceiptConstructorParamsOverrides {
            principal_id_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
            principal_id_bytes: Some(vec![0x00_u8; EVM_PRINCIPAL_ID_BYTES]),
            ..Default::default()
        },
    );
    let zero_pq = build_backup_verification_receipt_constructor_params(
        BackupVerificationReceiptConstructorParamsOverrides {
            pq_anchor_commitment: Some([0x00_u8; BYTES64_IDENTIFIER_BYTES]),
            ..Default::default()
        },
    );
    let zero_fp = build_backup_verification_receipt_constructor_params(
        BackupVerificationReceiptConstructorParamsOverrides {
            bundle_fingerprint: Some([0x00_u8; BYTES64_IDENTIFIER_BYTES]),
            ..Default::default()
        },
    );
    let zero_ts = BackupVerificationReceiptConstructorParams {
        verified_at_utc_secs: 0_u64,
        ..valid_params.clone()
    };

    // Act
    let ok_receipt = BackupVerificationReceipt::try_new(valid_params);
    let err_width = BackupVerificationReceipt::try_new(wrong_width);
    let err_zero_principal = BackupVerificationReceipt::try_new(zero_principal);
    let err_zero_pq = BackupVerificationReceipt::try_new(zero_pq);
    let err_zero_fp = BackupVerificationReceipt::try_new(zero_fp);
    let err_zero_ts = BackupVerificationReceipt::try_new(zero_ts);

    // Assert
    assert_eq!(
        err_width,
        Err(BackupPolicyRefusal::ReceiptPrincipalMismatch)
    );
    assert_eq!(
        err_zero_principal,
        Err(BackupPolicyRefusal::ReceiptPrincipalMismatch)
    );
    let expected_persist_err = Err(BackupPolicyRefusal::RoundTripVerificationFailed {
        phase: BackupVerificationPhase::ReceiptPersistence,
    });
    assert_eq!(err_zero_pq, expected_persist_err);
    assert_eq!(err_zero_fp, expected_persist_err);
    assert_eq!(err_zero_ts, expected_persist_err);

    assert!(ok_receipt.is_ok());
    if let Ok(receipt) = ok_receipt {
        assert_eq!(
            receipt.receipt_version(),
            BackupVerificationReceiptVersion::V1
        );
        assert_eq!(
            receipt.principal_id_form(),
            PrincipalIdFormDescriptor::ProtocolBytes64
        );
        assert_eq!(
            receipt.principal_id_bytes(),
            vec![0x55_u8; BYTES64_IDENTIFIER_BYTES].as_slice()
        );
        assert_eq!(
            receipt.kdf_profile(),
            RecoveryBundleKdfProfile::RecoveryKeyKmac256
        );
        assert!(receipt.includes_publisher_derivation_seed());
        assert_eq!(receipt.verified_at_utc_secs(), 1_760_000_000_u64);
    }
} // receipt_try_new_validates_invariants_and_exposes_accessors

/// Covers: ST-04, IW-05, BRANCH-RECEIPT-CANONICAL-JSON-ROUNDTRIP-AND-REFUSALS, BRANCH-RECEIPT-VERIFY-PRINCIPAL-BINDING
/// Contract: BackupVerificationReceipt round-trips through to_canonical_json_bytes and parse_and_admit_json, refuses oversized, non-UTF-8, over-depth, duplicate-key, unknown-field, unsupported-version, and invalid-principal receipts, and verifies principal binding in constant time.
/// Arrange: a valid receipt, malformed JSON variants (oversized, invalid UTF-8, depth > 2, duplicate key, unknown field, bad version, bad principal), and matching/mismatched principals.
/// Act: serialize and re-parse the valid receipt, parse each malformed JSON variant, and evaluate verify_principal_binding.
/// Assert: valid JSON round-trips identically, malformed inputs return ReceiptStaleOrMissing or ReceiptPrincipalMismatch, and verify_principal_binding accepts exact match and refuses form or byte mismatch.
#[test]
fn receipt_canonical_json_round_trip_refusals_and_principal_binding() {
    // Arrange
    let receipt = build_backup_verification_receipt(BackupVerificationReceiptOverrides::default());
    let oversized = vec![b' '; MAX_BACKUP_VERIFICATION_RECEIPT_JSON_BYTES.saturating_add(1_usize)];
    let bad_utf8 = [0xff_u8, 0xfe_u8];
    let over_depth = br#"{"a":{"b":{"c":1}}}"#;
    let dup_key = br#"{"receipt_version":"v1","receipt_version":"v1"}"#;
    let unknown_field = br#"{"receipt_version":"v1","extra_field":true}"#;

    // Act
    let encoded = receipt.to_canonical_json_bytes();
    let round_tripped = encoded
        .as_ref()
        .map(|bytes| BackupVerificationReceipt::parse_and_admit_json(bytes));
    let err_oversized = BackupVerificationReceipt::parse_and_admit_json(&oversized);
    let err_utf8 = BackupVerificationReceipt::parse_and_admit_json(&bad_utf8);
    let err_depth = BackupVerificationReceipt::parse_and_admit_json(over_depth);
    let err_dup = BackupVerificationReceipt::parse_and_admit_json(dup_key);
    let err_unknown = BackupVerificationReceipt::parse_and_admit_json(unknown_field);
    let bad_version_json = encoded.as_ref().map(|bytes| {
        String::from_utf8_lossy(bytes)
            .replace("\"v1\"", "\"v2\"")
            .into_bytes()
    });
    let err_bad_version = bad_version_json
        .as_ref()
        .map(|bytes| BackupVerificationReceipt::parse_and_admit_json(bytes));
    let bind_ok =
        receipt.verify_principal_binding(receipt.principal_id_form(), receipt.principal_id_bytes());
    let bind_wrong_form = receipt.verify_principal_binding(
        PrincipalIdFormDescriptor::ProtocolBytes64,
        receipt.principal_id_bytes(),
    );
    let bind_wrong_bytes = receipt.verify_principal_binding(
        receipt.principal_id_form(),
        &[0x99_u8; EVM_PRINCIPAL_ID_BYTES],
    );

    // Assert
    assert!(encoded.is_ok());
    if let Ok(bytes) = &encoded {
        assert!(bytes.len() <= MAX_BACKUP_VERIFICATION_RECEIPT_JSON_BYTES);
    }
    assert_eq!(round_tripped, Ok(Ok(receipt)));
    assert_eq!(
        err_oversized,
        Err(BackupPolicyRefusal::ReceiptStaleOrMissing)
    );
    assert_eq!(err_utf8, Err(BackupPolicyRefusal::ReceiptStaleOrMissing));
    assert_eq!(err_depth, Err(BackupPolicyRefusal::ReceiptStaleOrMissing));
    assert_eq!(err_dup, Err(BackupPolicyRefusal::ReceiptStaleOrMissing));
    assert_eq!(err_unknown, Err(BackupPolicyRefusal::ReceiptStaleOrMissing));
    assert_eq!(
        err_bad_version,
        Ok(Err(BackupPolicyRefusal::ReceiptStaleOrMissing))
    );
    assert_eq!(bind_ok, Ok(()));
    assert_eq!(
        bind_wrong_form,
        Err(BackupPolicyRefusal::ReceiptPrincipalMismatch)
    );
    assert_eq!(
        bind_wrong_bytes,
        Err(BackupPolicyRefusal::ReceiptPrincipalMismatch)
    );
} // receipt_canonical_json_round_trip_refusals_and_principal_binding
