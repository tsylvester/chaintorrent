//! Unit tests for `HARD`-finalized `B_freeze` state export integrity verification in [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdConstructorParamsOverrides, DeploymentIdView,
    SettlementTierIdentifier, build_deployment_id,
};

use crate::error::{BaseArchiveRecoveryReason, BaseChainErrorDetail};

use super::{
    BaseFreezeAccountBindingEntryOverrides, BaseFreezeDeploymentEntryOverrides,
    BaseFreezeEntitlementEnvelopeEntryOverrides, BaseFreezeEscrowLockEntryOverrides,
    BaseFreezeExportSnapshotInputOverrides, MAX_B_FREEZE_EXPORT_RECORDS,
    VerifyHardBFreezeExportParamsOverrides, build_base_freeze_account_binding_entry,
    build_base_freeze_deployment_entry, build_base_freeze_entitlement_envelope_entry,
    build_base_freeze_escrow_lock_entry, build_base_freeze_export_snapshot_input,
    build_verify_hard_b_freeze_export_params, verify_hard_b_freeze_export,
};

/// Covers: LC-01, XA-01@v2, BRANCH-FREEZE-EXPORT-SUB-HARD-TIER-REFUSED
/// Contract: verify_hard_b_freeze_export refuses Included and Soft finality tiers fail-closed with FreezeSnapshotStateInconsistent.
/// Arrange: snapshots at SettlementTierIdentifier::Included and SettlementTierIdentifier::Soft.
/// Act: invoke verify_hard_b_freeze_export on both snapshots.
/// Assert: both return Err(BaseChainErrorDetail::ArchiveRecovery { reason: FreezeSnapshotStateInconsistent }).
#[test]
fn verify_freeze_export_refuses_sub_hard_finality_tiers() {
    // Arrange
    let params = build_verify_hard_b_freeze_export_params(
        None,
        None,
        VerifyHardBFreezeExportParamsOverrides::default(),
    );
    let cases = [
        ("included_tier", SettlementTierIdentifier::Included),
        ("soft_tier", SettlementTierIdentifier::Soft),
    ];

    // Act & Assert
    for (_case_name, tier) in cases {
        let snapshot =
            build_base_freeze_export_snapshot_input(BaseFreezeExportSnapshotInputOverrides {
                settlement_tier: Some(tier),
                ..Default::default()
            });
        assert_eq!(
            verify_hard_b_freeze_export(params, &snapshot),
            Err(Box::new(BaseChainErrorDetail::ArchiveRecovery {
                reason: BaseArchiveRecoveryReason::FreezeSnapshotStateInconsistent,
            })),
        );
    }
} // verify_freeze_export_refuses_sub_hard_finality_tiers

/// Covers: XA-01@v2, BRANCH-FREEZE-EXPORT-BOUNDS-OR-ZERO-HEADER-REFUSED
/// Contract: verify_hard_b_freeze_export refuses zero/oversized record ceilings, zero block/hash/state_root headers, empty record sets, and over-ceiling record counts.
/// Arrange: table of bad max_total_records, zero block_number, zero block_hash, zero state_root, empty record set, and count exceeding ceiling.
/// Act: invoke verify_hard_b_freeze_export on each case.
/// Assert: every case returns Err(BaseChainErrorDetail::ArchiveRecovery { reason: FreezeSnapshotStateInconsistent }).
#[test]
fn verify_freeze_export_refuses_bad_bounds_and_zero_headers() {
    // Arrange
    let valid_snap =
        build_base_freeze_export_snapshot_input(BaseFreezeExportSnapshotInputOverrides::default());
    let default_params = build_verify_hard_b_freeze_export_params(
        None,
        None,
        VerifyHardBFreezeExportParamsOverrides::default(),
    );
    let cases = [
        (
            "zero_max_records",
            build_verify_hard_b_freeze_export_params(
                None,
                None,
                VerifyHardBFreezeExportParamsOverrides {
                    max_total_records: Some(0),
                    ..Default::default()
                },
            ),
            valid_snap.clone(),
        ),
        (
            "max_records_above_ceiling",
            build_verify_hard_b_freeze_export_params(
                None,
                None,
                VerifyHardBFreezeExportParamsOverrides {
                    max_total_records: Some(MAX_B_FREEZE_EXPORT_RECORDS + 1),
                    ..Default::default()
                },
            ),
            valid_snap.clone(),
        ),
        (
            "record_count_exceeds_param_limit",
            build_verify_hard_b_freeze_export_params(
                None,
                None,
                VerifyHardBFreezeExportParamsOverrides {
                    max_total_records: Some(2),
                    ..Default::default()
                },
            ),
            valid_snap.clone(),
        ),
        (
            "zero_block_number",
            default_params,
            build_base_freeze_export_snapshot_input(BaseFreezeExportSnapshotInputOverrides {
                freeze_block_number: Some(0),
                ..Default::default()
            }),
        ),
        (
            "zero_block_hash",
            default_params,
            build_base_freeze_export_snapshot_input(BaseFreezeExportSnapshotInputOverrides {
                freeze_block_hash: Some([0_u8; 32]),
                ..Default::default()
            }),
        ),
        (
            "zero_state_root",
            default_params,
            build_base_freeze_export_snapshot_input(BaseFreezeExportSnapshotInputOverrides {
                state_root: Some([0_u8; 32]),
                ..Default::default()
            }),
        ),
        (
            "empty_record_set",
            default_params,
            build_base_freeze_export_snapshot_input(BaseFreezeExportSnapshotInputOverrides {
                account_bindings: Some(Vec::new()),
                deployments: Some(Vec::new()),
                entitlement_envelopes: Some(Vec::new()),
                active_escrow_locks: Some(Vec::new()),
                ..Default::default()
            }),
        ),
    ];

    // Act & Assert
    for (_case_name, params, snapshot) in cases {
        assert_eq!(
            verify_hard_b_freeze_export(params, &snapshot),
            Err(Box::new(BaseChainErrorDetail::ArchiveRecovery {
                reason: BaseArchiveRecoveryReason::FreezeSnapshotStateInconsistent,
            })),
        );
    }
} // verify_freeze_export_refuses_bad_bounds_and_zero_headers

/// Covers: LC-01, CD-04, CR-04@v3, X33@v2, BRANCH-FREEZE-EXPORT-CUSTODY-OR-DUPLICATE-OR-COMMITMENT-REFUSED
/// Contract: verify_hard_b_freeze_export refuses MemoryOnly secret exports, non-public single-use allocation forms, duplicate accounts/deployments, unknown deployment references, and zero escrow lock_ids.
/// Arrange: table covering each custody, uniqueness, and referential-integrity violation.
/// Act: invoke verify_hard_b_freeze_export on each case.
/// Assert: every case returns Err(BaseChainErrorDetail::ArchiveRecovery { reason: FreezeSnapshotStateInconsistent }).
#[test]
fn verify_freeze_export_refuses_custody_duplicate_and_reference_violations() {
    // Arrange
    let params = build_verify_hard_b_freeze_export_params(
        None,
        None,
        VerifyHardBFreezeExportParamsOverrides::default(),
    );
    let dup_account =
        build_base_freeze_account_binding_entry(BaseFreezeAccountBindingEntryOverrides::default());
    let dup_dep = build_base_freeze_deployment_entry(BaseFreezeDeploymentEntryOverrides::default());
    let unknown_dep_id = build_deployment_id(DeploymentIdConstructorParamsOverrides {
        view: Some(DeploymentIdView {
            bytes: [0xEE_u8; BYTES64_IDENTIFIER_BYTES],
        }),
        ..Default::default()
    });
    let cases = [
        (
            "memory_only_secret_export",
            build_base_freeze_export_snapshot_input(BaseFreezeExportSnapshotInputOverrides {
                exported_secret_forms: Some(vec![SecretFormDescriptor::DecryptedCredential {
                    declared_byte_length: 32,
                }]),
                ..Default::default()
            }),
        ),
        (
            "non_public_single_use_allocation",
            build_base_freeze_export_snapshot_input(BaseFreezeExportSnapshotInputOverrides {
                deployments: Some(vec![build_base_freeze_deployment_entry(
                    BaseFreezeDeploymentEntryOverrides {
                        allocation_single_use_form: Some(SingleUseFormDescriptor::Unscoped {
                            secret_form: SecretFormDescriptor::ProtocolWitness {
                                declared_byte_length: 32,
                            },
                        }),
                        ..Default::default()
                    },
                )]),
                ..Default::default()
            }),
        ),
        (
            "duplicate_account_binding",
            build_base_freeze_export_snapshot_input(BaseFreezeExportSnapshotInputOverrides {
                account_bindings: Some(vec![dup_account.clone(), dup_account]),
                ..Default::default()
            }),
        ),
        (
            "duplicate_deployment_id",
            build_base_freeze_export_snapshot_input(BaseFreezeExportSnapshotInputOverrides {
                deployments: Some(vec![dup_dep.clone(), dup_dep]),
                ..Default::default()
            }),
        ),
        (
            "envelope_unknown_deployment",
            build_base_freeze_export_snapshot_input(BaseFreezeExportSnapshotInputOverrides {
                entitlement_envelopes: Some(vec![build_base_freeze_entitlement_envelope_entry(
                    BaseFreezeEntitlementEnvelopeEntryOverrides {
                        deployment_id: Some(unknown_dep_id.clone()),
                        ..Default::default()
                    },
                )]),
                ..Default::default()
            }),
        ),
        (
            "escrow_zero_lock_id",
            build_base_freeze_export_snapshot_input(BaseFreezeExportSnapshotInputOverrides {
                active_escrow_locks: Some(vec![build_base_freeze_escrow_lock_entry(
                    BaseFreezeEscrowLockEntryOverrides {
                        lock_id: Some([0_u8; 32]),
                        ..Default::default()
                    },
                )]),
                ..Default::default()
            }),
        ),
        (
            "escrow_unknown_deployment",
            build_base_freeze_export_snapshot_input(BaseFreezeExportSnapshotInputOverrides {
                active_escrow_locks: Some(vec![build_base_freeze_escrow_lock_entry(
                    BaseFreezeEscrowLockEntryOverrides {
                        deployment_id: Some(unknown_dep_id),
                        ..Default::default()
                    },
                )]),
                ..Default::default()
            }),
        ),
    ];

    // Act & Assert
    for (_case_name, snapshot) in cases {
        assert_eq!(
            verify_hard_b_freeze_export(params, &snapshot),
            Err(Box::new(BaseChainErrorDetail::ArchiveRecovery {
                reason: BaseArchiveRecoveryReason::FreezeSnapshotStateInconsistent,
            })),
        );
    }
} // verify_freeze_export_refuses_custody_duplicate_and_reference_violations

/// Covers: XA-01@v2, LC-01, CD-04, CR-04@v3, X33@v2, BRANCH-FREEZE-EXPORT-DIGEST-FAILURE, BRANCH-FREEZE-EXPORT-SUCCESS
/// Contract: verify_hard_b_freeze_export refuses MemoryOnly digest secrets or empty KMAC256 keys and succeeds with deterministic verified_export_digest when CustodyProtected secret and valid key are supplied.
/// Arrange: valid HARD snapshot, one MemoryOnly SecretWrapper, and one CustodyProtected WrappingKey SecretWrapper with valid and empty KMAC256 keys.
/// Act: invoke verify_hard_b_freeze_export with memory-only secret, with empty key, and with valid CustodyProtected secret + key.
/// Assert: memory-only secret and empty key return FreezeSnapshotStateInconsistent; valid secret + key returns Ok with Some(non-zero 64-byte digest) and exact record counts.
#[test]
fn verify_freeze_export_validates_custody_digest_and_succeeds() {
    // Arrange
    let snapshot =
        build_base_freeze_export_snapshot_input(BaseFreezeExportSnapshotInputOverrides::default());
    let mem_only_secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::DecryptedCredential {
            declared_byte_length: 16,
        },
        secret_bytes: vec![0xAA_u8; 16],
    })
    .expect("valid memory-only secret");
    let custody_secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::WrappingKey {
            declared_byte_length: 16,
        },
        secret_bytes: vec![0xBB_u8; 16],
    })
    .expect("valid custody-protected secret");
    let key = b"b-freeze-export-kmac-key";

    // Act
    let mem_only_res = verify_hard_b_freeze_export(
        build_verify_hard_b_freeze_export_params(
            Some(&mem_only_secret),
            Some(key),
            VerifyHardBFreezeExportParamsOverrides::default(),
        ),
        &snapshot,
    );
    let empty_key_res = verify_hard_b_freeze_export(
        build_verify_hard_b_freeze_export_params(
            Some(&custody_secret),
            Some(b""),
            VerifyHardBFreezeExportParamsOverrides::default(),
        ),
        &snapshot,
    );
    let ok_res = verify_hard_b_freeze_export(
        build_verify_hard_b_freeze_export_params(
            Some(&custody_secret),
            Some(key),
            VerifyHardBFreezeExportParamsOverrides::default(),
        ),
        &snapshot,
    )
    .expect("valid HARD B_freeze export verifies");

    // Assert
    assert_eq!(
        mem_only_res,
        Err(Box::new(BaseChainErrorDetail::ArchiveRecovery {
            reason: BaseArchiveRecoveryReason::FreezeSnapshotStateInconsistent,
        })),
    );
    assert_eq!(
        empty_key_res,
        Err(Box::new(BaseChainErrorDetail::ArchiveRecovery {
            reason: BaseArchiveRecoveryReason::FreezeSnapshotStateInconsistent,
        })),
    );
    assert_eq!(ok_res.freeze_block_number(), snapshot.freeze_block_number);
    assert_eq!(ok_res.settlement_tier(), SettlementTierIdentifier::Hard);
    assert_eq!(ok_res.account_binding_count(), 1);
    assert_eq!(ok_res.deployment_count(), 1);
    assert_eq!(ok_res.entitlement_envelope_count(), 1);
    assert_eq!(ok_res.active_escrow_lock_count(), 1);
    assert!(
        ok_res
            .verified_export_digest()
            .is_some_and(|d| d != &[0_u8; 64])
    );
} // verify_freeze_export_validates_custody_digest_and_succeeds
