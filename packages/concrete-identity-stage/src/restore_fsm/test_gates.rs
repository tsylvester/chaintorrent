//! Unit tests covering pure synchronous FSM transitions, entry gate, local continuity, `S4B` pre-binding gate, and `LC-13` active-signer audit in [`super`].

use chain_port::ledger_views::{
    AccountDeviceSignerEntryOverrides, BFreezeContinuityPosture, ChainAccountStateViewOverrides,
    ChainIdentifier, CtJmtStateProofPacketOverrides, SettlementReferenceOverrides,
    build_account_device_signer_entry, build_chain_account_state_view,
    build_ct_jmt_state_proof_packet, build_settlement_reference,
};
use custody_port::declaration::DeviceRole;
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, PrincipalIdFormDescriptor};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainIdConstructorParams, Caip2ChainNamespace,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentConstructorParamsOverrides, HandshakeKeyCommitmentFormDescriptor,
    HandshakeKeyCommitmentView, SignatureSchemeId, build_handshake_key_commitment,
};

use crate::backup_policy::{BackupProfileMode, FreshProfileOnboardingChoice};
use crate::error::{IdentityLifecycleError, RestoreFsmRefusal, RestoreFsmState};
use crate::recovery_bundle::{
    RecoveryBundleAadHeaderOverrides, RecoveryBundleBindingStatus, build_recovery_bundle_aad_header,
};

use super::{
    ActiveSignerAuditParams, LocalContinuityCheckParamsOverrides, PreBindingGateDecision,
    PreBindingGateParamsOverrides, RestoreEntryDecision, RestoreEntryGateParamsOverrides,
    RestoreProfilePresence, RestoreSignerAuditDisposition, advance_restore_fsm_state,
    audit_active_device_signers, build_local_continuity_check_params,
    build_pre_binding_gate_params, build_restore_entry_gate_params, evaluate_pre_binding_gate,
    evaluate_restore_entry_gate, verify_local_bundle_continuity,
};

/// Covers: `IW-05`, `BRANCH-FSM-TRANSITION-ADMITTED`, `BRANCH-FSM-TRANSITION-REFUSED`
/// Contract: `advance_restore_fsm_state` admits strictly declared monotonic forward edges across `S0`–`S9` (including crash-resume jump to `ActiveSignerAudit`) and refuses self-loops, backward steps, and skipped states.
/// Arrange: every declared forward edge plus representative self-loop, backward, and skipped transitions.
/// Act: invoke `advance_restore_fsm_state` on each pair.
/// Assert: every declared forward edge returns `Ok(target)` and every invalid transition returns `Err(InvalidStateTransition { from_state, to_state })`.
#[test]
fn fsm_state_transitions_admit_forward_edges_and_refuse_invalid_edges() {
    // Arrange
    let valid_edges = [
        (
            RestoreFsmState::ProfileEntry,
            RestoreFsmState::CacheAndHealthGate,
        ),
        (
            RestoreFsmState::CacheAndHealthGate,
            RestoreFsmState::CrashResumeAndRoleGate,
        ),
        (
            RestoreFsmState::CrashResumeAndRoleGate,
            RestoreFsmState::FreshProfileBranch,
        ),
        (
            RestoreFsmState::CrashResumeAndRoleGate,
            RestoreFsmState::ActiveSignerAudit,
        ),
        (
            RestoreFsmState::FreshProfileBranch,
            RestoreFsmState::LocalContinuityAndPreBinding,
        ),
        (
            RestoreFsmState::LocalContinuityAndPreBinding,
            RestoreFsmState::QuorumPreflight,
        ),
        (
            RestoreFsmState::QuorumPreflight,
            RestoreFsmState::BindingOrRotation,
        ),
        (
            RestoreFsmState::BindingOrRotation,
            RestoreFsmState::RootSeedRecovery,
        ),
        (
            RestoreFsmState::RootSeedRecovery,
            RestoreFsmState::OverflowBackfill,
        ),
        (
            RestoreFsmState::OverflowBackfill,
            RestoreFsmState::ActiveSignerAudit,
        ),
    ];
    let invalid_edges = [
        (RestoreFsmState::ProfileEntry, RestoreFsmState::ProfileEntry),
        (
            RestoreFsmState::ProfileEntry,
            RestoreFsmState::RootSeedRecovery,
        ),
        (
            RestoreFsmState::QuorumPreflight,
            RestoreFsmState::FreshProfileBranch,
        ),
        (
            RestoreFsmState::ActiveSignerAudit,
            RestoreFsmState::ProfileEntry,
        ),
    ];

    // Act
    let valid_results: Vec<_> = valid_edges
        .iter()
        .map(|&(from, to)| advance_restore_fsm_state(from, to))
        .collect();
    let invalid_results: Vec<_> = invalid_edges
        .iter()
        .map(|&(from, to)| advance_restore_fsm_state(from, to))
        .collect();

    // Assert
    for ((_, target), res) in valid_edges.iter().zip(valid_results.iter()) {
        assert_eq!(res, &Ok(*target));
    }
    for ((from, to), res) in invalid_edges.iter().zip(invalid_results.iter()) {
        assert_eq!(
            res,
            &Err(RestoreFsmRefusal::InvalidStateTransition {
                from_state: *from,
                to_state: *to,
            })
        );
    }
} // fsm_state_transitions_admit_forward_edges_and_refuse_invalid_edges

/// Covers: `SI-20`, `SI-14`, `SI-15`, `XA-03`, `IW-05`, `BRANCH-ENTRY-CACHE-ONLY-FORBIDDEN`, `BRANCH-ENTRY-READER-ROLE-FORBIDDEN`, `BRANCH-ENTRY-HEALTHY-PROFILE-PRESERVED`, `BRANCH-ENTRY-CRASH-RESUME-ROUTED`, `BRANCH-ENTRY-FRESH-BRANCH-UNSELECTED`, `BRANCH-ENTRY-FRESH-RESTORE-ADMITTED`
/// Contract: `evaluate_restore_entry_gate` enforces `SI-20` cache-only isolation, Layer-1 `Reader` confinement, `SI-14` healthy-profile preservation, `SI-15` crash-resume routing, and explicit two-branch fresh-profile selection.
/// Arrange: six `RestoreEntryGateParams` fixtures spanning all six entry branches.
/// Act: evaluate `evaluate_restore_entry_gate` on each fixture.
/// Assert: each fixture returns its exact expected `RestoreEntryDecision` or `RestoreFsmRefusal`.
#[test]
fn entry_gate_enforces_all_six_s0_s1_branches() {
    // Arrange
    let cache_only = build_restore_entry_gate_params(RestoreEntryGateParamsOverrides {
        profile_mode: Some(BackupProfileMode::CacheOnly),
        ..RestoreEntryGateParamsOverrides::default()
    });
    let reader = build_restore_entry_gate_params(RestoreEntryGateParamsOverrides {
        device_role: Some(DeviceRole::Reader),
        ..RestoreEntryGateParamsOverrides::default()
    });
    let healthy = build_restore_entry_gate_params(RestoreEntryGateParamsOverrides {
        profile_presence: Some(RestoreProfilePresence::HealthyPopulatedRoot),
        ..RestoreEntryGateParamsOverrides::default()
    });
    let interrupted = build_restore_entry_gate_params(RestoreEntryGateParamsOverrides {
        profile_presence: Some(RestoreProfilePresence::InterruptedRestoreLease),
        ..RestoreEntryGateParamsOverrides::default()
    });
    let unselected_none = build_restore_entry_gate_params(RestoreEntryGateParamsOverrides {
        explicit_choice: Some(None),
        ..RestoreEntryGateParamsOverrides::default()
    });
    let unselected_create = build_restore_entry_gate_params(RestoreEntryGateParamsOverrides {
        explicit_choice: Some(Some(FreshProfileOnboardingChoice::CreateNewLocalIdentity)),
        ..RestoreEntryGateParamsOverrides::default()
    });
    let admitted = build_restore_entry_gate_params(RestoreEntryGateParamsOverrides::default());

    // Act
    let r_cache = evaluate_restore_entry_gate(cache_only);
    let r_reader = evaluate_restore_entry_gate(reader);
    let r_healthy = evaluate_restore_entry_gate(healthy);
    let r_interrupted = evaluate_restore_entry_gate(interrupted);
    let r_none = evaluate_restore_entry_gate(unselected_none);
    let r_create = evaluate_restore_entry_gate(unselected_create);
    let r_admitted = evaluate_restore_entry_gate(admitted);

    // Assert
    assert_eq!(
        r_cache,
        Err(IdentityLifecycleError::RestoreFsm(
            RestoreFsmRefusal::CacheOnlyModeForbidden
        ))
    );
    assert_eq!(
        r_reader,
        Err(IdentityLifecycleError::RestoreFsm(
            RestoreFsmRefusal::ReaderRoleForbidden
        ))
    );
    assert_eq!(
        r_healthy,
        Err(IdentityLifecycleError::RestoreFsm(
            RestoreFsmRefusal::HealthyProfilePreserved
        ))
    );
    assert_eq!(
        r_interrupted,
        Ok(RestoreEntryDecision::ResumeInFlightCustody)
    );
    assert_eq!(
        r_none,
        Err(IdentityLifecycleError::RestoreFsm(
            RestoreFsmRefusal::FreshProfileBranchUnselected
        ))
    );
    assert_eq!(
        r_create,
        Err(IdentityLifecycleError::RestoreFsm(
            RestoreFsmRefusal::FreshProfileBranchUnselected
        ))
    );
    assert_eq!(r_admitted, Ok(RestoreEntryDecision::ProceedFreshRestore));
} // entry_gate_enforces_all_six_s0_s1_branches

/// Covers: `IW-05`, `LC-01`, `X33`, `BRANCH-CONTINUITY-COMMITMENT-OR-CHAIN-MISMATCH`, `BRANCH-CONTINUITY-SAME-CHAIN-OR-B-FREEZE-VERIFIED`
/// Contract: `verify_local_bundle_continuity` admits same-chain exact matches (`b_freeze_migrated = false`) and valid `Base -> Chain_PQ` `B_freeze` migrations (`b_freeze_migrated = true`), while refusing commitment, chain-ID, or invalid `B_freeze` mismatches.
/// Arrange: a validated `RecoveryBundleAadHeader` bound to `eip155:8453`, matching `eip155:8453` and `chainpq:512001` `Caip2ChainId` values, plus mismatched commitment and chain fixtures.
/// Act: evaluate `verify_local_bundle_continuity` on same-chain, `B_freeze` migration, wrong PQ commitment, wrong chain ID, and invalid `B_freeze` target.
/// Assert: same-chain and `B_freeze` return `Ok(LocalContinuitySummary)` with exact `b_freeze_migrated` flags, and all three mismatch cases return `Err(LocalContinuityFailed)`.
#[test]
fn local_continuity_verifies_same_chain_and_b_freeze_and_refuses_mismatches() {
    // Arrange
    let header = build_recovery_bundle_aad_header(RecoveryBundleAadHeaderOverrides::default());
    let base_caip2 = Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
        namespace: Caip2ChainNamespace::Eip155,
        chain_id: 8_453_u64,
    })
    .unwrap_or_else(|_| unreachable!());
    let wrong_caip2 = Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
        namespace: Caip2ChainNamespace::Eip155,
        chain_id: 1_u64,
    })
    .unwrap_or_else(|_| unreachable!());
    let pq_caip2 = Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
        namespace: Caip2ChainNamespace::ChainPq,
        chain_id: 512_001_u64,
    })
    .unwrap_or_else(|_| unreachable!());
    let pq_principal_bytes = [0x99_u8; BYTES64_IDENTIFIER_BYTES];
    let wrong_pq_commit = [0xEE_u8; BYTES64_IDENTIFIER_BYTES];

    // Act
    let same_chain = verify_local_bundle_continuity(build_local_continuity_check_params(
        &header,
        &base_caip2,
        LocalContinuityCheckParamsOverrides::default(),
    ));
    let b_freeze_ok = verify_local_bundle_continuity(build_local_continuity_check_params(
        &header,
        &pq_caip2,
        LocalContinuityCheckParamsOverrides {
            target_chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
            b_freeze_continuity: Some(BFreezeContinuityPosture::ImportedHardBFreezeSnapshot),
            derived_principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
            derived_principal_bytes: Some(&pq_principal_bytes),
            ..LocalContinuityCheckParamsOverrides::default()
        },
    ));
    let bad_commit = verify_local_bundle_continuity(build_local_continuity_check_params(
        &header,
        &base_caip2,
        LocalContinuityCheckParamsOverrides {
            derived_pq_anchor_commitment: Some(&wrong_pq_commit),
            ..LocalContinuityCheckParamsOverrides::default()
        },
    ));
    let bad_chain = verify_local_bundle_continuity(build_local_continuity_check_params(
        &header,
        &wrong_caip2,
        LocalContinuityCheckParamsOverrides::default(),
    ));
    let bad_bfreeze = verify_local_bundle_continuity(build_local_continuity_check_params(
        &header,
        &base_caip2,
        LocalContinuityCheckParamsOverrides {
            target_chain_forms: Some(SuiteChainFormsIdentifier::Evm),
            b_freeze_continuity: Some(BFreezeContinuityPosture::ImportedHardBFreezeSnapshot),
            ..LocalContinuityCheckParamsOverrides::default()
        },
    ));

    // Assert
    assert!(matches!(
        same_chain,
        Ok(ref s) if !s.b_freeze_migrated && s.target_chain_forms == SuiteChainFormsIdentifier::Evm
    ));
    assert!(matches!(
        b_freeze_ok,
        Ok(ref s) if s.b_freeze_migrated
            && s.target_chain_forms == SuiteChainFormsIdentifier::ChainPq
            && s.principal_id_form == PrincipalIdFormDescriptor::ProtocolBytes64
    ));
    assert_eq!(
        bad_commit,
        Err(IdentityLifecycleError::RestoreFsm(
            RestoreFsmRefusal::LocalContinuityFailed
        ))
    );
    assert_eq!(
        bad_chain,
        Err(IdentityLifecycleError::RestoreFsm(
            RestoreFsmRefusal::LocalContinuityFailed
        ))
    );
    assert_eq!(
        bad_bfreeze,
        Err(IdentityLifecycleError::RestoreFsm(
            RestoreFsmRefusal::LocalContinuityFailed
        ))
    );
} // local_continuity_verifies_same_chain_and_b_freeze_and_refuses_mismatches

/// Covers: `IW-05`, `XA-02`, `XA-06`, `BRANCH-PRE-BINDING-BASE-FAIL-CLOSED`, `BRANCH-PRE-BINDING-BOUND-AT-EXPORT-OR-INVALID-PROOF-REFUSED`, `BRANCH-PRE-BINDING-CONFIRMATION-OR-PRESENCE-MISSING`, `BRANCH-PRE-BINDING-CHAIN-PQ-ADMITTED`
/// Contract: `evaluate_pre_binding_gate` fails `Base` closed, refuses `BoundAtExport` / inclusion / missing-confirmation `ChainPq` requests, and admits valid `ChainPq` non-inclusion proofs with high-friction and `XA-02` confirmation.
/// Arrange: a `ChainPq` `SettlementReference`, a valid non-inclusion `CtJmtStateProofPacket`, and an inclusion `CtJmtStateProofPacket`.
/// Act: evaluate `evaluate_pre_binding_gate` across `Evm`, `BoundAtExport`, inclusion proof, missing confirmation, missing presence, and valid `ChainPq` non-inclusion.
/// Assert: only the valid `ChainPq` non-inclusion request with both confirmations returns `Ok(AdmitUnboundChainPqRestore)`; all others return `Err(PreBindingGateRefused { .. })`.
#[test]
fn pre_binding_gate_enforces_base_fail_closed_and_chain_pq_non_inclusion() {
    // Arrange
    let pq_ref = build_settlement_reference(SettlementReferenceOverrides {
        chain_identifier: Some(ChainIdentifier::ChainPq),
        ..SettlementReferenceOverrides::default()
    });
    let non_inc = build_ct_jmt_state_proof_packet(CtJmtStateProofPacketOverrides {
        settlement_reference: Some(pq_ref),
        is_inclusion: Some(false),
        proved_leaf_value_64b: Some(None),
        ..CtJmtStateProofPacketOverrides::default()
    });
    let inc = build_ct_jmt_state_proof_packet(CtJmtStateProofPacketOverrides {
        settlement_reference: Some(pq_ref),
        is_inclusion: Some(true),
        proved_leaf_value_64b: Some(Some([0x77_u8; BYTES64_IDENTIFIER_BYTES])),
        ..CtJmtStateProofPacketOverrides::default()
    });

    // Act
    let r_base = evaluate_pre_binding_gate(build_pre_binding_gate_params(
        &pq_ref,
        PreBindingGateParamsOverrides {
            target_chain_forms: Some(SuiteChainFormsIdentifier::Evm),
            non_inclusion_proof: Some(Some(&non_inc)),
            ..PreBindingGateParamsOverrides::default()
        },
    ));
    let r_bound = evaluate_pre_binding_gate(build_pre_binding_gate_params(
        &pq_ref,
        PreBindingGateParamsOverrides {
            binding_status_at_backup: Some(RecoveryBundleBindingStatus::BoundAtExport),
            non_inclusion_proof: Some(Some(&non_inc)),
            ..PreBindingGateParamsOverrides::default()
        },
    ));
    let r_inc = evaluate_pre_binding_gate(build_pre_binding_gate_params(
        &pq_ref,
        PreBindingGateParamsOverrides {
            non_inclusion_proof: Some(Some(&inc)),
            ..PreBindingGateParamsOverrides::default()
        },
    ));
    let r_no_confirm = evaluate_pre_binding_gate(build_pre_binding_gate_params(
        &pq_ref,
        PreBindingGateParamsOverrides {
            non_inclusion_proof: Some(Some(&non_inc)),
            high_friction_confirmed: Some(false),
            ..PreBindingGateParamsOverrides::default()
        },
    ));
    let r_no_xa02 = evaluate_pre_binding_gate(build_pre_binding_gate_params(
        &pq_ref,
        PreBindingGateParamsOverrides {
            non_inclusion_proof: Some(Some(&non_inc)),
            xa02_presence_confirmed: Some(false),
            ..PreBindingGateParamsOverrides::default()
        },
    ));
    let r_ok = evaluate_pre_binding_gate(build_pre_binding_gate_params(
        &pq_ref,
        PreBindingGateParamsOverrides {
            non_inclusion_proof: Some(Some(&non_inc)),
            ..PreBindingGateParamsOverrides::default()
        },
    ));

    // Assert
    assert_eq!(
        r_base,
        Err(IdentityLifecycleError::RestoreFsm(
            RestoreFsmRefusal::PreBindingGateRefused {
                chain_forms: SuiteChainFormsIdentifier::Evm,
            }
        ))
    );
    assert_eq!(
        r_bound,
        Err(IdentityLifecycleError::RestoreFsm(
            RestoreFsmRefusal::PreBindingGateRefused {
                chain_forms: SuiteChainFormsIdentifier::ChainPq,
            }
        ))
    );
    assert_eq!(
        r_inc,
        Err(IdentityLifecycleError::RestoreFsm(
            RestoreFsmRefusal::PreBindingGateRefused {
                chain_forms: SuiteChainFormsIdentifier::ChainPq,
            }
        ))
    );
    assert_eq!(
        r_no_confirm,
        Err(IdentityLifecycleError::RestoreFsm(
            RestoreFsmRefusal::PreBindingGateRefused {
                chain_forms: SuiteChainFormsIdentifier::ChainPq,
            }
        ))
    );
    assert_eq!(
        r_no_xa02,
        Err(IdentityLifecycleError::RestoreFsm(
            RestoreFsmRefusal::PreBindingGateRefused {
                chain_forms: SuiteChainFormsIdentifier::ChainPq,
            }
        ))
    );
    assert_eq!(r_ok, Ok(PreBindingGateDecision::AdmitUnboundChainPqRestore));
} // pre_binding_gate_enforces_base_fail_closed_and_chain_pq_non_inclusion

/// Covers: `LC-13`, `IW-05`, `BRANCH-SIGNER-AUDIT-LAST-CONTROL-BRANCH-PROTECTED`, `BRANCH-SIGNER-AUDIT-REPORT-EMITTED`
/// Contract: `audit_active_device_signers` refuses revoking the last active `ControlBranch` signer, flags non-primary active signers preserving encounter order with zero duplicates, and always sets `compromise_disclosure_required = true`.
/// Arrange: a `ChainAccountStateView` with one primary active control signer and one secondary active non-control signer.
/// Act: audit with empty revocations, with secondary revocation requested, and with primary control signer revocation requested.
/// Assert: revoking the last control signer returns `Err(LastControlBranchProtected)`; valid audits emit `RevocableSignersFlagged` with encounter-order secondary commitment and `compromise_disclosure_required == true`.
#[test]
fn active_signer_audit_protects_last_control_branch_and_flags_revocable_signers() {
    // Arrange
    let primary_hk =
        build_handshake_key_commitment(HandshakeKeyCommitmentConstructorParamsOverrides {
            form_descriptor: Some(
                HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            ),
            view: Some(HandshakeKeyCommitmentView {
                scheme_id: SignatureSchemeId::MlDsa87,
                commitment: [0x11_u8; BYTES64_IDENTIFIER_BYTES],
            }),
        });
    let secondary_hk =
        build_handshake_key_commitment(HandshakeKeyCommitmentConstructorParamsOverrides {
            form_descriptor: Some(
                HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            ),
            view: Some(HandshakeKeyCommitmentView {
                scheme_id: SignatureSchemeId::MlDsa87,
                commitment: [0x22_u8; BYTES64_IDENTIFIER_BYTES],
            }),
        });
    let primary_entry = build_account_device_signer_entry(AccountDeviceSignerEntryOverrides {
        scheme_id: Some(SignatureSchemeId::MlDsa87),
        handshake_key_commitment: Some(primary_hk.clone()),
        has_control_branch_permission: Some(true),
        has_pq_rotation_authority: Some(true),
        revoked_at_unix_seconds: Some(None),
        ..AccountDeviceSignerEntryOverrides::default()
    });
    let secondary_entry = build_account_device_signer_entry(AccountDeviceSignerEntryOverrides {
        scheme_id: Some(SignatureSchemeId::MlDsa87),
        handshake_key_commitment: Some(secondary_hk.clone()),
        has_control_branch_permission: Some(false),
        has_pq_rotation_authority: Some(false),
        revoked_at_unix_seconds: Some(None),
        ..AccountDeviceSignerEntryOverrides::default()
    });
    let account_state = build_chain_account_state_view(ChainAccountStateViewOverrides {
        primary_handshake_key: Some(primary_hk.clone()),
        device_signers: Some(vec![primary_entry, secondary_entry]),
        ..ChainAccountStateViewOverrides::default()
    });
    let revoke_primary = [primary_hk];
    let revoke_secondary_dup = [secondary_hk.clone(), secondary_hk.clone()];

    // Act
    let lockout = audit_active_device_signers(ActiveSignerAuditParams {
        account_state: &account_state,
        requested_revocation_commitments: &revoke_primary,
    });
    let flagged = audit_active_device_signers(ActiveSignerAuditParams {
        account_state: &account_state,
        requested_revocation_commitments: &revoke_secondary_dup,
    });

    // Assert
    assert_eq!(
        lockout,
        Err(IdentityLifecycleError::RestoreFsm(
            RestoreFsmRefusal::LastControlBranchProtected
        ))
    );
    let report = match flagged {
        Ok(r) => r,
        Err(err) => panic!("expected Ok audit report, got {err}"),
    };
    assert_eq!(
        report.disposition,
        RestoreSignerAuditDisposition::RevocableSignersFlagged
    );
    assert_eq!(report.active_signer_count, 2_usize);
    assert_eq!(report.active_control_branch_count, 1_usize);
    assert_eq!(
        report.remaining_control_branch_count_after_revocations,
        1_usize
    );
    assert_eq!(report.revocable_signer_commitments, vec![secondary_hk]);
    assert!(report.compromise_disclosure_required);
} // active_signer_audit_protects_last_control_branch_and_flags_revocable_signers
