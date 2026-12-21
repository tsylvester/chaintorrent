//! Unit tests for `ICasPort::invoke` outer refusal states, execution-context/pre-decode/acceptance gating, product receipt decoding, and `"cas_substitute_invoke"` `tracing` telemetry.

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::TestRunner;
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, arb_malformed_deployment_id,
};
use protocol_products::merkle_commitment::{
    MerkleCodecKind, MerkleOutboardForm, MerkleRootForm, MerkleVerifiedSliceForm,
    arb_malformed_merkle_outboard_product, arb_malformed_merkle_root_product,
    arb_malformed_merkle_verified_slice_product,
};

use crate::declaration::{
    CasCiphertextIsolationForm, CasEvictionFormDescriptor, CasFinalityMode,
    CasHitAccessBoundaryForm, CasIdentifier, CasInputSlotName, CasOperationKind,
    CasPinFormDescriptor, CasQuotaFormDescriptor, CasReadOnlyOperationKind, CasSymlinkPolicyForm,
};
use crate::error::{
    CasDisposition, CasError, CasErrorRecoverySplit, CasPreEffectDisposition,
    CasPreEffectRefusalErrorParams, CasReadOnlyResumeRefusalErrorParams, CasRefusalDetail,
    CasTicketEligibleRefusalDetail,
};
use crate::port::{
    CasCallPayload, CasCommitArtifactInput, CasCommitProvenanceInput, CasInvocationEnvelope,
    CasOperationInput, CasPortParams, CasProjectPinSlot, ICasPort,
};

use super::interface::{
    CasSubstituteMemberError, CasSubstituteState, InspectCasSubstituteSnapshotParams,
    InspectCasSubstituteSnapshotPayload, TransitionCasSubstituteStateParams,
    TransitionCasSubstituteStatePayload,
};
use super::mock::{CasPortSubstituteConstructorParamsOverrides, build_cas_port_substitute};
use super::test::{
    corpus_fixtures, invoke_with_telemetry, make_commit_input, make_fresh_payload, make_plan,
    make_public_ticket, make_stage_key, poll_ready,
};

/// Covers: PR-04, XA-03, BRANCH-INVOKE-OUTER-PRE-CUSTODY-BACKEND-OFFLINE, BRANCH-INVOKE-OUTER-PRE-CUSTODY-POLICY-DENIED
/// Contract: PreCustodyBackendOffline returns PreEffectFailure with StorageBackendOffline and PreCustodyPolicyDenied returns ValueRefusal with AdapterPolicyRejected; both recover SingleUseWrapper by move with zero state mutation and emit "cas_substitute_invoke" telemetry.
/// Arrange: substitute in PreCustodyBackendOffline then transitioned to PreCustodyPolicyDenied, plus a valid CommitArtifact payload carrying a PublicUnscoped SingleUseWrapper.
/// Act: invoke through &dyn ICasPort under invoke_with_telemetry in both outer states.
/// Assert: exact disposition, downcast CasSubstituteMemberError, constant-time equal recovered ticket, zero retained artifacts, and "cas_substitute_invoke" span attributes present.
#[test]
fn invoke_outer_pre_custody_backend_offline_and_policy_denied_recover_ticket_and_emit_span() {
    // Arrange
    let fixture = corpus_fixtures()
        .into_iter()
        .find(|f| f.codec_kind == MerkleCodecKind::FieldFrame && f.tarball_byte_length == 4_096)
        .expect("4096-byte FieldFrame fixture");
    let sub = build_cas_port_substitute(CasPortSubstituteConstructorParamsOverrides {
        initial_state: Some(CasSubstituteState::PreCustodyBackendOffline),
        ..Default::default()
    });
    let plan = make_plan(
        CasOperationKind::CommitArtifact,
        Some(CasFinalityMode::Resumable),
        CasQuotaFormDescriptor::UnboundedRetention,
        CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning,
    );
    let expected_ticket = make_public_ticket(b"outer-offline-ticket");

    // Act
    let captured_offline = invoke_with_telemetry(
        &sub,
        CasPortParams { plan_params: plan },
        make_fresh_payload(
            IdempotencyScopeKind::StageExecution,
            0x11,
            make_commit_input(
                &fixture,
                None,
                CasProjectPinSlot {
                    pin_form: CasPinFormDescriptor::Unpinned,
                    project_pin_id: None,
                },
            ),
            Some(make_public_ticket(b"outer-offline-ticket")),
        ),
    );
    let _ = sub.transition_service_state(
        TransitionCasSubstituteStateParams {
            target_state: CasSubstituteState::PreCustodyPolicyDenied,
        },
        TransitionCasSubstituteStatePayload,
    );
    let expected_policy_ticket = make_public_ticket(b"outer-policy-ticket");
    let captured_policy = invoke_with_telemetry(
        &sub,
        CasPortParams { plan_params: plan },
        make_fresh_payload(
            IdempotencyScopeKind::StageExecution,
            0x12,
            make_commit_input(
                &fixture,
                None,
                CasProjectPinSlot {
                    pin_form: CasPinFormDescriptor::Unpinned,
                    project_pin_id: None,
                },
            ),
            Some(make_public_ticket(b"outer-policy-ticket")),
        ),
    );
    let snap = sub.inspect_snapshot(
        InspectCasSubstituteSnapshotParams {
            target_root_filter: None,
        },
        InspectCasSubstituteSnapshotPayload,
    );

    // Assert
    let offline_err = captured_offline.value.expect_err("offline must fail");
    assert_eq!(offline_err.disposition(), CasDisposition::PreEffectFailure);
    assert_eq!(
        offline_err.downcast_member_source::<CasSubstituteMemberError>(),
        Some(&CasSubstituteMemberError::StorageBackendOffline {
            operation: CasOperationKind::CommitArtifact,
        })
    );
    let split_offline = offline_err.into_recovery_split();
    assert_eq!(
        split_offline.unconsumed_single_use_ticket,
        Some(expected_ticket)
    );
    assert!(
        captured_offline
            .telemetry
            .spans
            .iter()
            .any(|s| s.name == "cas_substitute_invoke"
                && s.fields.get("substitute_state").map(String::as_str)
                    == Some("pre_custody_backend_offline"))
    );
    assert!(!captured_offline.telemetry.events.is_empty());

    let policy_err = captured_policy.value.expect_err("policy denied must fail");
    assert_eq!(policy_err.disposition(), CasDisposition::ValueRefusal);
    assert_eq!(
        policy_err.downcast_member_source::<CasSubstituteMemberError>(),
        Some(&CasSubstituteMemberError::AdapterPolicyRejected {
            operation: CasOperationKind::CommitArtifact,
        })
    );
    assert_eq!(
        policy_err
            .into_recovery_split()
            .unconsumed_single_use_ticket,
        Some(expected_policy_ticket)
    );
    assert_eq!(snap.finalized_artifact_count, 0);
    assert_eq!(snap.provisional_artifact_count, 0);
    assert_eq!(snap.settled_stage_key_count, 0);
} // invoke_outer_pre_custody_backend_offline_and_policy_denied_recover_ticket_and_emit_span

/// Covers: PR-04, PR-05, PR-06, BRANCH-INVOKE-CONTEXT-PRE-DECODE-OR-ACCEPTANCE-REFUSAL
/// Contract: SagaRun keys, read-only ResumeByKey, secret-backed single-use tickets, empty commit slices, and policy violations are refused pre-effect as ValueRefusal with exact ticket move recovery.
/// Arrange: Healthy substitute and payloads triggering SagaRun scope, ServeHit ResumeByKey, secret single-use ticket, empty tarball_slices, and SymlinksPermitted policy violation.
/// Act: invoke each case through ICasPort::invoke.
/// Assert: each call matches the whole expected ValueRefusal CasError (operation, Filesystem member, and exact CasRefusalDetail), emits MAX_CAS_COMMIT_SLICE_COUNT on empty slices, and recovers the supplied SingleUseWrapper intact via into_recovery_split.
#[test]
fn invoke_refuses_invalid_context_pre_decode_and_acceptance_with_ticket_recovery() {
    // Arrange
    let fixture = corpus_fixtures()
        .into_iter()
        .find(|f| f.codec_kind == MerkleCodecKind::FieldFrame && f.tarball_byte_length == 4_096)
        .expect("4096-byte FieldFrame fixture");
    let sub = build_cas_port_substitute(Default::default());
    let commit_plan = make_plan(
        CasOperationKind::CommitArtifact,
        Some(CasFinalityMode::Resumable),
        CasQuotaFormDescriptor::UnboundedRetention,
        CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning,
    );
    let serve_plan = make_plan(
        CasOperationKind::ServeHit,
        None,
        CasQuotaFormDescriptor::UnboundedRetention,
        CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning,
    );
    let secret_form = SecretFormDescriptor::HolderSeed {
        declared_byte_length: 16,
    };
    let secret_ticket = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::Unscoped { secret_form }),
        material: None,
    });
    let expected_secret_ticket =
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::Unscoped { secret_form }),
            material: None,
        });
    let mut bad_policy_plan = commit_plan;
    bad_policy_plan.symlink_policy = CasSymlinkPolicyForm::SymlinksPermitted;
    let saga_ticket = make_public_ticket(b"saga-scope-ticket");
    let empty_slices_ticket = make_public_ticket(b"empty-slices-ticket");
    let policy_ticket = make_public_ticket(b"policy-accept-ticket");

    // Act
    let saga_err = poll_ready(sub.invoke(
        CasPortParams {
            plan_params: commit_plan,
        },
        make_fresh_payload(
            IdempotencyScopeKind::SagaRun,
            0x21,
            make_commit_input(
                &fixture,
                None,
                CasProjectPinSlot {
                    pin_form: CasPinFormDescriptor::Unpinned,
                    project_pin_id: None,
                },
            ),
            Some(make_public_ticket(b"saga-scope-ticket")),
        ),
    ))
    .expect_err("SagaRun refused");
    let ro_resume_err = poll_ready(sub.invoke(
        CasPortParams {
            plan_params: serve_plan,
        },
        CasCallPayload {
            idempotency_key: make_stage_key(IdempotencyScopeKind::StageExecution, 0x22),
            recovery_fencing_token: None,
            envelope: CasInvocationEnvelope::ResumeByKey,
        },
    ))
    .expect_err("read-only ResumeByKey refused");
    let secret_err = poll_ready(sub.invoke(
        CasPortParams {
            plan_params: commit_plan,
        },
        make_fresh_payload(
            IdempotencyScopeKind::StageExecution,
            0x23,
            make_commit_input(
                &fixture,
                None,
                CasProjectPinSlot {
                    pin_form: CasPinFormDescriptor::Unpinned,
                    project_pin_id: None,
                },
            ),
            Some(secret_ticket),
        ),
    ))
    .expect_err("secret single-use ticket refused");
    let empty_slices_cap = invoke_with_telemetry(
        &sub,
        CasPortParams {
            plan_params: commit_plan,
        },
        make_fresh_payload(
            IdempotencyScopeKind::StageExecution,
            0x25,
            CasOperationInput::CommitArtifact(CasCommitArtifactInput {
                target_root: fixture.target_root.clone(),
                tarball_outboard: fixture.tarball_outboard.clone(),
                tarball_slices: Vec::new(),
                commit_provenance: CasCommitProvenanceInput::PublicUpstreamIngest,
                pin_slot: CasProjectPinSlot {
                    pin_form: CasPinFormDescriptor::Unpinned,
                    project_pin_id: None,
                },
            }),
            Some(make_public_ticket(b"empty-slices-ticket")),
        ),
    );
    let policy_err = poll_ready(sub.invoke(
        CasPortParams {
            plan_params: bad_policy_plan,
        },
        make_fresh_payload(
            IdempotencyScopeKind::StageExecution,
            0x24,
            make_commit_input(
                &fixture,
                None,
                CasProjectPinSlot {
                    pin_form: CasPinFormDescriptor::Unpinned,
                    project_pin_id: None,
                },
            ),
            Some(make_public_ticket(b"policy-accept-ticket")),
        ),
    ))
    .expect_err("symlink policy violation refused");

    // Assert
    assert_eq!(
        saga_err.into_recovery_split(),
        CasErrorRecoverySplit {
            error: CasError::from_pre_effect_refusal(CasPreEffectRefusalErrorParams {
                disposition: CasPreEffectDisposition::ValueRefusal,
                operation: CasOperationKind::CommitArtifact,
                member: Some(CasIdentifier::Filesystem),
                detail: CasTicketEligibleRefusalDetail::InvalidIdempotencyScope {
                    actual_scope: IdempotencyScopeKind::SagaRun,
                },
                unconsumed_single_use_ticket: None,
            }),
            unconsumed_single_use_ticket: Some(saga_ticket),
        }
    );
    assert_eq!(
        ro_resume_err,
        CasError::from_read_only_resume_refusal(CasReadOnlyResumeRefusalErrorParams {
            disposition: CasPreEffectDisposition::ValueRefusal,
            operation: CasReadOnlyOperationKind::ServeHit,
            member: Some(CasIdentifier::Filesystem),
        })
    );
    assert_eq!(
        secret_err.into_recovery_split(),
        CasErrorRecoverySplit {
            error: CasError::from_pre_effect_refusal(CasPreEffectRefusalErrorParams {
                disposition: CasPreEffectDisposition::ValueRefusal,
                operation: CasOperationKind::CommitArtifact,
                member: Some(CasIdentifier::Filesystem),
                detail: CasTicketEligibleRefusalDetail::SecretMaterialForbiddenInPlaintextCas {
                    secret_form,
                },
                unconsumed_single_use_ticket: None,
            }),
            unconsumed_single_use_ticket: Some(expected_secret_ticket),
        }
    );
    let empty_slices_err = empty_slices_cap
        .value
        .expect_err("empty tarball slices refused");
    assert_eq!(
        empty_slices_err.into_recovery_split(),
        CasErrorRecoverySplit {
            error: CasError::from_pre_effect_refusal(CasPreEffectRefusalErrorParams {
                disposition: CasPreEffectDisposition::ValueRefusal,
                operation: CasOperationKind::CommitArtifact,
                member: Some(CasIdentifier::Filesystem),
                detail: CasTicketEligibleRefusalDetail::ReceiptFormRefusal {
                    expected_slot: CasInputSlotName::TarballVerifiedSlice,
                },
                unconsumed_single_use_ticket: None,
            }),
            unconsumed_single_use_ticket: Some(empty_slices_ticket),
        }
    );
    assert!(empty_slices_cap.telemetry.events.iter().any(|ev| {
        ev.fields.get("setting").map(String::as_str) == Some("MAX_CAS_COMMIT_SLICE_COUNT")
    }));
    assert_eq!(
        policy_err.into_recovery_split(),
        CasErrorRecoverySplit {
            error: CasError::from_pre_effect_refusal(CasPreEffectRefusalErrorParams {
                disposition: CasPreEffectDisposition::ValueRefusal,
                operation: CasOperationKind::CommitArtifact,
                member: Some(CasIdentifier::Filesystem),
                detail: CasTicketEligibleRefusalDetail::PolicyViolation {
                    symlink_policy: CasSymlinkPolicyForm::SymlinksPermitted,
                    ciphertext_isolation:
                        CasCiphertextIsolationForm::IndependentFromSeedHostObligations,
                    hit_access_boundary: CasHitAccessBoundaryForm::LocalRetainedZeroRemoteZeroAuth,
                },
                unconsumed_single_use_ticket: None,
            }),
            unconsumed_single_use_ticket: Some(policy_ticket),
        }
    );
} // invoke_refuses_invalid_context_pre_decode_and_acceptance_with_ticket_recovery

/// Covers: PR-04, PR-05, PR-06, BRANCH-INVOKE-PRODUCT-RECEIPT-DECODE-OR-FINGERPRINT-REFUSAL
/// Contract: Malformed MerkleRootProduct, MerkleOutboardProduct, MerkleVerifiedSliceProduct, and DeploymentId encodings fail pre-effect as ValueRefusal with ReceiptFormRefusal or DeploymentProvenanceRefusal and move-recover the ticket intact.
/// Arrange: Healthy substitute and corrupted product encodings for target_root, tarball_outboard, tarball_slices, and AuthorizedCiphertextDecryption DeploymentId.
/// Act: invoke each malformed input carrying a PublicUnscoped SingleUseWrapper.
/// Assert: each returns ValueRefusal with exact refusal detail and constant-time equal recovered ticket.
#[test]
fn invoke_refuses_malformed_product_receipts_ahead_of_ticket_consumption() {
    // Arrange
    let fixture = corpus_fixtures()
        .into_iter()
        .find(|f| f.codec_kind == MerkleCodecKind::FieldFrame && f.tarball_byte_length == 4_096)
        .expect("4096-byte FieldFrame fixture");
    let sub = build_cas_port_substitute(Default::default());
    let commit_plan = make_plan(
        CasOperationKind::CommitArtifact,
        Some(CasFinalityMode::Resumable),
        CasQuotaFormDescriptor::UnboundedRetention,
        CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning,
    );
    let mut runner = TestRunner::deterministic();
    let corrupt_root = arb_malformed_merkle_root_product(MerkleRootForm::PlaintextPublic {
        codec_kind: MerkleCodecKind::FieldFrame,
    })
    .new_tree(&mut runner)
    .expect("malformed root tree")
    .current();
    let corrupt_outboard =
        arb_malformed_merkle_outboard_product(MerkleOutboardForm::PlaintextPublic {
            codec_kind: MerkleCodecKind::FieldFrame,
        })
        .new_tree(&mut runner)
        .expect("malformed outboard tree")
        .current();
    let corrupt_slice =
        arb_malformed_merkle_verified_slice_product(MerkleVerifiedSliceForm::PlaintextPublic {
            codec_kind: MerkleCodecKind::FieldFrame,
        })
        .new_tree(&mut runner)
        .expect("malformed slice tree")
        .current();
    let bad_dep = arb_malformed_deployment_id(DeploymentIdFormDescriptor::CanonicalBytes64)
        .new_tree(&mut runner)
        .expect("malformed deployment id tree")
        .current();
    let root_ticket = make_public_ticket(b"corrupt-root-ticket");

    // Act
    let root_err = poll_ready(sub.invoke(
        CasPortParams {
            plan_params: commit_plan,
        },
        make_fresh_payload(
            IdempotencyScopeKind::StageExecution,
            0x31,
            CasOperationInput::CommitArtifact(CasCommitArtifactInput {
                target_root: corrupt_root,
                tarball_outboard: fixture.tarball_outboard.clone(),
                tarball_slices: fixture.tarball_slices.clone(),
                commit_provenance: CasCommitProvenanceInput::PublicUpstreamIngest,
                pin_slot: CasProjectPinSlot {
                    pin_form: CasPinFormDescriptor::Unpinned,
                    project_pin_id: None,
                },
            }),
            Some(make_public_ticket(b"corrupt-root-ticket")),
        ),
    ))
    .expect_err("corrupt root refused");
    let outboard_err = poll_ready(sub.invoke(
        CasPortParams {
            plan_params: commit_plan,
        },
        make_fresh_payload(
            IdempotencyScopeKind::StageExecution,
            0x32,
            CasOperationInput::CommitArtifact(CasCommitArtifactInput {
                target_root: fixture.target_root.clone(),
                tarball_outboard: corrupt_outboard,
                tarball_slices: fixture.tarball_slices.clone(),
                commit_provenance: CasCommitProvenanceInput::PublicUpstreamIngest,
                pin_slot: CasProjectPinSlot {
                    pin_form: CasPinFormDescriptor::Unpinned,
                    project_pin_id: None,
                },
            }),
            Some(make_public_ticket(b"corrupt-outboard-ticket")),
        ),
    ))
    .expect_err("corrupt outboard refused");
    let slice_err = poll_ready(sub.invoke(
        CasPortParams {
            plan_params: commit_plan,
        },
        make_fresh_payload(
            IdempotencyScopeKind::StageExecution,
            0x33,
            CasOperationInput::CommitArtifact(CasCommitArtifactInput {
                target_root: fixture.target_root.clone(),
                tarball_outboard: fixture.tarball_outboard.clone(),
                tarball_slices: vec![corrupt_slice],
                commit_provenance: CasCommitProvenanceInput::PublicUpstreamIngest,
                pin_slot: CasProjectPinSlot {
                    pin_form: CasPinFormDescriptor::Unpinned,
                    project_pin_id: None,
                },
            }),
            Some(make_public_ticket(b"corrupt-slice-ticket")),
        ),
    ))
    .expect_err("corrupt slice refused");
    let dep_err = poll_ready(sub.invoke(
        CasPortParams {
            plan_params: commit_plan,
        },
        make_fresh_payload(
            IdempotencyScopeKind::StageExecution,
            0x34,
            CasOperationInput::CommitArtifact(CasCommitArtifactInput {
                target_root: fixture.target_root.clone(),
                tarball_outboard: fixture.tarball_outboard.clone(),
                tarball_slices: fixture.tarball_slices.clone(),
                commit_provenance: CasCommitProvenanceInput::AuthorizedCiphertextDecryption {
                    deployment_id: bad_dep,
                    reauthorizable_after_eviction: true,
                },
                pin_slot: CasProjectPinSlot {
                    pin_form: CasPinFormDescriptor::Unpinned,
                    project_pin_id: None,
                },
            }),
            Some(make_public_ticket(b"corrupt-dep-ticket")),
        ),
    ))
    .expect_err("corrupt deployment id refused");

    // Assert
    assert_eq!(root_err.disposition(), CasDisposition::ValueRefusal);
    assert_eq!(
        root_err.refusal_detail(),
        Some(&CasRefusalDetail::ReceiptFormRefusal {
            expected_slot: CasInputSlotName::TargetRoot,
        })
    );
    assert_eq!(
        root_err.into_recovery_split().unconsumed_single_use_ticket,
        Some(root_ticket)
    );
    assert_eq!(outboard_err.disposition(), CasDisposition::ValueRefusal);
    assert_eq!(
        outboard_err.refusal_detail(),
        Some(&CasRefusalDetail::ReceiptFormRefusal {
            expected_slot: CasInputSlotName::TarballOutboard,
        })
    );
    assert_eq!(
        outboard_err
            .into_recovery_split()
            .unconsumed_single_use_ticket,
        Some(make_public_ticket(b"corrupt-outboard-ticket"))
    );
    assert_eq!(slice_err.disposition(), CasDisposition::ValueRefusal);
    assert_eq!(
        slice_err.refusal_detail(),
        Some(&CasRefusalDetail::ReceiptFormRefusal {
            expected_slot: CasInputSlotName::TarballVerifiedSlice,
        })
    );
    assert_eq!(
        slice_err.into_recovery_split().unconsumed_single_use_ticket,
        Some(make_public_ticket(b"corrupt-slice-ticket"))
    );
    assert_eq!(dep_err.disposition(), CasDisposition::ValueRefusal);
    assert_eq!(
        dep_err.refusal_detail(),
        Some(&CasRefusalDetail::DeploymentProvenanceRefusal {
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        })
    );
    assert_eq!(
        dep_err.into_recovery_split().unconsumed_single_use_ticket,
        Some(make_public_ticket(b"corrupt-dep-ticket"))
    );
} // invoke_refuses_malformed_product_receipts_ahead_of_ticket_consumption
