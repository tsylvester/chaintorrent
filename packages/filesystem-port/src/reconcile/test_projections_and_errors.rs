//! Unit tests for directive and success-return projections, secret-free metadata-only formatting, and `test-support` builders and function mock in [`super`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, OutputSlotCustodyMode, build_fencing_token, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};
use idempotency_store_port::declaration::{
    SingleUseCustodySlotForm, SingleUseCustodySlotOverrides, SingleUseCustodyValue,
    build_single_use_custody_slot,
};
use idempotency_store_port::error::RecoveredSingleUseInputs;

use crate::declaration::{
    AtomicTargetReplacementPolicy, FilesystemIdentifier, FilesystemOperationKind,
    FilesystemOutputFormDescriptor, StagingTempKeyDescriptorOverrides,
    build_filesystem_declaration, build_staging_temp_key_descriptor,
};
use crate::port::{
    CompensableRollbackMode, FilesystemPortCallFuture, FilesystemPortCallParams,
    FilesystemPortCallPayload, FilesystemResumeOperationDirective, IFilesystemPort,
};

use super::test::poll_ready;
use super::{
    FilesystemNoEffectSettlementPolicy, FilesystemReconcileDirective,
    FilesystemReconcileOutcomeKind, FilesystemReconcileRegisteredMember,
    FilesystemReconcileRegisteredMemberOverrides, FilesystemReconciledCommitOutcomeOverrides,
    FilesystemSettledNoEffectOutcomeOverrides, FilesystemSettledReplayOutcomeOverrides,
    FilesystemTargetProbeState, FilesystemTargetProbeSummaryOverrides,
    ReconcileFilesystemStageDepsOverrides, ReconcileFilesystemStageFn,
    ReconcileFilesystemStageParamsOverrides, ReconcileFilesystemStagePayloadOverrides,
    ReconcileFilesystemStageSuccessReturn, build_filesystem_reconcile_registered_member,
    build_filesystem_reconciled_commit_outcome, build_filesystem_settled_no_effect_outcome,
    build_filesystem_settled_replay_outcome, build_filesystem_target_probe_summary,
    build_reconcile_filesystem_stage_deps, build_reconcile_filesystem_stage_params,
    build_reconcile_filesystem_stage_payload, mock_reconcile_filesystem_stage,
};

struct OpaqueSecretSentinelPort {
    private_sentinel: &'static str,
}

impl IFilesystemPort for OpaqueSecretSentinelPort {
    fn invoke<'a>(
        &'a self,
        _params: FilesystemPortCallParams,
        _payload: FilesystemPortCallPayload,
    ) -> FilesystemPortCallFuture<'a> {
        let _ = self.private_sentinel;
        unreachable!("unused in formatting test")
    }
}

/// Covers: XA-03@v2, BRANCH-DIRECTIVE-OPERATION-AND-RESUME-PROJECTION
/// Contract: FilesystemReconcileDirective projects all five mutating variants onto exact FilesystemOperationKind and FilesystemResumeOperationDirective values, selecting optional_override_staging_key when Some and derived_prior_staging_key when None.
/// Arrange: all five FilesystemReconcileDirective variants (including AtomicWrite with None and Some override staging key) plus distinct derived and override StagingTempKeyDescriptors.
/// Act: invoke operation_kind() and into_resume_directive() on every variant.
/// Assert: every operation_kind and resulting FilesystemResumeOperationDirective matches its expected closed variant verbatim.
#[test]
fn directive_projects_all_five_operations_and_staging_key_selection() {
    // Arrange
    let derived = build_staging_temp_key_descriptor(Default::default());
    let override_key = build_staging_temp_key_descriptor(StagingTempKeyDescriptorOverrides {
        fencing_token: Some(FencingToken::initial().advance().expect("token 2")),
        ..Default::default()
    });
    let prov_key = build_staging_temp_key_descriptor(StagingTempKeyDescriptorOverrides {
        fencing_token: Some(
            FencingToken::initial()
                .advance()
                .expect("token 2")
                .advance()
                .expect("token 3"),
        ),
        ..Default::default()
    });

    let cases = [
        (
            FilesystemReconcileDirective::EnsureDirectory,
            FilesystemOperationKind::EnsureScopedDirectory,
            FilesystemResumeOperationDirective::EnsureDirectory,
        ),
        (
            FilesystemReconcileDirective::AtomicWrite {
                replacement_policy: AtomicTargetReplacementPolicy::CreateOrIdempotentMatch,
                settled_output_custody: OutputSlotCustodyMode::PublicMultiUse,
                optional_expected_byte_length: Some(64),
                optional_override_staging_key: None,
            },
            FilesystemOperationKind::AtomicTempThenRenameWrite,
            FilesystemResumeOperationDirective::AtomicWrite {
                prior_staging_key: derived.clone(),
                replacement_policy: AtomicTargetReplacementPolicy::CreateOrIdempotentMatch,
                settled_output_custody: OutputSlotCustodyMode::PublicMultiUse,
                optional_expected_byte_length: Some(64),
            },
        ),
        (
            FilesystemReconcileDirective::AtomicWrite {
                replacement_policy: AtomicTargetReplacementPolicy::ProvisionalBackupSwap,
                settled_output_custody: OutputSlotCustodyMode::EncryptedMultiUse,
                optional_expected_byte_length: None,
                optional_override_staging_key: Some(override_key.clone()),
            },
            FilesystemOperationKind::AtomicTempThenRenameWrite,
            FilesystemResumeOperationDirective::AtomicWrite {
                prior_staging_key: override_key,
                replacement_policy: AtomicTargetReplacementPolicy::ProvisionalBackupSwap,
                settled_output_custody: OutputSlotCustodyMode::EncryptedMultiUse,
                optional_expected_byte_length: None,
            },
        ),
        (
            FilesystemReconcileDirective::FinalizeProvisional {
                provisional_staging_key: prov_key.clone(),
            },
            FilesystemOperationKind::FinalizeProvisionalWrite,
            FilesystemResumeOperationDirective::FinalizeProvisional {
                provisional_staging_key: prov_key.clone(),
            },
        ),
        (
            FilesystemReconcileDirective::CompensateProvisional {
                provisional_staging_key: prov_key.clone(),
                rollback_mode: CompensableRollbackMode::RestoreProvisionalBackup,
            },
            FilesystemOperationKind::CompensateProvisionalWrite,
            FilesystemResumeOperationDirective::CompensateProvisional {
                provisional_staging_key: prov_key,
                rollback_mode: CompensableRollbackMode::RestoreProvisionalBackup,
            },
        ),
        (
            FilesystemReconcileDirective::RemoveEntry,
            FilesystemOperationKind::RemoveScopedEntry,
            FilesystemResumeOperationDirective::RemoveEntry,
        ),
    ];

    // Act & Assert
    for (directive, expected_op, expected_resume) in cases {
        assert_eq!(directive.operation_kind(), expected_op);
        assert_eq!(
            directive.into_resume_directive(derived.clone()),
            expected_resume
        );
    }
} // directive_projects_all_five_operations_and_staging_key_selection

/// Covers: XA-03@v2, BRANCH-SUCCESS-RETURN-OUTCOME-AND-PROBE-PROJECTIONS, BRANCH-REGISTERED-MEMBER-AND-OUTCOME-METADATA-ONLY-DEBUG
/// Contract: ReconcileFilesystemStageSuccessReturn projects outcome_kind, stage_key, and target_probe_state across all three arms, and Debug/Display on registered members and outcome types emit metadata and form descriptors only without leaking private adapter sentinels or raw secret bytes.
/// Arrange: an OpaqueSecretSentinelPort registered member plus AlreadySettledReplay, ReconciledCommitted (ObservedPresent), and SettledNoEffect (ObservedAbsent carrying a raw secret sentinel inside released_unconsumed_inputs) outcomes.
/// Act: project outcome_kind, stage_key, and target_probe_state and format Debug and Display across all four types.
/// Assert: projections match every arm accurately and formatted outputs omit both the private adapter sentinel and the raw secret bytes.
#[test]
fn success_projections_and_metadata_only_formatting_never_leak_secrets() {
    // Arrange
    let secret_sentinel = b"RECONCILE_SECRET_MARKER_77AA";
    let secret_form = SecretFormDescriptor::IdentitySigningKey {
        declared_byte_length: secret_sentinel.len(),
    };
    let su_form = SingleUseFormDescriptor::AssetScoped { secret_form };
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(secret_form),
        secret_bytes: Some(secret_sentinel.to_vec()),
    });
    let wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(su_form),
        material: Some(SingleUseMaterial::Secret(secret)),
    });
    let slot = build_single_use_custody_slot(SingleUseCustodySlotOverrides {
        slot_index: Some(0),
        slot_form: Some(SingleUseCustodySlotForm::RawWrapper(su_form)),
        value: Some(SingleUseCustodyValue::RawWrapper(wrapper)),
    });
    let released = RecoveredSingleUseInputs::from_custody_slots(vec![slot]);

    let key = build_stage_idempotency_key(Default::default());
    let member = FilesystemReconcileRegisteredMember {
        declaration: build_filesystem_declaration(Default::default()),
        port: std::sync::Arc::new(OpaqueSecretSentinelPort {
            private_sentinel: "OPAQUE_ADAPTER_SECRET_88BB",
        }),
    };
    let replay = ReconcileFilesystemStageSuccessReturn::AlreadySettledReplay(Box::new(
        build_filesystem_settled_replay_outcome(FilesystemSettledReplayOutcomeOverrides {
            stage_key: Some(key),
            ..Default::default()
        }),
    ));
    let committed = ReconcileFilesystemStageSuccessReturn::ReconciledCommitted(Box::new(
        build_filesystem_reconciled_commit_outcome(FilesystemReconciledCommitOutcomeOverrides {
            stage_key: Some(key),
            target_probe: Some(build_filesystem_target_probe_summary(
                FilesystemTargetProbeSummaryOverrides {
                    probe_state: Some(FilesystemTargetProbeState::ObservedPresent),
                    ..Default::default()
                },
            )),
            ..Default::default()
        }),
    ));
    let no_effect_inner =
        build_filesystem_settled_no_effect_outcome(FilesystemSettledNoEffectOutcomeOverrides {
            stage_key: Some(key),
            target_probe: Some(build_filesystem_target_probe_summary(
                FilesystemTargetProbeSummaryOverrides {
                    probe_state: Some(FilesystemTargetProbeState::ObservedAbsent),
                    ..Default::default()
                },
            )),
            released_unconsumed_inputs: Some(released),
            ..Default::default()
        });
    let no_effect_display = format!("{no_effect_inner}");
    let no_effect_debug = format!("{no_effect_inner:?}");
    let no_effect =
        ReconcileFilesystemStageSuccessReturn::SettledNoEffect(Box::new(no_effect_inner));

    // Act
    let member_debug = format!("{member:?}");
    let replay_debug = format!("{replay:?}");
    let committed_debug = format!("{committed:?}");
    let no_effect_enum_debug = format!("{no_effect:?}");

    // Assert
    assert_eq!(
        replay.outcome_kind(),
        FilesystemReconcileOutcomeKind::AlreadySettledReplay
    );
    assert_eq!(replay.stage_key(), key);
    assert_eq!(
        replay.target_probe_state(),
        FilesystemTargetProbeState::NotProbed
    );
    assert_eq!(
        committed.outcome_kind(),
        FilesystemReconcileOutcomeKind::ReconciledCommitted
    );
    assert_eq!(committed.stage_key(), key);
    assert_eq!(
        committed.target_probe_state(),
        FilesystemTargetProbeState::ObservedPresent
    );
    assert_eq!(
        no_effect.outcome_kind(),
        FilesystemReconcileOutcomeKind::SettledNoEffect
    );
    assert_eq!(no_effect.stage_key(), key);
    assert_eq!(
        no_effect.target_probe_state(),
        FilesystemTargetProbeState::ObservedAbsent
    );
    assert!(member_debug.contains("FilesystemReconcileRegisteredMember"));
    assert!(!member_debug.contains("OPAQUE_ADAPTER_SECRET_88BB"));
    assert!(replay_debug.contains("AlreadySettledReplay"));
    assert!(committed_debug.contains("ReconciledCommitted"));
    assert!(no_effect_debug.contains("FilesystemSettledNoEffectOutcome"));
    assert!(no_effect_display.contains("observed_absent"));
    assert!(no_effect_enum_debug.contains("SettledNoEffect"));
    for rendered in [&no_effect_debug, &no_effect_display, &no_effect_enum_debug] {
        assert!(!rendered.contains("RECONCILE_SECRET_MARKER_77AA"));
    }
} // success_projections_and_metadata_only_formatting_never_leak_secrets

/// Covers: XA-03@v2, BRANCH-TEST-SUPPORT-RECONCILE-BUILDERS-AND-FUNCTION-MOCK
/// Contract: All eight test-support struct builders construct valid default and overridden values, and mock_reconcile_filesystem_stage matches ReconcileFilesystemStageFn returning AlreadySettledReplay aligned with params and payload.
/// Arrange: default and overridden builder inputs plus ReconcileFilesystemStageFn pointer to mock_reconcile_filesystem_stage.
/// Act: invoke every build_* builder and poll mock_reconcile_filesystem_stage.
/// Assert: every builder applies overrides cleanly and mock_reconcile_filesystem_stage resolves to Ok(AlreadySettledReplay) carrying payload.stage_key and stage_plan_params's output form.
#[test]
fn test_support_builders_and_function_mock_produce_valid_aligned_values() {
    // Arrange
    let port = std::sync::Arc::new(OpaqueSecretSentinelPort {
        private_sentinel: "UNUSED",
    });
    let member = build_filesystem_reconcile_registered_member(
        port,
        FilesystemReconcileRegisteredMemberOverrides {
            declaration: Some(build_filesystem_declaration(Default::default())),
        },
    );
    let deps =
        build_reconcile_filesystem_stage_deps(ReconcileFilesystemStageDepsOverrides::default());
    let params =
        build_reconcile_filesystem_stage_params(ReconcileFilesystemStageParamsOverrides::default());
    let payload =
        build_reconcile_filesystem_stage_payload(ReconcileFilesystemStagePayloadOverrides {
            no_effect_settlement_policy: Some(
                FilesystemNoEffectSettlementPolicy::SettleObservedNoEffectOnValueRefusal,
            ),
            ..Default::default()
        });
    let probe =
        build_filesystem_target_probe_summary(FilesystemTargetProbeSummaryOverrides::default());
    let replay_out =
        build_filesystem_settled_replay_outcome(FilesystemSettledReplayOutcomeOverrides {
            retention_expires_at_unix_millis: Some(1_700_000_099_000),
            ..Default::default()
        });
    let commit_out =
        build_filesystem_reconciled_commit_outcome(FilesystemReconciledCommitOutcomeOverrides {
            superseded_staging_temp_removed: Some(true),
            ..Default::default()
        });
    let no_effect_out =
        build_filesystem_settled_no_effect_outcome(FilesystemSettledNoEffectOutcomeOverrides {
            previous_lapsed_token: Some(build_fencing_token(Default::default())),
            ..Default::default()
        });
    let mock_fn: ReconcileFilesystemStageFn = mock_reconcile_filesystem_stage;

    // Act
    let result = poll_ready(mock_fn(&deps, params.clone(), payload.clone()));

    // Assert
    assert_eq!(member.declaration.identifier(), FilesystemIdentifier::Os);
    assert_eq!(probe.probe_state, FilesystemTargetProbeState::NotProbed);
    assert_eq!(
        replay_out.retention_expires_at_unix_millis,
        1_700_000_099_000
    );
    assert!(commit_out.superseded_staging_temp_removed);
    assert_eq!(no_effect_out.previous_lapsed_token, FencingToken::initial());
    let ok = result.expect("mock_reconcile_filesystem_stage returns Ok");
    assert_eq!(
        ok.outcome_kind(),
        FilesystemReconcileOutcomeKind::AlreadySettledReplay
    );
    assert_eq!(ok.stage_key(), payload.stage_key);
    assert_eq!(
        ok.target_probe_state(),
        FilesystemTargetProbeState::NotProbed
    );
    match ok {
        ReconcileFilesystemStageSuccessReturn::AlreadySettledReplay(replay) => {
            assert_eq!(replay.stage_key, payload.stage_key);
            assert_eq!(
                replay.output_form,
                FilesystemOutputFormDescriptor::from_admitted_stage(&params.stage_plan_params)
            );
        }
        ReconcileFilesystemStageSuccessReturn::ReconciledCommitted(_)
        | ReconcileFilesystemStageSuccessReturn::SettledNoEffect(_) => {
            panic!("expected AlreadySettledReplay from mock_reconcile_filesystem_stage")
        }
    }
} // test_support_builders_and_function_mock_produce_valid_aligned_values
