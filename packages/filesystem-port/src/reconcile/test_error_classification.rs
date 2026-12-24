//! Unit tests for exhaustive [`super::FilesystemReconcileError`] disposition classification, `Error::source` downcasting, secret-free formatting, total equality, and single-use recovery extractors.

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyPrimitiveError, SettlementOutcomeRecordVersion,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitErrorOverrides, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_commit_error,
    build_single_use_wrapper,
};
use idempotency_store_port::declaration::{
    IdempotencyStoreDeclarationError, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
    SingleUseCustodySlotForm, SingleUseCustodySlotOverrides, SingleUseCustodyValue,
    build_single_use_custody_slot,
};
use idempotency_store_port::error::{
    IdempotencyStoreCause, IdempotencyStoreDisposition, IdempotencyStoreError,
    IdempotencyStoreErrorOverrides, IdempotencyStorePreCustodyDisposition,
    IdempotencyStorePreCustodyRefusal, IdempotencyStoreRefusalDetail, PreCustodyRefusalErrorParams,
    build_already_claimed_output_context, build_idempotency_store_error,
    build_key_payload_mismatch_context, build_lease_lapsed_context,
    build_live_lease_conflict_context, build_receipt_form_refusal_context,
    build_record_already_settled_context, build_record_not_found_context,
    build_record_not_settled_context, build_replayed_failure_error_params,
    build_superseded_fencing_token_context,
};
use protocol_products::deployment_identity::{
    DeploymentIdentityError, build_single_use_deployment_id_commit_error,
};
use protocol_products::merkle_commitment::MerkleCommitmentError;

use crate::acceptance::FilesystemCompositionRefusal;
use crate::declaration::{
    FilesystemDeclarationError, FilesystemHolderScope, FilesystemIdentifier,
    FilesystemOperationKind, build_filesystem_output_form_descriptor,
};
use crate::error::{
    FilesystemDisposition, FilesystemError, FilesystemErrorCause, FilesystemErrorOverrides,
    FilesystemRecoveredInputs, FilesystemRecoveredInputsConstructorParams,
    SyntheticFilesystemMemberError, SyntheticFilesystemMemberErrorOverrides,
    build_filesystem_error, build_synthetic_filesystem_member_error,
};
use crate::port::FilesystemPortError;

use super::{
    FilesystemReconcileContextError, FilesystemReconcileDisposition, FilesystemReconcileDomain,
    FilesystemReconcileError,
};

/// Covers: XA-03@v2, BRANCH-RECONCILE-ERROR-DISPOSITION-CLASSIFICATION
/// Contract: FilesystemReconcileError::reconcile_disposition and requires_operator_escalation classify every outer variant and every underlying IdempotencyStoreDisposition/IdempotencyStoreRefusalKind and FilesystemDisposition deterministically.
/// Arrange: comprehensive list of FilesystemReconcileError variants spanning pre-reclamation refusals, active lease conflicts, retryable transients, and unresolvable escalations.
/// Act: evaluate reconcile_disposition() and requires_operator_escalation() on each case.
/// Assert: every case matches its exact expected FilesystemReconcileDisposition and escalation flag.
#[test]
fn reconcile_error_disposition_classifies_every_variant_and_underlying_disposition() {
    // Arrange
    let make_store_refusal = |detail: IdempotencyStoreRefusalDetail| {
        FilesystemReconcileError::IdempotencyStore(Box::new(build_idempotency_store_error(
            IdempotencyStoreErrorOverrides {
                disposition: Some(IdempotencyStoreDisposition::ValueRefusal),
                cause: Some(IdempotencyStoreCause::RefusalDetail(detail)),
                ..Default::default()
            },
        )))
    };
    let make_store_member = |disposition: IdempotencyStoreDisposition| {
        FilesystemReconcileError::IdempotencyStore(Box::new(build_idempotency_store_error(
            IdempotencyStoreErrorOverrides {
                disposition: Some(disposition),
                cause: Some(IdempotencyStoreCause::MemberSource(Box::new(
                    build_synthetic_filesystem_member_error(Default::default()),
                ))),
                ..Default::default()
            },
        )))
    };
    let make_fs = |disposition: FilesystemDisposition| {
        build_filesystem_error(FilesystemErrorOverrides {
            disposition: Some(disposition),
            ..Default::default()
        })
    };

    let cases: Vec<(FilesystemReconcileError, FilesystemReconcileDisposition)> = vec![
        (
            FilesystemReconcileError::UnselectedFilesystemIdentifier {
                identifier: FilesystemIdentifier::Os,
            },
            FilesystemReconcileDisposition::PreReclamationRefusal,
        ),
        (
            FilesystemReconcileError::ExecutionContext(
                FilesystemReconcileContextError::ZeroReconcileStartTimestamp,
            ),
            FilesystemReconcileDisposition::PreReclamationRefusal,
        ),
        (
            FilesystemReconcileError::Declaration(
                FilesystemDeclarationError::SagaRunScopeInvalidForStagingTemp,
            ),
            FilesystemReconcileDisposition::PreReclamationRefusal,
        ),
        (
            FilesystemReconcileError::FilesystemPortConstruction(
                FilesystemPortError::SagaRunScopeDisallowed,
            ),
            FilesystemReconcileDisposition::PreReclamationRefusal,
        ),
        (
            FilesystemReconcileError::DeploymentIdentityReceipt(
                DeploymentIdentityError::ZeroDeploymentId,
            ),
            FilesystemReconcileDisposition::PreReclamationRefusal,
        ),
        (
            FilesystemReconcileError::MerkleCommitmentReceipt(
                MerkleCommitmentError::ViewDoesNotMatchForm,
            ),
            FilesystemReconcileDisposition::PreReclamationRefusal,
        ),
        (
            FilesystemReconcileError::IdempotencyPrimitive(
                IdempotencyPrimitiveError::ZeroIssueTimestamp,
            ),
            FilesystemReconcileDisposition::PreReclamationRefusal,
        ),
        (
            FilesystemReconcileError::IdempotencyDeclaration(
                IdempotencyStoreDeclarationError::EmptyOutcomeOutputSlots,
            ),
            FilesystemReconcileDisposition::PreReclamationRefusal,
        ),
        (
            FilesystemReconcileError::StageAcceptance(Box::new(
                FilesystemCompositionRefusal::HolderScopeMismatch {
                    declared_scope: FilesystemHolderScope::ConfigurationStore,
                    requested_scope: FilesystemHolderScope::PlaintextCasStore,
                },
            )),
            FilesystemReconcileDisposition::PreReclamationRefusal,
        ),
        (
            FilesystemReconcileError::TargetProbeAcceptance(Box::new(
                FilesystemCompositionRefusal::HolderScopeMismatch {
                    declared_scope: FilesystemHolderScope::ConfigurationStore,
                    requested_scope: FilesystemHolderScope::PlaintextCasStore,
                },
            )),
            FilesystemReconcileDisposition::PreReclamationRefusal,
        ),
        (
            FilesystemReconcileError::StagingCleanupAcceptance(Box::new(
                FilesystemCompositionRefusal::HolderScopeMismatch {
                    declared_scope: FilesystemHolderScope::ConfigurationStore,
                    requested_scope: FilesystemHolderScope::PlaintextCasStore,
                },
            )),
            FilesystemReconcileDisposition::PreReclamationRefusal,
        ),
        (
            make_store_refusal(IdempotencyStoreRefusalDetail::LiveLeaseConflict(Box::new(
                build_live_lease_conflict_context(Default::default()),
            ))),
            FilesystemReconcileDisposition::ActiveLeaseConflict,
        ),
        (
            FilesystemReconcileError::IdempotencyStore(Box::new(
                IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
                    disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
                    operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
                    member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                    refusal: IdempotencyStorePreCustodyRefusal::LiveLeaseConflict(Box::new(
                        build_live_lease_conflict_context(Default::default()),
                    )),
                    unconsumed_single_use_slots: Vec::new(),
                }),
            )),
            FilesystemReconcileDisposition::ActiveLeaseConflict,
        ),
        (
            make_store_refusal(IdempotencyStoreRefusalDetail::ReceiptFormRefusal(Box::new(
                build_receipt_form_refusal_context(Default::default()),
            ))),
            FilesystemReconcileDisposition::PreReclamationRefusal,
        ),
        (
            make_store_refusal(IdempotencyStoreRefusalDetail::UnselectedIdentifier {
                identifier: IdempotencyStoreIdentifier::Redb,
            }),
            FilesystemReconcileDisposition::PreReclamationRefusal,
        ),
        (
            make_store_refusal(IdempotencyStoreRefusalDetail::SupersededFencingToken(
                Box::new(build_superseded_fencing_token_context(Default::default())),
            )),
            FilesystemReconcileDisposition::PreReclamationRefusal,
        ),
        (
            make_store_refusal(IdempotencyStoreRefusalDetail::LeaseLapsed(Box::new(
                build_lease_lapsed_context(Default::default()),
            ))),
            FilesystemReconcileDisposition::PreReclamationRefusal,
        ),
        (
            make_store_refusal(IdempotencyStoreRefusalDetail::KeyPayloadMismatch(Box::new(
                build_key_payload_mismatch_context(Default::default()),
            ))),
            FilesystemReconcileDisposition::PreReclamationRefusal,
        ),
        (
            make_store_refusal(IdempotencyStoreRefusalDetail::RecordNotFound(Box::new(
                build_record_not_found_context(Default::default()),
            ))),
            FilesystemReconcileDisposition::PreReclamationRefusal,
        ),
        (
            make_store_refusal(IdempotencyStoreRefusalDetail::RecordNotSettled(Box::new(
                build_record_not_settled_context(Default::default()),
            ))),
            FilesystemReconcileDisposition::PreReclamationRefusal,
        ),
        (
            make_store_refusal(IdempotencyStoreRefusalDetail::RecordAlreadySettled(
                Box::new(build_record_already_settled_context(Default::default())),
            )),
            FilesystemReconcileDisposition::PreReclamationRefusal,
        ),
        (
            make_store_refusal(
                IdempotencyStoreRefusalDetail::AlreadyClaimedSingleUseOutput(Box::new(
                    build_already_claimed_output_context(Default::default()),
                )),
            ),
            FilesystemReconcileDisposition::PreReclamationRefusal,
        ),
        (
            FilesystemReconcileError::IdempotencyStore(Box::new(
                IdempotencyStoreError::from_replayed_failure(build_replayed_failure_error_params(
                    Default::default(),
                )),
            )),
            FilesystemReconcileDisposition::PreReclamationRefusal,
        ),
        (
            make_store_member(IdempotencyStoreDisposition::ValueRefusal),
            FilesystemReconcileDisposition::PreReclamationRefusal,
        ),
        (
            make_store_member(IdempotencyStoreDisposition::PreEffectFailure),
            FilesystemReconcileDisposition::RetryableTransient,
        ),
        (
            make_store_member(IdempotencyStoreDisposition::AmbiguousInFlightFailure),
            FilesystemReconcileDisposition::RetryableTransient,
        ),
        (
            make_store_member(IdempotencyStoreDisposition::SettledPostEffectFailure),
            FilesystemReconcileDisposition::UnresolvableEscalationRequired,
        ),
        (
            FilesystemReconcileError::TargetProbePort(Box::new(make_fs(
                FilesystemDisposition::PreEffectFailure,
            ))),
            FilesystemReconcileDisposition::RetryableTransient,
        ),
        (
            FilesystemReconcileError::TargetProbePort(Box::new(make_fs(
                FilesystemDisposition::ValueRefusal,
            ))),
            FilesystemReconcileDisposition::UnresolvableEscalationRequired,
        ),
        (
            FilesystemReconcileError::TargetProbePort(Box::new(make_fs(
                FilesystemDisposition::SettledPostEffectFailure,
            ))),
            FilesystemReconcileDisposition::UnresolvableEscalationRequired,
        ),
        (
            FilesystemReconcileError::TargetProbePort(Box::new(make_fs(
                FilesystemDisposition::AmbiguousInFlightFailure,
            ))),
            FilesystemReconcileDisposition::UnresolvableEscalationRequired,
        ),
        (
            FilesystemReconcileError::FilesystemPort(Box::new(make_fs(
                FilesystemDisposition::PreEffectFailure,
            ))),
            FilesystemReconcileDisposition::RetryableTransient,
        ),
        (
            FilesystemReconcileError::FilesystemPort(Box::new(make_fs(
                FilesystemDisposition::ValueRefusal,
            ))),
            FilesystemReconcileDisposition::UnresolvableEscalationRequired,
        ),
        (
            FilesystemReconcileError::FilesystemPort(Box::new(make_fs(
                FilesystemDisposition::SettledPostEffectFailure,
            ))),
            FilesystemReconcileDisposition::UnresolvableEscalationRequired,
        ),
        (
            FilesystemReconcileError::FilesystemPort(Box::new(make_fs(
                FilesystemDisposition::AmbiguousInFlightFailure,
            ))),
            FilesystemReconcileDisposition::UnresolvableEscalationRequired,
        ),
        (
            FilesystemReconcileError::SupersededStagingCleanupPort(Box::new(make_fs(
                FilesystemDisposition::PreEffectFailure,
            ))),
            FilesystemReconcileDisposition::UnresolvableEscalationRequired,
        ),
        (
            FilesystemReconcileError::SingleUseWrapperCommit(Box::new(
                build_single_use_commit_error(Default::default()),
            )),
            FilesystemReconcileDisposition::UnresolvableEscalationRequired,
        ),
        (
            FilesystemReconcileError::SingleUseDeploymentCommit(Box::new(
                build_single_use_deployment_id_commit_error(Default::default()),
            )),
            FilesystemReconcileDisposition::UnresolvableEscalationRequired,
        ),
        (
            FilesystemReconcileError::UnexpectedStoreOutput {
                expected_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
                actual_operation: IdempotencyStoreOperationKind::RenewStageLease,
            },
            FilesystemReconcileDisposition::UnresolvableEscalationRequired,
        ),
        (
            FilesystemReconcileError::TargetStateConflict {
                holder_scope: FilesystemHolderScope::PlaintextCasStore,
                operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
            },
            FilesystemReconcileDisposition::UnresolvableEscalationRequired,
        ),
        (
            FilesystemReconcileError::EmittedFilesystemOutputMismatch {
                expected_form: Box::new(
                    build_filesystem_output_form_descriptor(Default::default()),
                ),
                actual_form: Box::new(build_filesystem_output_form_descriptor(Default::default())),
            },
            FilesystemReconcileDisposition::UnresolvableEscalationRequired,
        ),
    ];

    // Act & Assert
    for (err, expected) in cases {
        assert_eq!(err.reconcile_disposition(), expected);
        assert_eq!(
            err.requires_operator_escalation(),
            expected.requires_operator_escalation()
        );
    }
} // reconcile_error_disposition_classifies_every_variant_and_underlying_disposition

/// Covers: XA-03@v2, BRANCH-RECONCILE-ERROR-SOURCE-RECOVERY-FORMAT-AND-EQ
/// Contract: FilesystemReconcileContextError and FilesystemReconcileError implement secret-free Debug/Display, delegate Error::source intact to carried callee errors, evaluate total PartialEq/Eq, and extract recovered single-use inputs by move.
/// Arrange: context errors, store error with 1 unconsumed single-use slot, filesystem port error with opaque SyntheticFilesystemMemberError + 1 recovered single-use wrapper, single-use commit errors with secret sentinels, and no-source variants.
/// Act: inspect Error::source + downcast_ref, format Debug/Display, compare PartialEq/Eq, and call into_recovered_store_inputs and into_recovered_filesystem_inputs.
/// Assert: Error::source downcasts intact on callee-carrying arms and returns None on leaf arms, formatted output never leaks secret bytes, equality distinguishes mismatched wrappers, and recovery extractors yield exact moved inputs.
#[test]
fn reconcile_error_source_downcast_recovery_formatting_and_equality() {
    // Arrange
    let ctx_err = FilesystemReconcileContextError::OutcomeFormVersionOrArmInvalid {
        expected_version: SettlementOutcomeRecordVersion::V1,
        actual_version: SettlementOutcomeRecordVersion::V1,
    };
    let secret_bytes = b"ERROR_SECRET_SENTINEL_99CC";
    let secret_form = SecretFormDescriptor::IdentitySigningKey {
        declared_byte_length: secret_bytes.len(),
    };
    let su_form = SingleUseFormDescriptor::AssetScoped { secret_form };
    let make_wrapper = |bytes: &[u8]| {
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(su_form),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(secret_form),
                    secret_bytes: Some(bytes.to_vec()),
                },
            ))),
        })
    };
    let commit_err_a = FilesystemReconcileError::SingleUseWrapperCommit(Box::new(
        build_single_use_commit_error(SingleUseCommitErrorOverrides {
            unconsumed: Some(make_wrapper(secret_bytes)),
            ..Default::default()
        }),
    ));
    let commit_err_b = FilesystemReconcileError::SingleUseWrapperCommit(Box::new(
        build_single_use_commit_error(SingleUseCommitErrorOverrides {
            unconsumed: Some(make_wrapper(b"DIFFERENT_SECRET_VAL__99CC")),
            ..Default::default()
        }),
    ));
    let store_slot = build_single_use_custody_slot(SingleUseCustodySlotOverrides {
        slot_index: Some(0),
        slot_form: Some(SingleUseCustodySlotForm::RawWrapper(su_form)),
        value: Some(SingleUseCustodyValue::RawWrapper(make_wrapper(
            secret_bytes,
        ))),
    });
    let store_err = FilesystemReconcileError::IdempotencyStore(Box::new(
        build_idempotency_store_error(IdempotencyStoreErrorOverrides {
            disposition: Some(IdempotencyStoreDisposition::PreEffectFailure),
            unconsumed_single_use_slots: Some(vec![store_slot]),
            ..Default::default()
        }),
    ));
    let synthetic =
        build_synthetic_filesystem_member_error(SyntheticFilesystemMemberErrorOverrides {
            label: Some("io-probe-timeout".to_owned()),
            ..Default::default()
        });
    let expected_synthetic = synthetic.clone();
    let expected_store_err = build_idempotency_store_error(IdempotencyStoreErrorOverrides {
        disposition: Some(IdempotencyStoreDisposition::PreEffectFailure),
        unconsumed_single_use_slots: Some(vec![build_single_use_custody_slot(
            SingleUseCustodySlotOverrides {
                slot_index: Some(0),
                slot_form: Some(SingleUseCustodySlotForm::RawWrapper(su_form)),
                value: Some(SingleUseCustodyValue::RawWrapper(make_wrapper(
                    secret_bytes,
                ))),
            },
        )]),
        ..Default::default()
    });
    let fs_recovered =
        FilesystemRecoveredInputs::try_new(FilesystemRecoveredInputsConstructorParams {
            single_use_wrappers: vec![make_wrapper(secret_bytes)],
            single_use_deployment_ids: Vec::new(),
            optional_custody_secret_payload: None,
        })
        .expect("valid recovered inputs");
    let fs_err = FilesystemReconcileError::FilesystemPort(Box::new(build_filesystem_error(
        FilesystemErrorOverrides {
            disposition: Some(FilesystemDisposition::PreEffectFailure),
            cause: Some(FilesystemErrorCause::MemberSource(Box::new(synthetic))),
            optional_recovered_inputs: Some(Some(fs_recovered)),
            ..Default::default()
        },
    )));
    let unselected = FilesystemReconcileError::UnselectedFilesystemIdentifier {
        identifier: FilesystemIdentifier::Os,
    };

    // Act
    let commit_dbg = format!("{commit_err_a:?}");
    let commit_disp = format!("{commit_err_a}");
    let ctx_disp = format!("{ctx_err}");
    let fs_source = fs_err
        .source()
        .and_then(|s| s.downcast_ref::<FilesystemError>())
        .and_then(|fe| fe.downcast_member_source_ref::<SyntheticFilesystemMemberError>());
    let store_source = store_err
        .source()
        .and_then(|s| s.downcast_ref::<IdempotencyStoreError>());

    // Assert
    assert!(ctx_err.source().is_none());
    assert!(unselected.source().is_none());
    assert!(ctx_disp.contains("v1"));
    assert_eq!(fs_source, Some(&expected_synthetic));
    assert_eq!(store_source, Some(&expected_store_err));
    assert!(!commit_dbg.contains("ERROR_SECRET_SENTINEL_99CC"));
    assert!(!commit_disp.contains("ERROR_SECRET_SENTINEL_99CC"));
    assert_eq!(commit_err_a, commit_err_a);
    assert_ne!(commit_err_a, commit_err_b);
    assert_eq!(
        FilesystemReconcileError::ExecutionContext(
            FilesystemReconcileContextError::UnknownWireCode {
                domain: FilesystemReconcileDomain::Domain,
                wire_code: 9,
            }
        ),
        FilesystemReconcileError::ExecutionContext(
            FilesystemReconcileContextError::UnknownWireCode {
                domain: FilesystemReconcileDomain::Domain,
                wire_code: 9,
            }
        )
    );
    let recovered_store = store_err
        .into_recovered_store_inputs()
        .expect("store error yields 1 recovered input");
    assert_eq!(recovered_store.total_slot_count(), 1);
    assert_eq!(recovered_store.raw_wrappers[0].slot_form, su_form);
    assert_eq!(
        recovered_store.raw_wrappers[0].wrapper,
        make_wrapper(secret_bytes)
    );
    let recovered_fs = fs_err
        .into_recovered_filesystem_inputs()
        .expect("filesystem port error yields 1 recovered wrapper");
    assert_eq!(recovered_fs.single_use_wrappers().len(), 1);
    assert_eq!(
        recovered_fs.single_use_wrappers()[0],
        make_wrapper(secret_bytes)
    );
    assert!(unselected.into_recovered_store_inputs().is_none());
    assert!(
        FilesystemReconcileError::TargetStateConflict {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            operation_kind: FilesystemOperationKind::EnsureScopedDirectory,
        }
        .into_recovered_filesystem_inputs()
        .is_none()
    );
} // reconcile_error_source_downcast_recovery_formatting_and_equality
