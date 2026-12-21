//! Unit tests for consent-slot, presence-nonce bound, and prior-snapshot refusal branches in `accept_redirect`.

use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind};

use crate::declaration::{
    RedirectBackupPolicy, RedirectBackupSnapshotFormOverrides, RedirectConsentSlotForm,
    RedirectCrossSlotRelation, RedirectIdentifier, RedirectInputSlotFormsOverrides,
    RedirectMemberDeclarationParamsOverrides, RedirectOperationKind, RedirectOutputSlotForms,
    RedirectOutputSlotFormsParams, RedirectPresenceNonceLengthParamsOverrides,
    RedirectPresentRootForm, RedirectScopeFormOverrides, RedirectScopedBindingForm,
    RedirectSnapshotLifecycleState, RedirectStagePlanParamsOverrides,
    build_redirect_backup_snapshot_form, build_redirect_input_slot_forms,
    build_redirect_member_declaration, build_redirect_presence_nonce_length,
    build_redirect_scope_form, build_redirect_stage_plan_params,
};

use super::{
    RedirectAcceptanceDepsOverrides, RedirectAcceptanceParamsOverrides, RedirectCompositionRefusal,
    RedirectConsentOperationMismatch, RedirectPresenceNonceBoundsMismatch,
    RedirectPriorSnapshotMismatch, RedirectUnexpectedPriorSnapshot, accept_redirect,
    build_redirect_acceptance_deps, build_redirect_acceptance_params,
};

/// Covers: IC-05, SI-07, IC-06, BRANCH-ACCEPT-CONSENT-FORM-OPERATION-DISALLOWED
/// Contract: SagaGoverned on BackupAndApply and PresenceConfirmed on FinalizeRedirect both return ConsentFormOperationDisallowed.
/// Arrange: default declaration paired with (BackupAndApply, SagaGoverned) and (FinalizeRedirect, PresenceConfirmed).
/// Act: invoke accept_redirect for both disallowed consent-operation combinations.
/// Assert: each call returns Err(ConsentFormOperationDisallowed) naming ConsentSlotMatchesOperation, operation, and consent_form.
#[test]
fn accept_redirect_refuses_disallowed_consent_form_for_operation() {
    // Arrange
    let deps = build_redirect_acceptance_deps(RedirectAcceptanceDepsOverrides::default());
    let declaration =
        build_redirect_member_declaration(RedirectMemberDeclarationParamsOverrides::default());
    let nonce_length =
        build_redirect_presence_nonce_length(RedirectPresenceNonceLengthParamsOverrides {
            declared_byte_length: Some(32),
        });
    let cases = [
        (
            RedirectOperationKind::BackupAndApply,
            RedirectConsentSlotForm::SagaGoverned,
            None,
        ),
        (
            RedirectOperationKind::FinalizeRedirect,
            RedirectConsentSlotForm::PresenceConfirmed { nonce_length },
            Some(build_redirect_backup_snapshot_form(
                RedirectBackupSnapshotFormOverrides::default(),
            )),
        ),
    ];

    for (operation, consent_form, prior_snapshot) in cases {
        let plan_params = build_redirect_stage_plan_params(RedirectStagePlanParamsOverrides {
            operation: Some(operation),
            ..Default::default()
        });
        let params = build_redirect_acceptance_params(
            &declaration,
            RedirectAcceptanceParamsOverrides {
                plan_params: Some(plan_params),
                execution_scope: None,
            },
        );
        let payload = build_redirect_input_slot_forms(RedirectInputSlotFormsOverrides {
            consent_nonce: Some(consent_form),
            prior_snapshot: Some(prior_snapshot),
            ..Default::default()
        });

        // Act
        let result = accept_redirect(&deps, params, payload);

        // Assert
        assert_eq!(
            result,
            Err(RedirectCompositionRefusal::ConsentFormOperationDisallowed(
                Box::new(RedirectConsentOperationMismatch {
                    member: RedirectIdentifier::Npm,
                    relation: RedirectCrossSlotRelation::ConsentSlotMatchesOperation,
                    operation,
                    consent_form,
                })
            ))
        );
    }
} // accept_redirect_refuses_disallowed_consent_form_for_operation

/// Covers: IC-05, IC-06, BRANCH-ACCEPT-PRESENCE-NONCE-BOUNDS-EXCEEDED, BRANCH-ACCEPT-VALID-EMIT-OUTPUT-FORMS
/// Contract: PresenceConfirmed nonce lengths below declared_min_bytes or above declared_max_bytes return PresenceNonceBoundsExceeded with projected descriptor and custody_class None, while exact inclusive bounds return Ok(RedirectOutputSlotForms).
/// Arrange: declaration bounded to [24, 48] bytes and payloads with 16, 24, 48, and 64 byte presence nonces.
/// Act: invoke accept_redirect for all four widths.
/// Assert: 16 and 64 return Err(PresenceNonceBoundsExceeded) carrying projected descriptor, custody_class None, and [24, 48]; 24 and 48 return Ok matching RedirectOutputSlotForms::from_validated_slots.
#[test]
fn accept_redirect_enforces_inclusive_presence_nonce_bounds() {
    // Arrange
    let deps = build_redirect_acceptance_deps(RedirectAcceptanceDepsOverrides::default());
    let declared_min_bytes =
        build_redirect_presence_nonce_length(RedirectPresenceNonceLengthParamsOverrides {
            declared_byte_length: Some(24),
        });
    let declared_max_bytes =
        build_redirect_presence_nonce_length(RedirectPresenceNonceLengthParamsOverrides {
            declared_byte_length: Some(48),
        });
    let declaration = build_redirect_member_declaration(RedirectMemberDeclarationParamsOverrides {
        min_presence_nonce_bytes: Some(declared_min_bytes),
        max_presence_nonce_bytes: Some(declared_max_bytes),
        ..Default::default()
    });
    let params = build_redirect_acceptance_params(
        &declaration,
        RedirectAcceptanceParamsOverrides::default(),
    );

    for out_of_bounds_len in [16_usize, 64_usize] {
        let nonce_length =
            build_redirect_presence_nonce_length(RedirectPresenceNonceLengthParamsOverrides {
                declared_byte_length: Some(out_of_bounds_len),
            });
        let payload = build_redirect_input_slot_forms(RedirectInputSlotFormsOverrides {
            consent_nonce: Some(RedirectConsentSlotForm::PresenceConfirmed { nonce_length }),
            ..Default::default()
        });

        // Act
        let result = accept_redirect(&deps, params, payload);

        // Assert
        assert_eq!(
            result,
            Err(RedirectCompositionRefusal::PresenceNonceBoundsExceeded(
                Box::new(RedirectPresenceNonceBoundsMismatch {
                    member: RedirectIdentifier::Npm,
                    received_descriptor: nonce_length.into_single_use_form_descriptor(),
                    received_custody_class: None,
                    declared_min_bytes,
                    declared_max_bytes,
                })
            ))
        );
    }

    for admitted_len in [24_usize, 48_usize] {
        let nonce_length =
            build_redirect_presence_nonce_length(RedirectPresenceNonceLengthParamsOverrides {
                declared_byte_length: Some(admitted_len),
            });
        let payload = build_redirect_input_slot_forms(RedirectInputSlotFormsOverrides {
            consent_nonce: Some(RedirectConsentSlotForm::PresenceConfirmed { nonce_length }),
            ..Default::default()
        });
        let expected =
            RedirectOutputSlotForms::from_validated_slots(RedirectOutputSlotFormsParams {
                operation: RedirectOperationKind::BackupAndApply,
                scope_form: payload.scope_target,
            });

        // Act
        let result = accept_redirect(&deps, params, payload);

        // Assert
        assert_eq!(result, Ok(expected));
    }
} // accept_redirect_enforces_inclusive_presence_nonce_bounds

/// Covers: IC-05, IC-06, BRANCH-ACCEPT-UNEXPECTED-PRIOR-SNAPSHOT-ON-APPLY
/// Contract: BackupAndApply with a present prior_snapshot returns UnexpectedPriorSnapshotOnApply.
/// Arrange: default declaration, BackupAndApply plan params, valid consent, and a populated prior_snapshot form.
/// Act: invoke accept_redirect.
/// Assert: returns Err(UnexpectedPriorSnapshotOnApply) carrying PriorSnapshotMatchesScopeTarget, BackupAndApply, and the unexpected prior_snapshot.
#[test]
fn accept_redirect_refuses_unexpected_prior_snapshot_on_apply() {
    // Arrange
    let deps = build_redirect_acceptance_deps(RedirectAcceptanceDepsOverrides::default());
    let declaration =
        build_redirect_member_declaration(RedirectMemberDeclarationParamsOverrides::default());
    let params = build_redirect_acceptance_params(
        &declaration,
        RedirectAcceptanceParamsOverrides::default(),
    );
    let prior_snapshot =
        build_redirect_backup_snapshot_form(RedirectBackupSnapshotFormOverrides::default());
    let payload = build_redirect_input_slot_forms(RedirectInputSlotFormsOverrides {
        prior_snapshot: Some(Some(prior_snapshot)),
        ..Default::default()
    });

    // Act
    let result = accept_redirect(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(RedirectCompositionRefusal::UnexpectedPriorSnapshotOnApply(
            Box::new(RedirectUnexpectedPriorSnapshot {
                member: RedirectIdentifier::Npm,
                relation: RedirectCrossSlotRelation::PriorSnapshotMatchesScopeTarget,
                operation: RedirectOperationKind::BackupAndApply,
                prior_snapshot,
            })
        ))
    );
} // accept_redirect_refuses_unexpected_prior_snapshot_on_apply

/// Covers: IC-05, IC-06, BRANCH-ACCEPT-MISSING-PRIOR-SNAPSHOT-FOR-TRANSITION
/// Contract: CompensateRestore and FinalizeRedirect with prior_snapshot None return MissingPriorSnapshotForTransition.
/// Arrange: default declaration paired with CompensateRestore and FinalizeRedirect plan params, SagaGoverned consent, and prior_snapshot None.
/// Act: invoke accept_redirect for both transition operations.
/// Assert: each call returns Err(MissingPriorSnapshotForTransition) naming PriorSnapshotMatchesScopeTarget and the operation.
#[test]
fn accept_redirect_refuses_missing_prior_snapshot_for_restore_and_finalize() {
    // Arrange
    let deps = build_redirect_acceptance_deps(RedirectAcceptanceDepsOverrides::default());
    let declaration =
        build_redirect_member_declaration(RedirectMemberDeclarationParamsOverrides::default());

    for operation in [
        RedirectOperationKind::CompensateRestore,
        RedirectOperationKind::FinalizeRedirect,
    ] {
        let plan_params = build_redirect_stage_plan_params(RedirectStagePlanParamsOverrides {
            operation: Some(operation),
            ..Default::default()
        });
        let params = build_redirect_acceptance_params(
            &declaration,
            RedirectAcceptanceParamsOverrides {
                plan_params: Some(plan_params),
                execution_scope: None,
            },
        );
        let payload = build_redirect_input_slot_forms(RedirectInputSlotFormsOverrides {
            consent_nonce: Some(RedirectConsentSlotForm::SagaGoverned),
            prior_snapshot: Some(None),
            ..Default::default()
        });

        // Act
        let result = accept_redirect(&deps, params, payload);

        // Assert
        assert_eq!(
            result,
            Err(
                RedirectCompositionRefusal::MissingPriorSnapshotForTransition {
                    member: RedirectIdentifier::Npm,
                    relation: RedirectCrossSlotRelation::PriorSnapshotMatchesScopeTarget,
                    operation,
                }
            )
        );
    }
} // accept_redirect_refuses_missing_prior_snapshot_for_restore_and_finalize

/// Covers: IC-05, SI-07, IC-06, BRANCH-ACCEPT-DISALLOWED-PRIOR-SNAPSHOT-LIFECYCLE
/// Contract: CompensateRestore refuses CompensatedRestored and FinalizeRedirect refuses CompensatedRestored and FinalizedActive via DisallowedPriorSnapshotLifecycle.
/// Arrange: default declaration and all three disallowed (operation, lifecycle_state) transition pairs.
/// Act: invoke accept_redirect for each disallowed pair.
/// Assert: each call returns Err(DisallowedPriorSnapshotLifecycle { member: Npm, operation, lifecycle_state }).
#[test]
fn accept_redirect_refuses_disallowed_prior_snapshot_lifecycles() {
    // Arrange
    let deps = build_redirect_acceptance_deps(RedirectAcceptanceDepsOverrides::default());
    let declaration =
        build_redirect_member_declaration(RedirectMemberDeclarationParamsOverrides::default());
    let disallowed = [
        (
            RedirectOperationKind::CompensateRestore,
            RedirectSnapshotLifecycleState::CompensatedRestored,
        ),
        (
            RedirectOperationKind::FinalizeRedirect,
            RedirectSnapshotLifecycleState::CompensatedRestored,
        ),
        (
            RedirectOperationKind::FinalizeRedirect,
            RedirectSnapshotLifecycleState::FinalizedActive,
        ),
    ];

    for (operation, lifecycle_state) in disallowed {
        let plan_params = build_redirect_stage_plan_params(RedirectStagePlanParamsOverrides {
            operation: Some(operation),
            ..Default::default()
        });
        let params = build_redirect_acceptance_params(
            &declaration,
            RedirectAcceptanceParamsOverrides {
                plan_params: Some(plan_params),
                execution_scope: None,
            },
        );
        let prior_snapshot =
            build_redirect_backup_snapshot_form(RedirectBackupSnapshotFormOverrides {
                lifecycle_state: Some(lifecycle_state),
                ..Default::default()
            });
        let payload = build_redirect_input_slot_forms(RedirectInputSlotFormsOverrides {
            consent_nonce: Some(RedirectConsentSlotForm::SagaGoverned),
            prior_snapshot: Some(Some(prior_snapshot)),
            ..Default::default()
        });

        // Act
        let result = accept_redirect(&deps, params, payload);

        // Assert
        assert_eq!(
            result,
            Err(
                RedirectCompositionRefusal::DisallowedPriorSnapshotLifecycle {
                    member: RedirectIdentifier::Npm,
                    operation,
                    lifecycle_state,
                }
            )
        );
    }
} // accept_redirect_refuses_disallowed_prior_snapshot_lifecycles

/// Covers: IC-05, IC-06, BRANCH-ACCEPT-PRIOR-SNAPSHOT-SCOPE-TARGET-MISMATCH
/// Contract: any mismatch in scoped_binding, backup_policy, principal_form, or config_root_form between prior_snapshot and scope_target returns PriorSnapshotScopeTargetMismatch.
/// Arrange: default declaration, matching ProvisionalApplied base scope_target, and four prior_snapshot variations mutating each inherited field in turn across CompensateRestore and FinalizeRedirect.
/// Act: invoke accept_redirect for each mismatched snapshot.
/// Assert: every case returns Err(PriorSnapshotScopeTargetMismatch) carrying PriorSnapshotMatchesScopeTarget, scope_target, and prior_snapshot.
#[test]
fn accept_redirect_refuses_every_prior_snapshot_inherited_field_mismatch() {
    // Arrange
    let deps = build_redirect_acceptance_deps(RedirectAcceptanceDepsOverrides::default());
    let declaration =
        build_redirect_member_declaration(RedirectMemberDeclarationParamsOverrides::default());
    let scope_target = build_redirect_scope_form(RedirectScopeFormOverrides::default());
    let alternate_root = RedirectPresentRootForm::PlaintextKeyed {
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: MerkleCodecKind::EvmAbi,
    };
    let mismatched_snapshots = [
        (
            RedirectOperationKind::CompensateRestore,
            build_redirect_backup_snapshot_form(RedirectBackupSnapshotFormOverrides {
                scoped_binding: Some(RedirectScopedBindingForm::Project {
                    directory_root_form: alternate_root,
                }),
                ..Default::default()
            }),
        ),
        (
            RedirectOperationKind::CompensateRestore,
            build_redirect_backup_snapshot_form(RedirectBackupSnapshotFormOverrides {
                backup_policy: Some(RedirectBackupPolicy::ForceRestoreFromSnapshotOnDrift),
                ..Default::default()
            }),
        ),
        (
            RedirectOperationKind::FinalizeRedirect,
            build_redirect_backup_snapshot_form(RedirectBackupSnapshotFormOverrides {
                principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                ..Default::default()
            }),
        ),
        (
            RedirectOperationKind::FinalizeRedirect,
            build_redirect_backup_snapshot_form(RedirectBackupSnapshotFormOverrides {
                config_root_form: Some(alternate_root),
                ..Default::default()
            }),
        ),
    ];

    for (operation, prior_snapshot) in mismatched_snapshots {
        let plan_params = build_redirect_stage_plan_params(RedirectStagePlanParamsOverrides {
            operation: Some(operation),
            ..Default::default()
        });
        let params = build_redirect_acceptance_params(
            &declaration,
            RedirectAcceptanceParamsOverrides {
                plan_params: Some(plan_params),
                execution_scope: None,
            },
        );
        let payload = build_redirect_input_slot_forms(RedirectInputSlotFormsOverrides {
            scope_target: Some(scope_target),
            consent_nonce: Some(RedirectConsentSlotForm::SagaGoverned),
            prior_snapshot: Some(Some(prior_snapshot)),
        });

        // Act
        let result = accept_redirect(&deps, params, payload);

        // Assert
        assert_eq!(
            result,
            Err(
                RedirectCompositionRefusal::PriorSnapshotScopeTargetMismatch(Box::new(
                    RedirectPriorSnapshotMismatch {
                        member: RedirectIdentifier::Npm,
                        relation: RedirectCrossSlotRelation::PriorSnapshotMatchesScopeTarget,
                        scope_target,
                        prior_snapshot,
                    }
                ))
            )
        );
    }
} // accept_redirect_refuses_every_prior_snapshot_inherited_field_mismatch
