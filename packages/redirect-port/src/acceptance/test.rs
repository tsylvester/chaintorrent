//! Unit tests for `RedirectRootFormSlot`, `RedirectCompositionRefusal`, and valid `accept_redirect` transitions.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::mem::size_of;

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretFormDescriptor};
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind};

use crate::declaration::{
    RedirectBackupPolicy, RedirectBackupSnapshotFormOverrides, RedirectConsentSlotForm,
    RedirectCrashRepetitionMode, RedirectCrossSlotRelation, RedirectFinalityMode,
    RedirectIdentifier, RedirectInputSlot, RedirectInputSlotFormsOverrides,
    RedirectMemberDeclarationParamsOverrides, RedirectOperationKind, RedirectOutputSlotForms,
    RedirectOutputSlotFormsParams, RedirectPresenceNonceLengthParamsOverrides,
    RedirectPresentRootForm, RedirectScope, RedirectScopeFormOverrides, RedirectScopedBindingForm,
    RedirectSnapshotInheritedField, RedirectSnapshotLifecycleState,
    RedirectStagePlanParamsOverrides, build_redirect_backup_snapshot_form,
    build_redirect_input_slot_forms, build_redirect_member_declaration,
    build_redirect_presence_nonce_length, build_redirect_scope_form,
    build_redirect_stage_plan_params,
};

use super::{
    RedirectAcceptanceDepsOverrides, RedirectAcceptanceFn, RedirectAcceptanceParamsOverrides,
    RedirectCompositionRefusal, RedirectPresenceNonceBoundsMismatchOverrides, RedirectRootFormSlot,
    accept_redirect, build_redirect_acceptance_deps, build_redirect_acceptance_params,
    build_redirect_consent_operation_mismatch, build_redirect_presence_nonce_bounds_mismatch,
    build_redirect_prior_snapshot_mismatch, build_redirect_unaccepted_backup_policy,
    build_redirect_unaccepted_commitment_scheme, build_redirect_unaccepted_merkle_codec,
    build_redirect_unaccepted_principal_form, build_redirect_unaccepted_scope,
    build_redirect_unaccepted_target_binding, build_redirect_unexpected_prior_snapshot,
};

const fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: IC-05, IC-06, BRANCH-ROOT-FORM-SLOT-ORDER-SPELLING-AND-TAG
/// Contract: RedirectRootFormSlot::ALL orders AppliedConfig ahead of TargetDirectory matching derived Ord, BTreeSet iteration, canonical name(), and strictly ascending nonzero u8 tags.
/// Arrange: RedirectRootFormSlot::ALL collected into a BTreeSet in reverse order.
/// Act: inspect adjacent pairs, BTreeSet iteration order, name(), and tag().
/// Assert: AppliedConfig < TargetDirectory, BTreeSet order matches ALL, spellings are "applied_config" and "target_directory", and tags are nonzero ascending 1_u8 and 2_u8.
#[test]
fn root_form_slot_all_order_spellings_and_nonzero_tags_match() {
    // Arrange
    let ordered: BTreeSet<RedirectRootFormSlot> =
        RedirectRootFormSlot::ALL.into_iter().rev().collect();

    // Act
    let collected: Vec<RedirectRootFormSlot> = ordered.into_iter().collect();
    let names: Vec<&'static str> = RedirectRootFormSlot::ALL
        .into_iter()
        .map(RedirectRootFormSlot::name)
        .collect();
    let tags: Vec<u8> = RedirectRootFormSlot::ALL
        .into_iter()
        .map(RedirectRootFormSlot::tag)
        .collect();

    // Assert
    assert!(RedirectRootFormSlot::AppliedConfig < RedirectRootFormSlot::TargetDirectory);
    assert_eq!(collected, RedirectRootFormSlot::ALL);
    assert_eq!(names, vec!["applied_config", "target_directory"]);
    assert_eq!(tags, vec![1_u8, 2_u8]);
    assert!(tags.iter().all(|&tag| tag != 0_u8));
} // root_form_slot_all_order_spellings_and_nonzero_tags_match

/// Covers: IC-05, SI-07, IC-06, BRANCH-ACCEPT-VALID-EMIT-OUTPUT-FORMS
/// Contract: valid BackupAndApply plan parameters and input slot forms return Ok(RedirectOutputSlotForms) with ProvisionalApplied lifecycle and ScopeTarget snapshot inheritance.
/// Arrange: default compensable declaration, BackupAndApply plan params, StageExecution scope, matching Project scope_target, PresenceConfirmed consent, and no prior_snapshot.
/// Act: invoke accept_redirect through RedirectAcceptanceFn.
/// Assert: returns Ok matching RedirectOutputSlotForms::from_validated_slots with ProvisionalApplied snapshot and every inherited field sourced from ScopeTarget.
#[test]
fn accept_redirect_admits_valid_backup_and_apply_and_emits_scope_target_inheritance() {
    // Arrange
    let deps = build_redirect_acceptance_deps(RedirectAcceptanceDepsOverrides::default());
    let declaration =
        build_redirect_member_declaration(RedirectMemberDeclarationParamsOverrides::default());
    let params = build_redirect_acceptance_params(
        &declaration,
        RedirectAcceptanceParamsOverrides::default(),
    );
    let payload = build_redirect_input_slot_forms(RedirectInputSlotFormsOverrides::default());
    let expected = RedirectOutputSlotForms::from_validated_slots(RedirectOutputSlotFormsParams {
        operation: RedirectOperationKind::BackupAndApply,
        scope_form: payload.scope_target,
    });
    let expected_inheritance: BTreeMap<RedirectSnapshotInheritedField, RedirectInputSlot> =
        RedirectSnapshotInheritedField::ALL
            .into_iter()
            .map(|field| (field, RedirectInputSlot::ScopeTarget))
            .collect();
    let acceptance_fn: RedirectAcceptanceFn = accept_redirect;

    // Act
    let result = acceptance_fn(&deps, params, payload);

    // Assert
    assert_eq!(result, Ok(expected));
    if let Ok(output) = result {
        assert_eq!(
            output.backup_snapshot_form.lifecycle_state,
            RedirectSnapshotLifecycleState::ProvisionalApplied
        );
        assert_eq!(output.snapshot_inheritance, expected_inheritance);
    }
} // accept_redirect_admits_valid_backup_and_apply_and_emits_scope_target_inheritance

/// Covers: IC-05, SI-07, IC-06, BRANCH-ACCEPT-VALID-EMIT-OUTPUT-FORMS
/// Contract: valid CompensateRestore accepts both ProvisionalApplied and FinalizedActive prior snapshots with either SagaGoverned or bounded PresenceConfirmed consent and emits PriorSnapshot inheritance.
/// Arrange: default declaration, CompensateRestore plan params across ProvisionalApplied/SagaGoverned and FinalizedActive/PresenceConfirmed combinations with unkeyed and InnerFamilyCall scopes.
/// Act: invoke accept_redirect for both valid restore transitions.
/// Assert: both calls return Ok(RedirectOutputSlotForms) with CompensatedRestored lifecycle and every inherited field sourced from PriorSnapshot.
#[test]
fn accept_redirect_admits_valid_compensate_restore_transitions() {
    // Arrange
    let deps = build_redirect_acceptance_deps(RedirectAcceptanceDepsOverrides::default());
    let declaration =
        build_redirect_member_declaration(RedirectMemberDeclarationParamsOverrides::default());
    let scope_target = build_redirect_scope_form(RedirectScopeFormOverrides {
        scoped_binding: Some(RedirectScopedBindingForm::User),
        ..Default::default()
    });
    let plan_params = build_redirect_stage_plan_params(RedirectStagePlanParamsOverrides {
        operation: Some(RedirectOperationKind::CompensateRestore),
        scope: Some(RedirectScope::User),
        ..Default::default()
    });
    let cases = [
        (
            None,
            RedirectConsentSlotForm::SagaGoverned,
            RedirectSnapshotLifecycleState::ProvisionalApplied,
        ),
        (
            Some(ExecutionIdempotencyScopeKind::InnerFamilyCall),
            RedirectConsentSlotForm::PresenceConfirmed {
                nonce_length: build_redirect_presence_nonce_length(
                    RedirectPresenceNonceLengthParamsOverrides {
                        declared_byte_length: Some(32),
                    },
                ),
            },
            RedirectSnapshotLifecycleState::FinalizedActive,
        ),
    ];
    let expected = RedirectOutputSlotForms::from_validated_slots(RedirectOutputSlotFormsParams {
        operation: RedirectOperationKind::CompensateRestore,
        scope_form: scope_target,
    });
    let expected_inheritance: BTreeMap<RedirectSnapshotInheritedField, RedirectInputSlot> =
        RedirectSnapshotInheritedField::ALL
            .into_iter()
            .map(|field| (field, RedirectInputSlot::PriorSnapshot))
            .collect();

    for (execution_scope, consent_nonce, lifecycle_state) in cases {
        let prior_snapshot =
            build_redirect_backup_snapshot_form(RedirectBackupSnapshotFormOverrides {
                scoped_binding: Some(scope_target.scoped_binding),
                lifecycle_state: Some(lifecycle_state),
                ..Default::default()
            });
        let params = build_redirect_acceptance_params(
            &declaration,
            RedirectAcceptanceParamsOverrides {
                plan_params: Some(plan_params),
                execution_scope: Some(execution_scope),
            },
        );
        let payload = build_redirect_input_slot_forms(RedirectInputSlotFormsOverrides {
            scope_target: Some(scope_target),
            consent_nonce: Some(consent_nonce),
            prior_snapshot: Some(Some(prior_snapshot)),
        });

        // Act
        let result = accept_redirect(&deps, params, payload);

        // Assert
        assert_eq!(result, Ok(expected.clone()));
        if let Ok(output) = result {
            assert_eq!(
                output.backup_snapshot_form.lifecycle_state,
                RedirectSnapshotLifecycleState::CompensatedRestored
            );
            assert_eq!(output.snapshot_inheritance, expected_inheritance);
        }
    }
} // accept_redirect_admits_valid_compensate_restore_transitions

/// Covers: IC-05, SI-07, IC-06, BRANCH-ACCEPT-VALID-EMIT-OUTPUT-FORMS
/// Contract: valid FinalizeRedirect accepts ProvisionalApplied prior snapshot with SagaGoverned consent, MayRepeatAfterCrash when allow_crash_repetition is true, and emits FinalizedActive with PriorSnapshot inheritance.
/// Arrange: MayRepeatAfterCrash declaration, FinalizeRedirect plan params with allow_crash_repetition true, SagaFinalizer scope, matching ProvisionalApplied prior_snapshot, and SagaGoverned consent.
/// Act: invoke accept_redirect.
/// Assert: returns Ok matching RedirectOutputSlotForms::from_validated_slots with FinalizedActive lifecycle and PriorSnapshot inheritance.
#[test]
fn accept_redirect_admits_valid_finalize_redirect_and_may_repeat_after_crash_when_allowed() {
    // Arrange
    let deps = build_redirect_acceptance_deps(RedirectAcceptanceDepsOverrides::default());
    let declaration = build_redirect_member_declaration(RedirectMemberDeclarationParamsOverrides {
        crash_repetition_mode: Some(RedirectCrashRepetitionMode::MayRepeatAfterCrash),
        ..Default::default()
    });
    let keyed_root = RedirectPresentRootForm::PlaintextKeyed {
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: MerkleCodecKind::EvmAbi,
    };
    let scope_target = build_redirect_scope_form(RedirectScopeFormOverrides {
        scoped_binding: Some(RedirectScopedBindingForm::Workspace {
            directory_root_form: keyed_root,
        }),
        backup_policy: Some(RedirectBackupPolicy::ForceRestoreFromSnapshotOnDrift),
        applied_config_root_form: Some(keyed_root),
        ..Default::default()
    });
    let prior_snapshot = build_redirect_backup_snapshot_form(RedirectBackupSnapshotFormOverrides {
        scoped_binding: Some(scope_target.scoped_binding),
        backup_policy: Some(scope_target.backup_policy),
        config_root_form: Some(keyed_root),
        lifecycle_state: Some(RedirectSnapshotLifecycleState::ProvisionalApplied),
        ..Default::default()
    });
    let plan_params = build_redirect_stage_plan_params(RedirectStagePlanParamsOverrides {
        operation: Some(RedirectOperationKind::FinalizeRedirect),
        scope: Some(RedirectScope::Workspace),
        backup_policy: Some(RedirectBackupPolicy::ForceRestoreFromSnapshotOnDrift),
        allow_crash_repetition: Some(true),
        ..Default::default()
    });
    let params = build_redirect_acceptance_params(
        &declaration,
        RedirectAcceptanceParamsOverrides {
            plan_params: Some(plan_params),
            execution_scope: Some(Some(ExecutionIdempotencyScopeKind::SagaFinalizer)),
        },
    );
    let payload = build_redirect_input_slot_forms(RedirectInputSlotFormsOverrides {
        scope_target: Some(scope_target),
        consent_nonce: Some(RedirectConsentSlotForm::SagaGoverned),
        prior_snapshot: Some(Some(prior_snapshot)),
    });
    let expected = RedirectOutputSlotForms::from_validated_slots(RedirectOutputSlotFormsParams {
        operation: RedirectOperationKind::FinalizeRedirect,
        scope_form: scope_target,
    });
    let expected_inheritance: BTreeMap<RedirectSnapshotInheritedField, RedirectInputSlot> =
        RedirectSnapshotInheritedField::ALL
            .into_iter()
            .map(|field| (field, RedirectInputSlot::PriorSnapshot))
            .collect();

    // Act
    let result = accept_redirect(&deps, params, payload);

    // Assert
    assert_eq!(result, Ok(expected));
    if let Ok(output) = result {
        assert_eq!(
            output.backup_snapshot_form.lifecycle_state,
            RedirectSnapshotLifecycleState::FinalizedActive
        );
        assert_eq!(output.snapshot_inheritance, expected_inheritance);
    }
} // accept_redirect_admits_valid_finalize_redirect_and_may_repeat_after_crash_when_allowed

/// Covers: IC-05, SI-07, IC-06, BRANCH-REFUSAL-MEMBER-DISPLAY-SOURCE-AND-SIZE
/// Contract: every RedirectCompositionRefusal variant returns its refusing RedirectIdentifier, formats a secret-free canonical Display message without Debug syntax, returns None from Error::source, is Send + Sync + 'static, and fits in under 128 bytes.
/// Arrange: table of all 19 closed RedirectCompositionRefusal variants plus a custody-classified PresenceNonceBoundsExceeded detail exercising SecretCustodyClass::name.
/// Act: inspect member(), Display string, Error::source(), and size_of::<RedirectCompositionRefusal>().
/// Assert: size_of is under 128 bytes, every variant yields Npm from member(), None from Error::source(), includes expected canonical spellings, and omits Debug syntax.
#[test]
fn composition_refusal_member_display_source_and_bounded_size_cover_all_variants() {
    // Arrange
    assert_send_sync_static::<RedirectCompositionRefusal>();
    let custody_nonce_mismatch = build_redirect_presence_nonce_bounds_mismatch(
        RedirectPresenceNonceBoundsMismatchOverrides {
            received_descriptor: Some(SingleUseFormDescriptor::Unscoped {
                secret_form: SecretFormDescriptor::IdentitySigningKey {
                    declared_byte_length: 32,
                },
            }),
            received_custody_class: Some(Some(SecretCustodyClass::CustodyProtected)),
            ..Default::default()
        },
    );
    let variants: [(RedirectCompositionRefusal, &[&str]); 20] = [
        (
            RedirectCompositionRefusal::FinalityModeMismatch {
                member: RedirectIdentifier::Npm,
                declared_finality: RedirectFinalityMode::Compensable,
                requested_finality: RedirectFinalityMode::Terminal,
            },
            &["npm", "compensable", "terminal"],
        ),
        (
            RedirectCompositionRefusal::MissingCompensationWiring {
                member: RedirectIdentifier::Npm,
                finality_mode: RedirectFinalityMode::Compensable,
            },
            &["npm", "compensable", "compensation"],
        ),
        (
            RedirectCompositionRefusal::MissingFinalizerWiring {
                member: RedirectIdentifier::Npm,
                finality_mode: RedirectFinalityMode::Compensable,
            },
            &["npm", "compensable", "finalizer"],
        ),
        (
            RedirectCompositionRefusal::CrashRepetitionDisallowed {
                member: RedirectIdentifier::Npm,
                declared_mode: RedirectCrashRepetitionMode::MayRepeatAfterCrash,
            },
            &["npm", "may_repeat_after_crash"],
        ),
        (
            RedirectCompositionRefusal::DisallowedExecutionScope {
                member: RedirectIdentifier::Npm,
                operation: RedirectOperationKind::BackupAndApply,
                scope_kind: ExecutionIdempotencyScopeKind::SagaFinalizer,
            },
            &["npm", "backup_and_apply", "saga_finalizer"],
        ),
        (
            RedirectCompositionRefusal::ScopeTargetScopeMismatch {
                member: RedirectIdentifier::Npm,
                relation: RedirectCrossSlotRelation::ScopeTargetMatchesPlanParams,
                planned_scope: RedirectScope::Project,
                input_scope: RedirectScope::User,
            },
            &["npm", "scope_target_matches_plan_params", "project", "user"],
        ),
        (
            RedirectCompositionRefusal::ScopeTargetBackupPolicyMismatch {
                member: RedirectIdentifier::Npm,
                relation: RedirectCrossSlotRelation::ScopeTargetMatchesPlanParams,
                planned_backup_policy: RedirectBackupPolicy::FailClosedOnConfigDrift,
                input_backup_policy: RedirectBackupPolicy::ForceRestoreFromSnapshotOnDrift,
            },
            &[
                "npm",
                "scope_target_matches_plan_params",
                "fail_closed_on_config_drift",
                "force_restore_from_snapshot_on_drift",
            ],
        ),
        (
            RedirectCompositionRefusal::MissingPriorSnapshotForTransition {
                member: RedirectIdentifier::Npm,
                relation: RedirectCrossSlotRelation::PriorSnapshotMatchesScopeTarget,
                operation: RedirectOperationKind::CompensateRestore,
            },
            &[
                "npm",
                "prior_snapshot_matches_scope_target",
                "compensate_restore",
            ],
        ),
        (
            RedirectCompositionRefusal::DisallowedPriorSnapshotLifecycle {
                member: RedirectIdentifier::Npm,
                operation: RedirectOperationKind::FinalizeRedirect,
                lifecycle_state: RedirectSnapshotLifecycleState::FinalizedActive,
            },
            &["npm", "finalize_redirect", "finalized_active"],
        ),
        (
            RedirectCompositionRefusal::UnacceptedScope(Box::new(build_redirect_unaccepted_scope(
                Default::default(),
            ))),
            &["npm", "custom-registry", "user", "project"],
        ),
        (
            RedirectCompositionRefusal::UnacceptedBackupPolicy(Box::new(
                build_redirect_unaccepted_backup_policy(Default::default()),
            )),
            &[
                "npm",
                "force_restore_from_snapshot_on_drift",
                "fail_closed_on_config_drift",
            ],
        ),
        (
            RedirectCompositionRefusal::UnacceptedTargetBinding(Box::new(
                build_redirect_unaccepted_target_binding(Default::default()),
            )),
            &["npm", "proxy", "directory_root_committed", "user_config"],
        ),
        (
            RedirectCompositionRefusal::UnacceptedPrincipalForm(Box::new(
                build_redirect_unaccepted_principal_form(Default::default()),
            )),
            &["npm", "protocol_bytes64", "evm_bytes20"],
        ),
        (
            RedirectCompositionRefusal::UnacceptedCommitmentScheme(Box::new(
                build_redirect_unaccepted_commitment_scheme(Default::default()),
            )),
            &[
                "npm",
                "applied_config",
                "blake3_bao_1k",
                "ct_merkle_512_4k_v1",
            ],
        ),
        (
            RedirectCompositionRefusal::UnacceptedMerkleCodec(Box::new(
                build_redirect_unaccepted_merkle_codec(Default::default()),
            )),
            &["npm", "applied_config", "evm_abi", "field_frame"],
        ),
        (
            RedirectCompositionRefusal::ConsentFormOperationDisallowed(Box::new(
                build_redirect_consent_operation_mismatch(Default::default()),
            )),
            &[
                "npm",
                "consent_slot_matches_operation",
                "backup_and_apply",
                "saga_governed",
            ],
        ),
        (
            RedirectCompositionRefusal::PresenceNonceBoundsExceeded(Box::new(
                build_redirect_presence_nonce_bounds_mismatch(Default::default()),
            )),
            &[
                "npm",
                "unscoped:public:presence_confirmation_nonce:16B",
                "none",
                "32",
                "64",
            ],
        ),
        (
            RedirectCompositionRefusal::PresenceNonceBoundsExceeded(Box::new(
                custody_nonce_mismatch,
            )),
            &["npm", "custody_protected", "32", "64"],
        ),
        (
            RedirectCompositionRefusal::UnexpectedPriorSnapshotOnApply(Box::new(
                build_redirect_unexpected_prior_snapshot(Default::default()),
            )),
            &[
                "npm",
                "prior_snapshot_matches_scope_target",
                "backup_and_apply",
                "provisional_applied",
            ],
        ),
        (
            RedirectCompositionRefusal::PriorSnapshotScopeTargetMismatch(Box::new(
                build_redirect_prior_snapshot_mismatch(Default::default()),
            )),
            &[
                "npm",
                "prior_snapshot_matches_scope_target",
                "fail_closed_on_config_drift",
                "force_restore_from_snapshot_on_drift",
            ],
        ),
    ];

    // Act
    let refusal_size = size_of::<RedirectCompositionRefusal>();
    let inspected: Vec<(RedirectIdentifier, String, bool, &[&str])> = variants
        .iter()
        .map(|(refusal, expected_tokens)| {
            (
                refusal.member(),
                refusal.to_string(),
                refusal.source().is_none(),
                *expected_tokens,
            )
        })
        .collect();

    // Assert
    assert!(refusal_size < 128);
    for (member, rendered, source_is_none, expected_tokens) in inspected {
        assert_eq!(member, RedirectIdentifier::Npm);
        assert!(source_is_none);
        assert!(!rendered.contains("Redirect"));
        for token in expected_tokens {
            assert!(
                rendered.contains(token),
                "expected canonical spelling {token} in rendered refusal: {rendered}",
            );
        }
    }
} // composition_refusal_member_display_source_and_bounded_size_cover_all_variants
