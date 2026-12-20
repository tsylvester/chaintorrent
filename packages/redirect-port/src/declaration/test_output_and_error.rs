//! Unit tests covering `RedirectOutput`, `RedirectDeclarationError` Display/source chains, and seeded `proptest` form strategies.

#![allow(clippy::expect_used)]

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, IdempotencyPrimitiveError,
};
use boundary_wrappers::secret_wrapper::SecretWrapperError;
use boundary_wrappers::single_use_wrapper::{
    SingleUseWrapperError, build_public_single_use_wrapper,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::{DeploymentIdentityError, PrincipalIdFormDescriptor};
use protocol_products::merkle_commitment::{
    MerkleCodecKind, MerkleCommitmentError, MerkleRootForm,
};

use super::{
    RedirectConsentSlotForm, RedirectCrossSlotRelation, RedirectDeclarationDomain,
    RedirectDeclarationError, RedirectFinalityMode, RedirectOperationKind, RedirectOutputSlotForms,
    RedirectOutputSlotFormsParams, RedirectScope, RedirectScopeFormOverrides,
    RedirectScopedBindingForm, RedirectSnapshotLifecycleState,
    arb_redirect_backup_snapshot_for_form, arb_redirect_backup_snapshot_form,
    arb_redirect_output_for_forms, arb_redirect_scope_form, arb_redirect_stage_plan_params,
    build_redirect_backup_snapshot_form, build_redirect_loopback_port, build_redirect_output,
    build_redirect_presence_nonce_length, build_redirect_scope_form,
};

/// Covers: SI-07, IC-06, BRANCH-OUTPUT-VERIFY-RECEIPT
/// Contract: RedirectOutput::verify_receipt validates operation, active_scope_form, and backup_snapshot against expected RedirectOutputSlotForms.
/// Arrange: valid RedirectOutput, derived matching expected RedirectOutputSlotForms, and mismatched operation and scope-form expectations.
/// Act: evaluate verify_receipt across matching and mismatched expectations.
/// Assert: matching forms return RedirectValidatedOutputView while mismatched operation and scope form return OutputOperationMismatch and ScopeFormMismatch.
#[test]
fn redirect_output_verify_receipt_enforces_operation_scope_and_snapshot() {
    // Arrange
    let output = build_redirect_output(Default::default());
    let expected = RedirectOutputSlotForms::from_validated_slots(RedirectOutputSlotFormsParams {
        operation: output.operation,
        scope_form: output.active_scope_form,
    });
    let wrong_op_expected =
        RedirectOutputSlotForms::from_validated_slots(RedirectOutputSlotFormsParams {
            operation: RedirectOperationKind::FinalizeRedirect,
            scope_form: output.active_scope_form,
        });
    let alt_scope = build_redirect_scope_form(RedirectScopeFormOverrides {
        scoped_binding: Some(RedirectScopedBindingForm::User),
        ..Default::default()
    });
    let wrong_scope_expected =
        RedirectOutputSlotForms::from_validated_slots(RedirectOutputSlotFormsParams {
            operation: output.operation,
            scope_form: alt_scope,
        });

    // Act
    let valid_view = output
        .verify_receipt(&expected)
        .expect("matching output verifies");
    let wrong_op_res = output.verify_receipt(&wrong_op_expected);
    let wrong_scope_res = output.verify_receipt(&wrong_scope_expected);

    // Assert
    assert_eq!(valid_view.operation, output.operation);
    assert_eq!(valid_view.active_scope_form, output.active_scope_form);
    assert_eq!(
        valid_view.backup_snapshot.form,
        output.backup_snapshot.form()
    );
    assert_eq!(
        wrong_op_res,
        Err(RedirectDeclarationError::OutputOperationMismatch {
            expected_operation: RedirectOperationKind::FinalizeRedirect,
            actual_operation: RedirectOperationKind::BackupAndApply,
        })
    );
    assert_eq!(
        wrong_scope_res,
        Err(RedirectDeclarationError::ScopeFormMismatch {
            expected_form: alt_scope,
            actual_form: output.active_scope_form,
        })
    );
} // redirect_output_verify_receipt_enforces_operation_scope_and_snapshot

/// Covers: SI-07, IC-06, BRANCH-ERROR-DISPLAY-AND-OPAQUE-SOURCE
/// Contract: Display renders non-empty secret-free diagnostics for every RedirectDeclarationError variant and Error::source returns Some for the five wrapped upstream errors and None for every local variant.
/// Arrange: representative instances of all 34 RedirectDeclarationError variants (5 wrapped upstream errors and 29 local variants).
/// Act: format every variant via Display and inspect std::error::Error::source with downcasting on wrapped variants.
/// Assert: every Display output is non-empty, all five wrapped variants downcast cleanly to their exact upstream error values, and all twenty-nine local variants return source() == None.
#[test]
fn declaration_error_display_and_source_cover_all_variants() {
    // Arrange
    let scope_form = build_redirect_scope_form(Default::default());
    let snap_form = build_redirect_backup_snapshot_form(Default::default());
    let port = build_redirect_loopback_port(Default::default());
    let wrapped_secret =
        RedirectDeclarationError::SecretWrapper(SecretWrapperError::EmptyDigestKey);
    let wrapped_single_use =
        RedirectDeclarationError::SingleUseWrapper(SingleUseWrapperError::ZeroDeclaredByteLength);
    let wrapped_idem = RedirectDeclarationError::IdempotencyPrimitive(
        IdempotencyPrimitiveError::EmptyFingerprintInput,
    );
    let wrapped_deploy = RedirectDeclarationError::DeploymentIdentity(
        DeploymentIdentityError::PrincipalIdFormMismatch {
            expected_form: PrincipalIdFormDescriptor::EvmBytes20,
            actual_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        },
    );
    let wrapped_merkle =
        RedirectDeclarationError::MerkleCommitment(MerkleCommitmentError::FormDescriptorMismatch);
    let local_variants = [
        RedirectDeclarationError::UnknownIdentifierName {
            domain: RedirectDeclarationDomain::RedirectScope,
            unrecognized_name: "bad".to_owned(),
        },
        RedirectDeclarationError::UnknownIdentifierTag {
            domain: RedirectDeclarationDomain::OperationKind,
            tag: 99,
        },
        RedirectDeclarationError::PrivilegedOrZeroLoopbackPort { port: 80 },
        RedirectDeclarationError::PassthroughCountExceedsMaximum {
            actual_count: 300,
            max_count: 256,
        },
        RedirectDeclarationError::PresenceNonceLengthOutOfBounds {
            declared_byte_length: 4,
            min_bytes: 16,
            max_bytes: 128,
        },
        RedirectDeclarationError::InvalidPresenceNonceDescriptor {
            actual_descriptor: build_public_single_use_wrapper(Default::default())
                .form_descriptor(),
        },
        RedirectDeclarationError::InvalidPresentMerkleRootForm {
            actual_form: MerkleRootForm::PlaintextAbsent {
                codec_kind: MerkleCodecKind::FieldFrame,
            },
        },
        RedirectDeclarationError::ScopeDisallowsDirectoryRoot {
            scope: RedirectScope::User,
        },
        RedirectDeclarationError::ScopeRequiresDirectoryRoot {
            scope: RedirectScope::Project,
        },
        RedirectDeclarationError::ConsentFormDisallowedForOperation {
            operation: RedirectOperationKind::BackupAndApply,
            consent_form: RedirectConsentSlotForm::SagaGoverned,
        },
        RedirectDeclarationError::NonIrreversibleDeclaration,
        RedirectDeclarationError::UnsupportedFinalityMode {
            finality_mode: RedirectFinalityMode::Terminal,
        },
        RedirectDeclarationError::EmptyAcceptedSet {
            domain: RedirectDeclarationDomain::BackupPolicy,
        },
        RedirectDeclarationError::IncompleteCohesiveOperationSet {
            missing_operation: RedirectOperationKind::FinalizeRedirect,
        },
        RedirectDeclarationError::IncompleteRequiredRelationSet {
            missing_relation: RedirectCrossSlotRelation::ConsentSlotMatchesOperation,
        },
        RedirectDeclarationError::IncompatibleAcceptedTargetBindings {
            scope: RedirectScope::Workspace,
        },
        RedirectDeclarationError::InvertedPresenceNonceBounds {
            min_bytes: 64,
            max_bytes: 16,
        },
        RedirectDeclarationError::PostAdmissionRefusalRequired,
        RedirectDeclarationError::ScopedBindingFormMismatch {
            expected_form: RedirectScopedBindingForm::User,
            actual_form: RedirectScopedBindingForm::ProxyUser,
        },
        RedirectDeclarationError::ConsentSlotFormMismatch {
            expected_form: RedirectConsentSlotForm::SagaGoverned,
            actual_form: RedirectConsentSlotForm::PresenceConfirmed {
                nonce_length: build_redirect_presence_nonce_length(Default::default()),
            },
        },
        RedirectDeclarationError::BackupSnapshotFormMismatch {
            expected_form: snap_form,
            actual_form: snap_form,
        },
        RedirectDeclarationError::ScopeFormMismatch {
            expected_form: scope_form,
            actual_form: scope_form,
        },
        RedirectDeclarationError::LoopbackPortMismatch {
            expected_port: port,
            actual_port: port,
        },
        RedirectDeclarationError::UnexpectedPriorSnapshotForApply,
        RedirectDeclarationError::MissingPriorSnapshotForTransition {
            operation: RedirectOperationKind::CompensateRestore,
        },
        RedirectDeclarationError::InvalidPriorSnapshotLifecycleForOperation {
            operation: RedirectOperationKind::FinalizeRedirect,
            lifecycle_state: RedirectSnapshotLifecycleState::FinalizedActive,
        },
        RedirectDeclarationError::TranscriptLengthOverflow,
        RedirectDeclarationError::ExecutionScopeDisallowedForOperation {
            operation: RedirectOperationKind::BackupAndApply,
            scope_kind: ExecutionIdempotencyScopeKind::SagaFinalizer,
        },
        RedirectDeclarationError::OutputOperationMismatch {
            expected_operation: RedirectOperationKind::BackupAndApply,
            actual_operation: RedirectOperationKind::CompensateRestore,
        },
    ];

    // Act & Assert
    assert_eq!(
        wrapped_secret
            .source()
            .and_then(|s| s.downcast_ref::<SecretWrapperError>()),
        Some(&SecretWrapperError::EmptyDigestKey)
    );
    assert_eq!(
        wrapped_single_use
            .source()
            .and_then(|s| s.downcast_ref::<SingleUseWrapperError>()),
        Some(&SingleUseWrapperError::ZeroDeclaredByteLength)
    );
    assert_eq!(
        wrapped_idem
            .source()
            .and_then(|s| s.downcast_ref::<IdempotencyPrimitiveError>()),
        Some(&IdempotencyPrimitiveError::EmptyFingerprintInput)
    );
    assert_eq!(
        wrapped_deploy
            .source()
            .and_then(|s| s.downcast_ref::<DeploymentIdentityError>()),
        Some(&DeploymentIdentityError::PrincipalIdFormMismatch {
            expected_form: PrincipalIdFormDescriptor::EvmBytes20,
            actual_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        })
    );
    assert_eq!(
        wrapped_merkle
            .source()
            .and_then(|s| s.downcast_ref::<MerkleCommitmentError>()),
        Some(&MerkleCommitmentError::FormDescriptorMismatch)
    );
    for wrapped in [
        &wrapped_secret,
        &wrapped_single_use,
        &wrapped_idem,
        &wrapped_deploy,
        &wrapped_merkle,
    ] {
        assert!(!wrapped.to_string().is_empty());
    }
    for local in &local_variants {
        assert!(!local.to_string().is_empty());
        assert!(local.source().is_none());
    }
} // declaration_error_display_and_source_cover_all_variants

/// Covers: SI-07, IC-06, BRANCH-BACKUP-SNAPSHOT-TRY-NEW-AND-VERIFY-RECEIPT, BRANCH-OUTPUT-VERIFY-RECEIPT
/// Contract: deterministic seeded proptest form strategies emit valid RedirectScopeForm, RedirectBackupSnapshotForm, RedirectStagePlanParams, RedirectBackupSnapshot, and RedirectOutput instances passing receipt verification.
/// Arrange: fixed-seed ChaCha TestRunner running 24 bounded samples over all five exported proptest strategies.
/// Act: draw samples from each strategy and run verify_receipt on generated snapshots and outputs.
/// Assert: every generated snapshot and output passes verify_receipt cleanly against its declared form within bounded time and memory.
#[test]
fn seeded_proptest_strategies_generate_receipt_conforming_samples() {
    // Arrange
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 24,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x5E_u8; 32]),
    );
    let scope_strat = arb_redirect_scope_form();
    let snap_form_strat = arb_redirect_backup_snapshot_form();
    let plan_strat = arb_redirect_stage_plan_params();

    // Act & Assert
    for _ in 0..24 {
        let scope_form = scope_strat
            .new_tree(&mut runner)
            .expect("scope form sample")
            .current();
        let snap_form = snap_form_strat
            .new_tree(&mut runner)
            .expect("snapshot form sample")
            .current();
        let plan = plan_strat
            .new_tree(&mut runner)
            .expect("plan params sample")
            .current();
        assert!(plan.loopback_port.get() >= 1_024);

        let snap = arb_redirect_backup_snapshot_for_form(snap_form)
            .new_tree(&mut runner)
            .expect("snapshot sample")
            .current();
        let snap_view = snap
            .verify_receipt(snap_form)
            .expect("generated snapshot passes verify_receipt");
        assert_eq!(snap_view.form, snap_form);

        let out_forms =
            RedirectOutputSlotForms::from_validated_slots(RedirectOutputSlotFormsParams {
                operation: plan.operation,
                scope_form,
            });
        let output = arb_redirect_output_for_forms(out_forms.clone())
            .new_tree(&mut runner)
            .expect("output sample")
            .current();
        let out_view = output
            .verify_receipt(&out_forms)
            .expect("generated output passes verify_receipt");
        assert_eq!(out_view.operation, plan.operation);
        assert_eq!(out_view.active_scope_form, scope_form);
    }
} // seeded_proptest_strategies_generate_receipt_conforming_samples
