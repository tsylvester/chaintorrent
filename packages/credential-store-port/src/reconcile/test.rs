//! Unit tests for closed-set identifiers, conflict/violation projections, and declaration-only member `Debug` in [`super`].

use std::collections::BTreeSet;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::FencingToken;
use boundary_wrappers::single_use_wrapper::{SingleUseScope, SingleUseWrapperError};
use idempotency_store_port::declaration::SingleUseCustodySlotForm;
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId,
    PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdView, build_principal_id,
};

use crate::declaration::{
    CredentialStoreIdentifier, CredentialStoreOperationKind, WRAPPING_KEY_SLOT_ID_BYTE_LENGTH,
    WrappingKeySlotId, WrappingKeySlotIdConstructorParams, WrappingKeySlotLifecycleState,
    WrappingKeyWidthClass, build_wrapping_key_slot_id,
};
use crate::port::CredentialStorePortValidationError;

use super::interface::{
    CredentialStoreCustodiedSlotViolation, CredentialStoreEmittedOutputViolation,
    CredentialStoreObservedConflictKind, CredentialStoreObservedConflictReason,
    CredentialStoreReconcileRecoveryClassification, CredentialStoreReconcileResolution,
};
use super::mock::{
    CredentialStoreReconcileDepsOverrides, CredentialStoreReconcileMemberOverrides,
    build_credential_store_reconcile_deps, build_credential_store_reconcile_member,
};
use super::test_harness::{ReconcileUnitTestReturn, ScriptedCredentialStorePort};

/// Covers: XA-03@v2, IW-04@v2, BRANCH-CLOSED-SET-ORDER
/// Contract: ALL across CredentialStoreReconcileResolution, CredentialStoreObservedConflictKind, and CredentialStoreReconcileRecoveryClassification matches BTreeSet iteration in strictly ascending Ord and tag order, and CredentialStoreObservedConflictReason orders deterministically.
/// Arrange: reversed slices of all three unit closed sets plus three CredentialStoreObservedConflictReason variants in reverse declaration order.
/// Act: insert each set into a BTreeSet and inspect adjacent Ord pairs and tag sequences.
/// Assert: BTreeSet iteration matches ALL verbatim with tags 1..=N and strictly ascending pairwise Ord.
#[test]
fn closed_set_enums_order_by_ascending_all_and_tags() {
    // Arrange
    let res_rev = [
        CredentialStoreReconcileResolution::ReexecutedOnKeystore,
        CredentialStoreReconcileResolution::ObservedAlreadyApplied,
        CredentialStoreReconcileResolution::AlreadySettledReplay,
    ];
    let conflict_rev = [
        CredentialStoreObservedConflictKind::IncompatibleLifecycleState,
        CredentialStoreObservedConflictKind::WrappingKeyWidthDisagreement,
        CredentialStoreObservedConflictKind::MissingSourceSlot,
    ];
    let recovery_rev = [
        CredentialStoreReconcileRecoveryClassification::EscalateToOperator,
        CredentialStoreReconcileRecoveryClassification::DurablySettledObservedFailure,
        CredentialStoreReconcileRecoveryClassification::RetryAfterLeaseOrKeystoreRecovery,
        CredentialStoreReconcileRecoveryClassification::InspectCallerPreconditions,
    ];
    let reason_a = CredentialStoreObservedConflictReason::MissingSourceSlot {
        operation_kind: CredentialStoreOperationKind::FinalizeWrappingKey,
    };
    let reason_b = CredentialStoreObservedConflictReason::WrappingKeyWidthDisagreement {
        expected_width: WrappingKeyWidthClass::Bits256,
        observed_width: WrappingKeyWidthClass::Bits512,
    };
    let reason_c = CredentialStoreObservedConflictReason::IncompatibleLifecycleState {
        operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
        observed_state: WrappingKeySlotLifecycleState::Active,
    };

    // Act
    let res_ordered: Vec<_> = BTreeSet::from(res_rev).into_iter().collect();
    let conflict_ordered: Vec<_> = BTreeSet::from(conflict_rev).into_iter().collect();
    let recovery_ordered: Vec<_> = BTreeSet::from(recovery_rev).into_iter().collect();
    let reasons_ordered: Vec<_> = BTreeSet::from([reason_c, reason_b, reason_a])
        .into_iter()
        .collect();

    // Assert
    assert_eq!(
        res_ordered.as_slice(),
        CredentialStoreReconcileResolution::ALL.as_slice()
    );
    assert_eq!(
        CredentialStoreReconcileResolution::ALL.map(CredentialStoreReconcileResolution::tag),
        [1_u8, 2_u8, 3_u8]
    );
    assert_eq!(
        conflict_ordered.as_slice(),
        CredentialStoreObservedConflictKind::ALL.as_slice()
    );
    assert_eq!(
        CredentialStoreObservedConflictKind::ALL.map(CredentialStoreObservedConflictKind::tag),
        [1_u8, 2_u8, 3_u8]
    );
    assert_eq!(
        recovery_ordered.as_slice(),
        CredentialStoreReconcileRecoveryClassification::ALL.as_slice()
    );
    assert_eq!(
        CredentialStoreReconcileRecoveryClassification::ALL
            .map(CredentialStoreReconcileRecoveryClassification::tag),
        [1_u8, 2_u8, 3_u8, 4_u8]
    );
    assert_eq!(reasons_ordered, vec![reason_a, reason_b, reason_c]);
    assert!(reason_a < reason_b && reason_b < reason_c);
    assert!(
        CredentialStoreObservedConflictReason::MissingSourceSlot {
            operation_kind: CredentialStoreOperationKind::FinalizeWrappingKey,
        } < CredentialStoreObservedConflictReason::MissingSourceSlot {
            operation_kind: CredentialStoreOperationKind::RetireWrappingKey,
        }
    );
    assert!(
        CredentialStoreObservedConflictReason::WrappingKeyWidthDisagreement {
            expected_width: WrappingKeyWidthClass::Bits256,
            observed_width: WrappingKeyWidthClass::Bits256,
        } < reason_b
            && reason_b
                < CredentialStoreObservedConflictReason::WrappingKeyWidthDisagreement {
                    expected_width: WrappingKeyWidthClass::Bits512,
                    observed_width: WrappingKeyWidthClass::Bits256,
                }
    );
    assert!(
        CredentialStoreObservedConflictReason::IncompatibleLifecycleState {
            operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
            observed_state: WrappingKeySlotLifecycleState::Provisional,
        } < reason_c
            && reason_c
                < CredentialStoreObservedConflictReason::IncompatibleLifecycleState {
                    operation_kind: CredentialStoreOperationKind::RotateWrappingKey,
                    observed_state: WrappingKeySlotLifecycleState::Active,
                }
    );
} // closed_set_enums_order_by_ascending_all_and_tags

/// Covers: XA-03@v2, IW-04@v2, BRANCH-IDENTIFIER-SPELLING-AND-TAG
/// Contract: Every variant of CredentialStoreReconcileResolution, CredentialStoreObservedConflictKind, and CredentialStoreReconcileRecoveryClassification maps to its distinct canonical snake-case name() and nonzero tag().
/// Arrange: ALL arrays for all three unit closed-set enums.
/// Act: map each variant to (variant.name(), variant.tag()).
/// Assert: every name and tag pair matches the documented specification verbatim.
#[test]
fn closed_set_identifier_spellings_and_nonzero_tags_match_contract() {
    // Arrange
    let res_all = CredentialStoreReconcileResolution::ALL;
    let conflict_all = CredentialStoreObservedConflictKind::ALL;
    let recovery_all = CredentialStoreReconcileRecoveryClassification::ALL;

    // Act
    let res_pairs = res_all.map(|v| (v.name(), v.tag()));
    let conflict_pairs = conflict_all.map(|v| (v.name(), v.tag()));
    let recovery_pairs = recovery_all.map(|v| (v.name(), v.tag()));

    // Assert
    assert_eq!(
        res_pairs,
        [
            ("already_settled_replay", 1_u8),
            ("observed_already_applied", 2_u8),
            ("reexecuted_on_keystore", 3_u8),
        ]
    );
    assert_eq!(
        conflict_pairs,
        [
            ("missing_source_slot", 1_u8),
            ("wrapping_key_width_disagreement", 2_u8),
            ("incompatible_lifecycle_state", 3_u8),
        ]
    );
    assert_eq!(
        recovery_pairs,
        [
            ("inspect_caller_preconditions", 1_u8),
            ("retry_after_lease_or_keystore_recovery", 2_u8),
            ("durably_settled_observed_failure", 3_u8),
            ("escalate_to_operator", 4_u8),
        ]
    );
} // closed_set_identifier_spellings_and_nonzero_tags_match_contract

/// Covers: XA-03@v2, BRANCH-RECOVERY-CLASSIFICATION-PREDICATES
/// Contract: requires_operator_escalation() is true solely on EscalateToOperator and is_durably_settled_failure() is true solely on DurablySettledObservedFailure.
/// Arrange: all four variants of CredentialStoreReconcileRecoveryClassification::ALL.
/// Act: evaluate (requires_operator_escalation(), is_durably_settled_failure()) for every variant.
/// Assert: exact boolean pairs match (false, false), (false, false), (false, true), (true, false).
#[test]
fn recovery_classification_predicates_return_exact_booleans() {
    // Arrange
    let all = CredentialStoreReconcileRecoveryClassification::ALL;

    // Act
    let pairs = all.map(|c| {
        (
            c.requires_operator_escalation(),
            c.is_durably_settled_failure(),
        )
    });

    // Assert
    assert_eq!(
        pairs,
        [(false, false), (false, false), (false, true), (true, false)]
    );
} // recovery_classification_predicates_return_exact_booleans

/// Covers: XA-03@v2, IW-04@v2, CR-07@v2, BRANCH-CONFLICT-AND-VIOLATION-PROJECTIONS-AND-DISPLAY
/// Contract: ObservedConflictReason projects kind(), CustodiedSlotViolation projects wrapper_error(), EmittedOutputViolation projects port_validation_error(), and all three format secret-free Display text from canonical snake-case names and descriptors.
/// Arrange: every variant of CredentialStoreObservedConflictReason, CredentialStoreCustodiedSlotViolation, and CredentialStoreEmittedOutputViolation.
/// Act: evaluate kind(), wrapper_error(), port_validation_error(), and Display formatting across every variant.
/// Assert: projections match each variant and Display output contains canonical snake-case names and descriptors without Debug enum names.
#[test]
fn conflict_and_violation_projections_and_display_are_secret_free() -> ReconcileUnitTestReturn {
    // Arrange
    let missing = CredentialStoreObservedConflictReason::MissingSourceSlot {
        operation_kind: CredentialStoreOperationKind::FinalizeWrappingKey,
    };
    let width_mismatch = CredentialStoreObservedConflictReason::WrappingKeyWidthDisagreement {
        expected_width: WrappingKeyWidthClass::Bits256,
        observed_width: WrappingKeyWidthClass::Bits512,
    };
    let state_mismatch = CredentialStoreObservedConflictReason::IncompatibleLifecycleState {
        operation_kind: CredentialStoreOperationKind::RetireWrappingKey,
        observed_state: WrappingKeySlotLifecycleState::Provisional,
    };

    let wrap_err = SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
        scope: SingleUseScope::EntitlementScope,
    };
    let c_idx = CredentialStoreCustodiedSlotViolation::UnexpectedSlotIndex {
        expected_slot_index: 0,
        actual_slot_index: 3,
    };
    let c_non_raw = CredentialStoreCustodiedSlotViolation::NonRawWrapperCustodyForm {
        actual_slot_form: SingleUseCustodySlotForm::DeploymentAllocation(
            DeploymentIdFormDescriptor::CanonicalBytes64,
        ),
    };
    let c_receipt = CredentialStoreCustodiedSlotViolation::ReceiptInspection(wrap_err);
    let c_exposure = CredentialStoreCustodiedSlotViolation::CustodyExposure(wrap_err);

    let port_val_err =
        CredentialStorePortValidationError::MissingFencingTokenForIrreversibleOperation {
            operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
        };
    let p_a = build_principal_id(Default::default());
    let p_b = PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
        view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
            bytes: [0x99_u8; EVM_PRINCIPAL_ID_BYTES],
        }),
    })?;
    let slot_a = build_wrapping_key_slot_id(Default::default());
    let slot_b = WrappingKeySlotId::try_new(WrappingKeySlotIdConstructorParams {
        bytes: [0x88_u8; WRAPPING_KEY_SLOT_ID_BYTE_LENGTH],
    })?;
    let token_a = FencingToken::initial();
    let e_form = CredentialStoreEmittedOutputViolation::SlotFormConformance(port_val_err);
    let e_member = CredentialStoreEmittedOutputViolation::MemberIdentifierDisagreement {
        expected_identifier: CredentialStoreIdentifier::MacosKeychain,
        actual_identifier: CredentialStoreIdentifier::LinuxSecretService,
    };
    let e_holder = CredentialStoreEmittedOutputViolation::HolderPrincipalDisagreement {
        expected_principal: p_a,
        actual_principal: p_b,
    };
    let e_op = CredentialStoreEmittedOutputViolation::OperationKindDisagreement {
        expected_operation: CredentialStoreOperationKind::RotateWrappingKey,
        actual_operation: CredentialStoreOperationKind::StoreWrappingKey,
    };
    let e_slot = CredentialStoreEmittedOutputViolation::TargetSlotSubjectDisagreement {
        expected_primary_slot: slot_a,
        actual_primary_slot: slot_b,
        expected_related_slot: None,
        actual_related_slot: Some(slot_a),
    };
    let e_token = CredentialStoreEmittedOutputViolation::SettledFencingTokenDisagreement {
        expected_fencing_token: token_a,
        actual_fencing_token: None,
    };

    // Act
    let conflict_kinds = (missing.kind(), width_mismatch.kind(), state_mismatch.kind());
    let wrapper_errs = (
        c_idx.wrapper_error(),
        c_non_raw.wrapper_error(),
        c_receipt.wrapper_error(),
        c_exposure.wrapper_error(),
    );
    let port_errs = (
        e_form.port_validation_error(),
        e_member.port_validation_error(),
        e_holder.port_validation_error(),
        e_op.port_validation_error(),
        e_slot.port_validation_error(),
        e_token.port_validation_error(),
    );
    let displays = [
        missing.to_string(),
        width_mismatch.to_string(),
        state_mismatch.to_string(),
        c_idx.to_string(),
        c_non_raw.to_string(),
        c_receipt.to_string(),
        c_exposure.to_string(),
        e_form.to_string(),
        e_member.to_string(),
        e_holder.to_string(),
        e_op.to_string(),
        e_slot.to_string(),
        e_token.to_string(),
    ];

    // Assert
    assert_eq!(
        conflict_kinds,
        (
            CredentialStoreObservedConflictKind::MissingSourceSlot,
            CredentialStoreObservedConflictKind::WrappingKeyWidthDisagreement,
            CredentialStoreObservedConflictKind::IncompatibleLifecycleState,
        )
    );
    assert_eq!(wrapper_errs, (None, None, Some(&wrap_err), Some(&wrap_err)));
    assert_eq!(
        port_errs,
        (Some(&port_val_err), None, None, None, None, None)
    );
    assert!(
        displays[0].contains("missing_source_slot")
            && displays[0].contains("finalize_wrapping_key")
    );
    assert!(
        displays[1].contains("wrapping_key_256_bit")
            && displays[1].contains("wrapping_key_512_bit")
    );
    assert!(
        displays[2].contains("incompatible_lifecycle_state") && displays[2].contains("provisional")
    );
    assert!(displays[3].contains("expected=0") && displays[3].contains("actual=3"));
    assert!(displays[4].contains("non_raw_wrapper_custody_form"));
    assert!(displays[5].contains("receipt_inspection"));
    assert!(displays[6].contains("custody_exposure"));
    assert!(displays[7].contains("slot_form_conformance"));
    assert!(displays[8].contains("macos_keychain") && displays[8].contains("linux_secret_service"));
    assert!(displays[9].contains("principal_id_evm_bytes20"));
    assert!(
        displays[10].contains("rotate_wrapping_key") && displays[10].contains("store_wrapping_key")
    );
    assert!(displays[11].contains("target_slot_subject_disagreement"));
    assert!(
        displays[12].contains("settled_fencing_token_disagreement")
            && displays[12].contains("none")
    );
    assert!(
        !displays[0].contains("FinalizeWrappingKey")
            && !displays[1].contains("Bits256")
            && !displays[8].contains("MacosKeychain")
    );
    Ok(())
} // conflict_and_violation_projections_and_display_are_secret_free

/// Covers: XA-03@v2, IW-04@v2, CR-07@v2, BRANCH-RECONCILE-MEMBER-DEBUG-DECLARATION-ONLY
/// Contract: CredentialStoreReconcileMember and CredentialStoreReconcileDeps Debug formatting renders declaration metadata alone without requiring Debug on dyn ICredentialStorePort or exposing private adapter fields.
/// Arrange: a non-Debug ScriptedCredentialStorePort carrying private_sentinel wrapped inside CredentialStoreReconcileMember and CredentialStoreReconcileDeps.
/// Act: format both member and deps via std::fmt::Debug.
/// Assert: Debug outputs include CredentialStoreReconcileMember, CredentialStoreReconcileDeps, and MacosKeychain and omit the private adapter sentinel string.
#[test]
fn reconcile_member_and_deps_debug_format_declaration_only() {
    // Arrange
    let port = Arc::new(ScriptedCredentialStorePort::new(Vec::new(), Vec::new()));
    let sentinel = port.private_sentinel;
    let member = build_credential_store_reconcile_member(
        port,
        CredentialStoreReconcileMemberOverrides::default(),
    );
    let mut map = std::collections::BTreeMap::new();
    map.insert(CredentialStoreIdentifier::MacosKeychain, member.clone());
    let deps = build_credential_store_reconcile_deps(CredentialStoreReconcileDepsOverrides {
        credential_store_members: Some(map),
        idempotency_store_deps: None,
    });

    // Act
    let member_debug = format!("{member:?}");
    let deps_debug = format!("{deps:?}");

    // Assert
    assert!(member_debug.contains("CredentialStoreReconcileMember"));
    assert!(member_debug.contains("MacosKeychain"));
    assert!(!member_debug.contains(sentinel));
    assert!(deps_debug.contains("CredentialStoreReconcileDeps"));
    assert!(deps_debug.contains("MacosKeychain"));
    assert!(!deps_debug.contains(sentinel));
} // reconcile_member_and_deps_debug_format_declaration_only
