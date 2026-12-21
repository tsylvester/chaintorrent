//! Unit tests proving [`CredentialStoreSlotReceipt`] infallible constructors, `try_new` invariant validation, accessors, and secret-free `Display` for [`super`].

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, OutputSlotCustodyMode, build_fencing_token,
};
use protocol_products::deployment_identity::build_principal_id;

use crate::declaration::{
    CredentialStoreIdentifier, CredentialStoreOperationKind,
    DistinctWrappingKeySlotPairParamsOverrides, WRAPPING_KEY_SLOT_ID_BYTE_LENGTH,
    WrappingKeySlotIdConstructorParamsOverrides, WrappingKeySlotLifecycleState,
    WrappingKeyWidthClass, build_distinct_wrapping_key_slot_pair, build_wrapping_key_slot_id,
};

use super::{
    CredentialStorePortValidationError, CredentialStoreSlotReceipt,
    CredentialStoreSlotReceiptConstructorParamsOverrides, CredentialStoreSlotSubject,
    CredentialStoreSlotSubjectKind, LoadWrappingKeyReceiptParamsOverrides,
    SingleSlotIrreversibleOperationKind, SingleSlotIrreversibleReceiptParamsOverrides,
    SlotTransitionOperationKind, SlotTransitionReceiptParamsOverrides,
    build_credential_store_slot_receipt_constructor_params, build_load_wrapping_key_receipt_params,
    build_single_slot_irreversible_receipt_params, build_slot_transition_receipt_params,
};

/// Covers: IW-04, CR-07, BRANCH-SLOT-RECEIPT-NEW-INFALLIBLE
/// Contract: CredentialStoreSlotReceipt infallible constructors seal narrowed operation kind, subject, deterministic resulting state and custody mode, and optional fencing token, rendering non-secret Display output.
/// Arrange: params for StoreWrappingKey, FinalizeWrappingKey, CompensateWrappingKey, LoadWrappingKey, RotateWrappingKey, and RetireWrappingKey with distinct slot IDs, holder principal, and FencingToken(5).
/// Act: construct receipts via new_single_slot_irreversible, new_load, and new_slot_transition, read every accessor, and format via Display.
/// Assert: every receipt carries the exact member identifier, holder principal, operation kind, slot subject, primary/related slot IDs, width, lifecycle state, custody mode, and fencing token, and Display renders non-secret identifier spellings, slot hex, and fencing token.
#[test]
fn slot_receipt_infallible_constructors_seal_invariants_and_render_secret_free_display() {
    // Arrange
    let principal = build_principal_id(Default::default());
    let origin = build_wrapping_key_slot_id(WrappingKeySlotIdConstructorParamsOverrides {
        bytes: Some([0x11_u8; WRAPPING_KEY_SLOT_ID_BYTE_LENGTH]),
    });
    let target = build_wrapping_key_slot_id(WrappingKeySlotIdConstructorParamsOverrides {
        bytes: Some([0x22_u8; WRAPPING_KEY_SLOT_ID_BYTE_LENGTH]),
    });
    let pair = build_distinct_wrapping_key_slot_pair(DistinctWrappingKeySlotPairParamsOverrides {
        origin_slot_id: Some(origin),
        target_slot_id: Some(target),
    });
    let token = build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(5) });

    // Act
    let store = CredentialStoreSlotReceipt::new_single_slot_irreversible(
        build_single_slot_irreversible_receipt_params(
            SingleSlotIrreversibleReceiptParamsOverrides {
                member_identifier: Some(CredentialStoreIdentifier::WindowsDpapi),
                holder_principal: Some(principal.clone()),
                operation: Some(SingleSlotIrreversibleOperationKind::StoreWrappingKey),
                target_slot_id: Some(target),
                wrapping_key_width: Some(WrappingKeyWidthClass::Bits256),
                settled_fencing_token: Some(token),
            },
        ),
    );
    let finalize = CredentialStoreSlotReceipt::new_single_slot_irreversible(
        build_single_slot_irreversible_receipt_params(
            SingleSlotIrreversibleReceiptParamsOverrides {
                operation: Some(SingleSlotIrreversibleOperationKind::FinalizeWrappingKey),
                target_slot_id: Some(target),
                settled_fencing_token: Some(token),
                ..Default::default()
            },
        ),
    );
    let compensate = CredentialStoreSlotReceipt::new_single_slot_irreversible(
        build_single_slot_irreversible_receipt_params(
            SingleSlotIrreversibleReceiptParamsOverrides {
                operation: Some(SingleSlotIrreversibleOperationKind::CompensateWrappingKey),
                target_slot_id: Some(target),
                settled_fencing_token: Some(token),
                ..Default::default()
            },
        ),
    );
    let load = CredentialStoreSlotReceipt::new_load(build_load_wrapping_key_receipt_params(
        LoadWrappingKeyReceiptParamsOverrides {
            member_identifier: Some(CredentialStoreIdentifier::LinuxSecretService),
            target_slot_id: Some(origin),
            wrapping_key_width: Some(WrappingKeyWidthClass::Bits512),
            ..Default::default()
        },
    ));
    let rotate = CredentialStoreSlotReceipt::new_slot_transition(
        build_slot_transition_receipt_params(SlotTransitionReceiptParamsOverrides {
            operation: Some(SlotTransitionOperationKind::RotateWrappingKey),
            slot_pair: Some(pair),
            settled_fencing_token: Some(token),
            ..Default::default()
        }),
    );
    let retire = CredentialStoreSlotReceipt::new_slot_transition(
        build_slot_transition_receipt_params(SlotTransitionReceiptParamsOverrides {
            operation: Some(SlotTransitionOperationKind::RetireWrappingKey),
            slot_pair: Some(pair),
            settled_fencing_token: Some(token),
            ..Default::default()
        }),
    );
    let store_disp = format!("{store}");
    let load_disp = format!("{load}");
    let rotate_disp = format!("{rotate}");

    // Assert
    assert_eq!(
        store.member_identifier(),
        CredentialStoreIdentifier::WindowsDpapi
    );
    assert_eq!(store.holder_principal(), &principal);
    assert_eq!(
        store.operation_kind(),
        CredentialStoreOperationKind::StoreWrappingKey
    );
    assert_eq!(
        store.slot_subject(),
        CredentialStoreSlotSubject::SingleSlot {
            target_slot_id: target,
        }
    );
    assert_eq!(store.primary_target_slot_id(), target);
    assert_eq!(store.related_slot_id(), None);
    assert_eq!(store.wrapping_key_width(), WrappingKeyWidthClass::Bits256);
    assert_eq!(
        store.resulting_slot_state(),
        WrappingKeySlotLifecycleState::Provisional
    );
    assert_eq!(
        store.outcome_custody_mode(),
        OutputSlotCustodyMode::PublicMultiUse
    );
    assert_eq!(store.settled_fencing_token(), Some(token));

    assert_eq!(
        finalize.resulting_slot_state(),
        WrappingKeySlotLifecycleState::Active
    );
    assert_eq!(
        compensate.resulting_slot_state(),
        WrappingKeySlotLifecycleState::CompensatedRemoved
    );

    assert_eq!(
        load.member_identifier(),
        CredentialStoreIdentifier::LinuxSecretService
    );
    assert_eq!(
        load.operation_kind(),
        CredentialStoreOperationKind::LoadWrappingKey
    );
    assert_eq!(load.primary_target_slot_id(), origin);
    assert_eq!(load.related_slot_id(), None);
    assert_eq!(load.wrapping_key_width(), WrappingKeyWidthClass::Bits512);
    assert_eq!(
        load.resulting_slot_state(),
        WrappingKeySlotLifecycleState::Active
    );
    assert_eq!(
        load.outcome_custody_mode(),
        OutputSlotCustodyMode::EncryptedMultiUse
    );
    assert_eq!(load.settled_fencing_token(), None);

    assert_eq!(
        rotate.operation_kind(),
        CredentialStoreOperationKind::RotateWrappingKey
    );
    assert_eq!(rotate.primary_target_slot_id(), target);
    assert_eq!(rotate.related_slot_id(), Some(origin));
    assert_eq!(
        rotate.resulting_slot_state(),
        WrappingKeySlotLifecycleState::Provisional
    );
    assert_eq!(rotate.settled_fencing_token(), Some(token));

    assert_eq!(
        retire.operation_kind(),
        CredentialStoreOperationKind::RetireWrappingKey
    );
    assert_eq!(retire.primary_target_slot_id(), origin);
    assert_eq!(retire.related_slot_id(), Some(target));
    assert_eq!(
        retire.resulting_slot_state(),
        WrappingKeySlotLifecycleState::Retired
    );
    assert_eq!(retire.settled_fencing_token(), Some(token));

    assert!(store_disp.contains("windows_dpapi"));
    assert!(store_disp.contains("store_wrapping_key"));
    assert!(store_disp.contains("FencingToken(5)"));
    assert!(store_disp.contains("22222222"));
    assert!(load_disp.contains("linux_secret_service"));
    assert!(load_disp.contains("load_wrapping_key"));
    assert!(load_disp.contains("encrypted_multi_use"));
    assert!(load_disp.contains("none"));
    assert!(rotate_disp.contains("rotate_wrapping_key"));
    assert!(rotate_disp.contains("rotation"));
    assert!(rotate_disp.contains("11111111"));
} // slot_receipt_infallible_constructors_seal_invariants_and_render_secret_free_display

/// Covers: IW-04, BRANCH-SLOT-RECEIPT-TRY-NEW-SUBJECT-MISMATCH
/// Contract: CredentialStoreSlotReceipt::try_new rejects mismatched operation_kind and slot_subject topology with SlotSubjectOperationMismatch.
/// Arrange: table of mismatched (operation_kind, slot_subject, expected subject_kind) cases covering SingleSlot on RotateWrappingKey, Rotation on StoreWrappingKey, and Retirement on RotateWrappingKey.
/// Act: invoke CredentialStoreSlotReceipt::try_new on each row.
/// Assert: every row returns Err(SlotSubjectOperationMismatch { operation_kind, subject_kind }).
#[test]
fn slot_receipt_try_new_rejects_mismatched_slot_subject_topology() {
    // Arrange
    let pair = build_distinct_wrapping_key_slot_pair(Default::default());
    let cases = [
        (
            "BRANCH-SLOT-RECEIPT-TRY-NEW-SUBJECT-MISMATCH:single_slot_on_rotate",
            build_credential_store_slot_receipt_constructor_params(
                CredentialStoreSlotReceiptConstructorParamsOverrides {
                    operation_kind: Some(CredentialStoreOperationKind::RotateWrappingKey),
                    slot_subject: Some(CredentialStoreSlotSubject::SingleSlot {
                        target_slot_id: build_wrapping_key_slot_id(Default::default()),
                    }),
                    ..Default::default()
                },
            ),
            CredentialStorePortValidationError::SlotSubjectOperationMismatch {
                operation_kind: CredentialStoreOperationKind::RotateWrappingKey,
                subject_kind: CredentialStoreSlotSubjectKind::SingleSlot,
            },
        ),
        (
            "BRANCH-SLOT-RECEIPT-TRY-NEW-SUBJECT-MISMATCH:rotation_on_store",
            build_credential_store_slot_receipt_constructor_params(
                CredentialStoreSlotReceiptConstructorParamsOverrides {
                    operation_kind: Some(CredentialStoreOperationKind::StoreWrappingKey),
                    slot_subject: Some(CredentialStoreSlotSubject::Rotation { slot_pair: pair }),
                    ..Default::default()
                },
            ),
            CredentialStorePortValidationError::SlotSubjectOperationMismatch {
                operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
                subject_kind: CredentialStoreSlotSubjectKind::Rotation,
            },
        ),
        (
            "BRANCH-SLOT-RECEIPT-TRY-NEW-SUBJECT-MISMATCH:retirement_on_rotate",
            build_credential_store_slot_receipt_constructor_params(
                CredentialStoreSlotReceiptConstructorParamsOverrides {
                    operation_kind: Some(CredentialStoreOperationKind::RotateWrappingKey),
                    slot_subject: Some(CredentialStoreSlotSubject::Retirement { slot_pair: pair }),
                    ..Default::default()
                },
            ),
            CredentialStorePortValidationError::SlotSubjectOperationMismatch {
                operation_kind: CredentialStoreOperationKind::RotateWrappingKey,
                subject_kind: CredentialStoreSlotSubjectKind::Retirement,
            },
        ),
    ];

    for (case_name, params, expected_err) in cases {
        // Act
        let result = CredentialStoreSlotReceipt::try_new(params);

        // Assert
        assert_eq!(result, Err(expected_err), "case {case_name}");
    }
} // slot_receipt_try_new_rejects_mismatched_slot_subject_topology

/// Covers: IW-04, BRANCH-SLOT-RECEIPT-TRY-NEW-STATE-MISMATCH
/// Contract: CredentialStoreSlotReceipt::try_new rejects a resulting_slot_state incompatible with operation_kind with ResultingSlotStateMismatch.
/// Arrange: StoreWrappingKey constructor params overriding resulting_slot_state to Active instead of Provisional.
/// Act: invoke CredentialStoreSlotReceipt::try_new.
/// Assert: returns Err(ResultingSlotStateMismatch { operation_kind: StoreWrappingKey, expected_state: Provisional, actual_state: Active }).
#[test]
fn slot_receipt_try_new_rejects_mismatched_resulting_slot_state() {
    // Arrange
    let params = build_credential_store_slot_receipt_constructor_params(
        CredentialStoreSlotReceiptConstructorParamsOverrides {
            resulting_slot_state: Some(WrappingKeySlotLifecycleState::Active),
            ..Default::default()
        },
    );

    // Act
    let result = CredentialStoreSlotReceipt::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(
            CredentialStorePortValidationError::ResultingSlotStateMismatch {
                operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
                expected_state: WrappingKeySlotLifecycleState::Provisional,
                actual_state: WrappingKeySlotLifecycleState::Active,
            }
        )
    );
} // slot_receipt_try_new_rejects_mismatched_resulting_slot_state

/// Covers: IW-04, BRANCH-SLOT-RECEIPT-TRY-NEW-CUSTODY-MODE-MISMATCH
/// Contract: CredentialStoreSlotReceipt::try_new rejects an outcome_custody_mode disagreeing with operation_kind.output_custody_mode() with ReceiptCustodyModeMismatch.
/// Arrange: StoreWrappingKey constructor params overriding outcome_custody_mode to EncryptedMultiUse instead of PublicMultiUse.
/// Act: invoke CredentialStoreSlotReceipt::try_new.
/// Assert: returns Err(ReceiptCustodyModeMismatch { operation_kind: StoreWrappingKey, expected_custody_mode: PublicMultiUse, actual_custody_mode: EncryptedMultiUse }).
#[test]
fn slot_receipt_try_new_rejects_mismatched_custody_mode() {
    // Arrange
    let params = build_credential_store_slot_receipt_constructor_params(
        CredentialStoreSlotReceiptConstructorParamsOverrides {
            outcome_custody_mode: Some(OutputSlotCustodyMode::EncryptedMultiUse),
            ..Default::default()
        },
    );

    // Act
    let result = CredentialStoreSlotReceipt::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(
            CredentialStorePortValidationError::ReceiptCustodyModeMismatch {
                operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
                expected_custody_mode: OutputSlotCustodyMode::PublicMultiUse,
                actual_custody_mode: OutputSlotCustodyMode::EncryptedMultiUse,
            }
        )
    );
} // slot_receipt_try_new_rejects_mismatched_custody_mode

/// Covers: IW-04, BRANCH-SLOT-RECEIPT-TRY-NEW-MISSING-FENCING-TOKEN
/// Contract: CredentialStoreSlotReceipt::try_new rejects an irreversible operation receipt with settled_fencing_token: None.
/// Arrange: StoreWrappingKey constructor params overriding settled_fencing_token to None.
/// Act: invoke CredentialStoreSlotReceipt::try_new.
/// Assert: returns Err(MissingFencingTokenForIrreversibleOperation { operation_kind: StoreWrappingKey }).
#[test]
fn slot_receipt_try_new_rejects_missing_fencing_token_on_irreversible_operation() {
    // Arrange
    let params = build_credential_store_slot_receipt_constructor_params(
        CredentialStoreSlotReceiptConstructorParamsOverrides {
            settled_fencing_token: Some(None),
            ..Default::default()
        },
    );

    // Act
    let result = CredentialStoreSlotReceipt::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(
            CredentialStorePortValidationError::MissingFencingTokenForIrreversibleOperation {
                operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
            }
        )
    );
} // slot_receipt_try_new_rejects_missing_fencing_token_on_irreversible_operation

/// Covers: IW-04, BRANCH-SLOT-RECEIPT-TRY-NEW-UNEXPECTED-READ-FENCING-TOKEN
/// Contract: CredentialStoreSlotReceipt::try_new rejects a LoadWrappingKey receipt carrying Some(fencing_token).
/// Arrange: LoadWrappingKey constructor params with Active state, EncryptedMultiUse custody mode, and Some(FencingToken(3)).
/// Act: invoke CredentialStoreSlotReceipt::try_new.
/// Assert: returns Err(UnexpectedFencingTokenOnReadOperation { fencing_token: FencingToken(3) }).
#[test]
fn slot_receipt_try_new_rejects_unexpected_fencing_token_on_read_operation() {
    // Arrange
    let token = build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(3) });
    let params = build_credential_store_slot_receipt_constructor_params(
        CredentialStoreSlotReceiptConstructorParamsOverrides {
            operation_kind: Some(CredentialStoreOperationKind::LoadWrappingKey),
            resulting_slot_state: Some(WrappingKeySlotLifecycleState::Active),
            outcome_custody_mode: Some(OutputSlotCustodyMode::EncryptedMultiUse),
            settled_fencing_token: Some(Some(token)),
            ..Default::default()
        },
    );

    // Act
    let result = CredentialStoreSlotReceipt::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(
            CredentialStorePortValidationError::UnexpectedFencingTokenOnReadOperation {
                fencing_token: token,
            }
        )
    );
} // slot_receipt_try_new_rejects_unexpected_fencing_token_on_read_operation

/// Covers: IW-04, BRANCH-SLOT-RECEIPT-TRY-NEW-VALID
/// Contract: CredentialStoreSlotReceipt::try_new admits valid constructor params for both irreversible operations (with fencing token) and read-only LoadWrappingKey (without fencing token).
/// Arrange: valid StoreWrappingKey, LoadWrappingKey, and RetireWrappingKey constructor params.
/// Act: invoke CredentialStoreSlotReceipt::try_new on all three.
/// Assert: all three return Ok with exact matching accessors.
#[test]
fn slot_receipt_try_new_admits_valid_irreversible_and_read_receipts() {
    // Arrange
    let store_params = build_credential_store_slot_receipt_constructor_params(Default::default());
    let load_params = build_credential_store_slot_receipt_constructor_params(
        CredentialStoreSlotReceiptConstructorParamsOverrides {
            operation_kind: Some(CredentialStoreOperationKind::LoadWrappingKey),
            resulting_slot_state: Some(WrappingKeySlotLifecycleState::Active),
            outcome_custody_mode: Some(OutputSlotCustodyMode::EncryptedMultiUse),
            settled_fencing_token: Some(None),
            ..Default::default()
        },
    );
    let pair = build_distinct_wrapping_key_slot_pair(Default::default());
    let retire_params = build_credential_store_slot_receipt_constructor_params(
        CredentialStoreSlotReceiptConstructorParamsOverrides {
            operation_kind: Some(CredentialStoreOperationKind::RetireWrappingKey),
            slot_subject: Some(CredentialStoreSlotSubject::Retirement { slot_pair: pair }),
            resulting_slot_state: Some(WrappingKeySlotLifecycleState::Retired),
            outcome_custody_mode: Some(OutputSlotCustodyMode::PublicMultiUse),
            ..Default::default()
        },
    );

    // Act
    let store = CredentialStoreSlotReceipt::try_new(store_params);
    let load = CredentialStoreSlotReceipt::try_new(load_params);
    let retire = CredentialStoreSlotReceipt::try_new(retire_params);

    // Assert
    let store_ok = store.expect("valid StoreWrappingKey receipt");
    let load_ok = load.expect("valid LoadWrappingKey receipt");
    let retire_ok = retire.expect("valid RetireWrappingKey receipt");
    assert_eq!(
        store_ok.operation_kind(),
        CredentialStoreOperationKind::StoreWrappingKey
    );
    assert_eq!(load_ok.settled_fencing_token(), None);
    assert_eq!(retire_ok.primary_target_slot_id(), pair.origin_slot_id());
    assert_eq!(retire_ok.related_slot_id(), Some(pair.target_slot_id()));
} // slot_receipt_try_new_admits_valid_irreversible_and_read_receipts
