//! Unit tests for [`CredentialStoreReconcileOutcome`] and `test-support` builders/mocks in [`super`].

use std::error::Error;

use boundary_wrappers::idempotency_primitives::FencingToken;
use boundary_wrappers::secret_wrapper::{SecretWrapper, SecretWrapperConstructorParams};
use protocol_products::deployment_identity::build_principal_id;

use crate::declaration::{
    CredentialStoreIdentifier, CredentialStoreOperationKind, WrappingKeyWidthClass,
    build_distinct_wrapping_key_slot_pair, build_wrapping_key_slot_id,
};
use crate::port::{
    CredentialStoreOutput, LoadWrappingKeyReceiptParams, LoadedWrappingKeyOutputParams,
    SingleSlotIrreversibleOperationKind, SingleSlotIrreversibleReceiptParams,
    SlotTransitionOperationKind, SlotTransitionReceiptParams, SlotTransitionReceiptParamsOverrides,
    build_credential_store_observed_slot, build_slot_transition_receipt_params,
};

use super::interface::{
    CREDENTIAL_STORE_RECONCILE_OUTCOME_SLOT_INDEX, CredentialStoreReconcileFn,
    CredentialStoreReconcileOutcome, CredentialStoreReconcileOutcomeValidationError,
    CredentialStoreReconcileResolution, SingleSlotReconcileOutcomeParams,
    SlotTransitionReconcileOutcomeParams, VerifiedOutputReconcileOutcomeParams,
};
use super::mock::{
    CredentialStoreReconcileParamsOverrides, SingleSlotReconcileOutcomeParamsOverrides,
    SlotTransitionReconcileOutcomeParamsOverrides, VerifiedOutputReconcileOutcomeParamsOverrides,
    build_credential_store_reconcile_deps, build_credential_store_reconcile_outcome,
    build_credential_store_reconcile_params, build_credential_store_reconcile_payload,
    build_custodied_wrapper_conformance_context, build_emitted_output_verification_context,
    build_fenced_credential_store_error, build_fenced_credential_store_error_params,
    build_incompatible_settled_outcome_context, build_observed_slot_fencing_conflict_context,
    build_settled_observed_conflict_context, build_single_slot_reconcile_outcome_params,
    build_slot_inspection_mismatch_context, build_slot_transition_reconcile_outcome_params,
    build_verified_output_reconcile_outcome_params, mock_reconcile_credential_store,
};
use super::test_harness::{ReconcileUnitTestReturn, poll_ready};

/// Covers: XA-03@v2, IW-04@v2, CR-07@v2, BRANCH-OUTCOME-NEW-INFALLIBLE
/// Contract: CredentialStoreReconcileOutcome::new_single_slot and new_slot_transition seal settled_fencing_token from receipt_params, emit zero loaded secret key, and project or move all fields intact.
/// Arrange: SingleSlotReconcileOutcomeParams (StoreWrappingKey) and SlotTransitionReconcileOutcomeParams (RotateWrappingKey with observed slot).
/// Act: construct both outcomes, read all accessors, and consume both via into_output().
/// Assert: resolution, settled_fencing_token, retention_expires_at_unix_millis, observed_slot, slot_receipt, and moved output match exactly with loaded_wrapping_key() == None.
#[test]
fn reconcile_outcome_infallible_constructors_project_and_move_fields() -> ReconcileUnitTestReturn {
    // Arrange
    let token_a = FencingToken::initial();
    let token_b = token_a.advance()?;
    let observed = build_credential_store_observed_slot(Default::default());
    let single_params = SingleSlotReconcileOutcomeParams {
        resolution: CredentialStoreReconcileResolution::AlreadySettledReplay,
        receipt_params: SingleSlotIrreversibleReceiptParams {
            member_identifier: CredentialStoreIdentifier::MacosKeychain,
            holder_principal: build_principal_id(Default::default()),
            operation: SingleSlotIrreversibleOperationKind::StoreWrappingKey,
            target_slot_id: build_wrapping_key_slot_id(Default::default()),
            wrapping_key_width: WrappingKeyWidthClass::Bits256,
            settled_fencing_token: token_a,
        },
        retention_expires_at_unix_millis: 1_700_000_050_000,
        observed_slot: None,
    };
    let transition_params = SlotTransitionReconcileOutcomeParams {
        resolution: CredentialStoreReconcileResolution::ObservedAlreadyApplied,
        receipt_params: SlotTransitionReceiptParams {
            member_identifier: CredentialStoreIdentifier::WindowsDpapi,
            holder_principal: build_principal_id(Default::default()),
            operation: SlotTransitionOperationKind::RotateWrappingKey,
            slot_pair: build_distinct_wrapping_key_slot_pair(Default::default()),
            wrapping_key_width: WrappingKeyWidthClass::Bits512,
            settled_fencing_token: token_b,
        },
        retention_expires_at_unix_millis: 1_700_000_090_000,
        observed_slot: Some(observed),
    };

    // Act
    let single = CredentialStoreReconcileOutcome::new_single_slot(single_params);
    let transition = CredentialStoreReconcileOutcome::new_slot_transition(transition_params);

    // Assert
    assert_eq!(
        single.resolution(),
        CredentialStoreReconcileResolution::AlreadySettledReplay
    );
    assert_eq!(single.settled_fencing_token(), token_a);
    assert_eq!(single.retention_expires_at_unix_millis(), 1_700_000_050_000);
    assert_eq!(single.observed_slot(), None);
    assert_eq!(single.output().slot_receipt(), single.slot_receipt());
    assert_eq!(single.slot_receipt().settled_fencing_token(), Some(token_a));
    assert!(single.into_output().loaded_wrapping_key().is_none());

    assert_eq!(
        transition.resolution(),
        CredentialStoreReconcileResolution::ObservedAlreadyApplied
    );
    assert_eq!(transition.settled_fencing_token(), token_b);
    assert_eq!(
        transition.retention_expires_at_unix_millis(),
        1_700_000_090_000
    );
    assert_eq!(transition.observed_slot(), Some(&observed));
    assert_eq!(
        transition.slot_receipt().operation_kind(),
        CredentialStoreOperationKind::RotateWrappingKey
    );
    assert!(transition.into_output().loaded_wrapping_key().is_none());
    Ok(())
} // reconcile_outcome_infallible_constructors_project_and_move_fields

/// Covers: XA-03@v2, IW-04@v2, CR-07@v2, BRANCH-OUTCOME-TRY-FROM-UNEXPECTED-LOADED-KEY, BRANCH-OUTCOME-TRY-FROM-NON-IRREVERSIBLE-OPERATION, BRANCH-OUTCOME-TRY-FROM-FENCING-TOKEN-MISMATCH, BRANCH-OUTCOME-TRY-FROM-VALID
/// Contract: try_from_verified_output rejects loaded wrapping keys (zeroizing them), rejects non-irreversible receipts, rejects mismatched fencing tokens, and admits conforming irreversible outputs.
/// Arrange: a LoadWrappingKey output carrying a SecretWrapper, a StoreWrappingKey output with mismatched fencing token, and a conforming StoreWrappingKey output.
/// Act: invoke CredentialStoreReconcileOutcome::try_from_verified_output on each candidate.
/// Assert: load output returns UnexpectedLoadedWrappingKey, mismatched token returns SettledFencingTokenMismatch, conforming output returns Ok with matching fields, and verify_irreversible_receipt_operation rejects LoadWrappingKey with NonIrreversibleReceiptOperation while admitting StoreWrappingKey.
#[test]
fn reconcile_outcome_try_from_verified_output_enforces_all_invariants() -> ReconcileUnitTestReturn {
    // Arrange
    let secret_form = WrappingKeyWidthClass::Bits256.secret_form_descriptor();
    let load_output = CredentialStoreOutput::try_new_load(LoadedWrappingKeyOutputParams {
        receipt_params: LoadWrappingKeyReceiptParams {
            member_identifier: CredentialStoreIdentifier::MacosKeychain,
            holder_principal: build_principal_id(Default::default()),
            target_slot_id: build_wrapping_key_slot_id(Default::default()),
            wrapping_key_width: WrappingKeyWidthClass::Bits256,
        },
        loaded_wrapping_key: SecretWrapper::try_new(SecretWrapperConstructorParams {
            form_descriptor: secret_form,
            secret_bytes: b"TEST_REJECTED_LOAD_WRAPPING_KEY!".to_vec(),
        })?,
    })?;
    let token_1 = FencingToken::initial();
    let token_2 = token_1.advance()?;
    let store_output =
        CredentialStoreOutput::new_single_slot_irreversible(SingleSlotIrreversibleReceiptParams {
            member_identifier: CredentialStoreIdentifier::MacosKeychain,
            holder_principal: build_principal_id(Default::default()),
            operation: SingleSlotIrreversibleOperationKind::StoreWrappingKey,
            target_slot_id: build_wrapping_key_slot_id(Default::default()),
            wrapping_key_width: WrappingKeyWidthClass::Bits256,
            settled_fencing_token: token_1,
        });

    // Act
    let loaded_err = CredentialStoreReconcileOutcome::try_from_verified_output(
        VerifiedOutputReconcileOutcomeParams {
            resolution: CredentialStoreReconcileResolution::ReexecutedOnKeystore,
            output: load_output,
            settled_fencing_token: token_1,
            retention_expires_at_unix_millis: 1_700_000_060_000,
            observed_slot: None,
        },
    );
    let token_err = CredentialStoreReconcileOutcome::try_from_verified_output(
        VerifiedOutputReconcileOutcomeParams {
            resolution: CredentialStoreReconcileResolution::ReexecutedOnKeystore,
            output: store_output.clone(),
            settled_fencing_token: token_2,
            retention_expires_at_unix_millis: 1_700_000_060_000,
            observed_slot: None,
        },
    );
    let valid = CredentialStoreReconcileOutcome::try_from_verified_output(
        VerifiedOutputReconcileOutcomeParams {
            resolution: CredentialStoreReconcileResolution::ReexecutedOnKeystore,
            output: store_output.clone(),
            settled_fencing_token: token_1,
            retention_expires_at_unix_millis: 1_700_000_060_000,
            observed_slot: None,
        },
    )?;
    let non_irrev_check = super::outcome::verify_irreversible_receipt_operation(
        CredentialStoreOperationKind::LoadWrappingKey,
    );
    let irrev_check = super::outcome::verify_irreversible_receipt_operation(
        CredentialStoreOperationKind::StoreWrappingKey,
    );
    let expected_non_irrev_err =
        CredentialStoreReconcileOutcomeValidationError::NonIrreversibleReceiptOperation {
            operation_kind: CredentialStoreOperationKind::LoadWrappingKey,
        };

    // Assert
    assert_eq!(
        loaded_err,
        Err(
            CredentialStoreReconcileOutcomeValidationError::UnexpectedLoadedWrappingKey {
                received_form: secret_form,
            }
        )
    );
    assert_eq!(
        token_err,
        Err(
            CredentialStoreReconcileOutcomeValidationError::SettledFencingTokenMismatch {
                expected_fencing_token: token_2,
                receipt_fencing_token: Some(token_1),
            }
        )
    );
    assert_eq!(valid.output(), &store_output);
    assert_eq!(valid.settled_fencing_token(), token_1);
    assert_eq!(non_irrev_check, Err(expected_non_irrev_err));
    assert_eq!(irrev_check, Ok(()));
    assert!(
        expected_non_irrev_err
            .to_string()
            .contains("load_wrapping_key")
    );
    assert!(expected_non_irrev_err.source().is_none());
    Ok(())
} // reconcile_outcome_try_from_verified_output_enforces_all_invariants

/// Covers: XA-03@v2, IW-04@v2, CR-07@v2, BRANCH-OUTCOME-DEBUG-DISPLAY-AND-DROP-SECRET-SAFE, BRANCH-OUTCOME-TEST-EQ-MATCH, BRANCH-OUTCOME-TEST-EQ-MISMATCH
/// Contract: CredentialStoreReconcileOutcome and VerifiedOutputReconcileOutcomeParams render secret-free Debug/Display summaries and compare equal iff all fields and constant-time output match.
/// Arrange: matching and differing pairs of CredentialStoreReconcileOutcome and VerifiedOutputReconcileOutcomeParams, plus a VerifiedOutputReconcileOutcomeParams carrying a SecretWrapper sentinel for Debug redaction check.
/// Act: format Debug/Display and evaluate PartialEq::eq across matching and single-field-differing pairs.
/// Assert: raw secret sentinel is absent from Debug, Display carries resolution name, identical pairs compare equal, and every single-field difference compares unequal.
#[test]
fn reconcile_outcome_formatting_and_test_equality_match_and_mismatch() -> ReconcileUnitTestReturn {
    // Arrange
    let base = build_credential_store_reconcile_outcome(Default::default());
    let clone = base.clone();
    let diff_res =
        build_credential_store_reconcile_outcome(SlotTransitionReconcileOutcomeParamsOverrides {
            resolution: Some(CredentialStoreReconcileResolution::AlreadySettledReplay),
            ..Default::default()
        });
    let diff_output =
        build_credential_store_reconcile_outcome(SlotTransitionReconcileOutcomeParamsOverrides {
            receipt_params: Some(build_slot_transition_receipt_params(
                SlotTransitionReceiptParamsOverrides {
                    member_identifier: Some(CredentialStoreIdentifier::WindowsDpapi),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let diff_receipt =
        build_credential_store_reconcile_outcome(SlotTransitionReconcileOutcomeParamsOverrides {
            receipt_params: Some(build_slot_transition_receipt_params(
                SlotTransitionReceiptParamsOverrides {
                    settled_fencing_token: Some(FencingToken::initial().advance()?),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let diff_ret =
        build_credential_store_reconcile_outcome(SlotTransitionReconcileOutcomeParamsOverrides {
            retention_expires_at_unix_millis: Some(9_999_999_999_999),
            ..Default::default()
        });
    let diff_obs =
        build_credential_store_reconcile_outcome(SlotTransitionReconcileOutcomeParamsOverrides {
            observed_slot: Some(Some(build_credential_store_observed_slot(
                Default::default(),
            ))),
            ..Default::default()
        });

    let secret_sentinel = b"OUTCOME_PARAMS_SECRET_BYTES_0001";
    let secret_load = CredentialStoreOutput::try_new_load(LoadedWrappingKeyOutputParams {
        receipt_params: LoadWrappingKeyReceiptParams {
            member_identifier: CredentialStoreIdentifier::MacosKeychain,
            holder_principal: build_principal_id(Default::default()),
            target_slot_id: build_wrapping_key_slot_id(Default::default()),
            wrapping_key_width: WrappingKeyWidthClass::Bits256,
        },
        loaded_wrapping_key: SecretWrapper::try_new(SecretWrapperConstructorParams {
            form_descriptor: WrappingKeyWidthClass::Bits256.secret_form_descriptor(),
            secret_bytes: secret_sentinel.to_vec(),
        })?,
    })?;
    let verified_with_secret = build_verified_output_reconcile_outcome_params(
        VerifiedOutputReconcileOutcomeParamsOverrides {
            output: Some(secret_load),
            ..Default::default()
        },
    );
    let verified_a = build_verified_output_reconcile_outcome_params(Default::default());
    let verified_b = verified_a.clone();
    let verified_diff_res = build_verified_output_reconcile_outcome_params(
        VerifiedOutputReconcileOutcomeParamsOverrides {
            resolution: Some(CredentialStoreReconcileResolution::AlreadySettledReplay),
            ..Default::default()
        },
    );
    let verified_diff_token = build_verified_output_reconcile_outcome_params(
        VerifiedOutputReconcileOutcomeParamsOverrides {
            settled_fencing_token: Some(FencingToken::initial().advance()?),
            ..Default::default()
        },
    );
    let verified_diff = build_verified_output_reconcile_outcome_params(
        VerifiedOutputReconcileOutcomeParamsOverrides {
            retention_expires_at_unix_millis: Some(1_700_000_000_999),
            ..Default::default()
        },
    );
    let verified_diff_obs = build_verified_output_reconcile_outcome_params(
        VerifiedOutputReconcileOutcomeParamsOverrides {
            observed_slot: Some(Some(build_credential_store_observed_slot(
                Default::default(),
            ))),
            ..Default::default()
        },
    );

    // Act
    let base_debug = format!("{base:?}");
    let base_display = format!("{base}");
    let secret_params_debug = format!("{verified_with_secret:?}");

    // Assert
    assert!(base_debug.contains("CredentialStoreReconcileOutcome"));
    assert!(base_display.contains("reexecuted_on_keystore"));
    assert!(!secret_params_debug.contains("OUTCOME_PARAMS_SECRET_BYTES_0001"));
    assert_eq!(base, clone);
    assert_ne!(base, diff_res);
    assert_ne!(base, diff_output);
    assert_ne!(base, diff_receipt);
    assert_ne!(base, diff_ret);
    assert_ne!(base, diff_obs);
    assert_eq!(verified_a, verified_b);
    assert_ne!(verified_a, verified_diff_res);
    assert_ne!(verified_a, verified_with_secret);
    assert_ne!(verified_a, verified_diff_token);
    assert_ne!(verified_a, verified_diff);
    assert_ne!(verified_a, verified_diff_obs);
    Ok(())
} // reconcile_outcome_formatting_and_test_equality_match_and_mismatch

/// Covers: XA-03@v2, IW-04@v2, CR-07@v2, BRANCH-OUTCOME-NEW-INFALLIBLE, BRANCH-OUTCOME-TEST-EQ-MATCH
/// Contract: All test-support builders produce valid default values and mock_reconcile_credential_store matches CredentialStoreReconcileFn returning the default valid outcome.
/// Arrange: default invocations of every reconcile test-support builder and a function pointer typed as CredentialStoreReconcileFn.
/// Act: invoke all builders and poll mock_reconcile_credential_store to completion.
/// Assert: default params select RotateWrappingKey with saga wiring and crash-repetition admission, default payload has causal timestamp, and mock_reconcile_credential_store resolves to Ok(default outcome).
#[test]
fn test_support_builders_and_function_mock_produce_valid_defaults() -> ReconcileUnitTestReturn {
    // Arrange
    let mock_fn: CredentialStoreReconcileFn = mock_reconcile_credential_store;
    let deps = build_credential_store_reconcile_deps(Default::default());
    let params =
        build_credential_store_reconcile_params(CredentialStoreReconcileParamsOverrides::default());
    let payload = build_credential_store_reconcile_payload(Default::default());
    let _single_params = build_single_slot_reconcile_outcome_params(
        SingleSlotReconcileOutcomeParamsOverrides::default(),
    );
    let _trans_params = build_slot_transition_reconcile_outcome_params(Default::default());
    let _incompat = build_incompatible_settled_outcome_context(Default::default());
    let _mismatch = build_slot_inspection_mismatch_context(Default::default());
    let _fencing = build_observed_slot_fencing_conflict_context(Default::default());
    let _conflict = build_settled_observed_conflict_context(Default::default());
    let _custody = build_custodied_wrapper_conformance_context(Default::default());
    let _emitted = build_emitted_output_verification_context(Default::default());
    let _fenced_params = build_fenced_credential_store_error_params(Default::default());
    let _fenced = build_fenced_credential_store_error(Default::default());

    // Act
    let mocked = poll_ready(mock_fn(&deps, params.clone(), payload))??;

    // Assert
    assert_eq!(CREDENTIAL_STORE_RECONCILE_OUTCOME_SLOT_INDEX, 0_u16);
    assert_eq!(
        params.stage_plan_params.operation_kind(),
        CredentialStoreOperationKind::RotateWrappingKey
    );
    assert!(params.stage_plan_params.saga_wiring_present());
    assert!(params.stage_plan_params.admits_crash_repetition());
    assert!(payload.call_started_at_unix_millis >= payload.stage_key.issued_at_unix_millis());
    assert_eq!(
        mocked,
        build_credential_store_reconcile_outcome(Default::default())
    );
    Ok(())
} // test_support_builders_and_function_mock_produce_valid_defaults
