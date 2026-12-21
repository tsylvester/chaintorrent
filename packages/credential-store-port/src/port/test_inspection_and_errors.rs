//! Unit tests proving [`CredentialStoreObservedSlot`], [`CredentialStoreSlotObservation`], [`CredentialStoreSlotInspection`], and [`CredentialStorePortValidationError`] for [`super`].

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, ObservedSettlementFactKind, OutputSlotCustodyMode,
    build_fencing_token,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::declaration::{
    CredentialStoreIdentifier, CredentialStoreOperationKind, WrappingKeySlotLifecycleState,
    WrappingKeyWidthClass,
};
use crate::error::CredentialStoreReceiptFormMismatch;

use super::{
    CredentialStoreObservedSlotOverrides, CredentialStorePortValidationError,
    CredentialStoreSlotInspectParamsOverrides, CredentialStoreSlotInspectPayloadOverrides,
    CredentialStoreSlotInspectionParamsOverrides, CredentialStoreSlotObservation,
    CredentialStoreSlotPresence, CredentialStoreSlotSubjectKind,
    build_credential_store_observed_slot, build_credential_store_slot_inspect_params,
    build_credential_store_slot_inspect_payload, build_credential_store_slot_inspection,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: IW-04, CR-07, BRANCH-SLOT-OBSERVATION-ABSENT
/// Contract: CredentialStoreSlotObservation::Absent (directly and inside CredentialStoreSlotInspection) projects Absent presence, None observed_slot, ObservedSettlementFactKind::NoEffectObserved, and secret-free Display output.
/// Arrange: Absent observation wrapped inside a built CredentialStoreSlotInspection alongside built inspect params and payload.
/// Act: read presence(), observed_slot(), settlement_fact_kind(), all inspection accessors, and format both observation and inspection via Display.
/// Assert: presence is Absent, observed_slot is None, settlement_fact_kind is NoEffectObserved, accessors match params, and Display emits non-secret metadata.
#[test]
fn slot_observation_absent_projects_no_effect_and_secret_free_display() {
    // Arrange
    let inspect_params = build_credential_store_slot_inspect_params(
        CredentialStoreSlotInspectParamsOverrides::default(),
    );
    let inspect_payload = build_credential_store_slot_inspect_payload(
        CredentialStoreSlotInspectPayloadOverrides::default(),
    );
    let observation = CredentialStoreSlotObservation::Absent;
    let inspection =
        build_credential_store_slot_inspection(CredentialStoreSlotInspectionParamsOverrides {
            member_identifier: Some(CredentialStoreIdentifier::WindowsDpapi),
            holder_principal: Some(inspect_params.holder_principal.clone()),
            target_slot_id: Some(inspect_params.target_slot_id),
            fencing_token: Some(inspect_payload.fencing_token),
            observation: Some(observation),
        });

    // Act
    let obs_disp = format!("{observation}");
    let insp_disp = format!("{inspection}");

    // Assert
    assert_eq!(observation.presence(), CredentialStoreSlotPresence::Absent);
    assert_eq!(observation.observed_slot(), None);
    assert_eq!(
        observation.settlement_fact_kind(),
        ObservedSettlementFactKind::NoEffectObserved
    );
    assert_eq!(
        inspection.member_identifier(),
        CredentialStoreIdentifier::WindowsDpapi
    );
    assert_eq!(
        inspection.holder_principal(),
        &inspect_params.holder_principal
    );
    assert_eq!(inspection.target_slot_id(), inspect_params.target_slot_id);
    assert_eq!(inspection.fencing_token(), inspect_payload.fencing_token);
    assert_eq!(inspection.observation(), observation);
    assert_eq!(inspection.presence(), CredentialStoreSlotPresence::Absent);
    assert_eq!(
        inspection.settlement_fact_kind(),
        ObservedSettlementFactKind::NoEffectObserved
    );
    assert_eq!(obs_disp, "absent");
    assert!(insp_disp.contains("windows_dpapi"));
    assert!(insp_disp.contains("absent"));
    assert!(insp_disp.contains("FencingToken(1)"));
} // slot_observation_absent_projects_no_effect_and_secret_free_display

/// Covers: IW-04, CR-07, BRANCH-SLOT-OBSERVATION-OCCUPIED-REVERTED
/// Contract: CredentialStoreSlotObservation::Occupied with CompensatedRemoved maps to Occupied presence, Some(&slot), RevertedOnServiceState, and secret-free Display output.
/// Arrange: CredentialStoreObservedSlot with CompensatedRemoved lifecycle state and None recorded_fencing_token inside CredentialStoreSlotInspection.
/// Act: read presence(), observed_slot(), settlement_fact_kind(), and format slot, observation, and inspection via Display.
/// Assert: presence is Occupied, observed_slot equals Some(&slot), settlement_fact_kind is RevertedOnServiceState, and Display outputs width and compensated_removed spellings.
#[test]
fn slot_observation_occupied_compensated_removed_projects_reverted_fact() {
    // Arrange
    let slot = build_credential_store_observed_slot(CredentialStoreObservedSlotOverrides {
        wrapping_key_width: Some(WrappingKeyWidthClass::Bits512),
        lifecycle_state: Some(WrappingKeySlotLifecycleState::CompensatedRemoved),
        recorded_fencing_token: Some(None),
    });
    let observation = CredentialStoreSlotObservation::Occupied(slot);
    let inspection =
        build_credential_store_slot_inspection(CredentialStoreSlotInspectionParamsOverrides {
            observation: Some(observation),
            ..Default::default()
        });

    // Act
    let slot_disp = format!("{slot}");
    let obs_disp = format!("{observation}");
    let insp_disp = format!("{inspection}");

    // Assert
    assert_eq!(
        observation.presence(),
        CredentialStoreSlotPresence::Occupied
    );
    assert_eq!(observation.observed_slot(), Some(&slot));
    assert_eq!(
        observation.settlement_fact_kind(),
        ObservedSettlementFactKind::RevertedOnServiceState
    );
    assert_eq!(inspection.presence(), CredentialStoreSlotPresence::Occupied);
    assert_eq!(
        inspection.settlement_fact_kind(),
        ObservedSettlementFactKind::RevertedOnServiceState
    );
    assert!(slot_disp.contains("wrapping_key_512_bit"));
    assert!(slot_disp.contains("compensated_removed"));
    assert!(slot_disp.contains("none"));
    assert!(obs_disp.contains("occupied"));
    assert!(insp_disp.contains("compensated_removed"));
} // slot_observation_occupied_compensated_removed_projects_reverted_fact

/// Covers: IW-04, CR-07, BRANCH-SLOT-OBSERVATION-OCCUPIED-PERSISTED
/// Contract: CredentialStoreSlotObservation::Occupied with Provisional, Active, or Retired maps to Occupied presence, Some(&slot), CounterpartyStateOccupied, and secret-free Display output.
/// Arrange: table of CredentialStoreObservedSlot values covering Provisional, Active, and Retired lifecycle states wrapped in CredentialStoreSlotInspection.
/// Act: project presence(), observed_slot(), settlement_fact_kind(), and Display for each state.
/// Assert: every persisted state maps to Occupied, Some(&slot), CounterpartyStateOccupied, and secret-free Display carrying the state's canonical spelling.
#[test]
fn slot_observation_occupied_persisted_states_project_counterparty_occupied() {
    // Arrange
    let token = build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(4) });
    let slot_provisional =
        build_credential_store_observed_slot(CredentialStoreObservedSlotOverrides {
            lifecycle_state: Some(WrappingKeySlotLifecycleState::Provisional),
            recorded_fencing_token: Some(Some(token)),
            ..Default::default()
        });
    let slot_active = build_credential_store_observed_slot(CredentialStoreObservedSlotOverrides {
        lifecycle_state: Some(WrappingKeySlotLifecycleState::Active),
        recorded_fencing_token: Some(Some(token)),
        ..Default::default()
    });
    let slot_retired = build_credential_store_observed_slot(CredentialStoreObservedSlotOverrides {
        lifecycle_state: Some(WrappingKeySlotLifecycleState::Retired),
        recorded_fencing_token: Some(Some(token)),
        ..Default::default()
    });
    let cases = [
        (
            "BRANCH-SLOT-OBSERVATION-OCCUPIED-PERSISTED:provisional",
            "provisional",
            slot_provisional,
            CredentialStoreSlotObservation::Occupied(slot_provisional),
            build_credential_store_slot_inspection(CredentialStoreSlotInspectionParamsOverrides {
                observation: Some(CredentialStoreSlotObservation::Occupied(slot_provisional)),
                ..Default::default()
            }),
        ),
        (
            "BRANCH-SLOT-OBSERVATION-OCCUPIED-PERSISTED:active",
            "active",
            slot_active,
            CredentialStoreSlotObservation::Occupied(slot_active),
            build_credential_store_slot_inspection(CredentialStoreSlotInspectionParamsOverrides {
                observation: Some(CredentialStoreSlotObservation::Occupied(slot_active)),
                ..Default::default()
            }),
        ),
        (
            "BRANCH-SLOT-OBSERVATION-OCCUPIED-PERSISTED:retired",
            "retired",
            slot_retired,
            CredentialStoreSlotObservation::Occupied(slot_retired),
            build_credential_store_slot_inspection(CredentialStoreSlotInspectionParamsOverrides {
                observation: Some(CredentialStoreSlotObservation::Occupied(slot_retired)),
                ..Default::default()
            }),
        ),
    ];

    for (case_name, expected_state_spelling, slot, observation, inspection) in cases {
        // Act
        let obs_presence = observation.presence();
        let obs_slot = observation.observed_slot();
        let obs_fact = observation.settlement_fact_kind();
        let insp_fact = inspection.settlement_fact_kind();
        let disp = format!("{inspection}");

        // Assert
        assert_eq!(
            obs_presence,
            CredentialStoreSlotPresence::Occupied,
            "case {case_name}"
        );
        assert_eq!(obs_slot, Some(&slot), "case {case_name}");
        assert_eq!(
            obs_fact,
            ObservedSettlementFactKind::CounterpartyStateOccupied,
            "case {case_name}"
        );
        assert_eq!(
            insp_fact,
            ObservedSettlementFactKind::CounterpartyStateOccupied,
            "case {case_name}"
        );
        assert!(
            disp.contains(expected_state_spelling),
            "case {case_name}: {disp}"
        );
        assert!(disp.contains("FencingToken(4)"), "case {case_name}: {disp}");
    }
} // slot_observation_occupied_persisted_states_project_counterparty_occupied

/// Covers: IW-04, BRANCH-PORT-VALIDATION-ERROR-INTO-RECEIPT-MISMATCH
/// Contract: CredentialStorePortValidationError::into_receipt_form_mismatch maps custody-mode and loaded-wrapping-key mismatches to Some(CredentialStoreReceiptFormMismatch) and all other seven variants to None.
/// Arrange: table covering all ten CredentialStorePortValidationError variants.
/// Act: invoke into_receipt_form_mismatch() on every variant.
/// Assert: ReceiptCustodyModeMismatch and OutputSlotReceiptCustodyModeMismatch map to SlotReceiptOutput, LoadedWrappingKeyFormMismatch maps to LoadedWrappingKeyOutput, and all seven remaining variants map to None.
#[test]
fn port_validation_error_into_receipt_form_mismatch_maps_all_ten_variants() {
    // Arrange
    let token = build_fencing_token(Default::default());
    let bits256 = WrappingKeyWidthClass::Bits256.secret_form_descriptor();
    let bits512 = WrappingKeyWidthClass::Bits512.secret_form_descriptor();
    let cases = [
        (
            "BRANCH-PORT-VALIDATION-ERROR-INTO-RECEIPT-MISMATCH:slot_subject_operation_mismatch",
            CredentialStorePortValidationError::SlotSubjectOperationMismatch {
                operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
                subject_kind: CredentialStoreSlotSubjectKind::Rotation,
            },
            None,
        ),
        (
            "BRANCH-PORT-VALIDATION-ERROR-INTO-RECEIPT-MISMATCH:resulting_slot_state_mismatch",
            CredentialStorePortValidationError::ResultingSlotStateMismatch {
                operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
                expected_state: WrappingKeySlotLifecycleState::Provisional,
                actual_state: WrappingKeySlotLifecycleState::Active,
            },
            None,
        ),
        (
            "BRANCH-PORT-VALIDATION-ERROR-INTO-RECEIPT-MISMATCH:receipt_custody_mode_mismatch",
            CredentialStorePortValidationError::ReceiptCustodyModeMismatch {
                operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
                expected_custody_mode: OutputSlotCustodyMode::PublicMultiUse,
                actual_custody_mode: OutputSlotCustodyMode::EncryptedMultiUse,
            },
            Some(CredentialStoreReceiptFormMismatch::SlotReceiptOutput {
                expected_custody_mode: OutputSlotCustodyMode::PublicMultiUse,
                received_custody_mode: OutputSlotCustodyMode::EncryptedMultiUse,
            }),
        ),
        (
            "BRANCH-PORT-VALIDATION-ERROR-INTO-RECEIPT-MISMATCH:missing_fencing_token",
            CredentialStorePortValidationError::MissingFencingTokenForIrreversibleOperation {
                operation_kind: CredentialStoreOperationKind::FinalizeWrappingKey,
            },
            None,
        ),
        (
            "BRANCH-PORT-VALIDATION-ERROR-INTO-RECEIPT-MISMATCH:unexpected_read_fencing_token",
            CredentialStorePortValidationError::UnexpectedFencingTokenOnReadOperation {
                fencing_token: token,
            },
            None,
        ),
        (
            "BRANCH-PORT-VALIDATION-ERROR-INTO-RECEIPT-MISMATCH:loaded_wrapping_key_form_mismatch",
            CredentialStorePortValidationError::LoadedWrappingKeyFormMismatch {
                expected_form: Some(bits256),
                received_form: Some(bits512),
            },
            Some(
                CredentialStoreReceiptFormMismatch::LoadedWrappingKeyOutput {
                    expected_form: Some(bits256),
                    received_form: Some(bits512),
                },
            ),
        ),
        (
            "BRANCH-PORT-VALIDATION-ERROR-INTO-RECEIPT-MISMATCH:output_holder_principal_form_mismatch",
            CredentialStorePortValidationError::OutputHolderPrincipalFormMismatch {
                expected_form: PrincipalIdFormDescriptor::EvmBytes20,
                received_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            },
            None,
        ),
        (
            "BRANCH-PORT-VALIDATION-ERROR-INTO-RECEIPT-MISMATCH:output_slot_receipt_custody_mode_mismatch",
            CredentialStorePortValidationError::OutputSlotReceiptCustodyModeMismatch {
                expected_custody_mode: OutputSlotCustodyMode::EncryptedMultiUse,
                received_custody_mode: OutputSlotCustodyMode::PublicMultiUse,
            },
            Some(CredentialStoreReceiptFormMismatch::SlotReceiptOutput {
                expected_custody_mode: OutputSlotCustodyMode::EncryptedMultiUse,
                received_custody_mode: OutputSlotCustodyMode::PublicMultiUse,
            }),
        ),
        (
            "BRANCH-PORT-VALIDATION-ERROR-INTO-RECEIPT-MISMATCH:output_wrapping_key_width_mismatch",
            CredentialStorePortValidationError::OutputWrappingKeyWidthMismatch {
                expected_width: WrappingKeyWidthClass::Bits256,
                actual_width: WrappingKeyWidthClass::Bits512,
            },
            None,
        ),
        (
            "BRANCH-PORT-VALIDATION-ERROR-INTO-RECEIPT-MISMATCH:output_resulting_slot_state_mismatch",
            CredentialStorePortValidationError::OutputResultingSlotStateMismatch {
                expected_state: WrappingKeySlotLifecycleState::Active,
                actual_state: WrappingKeySlotLifecycleState::Retired,
            },
            None,
        ),
    ];

    for (case_name, error, expected) in cases {
        // Act
        let actual = error.into_receipt_form_mismatch();

        // Assert
        assert_eq!(actual, expected, "case {case_name}");
    }
} // port_validation_error_into_receipt_form_mismatch_maps_all_ten_variants

/// Covers: IW-04, CR-07, BRANCH-PORT-VALIDATION-ERROR-DISPLAY-AND-SOURCE
/// Contract: every CredentialStorePortValidationError variant formats a secret-free Display message using closed-set spellings, SecretFormDescriptor summaries, and FencingToken sequence numbers alone, and returns None from Error::source().
/// Arrange: all ten CredentialStorePortValidationError variants (including LoadedWrappingKeyFormMismatch with both Some and None descriptors).
/// Act: format each variant via Display and query Error::source(), also verifying Send + Sync + 'static.
/// Assert: every Display message includes its expected canonical spellings/descriptors and Error::source() is None on every variant.
#[test]
fn port_validation_error_display_is_secret_free_and_source_is_none() {
    // Arrange
    assert_send_sync_static::<CredentialStorePortValidationError>();
    let token = build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(11) });
    let bits256 = WrappingKeyWidthClass::Bits256.secret_form_descriptor();
    let cases = [
        (
            "BRANCH-PORT-VALIDATION-ERROR-DISPLAY-AND-SOURCE:slot_subject_operation_mismatch",
            CredentialStorePortValidationError::SlotSubjectOperationMismatch {
                operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
                subject_kind: CredentialStoreSlotSubjectKind::Rotation,
            },
            ["store_wrapping_key", "rotation"],
        ),
        (
            "BRANCH-PORT-VALIDATION-ERROR-DISPLAY-AND-SOURCE:resulting_slot_state_mismatch",
            CredentialStorePortValidationError::ResultingSlotStateMismatch {
                operation_kind: CredentialStoreOperationKind::FinalizeWrappingKey,
                expected_state: WrappingKeySlotLifecycleState::Active,
                actual_state: WrappingKeySlotLifecycleState::Provisional,
            },
            ["finalize_wrapping_key", "active"],
        ),
        (
            "BRANCH-PORT-VALIDATION-ERROR-DISPLAY-AND-SOURCE:receipt_custody_mode_mismatch",
            CredentialStorePortValidationError::ReceiptCustodyModeMismatch {
                operation_kind: CredentialStoreOperationKind::LoadWrappingKey,
                expected_custody_mode: OutputSlotCustodyMode::EncryptedMultiUse,
                actual_custody_mode: OutputSlotCustodyMode::PublicMultiUse,
            },
            ["load_wrapping_key", "encrypted_multi_use"],
        ),
        (
            "BRANCH-PORT-VALIDATION-ERROR-DISPLAY-AND-SOURCE:missing_fencing_token",
            CredentialStorePortValidationError::MissingFencingTokenForIrreversibleOperation {
                operation_kind: CredentialStoreOperationKind::CompensateWrappingKey,
            },
            ["compensate_wrapping_key", "fencing"],
        ),
        (
            "BRANCH-PORT-VALIDATION-ERROR-DISPLAY-AND-SOURCE:unexpected_read_fencing_token",
            CredentialStorePortValidationError::UnexpectedFencingTokenOnReadOperation {
                fencing_token: token,
            },
            ["load_wrapping_key", "FencingToken(11)"],
        ),
        (
            "BRANCH-PORT-VALIDATION-ERROR-DISPLAY-AND-SOURCE:loaded_wrapping_key_form_mismatch",
            CredentialStorePortValidationError::LoadedWrappingKeyFormMismatch {
                expected_form: Some(bits256),
                received_form: None,
            },
            ["wrapping_key:custody_protected:32B", "none"],
        ),
        (
            "BRANCH-PORT-VALIDATION-ERROR-DISPLAY-AND-SOURCE:output_holder_principal_form_mismatch",
            CredentialStorePortValidationError::OutputHolderPrincipalFormMismatch {
                expected_form: PrincipalIdFormDescriptor::EvmBytes20,
                received_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            },
            ["principal_id_evm_bytes20", "principal_id_protocol_bytes64"],
        ),
        (
            "BRANCH-PORT-VALIDATION-ERROR-DISPLAY-AND-SOURCE:output_slot_receipt_custody_mode_mismatch",
            CredentialStorePortValidationError::OutputSlotReceiptCustodyModeMismatch {
                expected_custody_mode: OutputSlotCustodyMode::PublicMultiUse,
                received_custody_mode: OutputSlotCustodyMode::EncryptedMultiUse,
            },
            ["public_multi_use", "encrypted_multi_use"],
        ),
        (
            "BRANCH-PORT-VALIDATION-ERROR-DISPLAY-AND-SOURCE:output_wrapping_key_width_mismatch",
            CredentialStorePortValidationError::OutputWrappingKeyWidthMismatch {
                expected_width: WrappingKeyWidthClass::Bits256,
                actual_width: WrappingKeyWidthClass::Bits512,
            },
            ["wrapping_key_256_bit", "wrapping_key_512_bit"],
        ),
        (
            "BRANCH-PORT-VALIDATION-ERROR-DISPLAY-AND-SOURCE:output_resulting_slot_state_mismatch",
            CredentialStorePortValidationError::OutputResultingSlotStateMismatch {
                expected_state: WrappingKeySlotLifecycleState::Retired,
                actual_state: WrappingKeySlotLifecycleState::Active,
            },
            ["retired", "active"],
        ),
    ];

    for (case_name, err, expected_tokens) in cases {
        // Act
        let rendered = format!("{err}");
        let source_is_none = err.source().is_none();

        // Assert
        assert!(
            source_is_none,
            "case {case_name}: error {rendered} must have no source"
        );
        for expected_token in expected_tokens {
            assert!(
                rendered.contains(expected_token),
                "case {case_name}: expected '{expected_token}' in '{rendered}'"
            );
        }
    }
} // port_validation_error_display_is_secret_free_and_source_is_none
