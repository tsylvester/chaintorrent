//! Unit tests proving [`CredentialStoreReceiptFormMismatch`] slot projection, [`CredentialStoreRefusalDetail`] widening/narrowing, and secret-free `Display` formatting of [`super`].

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, ObservedServiceSettlementConstructorParamsOverrides,
    ObservedSettlementFactKind, ObservedSettlementOutcomeConstructorParamsOverrides,
    OutputSlotCustodyMode, SettlementOutcomeRecordVersion, build_fencing_token,
    build_observed_service_settlement, build_observed_settlement_outcome,
};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::declaration::{
    CredentialStoreIdentifier, CredentialStoreInputSlot, CredentialStoreOutputSlot,
    WrappingKeyWidthClass,
};

use super::{
    CredentialStoreReceiptFormMismatch, CredentialStoreReceiptSlot, CredentialStoreRefusalDetail,
    CredentialStoreRefusalDetailNarrowing, PreEffectCredentialStoreRefusalDetail,
};

/// Covers: IW-04, BRANCH-RECEIPT-MISMATCH-SLOT-PROJECTION
/// Contract: each CredentialStoreReceiptFormMismatch variant projects its matching CredentialStoreReceiptSlot and canonical slot_name().
/// Arrange: all four CredentialStoreReceiptFormMismatch variants.
/// Act: invoke expected_slot() and slot_name() on each variant.
/// Assert: slots and slot names match HolderPrincipal, SingleUseWrappingKey, SlotReceipt, and LoadedWrappingKey verbatim.
#[test]
fn receipt_form_mismatch_projects_expected_slot_and_slot_name() {
    // Arrange
    let mismatches = [
        CredentialStoreReceiptFormMismatch::HolderPrincipalInput {
            received_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        },
        CredentialStoreReceiptFormMismatch::SingleUseWrappingKeyInput {
            expected_form: Some(WrappingKeyWidthClass::Bits256.single_use_form_descriptor()),
            received_form: None,
        },
        CredentialStoreReceiptFormMismatch::SlotReceiptOutput {
            expected_custody_mode: OutputSlotCustodyMode::PublicMultiUse,
            received_custody_mode: OutputSlotCustodyMode::EncryptedMultiUse,
        },
        CredentialStoreReceiptFormMismatch::LoadedWrappingKeyOutput {
            expected_form: Some(WrappingKeyWidthClass::Bits512.secret_form_descriptor()),
            received_form: None,
        },
    ];

    // Act
    let projected = mismatches.map(|mismatch| {
        let slot = mismatch.expected_slot();
        (slot, slot.slot_name())
    });

    // Assert
    assert_eq!(
        projected,
        [
            (
                CredentialStoreReceiptSlot::Input(CredentialStoreInputSlot::HolderPrincipal),
                "holder_principal",
            ),
            (
                CredentialStoreReceiptSlot::Input(CredentialStoreInputSlot::SingleUseWrappingKey),
                "single_use_wrapping_key",
            ),
            (
                CredentialStoreReceiptSlot::Output(CredentialStoreOutputSlot::SlotReceipt),
                "slot_receipt",
            ),
            (
                CredentialStoreReceiptSlot::Output(CredentialStoreOutputSlot::LoadedWrappingKey),
                "loaded_wrapping_key",
            ),
        ]
    );
} // receipt_form_mismatch_projects_expected_slot_and_slot_name

/// Covers: IW-04, XA-04@v2, BRANCH-REFUSAL-DETAIL-WIDENING-AND-NARROWING
/// Contract: PreEffectCredentialStoreRefusalDetail widens infallibly into CredentialStoreRefusalDetail, and CredentialStoreRefusalDetail::into_narrowing partitions pre-effect details from ReplayedFailure outcomes.
/// Arrange: all five PreEffectCredentialStoreRefusalDetail variants and one ReplayedFailure carrying a built ObservedSettlementOutcome.
/// Act: widen every pre-effect variant via into_refusal_detail, then narrow all six CredentialStoreRefusalDetail variants via into_narrowing.
/// Assert: widened pre-effect variants match their CredentialStoreRefusalDetail counterparts, each narrows to CredentialStoreRefusalDetailNarrowing::PreEffect, and ReplayedFailure narrows to CredentialStoreRefusalDetailNarrowing::Replayed with the identical outcome.
#[test]
fn refusal_detail_widens_and_narrows_losslessly() {
    // Arrange
    let pre_variants = [
        PreEffectCredentialStoreRefusalDetail::ReceiptFormRefusal {
            mismatch: CredentialStoreReceiptFormMismatch::HolderPrincipalInput {
                received_form: PrincipalIdFormDescriptor::EvmBytes20,
            },
        },
        PreEffectCredentialStoreRefusalDetail::UnselectedIdentifier {
            identifier: CredentialStoreIdentifier::LinuxSecretService,
        },
        PreEffectCredentialStoreRefusalDetail::LiveLeaseConflict,
        PreEffectCredentialStoreRefusalDetail::KeyPayloadMismatch,
        PreEffectCredentialStoreRefusalDetail::AlreadyClaimedSingleUseOutput,
    ];
    let outcome = build_observed_settlement_outcome(Default::default());

    // Act
    let widened_pre = pre_variants.map(PreEffectCredentialStoreRefusalDetail::into_refusal_detail);
    let narrowed_pre = widened_pre
        .clone()
        .map(CredentialStoreRefusalDetail::into_narrowing);
    let narrowed_replayed = CredentialStoreRefusalDetail::ReplayedFailure {
        outcome: outcome.clone(),
    }
    .into_narrowing();

    // Assert
    assert_eq!(
        widened_pre,
        [
            CredentialStoreRefusalDetail::ReceiptFormRefusal {
                mismatch: CredentialStoreReceiptFormMismatch::HolderPrincipalInput {
                    received_form: PrincipalIdFormDescriptor::EvmBytes20,
                },
            },
            CredentialStoreRefusalDetail::UnselectedIdentifier {
                identifier: CredentialStoreIdentifier::LinuxSecretService,
            },
            CredentialStoreRefusalDetail::LiveLeaseConflict,
            CredentialStoreRefusalDetail::KeyPayloadMismatch,
            CredentialStoreRefusalDetail::AlreadyClaimedSingleUseOutput,
        ]
    );
    assert_eq!(
        narrowed_pre,
        [
            CredentialStoreRefusalDetailNarrowing::PreEffect(
                PreEffectCredentialStoreRefusalDetail::ReceiptFormRefusal {
                    mismatch: CredentialStoreReceiptFormMismatch::HolderPrincipalInput {
                        received_form: PrincipalIdFormDescriptor::EvmBytes20,
                    },
                },
            ),
            CredentialStoreRefusalDetailNarrowing::PreEffect(
                PreEffectCredentialStoreRefusalDetail::UnselectedIdentifier {
                    identifier: CredentialStoreIdentifier::LinuxSecretService,
                },
            ),
            CredentialStoreRefusalDetailNarrowing::PreEffect(
                PreEffectCredentialStoreRefusalDetail::LiveLeaseConflict,
            ),
            CredentialStoreRefusalDetailNarrowing::PreEffect(
                PreEffectCredentialStoreRefusalDetail::KeyPayloadMismatch,
            ),
            CredentialStoreRefusalDetailNarrowing::PreEffect(
                PreEffectCredentialStoreRefusalDetail::AlreadyClaimedSingleUseOutput,
            ),
        ]
    );
    assert_eq!(
        narrowed_replayed,
        CredentialStoreRefusalDetailNarrowing::Replayed(outcome)
    );
} // refusal_detail_widens_and_narrows_losslessly

/// Covers: IW-04, CR-07, XA-04@v2, BRANCH-REFUSAL-DETAIL-DISPLAY-SECRET-FREE
/// Contract: Display on CredentialStoreReceiptFormMismatch, PreEffectCredentialStoreRefusalDetail, and CredentialStoreRefusalDetail emits only slot spellings, descriptors, record metadata, and identifiers with zero raw payload bytes.
/// Arrange: all four receipt mismatches (with Some and None descriptors), all five pre-effect refusal details, and a ReplayedFailure holding recognizable non-secret observed_fact_bytes sentinel text.
/// Act: format every mismatch, pre-effect refusal detail, and full refusal detail through std::fmt::Display.
/// Assert: rendered outputs contain canonical slot/descriptor/version/token/fact/identifier strings and never emit raw observed_fact_bytes payload text.
#[test]
fn refusal_detail_and_mismatch_display_are_secret_free_and_actionable() {
    // Arrange
    let sentinel_fact_payload = b"RAW_OBSERVED_FACT_BYTES_NEVER_DISPLAYED";
    let observation =
        build_observed_service_settlement(ObservedServiceSettlementConstructorParamsOverrides {
            fact_kind: Some(ObservedSettlementFactKind::RevertedOnServiceState),
            observed_at_unix_millis: Some(1_700_000_010_000),
            observed_fact_bytes: Some(sentinel_fact_payload.to_vec()),
        });
    let token = build_fencing_token(FencingTokenConstructorParamsOverrides {
        sequence: Some(9_u64),
    });
    let outcome =
        build_observed_settlement_outcome(ObservedSettlementOutcomeConstructorParamsOverrides {
            record_version: Some(SettlementOutcomeRecordVersion::V1),
            fencing_token: Some(token),
            settled_at_unix_millis: Some(1_700_000_015_000),
            observation: Some(observation),
        });
    let mismatches = [
        CredentialStoreReceiptFormMismatch::HolderPrincipalInput {
            received_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        },
        CredentialStoreReceiptFormMismatch::SingleUseWrappingKeyInput {
            expected_form: Some(SingleUseFormDescriptor::Unscoped {
                secret_form: SecretFormDescriptor::WrappingKey {
                    declared_byte_length: 32,
                },
            }),
            received_form: None,
        },
        CredentialStoreReceiptFormMismatch::SlotReceiptOutput {
            expected_custody_mode: OutputSlotCustodyMode::PublicMultiUse,
            received_custody_mode: OutputSlotCustodyMode::EncryptedMultiUse,
        },
        CredentialStoreReceiptFormMismatch::LoadedWrappingKeyOutput {
            expected_form: None,
            received_form: Some(SecretFormDescriptor::WrappingKey {
                declared_byte_length: 64,
            }),
        },
    ];
    let pre_unselected = PreEffectCredentialStoreRefusalDetail::UnselectedIdentifier {
        identifier: CredentialStoreIdentifier::WindowsDpapi,
    };
    let pre_live = PreEffectCredentialStoreRefusalDetail::LiveLeaseConflict;
    let pre_mismatch = PreEffectCredentialStoreRefusalDetail::KeyPayloadMismatch;
    let pre_claimed = PreEffectCredentialStoreRefusalDetail::AlreadyClaimedSingleUseOutput;
    let replayed = CredentialStoreRefusalDetail::ReplayedFailure { outcome };

    // Act
    let rendered_mismatches = mismatches.map(|m| format!("{m}"));
    let rendered_pre_receipt = format!(
        "{}",
        PreEffectCredentialStoreRefusalDetail::ReceiptFormRefusal {
            mismatch: mismatches[0],
        }
    );
    let rendered_pre_unselected = format!("{pre_unselected}");
    let rendered_pre_live = format!("{pre_live}");
    let rendered_pre_mismatch = format!("{pre_mismatch}");
    let rendered_pre_claimed = format!("{pre_claimed}");
    let rendered_replayed = format!("{replayed}");

    // Assert
    assert!(rendered_mismatches[0].contains("holder_principal"));
    assert!(rendered_mismatches[0].contains("principal_id_protocol_bytes64"));
    assert!(rendered_mismatches[1].contains("single_use_wrapping_key"));
    assert!(rendered_mismatches[1].contains("wrapping_key:custody_protected:32B"));
    assert!(rendered_mismatches[1].contains("none"));
    assert!(rendered_mismatches[2].contains("slot_receipt"));
    assert!(rendered_mismatches[2].contains("public_multi_use"));
    assert!(rendered_mismatches[2].contains("encrypted_multi_use"));
    assert!(rendered_mismatches[3].contains("loaded_wrapping_key"));
    assert!(rendered_mismatches[3].contains("wrapping_key:custody_protected:64B"));
    assert!(rendered_pre_receipt.contains("receipt_form_refusal"));
    assert!(rendered_pre_receipt.contains("holder_principal"));
    assert!(rendered_pre_unselected.contains("unselected_identifier"));
    assert!(rendered_pre_unselected.contains("windows_dpapi"));
    assert!(rendered_pre_live.contains("live_lease_conflict"));
    assert!(rendered_pre_mismatch.contains("key_payload_mismatch"));
    assert!(rendered_pre_claimed.contains("already_claimed_single_use_output"));
    assert!(rendered_replayed.contains("replayed_failure"));
    assert!(rendered_replayed.contains("v1"));
    assert!(rendered_replayed.contains("FencingToken(9)"));
    assert!(rendered_replayed.contains("reverted_on_service_state"));
    assert!(!rendered_replayed.contains("RAW_OBSERVED_FACT_BYTES_NEVER_DISPLAYED"));
} // refusal_detail_and_mismatch_display_are_secret_free_and_actionable
