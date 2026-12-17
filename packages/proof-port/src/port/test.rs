//! Unit tests proving canonical closed-descriptor `Ord` ordering, `DeliveryProofAddressingForms::for_purpose` interval-form transitions, and per-method `*Params` operation checks.

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, InputFingerprintConstructorParamsOverrides,
    StageIdempotencyKeyConstructorParamsOverrides, build_input_fingerprint,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigestOverrides, build_keyed_digest,
};
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::delivery_statements::DeliveryPurpose;
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, IntervalIndexFormDescriptor, PrincipalIdFormDescriptor,
};

use crate::declaration::{
    DeliveryProofIntervalSlotForms, DeliveryProofIntervalSlotFormsOverrides,
    DeliveryProofOperationKind, DeliveryProofStagePlanParamsOverrides,
    build_delivery_proof_interval_slot_forms, build_delivery_proof_stage_plan_params,
};

use super::{
    DeliveryProofAddressingForms, DeliveryProofAddressingFormsOverrides,
    DeliveryProofExecutionContextOverrides, ProveMintParams, ProveMintParamsOverrides,
    ProveTransferParams, ProveTransferParamsOverrides, VerifyDeliveryParams,
    VerifyDeliveryParamsOverrides, build_delivery_proof_addressing_forms,
    build_delivery_proof_execution_context, build_prove_mint_params, build_prove_transfer_params,
    build_verify_delivery_params,
};

/// Covers: CD-01, CD-02, CR-09, BRANCH-CLOSED-SET-ORDER
/// Contract: DeliveryProofAddressingForms, DeliveryProofExecutionContext, ProveMintParams, ProveTransferParams, and VerifyDeliveryParams order deterministically by declared field order in BTreeSet.
/// Arrange: out-of-order instances of DeliveryProofAddressingForms, DeliveryProofExecutionContext, ProveMintParams, ProveTransferParams, and VerifyDeliveryParams varying primary and secondary fields.
/// Act: insert each family of records into a BTreeSet in reverse order and collect their iteration order.
/// Assert: every BTreeSet yields elements in strictly ascending field-by-field declared order.
#[test]
fn closed_descriptor_context_and_params_records_order_deterministically_in_btreeset() {
    // Arrange
    let evm_genesis =
        build_delivery_proof_addressing_forms(DeliveryProofAddressingFormsOverrides {
            principal_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
            entitlement_form: Some(EntitlementIdFormDescriptor::EvmUint256),
            interval_forms: Some(build_delivery_proof_interval_slot_forms(
                DeliveryProofIntervalSlotFormsOverrides {
                    old_interval_form: Some(IntervalIndexFormDescriptor::GenesisZero),
                    new_interval_form: Some(IntervalIndexFormDescriptor::GenesisZero),
                },
            )),
        });
    let evm_post_genesis =
        build_delivery_proof_addressing_forms(DeliveryProofAddressingFormsOverrides {
            principal_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
            entitlement_form: Some(EntitlementIdFormDescriptor::EvmUint256),
            interval_forms: Some(build_delivery_proof_interval_slot_forms(
                DeliveryProofIntervalSlotFormsOverrides {
                    old_interval_form: Some(IntervalIndexFormDescriptor::GenesisZero),
                    new_interval_form: Some(IntervalIndexFormDescriptor::PostGenesisPositive),
                },
            )),
        });
    let pq_genesis = build_delivery_proof_addressing_forms(DeliveryProofAddressingFormsOverrides {
        principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        entitlement_form: Some(EntitlementIdFormDescriptor::ProtocolBytes64),
        ..DeliveryProofAddressingFormsOverrides::default()
    });

    let key_low = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        correlation_id: Some([0x10_u8; CORRELATION_ID_BYTE_LENGTH]),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    let key_high = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        correlation_id: Some([0x20_u8; CORRELATION_ID_BYTE_LENGTH]),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    let fp_low = build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
        digest: Some(build_keyed_digest(KeyedDigestOverrides {
            bytes: Some([0x01_u8; KEYED_DIGEST_BYTE_LENGTH]),
        })),
    });
    let ctx_none = build_delivery_proof_execution_context(DeliveryProofExecutionContextOverrides {
        idempotency_key: Some(key_low),
        input_fingerprint: Some(None),
    });
    let ctx_some_low_key =
        build_delivery_proof_execution_context(DeliveryProofExecutionContextOverrides {
            idempotency_key: Some(key_low),
            input_fingerprint: Some(Some(fp_low)),
        });
    let ctx_high_key =
        build_delivery_proof_execution_context(DeliveryProofExecutionContextOverrides {
            idempotency_key: Some(key_high),
            input_fingerprint: Some(None),
        });

    let mint_evm = build_prove_mint_params(ProveMintParamsOverrides {
        plan_params: Some(build_delivery_proof_stage_plan_params(
            DeliveryProofStagePlanParamsOverrides {
                chain_forms: Some(SuiteChainFormsIdentifier::Evm),
                ..DeliveryProofStagePlanParamsOverrides::default()
            },
        )),
    });
    let mint_pq = build_prove_mint_params(ProveMintParamsOverrides::default());

    let transfer_evm = build_prove_transfer_params(ProveTransferParamsOverrides {
        plan_params: Some(build_delivery_proof_stage_plan_params(
            DeliveryProofStagePlanParamsOverrides {
                operation: Some(DeliveryProofOperationKind::ProveTransfer),
                purpose: Some(DeliveryPurpose::Resale),
                chain_forms: Some(SuiteChainFormsIdentifier::Evm),
                ..DeliveryProofStagePlanParamsOverrides::default()
            },
        )),
    });
    let transfer_pq = build_prove_transfer_params(ProveTransferParamsOverrides::default());

    let verify_evm = build_verify_delivery_params(VerifyDeliveryParamsOverrides {
        plan_params: Some(build_delivery_proof_stage_plan_params(
            DeliveryProofStagePlanParamsOverrides {
                operation: Some(DeliveryProofOperationKind::Verify),
                chain_forms: Some(SuiteChainFormsIdentifier::Evm),
                ..DeliveryProofStagePlanParamsOverrides::default()
            },
        )),
    });
    let verify_pq = build_verify_delivery_params(VerifyDeliveryParamsOverrides::default());

    // Act
    let addressing_ordered: Vec<_> = BTreeSet::from([pq_genesis, evm_post_genesis, evm_genesis])
        .into_iter()
        .collect();
    let context_ordered: Vec<_> = BTreeSet::from([ctx_high_key, ctx_some_low_key, ctx_none])
        .into_iter()
        .collect();
    let mint_ordered: Vec<_> = BTreeSet::from([mint_pq, mint_evm]).into_iter().collect();
    let transfer_ordered: Vec<_> = BTreeSet::from([transfer_pq, transfer_evm])
        .into_iter()
        .collect();
    let verify_ordered: Vec<_> = BTreeSet::from([verify_pq, verify_evm])
        .into_iter()
        .collect();

    // Assert
    assert_eq!(
        addressing_ordered,
        vec![evm_genesis, evm_post_genesis, pq_genesis]
    );
    assert_eq!(
        context_ordered,
        vec![ctx_none, ctx_some_low_key, ctx_high_key]
    );
    assert_eq!(mint_ordered, vec![mint_evm, mint_pq]);
    assert_eq!(transfer_ordered, vec![transfer_evm, transfer_pq]);
    assert_eq!(verify_ordered, vec![verify_evm, verify_pq]);
} // closed_descriptor_context_and_params_records_order_deterministically_in_btreeset

/// Covers: CD-01, CD-02, BRANCH-ADDRESSING-FORMS-MINT-GENESIS, BRANCH-ADDRESSING-FORMS-GRANT-GENESIS-TARGET, BRANCH-ADDRESSING-FORMS-TRANSFER-OR-REPLACEMENT-POST-GENESIS
/// Contract: DeliveryProofAddressingForms::for_purpose maps Mint to (GenesisZero, GenesisZero), Grant to (UnconstrainedU64, GenesisZero), and Resale or Replacement to (UnconstrainedU64, PostGenesisPositive).
/// Arrange: table of (principal_form, entitlement_form, purpose) covering Mint, Grant, Resale, and Replacement across Evm and ChainPq addressing forms.
/// Act: evaluate DeliveryProofAddressingForms::for_purpose on every case.
/// Assert: each result preserves (principal_form, entitlement_form) and binds the exact expected interval slot forms.
#[test]
fn addressing_forms_for_purpose_maps_every_delivery_purpose_to_exact_interval_slot_forms() {
    // Arrange
    let cases = [
        (
            "BRANCH-ADDRESSING-FORMS-MINT-GENESIS (chain_pq mint)",
            PrincipalIdFormDescriptor::ProtocolBytes64,
            EntitlementIdFormDescriptor::ProtocolBytes64,
            DeliveryPurpose::Mint,
            IntervalIndexFormDescriptor::GenesisZero,
            IntervalIndexFormDescriptor::GenesisZero,
        ),
        (
            "BRANCH-ADDRESSING-FORMS-GRANT-GENESIS-TARGET (evm grant)",
            PrincipalIdFormDescriptor::EvmBytes20,
            EntitlementIdFormDescriptor::EvmUint256,
            DeliveryPurpose::Grant,
            IntervalIndexFormDescriptor::UnconstrainedU64,
            IntervalIndexFormDescriptor::GenesisZero,
        ),
        (
            "BRANCH-ADDRESSING-FORMS-TRANSFER-OR-REPLACEMENT-POST-GENESIS (chain_pq resale)",
            PrincipalIdFormDescriptor::ProtocolBytes64,
            EntitlementIdFormDescriptor::ProtocolBytes64,
            DeliveryPurpose::Resale,
            IntervalIndexFormDescriptor::UnconstrainedU64,
            IntervalIndexFormDescriptor::PostGenesisPositive,
        ),
        (
            "BRANCH-ADDRESSING-FORMS-TRANSFER-OR-REPLACEMENT-POST-GENESIS (evm replacement)",
            PrincipalIdFormDescriptor::EvmBytes20,
            EntitlementIdFormDescriptor::EvmUint256,
            DeliveryPurpose::Replacement,
            IntervalIndexFormDescriptor::UnconstrainedU64,
            IntervalIndexFormDescriptor::PostGenesisPositive,
        ),
    ];

    // Act & Assert
    for (
        case_name,
        principal_form,
        entitlement_form,
        purpose,
        expected_old_interval,
        expected_new_interval,
    ) in cases
    {
        // Act
        let actual =
            DeliveryProofAddressingForms::for_purpose(principal_form, entitlement_form, purpose);

        // Assert
        assert_eq!(
            actual,
            DeliveryProofAddressingForms {
                principal_form,
                entitlement_form,
                interval_forms: DeliveryProofIntervalSlotForms {
                    old_interval_form: expected_old_interval,
                    new_interval_form: expected_new_interval,
                },
            },
            "{case_name}"
        );
    }
} // addressing_forms_for_purpose_maps_every_delivery_purpose_to_exact_interval_slot_forms

/// Covers: CD-01, CD-02, CR-09, BRANCH-PARAMS-OPERATION-MATCH, BRANCH-PARAMS-OPERATION-MISMATCH
/// Contract: expected_operation() and matches_expected_operation() return true strictly when plan_params.operation matches the method's fixed operation kind and false on every other operation kind.
/// Arrange: ProveMintParams, ProveTransferParams, and VerifyDeliveryParams constructed across all three DeliveryProofOperationKind variants.
/// Act: query expected_operation() on each type and evaluate matches_expected_operation() across all nine (wrapper, operation) pairs.
/// Assert: expected_operation() returns ProveMint, ProveTransfer, and Verify respectively; matches_expected_operation() returns true on the three diagonal pairs and false on all six off-diagonal pairs.
#[test]
fn operation_params_report_expected_operation_and_detect_operation_mismatches() {
    // Arrange
    let mint_ok = build_prove_mint_params(ProveMintParamsOverrides::default());
    let mint_with_transfer = build_prove_mint_params(ProveMintParamsOverrides {
        plan_params: Some(build_delivery_proof_stage_plan_params(
            DeliveryProofStagePlanParamsOverrides {
                operation: Some(DeliveryProofOperationKind::ProveTransfer),
                ..DeliveryProofStagePlanParamsOverrides::default()
            },
        )),
    });
    let mint_with_verify = build_prove_mint_params(ProveMintParamsOverrides {
        plan_params: Some(build_delivery_proof_stage_plan_params(
            DeliveryProofStagePlanParamsOverrides {
                operation: Some(DeliveryProofOperationKind::Verify),
                ..DeliveryProofStagePlanParamsOverrides::default()
            },
        )),
    });

    let transfer_ok = build_prove_transfer_params(ProveTransferParamsOverrides::default());
    let transfer_with_mint = build_prove_transfer_params(ProveTransferParamsOverrides {
        plan_params: Some(build_delivery_proof_stage_plan_params(
            DeliveryProofStagePlanParamsOverrides {
                operation: Some(DeliveryProofOperationKind::ProveMint),
                ..DeliveryProofStagePlanParamsOverrides::default()
            },
        )),
    });
    let transfer_with_verify = build_prove_transfer_params(ProveTransferParamsOverrides {
        plan_params: Some(build_delivery_proof_stage_plan_params(
            DeliveryProofStagePlanParamsOverrides {
                operation: Some(DeliveryProofOperationKind::Verify),
                ..DeliveryProofStagePlanParamsOverrides::default()
            },
        )),
    });

    let verify_ok = build_verify_delivery_params(VerifyDeliveryParamsOverrides::default());
    let verify_with_mint = build_verify_delivery_params(VerifyDeliveryParamsOverrides {
        plan_params: Some(build_delivery_proof_stage_plan_params(
            DeliveryProofStagePlanParamsOverrides {
                operation: Some(DeliveryProofOperationKind::ProveMint),
                ..DeliveryProofStagePlanParamsOverrides::default()
            },
        )),
    });
    let verify_with_transfer = build_verify_delivery_params(VerifyDeliveryParamsOverrides {
        plan_params: Some(build_delivery_proof_stage_plan_params(
            DeliveryProofStagePlanParamsOverrides {
                operation: Some(DeliveryProofOperationKind::ProveTransfer),
                ..DeliveryProofStagePlanParamsOverrides::default()
            },
        )),
    });

    // Act
    let expected_ops = (
        ProveMintParams::expected_operation(),
        ProveTransferParams::expected_operation(),
        VerifyDeliveryParams::expected_operation(),
    );

    // Assert
    assert_eq!(
        expected_ops,
        (
            DeliveryProofOperationKind::ProveMint,
            DeliveryProofOperationKind::ProveTransfer,
            DeliveryProofOperationKind::Verify,
        )
    );
    assert!(mint_ok.matches_expected_operation());
    assert!(!mint_with_transfer.matches_expected_operation());
    assert!(!mint_with_verify.matches_expected_operation());
    assert!(transfer_ok.matches_expected_operation());
    assert!(!transfer_with_mint.matches_expected_operation());
    assert!(!transfer_with_verify.matches_expected_operation());
    assert!(verify_ok.matches_expected_operation());
    assert!(!verify_with_mint.matches_expected_operation());
    assert!(!verify_with_transfer.matches_expected_operation());
} // operation_params_report_expected_operation_and_detect_operation_mismatches
