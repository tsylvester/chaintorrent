//! Unit tests covering closed identifiers, `Ord`/`ALL`, `Display`, `try_from_name`, `SubmissionReconcileOutcome` projections, secret-free `Debug`/`Display`/`Error::source`, and `mock_reconcile_submission_lapsed_lease`.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;
use std::error::Error;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyPrimitiveError, SettlementOutcomeRecordVersion,
};
use idempotency_store_port::declaration::{
    IdempotencyStoreDeclarationError, IdempotencyStoreOperationKind,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePreCustodyDisposition,
    IdempotencyStorePreCustodyRefusal, PreCustodyRefusalErrorParams,
};
use protocol_products::intent_and_voucher_forms::{
    IntentActionKind, IntentAndVoucherFormsError, SignedIntentFormDescriptor,
};

use crate::acceptance::SubmissionCompositionRefusal;
use crate::declaration::{
    SubmissionDeclarationError, SubmissionFundingMode, SubmissionIdentifier,
    SubmissionOperationKind, SubmissionPlanParametersConstructorParamsOverrides,
    SubmissionReceiptFormDescriptor, SubmissionReceiptReceiptParams, SubmissionSlotIdentifier,
    build_submission_plan_parameters,
};
use crate::error::{
    PreEffectSubmissionDisposition, PreEffectSubmissionRefusalDetail, SubmissionError,
    TypedSubmissionRefusal, TypedSubmissionRefusalErrorParams,
};
use crate::port::{
    ISubmissionPort, SubmissionPortFuture, SubmissionPortParams, SubmissionPortPayload,
};

use super::super::{
    ReconcileSubmissionLapsedLeaseFn, SubmissionReconcileAbsencePolicy, SubmissionReconcileDomain,
    SubmissionReconcileError, SubmissionReconcileOutcome, SubmissionReconcileOutcomeKind,
    SubmissionReconcileParamsOverrides, SubmissionReconcileSettledRefusalOverrides,
    build_submission_reconcile_already_settled_receipt,
    build_submission_reconcile_already_settled_refusal, build_submission_reconcile_deps,
    build_submission_reconcile_params, build_submission_reconcile_payload,
    build_submission_reconcile_pending, build_submission_reconcile_registered_member,
    build_submission_reconcile_settled_receipt, build_submission_reconcile_settled_refusal,
    mock_reconcile_submission_lapsed_lease,
};
use super::harness::{block_on_future, build_aligned_base_signed_intent_and_dedup};

/// Covers: XA-03@v2, BRANCH-CLOSED-SET-ORDER
/// Contract: ALL on SubmissionReconcileDomain, SubmissionReconcileAbsencePolicy, and SubmissionReconcileOutcomeKind is strictly ascending under derived Ord and matches BTreeSet iteration order identically.
/// Arrange: ALL slices and reverse-inserted BTreeSet instances for all three closed enums.
/// Act: compare adjacent pairs under Ord and collect each BTreeSet into a Vec.
/// Assert: every adjacent pair satisfies left < right and every BTreeSet Vec equals its ALL slice verbatim.
#[test]
fn closed_set_all_and_btreeset_orders_are_strictly_ascending() {
    // Arrange
    let domains: Vec<_> = SubmissionReconcileDomain::ALL
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let policies: Vec<_> = SubmissionReconcileAbsencePolicy::ALL
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let outcomes: Vec<_> = SubmissionReconcileOutcomeKind::ALL
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Act & Assert
    for pair in SubmissionReconcileDomain::ALL.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    for pair in SubmissionReconcileAbsencePolicy::ALL.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    for pair in SubmissionReconcileOutcomeKind::ALL.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    assert_eq!(
        domains.as_slice(),
        SubmissionReconcileDomain::ALL.as_slice()
    );
    assert_eq!(
        policies.as_slice(),
        SubmissionReconcileAbsencePolicy::ALL.as_slice()
    );
    assert_eq!(
        outcomes.as_slice(),
        SubmissionReconcileOutcomeKind::ALL.as_slice()
    );
} // closed_set_all_and_btreeset_orders_are_strictly_ascending

/// Covers: XA-03@v2, BRANCH-IDENTIFIER-SPELLING-AND-DISPLAY, BRANCH-OUTCOME-KIND-TERMINALITY, BRANCH-IDENTIFIER-FROM-NAME-VALID, BRANCH-IDENTIFIER-FROM-NAME-UNKNOWN
/// Contract: Closed reconciliation identifiers map to exact canonical snake-case names, Display equals name(), try_from_name/TryFrom round-trip every valid spelling, non-canonical spellings fail closed with UnknownIdentifierName, and is_terminal_settlement is false solely for StillPendingOnChain.
/// Arrange: canonical spelling tables and invalid boundary text values across all three closed enums.
/// Act: evaluate name(), to_string(), try_from_name, TryFrom<&str>, and is_terminal_settlement.
/// Assert: all valid spellings round-trip identically, invalid spellings return exact UnknownIdentifierName errors, and terminality matches every variant.
#[test]
fn closed_identifiers_spelling_display_terminality_and_boundary_admission() {
    // Arrange
    let expected_domains = [
        (SubmissionReconcileDomain::Domain, "domain"),
        (SubmissionReconcileDomain::AbsencePolicy, "absence_policy"),
        (SubmissionReconcileDomain::OutcomeKind, "outcome_kind"),
    ];
    let expected_policies = [
        (
            SubmissionReconcileAbsencePolicy::RerunUnderDeduplicationKey,
            "rerun_under_deduplication_key",
        ),
        (
            SubmissionReconcileAbsencePolicy::SettleNoEffectObserved,
            "settle_no_effect_observed",
        ),
    ];
    let expected_outcomes = [
        (
            SubmissionReconcileOutcomeKind::AlreadySettledReceipt,
            "already_settled_receipt",
            true,
        ),
        (
            SubmissionReconcileOutcomeKind::AlreadySettledObservedRefusal,
            "already_settled_observed_refusal",
            true,
        ),
        (
            SubmissionReconcileOutcomeKind::SettledFromQueryReceipt,
            "settled_from_query_receipt",
            true,
        ),
        (
            SubmissionReconcileOutcomeKind::SettledAfterRerun,
            "settled_after_rerun",
            true,
        ),
        (
            SubmissionReconcileOutcomeKind::SettledObservedRefusal,
            "settled_observed_refusal",
            true,
        ),
        (
            SubmissionReconcileOutcomeKind::StillPendingOnChain,
            "still_pending_on_chain",
            false,
        ),
    ];

    // Act & Assert
    for (variant, expected) in expected_domains {
        assert_eq!(variant.name(), expected);
        assert_eq!(variant.to_string(), expected);
        assert_eq!(
            SubmissionReconcileDomain::try_from_name(expected),
            Ok(variant)
        );
        assert_eq!(SubmissionReconcileDomain::try_from(expected), Ok(variant));
    }
    for (variant, expected) in expected_policies {
        assert_eq!(variant.name(), expected);
        assert_eq!(variant.to_string(), expected);
        assert_eq!(
            SubmissionReconcileAbsencePolicy::try_from_name(expected),
            Ok(variant)
        );
        assert_eq!(
            SubmissionReconcileAbsencePolicy::try_from(expected),
            Ok(variant)
        );
    }
    for (variant, expected, expected_terminal) in expected_outcomes {
        assert_eq!(variant.name(), expected);
        assert_eq!(variant.to_string(), expected);
        assert_eq!(variant.is_terminal_settlement(), expected_terminal);
        assert_eq!(
            SubmissionReconcileOutcomeKind::try_from_name(expected),
            Ok(variant)
        );
        assert_eq!(
            SubmissionReconcileOutcomeKind::try_from(expected),
            Ok(variant)
        );
    }

    for bad in ["", "DOMAIN", " absence_policy ", "unknown_kind"] {
        assert_eq!(
            SubmissionReconcileDomain::try_from_name(bad),
            Err(SubmissionReconcileError::UnknownIdentifierName {
                domain: SubmissionReconcileDomain::Domain,
                unrecognized_name: bad.to_owned(),
            })
        );
        assert_eq!(
            SubmissionReconcileAbsencePolicy::try_from(bad),
            Err(SubmissionReconcileError::UnknownIdentifierName {
                domain: SubmissionReconcileDomain::AbsencePolicy,
                unrecognized_name: bad.to_owned(),
            })
        );
        assert_eq!(
            SubmissionReconcileOutcomeKind::try_from_name(bad),
            Err(SubmissionReconcileError::UnknownIdentifierName {
                domain: SubmissionReconcileDomain::OutcomeKind,
                unrecognized_name: bad.to_owned(),
            })
        );
    }
} // closed_identifiers_spelling_display_terminality_and_boundary_admission

/// Covers: XA-03@v2, X33@v2, BRANCH-OUTCOME-KIND-AND-RELEASED-INTENT
/// Contract: SubmissionReconcileOutcome::outcome_kind maps every arm to its closed SubmissionReconcileOutcomeKind and into_released_signed_intent moves out the SignedIntentProduct solely on SettledObservedRefusal while returning None on all other arms.
/// Arrange: all six SubmissionReconcileOutcome variants including a SettledObservedRefusal carrying a move-only EvmEip712 SignedIntentProduct.
/// Act: inspect outcome_kind() and consume each outcome with into_released_signed_intent().
/// Assert: each arm reports its exact SubmissionReconcileOutcomeKind, only SettledObservedRefusal yields Some(intent) with form EvmEip712, and the other five arms yield None.
#[test]
fn outcome_kind_and_into_released_signed_intent_cover_all_six_arms() {
    // Arrange
    let (released_intent, _) =
        build_aligned_base_signed_intent_and_dedup(IntentActionKind::Grant, 7);
    let arms = [
        (
            SubmissionReconcileOutcome::AlreadySettledReceipt(Box::new(
                build_submission_reconcile_already_settled_receipt(Default::default()),
            )),
            SubmissionReconcileOutcomeKind::AlreadySettledReceipt,
            false,
        ),
        (
            SubmissionReconcileOutcome::AlreadySettledObservedRefusal(Box::new(
                build_submission_reconcile_already_settled_refusal(Default::default()),
            )),
            SubmissionReconcileOutcomeKind::AlreadySettledObservedRefusal,
            false,
        ),
        (
            SubmissionReconcileOutcome::SettledFromQueryReceipt(Box::new(
                build_submission_reconcile_settled_receipt(Default::default()),
            )),
            SubmissionReconcileOutcomeKind::SettledFromQueryReceipt,
            false,
        ),
        (
            SubmissionReconcileOutcome::SettledAfterRerun(Box::new(
                build_submission_reconcile_settled_receipt(Default::default()),
            )),
            SubmissionReconcileOutcomeKind::SettledAfterRerun,
            false,
        ),
        (
            SubmissionReconcileOutcome::SettledObservedRefusal(Box::new(
                build_submission_reconcile_settled_refusal(
                    SubmissionReconcileSettledRefusalOverrides {
                        released_unconsumed_signed_intent: Some(Some(released_intent)),
                        ..Default::default()
                    },
                ),
            )),
            SubmissionReconcileOutcomeKind::SettledObservedRefusal,
            true,
        ),
        (
            SubmissionReconcileOutcome::StillPendingOnChain(Box::new(
                build_submission_reconcile_pending(Default::default()),
            )),
            SubmissionReconcileOutcomeKind::StillPendingOnChain,
            false,
        ),
    ];

    // Act & Assert
    for (outcome, expected_kind, expects_intent) in arms {
        assert_eq!(outcome.outcome_kind(), expected_kind);
        let extracted = outcome.into_released_signed_intent();
        if expects_intent {
            let intent = extracted.expect("SettledObservedRefusal releases SignedIntentProduct");
            assert_eq!(
                intent.form_descriptor(),
                SignedIntentFormDescriptor::EvmEip712
            );
        } else {
            assert!(extracted.is_none());
        }
    }
} // outcome_kind_and_into_released_signed_intent_cover_all_six_arms

struct OpaqueSecretStubPort {
    private_sentinel: &'static str,
}

impl ISubmissionPort for OpaqueSecretStubPort {
    fn invoke<'a>(
        &'a self,
        _params: SubmissionPortParams,
        _payload: SubmissionPortPayload,
    ) -> SubmissionPortFuture<'a> {
        let _ = self.private_sentinel;
        Box::pin(std::future::ready(Err(
            SubmissionError::from_typed_refusal(TypedSubmissionRefusalErrorParams {
                refusal: TypedSubmissionRefusal::PreEffect {
                    disposition: PreEffectSubmissionDisposition::ValueRefusal,
                    identifier: Some(SubmissionIdentifier::SelfFunded),
                    detail: PreEffectSubmissionRefusalDetail::ReceiptFormRefusal {
                        slot: SubmissionSlotIdentifier::SignedIntent,
                    },
                    unconsumed_signed_intent: None,
                },
            }),
        )))
    }
}

/// Covers: XA-03@v2, X33@v2, BRANCH-DIAGNOSTICS-AND-ERROR-SOURCE
/// Contract: Debug on SubmissionReconcileRegisteredMember, SubmissionReconcileSettledRefusal, and SubmissionReconcileOutcome renders metadata and form descriptors alone without private adapter state or signature bytes; SubmissionReconcileError::Display is secret-free; Error::source returns Some solely on the seven callee-error variants.
/// Arrange: an opaque non-Debug port with a private sentinel, a SettledObservedRefusal carrying a SignedIntentProduct, all seven callee-error variants, and representative reconcile-originated error variants.
/// Act: format Debug/Display and inspect std::error::Error::source across every constructed value.
/// Assert: member Debug omits the sentinel, refusal/outcome Debug renders Some(EvmEip712) without signature bytes, all seven callee variants return Some(source), and reconcile-originated variants return None with non-empty canonical Display text.
#[test]
fn diagnostics_hide_adapter_and_signature_bytes_and_error_source_delegates_strictly() {
    // Arrange
    let member = build_submission_reconcile_registered_member(
        Arc::new(OpaqueSecretStubPort {
            private_sentinel: "PRIVATE_ADAPTER_SECRET_SENTINEL",
        }),
        Default::default(),
    );
    let (intent, _) = build_aligned_base_signed_intent_and_dedup(IntentActionKind::Grant, 9);
    let settled_refusal =
        build_submission_reconcile_settled_refusal(SubmissionReconcileSettledRefusalOverrides {
            released_unconsumed_signed_intent: Some(Some(intent)),
            ..Default::default()
        });
    let refusal_debug = format!("{settled_refusal:?}");
    let outcome = SubmissionReconcileOutcome::SettledObservedRefusal(Box::new(settled_refusal));
    let outcome_debug = format!("{outcome:?}");
    let member_debug = format!("{member:?}");

    let callee_errors = [
        SubmissionReconcileError::Submission(Box::new(SubmissionError::from_typed_refusal(
            TypedSubmissionRefusalErrorParams {
                refusal: TypedSubmissionRefusal::PreEffect {
                    disposition: PreEffectSubmissionDisposition::ValueRefusal,
                    identifier: Some(SubmissionIdentifier::SelfFunded),
                    detail: PreEffectSubmissionRefusalDetail::ReceiptFormRefusal {
                        slot: SubmissionSlotIdentifier::SignedIntent,
                    },
                    unconsumed_signed_intent: None,
                },
            },
        ))),
        SubmissionReconcileError::IdempotencyStore(Box::new(
            IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
                disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
                operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
                member_identifier: None,
                refusal: IdempotencyStorePreCustodyRefusal::UnselectedIdentifier {
                    identifier:
                        idempotency_store_port::declaration::IdempotencyStoreIdentifier::Redb,
                },
                unconsumed_single_use_slots: Vec::new(),
            }),
        )),
        SubmissionReconcileError::Declaration(Box::new(
            SubmissionDeclarationError::ZeroSettlementTimestamp,
        )),
        SubmissionReconcileError::Composition(
            SubmissionCompositionRefusal::TlsZeroRttMustBeDisabled,
        ),
        SubmissionReconcileError::IdempotencyPrimitive(
            IdempotencyPrimitiveError::ZeroIssueTimestamp,
        ),
        SubmissionReconcileError::IdempotencyStoreDeclaration(Box::new(
            IdempotencyStoreDeclarationError::EmptyAdmittedSet,
        )),
        SubmissionReconcileError::IntentAndVoucherForms(Box::new(
            IntentAndVoucherFormsError::SignatureLengthOutOfBounds {
                scheme_id: protocol_products::key_commitment::SignatureSchemeId::Ed25519,
                min_bytes: 64,
                max_bytes: 64,
                actual_bytes: 63,
            },
        )),
    ];
    let local_errors = [
        SubmissionReconcileError::NonIrreversibleOperationDisallowed {
            operation_kind: SubmissionOperationKind::QueryReceipt,
        },
        SubmissionReconcileError::ZeroCallStartTimestamp,
        SubmissionReconcileError::UnselectedSubmissionMember {
            identifier: SubmissionIdentifier::Paymaster,
        },
        SubmissionReconcileError::OutcomeRecordVersionNotEmitted {
            record_version: SettlementOutcomeRecordVersion::V1,
        },
        SubmissionReconcileError::StoreOutputOperationMismatch {
            expected_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
            actual_operation: IdempotencyStoreOperationKind::RenewStageLease,
        },
        SubmissionReconcileError::RecordedDeduplicationMismatch,
        SubmissionReconcileError::RerunReturnedAbsent,
    ];

    // Act & Assert
    assert!(member_debug.contains("SubmissionReconcileRegisteredMember"));
    assert!(member_debug.contains("SelfFunded"));
    assert!(!member_debug.contains("PRIVATE_ADAPTER_SECRET_SENTINEL"));
    assert!(refusal_debug.contains("Some(EvmEip712)"));
    assert!(!refusal_debug.contains("signature_bytes"));
    assert!(outcome_debug.contains("SettledObservedRefusal"));
    assert!(outcome_debug.contains("Some(EvmEip712)"));

    for err in &callee_errors {
        assert!(
            err.source().is_some(),
            "callee variant must expose source: {err}"
        );
        assert!(!err.to_string().is_empty());
    }
    for err in &local_errors {
        assert!(
            err.source().is_none(),
            "local variant must return None source: {err}"
        );
        assert!(!err.to_string().is_empty());
    }
} // diagnostics_hide_adapter_and_signature_bytes_and_error_source_delegates_strictly

/// Covers: XA-03@v2, LC-13@v2, X33@v2, BRANCH-MOCK-RECONCILE-VALID
/// Contract: mock_reconcile_submission_lapsed_lease conforms to ReconcileSubmissionLapsedLeaseFn and returns a ready Send future yielding SettledFromQueryReceipt aligned with params and payload.
/// Arrange: function pointer coercion to ReconcileSubmissionLapsedLeaseFn, empty deps, Terminal SelfFunded params, and aligned payload.
/// Act: invoke mock_reconcile_submission_lapsed_lease and decode its returned SubmissionReceipt.
/// Assert: returns SettledFromQueryReceipt whose receipt decodes under OnChainCommit with matching identifier, funding_mode, deduplication_key, and V1 outcome_record.
#[test]
fn mock_reconcile_returns_aligned_settled_from_query_receipt() {
    // Arrange
    let func: ReconcileSubmissionLapsedLeaseFn = mock_reconcile_submission_lapsed_lease;
    let deps = build_submission_reconcile_deps(Default::default());
    let plan = build_submission_plan_parameters(
        SubmissionPlanParametersConstructorParamsOverrides::default(),
    );
    let params = build_submission_reconcile_params(SubmissionReconcileParamsOverrides {
        submission_plan_params: Some(plan),
        ..Default::default()
    });
    let payload = build_submission_reconcile_payload(Default::default());
    let expected_dedup = payload.deduplication_key.clone();
    let expected_stage_key = payload.stage_key;

    // Act
    let outcome = block_on_future(func(&deps, params, payload))
        .expect("mock_reconcile_submission_lapsed_lease returns Ok");

    // Assert
    assert_eq!(
        outcome.outcome_kind(),
        SubmissionReconcileOutcomeKind::SettledFromQueryReceipt
    );
    let SubmissionReconcileOutcome::SettledFromQueryReceipt(settled) = outcome else {
        panic!("expected SettledFromQueryReceipt");
    };
    assert_eq!(settled.stage_key, expected_stage_key);
    assert_eq!(
        settled.outcome_record.record_version(),
        SettlementOutcomeRecordVersion::V1
    );
    let decoded = settled
        .receipt
        .decode_receipt(SubmissionReceiptReceiptParams {
            accepted_form: SubmissionReceiptFormDescriptor::OnChainCommit,
        })
        .expect("mock receipt decodes cleanly");
    assert_eq!(decoded.identifier, SubmissionIdentifier::SelfFunded);
    assert_eq!(decoded.funding_mode, SubmissionFundingMode::SelfFunded);
    assert_eq!(decoded.deduplication_key, expected_dedup);
} // mock_reconcile_returns_aligned_settled_from_query_receipt
