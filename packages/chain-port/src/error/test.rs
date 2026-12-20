//! Unit tests for closed-set ordering, identifier name/wire-code admissions, disposition/refusal-kind policy matrices, receipt-slot and subset projections, and move-only single-use input recovery.

use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
    build_single_use_wrapper,
};
use protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor;

use crate::declaration::{ChainCrossSlotRelation, ChainInputSlot, ChainOutputSlot};
use crate::ledger_views::ChainIdentifier;

use super::interface::{
    BaseAdmittedReleaseForm, ChainDisposition, ChainErrorDomain, ChainErrorDomainAdmissionError,
    ChainPostEffectDisposition, ChainPreEffectDisposition, ChainQuorumFailureKind,
    ChainReceiptSlot, ChainReceiptSlotKind, ChainRefusalKind, ChainReplayDisposition,
    ChainSafeRecoveryAction, ChainSingleUseInputSlot, ServiceDeclarationFailureKind,
};
use super::interface_chain_error::{ChainRecoveredSingleUseInput, ChainRefusalDetail};
use super::mock::{
    ChainQuorumRefusalOverrides, ChainRecoveredSingleUseInputConstructorParamsOverrides,
    ChainSingleUseRecoverySlotErrorOverrides, ChainValidRecoveredSingleUseParamsOverrides,
    build_chain_quorum_refusal, build_chain_recovered_single_use_input_constructor_params,
    build_chain_single_use_recovery_slot_error, build_chain_valid_recovered_single_use_params,
};
use super::mock_service_and_error::{
    ChainFailureOutcomeRecordOverrides, ChainMismatchedFingerprintsOverrides,
    ChainVerifiedScopeRejectionPartsOverrides, build_chain_failure_outcome_record,
    build_chain_mismatched_fingerprints, build_chain_verified_scope_rejection_parts,
};
use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, StageIdempotencyKeyConstructorParamsOverrides,
    build_fencing_token, build_stage_idempotency_key,
};

fn assert_strictly_ascending_wire_coded<T>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    code_fn: fn(T) -> u8,
    from_name: fn(&str) -> Result<T, ChainErrorDomainAdmissionError>,
    from_code: fn(u8) -> Result<T, ChainErrorDomainAdmissionError>,
    domain: ChainErrorDomain,
) where
    T: Copy
        + Ord
        + std::fmt::Debug
        + TryFrom<&'static str, Error = ChainErrorDomainAdmissionError>
        + TryFrom<u8, Error = ChainErrorDomainAdmissionError>,
{
    let set: BTreeSet<T> = all.iter().rev().copied().collect();
    let collected: Vec<T> = set.into_iter().collect();
    assert_eq!(collected.as_slice(), all);
    for pair in all.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(code_fn(pair[0]) < code_fn(pair[1]));
    }
    let mut seen_names = BTreeSet::new();
    for item in all {
        let spelling = name_fn(*item);
        let code = code_fn(*item);
        assert!(!spelling.is_empty());
        assert!(code >= 1_u8);
        assert!(seen_names.insert(spelling));
        assert_eq!(from_name(spelling), Ok(*item));
        assert_eq!(T::try_from(spelling), Ok(*item));
        assert_eq!(from_code(code), Ok(*item));
        assert_eq!(T::try_from(code), Ok(*item));
    }
    for bad_name in ["", "UNKNOWN", " value_refusal ", "not_a_variant"] {
        assert_eq!(
            from_name(bad_name),
            Err(ChainErrorDomainAdmissionError::UnknownIdentifierName { domain })
        );
        assert_eq!(
            T::try_from(bad_name),
            Err(ChainErrorDomainAdmissionError::UnknownIdentifierName { domain })
        );
    }
    let out_of_range = all.last().map_or(1_u8, |v| code_fn(*v).saturating_add(1));
    for bad_code in [0_u8, out_of_range] {
        let expected = Err(ChainErrorDomainAdmissionError::UnrecognizedWireCode {
            domain,
            wire_code: bad_code,
        });
        assert_eq!(from_code(bad_code), expected);
        assert_eq!(T::try_from(bad_code), expected);
    }
}

fn assert_strictly_ascending_subset<T>(all: &[T], name_fn: fn(T) -> &'static str)
where
    T: Copy + Ord + std::fmt::Debug,
{
    let set: BTreeSet<T> = all.iter().rev().copied().collect();
    let collected: Vec<T> = set.into_iter().collect();
    assert_eq!(collected.as_slice(), all);
    for pair in all.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    let mut seen = BTreeSet::new();
    for item in all {
        let spelling = name_fn(*item);
        assert!(!spelling.is_empty());
        assert!(seen.insert(spelling));
    }
}

/// Covers: IC-05, XA-04, XA-06, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: every wire-coded identifier enum and narrowed subset in chain-port/error orders strictly ascending in ALL/BTreeSet, maps to distinct spellings and nonzero wire codes, round-trips try_from_name/try_from_wire_code, and refuses unknown names, 0_u8, and out-of-range wire codes.
/// Arrange: all seven wire-coded enums, all five narrowed subsets, and ordered ChainReceiptSlot variants.
/// Act: check BTreeSet ordering, pairwise Ord/wire_code monotonicity, known/unknown name and wire-code admissions, and ChainReceiptSlot ordering.
/// Assert: every enum round-trips its declared variants, refuses invalid spellings and codes with exact ChainErrorDomainAdmissionError values, and ChainReceiptSlot orders by variant then carried slot.
#[test]
fn closed_set_order_and_wire_coded_admissions_hold() {
    // Arrange
    let slots = [
        ChainReceiptSlot::Input(ChainInputSlot::TargetSettlementTier),
        ChainReceiptSlot::Input(ChainInputSlot::ResourceEstimationTarget),
        ChainReceiptSlot::Output(ChainOutputSlot::ServiceDeclarationCapabilities),
        ChainReceiptSlot::Output(ChainOutputSlot::ResourceAndSponsorshipEstimate),
        ChainReceiptSlot::CrossSlot(ChainCrossSlotRelation::HolderScopeContainsOperationAndTargets),
        ChainReceiptSlot::CrossSlot(
            ChainCrossSlotRelation::RecoveredEnvelopeRestrictsToRecipientDeliveryRole,
        ),
    ];

    // Act
    let slot_set: BTreeSet<ChainReceiptSlot> = slots.iter().rev().copied().collect();
    let ordered_slots: Vec<ChainReceiptSlot> = slot_set.into_iter().collect();

    // Assert
    assert_strictly_ascending_wire_coded(
        &ChainErrorDomain::ALL,
        ChainErrorDomain::name,
        ChainErrorDomain::wire_code,
        ChainErrorDomain::try_from_name,
        ChainErrorDomain::try_from_wire_code,
        ChainErrorDomain::Domain,
    );
    assert_strictly_ascending_wire_coded(
        &ChainDisposition::ALL,
        ChainDisposition::name,
        ChainDisposition::wire_code,
        ChainDisposition::try_from_name,
        ChainDisposition::try_from_wire_code,
        ChainErrorDomain::Disposition,
    );
    assert_strictly_ascending_wire_coded(
        &ChainSafeRecoveryAction::ALL,
        ChainSafeRecoveryAction::name,
        ChainSafeRecoveryAction::wire_code,
        ChainSafeRecoveryAction::try_from_name,
        ChainSafeRecoveryAction::try_from_wire_code,
        ChainErrorDomain::SafeRecoveryAction,
    );
    assert_strictly_ascending_wire_coded(
        &ChainReceiptSlotKind::ALL,
        ChainReceiptSlotKind::name,
        ChainReceiptSlotKind::wire_code,
        ChainReceiptSlotKind::try_from_name,
        ChainReceiptSlotKind::try_from_wire_code,
        ChainErrorDomain::ReceiptSlotKind,
    );
    assert_strictly_ascending_wire_coded(
        &ChainQuorumFailureKind::ALL,
        ChainQuorumFailureKind::name,
        ChainQuorumFailureKind::wire_code,
        ChainQuorumFailureKind::try_from_name,
        ChainQuorumFailureKind::try_from_wire_code,
        ChainErrorDomain::QuorumFailure,
    );
    assert_strictly_ascending_wire_coded(
        &ChainRefusalKind::ALL,
        ChainRefusalKind::name,
        ChainRefusalKind::wire_code,
        ChainRefusalKind::try_from_name,
        ChainRefusalKind::try_from_wire_code,
        ChainErrorDomain::RefusalKind,
    );
    assert_strictly_ascending_wire_coded(
        &ServiceDeclarationFailureKind::ALL,
        ServiceDeclarationFailureKind::name,
        ServiceDeclarationFailureKind::wire_code,
        ServiceDeclarationFailureKind::try_from_name,
        ServiceDeclarationFailureKind::try_from_wire_code,
        ChainErrorDomain::ServiceDeclarationFailure,
    );
    assert_strictly_ascending_subset(
        &ChainPreEffectDisposition::ALL,
        ChainPreEffectDisposition::name,
    );
    assert_strictly_ascending_subset(
        &ChainPostEffectDisposition::ALL,
        ChainPostEffectDisposition::name,
    );
    assert_strictly_ascending_subset(&ChainReplayDisposition::ALL, ChainReplayDisposition::name);
    assert_strictly_ascending_subset(&ChainSingleUseInputSlot::ALL, ChainSingleUseInputSlot::name);
    assert_strictly_ascending_subset(&BaseAdmittedReleaseForm::ALL, BaseAdmittedReleaseForm::name);
    assert_eq!(ordered_slots.as_slice(), &slots);
    for pair in slots.windows(2) {
        assert!(pair[0] < pair[1]);
    }
} // closed_set_order_and_wire_coded_admissions_hold

/// Covers: XA-04, BRANCH-DISPOSITION-SINGLE-USE-RECOVERY-POLICY
/// Contract: ChainDisposition::permits_single_use_recovery admits only ValueRefusal and PreEffectFailure, and ChainRefusalKind::admits_disposition enforces the exact compatibility matrix across all 8 x 4 pairs.
/// Arrange: all ChainDisposition::ALL variants and an independent 8 x 4 boolean expectation table across ChainRefusalKind::ALL.
/// Act: evaluate permits_single_use_recovery and admits_disposition across every combination.
/// Assert: exact boolean matrix holds with zero contradictions.
#[test]
fn disposition_single_use_policy_and_refusal_kind_matrix_hold() {
    // Arrange
    let dispositions = ChainDisposition::ALL;
    let expected_matrix: [(ChainRefusalKind, [bool; 4]); 8] = [
        (ChainRefusalKind::ReceiptForm, [true, false, false, false]),
        (
            ChainRefusalKind::UnselectedMember,
            [true, false, false, false],
        ),
        (ChainRefusalKind::ReplayedOutcome, [true, true, true, false]),
        (
            ChainRefusalKind::LiveLeaseConflict,
            [true, true, false, false],
        ),
        (
            ChainRefusalKind::KeyPayloadMismatch,
            [true, false, false, false],
        ),
        (
            ChainRefusalKind::AlreadyClaimedOutput,
            [true, false, false, false],
        ),
        (
            ChainRefusalKind::AccessScopeViolation,
            [true, false, false, false],
        ),
        (
            ChainRefusalKind::QuorumVerification,
            [true, true, false, false],
        ),
    ];

    // Act
    let recovery_flags = dispositions.map(ChainDisposition::permits_single_use_recovery);
    let actual_matrix: Vec<(ChainRefusalKind, [bool; 4])> = ChainRefusalKind::ALL
        .iter()
        .map(|kind| (*kind, dispositions.map(|d| kind.admits_disposition(d))))
        .collect();

    // Assert
    assert_eq!(recovery_flags, [true, true, false, false]);
    assert_eq!(actual_matrix.as_slice(), &expected_matrix);
} // disposition_single_use_policy_and_refusal_kind_matrix_hold

/// Covers: IC-05, XA-04, XA-06, BRANCH-RECEIPT-SLOT-AND-RECOVERY-PROJECTIONS
/// Contract: ChainReceiptSlot, all five narrowed subsets, ChainQuorumFailureKind, ServiceDeclarationFailureKind, and ChainRefusalDetail project their exact wider identifiers, slot names, refusal kinds, and safe recovery actions.
/// Arrange: representative variants across ChainReceiptSlot, narrowed subsets, failure kinds, and all eight ChainRefusalDetail variants.
/// Act: evaluate slot_kind, slot_name, widening methods, refusal_kind, and recovery_action.
/// Assert: every projection matches the documented specification and excludes insecure bypass wording.
#[test]
fn receipt_slot_subset_and_recovery_projections_hold() {
    // Arrange
    let input_slot = ChainReceiptSlot::Input(ChainInputSlot::ResourceEstimationTarget);
    let output_slot = ChainReceiptSlot::Output(ChainOutputSlot::RecoveredEnvelopeRecord);
    let cross_slot = ChainReceiptSlot::CrossSlot(
        ChainCrossSlotRelation::PricedDeploymentRequiresSoftOrHigherTier,
    );
    let quorum = build_chain_quorum_refusal(ChainQuorumRefusalOverrides::default());
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let token = build_fencing_token(FencingTokenConstructorParamsOverrides::default());
    let failure_record =
        build_chain_failure_outcome_record(ChainFailureOutcomeRecordOverrides::default());
    let mismatch =
        build_chain_mismatched_fingerprints(ChainMismatchedFingerprintsOverrides::default());
    let parts = build_chain_verified_scope_rejection_parts(
        ChainVerifiedScopeRejectionPartsOverrides::default(),
    );
    let refusal_details = [
        (
            ChainRefusalDetail::ReceiptFormRefusal {
                slot: input_slot,
                declaration_error: None,
            },
            ChainRefusalKind::ReceiptForm,
            ChainSafeRecoveryAction::InspectPlanAndAdapterSelection,
        ),
        (
            ChainRefusalDetail::UnselectedIdentifier {
                identifier: ChainIdentifier::ChainPq,
            },
            ChainRefusalKind::UnselectedMember,
            ChainSafeRecoveryAction::InspectPlanAndAdapterSelection,
        ),
        (
            ChainRefusalDetail::ReplayedFailure {
                outcome: failure_record.into_outcome(),
            },
            ChainRefusalKind::ReplayedOutcome,
            ChainSafeRecoveryAction::ReconcileIdempotencyRecord,
        ),
        (
            ChainRefusalDetail::LiveLeaseConflict {
                idempotency_key: key,
                active_fencing_token: token,
            },
            ChainRefusalKind::LiveLeaseConflict,
            ChainSafeRecoveryAction::ReconcileIdempotencyRecord,
        ),
        (
            ChainRefusalDetail::KeyPayloadMismatch {
                idempotency_key: mismatch.idempotency_key(),
                recorded_fingerprint: mismatch.recorded_fingerprint(),
                presented_fingerprint: mismatch.presented_fingerprint(),
            },
            ChainRefusalKind::KeyPayloadMismatch,
            ChainSafeRecoveryAction::ReconcileIdempotencyRecord,
        ),
        (
            ChainRefusalDetail::AlreadyClaimedSingleUseOutput {
                idempotency_key: key,
                output_form: SingleUseFormDescriptor::PublicUnscoped {
                    material_kind: PublicSingleUseMaterialKind::SignedIntent,
                    declared_byte_length: 32,
                },
            },
            ChainRefusalKind::AlreadyClaimedOutput,
            ChainSafeRecoveryAction::ReconcileIdempotencyRecord,
        ),
        (
            ChainRefusalDetail::AccessScopeViolation {
                active_scope: parts.active_scope,
                target: parts.target,
            },
            ChainRefusalKind::AccessScopeViolation,
            ChainSafeRecoveryAction::InspectPlanAndAdapterSelection,
        ),
        (
            ChainRefusalDetail::QuorumVerification(quorum),
            ChainRefusalKind::QuorumVerification,
            ChainSafeRecoveryAction::RefreshHealthyQuorumEndpoints,
        ),
    ];

    // Act
    let widened_pre =
        ChainPreEffectDisposition::ALL.map(ChainPreEffectDisposition::into_disposition);
    let widened_post =
        ChainPostEffectDisposition::ALL.map(ChainPostEffectDisposition::into_disposition);
    let widened_replay = ChainReplayDisposition::ALL.map(ChainReplayDisposition::into_disposition);

    // Assert
    for (slot, expected_kind, expected_name) in [
        (
            input_slot,
            ChainReceiptSlotKind::Input,
            ChainInputSlot::ResourceEstimationTarget.name(),
        ),
        (
            output_slot,
            ChainReceiptSlotKind::Output,
            ChainOutputSlot::RecoveredEnvelopeRecord.name(),
        ),
        (
            cross_slot,
            ChainReceiptSlotKind::CrossSlot,
            ChainCrossSlotRelation::PricedDeploymentRequiresSoftOrHigherTier.name(),
        ),
    ] {
        assert_eq!(slot.slot_kind(), expected_kind, "{expected_name}");
        assert_eq!(slot.slot_name(), expected_name, "{expected_name}");
    }
    assert_eq!(
        ChainSingleUseInputSlot::ResourceEstimationTarget.into_input_slot(),
        ChainInputSlot::ResourceEstimationTarget
    );
    assert_eq!(
        BaseAdmittedReleaseForm::DualStage.into_release_form(),
        ReleaseCompatibilitySetFormDescriptor::DualStage
    );
    assert_eq!(
        widened_pre,
        [
            ChainDisposition::ValueRefusal,
            ChainDisposition::PreEffectFailure
        ]
    );
    assert_eq!(
        widened_post,
        [
            ChainDisposition::SettledPostEffectFailure,
            ChainDisposition::AmbiguousInFlightFailure
        ]
    );
    assert_eq!(
        widened_replay,
        [
            ChainDisposition::ValueRefusal,
            ChainDisposition::PreEffectFailure,
            ChainDisposition::SettledPostEffectFailure
        ]
    );
    assert_eq!(
        ChainQuorumFailureKind::ALL.map(ChainQuorumFailureKind::recovery_action),
        [
            ChainSafeRecoveryAction::RefreshHealthyQuorumEndpoints,
            ChainSafeRecoveryAction::EscalateDivergentOrUnprovedQuorum,
            ChainSafeRecoveryAction::EscalateDivergentOrUnprovedQuorum,
            ChainSafeRecoveryAction::RefreshHealthyQuorumEndpoints,
            ChainSafeRecoveryAction::RefreshHealthyQuorumEndpoints,
            ChainSafeRecoveryAction::AwaitRequiredSettlementFinality,
        ]
    );
    assert_eq!(
        ServiceDeclarationFailureKind::ALL.map(ServiceDeclarationFailureKind::recovery_action),
        [
            ChainSafeRecoveryAction::RefreshHealthyQuorumEndpoints,
            ChainSafeRecoveryAction::InspectPlanAndAdapterSelection,
            ChainSafeRecoveryAction::InspectPlanAndAdapterSelection,
            ChainSafeRecoveryAction::InspectPlanAndAdapterSelection,
            ChainSafeRecoveryAction::InspectPlanAndAdapterSelection,
            ChainSafeRecoveryAction::RefreshHealthyQuorumEndpoints,
            ChainSafeRecoveryAction::InspectPlanAndAdapterSelection,
        ]
    );
    for (detail, expected_kind, expected_action) in refusal_details {
        assert_eq!(detail.refusal_kind(), expected_kind);
        assert_eq!(detail.recovery_action(), expected_action);
    }
    let recovery_names = ChainSafeRecoveryAction::ALL.map(ChainSafeRecoveryAction::name);
    assert_eq!(
        recovery_names,
        [
            "inspect_plan_and_adapter_selection",
            "refresh_healthy_quorum_endpoints",
            "escalate_divergent_or_unproved_quorum",
            "await_required_settlement_finality",
            "reconcile_idempotency_record",
            "verify_on_chain_resource_state",
        ]
    );
    for recovery_name in recovery_names {
        for forbidden in ["skip", "bypass", "disable", "weaken", "lower"] {
            assert!(
                !recovery_name.contains(forbidden),
                "recovery action `{recovery_name}` must not contain `{forbidden}`"
            );
        }
    }
} // receipt_slot_subset_and_recovery_projections_hold

/// Covers: XA-04, BRANCH-RECOVERED-SINGLE-USE-SLOT-REFUSED
/// Contract: ChainRecoveredSingleUseInput::try_new refuses every ChainInputSlot that does not accept borrowed single-use inspection and returns the unconsumed SingleUseWrapper by move with form-descriptor-only Debug/Display.
/// Arrange: a secret-bearing SingleUseWrapper carrying marker bytes "SINGLE_USE_SECRET" and ChainInputSlot::SingleAttemptContext.
/// Act: call ChainRecoveredSingleUseInput::try_new, compare whole-error equality, inspect rejected_slot, unconsumed_form_descriptor, Debug, Display, and Error::source, and extract into_unconsumed().
/// Assert: returns Err(ChainSingleUseRecoverySlotError) equal to the expected whole error with expected rejected_slot, unconsumed_form_descriptor, None Error::source, secret-free Debug/Display naming the slot, and exact constant-time wrapper equality after extraction.
#[test]
fn recovered_single_use_refuses_non_single_use_slot_and_preserves_wrapper() {
    // Arrange
    let secret_bytes = b"SINGLE_USE_SECRET".to_vec();
    let secret_form = SecretFormDescriptor::ProtocolWitness {
        declared_byte_length: secret_bytes.len(),
    };
    let form_descriptor = SingleUseFormDescriptor::Unscoped { secret_form };
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(secret_form),
        secret_bytes: Some(secret_bytes.clone()),
    });
    let wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        material: Some(SingleUseMaterial::Secret(secret)),
    });
    let expected_err_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(secret_form),
        secret_bytes: Some(secret_bytes.clone()),
    });
    let expected_err =
        build_chain_single_use_recovery_slot_error(ChainSingleUseRecoverySlotErrorOverrides {
            rejected_slot: Some(ChainInputSlot::SingleAttemptContext),
            unconsumed: Some(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(form_descriptor),
                    material: Some(SingleUseMaterial::Secret(expected_err_secret)),
                },
            )),
        });
    let expected_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(secret_form),
        secret_bytes: Some(secret_bytes),
    });
    let expected_wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        material: Some(SingleUseMaterial::Secret(expected_secret)),
    });

    // Act
    let result = ChainRecoveredSingleUseInput::try_new(
        build_chain_recovered_single_use_input_constructor_params(
            ChainRecoveredSingleUseInputConstructorParamsOverrides {
                input_slot: Some(ChainInputSlot::SingleAttemptContext),
                wrapper: Some(wrapper),
            },
        ),
    );

    // Assert
    let Err(err) = result else {
        panic!("expected slot refusal error");
    };
    assert_eq!(err, expected_err);
    assert_eq!(err.rejected_slot(), ChainInputSlot::SingleAttemptContext);
    assert_eq!(err.unconsumed_form_descriptor(), form_descriptor);
    assert!(err.source().is_none());
    let debug_text = format!("{err:?}");
    let display_text = format!("{err}");
    assert!(!debug_text.contains("SINGLE_USE_SECRET"));
    assert!(!display_text.contains("SINGLE_USE_SECRET"));
    assert!(display_text.contains(ChainInputSlot::SingleAttemptContext.name()));
    let recovered = err.into_unconsumed();
    assert_eq!(recovered, expected_wrapper);
} // recovered_single_use_refuses_non_single_use_slot_and_preserves_wrapper

/// Covers: XA-04, BRANCH-RECOVERED-SINGLE-USE-TRY-NEW-AND-EXTRACT
/// Contract: ChainRecoveredSingleUseInput::try_new and from_valid encapsulate ResourceEstimationTarget with form-descriptor-only Debug/Display, constant-time equality in test config, and move extraction via into_wrapper.
/// Arrange: matching public SingleUseWrapper instances carrying marker bytes "RECOVERABLE_INTENT".
/// Act: construct via try_new and via from_valid, inspect accessors and Debug/Display, compare equality, and move out via into_wrapper.
/// Assert: try_new returns Ok equal to from_valid, both omit marker bytes in Debug/Display, and into_wrapper recovers the exact SingleUseWrapper.
#[test]
fn recovered_single_use_try_new_from_valid_and_extract_succeed() {
    // Arrange
    let marker = b"RECOVERABLE_INTENT".to_vec();
    let form_descriptor = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: marker.len(),
    };
    let first_wrapper =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(form_descriptor),
            material: Some(SingleUseMaterial::Public(marker.clone())),
        });
    let second_wrapper =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(form_descriptor),
            material: Some(SingleUseMaterial::Public(marker.clone())),
        });
    let expected_wrapper =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(form_descriptor),
            material: Some(SingleUseMaterial::Public(marker)),
        });

    // Act
    let try_new_result = ChainRecoveredSingleUseInput::try_new(
        build_chain_recovered_single_use_input_constructor_params(
            ChainRecoveredSingleUseInputConstructorParamsOverrides {
                input_slot: Some(ChainInputSlot::ResourceEstimationTarget),
                wrapper: Some(first_wrapper),
            },
        ),
    );
    let from_valid =
        ChainRecoveredSingleUseInput::from_valid(build_chain_valid_recovered_single_use_params(
            ChainValidRecoveredSingleUseParamsOverrides {
                input_slot: Some(ChainSingleUseInputSlot::ResourceEstimationTarget),
                wrapper: Some(second_wrapper),
            },
        ));

    // Assert
    let Ok(from_try_new) = try_new_result else {
        panic!("expected ResourceEstimationTarget single-use slot admission");
    };
    assert_eq!(from_try_new, from_valid);
    assert_eq!(
        from_try_new.input_slot(),
        ChainInputSlot::ResourceEstimationTarget
    );
    assert_eq!(from_try_new.form_descriptor(), form_descriptor);
    assert_eq!(from_try_new.wrapper(), &expected_wrapper);
    let debug_text = format!("{from_try_new:?}");
    let display_text = format!("{from_try_new}");
    let valid_debug_text = format!("{from_valid:?}");
    let valid_display_text = format!("{from_valid}");
    assert!(!debug_text.contains("RECOVERABLE_INTENT"));
    assert!(!display_text.contains("RECOVERABLE_INTENT"));
    assert!(!valid_debug_text.contains("RECOVERABLE_INTENT"));
    assert!(!valid_display_text.contains("RECOVERABLE_INTENT"));
    assert!(display_text.contains(ChainInputSlot::ResourceEstimationTarget.name()));
    assert!(valid_display_text.contains(ChainInputSlot::ResourceEstimationTarget.name()));
    let extracted = from_valid.into_wrapper();
    assert_eq!(extracted, expected_wrapper);
    assert_eq!(from_try_new.into_wrapper(), expected_wrapper);
} // recovered_single_use_try_new_from_valid_and_extract_succeed
