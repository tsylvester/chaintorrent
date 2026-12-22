//! Unit tests for closed-set canonical ordering, spellings, nonzero wire codes, boundary admission, disposition/recovery projections, slot naming, refusal-detail kind, and identifier error formatting in [`super`].

use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::idempotency_primitives::build_observed_settlement_outcome;
use protocol_products::capsule_and_key_forms::PieceGroupKeyFormDescriptor;
use protocol_products::credential_forms::{
    CredentialProductFormDescriptor, IssuanceSecretFormDescriptor, ReissueWitnessFormDescriptor,
};
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::envelope_and_pop_forms::WrapCoinsFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
};

use crate::declaration::{
    ClaimStageIdentifier, ClaimStageInputSlot, ClaimStageOperation, ClaimStageOutputSlot,
};

use super::interface::{
    ClaimStageDisposition, ClaimStageDispositionNarrowing, ClaimStageErrorDomain,
    ClaimStageErrorIdentifierError, ClaimStageFailedCapability, ClaimStagePostEffectDisposition,
    ClaimStagePostEffectMemberOutcome, ClaimStagePreEffectDisposition,
    ClaimStagePreEffectRecoveryAction, ClaimStagePreEffectRefusalDetail, ClaimStageRecoveryAction,
    ClaimStageRefusalDetail, ClaimStageRefusalDetailKind, ClaimStageSettledRecoveryAction,
    ClaimStageSlot, ClaimStageUnconsumedInputForm, MAX_RECOVERED_PIECE_GROUP_KEYS,
};

fn assert_closed_set_contract<T>(
    all: &[T],
    expected_names: &[&str],
    domain: ClaimStageErrorDomain,
    name_fn: fn(T) -> &'static str,
    try_from_name_fn: fn(&str) -> Result<T, ClaimStageErrorIdentifierError>,
    wire_code_fn: fn(T) -> u8,
    try_from_wire_code_fn: fn(u8) -> Result<T, ClaimStageErrorIdentifierError>,
) where
    T: Copy
        + Ord
        + std::fmt::Debug
        + TryFrom<&'static str, Error = ClaimStageErrorIdentifierError>
        + TryFrom<u8, Error = ClaimStageErrorIdentifierError>,
{
    assert_eq!(all.len(), expected_names.len());
    let mut seen_names = BTreeSet::new();
    let mut seen_codes = BTreeSet::new();

    for pair in all.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(wire_code_fn(pair[0]) < wire_code_fn(pair[1]));
    }

    let ordered: Vec<T> = all
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<T>>()
        .into_iter()
        .collect();
    assert_eq!(ordered.as_slice(), all);

    for (index, (&variant, &expected_name)) in all.iter().zip(expected_names.iter()).enumerate() {
        let spelling = name_fn(variant);
        let code = wire_code_fn(variant);
        let expected_code = u8::try_from(index.checked_add(1).expect("closed set index fits"))
            .expect("closed set index fits in u8");
        assert_eq!(spelling, expected_name);
        assert!(seen_names.insert(spelling));
        assert!(seen_codes.insert(code));
        assert_eq!(code, expected_code);
        assert_eq!(try_from_name_fn(spelling), Ok(variant));
        assert_eq!(T::try_from(spelling), Ok(variant));
        assert_eq!(try_from_wire_code_fn(code), Ok(variant));
        assert_eq!(T::try_from(code), Ok(variant));
    }

    assert_eq!(
        try_from_name_fn("unrecognized_claim_error_identifier"),
        Err(ClaimStageErrorIdentifierError::UnrecognizedName {
            domain,
            unrecognized_name: "unrecognized_claim_error_identifier".to_owned(),
        })
    );
    assert_eq!(
        T::try_from("unrecognized_claim_error_identifier"),
        Err(ClaimStageErrorIdentifierError::UnrecognizedName {
            domain,
            unrecognized_name: "unrecognized_claim_error_identifier".to_owned(),
        })
    );
    for invalid_code in [0_u8, u8::MAX] {
        assert_eq!(
            try_from_wire_code_fn(invalid_code),
            Err(ClaimStageErrorIdentifierError::InvalidWireCode {
                domain,
                wire_code: invalid_code,
            })
        );
        assert_eq!(
            T::try_from(invalid_code),
            Err(ClaimStageErrorIdentifierError::InvalidWireCode {
                domain,
                wire_code: invalid_code,
            })
        );
    }
}

/// Covers: PC-03, PC-04, PC-05, PC-06, PC-07, CD-06, XA-04, X33, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-NAME-AND-WIRE-CODE, BRANCH-TRY-FROM-NAME-ADMITTED, BRANCH-TRY-FROM-NAME-UNRECOGNIZED, BRANCH-TRY-FROM-WIRE-CODE-ADMITTED, BRANCH-TRY-FROM-WIRE-CODE-INVALID
/// Contract: all nine parameterless closed enums expose strictly ascending ALL/BTreeSet/wire_code order (1..=N), distinct canonical snake-case spellings, round-trip TryFrom<&str>/TryFrom<u8>, and fail-closed unknown refusals, while MAX_RECOVERED_PIECE_GROUP_KEYS equals 1_024.
/// Arrange: ALL slices and canonical spelling tables for all nine parameterless closed enums plus MAX_RECOVERED_PIECE_GROUP_KEYS.
/// Act: verify ordering, spellings, 1..=N wire codes, admitted round-trips, and unrecognized-name/zero/out-of-range wire-code refusals across every enum.
/// Assert: all nine enums pass every closed-set invariant and MAX_RECOVERED_PIECE_GROUP_KEYS equals 1_024.
#[test]
fn all_nine_closed_identifiers_satisfy_ordering_spelling_wire_code_and_admission() {
    // Arrange
    let max_keys = MAX_RECOVERED_PIECE_GROUP_KEYS;

    // Act
    assert_closed_set_contract(
        &ClaimStageErrorDomain::ALL,
        &[
            "domain",
            "disposition",
            "pre_effect_disposition",
            "post_effect_disposition",
            "failed_capability",
            "recovery_action",
            "pre_effect_recovery_action",
            "settled_recovery_action",
            "refusal_detail_kind",
        ],
        ClaimStageErrorDomain::Domain,
        ClaimStageErrorDomain::name,
        ClaimStageErrorDomain::try_from_name,
        ClaimStageErrorDomain::wire_code,
        ClaimStageErrorDomain::try_from_wire_code,
    );
    assert_closed_set_contract(
        &ClaimStageDisposition::ALL,
        &[
            "value_refusal",
            "pre_effect_failure",
            "settled_post_effect_failure",
            "ambiguous_in_flight_failure",
        ],
        ClaimStageErrorDomain::Disposition,
        ClaimStageDisposition::name,
        ClaimStageDisposition::try_from_name,
        ClaimStageDisposition::wire_code,
        ClaimStageDisposition::try_from_wire_code,
    );
    assert_closed_set_contract(
        &ClaimStagePreEffectDisposition::ALL,
        &["value_refusal", "pre_effect_failure"],
        ClaimStageErrorDomain::PreEffectDisposition,
        ClaimStagePreEffectDisposition::name,
        ClaimStagePreEffectDisposition::try_from_name,
        ClaimStagePreEffectDisposition::wire_code,
        ClaimStagePreEffectDisposition::try_from_wire_code,
    );
    assert_closed_set_contract(
        &ClaimStagePostEffectDisposition::ALL,
        &["settled_post_effect", "ambiguous_in_flight"],
        ClaimStageErrorDomain::PostEffectDisposition,
        ClaimStagePostEffectDisposition::name,
        ClaimStagePostEffectDisposition::try_from_name,
        ClaimStagePostEffectDisposition::wire_code,
        ClaimStagePostEffectDisposition::try_from_wire_code,
    );
    assert_closed_set_contract(
        &ClaimStageFailedCapability::ALL,
        &[
            "stage_dispatch",
            "receipt_validation",
            "idempotency_custody",
            "claim_voucher_verification",
            "voucher_nonce_spend",
            "escrow_claim_settlement",
            "issuance_secret_handover",
            "sidecar_addition",
            "successor_deployment_publication",
            "voluntary_credential_replacement",
            "parameter_set_retirement",
        ],
        ClaimStageErrorDomain::FailedCapability,
        ClaimStageFailedCapability::name,
        ClaimStageFailedCapability::try_from_name,
        ClaimStageFailedCapability::wire_code,
        ClaimStageFailedCapability::try_from_wire_code,
    );
    assert_closed_set_contract(
        &ClaimStageRecoveryAction::ALL,
        &[
            "fix_plan_or_receipt_form",
            "request_fresh_claim_voucher",
            "verify_claimant_anchor_and_parameter_set",
            "reverify_handover_proof_or_omit_handover",
            "complete_live_set_sidecar_coverage",
            "verify_replacement_or_zero_entitlement_retirement",
            "retry_after_resolving_dependency",
            "reconcile_in_flight_claim",
            "inspect_settled_outcome_and_replan",
            "use_existing_settled_output",
        ],
        ClaimStageErrorDomain::RecoveryAction,
        ClaimStageRecoveryAction::name,
        ClaimStageRecoveryAction::try_from_name,
        ClaimStageRecoveryAction::wire_code,
        ClaimStageRecoveryAction::try_from_wire_code,
    );
    assert_closed_set_contract(
        &ClaimStagePreEffectRecoveryAction::ALL,
        &[
            "fix_plan_or_receipt_form",
            "request_fresh_claim_voucher",
            "verify_claimant_anchor_and_parameter_set",
            "reverify_handover_proof_or_omit_handover",
            "complete_live_set_sidecar_coverage",
            "verify_replacement_or_zero_entitlement_retirement",
            "retry_after_resolving_dependency",
        ],
        ClaimStageErrorDomain::PreEffectRecoveryAction,
        ClaimStagePreEffectRecoveryAction::name,
        ClaimStagePreEffectRecoveryAction::try_from_name,
        ClaimStagePreEffectRecoveryAction::wire_code,
        ClaimStagePreEffectRecoveryAction::try_from_wire_code,
    );
    assert_closed_set_contract(
        &ClaimStageSettledRecoveryAction::ALL,
        &[
            "verify_claimant_anchor_and_parameter_set",
            "complete_live_set_sidecar_coverage",
            "verify_replacement_or_zero_entitlement_retirement",
            "inspect_settled_outcome_and_replan",
            "use_existing_settled_output",
        ],
        ClaimStageErrorDomain::SettledRecoveryAction,
        ClaimStageSettledRecoveryAction::name,
        ClaimStageSettledRecoveryAction::try_from_name,
        ClaimStageSettledRecoveryAction::wire_code,
        ClaimStageSettledRecoveryAction::try_from_wire_code,
    );
    assert_closed_set_contract(
        &ClaimStageRefusalDetailKind::ALL,
        &[
            "receipt_form_refusal",
            "unselected_identifier",
            "replayed_failure",
            "live_lease_conflict",
            "key_payload_mismatch",
            "already_claimed_single_use_output",
        ],
        ClaimStageErrorDomain::RefusalDetailKind,
        ClaimStageRefusalDetailKind::name,
        ClaimStageRefusalDetailKind::try_from_name,
        ClaimStageRefusalDetailKind::wire_code,
        ClaimStageRefusalDetailKind::try_from_wire_code,
    );

    // Assert
    assert_eq!(max_keys, 1_024_usize);
} // all_nine_closed_identifiers_satisfy_ordering_spelling_wire_code_and_admission

/// Covers: PC-03, PC-05, CD-06, XA-04, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-NAME-AND-WIRE-CODE
/// Contract: parameterized closed enums order deterministically by variant then field order, and ClaimStageSlot::name delegates to declared input and output slot spellings.
/// Arrange: ordered sequences of ClaimStageDispositionNarrowing, ClaimStageSlot, ClaimStagePreEffectRefusalDetail, ClaimStagePostEffectMemberOutcome, and ClaimStageUnconsumedInputForm.
/// Act: compare adjacent pairs, collect reversed sets into BTreeSet, and project ClaimStageSlot::name across all declared input and output slots.
/// Assert: every parameterized closed enum preserves declared variant/field order and every ClaimStageSlot::name matches its underlying slot spelling.
#[test]
fn parameterized_closed_enums_order_deterministically_and_slots_delegate_names() {
    // Arrange
    let narrowings = [
        ClaimStageDispositionNarrowing::BeforeCustody(ClaimStagePreEffectDisposition::ValueRefusal),
        ClaimStageDispositionNarrowing::BeforeCustody(
            ClaimStagePreEffectDisposition::PreEffectFailure,
        ),
        ClaimStageDispositionNarrowing::SettledOrInFlight(
            ClaimStagePostEffectDisposition::SettledPostEffect,
        ),
        ClaimStageDispositionNarrowing::SettledOrInFlight(
            ClaimStagePostEffectDisposition::AmbiguousInFlight,
        ),
    ];
    let pre_details = [
        ClaimStagePreEffectRefusalDetail::ReceiptFormRefusal {
            operation: ClaimStageOperation::ClaimEscrow,
            expected_slot: ClaimStageSlot::Input(ClaimStageInputSlot::Voucher),
        },
        ClaimStagePreEffectRefusalDetail::ReceiptFormRefusal {
            operation: ClaimStageOperation::ClaimEscrow,
            expected_slot: ClaimStageSlot::Output(ClaimStageOutputSlot::AuthorityReceipt),
        },
        ClaimStagePreEffectRefusalDetail::UnselectedIdentifier {
            identifier: ClaimStageIdentifier::EscrowClaim,
        },
        ClaimStagePreEffectRefusalDetail::KeyPayloadMismatch,
        ClaimStagePreEffectRefusalDetail::LiveLeaseConflictBeforeCustody,
    ];
    let post_outcomes = [
        ClaimStagePostEffectMemberOutcome::SettledPostEffect {
            recovery_action: ClaimStageSettledRecoveryAction::VerifyClaimantAnchorAndParameterSet,
        },
        ClaimStagePostEffectMemberOutcome::SettledPostEffect {
            recovery_action: ClaimStageSettledRecoveryAction::UseExistingSettledOutput,
        },
        ClaimStagePostEffectMemberOutcome::AmbiguousInFlight,
    ];
    let forms = [
        ClaimStageUnconsumedInputForm::None,
        ClaimStageUnconsumedInputForm::ClaimEscrow {
            voucher_form: ClaimVoucherFormDescriptor::BaseDualSigned,
            intent_form: SignedIntentFormDescriptor::EvmEip712,
            handover_secret_form: None,
        },
        ClaimStageUnconsumedInputForm::ClaimEscrow {
            voucher_form: ClaimVoucherFormDescriptor::BaseDualSigned,
            intent_form: SignedIntentFormDescriptor::EvmEip712,
            handover_secret_form: Some(IssuanceSecretFormDescriptor::C12MpCat5Asset),
        },
        ClaimStageUnconsumedInputForm::SignedIntentOnly {
            intent_form: SignedIntentFormDescriptor::EvmEip712,
        },
        ClaimStageUnconsumedInputForm::PublishSuccessor {
            intent_form: SignedIntentFormDescriptor::EvmEip712,
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            piece_group_key_forms: vec![PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour],
        },
        ClaimStageUnconsumedInputForm::ReplaceCredential {
            intent_form: SignedIntentFormDescriptor::EvmEip712,
            credential_form: CredentialProductFormDescriptor::C12MpCat5Asset,
            witness_form: ReissueWitnessFormDescriptor::C12MpCat5AssetMint,
            wrap_coins_form: WrapCoinsFormDescriptor::C12MpCat5AssetMlwe,
        },
    ];
    let mut slots = Vec::new();
    for input_slot in ClaimStageInputSlot::ALL {
        slots.push((ClaimStageSlot::Input(input_slot), input_slot.name()));
    }
    for output_slot in ClaimStageOutputSlot::ALL {
        slots.push((ClaimStageSlot::Output(output_slot), output_slot.name()));
    }

    // Act
    let sorted_narrowings: Vec<_> = narrowings
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let sorted_details: Vec<_> = pre_details
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let sorted_outcomes: Vec<_> = post_outcomes
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let sorted_forms: Vec<_> = forms
        .iter()
        .rev()
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let slot_only: Vec<ClaimStageSlot> = slots.iter().map(|(slot, _)| *slot).collect();

    // Assert
    assert_eq!(sorted_narrowings.as_slice(), &narrowings);
    assert_eq!(sorted_details.as_slice(), &pre_details);
    assert_eq!(sorted_outcomes.as_slice(), &post_outcomes);
    assert_eq!(sorted_forms.as_slice(), &forms);
    assert!(slot_only.windows(2).all(|pair| pair[0] < pair[1]));
    for (slot, expected_name) in &slots {
        assert_eq!(slot.name(), *expected_name);
    }
} // parameterized_closed_enums_order_deterministically_and_slots_delegate_names

/// Covers: PC-03, XA-04, X33, BRANCH-DISPOSITION-PRE-EFFECT-RECOVERABLE, BRANCH-DISPOSITION-SETTLED-OR-IN-FLIGHT
/// Contract: ClaimStageDisposition partitions pre-effect recovery eligibility from settled/in-flight dispositions via permits_unconsumed_input_recovery and into_narrowing, and narrowing/widening preserves parent Ord order losslessly.
/// Arrange: all ClaimStageDisposition, ClaimStagePreEffectDisposition, and ClaimStagePostEffectDisposition variants.
/// Act: evaluate permits_unconsumed_input_recovery, into_narrowing, and into_disposition across every variant.
/// Assert: ValueRefusal and PreEffectFailure return true and BeforeCustody(_), SettledPostEffectFailure and AmbiguousInFlightFailure return false and SettledOrInFlight(_), and widening preserves parent ordering.
#[test]
fn disposition_narrowing_and_widening_partition_recovery_eligibility_losslessly() {
    // Arrange
    let pre = ClaimStagePreEffectDisposition::ALL;
    let post = ClaimStagePostEffectDisposition::ALL;

    // Act
    let widened_pre = pre.map(ClaimStagePreEffectDisposition::into_disposition);
    let widened_post = post.map(ClaimStagePostEffectDisposition::into_disposition);
    let round_trip = ClaimStageDisposition::ALL.map(|disposition| {
        let narrowing = disposition.into_narrowing();
        (
            disposition.permits_unconsumed_input_recovery(),
            narrowing,
            narrowing.into_disposition(),
        )
    });

    // Assert
    assert_eq!(
        widened_pre,
        [
            ClaimStageDisposition::ValueRefusal,
            ClaimStageDisposition::PreEffectFailure,
        ]
    );
    assert_eq!(
        widened_post,
        [
            ClaimStageDisposition::SettledPostEffectFailure,
            ClaimStageDisposition::AmbiguousInFlightFailure,
        ]
    );
    assert!(widened_pre[0] < widened_pre[1]);
    assert!(widened_post[0] < widened_post[1]);
    assert_eq!(
        round_trip,
        [
            (
                true,
                ClaimStageDispositionNarrowing::BeforeCustody(
                    ClaimStagePreEffectDisposition::ValueRefusal,
                ),
                ClaimStageDisposition::ValueRefusal,
            ),
            (
                true,
                ClaimStageDispositionNarrowing::BeforeCustody(
                    ClaimStagePreEffectDisposition::PreEffectFailure,
                ),
                ClaimStageDisposition::PreEffectFailure,
            ),
            (
                false,
                ClaimStageDispositionNarrowing::SettledOrInFlight(
                    ClaimStagePostEffectDisposition::SettledPostEffect,
                ),
                ClaimStageDisposition::SettledPostEffectFailure,
            ),
            (
                false,
                ClaimStageDispositionNarrowing::SettledOrInFlight(
                    ClaimStagePostEffectDisposition::AmbiguousInFlight,
                ),
                ClaimStageDisposition::AmbiguousInFlightFailure,
            ),
        ]
    );
} // disposition_narrowing_and_widening_partition_recovery_eligibility_losslessly

/// Covers: PC-03, PC-04, PC-05, PC-06, PC-07, CD-06, XA-04, X33, BRANCH-FAILED-CAPABILITY-FROM-OPERATION, BRANCH-RECOVERY-ACTION-GUIDANCE-AND-WIDENING, BRANCH-REFUSAL-DETAIL-KIND
/// Contract: from_operation maps all five ClaimStageOperation variants, recovery-action guidance is distinct, non-empty, secret-free, and bypass-free with lossless Ord-preserving widening, and ClaimStageRefusalDetail::kind maps all six arms.
/// Arrange: all five operations, all recovery-action subsets, and all six ClaimStageRefusalDetail variants.
/// Act: evaluate from_operation, guidance, into_recovery_action, and ClaimStageRefusalDetail::kind.
/// Assert: mappings match the exact tables, guidance strings are distinct and free of bypasses or concrete package names, and narrowed recovery subsets preserve parent Ord order.
#[test]
fn capability_mapping_recovery_guidance_and_refusal_detail_kind_match_contract() {
    // Arrange
    let refusal_details = [
        ClaimStageRefusalDetail::ReceiptFormRefusal {
            operation: ClaimStageOperation::ClaimEscrow,
            expected_slot: ClaimStageSlot::Input(ClaimStageInputSlot::Voucher),
        },
        ClaimStageRefusalDetail::UnselectedIdentifier {
            identifier: ClaimStageIdentifier::EscrowClaim,
        },
        ClaimStageRefusalDetail::ReplayedFailure {
            outcome: build_observed_settlement_outcome(Default::default()),
        },
        ClaimStageRefusalDetail::LiveLeaseConflict,
        ClaimStageRefusalDetail::KeyPayloadMismatch,
        ClaimStageRefusalDetail::AlreadyClaimedSingleUseOutput,
    ];
    let forbidden_phrases = [
        "bypass",
        "skip verification",
        "skip revocation",
        "skip sidecar",
        "first-finder fallback",
        "fallback to first-finder",
        "concrete-",
        "adapter-",
    ];

    // Act
    let op_capabilities = ClaimStageOperation::ALL.map(ClaimStageFailedCapability::from_operation);
    let guidances: Vec<&'static str> = ClaimStageRecoveryAction::ALL
        .iter()
        .map(|action| action.guidance())
        .collect();
    let unique_guidances: BTreeSet<&'static str> = guidances.iter().copied().collect();
    let widened_pre = ClaimStagePreEffectRecoveryAction::ALL
        .map(ClaimStagePreEffectRecoveryAction::into_recovery_action);
    let widened_settled = ClaimStageSettledRecoveryAction::ALL
        .map(ClaimStageSettledRecoveryAction::into_recovery_action);
    let detail_kinds: Vec<ClaimStageRefusalDetailKind> = refusal_details
        .iter()
        .map(ClaimStageRefusalDetail::kind)
        .collect();

    // Assert
    assert_eq!(
        op_capabilities,
        [
            ClaimStageFailedCapability::EscrowClaimSettlement,
            ClaimStageFailedCapability::SidecarAddition,
            ClaimStageFailedCapability::SuccessorDeploymentPublication,
            ClaimStageFailedCapability::VoluntaryCredentialReplacement,
            ClaimStageFailedCapability::ParameterSetRetirement,
        ]
    );
    assert_eq!(unique_guidances.len(), ClaimStageRecoveryAction::ALL.len());
    for guidance in &guidances {
        assert!(!guidance.trim().is_empty());
        let lower = guidance.to_ascii_lowercase();
        for forbidden in forbidden_phrases {
            assert!(
                !lower.contains(forbidden),
                "guidance must not contain forbidden phrase {forbidden}: {guidance}"
            );
        }
    }
    assert_eq!(
        widened_pre,
        [
            ClaimStageRecoveryAction::FixPlanOrReceiptForm,
            ClaimStageRecoveryAction::RequestFreshClaimVoucher,
            ClaimStageRecoveryAction::VerifyClaimantAnchorAndParameterSet,
            ClaimStageRecoveryAction::ReverifyHandoverProofOrOmitHandover,
            ClaimStageRecoveryAction::CompleteLiveSetSidecarCoverage,
            ClaimStageRecoveryAction::VerifyReplacementOrZeroEntitlementRetirement,
            ClaimStageRecoveryAction::RetryAfterResolvingDependency,
        ]
    );
    assert!(widened_pre.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(
        widened_settled,
        [
            ClaimStageRecoveryAction::VerifyClaimantAnchorAndParameterSet,
            ClaimStageRecoveryAction::CompleteLiveSetSidecarCoverage,
            ClaimStageRecoveryAction::VerifyReplacementOrZeroEntitlementRetirement,
            ClaimStageRecoveryAction::InspectSettledOutcomeAndReplan,
            ClaimStageRecoveryAction::UseExistingSettledOutput,
        ]
    );
    assert!(widened_settled.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(detail_kinds.as_slice(), &ClaimStageRefusalDetailKind::ALL);
} // capability_mapping_recovery_guidance_and_refusal_detail_kind_match_contract

/// Covers: XA-04, BRANCH-IDENTIFIER-ERROR-DISPLAY-AND-SOURCE
/// Contract: ClaimStageErrorIdentifierError formats domain.name() with unrecognized_name or wire_code without secret bytes and returns None from Error::source.
/// Arrange: UnrecognizedName and InvalidWireCode variants of ClaimStageErrorIdentifierError.
/// Act: format both via Display and call Error::source on both.
/// Assert: rendered messages contain domain spellings and offending values, and Error::source returns None on both variants.
#[test]
fn identifier_error_display_and_source_render_domain_metadata_without_source() {
    // Arrange
    let unrecognized = ClaimStageErrorIdentifierError::UnrecognizedName {
        domain: ClaimStageErrorDomain::FailedCapability,
        unrecognized_name: "bogus_capability".to_owned(),
    };
    let invalid_code = ClaimStageErrorIdentifierError::InvalidWireCode {
        domain: ClaimStageErrorDomain::RecoveryAction,
        wire_code: 0_u8,
    };

    // Act
    let unrecognized_text = unrecognized.to_string();
    let invalid_code_text = invalid_code.to_string();

    // Assert
    assert!(unrecognized_text.contains("failed_capability"));
    assert!(unrecognized_text.contains("bogus_capability"));
    assert!(unrecognized.source().is_none());
    assert!(invalid_code_text.contains("recovery_action"));
    assert!(invalid_code_text.contains('0'));
    assert!(invalid_code.source().is_none());
} // identifier_error_display_and_source_render_domain_metadata_without_source
