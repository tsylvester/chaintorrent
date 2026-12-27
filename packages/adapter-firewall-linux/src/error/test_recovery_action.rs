//! Unit tests for [`LinuxFirewallError::recovery_action`] and [`LinuxFirewallError::instrumentation_summary`] in [`super`].

use boundary_wrappers::idempotency_primitives::ObservedSettlementFactKind;
use firewall_port::declaration::FirewallActivePresenceForm;
use firewall_port::error::{
    FirewallDisposition, FirewallPostCustodyDisposition, FirewallPreEffectDisposition,
    FirewallRecoveryAction,
};
use idempotency_store_port::declaration::{
    IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
    build_observed_settlement_outcome_record,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePostCustodyDisposition,
    IdempotencyStorePreCustodyDisposition, IdempotencyStorePreCustodyRefusal,
    IdempotencyStoreRefusalKind, PostCustodyMemberErrorParams, PreCustodyMemberErrorParams,
    PreCustodyReceiptRefusalErrorParams, PreCustodyRefusalErrorParams, ReplayedFailureErrorParams,
    build_already_claimed_output_context, build_key_payload_mismatch_context,
    build_lease_lapsed_context, build_live_lease_conflict_context,
    build_receipt_form_refusal_context, build_record_already_settled_context,
    build_record_not_found_context, build_record_not_settled_context,
    build_sample_idempotency_member_error, build_superseded_fencing_token_context,
};

use crate::declaration::LINUX_FIREWALL_IDENTIFIER;

use super::{
    LinuxFirewallError, LinuxFirewallErrorSummaryOverrides, LinuxFirewallFailureKind,
    LinuxFirewallOsDetailOverrides, LinuxFirewallPostCustodyOsFailureKind,
    LinuxFirewallPostCustodyOsFailureParamsOverrides, LinuxFirewallPreEffectOsFailureKind,
    LinuxFirewallPreEffectOsFailureParamsOverrides,
    build_linux_firewall_declaration_refusal_params, build_linux_firewall_error_summary,
    build_linux_firewall_os_detail, build_linux_firewall_port_declaration_refusal_params,
    build_linux_firewall_post_custody_os_failure_params,
    build_linux_firewall_pre_effect_os_failure_params,
};

/// Covers: SI-19, XA-04@v2, BRANCH-ERROR-RECOVERY-ACTION-CLASSIFICATION
/// Contract: recovery_action classifies every LinuxFirewallError arm, every IdempotencyStoreRefusalKind variant, and every member-source IdempotencyStoreDisposition into the exact consent-preserving FirewallRecoveryAction.
/// Arrange: DeclarationRefusal, FirewallDeclarationRefusal, both PreEffectOsFailure dispositions, both PostCustodyOsFailure dispositions, all 11 IdempotencyStoreRefusalKind store errors, and all 4 MemberSource IdempotencyStoreDisposition store errors.
/// Act: evaluate recovery_action() on every constructed LinuxFirewallError.
/// Assert: every single case maps to its exact specification-mandated FirewallRecoveryAction.
#[test]
fn recovery_action_classifies_all_arms_refusal_kinds_and_store_dispositions() {
    // Arrange
    let os_detail = build_linux_firewall_os_detail(LinuxFirewallOsDetailOverrides::default());
    let mut cases: Vec<(LinuxFirewallError, FirewallRecoveryAction)> = vec![
        (
            LinuxFirewallError::from_declaration_refusal(
                build_linux_firewall_declaration_refusal_params(Default::default()),
            ),
            FirewallRecoveryAction::ReverifyConsentedRuleInput,
        ),
        (
            LinuxFirewallError::from_firewall_declaration_refusal(
                build_linux_firewall_port_declaration_refusal_params(Default::default()),
            ),
            FirewallRecoveryAction::ReverifyConsentedRuleInput,
        ),
        (
            LinuxFirewallError::from_pre_effect_os_failure(
                build_linux_firewall_pre_effect_os_failure_params(
                    LinuxFirewallPreEffectOsFailureParamsOverrides {
                        disposition: Some(FirewallPreEffectDisposition::ValueRefusal),
                        failure_kind: Some(
                            LinuxFirewallPreEffectOsFailureKind::BackendCommandRejected,
                        ),
                        detail: Some(os_detail),
                        unconsumed_presence_nonce: Some(None),
                    },
                ),
            ),
            FirewallRecoveryAction::ReverifyConsentedRuleInput,
        ),
        (
            LinuxFirewallError::from_pre_effect_os_failure(
                build_linux_firewall_pre_effect_os_failure_params(
                    LinuxFirewallPreEffectOsFailureParamsOverrides {
                        disposition: Some(FirewallPreEffectDisposition::PreEffectFailure),
                        failure_kind: Some(LinuxFirewallPreEffectOsFailureKind::BackendUnavailable),
                        detail: Some(os_detail),
                        unconsumed_presence_nonce: Some(None),
                    },
                ),
            ),
            FirewallRecoveryAction::RetryPreEffectWithRecoveredInputs,
        ),
        (
            LinuxFirewallError::from_post_custody_os_failure(
                build_linux_firewall_post_custody_os_failure_params(
                    LinuxFirewallPostCustodyOsFailureParamsOverrides {
                        disposition: Some(FirewallPostCustodyDisposition::AmbiguousInFlightFailure),
                        failure_kind: Some(
                            LinuxFirewallPostCustodyOsFailureKind::RuleStateAmbiguous,
                        ),
                        detail: Some(os_detail),
                    },
                ),
            ),
            FirewallRecoveryAction::AwaitActiveLeaseOrReconcile,
        ),
        (
            LinuxFirewallError::from_post_custody_os_failure(
                build_linux_firewall_post_custody_os_failure_params(
                    LinuxFirewallPostCustodyOsFailureParamsOverrides {
                        disposition: Some(FirewallPostCustodyDisposition::SettledPostEffectFailure),
                        failure_kind: Some(
                            LinuxFirewallPostCustodyOsFailureKind::BackendCommandRejected,
                        ),
                        detail: Some(os_detail),
                    },
                ),
            ),
            FirewallRecoveryAction::InspectSettledOutcomeOrCompensate,
        ),
    ];

    let store_refusal_cases = [
        (
            IdempotencyStoreError::from_pre_custody_receipt_refusal(
                PreCustodyReceiptRefusalErrorParams {
                    disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
                    member_identifier: None,
                    receipt_refusal: build_receipt_form_refusal_context(Default::default()),
                    unconsumed_single_use_slots: Vec::new(),
                },
            ),
            FirewallRecoveryAction::ReverifyConsentedRuleInput,
        ),
        (
            IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
                disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
                operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
                member_identifier: None,
                refusal: IdempotencyStorePreCustodyRefusal::KeyPayloadMismatch(Box::new(
                    build_key_payload_mismatch_context(Default::default()),
                )),
                unconsumed_single_use_slots: Vec::new(),
            }),
            FirewallRecoveryAction::ReverifyConsentedRuleInput,
        ),
        (
            IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
                disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
                operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
                member_identifier: None,
                refusal: IdempotencyStorePreCustodyRefusal::UnselectedIdentifier {
                    identifier: IdempotencyStoreIdentifier::Redb,
                },
                unconsumed_single_use_slots: Vec::new(),
            }),
            FirewallRecoveryAction::CheckConfiguredAdapterSelection,
        ),
        (
            IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
                disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
                operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
                member_identifier: None,
                refusal: IdempotencyStorePreCustodyRefusal::LiveLeaseConflict(Box::new(
                    build_live_lease_conflict_context(Default::default()),
                )),
                unconsumed_single_use_slots: Vec::new(),
            }),
            FirewallRecoveryAction::AwaitActiveLeaseOrReconcile,
        ),
        (
            IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
                disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
                operation_kind: IdempotencyStoreOperationKind::RenewStageLease,
                member_identifier: None,
                refusal: IdempotencyStorePreCustodyRefusal::SupersededFencingToken(Box::new(
                    build_superseded_fencing_token_context(Default::default()),
                )),
                unconsumed_single_use_slots: Vec::new(),
            }),
            FirewallRecoveryAction::AwaitActiveLeaseOrReconcile,
        ),
        (
            IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
                disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
                operation_kind: IdempotencyStoreOperationKind::RenewStageLease,
                member_identifier: None,
                refusal: IdempotencyStorePreCustodyRefusal::LeaseLapsed(Box::new(
                    build_lease_lapsed_context(Default::default()),
                )),
                unconsumed_single_use_slots: Vec::new(),
            }),
            FirewallRecoveryAction::AwaitActiveLeaseOrReconcile,
        ),
        (
            IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
                disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
                operation_kind: IdempotencyStoreOperationKind::ClaimSingleUseOutputs,
                member_identifier: None,
                refusal: IdempotencyStorePreCustodyRefusal::RecordNotSettled(Box::new(
                    build_record_not_settled_context(Default::default()),
                )),
                unconsumed_single_use_slots: Vec::new(),
            }),
            FirewallRecoveryAction::AwaitActiveLeaseOrReconcile,
        ),
        (
            IdempotencyStoreError::from_replayed_failure(ReplayedFailureErrorParams {
                disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
                operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
                member_identifier: None,
                observed_outcome: build_observed_settlement_outcome_record(Default::default()),
            }),
            FirewallRecoveryAction::InspectSettledOutcomeOrCompensate,
        ),
        (
            IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
                disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
                operation_kind: IdempotencyStoreOperationKind::SettleStageOutcome,
                member_identifier: None,
                refusal: IdempotencyStorePreCustodyRefusal::RecordAlreadySettled(Box::new(
                    build_record_already_settled_context(Default::default()),
                )),
                unconsumed_single_use_slots: Vec::new(),
            }),
            FirewallRecoveryAction::InspectSettledOutcomeOrCompensate,
        ),
        (
            IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
                disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
                operation_kind: IdempotencyStoreOperationKind::ClaimSingleUseOutputs,
                member_identifier: None,
                refusal: IdempotencyStorePreCustodyRefusal::AlreadyClaimedSingleUseOutput(
                    Box::new(build_already_claimed_output_context(Default::default())),
                ),
                unconsumed_single_use_slots: Vec::new(),
            }),
            FirewallRecoveryAction::InspectSettledOutcomeOrCompensate,
        ),
        (
            IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
                disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
                operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
                member_identifier: None,
                refusal: IdempotencyStorePreCustodyRefusal::RecordNotFound(Box::new(
                    build_record_not_found_context(Default::default()),
                )),
                unconsumed_single_use_slots: Vec::new(),
            }),
            FirewallRecoveryAction::RetryPreEffectWithRecoveredInputs,
        ),
    ];
    for (store_err, expected_action) in store_refusal_cases {
        cases.push((
            LinuxFirewallError::from_idempotency_store_without_nonce(store_err),
            expected_action,
        ));
    }

    let member_store_cases = [
        (
            IdempotencyStoreError::from_pre_custody_member(PreCustodyMemberErrorParams {
                disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
                operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
                member_identifier: None,
                source: Box::new(build_sample_idempotency_member_error(Default::default())),
                unconsumed_single_use_slots: Vec::new(),
            }),
            FirewallRecoveryAction::ReverifyConsentedRuleInput,
        ),
        (
            IdempotencyStoreError::from_pre_custody_member(PreCustodyMemberErrorParams {
                disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
                operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
                member_identifier: None,
                source: Box::new(build_sample_idempotency_member_error(Default::default())),
                unconsumed_single_use_slots: Vec::new(),
            }),
            FirewallRecoveryAction::RetryPreEffectWithRecoveredInputs,
        ),
        (
            IdempotencyStoreError::from_post_custody_member(PostCustodyMemberErrorParams {
                disposition: IdempotencyStorePostCustodyDisposition::AmbiguousInFlight,
                operation_kind: IdempotencyStoreOperationKind::SettleStageOutcome,
                member_identifier: None,
                source: Box::new(build_sample_idempotency_member_error(Default::default())),
            }),
            FirewallRecoveryAction::AwaitActiveLeaseOrReconcile,
        ),
        (
            IdempotencyStoreError::from_post_custody_member(PostCustodyMemberErrorParams {
                disposition: IdempotencyStorePostCustodyDisposition::SettledPostEffect,
                operation_kind: IdempotencyStoreOperationKind::SettleStageOutcome,
                member_identifier: None,
                source: Box::new(build_sample_idempotency_member_error(Default::default())),
            }),
            FirewallRecoveryAction::InspectSettledOutcomeOrCompensate,
        ),
    ];
    for (store_err, expected_action) in member_store_cases {
        cases.push((
            LinuxFirewallError::from_idempotency_store_without_nonce(store_err),
            expected_action,
        ));
    }

    // Act
    let results: Vec<(FirewallRecoveryAction, FirewallRecoveryAction)> = cases
        .into_iter()
        .map(|(err, expected)| (err.recovery_action(), expected))
        .collect();

    // Assert
    for (actual, expected) in results {
        assert_eq!(actual, expected);
    }
}

/// Covers: XA-04@v2, BRANCH-ERROR-INSTRUMENTATION-SUMMARY
/// Contract: instrumentation_summary projects closed identifiers, OS detail, store metadata, and active presence form descriptor without reading raw secret or nonce bytes.
/// Arrange: one pre-effect OS failure carrying a 32-byte presence nonce and one replayed idempotency store failure carrying an observed settlement fact.
/// Act: invoke instrumentation_summary() on both errors and compare against expected LinuxFirewallErrorSummary values built via test-support builders.
/// Assert: both summaries match exact expected closed-identifier fields.
#[test]
fn instrumentation_summary_projects_closed_identifiers_for_os_and_store_errors() {
    // Arrange
    let os_err = LinuxFirewallError::from_pre_effect_os_failure(
        build_linux_firewall_pre_effect_os_failure_params(Default::default()),
    );
    let expected_os_summary =
        build_linux_firewall_error_summary(LinuxFirewallErrorSummaryOverrides::default());

    let observed_record = build_observed_settlement_outcome_record(Default::default());
    let expected_fact: ObservedSettlementFactKind =
        observed_record.observed_settlement().fact_kind();
    let store_err = LinuxFirewallError::from_idempotency_store_without_nonce(
        IdempotencyStoreError::from_replayed_failure(ReplayedFailureErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
            operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            observed_outcome: observed_record,
        }),
    );
    let expected_store_summary =
        build_linux_firewall_error_summary(LinuxFirewallErrorSummaryOverrides {
            member_identifier: Some(LINUX_FIREWALL_IDENTIFIER),
            disposition: Some(FirewallDisposition::ValueRefusal),
            failure_kind: Some(LinuxFirewallFailureKind::IdempotencyStoreFailure),
            recovery_action: Some(FirewallRecoveryAction::InspectSettledOutcomeOrCompensate),
            os_detail: Some(None),
            store_operation_kind: Some(Some(IdempotencyStoreOperationKind::AcquireStageLease)),
            store_refusal_kind: Some(Some(IdempotencyStoreRefusalKind::ReplayedFailure)),
            store_observed_fact_kind: Some(Some(expected_fact)),
            unconsumed_presence_form: Some(None),
        });

    // Act
    let os_summary = os_err.instrumentation_summary();
    let store_summary = store_err.instrumentation_summary();

    // Assert
    assert_eq!(os_summary, expected_os_summary);
    assert_eq!(
        os_summary.unconsumed_presence_form,
        Some(FirewallActivePresenceForm::SingleUsePresenceNonce32)
    );
    assert_eq!(store_summary, expected_store_summary);
}
