//! Unit tests for provisional-hook and read-only `QueryReceipt` admission branches and [`super::SubmissionCompositionRefusal`] `Display`/`Error` semantics.

use std::error::Error;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::deployment_identity::{
    PaymentAssetIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, IntentActionKind, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::{
    ReplayKeyingModeIdentifier, TlsProfileDescriptorFormDescriptor,
};

use crate::declaration::{
    QuotaAllowanceFormDescriptor, SponsorshipEnvelopeFormDescriptor,
    SubmissionCrashRepetitionPolicy, SubmissionFinalityMode, SubmissionFundingMode,
    SubmissionIdentifier, SubmissionMemberDeclaration,
    SubmissionMemberDeclarationConstructorParamsOverrides, SubmissionOperationKind,
    SubmissionPaymentClassForm, SubmissionPlanParameters,
    SubmissionPlanParametersConstructorParamsOverrides, SubmissionReceiptFormDescriptor,
    SubmissionSlotIdentifier, build_submission_member_declaration,
    build_submission_plan_parameters,
};

use super::{
    SubmissionAcceptanceReturn, SubmissionAcceptedOutputForms,
    SubmissionAcceptedOutputFormsOverrides, SubmissionCompositionRefusal,
    SubmissionInputFormDescriptors, SubmissionInputFormDescriptorsOverrides,
    admit_submission_composition, build_submission_accepted_output_forms,
    build_submission_input_form_descriptors,
};

struct OperationAdmissionCase {
    name: &'static str,
    branch: &'static str,
    declaration: SubmissionMemberDeclaration,
    plan_params: SubmissionPlanParameters,
    input_forms: SubmissionInputFormDescriptors,
    expected: SubmissionAcceptedOutputForms,
}

fn run_operation_cases(cases: &[OperationAdmissionCase]) -> Vec<SubmissionAcceptanceReturn> {
    cases
        .iter()
        .map(|case| {
            admit_submission_composition(&case.declaration, &case.plan_params, case.input_forms)
        })
        .collect()
}

fn assert_operation_results(
    cases: Vec<OperationAdmissionCase>,
    results: Vec<SubmissionAcceptanceReturn>,
) {
    for (case, actual) in cases.into_iter().zip(results) {
        assert_eq!(
            actual,
            Ok(case.expected),
            "operation admission case '{}' ({}) must match expected output forms",
            case.name,
            case.branch
        );
    }
}

/// Covers: IC-05, LC-13@v2, LC07, RO-01, XA-11, X33, BRANCH-ACCEPT-PROVISIONAL-HOOK
/// Contract: CompensateProvisional and FinalizeProvisional on Compensable members with None single-use, sponsorship, and quota slots return ProvisionalReservation output forms with None consumed/sponsorship/quota slots.
/// Arrange: CompensateProvisional on a Sponsored Compensable member (refusal_can_follow_own_effect true) and FinalizeProvisional on a SelfFunded Compensable member (refusal_can_follow_own_effect false).
/// Act: invoke admit_submission_composition on each case.
/// Assert: both return Ok(SubmissionAcceptedOutputForms) with ProvisionalReservation, performs_irreversible_effect true, requires_compensation_and_finalizer true, None single-use/sponsorship/quota slots, and declaration refusal_can_follow_own_effect.
#[test]
fn provisional_hooks_admit_compensate_and_finalize_without_single_use_or_sponsorship_slots() {
    // Arrange
    let cases = vec![
        OperationAdmissionCase {
            name: "compensate_provisional_sponsored",
            branch: "BRANCH-ACCEPT-PROVISIONAL-HOOK",
            declaration: build_submission_member_declaration(
                SubmissionMemberDeclarationConstructorParamsOverrides {
                    funding_mode: Some(SubmissionFundingMode::Sponsored),
                    finality_mode: Some(SubmissionFinalityMode::Compensable),
                    ..Default::default()
                },
            ),
            plan_params: build_submission_plan_parameters(
                SubmissionPlanParametersConstructorParamsOverrides {
                    funding_mode: Some(SubmissionFundingMode::Sponsored),
                    operation_kind: Some(SubmissionOperationKind::CompensateProvisional),
                    finality_mode: Some(SubmissionFinalityMode::Compensable),
                    ..Default::default()
                },
            ),
            input_forms: build_submission_input_form_descriptors(
                SubmissionInputFormDescriptorsOverrides {
                    signed_intent_single_use_form: Some(None),
                    ..Default::default()
                },
            ),
            expected: build_submission_accepted_output_forms(
                SubmissionAcceptedOutputFormsOverrides {
                    identifier: Some(SubmissionIdentifier::Paymaster),
                    funding_mode: Some(SubmissionFundingMode::Sponsored),
                    operation_kind: Some(SubmissionOperationKind::CompensateProvisional),
                    payment_class: Some(SubmissionPaymentClassForm::ZeroPricedFreePath),
                    payment_asset_form: Some(None),
                    sponsorship_envelope_form: Some(None),
                    quota_allowance_form: Some(None),
                    consumed_single_use_signed_intent_form: Some(None),
                    effective_finality_mode: Some(SubmissionFinalityMode::Compensable),
                    receipt_form: Some(SubmissionReceiptFormDescriptor::ProvisionalReservation),
                    performs_irreversible_effect: Some(true),
                    requires_compensation_and_finalizer: Some(true),
                    crash_repetition_policy: Some(
                        SubmissionCrashRepetitionPolicy::KeyedLeaseReconciliation,
                    ),
                    refusal_can_follow_own_effect: Some(true),
                    effective_max_sponsor_units: Some(10_000),
                    ..Default::default()
                },
            ),
        },
        OperationAdmissionCase {
            name: "finalize_provisional_self_funded",
            branch: "BRANCH-ACCEPT-PROVISIONAL-HOOK",
            declaration: build_submission_member_declaration(
                SubmissionMemberDeclarationConstructorParamsOverrides {
                    finality_mode: Some(SubmissionFinalityMode::Compensable),
                    refusal_can_follow_own_effect: Some(false),
                    ..Default::default()
                },
            ),
            plan_params: build_submission_plan_parameters(
                SubmissionPlanParametersConstructorParamsOverrides {
                    operation_kind: Some(SubmissionOperationKind::FinalizeProvisional),
                    finality_mode: Some(SubmissionFinalityMode::Compensable),
                    payment_class: Some(SubmissionPaymentClassForm::NonzeroPaidContractAsset),
                    ..Default::default()
                },
            ),
            input_forms: build_submission_input_form_descriptors(
                SubmissionInputFormDescriptorsOverrides {
                    signed_intent_single_use_form: Some(None),
                    ..Default::default()
                },
            ),
            expected: build_submission_accepted_output_forms(
                SubmissionAcceptedOutputFormsOverrides {
                    operation_kind: Some(SubmissionOperationKind::FinalizeProvisional),
                    payment_class: Some(SubmissionPaymentClassForm::NonzeroPaidContractAsset),
                    payment_asset_form: Some(Some(
                        PaymentAssetIdFormDescriptor::Caip19ContractAsset,
                    )),
                    consumed_single_use_signed_intent_form: Some(None),
                    effective_finality_mode: Some(SubmissionFinalityMode::Compensable),
                    receipt_form: Some(SubmissionReceiptFormDescriptor::ProvisionalReservation),
                    performs_irreversible_effect: Some(true),
                    requires_compensation_and_finalizer: Some(true),
                    refusal_can_follow_own_effect: Some(false),
                    ..Default::default()
                },
            ),
        },
    ];

    // Act
    let results = run_operation_cases(&cases);

    // Assert
    assert_operation_results(cases, results);
} // provisional_hooks_admit_compensate_and_finalize_without_single_use_or_sponsorship_slots

/// Covers: IC-05, LC-13@v2, RO-01, RO-02, XA-11, X33, BRANCH-ACCEPT-QUERY-RECEIPT
/// Contract: read-only Resumable QueryReceipt with None single-use, sponsorship, and quota slots is admitted on Compensable, Terminal, and Resumable members declaring QueryReceipt with ConfirmedSettlement, DirectIdempotentRetry, performs_irreversible_effect false, and refusal_can_follow_own_effect false.
/// Arrange: QueryReceipt plans targeting Compensable (with refusal_can_follow_own_effect true), Terminal, and Resumable member declarations.
/// Act: invoke admit_submission_composition on each case.
/// Assert: all three return Ok(SubmissionAcceptedOutputForms) with ConfirmedSettlement, Resumable, DirectIdempotentRetry, performs_irreversible_effect false, requires_compensation_and_finalizer false, refusal_can_follow_own_effect false, and None single-use/sponsorship/quota slots.
#[test]
fn query_receipt_admits_resumable_read_only_across_compensable_terminal_and_resumable_members() {
    // Arrange
    let cases = vec![
        OperationAdmissionCase {
            name: "query_receipt_on_compensable_member",
            branch: "BRANCH-ACCEPT-QUERY-RECEIPT",
            declaration: build_submission_member_declaration(
                SubmissionMemberDeclarationConstructorParamsOverrides {
                    funding_mode: Some(SubmissionFundingMode::Sponsored),
                    finality_mode: Some(SubmissionFinalityMode::Compensable),
                    ..Default::default()
                },
            ),
            plan_params: build_submission_plan_parameters(
                SubmissionPlanParametersConstructorParamsOverrides {
                    funding_mode: Some(SubmissionFundingMode::Sponsored),
                    operation_kind: Some(SubmissionOperationKind::QueryReceipt),
                    finality_mode: Some(SubmissionFinalityMode::Resumable),
                    ..Default::default()
                },
            ),
            input_forms: build_submission_input_form_descriptors(
                SubmissionInputFormDescriptorsOverrides {
                    signed_intent_single_use_form: Some(None),
                    ..Default::default()
                },
            ),
            expected: build_submission_accepted_output_forms(
                SubmissionAcceptedOutputFormsOverrides {
                    identifier: Some(SubmissionIdentifier::Paymaster),
                    funding_mode: Some(SubmissionFundingMode::Sponsored),
                    operation_kind: Some(SubmissionOperationKind::QueryReceipt),
                    payment_class: Some(SubmissionPaymentClassForm::ZeroPricedFreePath),
                    payment_asset_form: Some(None),
                    consumed_single_use_signed_intent_form: Some(None),
                    effective_finality_mode: Some(SubmissionFinalityMode::Resumable),
                    receipt_form: Some(SubmissionReceiptFormDescriptor::ConfirmedSettlement),
                    performs_irreversible_effect: Some(false),
                    requires_compensation_and_finalizer: Some(false),
                    crash_repetition_policy: Some(
                        SubmissionCrashRepetitionPolicy::DirectIdempotentRetry,
                    ),
                    refusal_can_follow_own_effect: Some(false),
                    effective_max_sponsor_units: Some(10_000),
                    ..Default::default()
                },
            ),
        },
        OperationAdmissionCase {
            name: "query_receipt_on_terminal_member",
            branch: "BRANCH-ACCEPT-QUERY-RECEIPT",
            declaration: build_submission_member_declaration(Default::default()),
            plan_params: build_submission_plan_parameters(
                SubmissionPlanParametersConstructorParamsOverrides {
                    operation_kind: Some(SubmissionOperationKind::QueryReceipt),
                    finality_mode: Some(SubmissionFinalityMode::Resumable),
                    ..Default::default()
                },
            ),
            input_forms: build_submission_input_form_descriptors(
                SubmissionInputFormDescriptorsOverrides {
                    signed_intent_single_use_form: Some(None),
                    ..Default::default()
                },
            ),
            expected: build_submission_accepted_output_forms(
                SubmissionAcceptedOutputFormsOverrides {
                    operation_kind: Some(SubmissionOperationKind::QueryReceipt),
                    consumed_single_use_signed_intent_form: Some(None),
                    effective_finality_mode: Some(SubmissionFinalityMode::Resumable),
                    receipt_form: Some(SubmissionReceiptFormDescriptor::ConfirmedSettlement),
                    performs_irreversible_effect: Some(false),
                    requires_compensation_and_finalizer: Some(false),
                    crash_repetition_policy: Some(
                        SubmissionCrashRepetitionPolicy::DirectIdempotentRetry,
                    ),
                    refusal_can_follow_own_effect: Some(false),
                    ..Default::default()
                },
            ),
        },
        OperationAdmissionCase {
            name: "query_receipt_on_resumable_member",
            branch: "BRANCH-ACCEPT-QUERY-RECEIPT",
            declaration: build_submission_member_declaration(
                SubmissionMemberDeclarationConstructorParamsOverrides {
                    finality_mode: Some(SubmissionFinalityMode::Resumable),
                    ..Default::default()
                },
            ),
            plan_params: build_submission_plan_parameters(
                SubmissionPlanParametersConstructorParamsOverrides {
                    operation_kind: Some(SubmissionOperationKind::QueryReceipt),
                    finality_mode: Some(SubmissionFinalityMode::Resumable),
                    ..Default::default()
                },
            ),
            input_forms: build_submission_input_form_descriptors(
                SubmissionInputFormDescriptorsOverrides {
                    signed_intent_single_use_form: Some(None),
                    ..Default::default()
                },
            ),
            expected: build_submission_accepted_output_forms(
                SubmissionAcceptedOutputFormsOverrides {
                    operation_kind: Some(SubmissionOperationKind::QueryReceipt),
                    consumed_single_use_signed_intent_form: Some(None),
                    effective_finality_mode: Some(SubmissionFinalityMode::Resumable),
                    receipt_form: Some(SubmissionReceiptFormDescriptor::ConfirmedSettlement),
                    performs_irreversible_effect: Some(false),
                    requires_compensation_and_finalizer: Some(false),
                    crash_repetition_policy: Some(
                        SubmissionCrashRepetitionPolicy::DirectIdempotentRetry,
                    ),
                    refusal_can_follow_own_effect: Some(false),
                    ..Default::default()
                },
            ),
        },
    ];

    // Act
    let results = run_operation_cases(&cases);

    // Assert
    assert_operation_results(cases, results);
} // query_receipt_admits_resumable_read_only_across_compensable_terminal_and_resumable_members

fn assert_send_sync_static<T: Error + Send + Sync + 'static>() {}

struct RefusalDisplayCase {
    name: &'static str,
    branch: &'static str,
    refusal: SubmissionCompositionRefusal,
    required_substrings: &'static [&'static str],
}

/// Covers: IC-05, LC-13@v2, LC07, RO-01, RO-02, XA-11, X33, BRANCH-REFUSAL-DISPLAY-AND-SOURCE
/// Contract: every SubmissionCompositionRefusal variant formats secret-free diagnostic text from canonical names, form descriptors, and numeric bounds without Debug syntax, returns None from Error::source, and satisfies Send + Sync + 'static.
/// Arrange: table covering all 26 SubmissionCompositionRefusal variants with expected canonical substrings.
/// Act: format each variant via Display and query std::error::Error::source.
/// Assert: SubmissionCompositionRefusal satisfies Error + Send + Sync + 'static, and every variant renders non-empty Display text containing its expected canonical substrings, no '{' or '::' Debug syntax, and None from source().
#[test]
fn composition_refusal_display_is_secret_free_and_source_is_none_for_every_variant() {
    // Arrange
    let expected_single_use = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: 1_578_081,
    };
    let secret_single_use = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::IdentitySigningKey {
            declared_byte_length: 32,
        },
    };
    let cases = vec![
        RefusalDisplayCase {
            name: "invalid_replay_keying_mode",
            branch: "BRANCH-REFUSAL-DISPLAY-AND-SOURCE",
            refusal: SubmissionCompositionRefusal::InvalidReplayKeyingMode {
                actual_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
            },
            required_substrings: &["voucher_identifier", "intent_counter"],
        },
        RefusalDisplayCase {
            name: "tls_zero_rtt_must_be_disabled",
            branch: "BRANCH-REFUSAL-DISPLAY-AND-SOURCE",
            refusal: SubmissionCompositionRefusal::TlsZeroRttMustBeDisabled,
            required_substrings: &["0-RTT"],
        },
        RefusalDisplayCase {
            name: "tls_profile_form_plan_mismatch",
            branch: "BRANCH-REFUSAL-DISPLAY-AND-SOURCE",
            refusal: SubmissionCompositionRefusal::TlsProfileFormPlanMismatch {
                plan_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
                input_form: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
            },
            required_substrings: &[
                "tls_profile_pinned_ml_dsa_87_channel",
                "tls_profile_webpki_browser_endpoint",
            ],
        },
        RefusalDisplayCase {
            name: "tls_profile_form_not_accepted",
            branch: "BRANCH-REFUSAL-DISPLAY-AND-SOURCE",
            refusal: SubmissionCompositionRefusal::TlsProfileFormNotAccepted {
                form_descriptor: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
            },
            required_substrings: &["tls_profile_webpki_browser_endpoint"],
        },
        RefusalDisplayCase {
            name: "nonzero_paid_requires_self_funded",
            branch: "BRANCH-REFUSAL-DISPLAY-AND-SOURCE",
            refusal: SubmissionCompositionRefusal::NonzeroPaidRequiresSelfFunded {
                funding_mode: SubmissionFundingMode::Sponsored,
                payment_class: SubmissionPaymentClassForm::NonzeroPaidNative,
            },
            required_substrings: &["sponsored", "nonzero_paid_native", "self_funded"],
        },
        RefusalDisplayCase {
            name: "funding_mode_mismatch",
            branch: "BRANCH-REFUSAL-DISPLAY-AND-SOURCE",
            refusal: SubmissionCompositionRefusal::FundingModeMismatch {
                declaration_mode: SubmissionFundingMode::SelfFunded,
                plan_mode: SubmissionFundingMode::Sponsored,
            },
            required_substrings: &["self_funded", "sponsored"],
        },
        RefusalDisplayCase {
            name: "payment_class_not_accepted",
            branch: "BRANCH-REFUSAL-DISPLAY-AND-SOURCE",
            refusal: SubmissionCompositionRefusal::PaymentClassNotAccepted {
                payment_class: SubmissionPaymentClassForm::NonzeroPaidDigest,
            },
            required_substrings: &["nonzero_paid_digest"],
        },
        RefusalDisplayCase {
            name: "unsponsorable_action_refused",
            branch: "BRANCH-REFUSAL-DISPLAY-AND-SOURCE",
            refusal: SubmissionCompositionRefusal::UnsponsorableActionRefused {
                action_kind: IntentActionKind::Lock,
            },
            required_substrings: &["lock"],
        },
        RefusalDisplayCase {
            name: "intent_action_not_accepted",
            branch: "BRANCH-REFUSAL-DISPLAY-AND-SOURCE",
            refusal: SubmissionCompositionRefusal::IntentActionNotAccepted {
                action_kind: IntentActionKind::Mint,
            },
            required_substrings: &["mint"],
        },
        RefusalDisplayCase {
            name: "chain_namespace_not_accepted",
            branch: "BRANCH-REFUSAL-DISPLAY-AND-SOURCE",
            refusal: SubmissionCompositionRefusal::ChainNamespaceNotAccepted {
                namespace: Caip2ChainNamespace::ChainPq,
            },
            required_substrings: &["chainpq"],
        },
        RefusalDisplayCase {
            name: "signed_intent_form_plan_mismatch",
            branch: "BRANCH-REFUSAL-DISPLAY-AND-SOURCE",
            refusal: SubmissionCompositionRefusal::SignedIntentFormPlanMismatch {
                plan_form: SignedIntentFormDescriptor::EvmEip712,
                input_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
            },
            required_substrings: &[
                "signed_intent_evm_eip712",
                "signed_intent_pq_native_ml_dsa_87",
            ],
        },
        RefusalDisplayCase {
            name: "signed_intent_form_not_accepted",
            branch: "BRANCH-REFUSAL-DISPLAY-AND-SOURCE",
            refusal: SubmissionCompositionRefusal::SignedIntentFormNotAccepted {
                form_descriptor: SignedIntentFormDescriptor::PqNativeMlDsa87,
            },
            required_substrings: &["signed_intent_pq_native_ml_dsa_87"],
        },
        RefusalDisplayCase {
            name: "missing_single_use_signed_intent_slot",
            branch: "BRANCH-REFUSAL-DISPLAY-AND-SOURCE",
            refusal: SubmissionCompositionRefusal::MissingSingleUseSignedIntentSlot,
            required_substrings: &["signed_intent"],
        },
        RefusalDisplayCase {
            name: "signed_intent_single_use_form_mismatch",
            branch: "BRANCH-REFUSAL-DISPLAY-AND-SOURCE",
            refusal: SubmissionCompositionRefusal::SignedIntentSingleUseFormMismatch {
                expected_form: expected_single_use,
                actual_form: secret_single_use,
            },
            required_substrings: &[
                "unscoped:public:signed_intent:1578081B",
                "unscoped:identity_signing_key:custody_protected:32B",
            ],
        },
        RefusalDisplayCase {
            name: "unexpected_single_use_signed_intent_slot",
            branch: "BRANCH-REFUSAL-DISPLAY-AND-SOURCE",
            refusal: SubmissionCompositionRefusal::UnexpectedSingleUseSignedIntentSlot {
                operation_kind: SubmissionOperationKind::QueryReceipt,
                actual_form: expected_single_use,
            },
            required_substrings: &["query_receipt", "unscoped:public:signed_intent:1578081B"],
        },
        RefusalDisplayCase {
            name: "self_funded_forbids_sponsorship",
            branch: "BRANCH-REFUSAL-DISPLAY-AND-SOURCE",
            refusal: SubmissionCompositionRefusal::SelfFundedForbidsSponsorship,
            required_substrings: &["self_funded"],
        },
        RefusalDisplayCase {
            name: "sponsor_units_exceed_declaration",
            branch: "BRANCH-REFUSAL-DISPLAY-AND-SOURCE",
            refusal: SubmissionCompositionRefusal::SponsorUnitsExceedDeclaration {
                plan_units: 25_000,
                declaration_max_units: 10_000,
            },
            required_substrings: &["25000", "10000"],
        },
        RefusalDisplayCase {
            name: "sponsorship_envelope_form_not_accepted",
            branch: "BRANCH-REFUSAL-DISPLAY-AND-SOURCE",
            refusal: SubmissionCompositionRefusal::SponsorshipEnvelopeFormNotAccepted {
                form_descriptor: SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster,
            },
            required_substrings: &["sponsorship_envelope_base_erc4337_paymaster"],
        },
        RefusalDisplayCase {
            name: "quota_allowance_form_not_accepted",
            branch: "BRANCH-REFUSAL-DISPLAY-AND-SOURCE",
            refusal: SubmissionCompositionRefusal::QuotaAllowanceFormNotAccepted {
                form_descriptor: QuotaAllowanceFormDescriptor::AllowedActions,
            },
            required_substrings: &["quota_allowance_allowed_actions"],
        },
        RefusalDisplayCase {
            name: "sponsorship_envelope_slot_plan_mismatch",
            branch: "BRANCH-REFUSAL-DISPLAY-AND-SOURCE",
            refusal: SubmissionCompositionRefusal::SponsorshipEnvelopeSlotPlanMismatch {
                plan_form: Some(SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster),
                input_form: None,
            },
            required_substrings: &["sponsorship_envelope_base_erc4337_paymaster", "none"],
        },
        RefusalDisplayCase {
            name: "quota_allowance_slot_plan_mismatch",
            branch: "BRANCH-REFUSAL-DISPLAY-AND-SOURCE",
            refusal: SubmissionCompositionRefusal::QuotaAllowanceSlotPlanMismatch {
                plan_form: None,
                input_form: Some(QuotaAllowanceFormDescriptor::PeriodicWindow),
            },
            required_substrings: &["none", "quota_allowance_periodic_window"],
        },
        RefusalDisplayCase {
            name: "unexpected_sponsorship_slot_for_operation",
            branch: "BRANCH-REFUSAL-DISPLAY-AND-SOURCE",
            refusal: SubmissionCompositionRefusal::UnexpectedSponsorshipSlotForOperation {
                operation_kind: SubmissionOperationKind::CompensateProvisional,
                slot: SubmissionSlotIdentifier::QuotaAllowance,
            },
            required_substrings: &["compensate_provisional", "quota_allowance"],
        },
        RefusalDisplayCase {
            name: "call_payload_bound_exceeds_declaration",
            branch: "BRANCH-REFUSAL-DISPLAY-AND-SOURCE",
            refusal: SubmissionCompositionRefusal::CallPayloadBoundExceedsDeclaration {
                plan_max_bytes: 8_192,
                declaration_max_bytes: 4_096,
            },
            required_substrings: &["8192", "4096"],
        },
        RefusalDisplayCase {
            name: "confirmation_tier_not_supported",
            branch: "BRANCH-REFUSAL-DISPLAY-AND-SOURCE",
            refusal: SubmissionCompositionRefusal::ConfirmationTierNotSupported {
                tier: SettlementTierIdentifier::Settled,
            },
            required_substrings: &["settled"],
        },
        RefusalDisplayCase {
            name: "operation_not_supported",
            branch: "BRANCH-REFUSAL-DISPLAY-AND-SOURCE",
            refusal: SubmissionCompositionRefusal::OperationNotSupported {
                operation_kind: SubmissionOperationKind::FinalizeProvisional,
            },
            required_substrings: &["finalize_provisional"],
        },
        RefusalDisplayCase {
            name: "member_finality_mismatch",
            branch: "BRANCH-REFUSAL-DISPLAY-AND-SOURCE",
            refusal: SubmissionCompositionRefusal::MemberFinalityMismatch {
                declaration_mode: SubmissionFinalityMode::Compensable,
                plan_mode: SubmissionFinalityMode::Terminal,
            },
            required_substrings: &["compensable", "terminal"],
        },
    ];

    // Act
    let formatted: Vec<(String, bool)> = cases
        .iter()
        .map(|case| (case.refusal.to_string(), case.refusal.source().is_none()))
        .collect();

    // Assert
    assert_send_sync_static::<SubmissionCompositionRefusal>();
    for (case, (rendered, source_is_none)) in cases.into_iter().zip(formatted) {
        assert!(
            !rendered.is_empty(),
            "refusal case '{}' ({}) Display text must be non-empty",
            case.name,
            case.branch
        );
        assert!(
            !rendered.contains('{') && !rendered.contains("::"),
            "refusal case '{}' ({}) Display text must not leak Debug syntax: {rendered}",
            case.name,
            case.branch
        );
        for expected_part in case.required_substrings {
            assert!(
                rendered.contains(expected_part),
                "refusal case '{}' ({}) Display text '{rendered}' must contain '{expected_part}'",
                case.name,
                case.branch
            );
        }
        assert!(
            source_is_none,
            "refusal case '{}' ({}) Error::source() must return None",
            case.name, case.branch
        );
    }
} // composition_refusal_display_is_secret_free_and_source_is_none_for_every_variant
