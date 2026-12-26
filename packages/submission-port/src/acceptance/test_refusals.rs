//! Unit tests for replay-keying, TLS 1.3 profile, funding/paid/action, and namespace/signed-intent slot refusal branches of [`super::admit_submission_composition`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, IntentActionKind,
    SignedIntentFormDescriptor, build_caip2_chain_id,
};
use protocol_products::key_commitment::{
    ReplayKeyingModeIdentifier, TlsProfileDescriptorFormDescriptor,
};

use crate::declaration::{
    SponsorshipEnvelopeFormDescriptor, SubmissionFinalityMode, SubmissionFundingMode,
    SubmissionMemberDeclaration, SubmissionMemberDeclarationConstructorParamsOverrides,
    SubmissionOperationKind, SubmissionPaymentClassForm, SubmissionPlanParameters,
    SubmissionPlanParametersConstructorParamsOverrides, build_submission_member_declaration,
    build_submission_plan_parameters, signed_intent_single_use_form_descriptor,
};

use super::{
    SubmissionAcceptanceReturn, SubmissionCompositionRefusal, SubmissionInputFormDescriptors,
    SubmissionInputFormDescriptorsOverrides, admit_submission_composition,
    build_submission_input_form_descriptors,
};

struct RefusalCase {
    name: &'static str,
    branch: &'static str,
    declaration: SubmissionMemberDeclaration,
    plan_params: SubmissionPlanParameters,
    input_forms: SubmissionInputFormDescriptors,
    expected: SubmissionCompositionRefusal,
}

fn run_refusal_cases(cases: &[RefusalCase]) -> Vec<SubmissionAcceptanceReturn> {
    cases
        .iter()
        .map(|case| {
            admit_submission_composition(&case.declaration, &case.plan_params, case.input_forms)
        })
        .collect()
}

fn assert_refusal_results(cases: Vec<RefusalCase>, results: Vec<SubmissionAcceptanceReturn>) {
    for (case, actual) in cases.into_iter().zip(results) {
        assert_eq!(
            actual,
            Err(case.expected),
            "refusal case '{}' ({}) must return expected composition refusal",
            case.name,
            case.branch
        );
    }
}

/// Covers: X33, IC-05, BRANCH-ACCEPT-REPLAY-KEYING-REFUSED
/// Contract: any input_forms.replay_keying_mode other than IntentCounter returns InvalidReplayKeyingMode ahead of transport, funding, and slot checks.
/// Arrange: VoucherIdentifier and RotationCounter input descriptors paired with default declaration and plan parameters.
/// Act: invoke admit_submission_composition on each case.
/// Assert: each returns Err(SubmissionCompositionRefusal::InvalidReplayKeyingMode { actual_mode }).
#[test]
fn replay_keying_refuses_non_intent_counter_modes() {
    // Arrange
    let cases = vec![
        RefusalCase {
            name: "voucher_identifier_refused",
            branch: "BRANCH-ACCEPT-REPLAY-KEYING-REFUSED",
            declaration: build_submission_member_declaration(Default::default()),
            plan_params: build_submission_plan_parameters(Default::default()),
            input_forms: build_submission_input_form_descriptors(
                SubmissionInputFormDescriptorsOverrides {
                    replay_keying_mode: Some(ReplayKeyingModeIdentifier::VoucherIdentifier),
                    tls_zero_rtt_disabled: Some(false),
                    ..Default::default()
                },
            ),
            expected: SubmissionCompositionRefusal::InvalidReplayKeyingMode {
                actual_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
            },
        },
        RefusalCase {
            name: "rotation_counter_refused",
            branch: "BRANCH-ACCEPT-REPLAY-KEYING-REFUSED",
            declaration: build_submission_member_declaration(Default::default()),
            plan_params: build_submission_plan_parameters(Default::default()),
            input_forms: build_submission_input_form_descriptors(
                SubmissionInputFormDescriptorsOverrides {
                    replay_keying_mode: Some(ReplayKeyingModeIdentifier::RotationCounter),
                    ..Default::default()
                },
            ),
            expected: SubmissionCompositionRefusal::InvalidReplayKeyingMode {
                actual_mode: ReplayKeyingModeIdentifier::RotationCounter,
            },
        },
    ];

    // Act
    let results = run_refusal_cases(&cases);

    // Assert
    assert_refusal_results(cases, results);
} // replay_keying_refuses_non_intent_counter_modes

/// Covers: XA-11, IC-05, BRANCH-ACCEPT-TLS-PROFILE-REFUSED
/// Contract: TLS 1.3 transport checks refuse 0-RTT enabled first, then plan-vs-input profile form mismatch, then unaccepted profile forms.
/// Arrange: three cases with tls_zero_rtt_disabled false (also mismatched form), plan-vs-input TLS form mismatch, and TLS form absent from declaration.accepted_tls_profile_forms.
/// Act: invoke admit_submission_composition on each case.
/// Assert: cases return TlsZeroRttMustBeDisabled, TlsProfileFormPlanMismatch, and TlsProfileFormNotAccepted in order.
#[test]
fn tls_profile_refuses_zero_rtt_plan_mismatch_and_unaccepted_forms() {
    // Arrange
    let cases = vec![
        RefusalCase {
            name: "zero_rtt_enabled_refused_ahead_of_mismatch",
            branch: "BRANCH-ACCEPT-TLS-PROFILE-REFUSED",
            declaration: build_submission_member_declaration(Default::default()),
            plan_params: build_submission_plan_parameters(Default::default()),
            input_forms: build_submission_input_form_descriptors(
                SubmissionInputFormDescriptorsOverrides {
                    tls_profile_form: Some(
                        TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
                    ),
                    tls_zero_rtt_disabled: Some(false),
                    ..Default::default()
                },
            ),
            expected: SubmissionCompositionRefusal::TlsZeroRttMustBeDisabled,
        },
        RefusalCase {
            name: "tls_profile_plan_mismatch",
            branch: "BRANCH-ACCEPT-TLS-PROFILE-REFUSED",
            declaration: build_submission_member_declaration(Default::default()),
            plan_params: build_submission_plan_parameters(Default::default()),
            input_forms: build_submission_input_form_descriptors(
                SubmissionInputFormDescriptorsOverrides {
                    tls_profile_form: Some(
                        TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
                    ),
                    ..Default::default()
                },
            ),
            expected: SubmissionCompositionRefusal::TlsProfileFormPlanMismatch {
                plan_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
                input_form: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
            },
        },
        RefusalCase {
            name: "tls_profile_not_accepted_by_declaration",
            branch: "BRANCH-ACCEPT-TLS-PROFILE-REFUSED",
            declaration: build_submission_member_declaration(
                SubmissionMemberDeclarationConstructorParamsOverrides {
                    accepted_tls_profile_forms: Some(BTreeSet::from([
                        TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
                    ])),
                    ..Default::default()
                },
            ),
            plan_params: build_submission_plan_parameters(
                SubmissionPlanParametersConstructorParamsOverrides {
                    tls_profile_form: Some(
                        TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
                    ),
                    ..Default::default()
                },
            ),
            input_forms: build_submission_input_form_descriptors(
                SubmissionInputFormDescriptorsOverrides {
                    tls_profile_form: Some(
                        TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
                    ),
                    ..Default::default()
                },
            ),
            expected: SubmissionCompositionRefusal::TlsProfileFormNotAccepted {
                form_descriptor: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
            },
        },
    ];

    // Act
    let results = run_refusal_cases(&cases);

    // Assert
    assert_refusal_results(cases, results);
} // tls_profile_refuses_zero_rtt_plan_mismatch_and_unaccepted_forms

/// Covers: RO-01, RO-02, LC07, LC-13@v2, IC-05, BRANCH-ACCEPT-FUNDING-PAID-OR-ACTION-REFUSED
/// Contract: funding and action checks refuse nonzero paid plans on Sponsored members ahead of FundingModeMismatch, then general funding-mode mismatch, unaccepted payment class, unsponsorable free-path action (Lock), and unaccepted intent action.
/// Arrange: six cases isolating NonzeroPaidRequiresSelfFunded, FundingModeMismatch in both directions, PaymentClassNotAccepted, UnsponsorableActionRefused for Lock, and IntentActionNotAccepted.
/// Act: invoke admit_submission_composition on each case.
/// Assert: each case returns its exact SubmissionCompositionRefusal variant.
#[test]
fn funding_paid_and_action_policies_refuse_violations_in_precedence_order() {
    // Arrange
    let cases = vec![
        RefusalCase {
            name: "nonzero_paid_plan_routed_to_sponsored_member_precedes_funding_mismatch",
            branch: "BRANCH-ACCEPT-FUNDING-PAID-OR-ACTION-REFUSED",
            declaration: build_submission_member_declaration(
                SubmissionMemberDeclarationConstructorParamsOverrides {
                    funding_mode: Some(SubmissionFundingMode::Sponsored),
                    ..Default::default()
                },
            ),
            plan_params: build_submission_plan_parameters(Default::default()),
            input_forms: build_submission_input_form_descriptors(Default::default()),
            expected: SubmissionCompositionRefusal::NonzeroPaidRequiresSelfFunded {
                funding_mode: SubmissionFundingMode::Sponsored,
                payment_class: SubmissionPaymentClassForm::NonzeroPaidNative,
            },
        },
        RefusalCase {
            name: "zero_priced_self_funded_plan_on_sponsored_member_funding_mismatch",
            branch: "BRANCH-ACCEPT-FUNDING-PAID-OR-ACTION-REFUSED",
            declaration: build_submission_member_declaration(
                SubmissionMemberDeclarationConstructorParamsOverrides {
                    funding_mode: Some(SubmissionFundingMode::Sponsored),
                    ..Default::default()
                },
            ),
            plan_params: build_submission_plan_parameters(
                SubmissionPlanParametersConstructorParamsOverrides {
                    payment_class: Some(SubmissionPaymentClassForm::ZeroPricedFreePath),
                    ..Default::default()
                },
            ),
            input_forms: build_submission_input_form_descriptors(Default::default()),
            expected: SubmissionCompositionRefusal::FundingModeMismatch {
                declaration_mode: SubmissionFundingMode::Sponsored,
                plan_mode: SubmissionFundingMode::SelfFunded,
            },
        },
        RefusalCase {
            name: "sponsored_plan_on_self_funded_member_funding_mismatch",
            branch: "BRANCH-ACCEPT-FUNDING-PAID-OR-ACTION-REFUSED",
            declaration: build_submission_member_declaration(Default::default()),
            plan_params: build_submission_plan_parameters(
                SubmissionPlanParametersConstructorParamsOverrides {
                    funding_mode: Some(SubmissionFundingMode::Sponsored),
                    ..Default::default()
                },
            ),
            input_forms: build_submission_input_form_descriptors(Default::default()),
            expected: SubmissionCompositionRefusal::FundingModeMismatch {
                declaration_mode: SubmissionFundingMode::SelfFunded,
                plan_mode: SubmissionFundingMode::Sponsored,
            },
        },
        RefusalCase {
            name: "payment_class_not_accepted",
            branch: "BRANCH-ACCEPT-FUNDING-PAID-OR-ACTION-REFUSED",
            declaration: build_submission_member_declaration(
                SubmissionMemberDeclarationConstructorParamsOverrides {
                    accepted_payment_classes: Some(BTreeSet::from([
                        SubmissionPaymentClassForm::NonzeroPaidNative,
                    ])),
                    ..Default::default()
                },
            ),
            plan_params: build_submission_plan_parameters(
                SubmissionPlanParametersConstructorParamsOverrides {
                    payment_class: Some(SubmissionPaymentClassForm::NonzeroPaidDigest),
                    ..Default::default()
                },
            ),
            input_forms: build_submission_input_form_descriptors(Default::default()),
            expected: SubmissionCompositionRefusal::PaymentClassNotAccepted {
                payment_class: SubmissionPaymentClassForm::NonzeroPaidDigest,
            },
        },
        RefusalCase {
            name: "unsponsorable_lock_action_refused_on_sponsored_route",
            branch: "BRANCH-ACCEPT-FUNDING-PAID-OR-ACTION-REFUSED",
            declaration: build_submission_member_declaration(
                SubmissionMemberDeclarationConstructorParamsOverrides {
                    funding_mode: Some(SubmissionFundingMode::Sponsored),
                    ..Default::default()
                },
            ),
            plan_params: build_submission_plan_parameters(
                SubmissionPlanParametersConstructorParamsOverrides {
                    funding_mode: Some(SubmissionFundingMode::Sponsored),
                    ..Default::default()
                },
            ),
            input_forms: build_submission_input_form_descriptors(
                SubmissionInputFormDescriptorsOverrides {
                    intent_action: Some(IntentActionKind::Lock),
                    sponsorship_envelope_form: Some(Some(
                        SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster,
                    )),
                    ..Default::default()
                },
            ),
            expected: SubmissionCompositionRefusal::UnsponsorableActionRefused {
                action_kind: IntentActionKind::Lock,
            },
        },
        RefusalCase {
            name: "intent_action_not_accepted_by_declaration",
            branch: "BRANCH-ACCEPT-FUNDING-PAID-OR-ACTION-REFUSED",
            declaration: build_submission_member_declaration(
                SubmissionMemberDeclarationConstructorParamsOverrides {
                    funding_mode: Some(SubmissionFundingMode::Sponsored),
                    ..Default::default()
                },
            ),
            plan_params: build_submission_plan_parameters(
                SubmissionPlanParametersConstructorParamsOverrides {
                    funding_mode: Some(SubmissionFundingMode::Sponsored),
                    ..Default::default()
                },
            ),
            input_forms: build_submission_input_form_descriptors(
                SubmissionInputFormDescriptorsOverrides {
                    intent_action: Some(IntentActionKind::Mint),
                    sponsorship_envelope_form: Some(Some(
                        SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster,
                    )),
                    ..Default::default()
                },
            ),
            expected: SubmissionCompositionRefusal::IntentActionNotAccepted {
                action_kind: IntentActionKind::Mint,
            },
        },
    ];

    // Act
    let results = run_refusal_cases(&cases);

    // Assert
    assert_refusal_results(cases, results);
} // funding_paid_and_action_policies_refuse_violations_in_precedence_order

/// Covers: LC-13@v2, X33, IC-05, BRANCH-ACCEPT-NAMESPACE-OR-INTENT-SLOT-REFUSED
/// Contract: namespace and signed-intent slot checks refuse unaccepted CAIP-2 namespaces, plan-vs-input signed-intent form mismatches, unaccepted signed-intent forms, missing or mismatched (including secret-backed) single-use slots on SubmitIntent, and any single-use slot on non-submission operations.
/// Arrange: nine cases covering ChainNamespaceNotAccepted, SignedIntentFormPlanMismatch, SignedIntentFormNotAccepted, MissingSingleUseSignedIntentSlot, wrong public single-use form, secret-backed single-use form, and UnexpectedSingleUseSignedIntentSlot across QueryReceipt, CompensateProvisional, and FinalizeProvisional.
/// Act: invoke admit_submission_composition on each case.
/// Assert: each case returns its exact SubmissionCompositionRefusal variant.
#[test]
fn namespace_and_signed_intent_slot_refuse_mismatches_and_single_use_violations() {
    // Arrange
    let expected_evm_single_use =
        signed_intent_single_use_form_descriptor(SignedIntentFormDescriptor::EvmEip712);
    let wrong_pq_single_use =
        signed_intent_single_use_form_descriptor(SignedIntentFormDescriptor::PqNativeMlDsa87);
    let secret_backed_single_use = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::IdentitySigningKey {
            declared_byte_length: 32,
        },
    };
    let cases = vec![
        RefusalCase {
            name: "chain_namespace_not_accepted",
            branch: "BRANCH-ACCEPT-NAMESPACE-OR-INTENT-SLOT-REFUSED",
            declaration: build_submission_member_declaration(
                SubmissionMemberDeclarationConstructorParamsOverrides {
                    accepted_chain_namespaces: Some(BTreeSet::from([Caip2ChainNamespace::Eip155])),
                    accepted_signed_intent_forms: Some(BTreeSet::from([
                        SignedIntentFormDescriptor::EvmEip712,
                    ])),
                    ..Default::default()
                },
            ),
            plan_params: build_submission_plan_parameters(
                SubmissionPlanParametersConstructorParamsOverrides {
                    target_chain_id: Some(build_caip2_chain_id(
                        Caip2ChainIdConstructorParamsOverrides {
                            namespace: Some(Caip2ChainNamespace::ChainPq),
                            chain_id: Some(512_001),
                        },
                    )),
                    ..Default::default()
                },
            ),
            input_forms: build_submission_input_form_descriptors(
                SubmissionInputFormDescriptorsOverrides {
                    signed_intent_form: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
                    ..Default::default()
                },
            ),
            expected: SubmissionCompositionRefusal::ChainNamespaceNotAccepted {
                namespace: Caip2ChainNamespace::ChainPq,
            },
        },
        RefusalCase {
            name: "signed_intent_form_plan_mismatch",
            branch: "BRANCH-ACCEPT-NAMESPACE-OR-INTENT-SLOT-REFUSED",
            declaration: build_submission_member_declaration(Default::default()),
            plan_params: build_submission_plan_parameters(Default::default()),
            input_forms: build_submission_input_form_descriptors(
                SubmissionInputFormDescriptorsOverrides {
                    signed_intent_form: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
                    ..Default::default()
                },
            ),
            expected: SubmissionCompositionRefusal::SignedIntentFormPlanMismatch {
                plan_form: SignedIntentFormDescriptor::EvmEip712,
                input_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
            },
        },
        RefusalCase {
            name: "signed_intent_form_not_accepted",
            branch: "BRANCH-ACCEPT-NAMESPACE-OR-INTENT-SLOT-REFUSED",
            declaration: build_submission_member_declaration(
                SubmissionMemberDeclarationConstructorParamsOverrides {
                    accepted_signed_intent_forms: Some(BTreeSet::from([
                        SignedIntentFormDescriptor::EvmEip712,
                    ])),
                    ..Default::default()
                },
            ),
            plan_params: build_submission_plan_parameters(
                SubmissionPlanParametersConstructorParamsOverrides {
                    target_chain_id: Some(build_caip2_chain_id(
                        Caip2ChainIdConstructorParamsOverrides {
                            namespace: Some(Caip2ChainNamespace::ChainPq),
                            chain_id: Some(512_001),
                        },
                    )),
                    ..Default::default()
                },
            ),
            input_forms: build_submission_input_form_descriptors(
                SubmissionInputFormDescriptorsOverrides {
                    signed_intent_form: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
                    ..Default::default()
                },
            ),
            expected: SubmissionCompositionRefusal::SignedIntentFormNotAccepted {
                form_descriptor: SignedIntentFormDescriptor::PqNativeMlDsa87,
            },
        },
        RefusalCase {
            name: "missing_single_use_slot_on_submit_intent",
            branch: "BRANCH-ACCEPT-NAMESPACE-OR-INTENT-SLOT-REFUSED",
            declaration: build_submission_member_declaration(Default::default()),
            plan_params: build_submission_plan_parameters(Default::default()),
            input_forms: build_submission_input_form_descriptors(
                SubmissionInputFormDescriptorsOverrides {
                    signed_intent_single_use_form: Some(None),
                    ..Default::default()
                },
            ),
            expected: SubmissionCompositionRefusal::MissingSingleUseSignedIntentSlot,
        },
        RefusalCase {
            name: "wrong_public_single_use_form_on_submit_intent",
            branch: "BRANCH-ACCEPT-NAMESPACE-OR-INTENT-SLOT-REFUSED",
            declaration: build_submission_member_declaration(Default::default()),
            plan_params: build_submission_plan_parameters(Default::default()),
            input_forms: build_submission_input_form_descriptors(
                SubmissionInputFormDescriptorsOverrides {
                    signed_intent_single_use_form: Some(Some(wrong_pq_single_use)),
                    ..Default::default()
                },
            ),
            expected: SubmissionCompositionRefusal::SignedIntentSingleUseFormMismatch {
                expected_form: expected_evm_single_use,
                actual_form: wrong_pq_single_use,
            },
        },
        RefusalCase {
            name: "secret_backed_single_use_form_refused_on_submit_intent",
            branch: "BRANCH-ACCEPT-NAMESPACE-OR-INTENT-SLOT-REFUSED",
            declaration: build_submission_member_declaration(Default::default()),
            plan_params: build_submission_plan_parameters(Default::default()),
            input_forms: build_submission_input_form_descriptors(
                SubmissionInputFormDescriptorsOverrides {
                    signed_intent_single_use_form: Some(Some(secret_backed_single_use)),
                    ..Default::default()
                },
            ),
            expected: SubmissionCompositionRefusal::SignedIntentSingleUseFormMismatch {
                expected_form: expected_evm_single_use,
                actual_form: secret_backed_single_use,
            },
        },
        RefusalCase {
            name: "unexpected_single_use_slot_on_query_receipt",
            branch: "BRANCH-ACCEPT-NAMESPACE-OR-INTENT-SLOT-REFUSED",
            declaration: build_submission_member_declaration(Default::default()),
            plan_params: build_submission_plan_parameters(
                SubmissionPlanParametersConstructorParamsOverrides {
                    operation_kind: Some(SubmissionOperationKind::QueryReceipt),
                    finality_mode: Some(SubmissionFinalityMode::Resumable),
                    ..Default::default()
                },
            ),
            input_forms: build_submission_input_form_descriptors(Default::default()),
            expected: SubmissionCompositionRefusal::UnexpectedSingleUseSignedIntentSlot {
                operation_kind: SubmissionOperationKind::QueryReceipt,
                actual_form: expected_evm_single_use,
            },
        },
        RefusalCase {
            name: "unexpected_single_use_slot_on_compensate_provisional",
            branch: "BRANCH-ACCEPT-NAMESPACE-OR-INTENT-SLOT-REFUSED",
            declaration: build_submission_member_declaration(
                SubmissionMemberDeclarationConstructorParamsOverrides {
                    finality_mode: Some(SubmissionFinalityMode::Compensable),
                    ..Default::default()
                },
            ),
            plan_params: build_submission_plan_parameters(
                SubmissionPlanParametersConstructorParamsOverrides {
                    operation_kind: Some(SubmissionOperationKind::CompensateProvisional),
                    finality_mode: Some(SubmissionFinalityMode::Compensable),
                    ..Default::default()
                },
            ),
            input_forms: build_submission_input_form_descriptors(Default::default()),
            expected: SubmissionCompositionRefusal::UnexpectedSingleUseSignedIntentSlot {
                operation_kind: SubmissionOperationKind::CompensateProvisional,
                actual_form: expected_evm_single_use,
            },
        },
        RefusalCase {
            name: "unexpected_single_use_slot_on_finalize_provisional",
            branch: "BRANCH-ACCEPT-NAMESPACE-OR-INTENT-SLOT-REFUSED",
            declaration: build_submission_member_declaration(
                SubmissionMemberDeclarationConstructorParamsOverrides {
                    finality_mode: Some(SubmissionFinalityMode::Compensable),
                    ..Default::default()
                },
            ),
            plan_params: build_submission_plan_parameters(
                SubmissionPlanParametersConstructorParamsOverrides {
                    operation_kind: Some(SubmissionOperationKind::FinalizeProvisional),
                    finality_mode: Some(SubmissionFinalityMode::Compensable),
                    ..Default::default()
                },
            ),
            input_forms: build_submission_input_form_descriptors(Default::default()),
            expected: SubmissionCompositionRefusal::UnexpectedSingleUseSignedIntentSlot {
                operation_kind: SubmissionOperationKind::FinalizeProvisional,
                actual_form: expected_evm_single_use,
            },
        },
    ];

    // Act
    let results = run_refusal_cases(&cases);

    // Assert
    assert_refusal_results(cases, results);
} // namespace_and_signed_intent_slot_refuse_mismatches_and_single_use_violations
