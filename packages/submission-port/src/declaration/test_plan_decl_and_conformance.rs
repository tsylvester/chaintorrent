//! Unit tests covering `SubmissionPlanParameters`, `SubmissionMemberDeclaration`, and `XA-11` TLS profile admission (`LC-13`, `LC07`, `RO-01`, `RO-02`, `XA-11`, `X33`).

use std::collections::BTreeSet;

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, FileFailurePersistence, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, IntentActionKind, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::{
    ReplayKeyingModeIdentifier, TlsProfileDescriptorConstructorParamsOverrides,
    TlsProfileDescriptorFormDescriptor, TlsProfileDescriptorView,
    arb_malformed_tls_profile_descriptor, build_tls_profile_descriptor,
};

use super::interface::{
    MAX_SUBMISSION_DEADLINE_MILLIS, MIN_SUBMISSION_DEADLINE_MILLIS,
    SUBMISSION_RECEIPT_FIELD_INHERITANCE, SponsorshipEnvelopeFormDescriptor,
    SubmissionCrashRepetitionPolicy, SubmissionDeclarationError, SubmissionDeclarationSetKind,
    SubmissionFinalityMode, SubmissionFundingMode, SubmissionIdentifier,
    SubmissionMemberDeclaration, SubmissionOperationKind, SubmissionOutputProperty,
    SubmissionPaymentClassForm, SubmissionPlanParameters,
};
use super::mock::{
    SubmissionMemberDeclarationConstructorParamsOverrides,
    SubmissionPlanParametersConstructorParamsOverrides, build_submission_member_declaration,
    build_submission_member_declaration_constructor_params, build_submission_plan_parameters,
    build_submission_plan_parameters_constructor_params,
};

/// Covers: LC-13, LC07, RO-01, RO-02, XA-11, X33, BRANCH-PLAN-NAMESPACE-INTENT-OR-FINALITY-INVALID, BRANCH-PLAN-PAYMENT-OR-SPONSORSHIP-POLICY-INVALID, BRANCH-PLAN-REPLAY-OR-BOUNDS-INVALID, BRANCH-PLAN-VALID
/// Contract: SubmissionPlanParameters::try_new enforces CAIP-2/intent alignment, operation/finality compatibility, RO-02 SelfFunded paid routing and Soft+ floor, sponsorship rules, X33 IntentCounter, and payload/deadline bounds.
/// Arrange: valid SelfFunded and Sponsored plan parameter builders plus mutated inputs for every invalid branch.
/// Act: invoke SubmissionPlanParameters::try_new on valid and invalid parameter configurations.
/// Assert: valid plans construct with exact accessors and every invalid configuration returns its exact typed error variant.
#[test]
fn submission_plan_parameters_validates_all_policy_and_bound_rules() {
    // Arrange
    let valid_self = build_submission_plan_parameters(
        SubmissionPlanParametersConstructorParamsOverrides::default(),
    );
    let valid_sponsored =
        build_submission_plan_parameters(SubmissionPlanParametersConstructorParamsOverrides {
            funding_mode: Some(SubmissionFundingMode::Sponsored),
            ..Default::default()
        });
    let invalid_cases = [
        (
            "signed_intent_namespace_mismatch",
            build_submission_plan_parameters_constructor_params(
                SubmissionPlanParametersConstructorParamsOverrides {
                    signed_intent_form: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
                    ..Default::default()
                },
            ),
            SubmissionDeclarationError::SignedIntentNamespaceMismatch {
                expected_namespace: Caip2ChainNamespace::Eip155,
                actual_namespace: Caip2ChainNamespace::ChainPq,
            },
        ),
        (
            "operation_finality_mismatch",
            build_submission_plan_parameters_constructor_params(
                SubmissionPlanParametersConstructorParamsOverrides {
                    operation_kind: Some(SubmissionOperationKind::QueryReceipt),
                    finality_mode: Some(SubmissionFinalityMode::Terminal),
                    ..Default::default()
                },
            ),
            SubmissionDeclarationError::OperationFinalityMismatch {
                operation_kind: SubmissionOperationKind::QueryReceipt,
                finality_mode: SubmissionFinalityMode::Terminal,
            },
        ),
        (
            "nonzero_paid_requires_self_funded",
            build_submission_plan_parameters_constructor_params(
                SubmissionPlanParametersConstructorParamsOverrides {
                    funding_mode: Some(SubmissionFundingMode::Sponsored),
                    payment_class: Some(SubmissionPaymentClassForm::NonzeroPaidContractAsset),
                    ..Default::default()
                },
            ),
            SubmissionDeclarationError::NonzeroPaidRequiresSelfFunded {
                funding_mode: SubmissionFundingMode::Sponsored,
                payment_class: SubmissionPaymentClassForm::NonzeroPaidContractAsset,
            },
        ),
        (
            "priced_tier_below_soft",
            build_submission_plan_parameters_constructor_params(
                SubmissionPlanParametersConstructorParamsOverrides {
                    minimum_confirmation_tier: Some(SettlementTierIdentifier::Included),
                    ..Default::default()
                },
            ),
            SubmissionDeclarationError::PricedSubmissionTierBelowSoft {
                actual_tier: SettlementTierIdentifier::Included,
            },
        ),
        (
            "self_funded_forbids_sponsorship",
            build_submission_plan_parameters_constructor_params(
                SubmissionPlanParametersConstructorParamsOverrides {
                    funding_mode: Some(SubmissionFundingMode::SelfFunded),
                    max_sponsor_units: Some(10),
                    ..Default::default()
                },
            ),
            SubmissionDeclarationError::SelfFundedForbidsSponsorship,
        ),
        (
            "sponsored_requires_mechanism",
            build_submission_plan_parameters_constructor_params(
                SubmissionPlanParametersConstructorParamsOverrides {
                    funding_mode: Some(SubmissionFundingMode::Sponsored),
                    sponsorship_envelope_form: Some(None),
                    quota_allowance_form: Some(None),
                    ..Default::default()
                },
            ),
            SubmissionDeclarationError::SponsoredPlanRequiresMechanism,
        ),
        (
            "sponsorship_namespace_mismatch",
            build_submission_plan_parameters_constructor_params(
                SubmissionPlanParametersConstructorParamsOverrides {
                    funding_mode: Some(SubmissionFundingMode::Sponsored),
                    sponsorship_envelope_form: Some(Some(
                        SponsorshipEnvelopeFormDescriptor::ChainPqNativeMlDsa87,
                    )),
                    ..Default::default()
                },
            ),
            SubmissionDeclarationError::SponsorshipNamespaceMismatch {
                expected_namespace: Caip2ChainNamespace::Eip155,
                actual_namespace: Caip2ChainNamespace::ChainPq,
            },
        ),
        (
            "invalid_replay_keying_mode",
            build_submission_plan_parameters_constructor_params(
                SubmissionPlanParametersConstructorParamsOverrides {
                    replay_keying_mode: Some(ReplayKeyingModeIdentifier::VoucherIdentifier),
                    ..Default::default()
                },
            ),
            SubmissionDeclarationError::InvalidReplayKeyingMode {
                actual_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
            },
        ),
        (
            "call_payload_bound_out_of_bounds",
            build_submission_plan_parameters_constructor_params(
                SubmissionPlanParametersConstructorParamsOverrides {
                    max_call_payload_bytes: Some(0),
                    ..Default::default()
                },
            ),
            SubmissionDeclarationError::CallPayloadBoundOutOfBounds {
                actual_bytes: 0,
                min_bytes: 1,
                max_bytes: 1_572_864,
            },
        ),
        (
            "deadline_out_of_bounds",
            build_submission_plan_parameters_constructor_params(
                SubmissionPlanParametersConstructorParamsOverrides {
                    deadline_millis: Some(50),
                    ..Default::default()
                },
            ),
            SubmissionDeclarationError::DeadlineMillisOutOfBounds {
                actual_millis: 50,
                min_millis: MIN_SUBMISSION_DEADLINE_MILLIS,
                max_millis: MAX_SUBMISSION_DEADLINE_MILLIS,
            },
        ),
    ];

    // Act
    let results: Vec<_> = invalid_cases
        .into_iter()
        .map(|(name, params, expected)| (name, SubmissionPlanParameters::try_new(params), expected))
        .collect();

    // Assert
    assert_eq!(valid_self.funding_mode(), SubmissionFundingMode::SelfFunded);
    assert_eq!(
        valid_self.operation_kind(),
        SubmissionOperationKind::SubmitIntent
    );
    assert_eq!(
        valid_self.payment_class(),
        SubmissionPaymentClassForm::NonzeroPaidNative
    );
    assert_eq!(valid_self.sponsorship_envelope_form(), None);
    assert_eq!(valid_self.quota_allowance_form(), None);
    assert_eq!(valid_self.finality_mode(), SubmissionFinalityMode::Terminal);
    assert_eq!(
        valid_self.replay_keying_mode(),
        ReplayKeyingModeIdentifier::IntentCounter
    );
    assert_eq!(valid_self.max_call_payload_bytes(), 4_096);
    assert_eq!(valid_self.deadline_millis(), 5_000);
    assert_eq!(valid_self.max_sponsor_units(), 0);
    assert_eq!(
        valid_sponsored.funding_mode(),
        SubmissionFundingMode::Sponsored
    );
    assert_eq!(
        valid_sponsored.sponsorship_envelope_form(),
        Some(SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster)
    );
    for (name, actual, expected) in results {
        assert_eq!(actual, Err(expected), "case {name}");
    }
} // submission_plan_parameters_validates_all_policy_and_bound_rules

/// Covers: LC-13, LC07, RO-01, RO-02, XA-11, X33, BRANCH-MEMBER-DECL-EMPTY-SET-OR-NAMESPACE-INVALID, BRANCH-MEMBER-DECL-SPONSORSHIP-OR-PAID-GUARD-INVALID, BRANCH-MEMBER-DECL-SECURITY-FINALITY-OR-INHERITANCE-INVALID, BRANCH-MEMBER-DECL-VALID
/// Contract: SubmissionMemberDeclaration::try_new validates non-empty sets, namespace alignment, RO-02 paid/Lock exclusions, XA-11 0-RTT, X33 replay mode, leaf inner-selection absence, finality/hooks/refusal ordering, crash policy, and complete output inheritance.
/// Arrange: valid Compensable/Terminal/Resumable member declarations plus mutated parameter sets exercising each refusal branch.
/// Act: invoke SubmissionMemberDeclaration::try_new across valid and invalid inputs.
/// Assert: valid declarations succeed across all three finality modes and every invalid input returns its exact typed error variant.
#[test]
fn submission_member_declaration_enforces_sets_sponsorship_finality_and_inheritance() {
    // Arrange
    let comp_decl = build_submission_member_declaration(
        SubmissionMemberDeclarationConstructorParamsOverrides {
            funding_mode: Some(SubmissionFundingMode::Sponsored),
            finality_mode: Some(SubmissionFinalityMode::Compensable),
            ..Default::default()
        },
    );
    let term_decl = build_submission_member_declaration(
        SubmissionMemberDeclarationConstructorParamsOverrides {
            funding_mode: Some(SubmissionFundingMode::SelfFunded),
            finality_mode: Some(SubmissionFinalityMode::Terminal),
            ..Default::default()
        },
    );
    let res_decl = build_submission_member_declaration(
        SubmissionMemberDeclarationConstructorParamsOverrides {
            funding_mode: Some(SubmissionFundingMode::SelfFunded),
            finality_mode: Some(SubmissionFinalityMode::Resumable),
            ..Default::default()
        },
    );
    let mut partial_inh = BTreeSet::from(SUBMISSION_RECEIPT_FIELD_INHERITANCE);
    partial_inh.remove(&SUBMISSION_RECEIPT_FIELD_INHERITANCE[0]);
    let invalid_cases = [
        (
            "empty_chain_namespaces",
            build_submission_member_declaration_constructor_params(
                SubmissionMemberDeclarationConstructorParamsOverrides {
                    accepted_chain_namespaces: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            SubmissionDeclarationError::EmptyDeclarationSet {
                set_kind: SubmissionDeclarationSetKind::ChainNamespaces,
            },
        ),
        (
            "sponsored_nonzero_paid",
            build_submission_member_declaration_constructor_params(
                SubmissionMemberDeclarationConstructorParamsOverrides {
                    funding_mode: Some(SubmissionFundingMode::Sponsored),
                    accepted_payment_classes: Some(BTreeSet::from([
                        SubmissionPaymentClassForm::NonzeroPaidDigest,
                    ])),
                    ..Default::default()
                },
            ),
            SubmissionDeclarationError::NonzeroPaidRequiresSelfFunded {
                funding_mode: SubmissionFundingMode::Sponsored,
                payment_class: SubmissionPaymentClassForm::NonzeroPaidDigest,
            },
        ),
        (
            "sponsored_lock_action",
            build_submission_member_declaration_constructor_params(
                SubmissionMemberDeclarationConstructorParamsOverrides {
                    funding_mode: Some(SubmissionFundingMode::Sponsored),
                    accepted_actions: Some(BTreeSet::from([IntentActionKind::Lock])),
                    ..Default::default()
                },
            ),
            SubmissionDeclarationError::UnsponsorableActionRefused {
                action_kind: IntentActionKind::Lock,
            },
        ),
        (
            "zero_rtt_allowed",
            build_submission_member_declaration_constructor_params(
                SubmissionMemberDeclarationConstructorParamsOverrides {
                    requires_zero_rtt_disabled: Some(false),
                    ..Default::default()
                },
            ),
            SubmissionDeclarationError::ZeroRttMustBeDisabled,
        ),
        (
            "unexpected_inner_family_selection",
            build_submission_member_declaration_constructor_params(
                SubmissionMemberDeclarationConstructorParamsOverrides {
                    has_fixed_inner_family_selections: Some(true),
                    ..Default::default()
                },
            ),
            SubmissionDeclarationError::UnexpectedInnerFamilySelection,
        ),
        (
            "missing_compensable_hooks",
            build_submission_member_declaration_constructor_params(
                SubmissionMemberDeclarationConstructorParamsOverrides {
                    finality_mode: Some(SubmissionFinalityMode::Compensable),
                    supports_idempotent_compensation: Some(false),
                    ..Default::default()
                },
            ),
            SubmissionDeclarationError::MissingCompensableHooks,
        ),
        (
            "unexpected_terminal_hooks",
            build_submission_member_declaration_constructor_params(
                SubmissionMemberDeclarationConstructorParamsOverrides {
                    finality_mode: Some(SubmissionFinalityMode::Terminal),
                    supports_idempotent_finalizer: Some(true),
                    ..Default::default()
                },
            ),
            SubmissionDeclarationError::UnexpectedCompensableHooks {
                finality_mode: SubmissionFinalityMode::Terminal,
            },
        ),
        (
            "invalid_post_effect_refusal",
            build_submission_member_declaration_constructor_params(
                SubmissionMemberDeclarationConstructorParamsOverrides {
                    finality_mode: Some(SubmissionFinalityMode::Terminal),
                    refusal_can_follow_own_effect: Some(true),
                    ..Default::default()
                },
            ),
            SubmissionDeclarationError::InvalidPostEffectRefusalDeclaration,
        ),
        (
            "crash_repetition_policy_mismatch",
            build_submission_member_declaration_constructor_params(
                SubmissionMemberDeclarationConstructorParamsOverrides {
                    finality_mode: Some(SubmissionFinalityMode::Terminal),
                    crash_repetition_policy: Some(
                        SubmissionCrashRepetitionPolicy::DirectIdempotentRetry,
                    ),
                    ..Default::default()
                },
            ),
            SubmissionDeclarationError::CrashRepetitionPolicyMismatch {
                expected_policy: SubmissionCrashRepetitionPolicy::KeyedLeaseReconciliation,
                actual_policy: SubmissionCrashRepetitionPolicy::DirectIdempotentRetry,
            },
        ),
        (
            "incomplete_output_field_inheritance",
            build_submission_member_declaration_constructor_params(
                SubmissionMemberDeclarationConstructorParamsOverrides {
                    output_field_inheritance: Some(partial_inh),
                    ..Default::default()
                },
            ),
            SubmissionDeclarationError::IncompleteOutputFieldInheritance {
                missing_property: SubmissionOutputProperty::ChainId,
            },
        ),
    ];

    // Act
    let results: Vec<_> = invalid_cases
        .into_iter()
        .map(|(name, params, expected)| {
            (name, SubmissionMemberDeclaration::try_new(params), expected)
        })
        .collect();

    // Assert
    assert_eq!(comp_decl.identifier(), SubmissionIdentifier::Paymaster);
    assert_eq!(term_decl.finality_mode(), SubmissionFinalityMode::Terminal);
    assert_eq!(res_decl.finality_mode(), SubmissionFinalityMode::Resumable);
    assert!(!res_decl.performs_irreversible_effect());
    assert!(comp_decl.requires_zero_rtt_disabled());
    assert!(!comp_decl.has_fixed_inner_family_selections());
    for (name, actual, expected) in results {
        assert_eq!(actual, Err(expected), "case {name}");
    }
} // submission_member_declaration_enforces_sets_sponsorship_finality_and_inheritance

/// Covers: XA-11, BRANCH-MEMBER-DECL-ADMITS-TLS-PROFILE-REFUSED, BRANCH-MEMBER-DECL-ADMITS-TLS-PROFILE-VALID
/// Contract: SubmissionMemberDeclaration::admits_tls_profile admits accepted XA-11 TLS 1.3 profiles with 0-RTT disabled and refuses unaccepted form descriptors or malformed TLS profiles.
/// Arrange: declaration accepting PinnedMlDsa87Channel only, one valid PinnedMlDsa87Channel profile, one WebPkiBrowserEndpoint profile, and one malformed PinnedMlDsa87Channel profile from arb_malformed_tls_profile_descriptor.
/// Act: invoke admits_tls_profile on all three profiles.
/// Assert: valid PinnedMlDsa87Channel returns Ok with zero_rtt_early_data_enabled == false, WebPkiBrowserEndpoint returns TlsProfileFormNotAccepted, and the malformed profile returns Err(KeyCommitment(_)).
#[test]
fn member_declaration_admits_accepted_tls_profile_and_refuses_unaccepted_form() {
    // Arrange
    let decl = build_submission_member_declaration(
        SubmissionMemberDeclarationConstructorParamsOverrides {
            accepted_tls_profile_forms: Some(BTreeSet::from([
                TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
            ])),
            ..Default::default()
        },
    );
    let pinned = build_tls_profile_descriptor(TlsProfileDescriptorConstructorParamsOverrides {
        form_descriptor: Some(TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel),
        view: None,
    });
    let webpki = build_tls_profile_descriptor(TlsProfileDescriptorConstructorParamsOverrides {
        form_descriptor: Some(TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint),
        view: None,
    });
    let mut runner = TestRunner::new_with_rng(
        Config {
            failure_persistence: Some(Box::new(FileFailurePersistence::Off)),
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x4B_u8; 32]),
    );
    let malformed_pinned = arb_malformed_tls_profile_descriptor(
        TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
    )
    .new_tree(&mut runner)
    .expect("malformed TLS profile strategy generates value")
    .current();

    // Act
    let admitted = decl.admits_tls_profile(&pinned);
    let refused_form = decl.admits_tls_profile(&webpki);
    let refused_malformed = decl.admits_tls_profile(&malformed_pinned);

    // Assert
    match admitted {
        Ok(TlsProfileDescriptorView::PinnedMlDsa87Channel(view)) => {
            assert!(!view.zero_rtt_early_data_enabled);
        }
        other => panic!("expected Ok(PinnedMlDsa87Channel), got {other:?}"),
    }
    assert_eq!(
        refused_form,
        Err(SubmissionDeclarationError::TlsProfileFormNotAccepted {
            actual_form: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
        })
    );
    assert!(matches!(
        refused_malformed,
        Err(SubmissionDeclarationError::KeyCommitment(_))
    ));
} // member_declaration_admits_accepted_tls_profile_and_refuses_unaccepted_form
