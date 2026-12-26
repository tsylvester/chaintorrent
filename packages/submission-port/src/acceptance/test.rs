//! Unit tests for `SubmitIntent` admission branches, identifier independence, and function mock signature of [`super::admit_submission_composition`].

use protocol_products::deployment_identity::{
    PaymentAssetIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, IntentActionKind,
    SignedIntentFormDescriptor, build_caip2_chain_id,
};
use protocol_products::key_commitment::{
    TlsPeerAuthenticationMode, TlsProfileDescriptorFormDescriptor,
};

use crate::declaration::{
    QuotaAllowanceFormDescriptor, SponsorshipEnvelopeFormDescriptor, SubmissionFinalityMode,
    SubmissionFundingMode, SubmissionIdentifier, SubmissionMemberDeclaration,
    SubmissionMemberDeclarationConstructorParamsOverrides, SubmissionPaymentClassForm,
    SubmissionPlanParameters, SubmissionPlanParametersConstructorParamsOverrides,
    SubmissionReceiptFormDescriptor, build_submission_member_declaration,
    build_submission_plan_parameters, signed_intent_single_use_form_descriptor,
};

use super::{
    SubmissionAcceptanceFn, SubmissionAcceptedOutputForms, SubmissionAcceptedOutputFormsOverrides,
    SubmissionInputFormDescriptors, SubmissionInputFormDescriptorsOverrides,
    admit_submission_composition, build_submission_accepted_output_forms,
    build_submission_input_form_descriptors, mock_admit_submission_composition,
};

struct AdmissionCase {
    name: &'static str,
    branch: &'static str,
    declaration: SubmissionMemberDeclaration,
    plan_params: SubmissionPlanParameters,
    input_forms: SubmissionInputFormDescriptors,
    expected: SubmissionAcceptedOutputForms,
}

fn run_admission_cases(cases: &[AdmissionCase]) -> Vec<super::SubmissionAcceptanceReturn> {
    cases
        .iter()
        .map(|case| {
            admit_submission_composition(&case.declaration, &case.plan_params, case.input_forms)
        })
        .collect()
}

fn assert_admission_results(
    cases: Vec<AdmissionCase>,
    results: Vec<super::SubmissionAcceptanceReturn>,
) {
    for (case, actual) in cases.into_iter().zip(results) {
        assert_eq!(
            actual,
            Ok(case.expected),
            "admission case '{}' ({}) must match expected output forms",
            case.name,
            case.branch
        );
    }
}

/// Covers: IC-05, LC-13@v2, LC07, RO-01, RO-02, XA-11, X33, BRANCH-ACCEPT-SUBMIT-COMPENSABLE
/// Contract: valid Compensable SubmitIntent across SelfFunded and Sponsored routes returns ProvisionalReservation output forms with consumed single-use slot and declaration refusal ordering.
/// Arrange: three Compensable SubmitIntent cases covering SelfFunded Base, Sponsored Base ERC-4337, and Sponsored Chain_PQ native ML-DSA-87 with WebPKI TLS and refusal_can_follow_own_effect false.
/// Act: invoke admit_submission_composition on each case.
/// Assert: each case returns Ok(SubmissionAcceptedOutputForms) with ProvisionalReservation, consumed single-use SignedIntent form, projected principal/asset/TLS modes, and complete output_field_inheritance.
#[test]
fn submit_intent_compensable_admits_self_funded_and_sponsored_routes() {
    // Arrange
    let cases = vec![
        AdmissionCase {
            name: "self_funded_base_compensable",
            branch: "BRANCH-ACCEPT-SUBMIT-COMPENSABLE",
            declaration: build_submission_member_declaration(
                SubmissionMemberDeclarationConstructorParamsOverrides {
                    finality_mode: Some(SubmissionFinalityMode::Compensable),
                    ..Default::default()
                },
            ),
            plan_params: build_submission_plan_parameters(
                SubmissionPlanParametersConstructorParamsOverrides {
                    finality_mode: Some(SubmissionFinalityMode::Compensable),
                    ..Default::default()
                },
            ),
            input_forms: build_submission_input_form_descriptors(Default::default()),
            expected: build_submission_accepted_output_forms(
                SubmissionAcceptedOutputFormsOverrides {
                    effective_finality_mode: Some(SubmissionFinalityMode::Compensable),
                    receipt_form: Some(SubmissionReceiptFormDescriptor::ProvisionalReservation),
                    requires_compensation_and_finalizer: Some(true),
                    refusal_can_follow_own_effect: Some(true),
                    ..Default::default()
                },
            ),
        },
        AdmissionCase {
            name: "sponsored_base_erc4337_paymaster_compensable",
            branch: "BRANCH-ACCEPT-SUBMIT-COMPENSABLE",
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
                    finality_mode: Some(SubmissionFinalityMode::Compensable),
                    quota_allowance_form: Some(Some(QuotaAllowanceFormDescriptor::PeriodicWindow)),
                    ..Default::default()
                },
            ),
            input_forms: build_submission_input_form_descriptors(
                SubmissionInputFormDescriptorsOverrides {
                    sponsorship_envelope_form: Some(Some(
                        SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster,
                    )),
                    quota_allowance_form: Some(Some(QuotaAllowanceFormDescriptor::PeriodicWindow)),
                    ..Default::default()
                },
            ),
            expected: build_submission_accepted_output_forms(
                SubmissionAcceptedOutputFormsOverrides {
                    identifier: Some(SubmissionIdentifier::Paymaster),
                    funding_mode: Some(SubmissionFundingMode::Sponsored),
                    payment_class: Some(SubmissionPaymentClassForm::ZeroPricedFreePath),
                    payment_asset_form: Some(None),
                    sponsorship_envelope_form: Some(Some(
                        SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster,
                    )),
                    quota_allowance_form: Some(Some(QuotaAllowanceFormDescriptor::PeriodicWindow)),
                    effective_finality_mode: Some(SubmissionFinalityMode::Compensable),
                    receipt_form: Some(SubmissionReceiptFormDescriptor::ProvisionalReservation),
                    requires_compensation_and_finalizer: Some(true),
                    refusal_can_follow_own_effect: Some(true),
                    effective_max_sponsor_units: Some(10_000),
                    ..Default::default()
                },
            ),
        },
        AdmissionCase {
            name: "sponsored_chain_pq_relayer_compensable_without_post_effect_refusal",
            branch: "BRANCH-ACCEPT-SUBMIT-COMPENSABLE",
            declaration: build_submission_member_declaration(
                SubmissionMemberDeclarationConstructorParamsOverrides {
                    identifier: Some(SubmissionIdentifier::Relayer),
                    funding_mode: Some(SubmissionFundingMode::Sponsored),
                    finality_mode: Some(SubmissionFinalityMode::Compensable),
                    can_raise_post_admission_refusal: Some(false),
                    refusal_can_follow_own_effect: Some(false),
                    ..Default::default()
                },
            ),
            plan_params: build_submission_plan_parameters(
                SubmissionPlanParametersConstructorParamsOverrides {
                    funding_mode: Some(SubmissionFundingMode::Sponsored),
                    target_chain_id: Some(build_caip2_chain_id(
                        Caip2ChainIdConstructorParamsOverrides {
                            namespace: Some(Caip2ChainNamespace::ChainPq),
                            chain_id: Some(512_001),
                        },
                    )),
                    finality_mode: Some(SubmissionFinalityMode::Compensable),
                    tls_profile_form: Some(
                        TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
                    ),
                    quota_allowance_form: Some(Some(
                        QuotaAllowanceFormDescriptor::PeriodicAllowedActions,
                    )),
                    ..Default::default()
                },
            ),
            input_forms: build_submission_input_form_descriptors(
                SubmissionInputFormDescriptorsOverrides {
                    signed_intent_form: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
                    tls_profile_form: Some(
                        TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
                    ),
                    sponsorship_envelope_form: Some(Some(
                        SponsorshipEnvelopeFormDescriptor::ChainPqNativeMlDsa87,
                    )),
                    quota_allowance_form: Some(Some(
                        QuotaAllowanceFormDescriptor::PeriodicAllowedActions,
                    )),
                    ..Default::default()
                },
            ),
            expected: build_submission_accepted_output_forms(
                SubmissionAcceptedOutputFormsOverrides {
                    identifier: Some(SubmissionIdentifier::Relayer),
                    funding_mode: Some(SubmissionFundingMode::Sponsored),
                    target_chain_id: Some(build_caip2_chain_id(
                        Caip2ChainIdConstructorParamsOverrides {
                            namespace: Some(Caip2ChainNamespace::ChainPq),
                            chain_id: Some(512_001),
                        },
                    )),
                    signed_intent_form: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
                    principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                    payment_class: Some(SubmissionPaymentClassForm::ZeroPricedFreePath),
                    payment_asset_form: Some(None),
                    tls_profile_form: Some(
                        TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
                    ),
                    tls_peer_auth_mode: Some(TlsPeerAuthenticationMode::WebPkiHybridChain),
                    sponsorship_envelope_form: Some(Some(
                        SponsorshipEnvelopeFormDescriptor::ChainPqNativeMlDsa87,
                    )),
                    quota_allowance_form: Some(Some(
                        QuotaAllowanceFormDescriptor::PeriodicAllowedActions,
                    )),
                    consumed_single_use_signed_intent_form: Some(Some(
                        signed_intent_single_use_form_descriptor(
                            SignedIntentFormDescriptor::PqNativeMlDsa87,
                        ),
                    )),
                    effective_finality_mode: Some(SubmissionFinalityMode::Compensable),
                    receipt_form: Some(SubmissionReceiptFormDescriptor::ProvisionalReservation),
                    requires_compensation_and_finalizer: Some(true),
                    can_raise_post_admission_refusal: Some(false),
                    refusal_can_follow_own_effect: Some(false),
                    effective_max_sponsor_units: Some(10_000),
                    ..Default::default()
                },
            ),
        },
    ];

    // Act
    let results = run_admission_cases(&cases);

    // Assert
    assert_admission_results(cases, results);
} // submit_intent_compensable_admits_self_funded_and_sponsored_routes

/// Covers: IC-05, LC-13@v2, LC07, RO-01, RO-02, XA-11, X33, BRANCH-ACCEPT-SUBMIT-TERMINAL
/// Contract: valid Terminal SubmitIntent across SelfFunded paid and Sponsored free-path routes returns OnChainCommit output forms with requires_compensation_and_finalizer false and refusal_can_follow_own_effect false.
/// Arrange: three Terminal SubmitIntent cases covering default SelfFunded Base NonzeroPaidNative, SelfFunded Chain_PQ NonzeroPaidDigest, and Sponsored Base ZeroPricedFreePath.
/// Act: invoke admit_submission_composition on each case.
/// Assert: each case returns Ok(SubmissionAcceptedOutputForms) with OnChainCommit, KeyedLeaseReconciliation, consumed single-use SignedIntent form, and projected asset/principal/TLS forms.
#[test]
fn submit_intent_terminal_admits_self_funded_paid_and_sponsored_routes() {
    // Arrange
    let cases = vec![
        AdmissionCase {
            name: "self_funded_base_terminal_nonzero_paid_native",
            branch: "BRANCH-ACCEPT-SUBMIT-TERMINAL",
            declaration: build_submission_member_declaration(Default::default()),
            plan_params: build_submission_plan_parameters(Default::default()),
            input_forms: build_submission_input_form_descriptors(Default::default()),
            expected: build_submission_accepted_output_forms(Default::default()),
        },
        AdmissionCase {
            name: "self_funded_chain_pq_terminal_nonzero_paid_digest",
            branch: "BRANCH-ACCEPT-SUBMIT-TERMINAL",
            declaration: build_submission_member_declaration(Default::default()),
            plan_params: build_submission_plan_parameters(
                SubmissionPlanParametersConstructorParamsOverrides {
                    target_chain_id: Some(build_caip2_chain_id(
                        Caip2ChainIdConstructorParamsOverrides {
                            namespace: Some(Caip2ChainNamespace::ChainPq),
                            chain_id: Some(512_001),
                        },
                    )),
                    payment_class: Some(SubmissionPaymentClassForm::NonzeroPaidDigest),
                    ..Default::default()
                },
            ),
            input_forms: build_submission_input_form_descriptors(
                SubmissionInputFormDescriptorsOverrides {
                    signed_intent_form: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
                    intent_action: Some(IntentActionKind::Lock),
                    ..Default::default()
                },
            ),
            expected: build_submission_accepted_output_forms(
                SubmissionAcceptedOutputFormsOverrides {
                    target_chain_id: Some(build_caip2_chain_id(
                        Caip2ChainIdConstructorParamsOverrides {
                            namespace: Some(Caip2ChainNamespace::ChainPq),
                            chain_id: Some(512_001),
                        },
                    )),
                    signed_intent_form: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
                    principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                    intent_action: Some(IntentActionKind::Lock),
                    payment_class: Some(SubmissionPaymentClassForm::NonzeroPaidDigest),
                    payment_asset_form: Some(Some(PaymentAssetIdFormDescriptor::Digest)),
                    consumed_single_use_signed_intent_form: Some(Some(
                        signed_intent_single_use_form_descriptor(
                            SignedIntentFormDescriptor::PqNativeMlDsa87,
                        ),
                    )),
                    ..Default::default()
                },
            ),
        },
        AdmissionCase {
            name: "sponsored_base_terminal_free_path",
            branch: "BRANCH-ACCEPT-SUBMIT-TERMINAL",
            declaration: build_submission_member_declaration(
                SubmissionMemberDeclarationConstructorParamsOverrides {
                    funding_mode: Some(SubmissionFundingMode::Sponsored),
                    finality_mode: Some(SubmissionFinalityMode::Terminal),
                    ..Default::default()
                },
            ),
            plan_params: build_submission_plan_parameters(
                SubmissionPlanParametersConstructorParamsOverrides {
                    funding_mode: Some(SubmissionFundingMode::Sponsored),
                    finality_mode: Some(SubmissionFinalityMode::Terminal),
                    ..Default::default()
                },
            ),
            input_forms: build_submission_input_form_descriptors(
                SubmissionInputFormDescriptorsOverrides {
                    sponsorship_envelope_form: Some(Some(
                        SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster,
                    )),
                    ..Default::default()
                },
            ),
            expected: build_submission_accepted_output_forms(
                SubmissionAcceptedOutputFormsOverrides {
                    identifier: Some(SubmissionIdentifier::Paymaster),
                    funding_mode: Some(SubmissionFundingMode::Sponsored),
                    payment_class: Some(SubmissionPaymentClassForm::ZeroPricedFreePath),
                    payment_asset_form: Some(None),
                    sponsorship_envelope_form: Some(Some(
                        SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster,
                    )),
                    effective_max_sponsor_units: Some(10_000),
                    ..Default::default()
                },
            ),
        },
    ];

    // Act
    let results = run_admission_cases(&cases);

    // Assert
    assert_admission_results(cases, results);
} // submit_intent_terminal_admits_self_funded_paid_and_sponsored_routes

/// Covers: IC-05, RO-01, RO-02, BRANCH-ACCEPT-SUBMIT-TERMINAL
/// Contract: admit_submission_composition inspects funding_mode and declared capability sets without branching on SubmissionIdentifier variants.
/// Arrange: identical Sponsored Terminal declarations across all three SubmissionIdentifier::ALL variants with one Sponsored Base Terminal plan and matching input forms.
/// Act: invoke admit_submission_composition for every SubmissionIdentifier variant.
/// Assert: every variant is admitted with identical fields except output.identifier matching declaration.identifier().
#[test]
fn admit_submission_composition_depends_on_capabilities_not_submission_identifier() {
    // Arrange
    let plan_params =
        build_submission_plan_parameters(SubmissionPlanParametersConstructorParamsOverrides {
            funding_mode: Some(SubmissionFundingMode::Sponsored),
            finality_mode: Some(SubmissionFinalityMode::Terminal),
            ..Default::default()
        });
    let input_forms =
        build_submission_input_form_descriptors(SubmissionInputFormDescriptorsOverrides {
            sponsorship_envelope_form: Some(Some(
                SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster,
            )),
            ..Default::default()
        });
    let declarations: Vec<SubmissionMemberDeclaration> = SubmissionIdentifier::ALL
        .into_iter()
        .map(|identifier| {
            build_submission_member_declaration(
                SubmissionMemberDeclarationConstructorParamsOverrides {
                    identifier: Some(identifier),
                    funding_mode: Some(SubmissionFundingMode::Sponsored),
                    finality_mode: Some(SubmissionFinalityMode::Terminal),
                    ..Default::default()
                },
            )
        })
        .collect();

    // Act
    let results: Vec<super::SubmissionAcceptanceReturn> = declarations
        .iter()
        .map(|decl| admit_submission_composition(decl, &plan_params, input_forms))
        .collect();

    // Assert
    for (identifier, actual) in SubmissionIdentifier::ALL.into_iter().zip(results) {
        let expected =
            build_submission_accepted_output_forms(SubmissionAcceptedOutputFormsOverrides {
                identifier: Some(identifier),
                funding_mode: Some(SubmissionFundingMode::Sponsored),
                payment_class: Some(SubmissionPaymentClassForm::ZeroPricedFreePath),
                payment_asset_form: Some(None),
                sponsorship_envelope_form: Some(Some(
                    SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster,
                )),
                effective_max_sponsor_units: Some(10_000),
                ..Default::default()
            });
        assert_eq!(
            actual,
            Ok(expected),
            "identifier '{}' must be admitted identically by declared capabilities",
            identifier.name()
        );
    }
} // admit_submission_composition_depends_on_capabilities_not_submission_identifier

/// Covers: IC-05, BRANCH-ACCEPT-SUBMIT-TERMINAL
/// Contract: admit_submission_composition and mock_admit_submission_composition conform to SubmissionAcceptanceFn and return identical default output forms.
/// Arrange: default member declaration, plan parameters, input form descriptors, and both SubmissionAcceptanceFn pointers.
/// Act: invoke both function pointers on the default inputs.
/// Assert: both return Ok(build_submission_accepted_output_forms(Default::default())).
#[test]
fn mock_admit_submission_composition_matches_acceptance_fn_signature() {
    // Arrange
    let prod_fn: SubmissionAcceptanceFn = admit_submission_composition;
    let mock_fn: SubmissionAcceptanceFn = mock_admit_submission_composition;
    let declaration = build_submission_member_declaration(Default::default());
    let plan_params = build_submission_plan_parameters(Default::default());
    let input_forms = build_submission_input_form_descriptors(Default::default());
    let expected = build_submission_accepted_output_forms(Default::default());

    // Act
    let prod_result = prod_fn(&declaration, &plan_params, input_forms);
    let mock_result = mock_fn(&declaration, &plan_params, input_forms);

    // Assert
    assert_eq!(prod_result, Ok(expected.clone()));
    assert_eq!(mock_result, Ok(expected));
} // mock_admit_submission_composition_matches_acceptance_fn_signature
