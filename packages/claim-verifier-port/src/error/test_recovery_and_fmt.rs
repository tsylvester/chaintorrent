//! Unit tests for `recovery_action` and secret-free `Display` and `Debug` in [`super`].

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};
use protocol_products::intent_and_voucher_forms::{
    IntentAndVoucherDomain, IntentAndVoucherFormsError, build_claim_voucher_product,
};

use crate::declaration::{
    ClaimVerifierDeclarationError, ClaimVerifierDeclarationSetSlot, ClaimVerifierDomain,
    ClaimVerifierSlotRelation,
};

use super::interface::{
    ClaimVerifierError, ClaimVerifierMemberRefusalCategory, ClaimVerifierRecoveryAction,
    ClaimVerifierRefusalDetail, ClaimVerifierUnconsumedInput,
};
use super::mock::{
    ClaimVerifierErrorOverrides, ClaimVerifierMemberErrorConstructorParamsOverrides,
    ClaimVerifierMemberValueRefusalConstructorParamsOverrides, build_claim_verifier_error,
    build_claim_verifier_member_error_constructor_params,
    build_claim_verifier_member_value_refusal_constructor_params,
};
use super::test::StubMemberError;

fn make_val_refusal(
    category: ClaimVerifierMemberRefusalCategory,
    unconsumed: ClaimVerifierUnconsumedInput,
    detail: &'static str,
) -> ClaimVerifierError {
    ClaimVerifierError::value_refusal(
        build_claim_verifier_member_value_refusal_constructor_params(
            Box::new(StubMemberError { code: 422, detail }),
            ClaimVerifierMemberValueRefusalConstructorParamsOverrides {
                unconsumed: Some(unconsumed),
                category: Some(category),
                ..Default::default()
            },
        ),
    )
}

/// Covers: PC-03, PC-04@v2, PC-06@v2, PC-07, XA-04@v2, XA-11@v2, X33, BRANCH-RECOVERY-SELECT-MEMBER, BRANCH-RECOVERY-CORRECT-REQUEST@v2, BRANCH-RECOVERY-REQUEST-NEW-VOUCHER@v2, BRANCH-RECOVERY-SUPPLY-NEW-PROOF@v2, BRANCH-RECOVERY-RESTORE-AND-RESUBMIT@v2
/// Contract: recovery_action maps every closed cause, ClaimVerifierMemberRefusalCategory, slot relation, and unconsumed input combination to its declared safe ClaimVerifierRecoveryAction.
/// Arrange: 37 cases spanning all five recovery-action branches across UnselectedIdentifier, ReceiptFormRefusal, Declaration, all six SlotRelationRefusal variants, VoucherForms, all 20 MemberValueRefusal (4 categories x 5 unconsumed shapes) combinations, and all 5 MemberPreEffectFailure shapes.
/// Act: evaluate recovery_action on each case.
/// Assert: every case returns its exact expected ClaimVerifierRecoveryAction.
#[test]
fn recovery_action_maps_every_cause_and_unconsumed_combination() {
    // Arrange
    let cases = [
        (
            "unselected_voucher_request",
            "BRANCH-RECOVERY-SELECT-MEMBER",
            build_claim_verifier_error(ClaimVerifierErrorOverrides {
                unconsumed: Some(ClaimVerifierUnconsumedInput::VoucherRequest(Some(
                    build_single_use_wrapper(Default::default()),
                ))),
                detail: Some(ClaimVerifierRefusalDetail::UnselectedIdentifier),
                ..Default::default()
            }),
            ClaimVerifierRecoveryAction::SelectConfiguredMember,
        ),
        (
            "unselected_key_query",
            "BRANCH-RECOVERY-SELECT-MEMBER",
            build_claim_verifier_error(ClaimVerifierErrorOverrides {
                unconsumed: Some(ClaimVerifierUnconsumedInput::KeyQuery),
                detail: Some(ClaimVerifierRefusalDetail::UnselectedIdentifier),
                ..Default::default()
            }),
            ClaimVerifierRecoveryAction::SelectConfiguredMember,
        ),
        (
            "unselected_voucher_verification",
            "BRANCH-RECOVERY-SELECT-MEMBER",
            build_claim_verifier_error(ClaimVerifierErrorOverrides {
                unconsumed: Some(ClaimVerifierUnconsumedInput::VoucherVerification(None)),
                detail: Some(ClaimVerifierRefusalDetail::UnselectedIdentifier),
                ..Default::default()
            }),
            ClaimVerifierRecoveryAction::SelectConfiguredMember,
        ),
        (
            "receipt_form_tls_profile",
            "BRANCH-RECOVERY-CORRECT-REQUEST@v2",
            build_claim_verifier_error(ClaimVerifierErrorOverrides {
                detail: Some(ClaimVerifierRefusalDetail::ReceiptFormRefusal {
                    slot: ClaimVerifierDeclarationSetSlot::TlsProfileForm,
                }),
                ..Default::default()
            }),
            ClaimVerifierRecoveryAction::CorrectRequest,
        ),
        (
            "declaration_error",
            "BRANCH-RECOVERY-CORRECT-REQUEST@v2",
            build_claim_verifier_error(ClaimVerifierErrorOverrides {
                detail: Some(ClaimVerifierRefusalDetail::Declaration(
                    ClaimVerifierDeclarationError::ZeroCallTimestamp,
                )),
                ..Default::default()
            }),
            ClaimVerifierRecoveryAction::CorrectRequest,
        ),
        (
            "slot_relation_namespace",
            "BRANCH-RECOVERY-CORRECT-REQUEST@v2",
            build_claim_verifier_error(ClaimVerifierErrorOverrides {
                detail: Some(ClaimVerifierRefusalDetail::SlotRelationRefusal {
                    relation: ClaimVerifierSlotRelation::NamespaceMatchesVoucherAndPrincipal,
                }),
                ..Default::default()
            }),
            ClaimVerifierRecoveryAction::CorrectRequest,
        ),
        (
            "slot_relation_claimant_distinct",
            "BRANCH-RECOVERY-CORRECT-REQUEST@v2",
            build_claim_verifier_error(ClaimVerifierErrorOverrides {
                detail: Some(ClaimVerifierRefusalDetail::SlotRelationRefusal {
                    relation: ClaimVerifierSlotRelation::ClaimantDistinctFromRegistry,
                }),
                ..Default::default()
            }),
            ClaimVerifierRecoveryAction::CorrectRequest,
        ),
        (
            "val_request_refused_key_query",
            "BRANCH-RECOVERY-CORRECT-REQUEST@v2",
            make_val_refusal(
                ClaimVerifierMemberRefusalCategory::RequestRefused,
                ClaimVerifierUnconsumedInput::KeyQuery,
                "empty key query",
            ),
            ClaimVerifierRecoveryAction::CorrectRequest,
        ),
        (
            "val_request_refused_request_some",
            "BRANCH-RECOVERY-CORRECT-REQUEST@v2",
            make_val_refusal(
                ClaimVerifierMemberRefusalCategory::RequestRefused,
                ClaimVerifierUnconsumedInput::VoucherRequest(Some(build_single_use_wrapper(
                    Default::default(),
                ))),
                "upstream target ineligible",
            ),
            ClaimVerifierRecoveryAction::CorrectRequest,
        ),
        (
            "val_request_refused_verify_some",
            "BRANCH-RECOVERY-CORRECT-REQUEST@v2",
            make_val_refusal(
                ClaimVerifierMemberRefusalCategory::RequestRefused,
                ClaimVerifierUnconsumedInput::VoucherVerification(Some(Box::new(
                    build_claim_voucher_product(Default::default()),
                ))),
                "verify request refused",
            ),
            ClaimVerifierRecoveryAction::CorrectRequest,
        ),
        (
            "val_request_refused_request_none",
            "BRANCH-RECOVERY-SUPPLY-NEW-PROOF@v2",
            make_val_refusal(
                ClaimVerifierMemberRefusalCategory::RequestRefused,
                ClaimVerifierUnconsumedInput::VoucherRequest(None),
                "request refused after proof consumed",
            ),
            ClaimVerifierRecoveryAction::SupplyNewProof,
        ),
        (
            "val_request_refused_verify_none",
            "BRANCH-RECOVERY-REQUEST-NEW-VOUCHER@v2",
            make_val_refusal(
                ClaimVerifierMemberRefusalCategory::RequestRefused,
                ClaimVerifierUnconsumedInput::VoucherVerification(None),
                "request refused after voucher consumed",
            ),
            ClaimVerifierRecoveryAction::RequestNewVoucher,
        ),
        (
            "val_proof_refused_key_query",
            "BRANCH-RECOVERY-SUPPLY-NEW-PROOF@v2",
            make_val_refusal(
                ClaimVerifierMemberRefusalCategory::ProofRefused,
                ClaimVerifierUnconsumedInput::KeyQuery,
                "proof refused key query",
            ),
            ClaimVerifierRecoveryAction::SupplyNewProof,
        ),
        (
            "val_proof_refused_request_some",
            "BRANCH-RECOVERY-SUPPLY-NEW-PROOF@v2",
            make_val_refusal(
                ClaimVerifierMemberRefusalCategory::ProofRefused,
                ClaimVerifierUnconsumedInput::VoucherRequest(Some(build_single_use_wrapper(
                    Default::default(),
                ))),
                "proof verification rejected",
            ),
            ClaimVerifierRecoveryAction::SupplyNewProof,
        ),
        (
            "val_proof_refused_request_none",
            "BRANCH-RECOVERY-SUPPLY-NEW-PROOF@v2",
            make_val_refusal(
                ClaimVerifierMemberRefusalCategory::ProofRefused,
                ClaimVerifierUnconsumedInput::VoucherRequest(None),
                "proof rejected and consumed",
            ),
            ClaimVerifierRecoveryAction::SupplyNewProof,
        ),
        (
            "val_proof_refused_verify_some",
            "BRANCH-RECOVERY-SUPPLY-NEW-PROOF@v2",
            make_val_refusal(
                ClaimVerifierMemberRefusalCategory::ProofRefused,
                ClaimVerifierUnconsumedInput::VoucherVerification(Some(Box::new(
                    build_claim_voucher_product(Default::default()),
                ))),
                "proof refused verify some",
            ),
            ClaimVerifierRecoveryAction::SupplyNewProof,
        ),
        (
            "val_proof_refused_verify_none",
            "BRANCH-RECOVERY-SUPPLY-NEW-PROOF@v2",
            make_val_refusal(
                ClaimVerifierMemberRefusalCategory::ProofRefused,
                ClaimVerifierUnconsumedInput::VoucherVerification(None),
                "proof refused verify none",
            ),
            ClaimVerifierRecoveryAction::SupplyNewProof,
        ),
        (
            "voucher_forms_error",
            "BRANCH-RECOVERY-REQUEST-NEW-VOUCHER@v2",
            build_claim_verifier_error(ClaimVerifierErrorOverrides {
                detail: Some(ClaimVerifierRefusalDetail::VoucherForms(
                    IntentAndVoucherFormsError::NonCanonicalReencoding,
                )),
                ..Default::default()
            }),
            ClaimVerifierRecoveryAction::RequestNewVoucher,
        ),
        (
            "slot_relation_voucher_window",
            "BRANCH-RECOVERY-REQUEST-NEW-VOUCHER@v2",
            build_claim_verifier_error(ClaimVerifierErrorOverrides {
                detail: Some(ClaimVerifierRefusalDetail::SlotRelationRefusal {
                    relation: ClaimVerifierSlotRelation::VoucherWindowWithinKeyValidity,
                }),
                ..Default::default()
            }),
            ClaimVerifierRecoveryAction::RequestNewVoucher,
        ),
        (
            "slot_relation_key_status",
            "BRANCH-RECOVERY-REQUEST-NEW-VOUCHER@v2",
            build_claim_verifier_error(ClaimVerifierErrorOverrides {
                detail: Some(ClaimVerifierRefusalDetail::SlotRelationRefusal {
                    relation: ClaimVerifierSlotRelation::KeyStatusAdmitsOperation,
                }),
                ..Default::default()
            }),
            ClaimVerifierRecoveryAction::RequestNewVoucher,
        ),
        (
            "slot_relation_dual_attestor_keys",
            "BRANCH-RECOVERY-REQUEST-NEW-VOUCHER@v2",
            build_claim_verifier_error(ClaimVerifierErrorOverrides {
                detail: Some(ClaimVerifierRefusalDetail::SlotRelationRefusal {
                    relation: ClaimVerifierSlotRelation::DualVoucherDistinctAttestorKeys,
                }),
                ..Default::default()
            }),
            ClaimVerifierRecoveryAction::RequestNewVoucher,
        ),
        (
            "slot_relation_explicit_nonce",
            "BRANCH-RECOVERY-REQUEST-NEW-VOUCHER@v2",
            build_claim_verifier_error(ClaimVerifierErrorOverrides {
                detail: Some(ClaimVerifierRefusalDetail::SlotRelationRefusal {
                    relation: ClaimVerifierSlotRelation::ExplicitNonceDeduplication,
                }),
                ..Default::default()
            }),
            ClaimVerifierRecoveryAction::RequestNewVoucher,
        ),
        (
            "val_voucher_refused_key_query",
            "BRANCH-RECOVERY-REQUEST-NEW-VOUCHER@v2",
            make_val_refusal(
                ClaimVerifierMemberRefusalCategory::VoucherRefused,
                ClaimVerifierUnconsumedInput::KeyQuery,
                "voucher refused key query",
            ),
            ClaimVerifierRecoveryAction::RequestNewVoucher,
        ),
        (
            "val_voucher_refused_request_some",
            "BRANCH-RECOVERY-REQUEST-NEW-VOUCHER@v2",
            make_val_refusal(
                ClaimVerifierMemberRefusalCategory::VoucherRefused,
                ClaimVerifierUnconsumedInput::VoucherRequest(Some(build_single_use_wrapper(
                    Default::default(),
                ))),
                "voucher refused request some",
            ),
            ClaimVerifierRecoveryAction::RequestNewVoucher,
        ),
        (
            "val_voucher_refused_request_none",
            "BRANCH-RECOVERY-REQUEST-NEW-VOUCHER@v2",
            make_val_refusal(
                ClaimVerifierMemberRefusalCategory::VoucherRefused,
                ClaimVerifierUnconsumedInput::VoucherRequest(None),
                "voucher refused request none",
            ),
            ClaimVerifierRecoveryAction::RequestNewVoucher,
        ),
        (
            "val_voucher_refused_verify_some",
            "BRANCH-RECOVERY-REQUEST-NEW-VOUCHER@v2",
            make_val_refusal(
                ClaimVerifierMemberRefusalCategory::VoucherRefused,
                ClaimVerifierUnconsumedInput::VoucherVerification(Some(Box::new(
                    build_claim_voucher_product(Default::default()),
                ))),
                "revoked key",
            ),
            ClaimVerifierRecoveryAction::RequestNewVoucher,
        ),
        (
            "val_voucher_refused_verify_none",
            "BRANCH-RECOVERY-REQUEST-NEW-VOUCHER@v2",
            make_val_refusal(
                ClaimVerifierMemberRefusalCategory::VoucherRefused,
                ClaimVerifierUnconsumedInput::VoucherVerification(None),
                "spent nonce",
            ),
            ClaimVerifierRecoveryAction::RequestNewVoucher,
        ),
        (
            "val_issuance_unavailable_key_query",
            "BRANCH-RECOVERY-RESTORE-AND-RESUBMIT@v2",
            make_val_refusal(
                ClaimVerifierMemberRefusalCategory::VerifierIssuanceUnavailable,
                ClaimVerifierUnconsumedInput::KeyQuery,
                "verifier unavailable key query",
            ),
            ClaimVerifierRecoveryAction::RestoreVerifierAndResubmit,
        ),
        (
            "val_issuance_unavailable_request_some",
            "BRANCH-RECOVERY-RESTORE-AND-RESUBMIT@v2",
            make_val_refusal(
                ClaimVerifierMemberRefusalCategory::VerifierIssuanceUnavailable,
                ClaimVerifierUnconsumedInput::VoucherRequest(Some(build_single_use_wrapper(
                    Default::default(),
                ))),
                "no active signing key",
            ),
            ClaimVerifierRecoveryAction::RestoreVerifierAndResubmit,
        ),
        (
            "val_issuance_unavailable_verify_some",
            "BRANCH-RECOVERY-RESTORE-AND-RESUBMIT@v2",
            make_val_refusal(
                ClaimVerifierMemberRefusalCategory::VerifierIssuanceUnavailable,
                ClaimVerifierUnconsumedInput::VoucherVerification(Some(Box::new(
                    build_claim_voucher_product(Default::default()),
                ))),
                "verifier unavailable verify some",
            ),
            ClaimVerifierRecoveryAction::RestoreVerifierAndResubmit,
        ),
        (
            "val_issuance_unavailable_request_none",
            "BRANCH-RECOVERY-SUPPLY-NEW-PROOF@v2",
            make_val_refusal(
                ClaimVerifierMemberRefusalCategory::VerifierIssuanceUnavailable,
                ClaimVerifierUnconsumedInput::VoucherRequest(None),
                "post-commit envelope failure",
            ),
            ClaimVerifierRecoveryAction::SupplyNewProof,
        ),
        (
            "val_issuance_unavailable_verify_none",
            "BRANCH-RECOVERY-REQUEST-NEW-VOUCHER@v2",
            make_val_refusal(
                ClaimVerifierMemberRefusalCategory::VerifierIssuanceUnavailable,
                ClaimVerifierUnconsumedInput::VoucherVerification(None),
                "verifier unavailable after voucher consumed",
            ),
            ClaimVerifierRecoveryAction::RequestNewVoucher,
        ),
        (
            "member_pre_effect_verify_none",
            "BRANCH-RECOVERY-REQUEST-NEW-VOUCHER@v2",
            ClaimVerifierError::pre_effect_failure(
                build_claim_verifier_member_error_constructor_params(
                    Box::new(StubMemberError {
                        code: 504,
                        detail: "timeout after voucher consumed",
                    }),
                    ClaimVerifierMemberErrorConstructorParamsOverrides {
                        unconsumed: Some(ClaimVerifierUnconsumedInput::VoucherVerification(None)),
                        ..Default::default()
                    },
                ),
            ),
            ClaimVerifierRecoveryAction::RequestNewVoucher,
        ),
        (
            "member_pre_effect_request_none",
            "BRANCH-RECOVERY-SUPPLY-NEW-PROOF@v2",
            ClaimVerifierError::pre_effect_failure(
                build_claim_verifier_member_error_constructor_params(
                    Box::new(StubMemberError {
                        code: 503,
                        detail: "proof destroyed before retry",
                    }),
                    ClaimVerifierMemberErrorConstructorParamsOverrides {
                        unconsumed: Some(ClaimVerifierUnconsumedInput::VoucherRequest(None)),
                        ..Default::default()
                    },
                ),
            ),
            ClaimVerifierRecoveryAction::SupplyNewProof,
        ),
        (
            "member_pre_effect_key_query",
            "BRANCH-RECOVERY-RESTORE-AND-RESUBMIT@v2",
            ClaimVerifierError::pre_effect_failure(
                build_claim_verifier_member_error_constructor_params(
                    Box::new(StubMemberError {
                        code: 503,
                        detail: "endpoint unavailable",
                    }),
                    Default::default(),
                ),
            ),
            ClaimVerifierRecoveryAction::RestoreVerifierAndResubmit,
        ),
        (
            "member_pre_effect_request_some",
            "BRANCH-RECOVERY-RESTORE-AND-RESUBMIT@v2",
            ClaimVerifierError::pre_effect_failure(
                build_claim_verifier_member_error_constructor_params(
                    Box::new(StubMemberError {
                        code: 429,
                        detail: "rate limited",
                    }),
                    ClaimVerifierMemberErrorConstructorParamsOverrides {
                        unconsumed: Some(ClaimVerifierUnconsumedInput::VoucherRequest(Some(
                            build_single_use_wrapper(Default::default()),
                        ))),
                        ..Default::default()
                    },
                ),
            ),
            ClaimVerifierRecoveryAction::RestoreVerifierAndResubmit,
        ),
        (
            "member_pre_effect_verify_some",
            "BRANCH-RECOVERY-RESTORE-AND-RESUBMIT@v2",
            ClaimVerifierError::pre_effect_failure(
                build_claim_verifier_member_error_constructor_params(
                    Box::new(StubMemberError {
                        code: 504,
                        detail: "deadline elapsed",
                    }),
                    ClaimVerifierMemberErrorConstructorParamsOverrides {
                        unconsumed: Some(ClaimVerifierUnconsumedInput::VoucherVerification(Some(
                            Box::new(build_claim_voucher_product(Default::default())),
                        ))),
                        ..Default::default()
                    },
                ),
            ),
            ClaimVerifierRecoveryAction::RestoreVerifierAndResubmit,
        ),
    ];

    // Act
    let results: Vec<(
        &'static str,
        &'static str,
        ClaimVerifierRecoveryAction,
        ClaimVerifierRecoveryAction,
    )> = cases
        .iter()
        .map(|(name, branch, error, expected)| (*name, *branch, error.recovery_action(), *expected))
        .collect();

    // Assert
    for (name, branch, actual, expected) in results {
        assert_eq!(
            actual, expected,
            "recovery_action mismatch for {name} ({branch})"
        );
    }
} // recovery_action_maps_every_cause_and_unconsumed_combination

/// Covers: PC-04@v2, PC-06@v2, XA-04@v2, XA-11@v2, BRANCH-ERROR-DISPLAY@v2
/// Contract: Display renders closed spellings for member, operation, disposition, cause (including category spelling on MemberValueRefusal and slot/relation spelling on FamilyRefusal), and recovery action without interpolating member source text or carried Declaration/VoucherForms error text.
/// Arrange: errors spanning all four ClaimVerifierMemberRefusalCategory variants on member value refusal, member pre-effect failure, and all five ClaimVerifierRefusalDetail variants with canary strings in member and carried errors.
/// Act: format each error via Display.
/// Assert: each rendered string equals its exact closed-spelling format across member, operation, disposition, cause, and recovery action and contains none of the sentinel source or carried-error texts.
#[test]
fn display_renders_closed_spellings_and_never_interpolates_source_or_carried_text() {
    // Arrange
    let member_canary = "MEMBER_SECRET_SENTINEL_991";
    let decl_canary = "DECL_CANARY_SENTINEL_992";
    let voucher_canary = "VOUCHER_CANARY_SENTINEL_993";
    let cases = [
        (
            "member_value_refusal_request_refused",
            make_val_refusal(
                ClaimVerifierMemberRefusalCategory::RequestRefused,
                ClaimVerifierUnconsumedInput::VoucherRequest(Some(build_single_use_wrapper(
                    Default::default(),
                ))),
                member_canary,
            ),
            "claim_verifier member=attestor operation=request_voucher disposition=value_refusal cause=member_value_refusal(category=request_refused) recovery_action=correct_request",
            Some(member_canary),
        ),
        (
            "member_value_refusal_proof_refused",
            make_val_refusal(
                ClaimVerifierMemberRefusalCategory::ProofRefused,
                ClaimVerifierUnconsumedInput::VoucherRequest(Some(build_single_use_wrapper(
                    Default::default(),
                ))),
                member_canary,
            ),
            "claim_verifier member=attestor operation=request_voucher disposition=value_refusal cause=member_value_refusal(category=proof_refused) recovery_action=supply_new_proof",
            Some(member_canary),
        ),
        (
            "member_value_refusal_voucher_refused",
            make_val_refusal(
                ClaimVerifierMemberRefusalCategory::VoucherRefused,
                ClaimVerifierUnconsumedInput::VoucherVerification(Some(Box::new(
                    build_claim_voucher_product(Default::default()),
                ))),
                member_canary,
            ),
            "claim_verifier member=attestor operation=verify_voucher disposition=value_refusal cause=member_value_refusal(category=voucher_refused) recovery_action=request_new_voucher",
            Some(member_canary),
        ),
        (
            "member_value_refusal_issuance_unavailable",
            make_val_refusal(
                ClaimVerifierMemberRefusalCategory::VerifierIssuanceUnavailable,
                ClaimVerifierUnconsumedInput::VoucherRequest(Some(build_single_use_wrapper(
                    Default::default(),
                ))),
                member_canary,
            ),
            "claim_verifier member=attestor operation=request_voucher disposition=value_refusal cause=member_value_refusal(category=verifier_issuance_unavailable) recovery_action=restore_verifier_and_resubmit",
            Some(member_canary),
        ),
        (
            "member_pre_effect_failure",
            ClaimVerifierError::pre_effect_failure(
                build_claim_verifier_member_error_constructor_params(
                    Box::new(StubMemberError {
                        code: 503,
                        detail: member_canary,
                    }),
                    ClaimVerifierMemberErrorConstructorParamsOverrides {
                        unconsumed: Some(ClaimVerifierUnconsumedInput::KeyQuery),
                        ..Default::default()
                    },
                ),
            ),
            "claim_verifier member=attestor operation=query_keys disposition=pre_effect_failure cause=member_pre_effect_failure recovery_action=restore_verifier_and_resubmit",
            Some(member_canary),
        ),
        (
            "unselected_identifier",
            build_claim_verifier_error(Default::default()),
            "claim_verifier member=attestor operation=query_keys disposition=value_refusal cause=unselected_identifier recovery_action=select_configured_member",
            None,
        ),
        (
            "receipt_form_refusal",
            build_claim_verifier_error(ClaimVerifierErrorOverrides {
                detail: Some(ClaimVerifierRefusalDetail::ReceiptFormRefusal {
                    slot: ClaimVerifierDeclarationSetSlot::TlsProfileForm,
                }),
                ..Default::default()
            }),
            "claim_verifier member=attestor operation=query_keys disposition=value_refusal cause=receipt_form_refusal(slot=tls_profile_form) recovery_action=correct_request",
            None,
        ),
        (
            "slot_relation_refusal",
            build_claim_verifier_error(ClaimVerifierErrorOverrides {
                detail: Some(ClaimVerifierRefusalDetail::SlotRelationRefusal {
                    relation: ClaimVerifierSlotRelation::DualVoucherDistinctAttestorKeys,
                }),
                ..Default::default()
            }),
            "claim_verifier member=attestor operation=query_keys disposition=value_refusal cause=slot_relation_refusal(relation=dual_voucher_distinct_attestor_keys) recovery_action=request_new_voucher",
            None,
        ),
        (
            "declaration",
            build_claim_verifier_error(ClaimVerifierErrorOverrides {
                detail: Some(ClaimVerifierRefusalDetail::Declaration(
                    ClaimVerifierDeclarationError::UnknownIdentifierName {
                        domain: ClaimVerifierDomain::OperationKind,
                        unrecognized_name: String::from(decl_canary),
                    },
                )),
                ..Default::default()
            }),
            "claim_verifier member=attestor operation=query_keys disposition=value_refusal cause=declaration recovery_action=correct_request",
            Some(decl_canary),
        ),
        (
            "voucher_forms",
            build_claim_verifier_error(ClaimVerifierErrorOverrides {
                detail: Some(ClaimVerifierRefusalDetail::VoucherForms(
                    IntentAndVoucherFormsError::UnknownIdentifierName {
                        domain: IntentAndVoucherDomain::ClaimVoucherForm,
                        unrecognized_name: String::from(voucher_canary),
                    },
                )),
                ..Default::default()
            }),
            "claim_verifier member=attestor operation=query_keys disposition=value_refusal cause=voucher_forms recovery_action=request_new_voucher",
            Some(voucher_canary),
        ),
    ];

    // Act
    let rendered: Vec<(&'static str, String, &'static str, Option<&'static str>)> = cases
        .into_iter()
        .map(|(case_name, error, expected, canary)| {
            (case_name, error.to_string(), expected, canary)
        })
        .collect();

    // Assert
    for (case_name, actual, expected, canary) in rendered {
        assert_eq!(actual, expected, "display mismatch for {case_name}");
        if let Some(sentinel) = canary {
            assert!(!actual.contains(sentinel), "canary leaked for {case_name}");
        }
    }
} // display_renders_closed_spellings_and_never_interpolates_source_or_carried_text

/// Covers: PC-06@v2, BRANCH-ERROR-DEBUG
/// Contract: Debug on ClaimVerifierError renders member_id, unconsumed form descriptors, and cause without leaking raw secret bytes.
/// Arrange: an error holding a SingleUseWrapper filled with a distinctive 0xDE byte pattern and an error holding a ClaimVoucherProduct.
/// Act: format both errors via std::fmt::Debug.
/// Assert: Debug output names ClaimVerifierError, Attestor, form descriptor metadata, and cause while omitting raw secret byte representations.
#[test]
fn debug_renders_form_descriptors_without_leaking_secret_bytes() {
    // Arrange
    let proof_error = build_claim_verifier_error(ClaimVerifierErrorOverrides {
        unconsumed: Some(ClaimVerifierUnconsumedInput::VoucherRequest(Some(
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
                    secret_form: SecretFormDescriptor::VerificationSecret {
                        declared_byte_length: 32,
                    },
                }),
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(SecretFormDescriptor::VerificationSecret {
                            declared_byte_length: 32,
                        }),
                        secret_bytes: Some(vec![0xDE; 32]),
                    },
                ))),
            }),
        ))),
        ..Default::default()
    });
    let voucher_error = build_claim_verifier_error(ClaimVerifierErrorOverrides {
        unconsumed: Some(ClaimVerifierUnconsumedInput::VoucherVerification(Some(
            Box::new(build_claim_voucher_product(Default::default())),
        ))),
        ..Default::default()
    });

    // Act
    let proof_debug = format!("{proof_error:?}");
    let voucher_debug = format!("{voucher_error:?}");

    // Assert
    assert!(proof_debug.contains("ClaimVerifierError"));
    assert!(proof_debug.contains("Attestor"));
    assert!(proof_debug.contains("VerificationSecret"));
    assert!(proof_debug.contains("UnselectedIdentifier"));
    assert!(!proof_debug.contains("222, 222, 222"));
    assert!(!proof_debug.contains("dedede"));
    assert!(voucher_debug.contains("ClaimVerifierError"));
    assert!(voucher_debug.contains("Attestor"));
    assert!(voucher_debug.contains("BaseDualSigned"));
    assert!(voucher_debug.contains("UnselectedIdentifier"));
} // debug_renders_form_descriptors_without_leaking_secret_bytes
