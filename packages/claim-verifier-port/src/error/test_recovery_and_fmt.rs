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
    ClaimVerifierError, ClaimVerifierRecoveryAction, ClaimVerifierRefusalDetail,
    ClaimVerifierUnconsumedInput,
};
use super::mock::{
    ClaimVerifierErrorOverrides, ClaimVerifierMemberErrorConstructorParamsOverrides,
    build_claim_verifier_error, build_claim_verifier_member_error_constructor_params,
};
use super::test::StubMemberError;

/// Covers: PC-03, PC-04, PC-06, PC-07, XA-04, XA-11, X33, BRANCH-RECOVERY-SELECT-MEMBER, BRANCH-RECOVERY-CORRECT-REQUEST, BRANCH-RECOVERY-REQUEST-NEW-VOUCHER, BRANCH-RECOVERY-SUPPLY-NEW-PROOF, BRANCH-RECOVERY-RESTORE-AND-RESUBMIT
/// Contract: recovery_action maps every closed cause, slot relation, and unconsumed input combination to its declared safe ClaimVerifierRecoveryAction.
/// Arrange: 22 cases spanning all five recovery-action branches across UnselectedIdentifier, ReceiptFormRefusal, Declaration, all six SlotRelationRefusal variants, VoucherForms, and member ValueRefusal/PreEffectFailure across every unconsumed variant.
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
            "BRANCH-RECOVERY-CORRECT-REQUEST",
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
            "BRANCH-RECOVERY-CORRECT-REQUEST",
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
            "BRANCH-RECOVERY-CORRECT-REQUEST",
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
            "BRANCH-RECOVERY-CORRECT-REQUEST",
            build_claim_verifier_error(ClaimVerifierErrorOverrides {
                detail: Some(ClaimVerifierRefusalDetail::SlotRelationRefusal {
                    relation: ClaimVerifierSlotRelation::ClaimantDistinctFromRegistry,
                }),
                ..Default::default()
            }),
            ClaimVerifierRecoveryAction::CorrectRequest,
        ),
        (
            "member_value_refusal_key_query",
            "BRANCH-RECOVERY-CORRECT-REQUEST",
            ClaimVerifierError::value_refusal(
                build_claim_verifier_member_error_constructor_params(
                    Box::new(StubMemberError {
                        code: 400,
                        detail: "invalid key query filter",
                    }),
                    Default::default(),
                ),
            ),
            ClaimVerifierRecoveryAction::CorrectRequest,
        ),
        (
            "voucher_forms_error",
            "BRANCH-RECOVERY-REQUEST-NEW-VOUCHER",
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
            "BRANCH-RECOVERY-REQUEST-NEW-VOUCHER",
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
            "BRANCH-RECOVERY-REQUEST-NEW-VOUCHER",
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
            "BRANCH-RECOVERY-REQUEST-NEW-VOUCHER",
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
            "BRANCH-RECOVERY-REQUEST-NEW-VOUCHER",
            build_claim_verifier_error(ClaimVerifierErrorOverrides {
                detail: Some(ClaimVerifierRefusalDetail::SlotRelationRefusal {
                    relation: ClaimVerifierSlotRelation::ExplicitNonceDeduplication,
                }),
                ..Default::default()
            }),
            ClaimVerifierRecoveryAction::RequestNewVoucher,
        ),
        (
            "member_value_refusal_verify_some",
            "BRANCH-RECOVERY-REQUEST-NEW-VOUCHER",
            ClaimVerifierError::value_refusal(
                build_claim_verifier_member_error_constructor_params(
                    Box::new(StubMemberError {
                        code: 403,
                        detail: "revoked key",
                    }),
                    ClaimVerifierMemberErrorConstructorParamsOverrides {
                        unconsumed: Some(ClaimVerifierUnconsumedInput::VoucherVerification(Some(
                            Box::new(build_claim_voucher_product(Default::default())),
                        ))),
                        ..Default::default()
                    },
                ),
            ),
            ClaimVerifierRecoveryAction::RequestNewVoucher,
        ),
        (
            "member_value_refusal_verify_none",
            "BRANCH-RECOVERY-REQUEST-NEW-VOUCHER",
            ClaimVerifierError::value_refusal(
                build_claim_verifier_member_error_constructor_params(
                    Box::new(StubMemberError {
                        code: 409,
                        detail: "spent nonce",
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
            "member_pre_effect_verify_none",
            "BRANCH-RECOVERY-REQUEST-NEW-VOUCHER",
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
            "member_value_refusal_request_some",
            "BRANCH-RECOVERY-SUPPLY-NEW-PROOF",
            ClaimVerifierError::value_refusal(
                build_claim_verifier_member_error_constructor_params(
                    Box::new(StubMemberError {
                        code: 422,
                        detail: "proof rejected",
                    }),
                    ClaimVerifierMemberErrorConstructorParamsOverrides {
                        unconsumed: Some(ClaimVerifierUnconsumedInput::VoucherRequest(Some(
                            build_single_use_wrapper(Default::default()),
                        ))),
                        ..Default::default()
                    },
                ),
            ),
            ClaimVerifierRecoveryAction::SupplyNewProof,
        ),
        (
            "member_value_refusal_request_none",
            "BRANCH-RECOVERY-SUPPLY-NEW-PROOF",
            ClaimVerifierError::value_refusal(
                build_claim_verifier_member_error_constructor_params(
                    Box::new(StubMemberError {
                        code: 422,
                        detail: "proof rejected and dropped",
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
            "member_pre_effect_request_none",
            "BRANCH-RECOVERY-SUPPLY-NEW-PROOF",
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
            "BRANCH-RECOVERY-RESTORE-AND-RESUBMIT",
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
            "BRANCH-RECOVERY-RESTORE-AND-RESUBMIT",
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
            "BRANCH-RECOVERY-RESTORE-AND-RESUBMIT",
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

/// Covers: PC-06, XA-04, XA-11, BRANCH-ERROR-DISPLAY
/// Contract: Display renders closed spellings for member, operation, disposition, cause (including slot/relation spelling), and recovery action without interpolating member source text or carried Declaration/VoucherForms error text.
/// Arrange: errors spanning member value refusal, member pre-effect failure, and all five ClaimVerifierRefusalDetail variants with canary strings in member and carried errors.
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
            "member_value_refusal",
            ClaimVerifierError::value_refusal(
                build_claim_verifier_member_error_constructor_params(
                    Box::new(StubMemberError {
                        code: 422,
                        detail: member_canary,
                    }),
                    ClaimVerifierMemberErrorConstructorParamsOverrides {
                        unconsumed: Some(ClaimVerifierUnconsumedInput::VoucherRequest(Some(
                            build_single_use_wrapper(Default::default()),
                        ))),
                        ..Default::default()
                    },
                ),
            ),
            "claim_verifier member=attestor operation=request_voucher disposition=value_refusal cause=member_value_refusal recovery_action=supply_new_proof",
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

/// Covers: PC-06, BRANCH-ERROR-DEBUG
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
