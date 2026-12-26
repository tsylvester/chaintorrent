//! Unit tests for [`super::run_kem_consumer_contract`] and `test-support` closed-identifier spellings, `Display`, `Debug`, and `Error::source` diagnostics.

use std::error::Error;
use std::sync::Arc;

use protocol_products::credential_forms::IdentityScope;
use protocol_products::delivery_statements::DeliveryPurpose;

use crate::acceptance::KemCompositionRefusal;
use crate::declaration::{
    KemDeclarationError, KemIdentifier, KemInputSlot, KemOperation, KemOutputSlot,
    KemSupportedScopes,
};
use crate::error::{KemDisposition, KemError, KemUnconsumedInput, SampleKemMemberError};
use crate::port::{
    IKemPort, KemDecapsulateCallFuture, KemDecapsulateParams, KemDecapsulatePayload,
    KemEncapsulateCallFuture, KemEncapsulateParams, KemEncapsulatePayload, KemIssueCallFuture,
    KemIssueParams, KemIssuePayload, KemReissueCallFuture, KemReissueParams, KemReissuePayload,
    KemSetupCallFuture, KemSetupParams, KemSetupPayload,
};

use super::test::poll_ready;
use super::{
    DeterministicTestKemMember, KemConsumerContractCheck, KemConsumerContractDepsOverrides,
    KemConsumerContractError, KemConsumerContractFn, KemConsumerContractParamsOverrides,
    KemConsumerContractPayloadOverrides, KemConsumerContractSuccessReturnOverrides,
    KemContractCaseKind, KemContractRegressionCase, KemContractRegressionCaseOverrides,
    KemPortMember, KemProducerContractCheck, KemProducerContractDepsOverrides,
    KemProducerContractError, TestKemFaultMode, build_kem_consumer_contract_deps,
    build_kem_consumer_contract_params, build_kem_consumer_contract_payload,
    build_kem_consumer_contract_success_return, build_kem_contract_regression_case,
    build_kem_producer_contract_deps, mock_run_kem_consumer_contract, run_kem_consumer_contract,
};

struct PreEffectDispositionMember;

impl IKemPort for PreEffectDispositionMember {
    fn setup<'a>(&'a self, _p: KemSetupParams, _pl: KemSetupPayload) -> KemSetupCallFuture<'a> {
        Box::pin(std::future::ready(Err(KemError::from_pre_effect_member(
            SampleKemMemberError::InnerCollaboratorFailure,
            None,
        ))))
    }
    fn issue<'a>(&'a self, _p: KemIssueParams, pl: KemIssuePayload) -> KemIssueCallFuture<'a> {
        Box::pin(std::future::ready(Err(KemError::from_pre_effect_member(
            SampleKemMemberError::InnerCollaboratorFailure,
            Some(KemUnconsumedInput::IssuanceSecret(pl.input.issuance_secret)),
        ))))
    }
    fn reissue<'a>(
        &'a self,
        _p: KemReissueParams,
        pl: KemReissuePayload,
    ) -> KemReissueCallFuture<'a> {
        Box::pin(std::future::ready(Err(KemError::from_pre_effect_member(
            SampleKemMemberError::InnerCollaboratorFailure,
            Some(KemUnconsumedInput::Credential(pl.input.source_credential)),
        ))))
    }
    fn encapsulate<'a>(
        &'a self,
        _p: KemEncapsulateParams,
        _pl: KemEncapsulatePayload,
    ) -> KemEncapsulateCallFuture<'a> {
        Box::pin(std::future::ready(Err(KemError::from_pre_effect_member(
            SampleKemMemberError::InnerCollaboratorFailure,
            None,
        ))))
    }
    fn decapsulate<'a>(
        &'a self,
        _p: KemDecapsulateParams,
        _pl: KemDecapsulatePayload,
    ) -> KemDecapsulateCallFuture<'a> {
        Box::pin(std::future::ready(Err(KemError::from_pre_effect_member(
            SampleKemMemberError::InnerCollaboratorFailure,
            None,
        ))))
    }
}

/// Covers: CR-08@v3, BRANCH-CONSUMER-CONTRACT-ZERO-CASES-OR-OVERFLOW
/// Contract: run_kem_consumer_contract refuses zero cases_per_check and u32 execution counter overflow fail-closed.
/// Arrange: one KemConsumerContractParams with cases_per_check == 0 and one with cases_per_check == u32::MAX.
/// Act: invoke run_kem_consumer_contract on both parameter sets.
/// Assert: zero cases returns ZeroCasesRequested and u32::MAX across five checks returns ExecutionCountOverflow.
#[test]
fn consumer_contract_runner_refuses_zero_cases_and_overflow() {
    // Arrange
    let deps = build_kem_consumer_contract_deps(KemConsumerContractDepsOverrides::default());
    let zero_params = build_kem_consumer_contract_params(KemConsumerContractParamsOverrides {
        cases_per_check: Some(0),
        ..KemConsumerContractParamsOverrides::default()
    });
    let overflow_params = build_kem_consumer_contract_params(KemConsumerContractParamsOverrides {
        cases_per_check: Some(u32::MAX),
        ..KemConsumerContractParamsOverrides::default()
    });
    let payload =
        build_kem_consumer_contract_payload(KemConsumerContractPayloadOverrides::default());

    // Act
    let zero_err = poll_ready(run_kem_consumer_contract(
        &deps,
        zero_params,
        payload.clone(),
    ))
    .expect_err("zero cases_per_check must fail");
    let overflow_err = poll_ready(run_kem_consumer_contract(&deps, overflow_params, payload))
        .expect_err("u32::MAX * 5 checks must overflow u32 counter");

    // Assert
    assert_eq!(
        zero_err,
        KemConsumerContractError::ZeroCasesRequested {
            identifier: KemIdentifier::C12MpCat5,
        }
    );
    assert_eq!(
        overflow_err,
        KemConsumerContractError::ExecutionCountOverflow {
            identifier: KemIdentifier::C12MpCat5,
        }
    );
} // consumer_contract_runner_refuses_zero_cases_and_overflow

/// Covers: CD-08@v3, CR-08@v3, BRANCH-CONSUMER-CONTRACT-VIOLATION
/// Contract: run_kem_consumer_contract detects rejected accepted tuples, admitted unaccepted forms/bounds/malformed encodings, wrong failure dispositions, and dropped single-use inputs, shrinking and replaying persisted regressions.
/// Arrange: ReturnMemberValueRefusal, AdmitUnacceptedInput, DropSingleUseOnRefusal, and PreEffectDispositionMember wired on Bb1Bn254Arkworks under deterministic_seed 0x2468_1357 and persisted regression fixtures.
/// Act: execute run_kem_consumer_contract across seeded checks and targeted persisted regressions.
/// Assert: each fault equals its whole expected KemConsumerContractError (`AcceptedTupleRejected`, `UnacceptedFormOrGrantAdmitted`, `BoundExtremeViolation`, `MalformedOrCrossSlotMismatchAdmitted`, `UnexpectedFailureDisposition`, and `SingleUseInputNotRecoveredOnRefusal`) including minimized KemContractRegressionCase.
#[test]
fn consumer_contract_runner_detects_faults_shrinks_and_replays_persisted_regressions() {
    // Arrange
    let id = KemIdentifier::Bb1Bn254Arkworks;
    let decl = id.canonical_declaration().expect("canonical declaration");
    let params = build_kem_consumer_contract_params(KemConsumerContractParamsOverrides {
        declaration: Some(decl),
        cases_per_check: Some(1),
        deterministic_seed: Some(0x2468_1357_u64),
    });
    let empty_payload =
        build_kem_consumer_contract_payload(KemConsumerContractPayloadOverrides::default());

    let reject_deps = build_kem_consumer_contract_deps(KemConsumerContractDepsOverrides {
        member: Some(Arc::new(DeterministicTestKemMember::with_fault_mode(
            id,
            TestKemFaultMode::ReturnMemberValueRefusal,
        ))),
    });
    let admit_deps = build_kem_consumer_contract_deps(KemConsumerContractDepsOverrides {
        member: Some(Arc::new(DeterministicTestKemMember::with_fault_mode(
            id,
            TestKemFaultMode::AdmitUnacceptedInput,
        ))),
    });
    let drop_deps = build_kem_consumer_contract_deps(KemConsumerContractDepsOverrides {
        member: Some(Arc::new(DeterministicTestKemMember::with_fault_mode(
            id,
            TestKemFaultMode::DropSingleUseOnRefusal,
        ))),
    });
    let wrong_disp_member: KemPortMember = Arc::new(PreEffectDispositionMember);
    let wrong_disp_deps = build_kem_consumer_contract_deps(KemConsumerContractDepsOverrides {
        member: Some(wrong_disp_member),
    });
    let seeded_valid_plan = super::mock_malformed_generators::sample_strategy_at_step(
        super::arb_kem_stage_plan_params_for_member(id),
        0x2468_1357_u64,
        0,
    )
    .value;
    let seeded_unaccepted_plan = super::mock_malformed_generators::sample_strategy_at_step(
        super::arb_unaccepted_kem_stage_plan_params_for_member(id),
        0x2468_1357_u64,
        0,
    )
    .value;

    // Act
    let rejected_err = poll_ready(run_kem_consumer_contract(
        &reject_deps,
        params.clone(),
        empty_payload.clone(),
    ))
    .expect_err("ReturnMemberValueRefusal must fail AcceptedFormsAndRelatedTuplesSucceed");
    let admitted_grant_err = poll_ready(run_kem_consumer_contract(
        &admit_deps,
        params.clone(),
        empty_payload,
    ))
    .expect_err("AdmitUnacceptedInput must fail UnsupportedScopeAndEntitlementGrantRefused");
    let bound_err = poll_ready(run_kem_consumer_contract(
        &admit_deps,
        params.clone(),
        build_kem_consumer_contract_payload(KemConsumerContractPayloadOverrides {
            persisted_regressions: Some(vec![build_kem_contract_regression_case(
                KemContractRegressionCaseOverrides {
                    case_kind: Some(KemContractCaseKind::SingleUseWrapperByteBoundExtreme),
                    operation: Some(KemOperation::Issue),
                    identity_scope: Some(IdentityScope::Asset),
                    delivery_purpose: Some(Some(DeliveryPurpose::Mint)),
                    ..KemContractRegressionCaseOverrides::default()
                },
            )]),
        }),
    ))
    .expect_err("AdmitUnacceptedInput must fail SingleUseWrapperByteBoundExtreme");
    let mal_err = poll_ready(run_kem_consumer_contract(
        &admit_deps,
        params.clone(),
        build_kem_consumer_contract_payload(KemConsumerContractPayloadOverrides {
            persisted_regressions: Some(vec![build_kem_contract_regression_case(
                KemContractRegressionCaseOverrides {
                    case_kind: Some(KemContractCaseKind::MalformedProductEncoding),
                    operation: Some(KemOperation::Issue),
                    identity_scope: Some(IdentityScope::Asset),
                    delivery_purpose: Some(Some(DeliveryPurpose::Mint)),
                    ..KemContractRegressionCaseOverrides::default()
                },
            )]),
        }),
    ))
    .expect_err("AdmitUnacceptedInput must fail MalformedProductEncoding");
    let drop_err = poll_ready(run_kem_consumer_contract(
        &drop_deps,
        params.clone(),
        build_kem_consumer_contract_payload(KemConsumerContractPayloadOverrides {
            persisted_regressions: Some(vec![build_kem_contract_regression_case(
                KemContractRegressionCaseOverrides {
                    case_kind: Some(KemContractCaseKind::UnsupportedScopeOrEntitlementGrant),
                    operation: Some(KemOperation::Reissue),
                    identity_scope: Some(IdentityScope::Entitlement),
                    delivery_purpose: Some(Some(DeliveryPurpose::Grant)),
                    ..KemContractRegressionCaseOverrides::default()
                },
            )]),
        }),
    ))
    .expect_err("DropSingleUseOnRefusal must fail single-use recovery on CD-08 Entitlement Grant");
    let disp_err = poll_ready(run_kem_consumer_contract(
        &wrong_disp_deps,
        params,
        build_kem_consumer_contract_payload(KemConsumerContractPayloadOverrides {
            persisted_regressions: Some(vec![build_kem_contract_regression_case(
                KemContractRegressionCaseOverrides {
                    case_kind: Some(KemContractCaseKind::UnsupportedScopeOrEntitlementGrant),
                    operation: Some(KemOperation::Reissue),
                    identity_scope: Some(IdentityScope::Entitlement),
                    delivery_purpose: Some(Some(DeliveryPurpose::Grant)),
                    ..KemContractRegressionCaseOverrides::default()
                },
            )]),
        }),
    ))
    .expect_err("PreEffectFailure on negative refusal must fail UnexpectedFailureDisposition");

    // Assert
    assert_eq!(
        rejected_err,
        KemConsumerContractError::AcceptedTupleRejected {
            check: KemConsumerContractCheck::AcceptedFormsAndRelatedTuplesSucceed,
            disposition: KemDisposition::ValueRefusal,
            minimized_regression: Box::new(KemContractRegressionCase {
                case_kind: KemContractCaseKind::ValidLifecycleAndRelatedTuples,
                operation: seeded_valid_plan.operation,
                identity_scope: seeded_valid_plan.identity_scope,
                delivery_purpose: seeded_valid_plan.delivery_purpose,
                target_slot: None,
                sample_seed: 0x2468_1357_u64,
                shrink_step: 16,
            }),
        }
    );
    assert_eq!(
        admitted_grant_err,
        KemConsumerContractError::UnacceptedFormOrGrantAdmitted {
            check: KemConsumerContractCheck::UnsupportedScopeAndEntitlementGrantRefused,
            minimized_regression: Box::new(KemContractRegressionCase {
                case_kind: KemContractCaseKind::UnsupportedScopeOrEntitlementGrant,
                operation: seeded_unaccepted_plan.operation,
                identity_scope: seeded_unaccepted_plan.identity_scope,
                delivery_purpose: seeded_unaccepted_plan.delivery_purpose,
                target_slot: None,
                sample_seed: 0x2468_1357_u64,
                shrink_step: 16,
            }),
        }
    );
    assert_eq!(
        bound_err,
        KemConsumerContractError::BoundExtremeViolation {
            check: KemConsumerContractCheck::DeclaredByteBoundsEnforcedAtAndOutsideExtremes,
            minimized_regression: Box::new(KemContractRegressionCase {
                case_kind: KemContractCaseKind::SingleUseWrapperByteBoundExtreme,
                operation: KemOperation::Issue,
                identity_scope: IdentityScope::Asset,
                delivery_purpose: Some(DeliveryPurpose::Mint),
                target_slot: None,
                sample_seed: 0x4B45_4D5F_5345_4544_u64,
                shrink_step: 3,
            }),
        }
    );
    assert_eq!(
        mal_err,
        KemConsumerContractError::MalformedOrCrossSlotMismatchAdmitted {
            check: KemConsumerContractCheck::MalformedEncodingsAndCrossSlotMismatchesRefusedWithRecovery,
            minimized_regression: Box::new(KemContractRegressionCase {
                case_kind: KemContractCaseKind::MalformedProductEncoding,
                operation: KemOperation::Issue,
                identity_scope: IdentityScope::Asset,
                delivery_purpose: Some(DeliveryPurpose::Mint),
                target_slot: None,
                sample_seed: 0x4B45_4D5F_5345_4544_u64,
                shrink_step: 16,
            }),
        }
    );
    let expected_grant_regression = Box::new(KemContractRegressionCase {
        case_kind: KemContractCaseKind::UnsupportedScopeOrEntitlementGrant,
        operation: KemOperation::Reissue,
        identity_scope: IdentityScope::Entitlement,
        delivery_purpose: Some(DeliveryPurpose::Grant),
        target_slot: None,
        sample_seed: 0x4B45_4D5F_5345_4544_u64,
        shrink_step: 16,
    });
    assert_eq!(
        drop_err,
        KemConsumerContractError::SingleUseInputNotRecoveredOnRefusal {
            check: KemConsumerContractCheck::UnsupportedScopeAndEntitlementGrantRefused,
            operation: KemOperation::Reissue,
            minimized_regression: expected_grant_regression.clone(),
        }
    );
    assert_eq!(
        disp_err,
        KemConsumerContractError::UnexpectedFailureDisposition {
            check: KemConsumerContractCheck::UnsupportedScopeAndEntitlementGrantRefused,
            expected: KemDisposition::ValueRefusal,
            actual: KemDisposition::PreEffectFailure,
            minimized_regression: expected_grant_regression,
        }
    );
} // consumer_contract_runner_detects_faults_shrinks_and_replays_persisted_regressions

/// Covers: CD-08@v3, CR-08@v3, BRANCH-CONSUMER-CONTRACT-SUCCESS
/// Contract: run_kem_consumer_contract succeeds across all seven KemIdentifier::ALL members across persisted regressions and all five consumer contract checks.
/// Arrange: healthy DeterministicTestKemMember instances across all seven KemIdentifier::ALL variants and one persisted CD-08 Entitlement Grant regression fixture.
/// Act: invoke run_kem_consumer_contract on every member and verify mock_run_kem_consumer_contract satisfies KemConsumerContractFn.
/// Assert: every member resolves to Ok(KemConsumerContractSuccessReturn) with replayed_regressions == 1 and executed_cases == 1 + 5 * cases_per_check.
#[test]
fn consumer_contract_runner_succeeds_across_all_seven_kem_identifiers() {
    // Arrange
    let runner_fn: KemConsumerContractFn = run_kem_consumer_contract;
    let mock_fn: KemConsumerContractFn = mock_run_kem_consumer_contract;
    let reg = build_kem_contract_regression_case(KemContractRegressionCaseOverrides {
        case_kind: Some(KemContractCaseKind::UnsupportedScopeOrEntitlementGrant),
        operation: Some(KemOperation::Reissue),
        identity_scope: Some(IdentityScope::Entitlement),
        delivery_purpose: Some(Some(DeliveryPurpose::Grant)),
        ..KemContractRegressionCaseOverrides::default()
    });

    // Act
    let mut outcomes = Vec::with_capacity(KemIdentifier::ALL.len());
    for id in KemIdentifier::ALL {
        let decl = id.canonical_declaration().expect("canonical declaration");
        let deps = build_kem_consumer_contract_deps(KemConsumerContractDepsOverrides {
            member: Some(Arc::new(DeterministicTestKemMember::new(id))),
        });
        let params = build_kem_consumer_contract_params(KemConsumerContractParamsOverrides {
            declaration: Some(decl),
            cases_per_check: Some(3),
            deterministic_seed: Some(0x7777_8888_u64),
        });
        let payload = build_kem_consumer_contract_payload(KemConsumerContractPayloadOverrides {
            persisted_regressions: Some(vec![reg.clone()]),
        });
        let outcome =
            poll_ready(runner_fn(&deps, params, payload)).expect("healthy member passes consumer");
        outcomes.push((id, outcome));
    }
    let mock_res = poll_ready(mock_fn(
        &build_kem_consumer_contract_deps(KemConsumerContractDepsOverrides::default()),
        build_kem_consumer_contract_params(KemConsumerContractParamsOverrides::default()),
        build_kem_consumer_contract_payload(KemConsumerContractPayloadOverrides::default()),
    ))
    .expect("mock_run_kem_consumer_contract returns built default");

    // Assert
    for (id, outcome) in outcomes {
        assert_eq!(
            outcome,
            build_kem_consumer_contract_success_return(KemConsumerContractSuccessReturnOverrides {
                identifier: Some(id),
                replayed_regressions: Some(1),
                executed_cases: Some(16),
            })
        );
    }
    assert_eq!(mock_res.identifier, KemIdentifier::C12MpCat5);
} // consumer_contract_runner_succeeds_across_all_seven_kem_identifiers

/// Covers: CD-08@v3, CR-08@v3, BRANCH-TEST-SUPPORT-IDENTIFIER-SPELLING-DISPLAY-AND-ERROR-FMT
/// Contract: test-support closed identifiers map onto distinct canonical snake-case spellings via name() and Display, Deps Debug omits member internals, and contract errors format secret-free diagnostics while surfacing KemCompositionRefusal on AcceptanceComputationFailed::source.
/// Arrange: ALL slices of TestKemFaultMode, KemContractCaseKind, KemProducerContractCheck, and KemConsumerContractCheck, contract Deps structs, and every KemProducerContractError and KemConsumerContractError variant.
/// Act: inspect name(), Display, Debug, and std::error::Error::source across all variants.
/// Assert: every identifier spelling matches its canonical literal, Deps Debug hides member internals, Error::source returns Some(&refusal) solely on AcceptanceComputationFailed and None elsewhere, and Display renders canonical snake-case text.
#[test]
fn test_support_identifiers_deps_debug_and_contract_errors_format_secret_free_diagnostics() {
    // Arrange
    let prod_deps = build_kem_producer_contract_deps(KemProducerContractDepsOverrides::default());
    let cons_deps = build_kem_consumer_contract_deps(KemConsumerContractDepsOverrides::default());
    let refusal = KemCompositionRefusal::Declaration(
        KemDeclarationError::UnsupportedIdentityScopeForMember {
            identifier: KemIdentifier::C12MpCat5,
            attempted_scope: IdentityScope::Entitlement,
            supported_scopes: KemSupportedScopes::AssetOnly,
        },
    );
    let reg = Box::new(build_kem_contract_regression_case(
        KemContractRegressionCaseOverrides {
            target_slot: Some(Some(KemInputSlot::ParameterSet)),
            delivery_purpose: Some(Some(DeliveryPurpose::Mint)),
            ..KemContractRegressionCaseOverrides::default()
        },
    ));
    let prod_errors = [
        KemProducerContractError::ZeroCasesRequested {
            identifier: KemIdentifier::C12MpCat5,
        },
        KemProducerContractError::ExecutionCountOverflow {
            identifier: KemIdentifier::C12MpCat5,
        },
        KemProducerContractError::AcceptanceComputationFailed {
            check: KemProducerContractCheck::SetupEmitsConformingProducts,
            refusal: refusal.clone(),
        },
        KemProducerContractError::UnexpectedCallFailure {
            check: KemProducerContractCheck::SetupEmitsConformingProducts,
            disposition: KemDisposition::ValueRefusal,
            minimized_regression: reg.clone(),
        },
        KemProducerContractError::OutputReceiptConformanceFailed {
            check: KemProducerContractCheck::IssueEmitsConformingProductsAndRetainsSecret,
            output_slot: KemOutputSlot::IssuedCredential,
            minimized_regression: reg.clone(),
        },
        KemProducerContractError::CrossSlotProvenanceViolation {
            check: KemProducerContractCheck::ReissueEmitsConformingProductsAcrossUnboundedHops,
            output_slot: KemOutputSlot::ReissuedCredential,
            minimized_regression: reg.clone(),
        },
        KemProducerContractError::DecapsulatedKeyAgreementMismatch {
            check: KemProducerContractCheck::DecapsulateAgreesAcrossIssuedAndReissuedCredentials,
            minimized_regression: reg.clone(),
        },
    ];
    let cons_errors = [
        KemConsumerContractError::ZeroCasesRequested {
            identifier: KemIdentifier::DualC12Bls12_381,
        },
        KemConsumerContractError::ExecutionCountOverflow {
            identifier: KemIdentifier::DualC12Bls12_381,
        },
        KemConsumerContractError::AcceptedTupleRejected {
            check: KemConsumerContractCheck::AcceptedFormsAndRelatedTuplesSucceed,
            disposition: KemDisposition::ValueRefusal,
            minimized_regression: reg.clone(),
        },
        KemConsumerContractError::UnacceptedFormOrGrantAdmitted {
            check: KemConsumerContractCheck::UnsupportedScopeAndEntitlementGrantRefused,
            minimized_regression: reg.clone(),
        },
        KemConsumerContractError::BoundExtremeViolation {
            check: KemConsumerContractCheck::DeclaredByteBoundsEnforcedAtAndOutsideExtremes,
            minimized_regression: reg.clone(),
        },
        KemConsumerContractError::MalformedOrCrossSlotMismatchAdmitted {
            check: KemConsumerContractCheck::MalformedEncodingsAndCrossSlotMismatchesRefusedWithRecovery,
            minimized_regression: reg.clone(),
        },
        KemConsumerContractError::UnexpectedFailureDisposition {
            check: KemConsumerContractCheck::UnacceptedSlotDescriptorsRefusedWithRecovery,
            expected: KemDisposition::ValueRefusal,
            actual: KemDisposition::PreEffectFailure,
            minimized_regression: reg.clone(),
        },
        KemConsumerContractError::SingleUseInputNotRecoveredOnRefusal {
            check: KemConsumerContractCheck::UnsupportedScopeAndEntitlementGrantRefused,
            operation: KemOperation::Reissue,
            minimized_regression: reg,
        },
    ];

    // Act
    let fault_names = TestKemFaultMode::ALL.map(|m| m.to_string());
    let case_names = KemContractCaseKind::ALL.map(|k| k.to_string());
    let prod_check_names = KemProducerContractCheck::ALL.map(|c| c.to_string());
    let cons_check_names = KemConsumerContractCheck::ALL.map(|c| c.to_string());
    let prod_deps_dbg = format!("{prod_deps:?}");
    let cons_deps_dbg = format!("{cons_deps:?}");

    // Assert
    assert_eq!(
        fault_names,
        [
            "healthy",
            "return_member_value_refusal",
            "drop_single_use_on_refusal",
            "admit_unaccepted_input",
            "corrupt_emitted_output_form",
            "mismatch_decapsulated_key",
        ]
    );
    assert_eq!(
        case_names,
        [
            "valid_lifecycle_and_related_tuples",
            "unsupported_scope_or_entitlement_grant",
            "unaccepted_slot_descriptor",
            "single_use_wrapper_byte_bound_extreme",
            "malformed_product_encoding",
            "wrong_publisher_seed_material_kind",
            "cross_slot_parameter_set_digest_mismatch",
        ]
    );
    assert_eq!(
        prod_check_names,
        [
            "setup_emits_conforming_products",
            "issue_emits_conforming_products_and_retains_secret",
            "reissue_emits_conforming_products_across_unbounded_hops",
            "encapsulate_emits_supply_independent_capsule_and_key",
            "decapsulate_agrees_across_issued_and_reissued_credentials",
        ]
    );
    assert_eq!(
        cons_check_names,
        [
            "accepted_forms_and_related_tuples_succeed",
            "unsupported_scope_and_entitlement_grant_refused",
            "unaccepted_slot_descriptors_refused_with_recovery",
            "declared_byte_bounds_enforced_at_and_outside_extremes",
            "malformed_encodings_and_cross_slot_mismatches_refused_with_recovery",
        ]
    );
    assert!(!prod_deps_dbg.contains("DeterministicTestKemMember"));
    assert!(!cons_deps_dbg.contains("DeterministicTestKemMember"));
    for (idx, err) in prod_errors.iter().enumerate() {
        let msg = err.to_string();
        assert!(!msg.is_empty());
        assert!(!msg.contains("C12MpCat5"));
        if idx == 2 {
            assert_eq!(
                err.source()
                    .and_then(|s| s.downcast_ref::<KemCompositionRefusal>()),
                Some(&refusal)
            );
        } else {
            assert!(err.source().is_none());
        }
    }
    for err in &cons_errors {
        let msg = err.to_string();
        assert!(!msg.is_empty());
        assert!(!msg.contains("DualC12Bls12_381"));
        assert!(err.source().is_none());
    }
} // test_support_identifiers_deps_debug_and_contract_errors_format_secret_free_diagnostics
