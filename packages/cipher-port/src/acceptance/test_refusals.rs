//! Unit tests for `accept_cipher_forms` member-layout, compatibility-suite, slot-descriptor, wrapper-descriptor, and cross-slot DAG provenance refusals (`IC-05`, `CR-01`).

use std::collections::BTreeSet;

use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::compatibility_suite::{
    SuiteCanonicalCodecIdentifier, SuiteExtentWireWidthIdentifier,
};
use protocol_products::piece_geometry::{CounterLayout, ExtentWireWidth, PieceGeometryForm};

use crate::declaration::{
    CIPHER_IV_64_ENCODED_BYTES, CIPHER_IV_96_ENCODED_BYTES, CipherCrossSlotRelation,
    CipherIdentifier, CipherInputSlot, CipherIvCustodyMode, CipherIvFormDescriptor,
    CipherIvSlotFormDescriptor, CipherMemberDeclarationConstructorParamsOverrides, CipherOperation,
    CipherPlanParamsOverrides, build_cipher_member_declaration, build_cipher_plan_params,
};

use super::{
    AcceptCipherFormsDeps, AcceptCipherFormsDepsOverrides, AcceptCipherFormsParams,
    AcceptCipherFormsParamsOverrides, AcceptCipherFormsPayload, AcceptCipherFormsPayloadOverrides,
    AcceptCipherFormsReturn, CipherCompositionRefusal, CipherSuiteExpectationsOverrides,
    accept_cipher_forms, build_accept_cipher_forms_deps, build_accept_cipher_forms_params,
    build_accept_cipher_forms_payload, build_cipher_suite_expectations,
};

struct RefusalCase {
    name: &'static str,
    branch: &'static str,
    params: AcceptCipherFormsParams,
    payload: AcceptCipherFormsPayload,
    expected: CipherCompositionRefusal,
}

struct RefusalOutcome {
    name: &'static str,
    branch: &'static str,
    actual: AcceptCipherFormsReturn,
    expected: CipherCompositionRefusal,
}

fn run_refusal_cases(deps: &AcceptCipherFormsDeps, cases: Vec<RefusalCase>) -> Vec<RefusalOutcome> {
    cases
        .into_iter()
        .map(|case| RefusalOutcome {
            name: case.name,
            branch: case.branch,
            actual: accept_cipher_forms(deps, case.params, case.payload),
            expected: case.expected,
        })
        .collect()
}

fn assert_refusal_outcomes(outcomes: &[RefusalOutcome]) {
    for outcome in outcomes {
        assert_eq!(
            outcome.actual,
            Err(outcome.expected),
            "refusal case `{}` ({}) produced unexpected outcome",
            outcome.name,
            outcome.branch
        );
    }
}

/// Covers: IC-05, CR-01, BRANCH-ACCEPT-PLAN-LAYOUT-UNSUPPORTED, BRANCH-ACCEPT-SUITE-GEOMETRY-CODEC-CONFLICT, BRANCH-ACCEPT-SUITE-GEOMETRY-EXTENT-WIDTH-CONFLICT, BRANCH-ACCEPT-GEOMETRY-COUNTER-LAYOUT-CONFLICT, BRANCH-ACCEPT-GEOMETRY-FORM-UNACCEPTED
/// Contract: `accept_cipher_forms` refuses unsupported planned counter layouts, compatibility-suite geometry codec and extent-width conflicts, `PieceGeometry` counter-layout mismatches, and member-excluded `PieceGeometryForm` variants in deterministic order.
/// Arrange: table of 5 cases varying `plan_params.counter_layout`, `suite_expectations`, `payload.piece_geometry_form`, and `declaration.accepted_piece_geometry_forms` via builders.
/// Act: invoke `accept_cipher_forms` once per row.
/// Assert: each row returns `Err` matching its exact `CipherCompositionRefusal` variant.
#[test]
fn accept_cipher_forms_refuses_plan_layout_suite_expectations_and_geometry_slot_conflicts() {
    // Arrange
    let deps = build_accept_cipher_forms_deps(AcceptCipherFormsDepsOverrides::default());
    let default_geometry = PieceGeometryForm::FieldFrame {
        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
        extent_width: ExtentWireWidth::SixtyFour,
    };
    let evm_geometry_64 = PieceGeometryForm::EvmAbi {
        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
        extent_width: ExtentWireWidth::SixtyFour,
    };
    let layout_96_geometry = PieceGeometryForm::FieldFrame {
        counter_layout: CounterLayout::NinetySixIvThirtyTwo,
        extent_width: ExtentWireWidth::SixtyFour,
    };

    let cases = vec![
        RefusalCase {
            name: "plan_96_32_rejected_by_64_64_aes_256_ctr_member",
            branch: "BRANCH-ACCEPT-PLAN-LAYOUT-UNSUPPORTED",
            params: build_accept_cipher_forms_params(AcceptCipherFormsParamsOverrides {
                plan_params: Some(build_cipher_plan_params(CipherPlanParamsOverrides {
                    counter_layout: Some(CounterLayout::NinetySixIvThirtyTwo),
                    ..CipherPlanParamsOverrides::default()
                })),
                ..AcceptCipherFormsParamsOverrides::default()
            }),
            payload: build_accept_cipher_forms_payload(AcceptCipherFormsPayloadOverrides::default()),
            expected: CipherCompositionRefusal::PlanCounterLayoutUnsupportedByMember {
                member: CipherIdentifier::Aes256Ctr,
                declared_layout: CounterLayout::SixtyFourIvSixtyFour,
                planned_layout: CounterLayout::NinetySixIvThirtyTwo,
            },
        },
        RefusalCase {
            name: "suite_evm_abi_codec_conflicts_with_field_frame_geometry",
            branch: "BRANCH-ACCEPT-SUITE-GEOMETRY-CODEC-CONFLICT",
            params: build_accept_cipher_forms_params(AcceptCipherFormsParamsOverrides {
                suite_expectations: Some(Some(build_cipher_suite_expectations(
                    CipherSuiteExpectationsOverrides {
                        geometry_codec: Some(SuiteCanonicalCodecIdentifier::EvmAbi),
                        ..CipherSuiteExpectationsOverrides::default()
                    },
                ))),
                ..AcceptCipherFormsParamsOverrides::default()
            }),
            payload: build_accept_cipher_forms_payload(AcceptCipherFormsPayloadOverrides::default()),
            expected: CipherCompositionRefusal::SuiteGeometryCodecConflict {
                expected_codec: SuiteCanonicalCodecIdentifier::EvmAbi,
                actual_geometry_form: default_geometry,
            },
        },
        RefusalCase {
            name: "suite_uint256_extent_conflicts_with_uint64_geometry",
            branch: "BRANCH-ACCEPT-SUITE-GEOMETRY-EXTENT-WIDTH-CONFLICT",
            params: build_accept_cipher_forms_params(AcceptCipherFormsParamsOverrides {
                suite_expectations: Some(Some(build_cipher_suite_expectations(
                    CipherSuiteExpectationsOverrides {
                        geometry_extent_width: Some(SuiteExtentWireWidthIdentifier::TwoFiftySix),
                        ..CipherSuiteExpectationsOverrides::default()
                    },
                ))),
                ..AcceptCipherFormsParamsOverrides::default()
            }),
            payload: build_accept_cipher_forms_payload(AcceptCipherFormsPayloadOverrides::default()),
            expected: CipherCompositionRefusal::SuiteGeometryExtentWidthConflict {
                expected_extent_width: SuiteExtentWireWidthIdentifier::TwoFiftySix,
                actual_geometry_form: default_geometry,
            },
        },
        RefusalCase {
            name: "geometry_96_32_conflicts_with_64_64_plan_layout",
            branch: "BRANCH-ACCEPT-GEOMETRY-COUNTER-LAYOUT-CONFLICT",
            params: build_accept_cipher_forms_params(AcceptCipherFormsParamsOverrides::default()),
            payload: build_accept_cipher_forms_payload(AcceptCipherFormsPayloadOverrides {
                piece_geometry_form: Some(layout_96_geometry),
                ..AcceptCipherFormsPayloadOverrides::default()
            }),
            expected: CipherCompositionRefusal::SlotCounterLayoutConflict {
                slot: CipherInputSlot::PieceGeometry,
                relation: CipherCrossSlotRelation::UniformCounterLayout,
                expected_layout: CounterLayout::SixtyFourIvSixtyFour,
                actual_layout: CounterLayout::NinetySixIvThirtyTwo,
            },
        },
        RefusalCase {
            name: "member_excluding_evm_abi_geometry_refuses_evm_abi_form",
            branch: "BRANCH-ACCEPT-GEOMETRY-FORM-UNACCEPTED",
            params: build_accept_cipher_forms_params(AcceptCipherFormsParamsOverrides {
                declaration: Some(build_cipher_member_declaration(
                    CipherMemberDeclarationConstructorParamsOverrides {
                        accepted_piece_geometry_forms: Some(BTreeSet::from([default_geometry])),
                        ..CipherMemberDeclarationConstructorParamsOverrides::default()
                    },
                )),
                suite_expectations: Some(None),
                ..AcceptCipherFormsParamsOverrides::default()
            }),
            payload: build_accept_cipher_forms_payload(AcceptCipherFormsPayloadOverrides {
                piece_geometry_form: Some(evm_geometry_64),
                ..AcceptCipherFormsPayloadOverrides::default()
            }),
            expected: CipherCompositionRefusal::UnacceptedPieceGeometryForm {
                member: CipherIdentifier::Aes256Ctr,
                slot: CipherInputSlot::PieceGeometry,
                actual_form: evm_geometry_64,
            },
        },
    ];

    // Act
    let outcomes = run_refusal_cases(&deps, cases);

    // Assert
    assert_refusal_outcomes(&outcomes);
} // accept_cipher_forms_refuses_plan_layout_suite_expectations_and_geometry_slot_conflicts

/// Covers: IC-05, CR-01, BRANCH-ACCEPT-IV-CUSTODY-OPERATION-DISALLOWED, BRANCH-ACCEPT-IV-SLOT-DESCRIPTOR-DISAGREEMENT, BRANCH-ACCEPT-IV-COUNTER-LAYOUT-CONFLICT, BRANCH-ACCEPT-IV-CUSTODY-CONFLICT, BRANCH-ACCEPT-IV-SLOT-FORM-UNACCEPTED, BRANCH-ACCEPT-UNEXPECTED-SINGLE-USE-IV-WRAPPER, BRANCH-ACCEPT-MISSING-SINGLE-USE-IV-WRAPPER, BRANCH-ACCEPT-IV-SINGLE-USE-FORM-MISMATCH
/// Contract: `accept_cipher_forms` refuses `SingleUseAllocation` on `Decrypt`, `iv_slot_form`/`iv_form` disagreements, `InitializationVector` counter-layout and custody mismatches, unaccepted IV-slot forms, unexpected single-use IV wrappers under `MultiUseDeployment`, missing single-use IV wrappers under `SingleUseAllocation`, and mismatched single-use IV wrapper forms.
/// Arrange: table of 9 cases spanning every initialization-vector slot and single-use wrapper refusal condition.
/// Act: invoke `accept_cipher_forms` once per row.
/// Assert: each row returns `Err` matching its exact `CipherCompositionRefusal` variant.
#[test]
fn accept_cipher_forms_refuses_iv_operation_slot_custody_and_single_use_wrapper_conflicts() {
    // Arrange
    let deps = build_accept_cipher_forms_deps(AcceptCipherFormsDepsOverrides::default());
    let expected_iv_su = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PayloadCipherIv,
        declared_byte_length: CIPHER_IV_64_ENCODED_BYTES,
    };
    let wrong_material_iv_su = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: CIPHER_IV_64_ENCODED_BYTES,
    };
    let wrong_width_iv_su = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PayloadCipherIv,
        declared_byte_length: CIPHER_IV_96_ENCODED_BYTES,
    };

    let cases = vec![
        RefusalCase {
            name: "decrypt_disallows_single_use_iv_allocation",
            branch: "BRANCH-ACCEPT-IV-CUSTODY-OPERATION-DISALLOWED",
            params: build_accept_cipher_forms_params(AcceptCipherFormsParamsOverrides {
                plan_params: Some(build_cipher_plan_params(CipherPlanParamsOverrides {
                    operation: Some(CipherOperation::Decrypt),
                    iv_custody_mode: Some(CipherIvCustodyMode::SingleUseAllocation),
                    ..CipherPlanParamsOverrides::default()
                })),
                ..AcceptCipherFormsParamsOverrides::default()
            }),
            payload: build_accept_cipher_forms_payload(AcceptCipherFormsPayloadOverrides::default()),
            expected: CipherCompositionRefusal::IvCustodyUnsupportedForOperation {
                operation: CipherOperation::Decrypt,
                slot: CipherInputSlot::InitializationVector,
                relation: CipherCrossSlotRelation::IvCustodyMatchesPlanAndOperation,
                custody_mode: CipherIvCustodyMode::SingleUseAllocation,
            },
        },
        RefusalCase {
            name: "iv_slot_64_disagrees_with_96_bit_iv_form",
            branch: "BRANCH-ACCEPT-IV-SLOT-DESCRIPTOR-DISAGREEMENT",
            params: build_accept_cipher_forms_params(AcceptCipherFormsParamsOverrides::default()),
            payload: build_accept_cipher_forms_payload(AcceptCipherFormsPayloadOverrides {
                iv_slot_form: Some(CipherIvSlotFormDescriptor::MultiUseSixtyFourIvSixtyFour),
                iv_form: Some(CipherIvFormDescriptor::NinetySixBit),
                ..AcceptCipherFormsPayloadOverrides::default()
            }),
            expected: CipherCompositionRefusal::IvSlotDescriptorDisagreement {
                slot: CipherInputSlot::InitializationVector,
                iv_slot_form: CipherIvSlotFormDescriptor::MultiUseSixtyFourIvSixtyFour,
                iv_form: CipherIvFormDescriptor::NinetySixBit,
            },
        },
        RefusalCase {
            name: "iv_96_32_pair_conflicts_with_64_64_plan_layout",
            branch: "BRANCH-ACCEPT-IV-COUNTER-LAYOUT-CONFLICT",
            params: build_accept_cipher_forms_params(AcceptCipherFormsParamsOverrides::default()),
            payload: build_accept_cipher_forms_payload(AcceptCipherFormsPayloadOverrides {
                iv_slot_form: Some(CipherIvSlotFormDescriptor::MultiUseNinetySixIvThirtyTwo),
                iv_form: Some(CipherIvFormDescriptor::NinetySixBit),
                ..AcceptCipherFormsPayloadOverrides::default()
            }),
            expected: CipherCompositionRefusal::SlotCounterLayoutConflict {
                slot: CipherInputSlot::InitializationVector,
                relation: CipherCrossSlotRelation::UniformCounterLayout,
                expected_layout: CounterLayout::SixtyFourIvSixtyFour,
                actual_layout: CounterLayout::NinetySixIvThirtyTwo,
            },
        },
        RefusalCase {
            name: "single_use_iv_slot_conflicts_with_multi_use_plan",
            branch: "BRANCH-ACCEPT-IV-CUSTODY-CONFLICT",
            params: build_accept_cipher_forms_params(AcceptCipherFormsParamsOverrides::default()),
            payload: build_accept_cipher_forms_payload(AcceptCipherFormsPayloadOverrides {
                iv_slot_form: Some(CipherIvSlotFormDescriptor::SingleUseSixtyFourIvSixtyFour),
                ..AcceptCipherFormsPayloadOverrides::default()
            }),
            expected: CipherCompositionRefusal::IvCustodyConflict {
                slot: CipherInputSlot::InitializationVector,
                relation: CipherCrossSlotRelation::IvCustodyMatchesPlanAndOperation,
                expected_custody: CipherIvCustodyMode::MultiUseDeployment,
                actual_custody: CipherIvCustodyMode::SingleUseAllocation,
            },
        },
        RefusalCase {
            name: "member_excluding_single_use_encrypt_iv_refuses_slot_form",
            branch: "BRANCH-ACCEPT-IV-SLOT-FORM-UNACCEPTED",
            params: build_accept_cipher_forms_params(AcceptCipherFormsParamsOverrides {
                declaration: Some(build_cipher_member_declaration(
                    CipherMemberDeclarationConstructorParamsOverrides {
                        accepted_encrypt_iv_slot_forms: Some(BTreeSet::from([
                            CipherIvSlotFormDescriptor::MultiUseSixtyFourIvSixtyFour,
                        ])),
                        ..CipherMemberDeclarationConstructorParamsOverrides::default()
                    },
                )),
                plan_params: Some(build_cipher_plan_params(CipherPlanParamsOverrides {
                    operation: Some(CipherOperation::Encrypt),
                    iv_custody_mode: Some(CipherIvCustodyMode::SingleUseAllocation),
                    ..CipherPlanParamsOverrides::default()
                })),
                ..AcceptCipherFormsParamsOverrides::default()
            }),
            payload: build_accept_cipher_forms_payload(AcceptCipherFormsPayloadOverrides {
                iv_slot_form: Some(CipherIvSlotFormDescriptor::SingleUseSixtyFourIvSixtyFour),
                declared_iv_single_use_form: Some(Some(expected_iv_su)),
                ..AcceptCipherFormsPayloadOverrides::default()
            }),
            expected: CipherCompositionRefusal::UnacceptedIvSlotForm {
                member: CipherIdentifier::Aes256Ctr,
                operation: CipherOperation::Encrypt,
                slot: CipherInputSlot::InitializationVector,
                actual_form: CipherIvSlotFormDescriptor::SingleUseSixtyFourIvSixtyFour,
            },
        },
        RefusalCase {
            name: "multi_use_iv_plan_refuses_declared_single_use_wrapper",
            branch: "BRANCH-ACCEPT-UNEXPECTED-SINGLE-USE-IV-WRAPPER",
            params: build_accept_cipher_forms_params(AcceptCipherFormsParamsOverrides::default()),
            payload: build_accept_cipher_forms_payload(AcceptCipherFormsPayloadOverrides {
                declared_iv_single_use_form: Some(Some(expected_iv_su)),
                ..AcceptCipherFormsPayloadOverrides::default()
            }),
            expected: CipherCompositionRefusal::UnexpectedSingleUseIvWrapper {
                slot: CipherInputSlot::InitializationVector,
                custody_mode: CipherIvCustodyMode::MultiUseDeployment,
                actual_single_use_form: expected_iv_su,
            },
        },
        RefusalCase {
            name: "single_use_iv_plan_refuses_missing_single_use_wrapper",
            branch: "BRANCH-ACCEPT-MISSING-SINGLE-USE-IV-WRAPPER",
            params: build_accept_cipher_forms_params(AcceptCipherFormsParamsOverrides {
                plan_params: Some(build_cipher_plan_params(CipherPlanParamsOverrides {
                    operation: Some(CipherOperation::Encrypt),
                    iv_custody_mode: Some(CipherIvCustodyMode::SingleUseAllocation),
                    ..CipherPlanParamsOverrides::default()
                })),
                ..AcceptCipherFormsParamsOverrides::default()
            }),
            payload: build_accept_cipher_forms_payload(AcceptCipherFormsPayloadOverrides {
                iv_slot_form: Some(CipherIvSlotFormDescriptor::SingleUseSixtyFourIvSixtyFour),
                declared_iv_single_use_form: Some(None),
                ..AcceptCipherFormsPayloadOverrides::default()
            }),
            expected: CipherCompositionRefusal::MissingSingleUseIvWrapper {
                slot: CipherInputSlot::InitializationVector,
                custody_mode: CipherIvCustodyMode::SingleUseAllocation,
                expected_single_use_form: expected_iv_su,
            },
        },
        RefusalCase {
            name: "single_use_iv_plan_refuses_non_payload_cipher_iv_material",
            branch: "BRANCH-ACCEPT-IV-SINGLE-USE-FORM-MISMATCH",
            params: build_accept_cipher_forms_params(AcceptCipherFormsParamsOverrides {
                plan_params: Some(build_cipher_plan_params(CipherPlanParamsOverrides {
                    operation: Some(CipherOperation::Encrypt),
                    iv_custody_mode: Some(CipherIvCustodyMode::SingleUseAllocation),
                    ..CipherPlanParamsOverrides::default()
                })),
                ..AcceptCipherFormsParamsOverrides::default()
            }),
            payload: build_accept_cipher_forms_payload(AcceptCipherFormsPayloadOverrides {
                iv_slot_form: Some(CipherIvSlotFormDescriptor::SingleUseSixtyFourIvSixtyFour),
                declared_iv_single_use_form: Some(Some(wrong_material_iv_su)),
                ..AcceptCipherFormsPayloadOverrides::default()
            }),
            expected: CipherCompositionRefusal::IvSingleUseWrapperFormMismatch {
                slot: CipherInputSlot::InitializationVector,
                expected_single_use_form: expected_iv_su,
                actual_single_use_form: wrong_material_iv_su,
            },
        },
        RefusalCase {
            name: "single_use_iv_plan_refuses_wrong_encoded_byte_length",
            branch: "BRANCH-ACCEPT-IV-SINGLE-USE-FORM-MISMATCH",
            params: build_accept_cipher_forms_params(AcceptCipherFormsParamsOverrides {
                plan_params: Some(build_cipher_plan_params(CipherPlanParamsOverrides {
                    operation: Some(CipherOperation::Encrypt),
                    iv_custody_mode: Some(CipherIvCustodyMode::SingleUseAllocation),
                    ..CipherPlanParamsOverrides::default()
                })),
                ..AcceptCipherFormsParamsOverrides::default()
            }),
            payload: build_accept_cipher_forms_payload(AcceptCipherFormsPayloadOverrides {
                iv_slot_form: Some(CipherIvSlotFormDescriptor::SingleUseSixtyFourIvSixtyFour),
                declared_iv_single_use_form: Some(Some(wrong_width_iv_su)),
                ..AcceptCipherFormsPayloadOverrides::default()
            }),
            expected: CipherCompositionRefusal::IvSingleUseWrapperFormMismatch {
                slot: CipherInputSlot::InitializationVector,
                expected_single_use_form: expected_iv_su,
                actual_single_use_form: wrong_width_iv_su,
            },
        },
    ];

    // Act
    let outcomes = run_refusal_cases(&deps, cases);

    // Assert
    assert_refusal_outcomes(&outcomes);
} // accept_cipher_forms_refuses_iv_operation_slot_custody_and_single_use_wrapper_conflicts
