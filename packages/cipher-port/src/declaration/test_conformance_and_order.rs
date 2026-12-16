//! Unit tests for `proptest` valid/malformed generators, `run_cipher_declaration_form_conformance`, and `PartialOrd`/`Ord` closed-set ordering (`CR-01`).

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::piece_geometry::CounterLayout;

use super::interface::{
    CipherCrashRepetitionBehavior, CipherCrossSlotRelation, CipherDeclarationConformanceCheck,
    CipherDeclarationConformanceError, CipherDeclarationConformanceSuccessReturn,
    CipherDeclarationDomain, CipherDeclarationError, CipherDeclarationInvariantViolation,
    CipherDeclarationProductSample, CipherDeclarationRegressionCase, CipherEffectPosture,
    CipherEncodingVersion, CipherIdentifier, CipherInheritedProperty, CipherInnerSelectionPolicy,
    CipherInputSlot, CipherIvCustodyMode, CipherIvFormDescriptor, CipherIvProduct,
    CipherIvReceiptParams, CipherIvSlotFormDescriptor, CipherKeyCustodyMode,
    CipherKeySlotFormDescriptor, CipherMemberDeclaration, CipherOperation,
    CipherOutputInheritanceRule, CipherOutputSlot, CipherPlanParams, CipherSliceFormDescriptor,
    CipherSlicePayloadKind, CipherSliceReceiptParams,
};
use super::mock::{
    CipherCounterWindowOverrides, CipherDeclarationConformanceDepsOverrides,
    CipherDeclarationConformanceParamsOverrides, CipherDeclarationConformancePayloadOverrides,
    CipherIvProductConstructorParamsOverrides, CipherMemberDeclarationConstructorParamsOverrides,
    CipherOutputInheritanceRuleOverrides, CipherPlanParamsOverrides,
    RelatedCipherWindowAndSliceSampleOverrides, arb_cipher_iv_product,
    arb_cipher_iv_product_for_form, arb_cipher_slice_product, arb_cipher_slice_product_for_form,
    arb_malformed_cipher_iv_product, arb_malformed_cipher_slice_product,
    arb_malformed_single_use_cipher_iv_product, arb_related_cipher_window_and_slice_sample,
    arb_single_use_cipher_iv_product, arb_single_use_cipher_iv_product_for_form,
    build_cipher_counter_window, build_cipher_declaration_conformance_deps,
    build_cipher_declaration_conformance_params, build_cipher_declaration_conformance_payload,
    build_cipher_iv_product, build_cipher_member_declaration, build_cipher_output_inheritance_rule,
    build_cipher_plan_params, build_related_cipher_window_and_slice_sample,
    mock_run_cipher_declaration_form_conformance, run_cipher_declaration_form_conformance,
};

/// Covers: CR-01, BRANCH-PROPTEST-VALID-FORM-AND-WINDOW-BUILDERS, BRANCH-PROPTEST-MALFORMED-ENCODING-GENERATORS
/// Contract: every valid `arb_*` strategy emits samples passing `decode_receipt`, `validate_against_window`, and `SingleUseCipherIvProduct::commit`, and every `arb_malformed_*` strategy emits samples refused by `decode_receipt`.
/// Arrange: deterministic ChaCha `TestRunner` over every `CipherIvFormDescriptor`, `CipherSliceFormDescriptor`, all-form union strategy, and `arb_related_cipher_window_and_slice_sample`.
/// Act: draw 12 seeded samples from each valid and malformed strategy and evaluate `decode_receipt`, `validate_against_window`, and `commit`.
/// Assert: 100% of valid samples decode and commit cleanly; 100% of malformed samples fail `decode_receipt`.
#[test]
fn proptest_valid_and_malformed_generators_satisfy_form_contracts() {
    // Arrange
    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x4B_u8; 32]),
    );

    // Act
    let mut valid_passed = 0_usize;
    let mut malformed_refused = 0_usize;

    for iv_form in CipherIvFormDescriptor::ALL {
        for _ in 0..12 {
            let valid_iv = arb_cipher_iv_product_for_form(iv_form)
                .new_tree(&mut runner)
                .expect("valid iv tree")
                .current();
            if valid_iv
                .decode_receipt(CipherIvReceiptParams {
                    accepted_form: iv_form,
                })
                .is_ok()
            {
                valid_passed += 1;
            }

            let malformed_iv = arb_malformed_cipher_iv_product(iv_form)
                .new_tree(&mut runner)
                .expect("malformed iv tree")
                .current();
            if malformed_iv
                .decode_receipt(CipherIvReceiptParams {
                    accepted_form: iv_form,
                })
                .is_err()
            {
                malformed_refused += 1;
            }

            let valid_su = arb_single_use_cipher_iv_product_for_form(iv_form)
                .new_tree(&mut runner)
                .expect("valid single-use iv tree")
                .current();
            let su_borrowed_ok = valid_su
                .decode_receipt(CipherIvReceiptParams {
                    accepted_form: iv_form,
                })
                .is_ok();
            let su_committed_ok = valid_su
                .commit(SingleUseCommitParams {
                    mode: SingleUseCommitMode::OutputEmission,
                })
                .is_ok();
            if su_borrowed_ok && su_committed_ok {
                valid_passed += 1;
            }

            let malformed_su = arb_malformed_single_use_cipher_iv_product(iv_form)
                .new_tree(&mut runner)
                .expect("malformed single-use iv tree")
                .current();
            if malformed_su
                .decode_receipt(CipherIvReceiptParams {
                    accepted_form: iv_form,
                })
                .is_err()
            {
                malformed_refused += 1;
            }
        }
    }

    for slice_form in CipherSliceFormDescriptor::ALL {
        for _ in 0..12 {
            let valid_slice = arb_cipher_slice_product_for_form(slice_form)
                .new_tree(&mut runner)
                .expect("valid slice tree")
                .current();
            if valid_slice
                .decode_receipt(CipherSliceReceiptParams {
                    accepted_form: slice_form,
                })
                .is_ok()
            {
                valid_passed += 1;
            }

            let malformed_slice = arb_malformed_cipher_slice_product(slice_form)
                .new_tree(&mut runner)
                .expect("malformed slice tree")
                .current();
            if malformed_slice
                .decode_receipt(CipherSliceReceiptParams {
                    accepted_form: slice_form,
                })
                .is_err()
            {
                malformed_refused += 1;
            }
        }
    }

    for _ in 0..12 {
        let any_iv = arb_cipher_iv_product()
            .new_tree(&mut runner)
            .expect("union iv tree")
            .current();
        let any_iv_form = any_iv.form_descriptor();
        if any_iv
            .decode_receipt(CipherIvReceiptParams {
                accepted_form: any_iv_form,
            })
            .is_ok()
        {
            valid_passed += 1;
        }

        let any_su = arb_single_use_cipher_iv_product()
            .new_tree(&mut runner)
            .expect("union single-use iv tree")
            .current();
        let any_su_form = any_su.form_descriptor();
        if any_su
            .decode_receipt(CipherIvReceiptParams {
                accepted_form: any_su_form,
            })
            .is_ok()
        {
            valid_passed += 1;
        }

        let any_slice = arb_cipher_slice_product()
            .new_tree(&mut runner)
            .expect("union slice tree")
            .current();
        let any_slice_form = any_slice.form_descriptor();
        if any_slice
            .decode_receipt(CipherSliceReceiptParams {
                accepted_form: any_slice_form,
            })
            .is_ok()
        {
            valid_passed += 1;
        }

        let related = arb_related_cipher_window_and_slice_sample()
            .new_tree(&mut runner)
            .expect("related sample tree")
            .current();
        let decoded = related
            .slice_product
            .decode_receipt(CipherSliceReceiptParams {
                accepted_form: related.slice_form,
            })
            .expect("related slice decodes");
        if decoded.validate_against_window(&related.window) == Ok(related.window) {
            valid_passed += 1;
        }
    }

    // Assert
    assert_eq!(valid_passed, 144);
    assert_eq!(malformed_refused, 96);
} // proptest_valid_and_malformed_generators_satisfy_form_contracts

/// Covers: CR-01, BRANCH-FORM-CONFORMANCE-RUNNER
/// Contract: `run_cipher_declaration_form_conformance` replays persisted `regression_cases` ahead of boundary fixtures and seeded `proptest` samples across all closed forms, returning `Ok` when valid samples round-trip and malformed samples fail, and returning `Err(CipherDeclarationConformanceError)` on corrupt valid, window-mismatched, or accepted malformed regressions.
/// Arrange: valid conformance runner params (`proptest_cases: 8`) with a persisted valid regression case, plus three failing regression payloads (`ValidSampleDecodeFailed`, `WindowConsistencyViolation`, `MalformedSampleAccepted`) and `mock_run_cipher_declaration_form_conformance`.
/// Act: invoke `run_cipher_declaration_form_conformance` on the valid payload and each failing regression payload, and call `mock_run_cipher_declaration_form_conformance`.
/// Assert: valid run verifies all regressions, boundary cases, and seeded cases (`cases_verified > 0`); failing payloads return their exact `CipherDeclarationConformanceError` variant; function mock returns `Ok`.
#[test]
fn form_conformance_runner_replays_regressions_and_verifies_all_product_forms() {
    // Arrange
    let deps = build_cipher_declaration_conformance_deps(CipherDeclarationConformanceDepsOverrides);
    let params =
        build_cipher_declaration_conformance_params(CipherDeclarationConformanceParamsOverrides {
            proptest_cases: Some(8),
            seed: Some([0x7A_u8; 32]),
        });
    let persisted_valid = CipherDeclarationRegressionCase {
        check: CipherDeclarationConformanceCheck::IvValidRoundTrip,
        sample: CipherDeclarationProductSample::CipherIv(build_cipher_iv_product(
            CipherIvProductConstructorParamsOverrides::default(),
        )),
    };
    let valid_payload = build_cipher_declaration_conformance_payload(
        CipherDeclarationConformancePayloadOverrides {
            regression_cases: Some(vec![persisted_valid]),
        },
    );

    let broken_valid_payload = build_cipher_declaration_conformance_payload(
        CipherDeclarationConformancePayloadOverrides {
            regression_cases: Some(vec![CipherDeclarationRegressionCase {
                check: CipherDeclarationConformanceCheck::IvValidRoundTrip,
                sample: CipherDeclarationProductSample::CipherIv(CipherIvProduct {
                    form_descriptor: CipherIvFormDescriptor::SixtyFourBit,
                    encoding: Vec::new(),
                }),
            }]),
        },
    );
    let mismatched_window_sample =
        build_related_cipher_window_and_slice_sample(RelatedCipherWindowAndSliceSampleOverrides {
            window: Some(build_cipher_counter_window(CipherCounterWindowOverrides {
                group_byte_offset: Some(16),
                ..CipherCounterWindowOverrides::default()
            })),
            slice_product: Some(super::mock::build_cipher_slice_product(
                super::mock::CipherSliceProductConstructorParamsOverrides::default(),
            )),
            ..RelatedCipherWindowAndSliceSampleOverrides::default()
        });
    let expected_window_sample = mismatched_window_sample.clone();
    let broken_window_payload = build_cipher_declaration_conformance_payload(
        CipherDeclarationConformancePayloadOverrides {
            regression_cases: Some(vec![CipherDeclarationRegressionCase {
                check: CipherDeclarationConformanceCheck::RelatedWindowAndSliceValid,
                sample: CipherDeclarationProductSample::RelatedWindowAndSlice(Box::new(
                    mismatched_window_sample,
                )),
            }]),
        },
    );
    let accepted_malformed_payload = build_cipher_declaration_conformance_payload(
        CipherDeclarationConformancePayloadOverrides {
            regression_cases: Some(vec![CipherDeclarationRegressionCase {
                check: CipherDeclarationConformanceCheck::IvMalformedRefusal,
                sample: CipherDeclarationProductSample::CipherIv(build_cipher_iv_product(
                    CipherIvProductConstructorParamsOverrides::default(),
                )),
            }]),
        },
    );

    // Act
    let ok_outcome = run_cipher_declaration_form_conformance(&deps, params, valid_payload)
        .expect("conformance runner passes across all closed forms");
    let decode_fail = run_cipher_declaration_form_conformance(&deps, params, broken_valid_payload);
    let window_fail = run_cipher_declaration_form_conformance(&deps, params, broken_window_payload);
    let malformed_accept_fail =
        run_cipher_declaration_form_conformance(&deps, params, accepted_malformed_payload);
    let mock_outcome = mock_run_cipher_declaration_form_conformance(
        &deps,
        params,
        build_cipher_declaration_conformance_payload(
            CipherDeclarationConformancePayloadOverrides::default(),
        ),
    );

    let expected_decode_err = CipherDeclarationConformanceError::ValidSampleDecodeFailed {
        check: CipherDeclarationConformanceCheck::IvValidRoundTrip,
        minimized_regression: Box::new(CipherDeclarationRegressionCase {
            check: CipherDeclarationConformanceCheck::IvValidRoundTrip,
            sample: CipherDeclarationProductSample::CipherIv(CipherIvProduct {
                form_descriptor: CipherIvFormDescriptor::SixtyFourBit,
                encoding: Vec::new(),
            }),
        }),
        error: CipherDeclarationError::EmptyProductEncoding,
    };
    let expected_window_err = CipherDeclarationConformanceError::WindowConsistencyViolation {
        check: CipherDeclarationConformanceCheck::RelatedWindowAndSliceValid,
        minimized_regression: Box::new(CipherDeclarationRegressionCase {
            check: CipherDeclarationConformanceCheck::RelatedWindowAndSliceValid,
            sample: CipherDeclarationProductSample::RelatedWindowAndSlice(Box::new(
                expected_window_sample,
            )),
        }),
        error: CipherDeclarationError::SliceWindowMismatch {
            expected_starting_block_index: 1,
            actual_starting_block_index: 0,
            expected_byte_length: 32,
            actual_byte_length: 32,
            expected_is_final: false,
            actual_is_final: false,
        },
    };
    let expected_malformed_err = CipherDeclarationConformanceError::MalformedSampleAccepted {
        check: CipherDeclarationConformanceCheck::IvMalformedRefusal,
        minimized_regression: Box::new(CipherDeclarationRegressionCase {
            check: CipherDeclarationConformanceCheck::IvMalformedRefusal,
            sample: CipherDeclarationProductSample::CipherIv(build_cipher_iv_product(
                CipherIvProductConstructorParamsOverrides::default(),
            )),
        }),
    };

    // Assert
    assert!(ok_outcome.cases_verified >= 1 + 18 + 8 * 17);
    assert_eq!(decode_fail, Err(expected_decode_err));
    assert_eq!(window_fail, Err(expected_window_err));
    assert_eq!(malformed_accept_fail, Err(expected_malformed_err));
    assert_eq!(
        mock_outcome,
        Ok(CipherDeclarationConformanceSuccessReturn { cases_verified: 1 })
    );
} // form_conformance_runner_replays_regressions_and_verifies_all_product_forms

/// Covers: CR-01, BRANCH-CLOSED-SET-ORDER
/// Contract: every closed-set enum in `declaration` orders strictly ascending across `ALL` and `wire_code`, collecting reversed `ALL` into `BTreeSet` reproduces `ALL`, and ordered structs (`CipherPlanParams`, `CipherOutputInheritanceRule`, `CipherMemberDeclaration`) order deterministically by field order.
/// Arrange: ALL slices of all fifteen closed identifiers, all four closed form descriptors, `CipherDeclarationConformanceCheck`, and ordered struct pairs differing in a single field.
/// Act: verify strict ascending `Ord` and `wire_code` order and `BTreeSet` round-trip on every `ALL` slice, and compare ordered struct pairs.
/// Assert: every `ALL` slice is strictly ascending under `Ord` and reproduces `ALL` from reversed `BTreeSet` insertion, and struct pairs order strictly by declared field order.
#[test]
fn closed_sets_and_ordered_records_obey_canonical_derived_total_order() {
    // Arrange
    fn is_strictly_ordered_closed_set<T: Copy + Ord>(
        all: &[T],
        wire_code: Option<fn(T) -> u8>,
    ) -> bool {
        for pair in all.windows(2) {
            if pair[0] >= pair[1] {
                return false;
            }
            if let Some(code_fn) = wire_code
                && code_fn(pair[0]) >= code_fn(pair[1])
            {
                return false;
            }
        }
        let from_reversed: Vec<T> = all
            .iter()
            .copied()
            .rev()
            .collect::<BTreeSet<T>>()
            .into_iter()
            .collect();
        from_reversed.as_slice() == all
    }

    let plan_enc: CipherPlanParams = build_cipher_plan_params(CipherPlanParamsOverrides {
        operation: Some(CipherOperation::Encrypt),
        ..CipherPlanParamsOverrides::default()
    });
    let plan_dec: CipherPlanParams = build_cipher_plan_params(CipherPlanParamsOverrides {
        operation: Some(CipherOperation::Decrypt),
        ..CipherPlanParamsOverrides::default()
    });
    let rule_a: CipherOutputInheritanceRule =
        build_cipher_output_inheritance_rule(CipherOutputInheritanceRuleOverrides {
            property: Some(CipherInheritedProperty::CounterLayout),
            ..CipherOutputInheritanceRuleOverrides::default()
        });
    let rule_b: CipherOutputInheritanceRule =
        build_cipher_output_inheritance_rule(CipherOutputInheritanceRuleOverrides {
            property: Some(CipherInheritedProperty::GroupSliceSpan),
            ..CipherOutputInheritanceRuleOverrides::default()
        });
    let decl_64: CipherMemberDeclaration =
        build_cipher_member_declaration(CipherMemberDeclarationConstructorParamsOverrides {
            counter_layout: Some(CounterLayout::SixtyFourIvSixtyFour),
            ..CipherMemberDeclarationConstructorParamsOverrides::default()
        });
    let decl_96: CipherMemberDeclaration =
        build_cipher_member_declaration(CipherMemberDeclarationConstructorParamsOverrides {
            counter_layout: Some(CounterLayout::NinetySixIvThirtyTwo),
            ..CipherMemberDeclarationConstructorParamsOverrides::default()
        });

    // Act
    let closed_set_checks = [
        is_strictly_ordered_closed_set(
            &CipherDeclarationDomain::ALL,
            Some(CipherDeclarationDomain::wire_code),
        ),
        is_strictly_ordered_closed_set(
            &CipherEncodingVersion::ALL,
            Some(CipherEncodingVersion::wire_code),
        ),
        is_strictly_ordered_closed_set(&CipherIdentifier::ALL, Some(CipherIdentifier::wire_code)),
        is_strictly_ordered_closed_set(&CipherOperation::ALL, Some(CipherOperation::wire_code)),
        is_strictly_ordered_closed_set(
            &CipherIvCustodyMode::ALL,
            Some(CipherIvCustodyMode::wire_code),
        ),
        is_strictly_ordered_closed_set(
            &CipherKeyCustodyMode::ALL,
            Some(CipherKeyCustodyMode::wire_code),
        ),
        is_strictly_ordered_closed_set(
            &CipherSlicePayloadKind::ALL,
            Some(CipherSlicePayloadKind::wire_code),
        ),
        is_strictly_ordered_closed_set(&CipherInputSlot::ALL, Some(CipherInputSlot::wire_code)),
        is_strictly_ordered_closed_set(&CipherOutputSlot::ALL, Some(CipherOutputSlot::wire_code)),
        is_strictly_ordered_closed_set(
            &CipherCrossSlotRelation::ALL,
            Some(CipherCrossSlotRelation::wire_code),
        ),
        is_strictly_ordered_closed_set(
            &CipherInheritedProperty::ALL,
            Some(CipherInheritedProperty::wire_code),
        ),
        is_strictly_ordered_closed_set(
            &CipherInnerSelectionPolicy::ALL,
            Some(CipherInnerSelectionPolicy::wire_code),
        ),
        is_strictly_ordered_closed_set(
            &CipherEffectPosture::ALL,
            Some(CipherEffectPosture::wire_code),
        ),
        is_strictly_ordered_closed_set(
            &CipherCrashRepetitionBehavior::ALL,
            Some(CipherCrashRepetitionBehavior::wire_code),
        ),
        is_strictly_ordered_closed_set(
            &CipherDeclarationInvariantViolation::ALL,
            Some(CipherDeclarationInvariantViolation::wire_code),
        ),
        is_strictly_ordered_closed_set(
            &CipherIvFormDescriptor::ALL,
            Some(CipherIvFormDescriptor::wire_code),
        ),
        is_strictly_ordered_closed_set(
            &CipherIvSlotFormDescriptor::ALL,
            Some(CipherIvSlotFormDescriptor::wire_code),
        ),
        is_strictly_ordered_closed_set(
            &CipherKeySlotFormDescriptor::ALL,
            Some(CipherKeySlotFormDescriptor::wire_code),
        ),
        is_strictly_ordered_closed_set(
            &CipherSliceFormDescriptor::ALL,
            Some(CipherSliceFormDescriptor::wire_code),
        ),
        is_strictly_ordered_closed_set(&CipherDeclarationConformanceCheck::ALL, None),
    ];
    let plan_ordered = plan_enc < plan_dec;
    let rule_ordered = rule_a < rule_b;
    let decl_ordered = decl_64 < decl_96;

    // Assert
    assert_eq!(closed_set_checks, [true; 20]);
    assert!(plan_ordered);
    assert!(rule_ordered);
    assert!(decl_ordered);
} // closed_sets_and_ordered_records_obey_canonical_derived_total_order
