//! Unit tests for `CipherProducerContractCheck`, `CipherConsumerContractCheck`, contract-error `Display`/`source`, `arb_related_cipher_call_sample*`, `run_cipher_producer_contract`, and `run_cipher_consumer_contract` (`CR-01`).

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;
use std::error::Error;

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::capsule_and_key_forms::{
    PieceGroupKeyFormDescriptor, PieceGroupKeyProductReceiptParams,
    SingleUsePieceGroupKeyProductReceiptParams,
};
use protocol_products::piece_geometry::{CounterLayout, DecodePieceGeometryReceiptParams};

use crate::acceptance::{
    AcceptCipherFormsDeps, AcceptCipherFormsParams, AcceptCipherFormsPayload, accept_cipher_forms,
};
use crate::declaration::{
    CipherDeclarationError, CipherIdentifier, CipherIvCustodyMode, CipherIvFormDescriptor,
    CipherIvReceiptParams, CipherIvSlotFormDescriptor, CipherKeyCustodyMode,
    CipherKeySlotFormDescriptor, CipherOperation, CipherPlanParams, CipherSliceFormDescriptor,
    CipherSliceReceiptParams,
};
use crate::error::{
    CipherDisposition, CipherError, CipherRecoveredSingleUseInputs, CipherRefusalKind,
    CipherValidErrorParams, CipherValueRefusalCause,
};
use crate::port::{CipherInvocationEnvelope, CipherIvSlotInput, CipherKeySlotInput};

use super::{
    CipherCallParams, CipherCallParamsOverrides, CipherConsumerContractCheck,
    CipherConsumerContractError, CipherConsumerContractParams,
    CipherConsumerContractParamsOverrides, CipherContractRegressionCaseOverrides,
    CipherProducerContractCheck, CipherProducerContractError, CipherProducerContractParams,
    CipherProducerContractParamsOverrides, RelatedCipherCallSampleOverrides,
    RelatedCipherCallSampleSpecOverrides, arb_related_cipher_call_sample,
    arb_related_cipher_call_sample_for_plan, arb_related_cipher_call_sample_spec,
    arb_related_cipher_call_sample_spec_for_plan, build_cipher_call_params,
    build_cipher_consumer_contract_params, build_cipher_contract_regression_case,
    build_cipher_producer_contract_params, build_related_cipher_call_sample,
    build_related_cipher_call_sample_spec,
};

/// Covers: CR-01@v2, BRANCH-CONTRACT-CHECK-SPELLING-AND-ORDER
/// Contract: `CipherProducerContractCheck` and `CipherConsumerContractCheck` map all closed variants in `ALL` to distinct canonical snake-case `name()` and `Display` spellings and order strictly ascending under `Ord`, alongside derived `Ord` on `CipherCallParams`, `CipherProducerContractParams`, and `CipherConsumerContractParams`.
/// Arrange: reversed `CipherProducerContractCheck::ALL` and `CipherConsumerContractCheck::ALL` inserted into `BTreeSet` collections, plus distinct pairs of `CipherCallParams`, `CipherProducerContractParams`, and `CipherConsumerContractParams`.
/// Act: collect `BTreeSet` elements, inspect `name()` and `to_string()` across all variants, and sort reversed parameter lists into `BTreeSet`.
/// Assert: both `BTreeSet` collections reproduce `ALL` in exact declaration order, all eight producer and eight consumer `name()` spellings are distinct and match `Display`, and derived `Ord` orders `Encrypt < Decrypt` and `proptest_cases: 4 < proptest_cases: 16`.
#[test]
fn contract_check_identifiers_and_params_expose_canonical_spellings_and_total_order() {
    // Arrange
    let reversed_producer: BTreeSet<CipherProducerContractCheck> =
        CipherProducerContractCheck::ALL.into_iter().rev().collect();
    let reversed_consumer: BTreeSet<CipherConsumerContractCheck> =
        CipherConsumerContractCheck::ALL.into_iter().rev().collect();
    let encrypt_call_params = build_cipher_call_params(CipherCallParamsOverrides {
        identifier: Some(CipherIdentifier::Aes256Ctr),
        plan_params: Some(CipherPlanParams {
            operation: CipherOperation::Encrypt,
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            iv_custody_mode: CipherIvCustodyMode::MultiUseDeployment,
            key_custody_mode: CipherKeyCustodyMode::MultiUseInMemory,
        }),
    });
    let decrypt_call_params = build_cipher_call_params(CipherCallParamsOverrides {
        identifier: Some(CipherIdentifier::Aes256Ctr),
        plan_params: Some(CipherPlanParams {
            operation: CipherOperation::Decrypt,
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            iv_custody_mode: CipherIvCustodyMode::MultiUseDeployment,
            key_custody_mode: CipherKeyCustodyMode::MultiUseInMemory,
        }),
    });
    let low_producer_params =
        build_cipher_producer_contract_params(CipherProducerContractParamsOverrides {
            identifier: Some(CipherIdentifier::Aes256Ctr),
            proptest_cases: Some(4),
        });
    let high_producer_params =
        build_cipher_producer_contract_params(CipherProducerContractParamsOverrides {
            identifier: Some(CipherIdentifier::Aes256Ctr),
            proptest_cases: Some(16),
        });
    let low_consumer_params =
        build_cipher_consumer_contract_params(CipherConsumerContractParamsOverrides {
            identifier: Some(CipherIdentifier::Aes256Ctr),
            proptest_cases: Some(4),
        });
    let high_consumer_params =
        build_cipher_consumer_contract_params(CipherConsumerContractParamsOverrides {
            identifier: Some(CipherIdentifier::Aes256Ctr),
            proptest_cases: Some(16),
        });

    // Act
    let ordered_producer: Vec<CipherProducerContractCheck> =
        reversed_producer.into_iter().collect();
    let ordered_consumer: Vec<CipherConsumerContractCheck> =
        reversed_consumer.into_iter().collect();
    let producer_names: BTreeSet<&'static str> = CipherProducerContractCheck::ALL
        .into_iter()
        .map(CipherProducerContractCheck::name)
        .collect();
    let consumer_names: BTreeSet<&'static str> = CipherConsumerContractCheck::ALL
        .into_iter()
        .map(CipherConsumerContractCheck::name)
        .collect();
    let call_param_set: Vec<CipherCallParams> = [decrypt_call_params, encrypt_call_params]
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let prod_param_set: Vec<CipherProducerContractParams> =
        [high_producer_params, low_producer_params]
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
    let cons_param_set: Vec<CipherConsumerContractParams> =
        [high_consumer_params, low_consumer_params]
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();

    // Assert
    assert_eq!(
        ordered_producer.as_slice(),
        &CipherProducerContractCheck::ALL
    );
    assert_eq!(
        ordered_consumer.as_slice(),
        &CipherConsumerContractCheck::ALL
    );
    assert_eq!(producer_names.len(), 8);
    assert_eq!(consumer_names.len(), 8);
    for check in CipherProducerContractCheck::ALL {
        assert_eq!(check.to_string(), check.name());
    }
    for check in CipherConsumerContractCheck::ALL {
        assert_eq!(check.to_string(), check.name());
    }
    assert_eq!(
        call_param_set,
        vec![encrypt_call_params, decrypt_call_params]
    );
    assert_eq!(
        prod_param_set,
        vec![low_producer_params, high_producer_params]
    );
    assert_eq!(
        cons_param_set,
        vec![low_consumer_params, high_consumer_params]
    );
} // contract_check_identifiers_and_params_expose_canonical_spellings_and_total_order

/// Covers: CR-01@v2, BRANCH-CONTRACT-ERROR-DISPLAY-AND-SOURCE
/// Contract: `CipherProducerContractError` and `CipherConsumerContractError` format canonical check, form-descriptor, disposition, refusal-kind, and secret-free spec metadata via `Display`, returning `Some(error)` from `Error::source` solely on carried callee-error arms (`UnexpectedCallRefusal`, `OutputReceiptDecodeFailed`, `AcceptedSampleRefused`) and `None` on all direct violation arms.
/// Arrange: all six `CipherProducerContractError` variants and all five `CipherConsumerContractError` variants constructed over a built `CipherContractRegressionCase`.
/// Act: render each error via `to_string()` and query `std::error::Error::source()`.
/// Assert: every rendered message contains its check `name()` and `aes_256_ctr` metadata, the three callee-error arms return `Some(_)` from `source()`, and all eight direct violation arms return `None`.
#[test]
fn contract_errors_format_secret_free_diagnostics_and_expose_callee_error_sources() {
    // Arrange
    let regression = Box::new(build_cipher_contract_regression_case(
        CipherContractRegressionCaseOverrides::default(),
    ));
    let sample_cipher_error = || {
        CipherError::from_valid(CipherValidErrorParams::ValueRefusal {
            cause: CipherValueRefusalCause::KeyPayloadMismatch,
            unconsumed_inputs: CipherRecoveredSingleUseInputs {
                piece_group_key: None,
                initialization_vector: None,
            },
        })
    };
    let producer_errors = vec![
        (
            true,
            CipherProducerContractCheck::MultiUseEncryptOutputConformance,
            CipherProducerContractError::UnexpectedCallRefusal {
                check: CipherProducerContractCheck::MultiUseEncryptOutputConformance,
                minimized_regression: regression.clone(),
                error: sample_cipher_error(),
            },
        ),
        (
            false,
            CipherProducerContractCheck::MultiUseDecryptOutputConformance,
            CipherProducerContractError::EmittedFormMismatch {
                check: CipherProducerContractCheck::MultiUseDecryptOutputConformance,
                minimized_regression: regression.clone(),
                expected_form: CipherSliceFormDescriptor::PlaintextSixtyFourIvSixtyFour,
                actual_form: CipherSliceFormDescriptor::CiphertextSixtyFourIvSixtyFour,
            },
        ),
        (
            true,
            CipherProducerContractCheck::SingleUseKeyEncryptCommit,
            CipherProducerContractError::OutputReceiptDecodeFailed {
                check: CipherProducerContractCheck::SingleUseKeyEncryptCommit,
                minimized_regression: regression.clone(),
                error: CipherDeclarationError::EmptyProductEncoding,
            },
        ),
        (
            false,
            CipherProducerContractCheck::SingleUseKeyDecryptCommit,
            CipherProducerContractError::InheritedMetadataOrLengthViolation {
                check: CipherProducerContractCheck::SingleUseKeyDecryptCommit,
                minimized_regression: regression.clone(),
                expected_byte_length: 32,
                actual_byte_length: 16,
            },
        ),
        (
            false,
            CipherProducerContractCheck::SingleUseBothEncryptCommit,
            CipherProducerContractError::SingleUseCommitOrCommittedIvViolation {
                check: CipherProducerContractCheck::SingleUseBothEncryptCommit,
                minimized_regression: regression.clone(),
                expected_key_commit: true,
                actual_key_commit: false,
                expected_iv_commit: true,
                actual_iv_commit: false,
            },
        ),
        (
            false,
            CipherProducerContractCheck::SeekableSubSliceConsistency,
            CipherProducerContractError::RoundTripOrSeekableMismatch {
                check: CipherProducerContractCheck::SeekableSubSliceConsistency,
                minimized_regression: regression.clone(),
                starting_block_index: 1,
                slice_byte_length: 16,
            },
        ),
    ];
    let consumer_errors = vec![
        (
            true,
            CipherConsumerContractCheck::AcceptedFormsAndExactBounds,
            CipherConsumerContractError::AcceptedSampleRefused {
                check: CipherConsumerContractCheck::AcceptedFormsAndExactBounds,
                minimized_regression: regression.clone(),
                error: sample_cipher_error(),
            },
        ),
        (
            false,
            CipherConsumerContractCheck::MalformedProductValueRefusal,
            CipherConsumerContractError::InvalidSampleAccepted {
                check: CipherConsumerContractCheck::MalformedProductValueRefusal,
                minimized_regression: regression.clone(),
                emitted_form: CipherSliceFormDescriptor::CiphertextSixtyFourIvSixtyFour,
            },
        ),
        (
            false,
            CipherConsumerContractCheck::UnacceptedDescriptorAndCustodyRefusal,
            CipherConsumerContractError::UnexpectedDisposition {
                check: CipherConsumerContractCheck::UnacceptedDescriptorAndCustodyRefusal,
                minimized_regression: regression.clone(),
                expected_disposition: CipherDisposition::ValueRefusal,
                actual_disposition: CipherDisposition::SettledPostEffectFailure,
            },
        ),
        (
            false,
            CipherConsumerContractCheck::ResumeByKeyEnvelopeRefusal,
            CipherConsumerContractError::UnexpectedRefusalKind {
                check: CipherConsumerContractCheck::ResumeByKeyEnvelopeRefusal,
                minimized_regression: regression.clone(),
                expected_refusal_kind: CipherRefusalKind::KeyPayloadMismatch,
                actual_refusal_kind: Some(CipherRefusalKind::UnselectedIdentifier),
            },
        ),
        (
            false,
            CipherConsumerContractCheck::SingleUsePreEffectMoveRecovery,
            CipherConsumerContractError::SingleUseRecoveryMismatch {
                check: CipherConsumerContractCheck::SingleUsePreEffectMoveRecovery,
                minimized_regression: regression,
                expected_key_form: Some(PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour),
                actual_key_form: None,
                expected_iv_form: Some(CipherIvFormDescriptor::SixtyFourBit),
                actual_iv_form: None,
            },
        ),
    ];

    struct RenderedContractErrorCase {
        check_name: &'static str,
        expects_source: bool,
        rendered_text: String,
        has_source: bool,
    }

    // Act
    let rendered_cases: Vec<RenderedContractErrorCase> = producer_errors
        .into_iter()
        .map(|(expects_source, check, err)| RenderedContractErrorCase {
            check_name: check.name(),
            expects_source,
            rendered_text: err.to_string(),
            has_source: err.source().is_some(),
        })
        .chain(
            consumer_errors
                .into_iter()
                .map(|(expects_source, check, err)| RenderedContractErrorCase {
                    check_name: check.name(),
                    expects_source,
                    rendered_text: err.to_string(),
                    has_source: err.source().is_some(),
                }),
        )
        .collect();

    // Assert
    for case in rendered_cases {
        assert!(
            case.rendered_text.contains(case.check_name),
            "check `{}` missing its name in `{}`",
            case.check_name,
            case.rendered_text
        );
        assert!(
            case.rendered_text.contains("aes_256_ctr"),
            "check `{}` missing member name in `{}`",
            case.check_name,
            case.rendered_text
        );
        assert_eq!(
            case.has_source, case.expects_source,
            "check `{}` Error::source presence mismatch",
            case.check_name
        );
    }
} // contract_errors_format_secret_free_diagnostics_and_expose_callee_error_sources

/// Covers: CR-01@v2, BRANCH-PROPTEST-RELATED-CALL-SAMPLE-BUILDERS
/// Contract: `build_related_cipher_call_sample_spec`, `build_related_cipher_call_sample`, `arb_related_cipher_call_sample_spec_for_plan`, `arb_related_cipher_call_sample_spec`, `arb_related_cipher_call_sample_for_plan`, and `arb_related_cipher_call_sample` emit cross-slot consistent four-slot call samples passing `accept_cipher_forms`, owning receipt decoders, and `validate_against_window`.
/// Arrange: deterministic ChaCha `TestRunner`, explicit `(Aes256Ctr, Encrypt, SingleUseAllocation, SingleUseMoveOnly)` `CipherCallParams`, and default built sample.
/// Act: draw 18 samples from each of the four `arb_related_cipher_call_sample*` strategies plus the default `build_related_cipher_call_sample`, run `accept_cipher_forms`, and decode every slot receipt.
/// Assert: 100% of drawn and built samples pass `accept_cipher_forms`, decode all four slots cleanly with matching `DeploymentId` and `GroupIndex`, and pass `CipherSliceView::validate_against_window`.
#[test]
fn proptest_related_call_sample_builders_emit_accepted_conformance_passing_four_slot_samples() {
    // Arrange
    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x53_u8; 32]),
    );
    let explicit_plan = CipherCallParams {
        identifier: CipherIdentifier::Aes256Ctr,
        plan_params: CipherPlanParams {
            operation: CipherOperation::Encrypt,
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            iv_custody_mode: CipherIvCustodyMode::SingleUseAllocation,
            key_custody_mode: CipherKeyCustodyMode::SingleUseMoveOnly,
        },
    };
    let built_default = build_related_cipher_call_sample(RelatedCipherCallSampleOverrides {
        spec: Some(build_related_cipher_call_sample_spec(
            RelatedCipherCallSampleSpecOverrides::default(),
        )),
        ..RelatedCipherCallSampleOverrides::default()
    });

    // Act
    let mut samples = vec![built_default];
    for _ in 0..18 {
        let spec_plan = arb_related_cipher_call_sample_spec_for_plan(explicit_plan)
            .new_tree(&mut runner)
            .expect("spec_for_plan tree")
            .current();
        samples.push(build_related_cipher_call_sample(
            RelatedCipherCallSampleOverrides {
                spec: Some(spec_plan),
                ..RelatedCipherCallSampleOverrides::default()
            },
        ));

        let spec_any = arb_related_cipher_call_sample_spec(CipherIdentifier::Aes256Ctr)
            .new_tree(&mut runner)
            .expect("spec tree")
            .current();
        samples.push(build_related_cipher_call_sample(
            RelatedCipherCallSampleOverrides {
                spec: Some(spec_any),
                ..RelatedCipherCallSampleOverrides::default()
            },
        ));

        samples.push(
            arb_related_cipher_call_sample_for_plan(explicit_plan)
                .new_tree(&mut runner)
                .expect("sample_for_plan tree")
                .current(),
        );
        samples.push(
            arb_related_cipher_call_sample(CipherIdentifier::Aes256Ctr)
                .new_tree(&mut runner)
                .expect("sample tree")
                .current(),
        );
    }

    // Assert
    for sample in samples {
        let fresh_opt = match sample.payload.envelope {
            CipherInvocationEnvelope::Fresh(boxed) => Some(*boxed),
            CipherInvocationEnvelope::ResumeByKey => None,
        };
        let input = fresh_opt.expect("generated samples are always Fresh");
        let (iv_slot_form, iv_form, declared_iv_su) = match &input.initialization_vector {
            CipherIvSlotInput::MultiUseDeployment(iv) => (
                CipherIvSlotFormDescriptor::resolve(
                    CipherIvCustodyMode::MultiUseDeployment,
                    iv.form_descriptor(),
                ),
                iv.form_descriptor(),
                None,
            ),
            CipherIvSlotInput::SingleUseAllocation(iv) => (
                CipherIvSlotFormDescriptor::resolve(
                    CipherIvCustodyMode::SingleUseAllocation,
                    iv.form_descriptor(),
                ),
                iv.form_descriptor(),
                Some(iv.single_use_form_descriptor()),
            ),
        };
        let (key_slot_form, key_form) = match &input.piece_group_key {
            CipherKeySlotInput::MultiUseInMemory(k) => (
                CipherKeySlotFormDescriptor::resolve(
                    CipherKeyCustodyMode::MultiUseInMemory,
                    k.form_descriptor(),
                ),
                k.form_descriptor(),
            ),
            CipherKeySlotInput::SingleUseMoveOnly(k) => (
                CipherKeySlotFormDescriptor::resolve(
                    CipherKeyCustodyMode::SingleUseMoveOnly,
                    k.form_descriptor(),
                ),
                k.form_descriptor(),
            ),
        };
        let accepted = accept_cipher_forms(
            &AcceptCipherFormsDeps::default(),
            AcceptCipherFormsParams {
                declaration: sample.params.identifier.declaration(),
                plan_params: sample.params.plan_params,
                suite_expectations: None,
            },
            AcceptCipherFormsPayload {
                piece_geometry_form: input.piece_geometry.form(),
                iv_slot_form,
                iv_form,
                declared_iv_single_use_form: declared_iv_su,
                key_slot_form,
                piece_group_key_form: key_form,
                declared_key_secret_form: None,
                declared_key_single_use_form: None,
                input_slice_form: input.input_slice.form_descriptor(),
                dag_provenance: None,
            },
        )
        .expect("every generated sample must pass accept_cipher_forms");

        let _geom_view = input
            .piece_geometry
            .decode_receipt(DecodePieceGeometryReceiptParams {
                accepted_form: accepted.accepted_piece_geometry_form,
            })
            .expect("geometry receipt decodes");
        let iv_view = match &input.initialization_vector {
            CipherIvSlotInput::MultiUseDeployment(iv) => iv
                .decode_receipt(CipherIvReceiptParams {
                    accepted_form: accepted.accepted_iv_form,
                })
                .expect("multi-use IV decodes"),
            CipherIvSlotInput::SingleUseAllocation(iv) => iv
                .decode_receipt(CipherIvReceiptParams {
                    accepted_form: accepted.accepted_iv_form,
                })
                .expect("single-use IV decodes"),
        };
        let key_view = match &input.piece_group_key {
            CipherKeySlotInput::MultiUseInMemory(k) => k
                .decode_receipt(PieceGroupKeyProductReceiptParams {
                    accepted_form: accepted.accepted_piece_group_key_form,
                })
                .expect("multi-use key decodes"),
            CipherKeySlotInput::SingleUseMoveOnly(k) => k
                .decode_receipt(SingleUsePieceGroupKeyProductReceiptParams {
                    accepted_form: accepted.accepted_piece_group_key_form,
                })
                .expect("single-use key decodes"),
        };
        let slice_view = input
            .input_slice
            .decode_receipt(CipherSliceReceiptParams {
                accepted_form: accepted.accepted_input_slice_form,
            })
            .expect("slice decodes");
        slice_view
            .validate_against_window(&sample.counter_window)
            .expect("slice agrees with counter window");
        assert_eq!(iv_view.deployment_id, key_view.deployment_id);
        assert_eq!(iv_view.deployment_id, slice_view.deployment_id);
        assert_eq!(key_view.group_index, slice_view.group_index);
    }
} // proptest_related_call_sample_builders_emit_accepted_conformance_passing_four_slot_samples
