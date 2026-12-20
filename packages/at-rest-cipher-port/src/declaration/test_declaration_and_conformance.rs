//! Unit tests for `AtRestCipherPlanParams`, `AtRestInputSlotForms`, `AtRestCipherDeclaration`, `proptest` strategies, and `run_at_rest_cipher_declaration_conformance`.

use std::collections::BTreeSet;

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

use super::mock_products::{default_ciphertext_form, default_erasure_receipt_form};
use super::{
    AtRestAssociatedDataContext, AtRestCanonicalDeclarationParamsOverrides,
    AtRestCipherDeclaration, AtRestCipherDeclarationConstructorParamsOverrides,
    AtRestCipherDeclarationError, AtRestCipherFinalityMode, AtRestCipherIdentifier,
    AtRestCipherOperation, AtRestCipherPlanParamsOverrides, AtRestContextFormDescriptor,
    AtRestContextReceiptParams, AtRestCrashRepetitionPolicy, AtRestCustodyPurpose,
    AtRestDeclarationConformanceCheck, AtRestDeclarationConformanceError,
    AtRestDeclarationConformanceParamsOverrides, AtRestDeclarationConformancePayloadOverrides,
    AtRestDeclarationProductSample, AtRestDeclarationRegressionCase, AtRestInnerDependencyKind,
    AtRestInputSlotForms, AtRestKeyBindingMode, AtRestPlaintextTargetKind, DeviceCustodyRole,
    MAX_AT_REST_PLAINTEXT_BYTES, MAX_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES,
    MIN_AT_REST_PLAINTEXT_BYTES, arb_admitted_custody_subject_for_context_form,
    arb_at_rest_associated_data_context, arb_at_rest_ciphertext_product,
    arb_at_rest_erasure_receipt_product, arb_malformed_at_rest_associated_data_context,
    arb_malformed_at_rest_ciphertext_product, arb_malformed_at_rest_erasure_receipt_product,
    build_at_rest_canonical_declaration_params,
    build_at_rest_cipher_declaration_constructor_params, build_at_rest_cipher_plan_params,
    build_at_rest_declaration_conformance_deps, build_at_rest_declaration_conformance_params,
    build_at_rest_declaration_conformance_payload, build_at_rest_erase_input_slots,
    build_at_rest_open_input_slots, build_at_rest_seal_input_slots,
    mock_run_at_rest_cipher_declaration_conformance, run_at_rest_cipher_declaration_conformance,
};

/// Covers: CR-07@v4, IW-05@v4, BRANCH-PLAN-PARAMS-VALIDATE-INVALID, BRANCH-PLAN-PARAMS-AND-SLOTS-VALID
/// Contract: AtRestCipherPlanParams::validate refuses inconsistent key_binding_mode and device_role configurations, admits consistent parameters across all purposes, and AtRestInputSlotForms projects operation and context_form.
/// Arrange: invalid plan params (wrong key binding, PairwiseReaderSync with Root, HolderKeyring with None, InFlightLease with Some(Root)) alongside valid plan params and Seal/Open/Erase input slot envelopes.
/// Act: evaluate AtRestCipherPlanParams::validate and AtRestInputSlotForms::operation / context_form.
/// Assert: invalid configurations return InvalidPlanKeyBindingForPurpose or DeviceRoleMismatch, valid params return Ok(self), and slot envelopes project exact operations and context forms.
#[test]
fn plan_params_and_input_slot_forms_validate_and_project_accurately() {
    // Arrange
    let invalid_plan_cases = [
        (
            "wrong_key_binding",
            build_at_rest_cipher_plan_params(AtRestCipherPlanParamsOverrides {
                purpose: Some(AtRestCustodyPurpose::HolderKeyring),
                key_binding_mode: Some(AtRestKeyBindingMode::PairwiseSessionDerived),
                ..Default::default()
            }),
            AtRestCipherDeclarationError::InvalidPlanKeyBindingForPurpose {
                purpose: AtRestCustodyPurpose::HolderKeyring,
                key_binding_mode: AtRestKeyBindingMode::PairwiseSessionDerived,
            },
        ),
        (
            "pairwise_root_role",
            build_at_rest_cipher_plan_params(AtRestCipherPlanParamsOverrides {
                purpose: Some(AtRestCustodyPurpose::PairwiseReaderSync),
                device_role: Some(Some(DeviceCustodyRole::Root)),
                ..Default::default()
            }),
            AtRestCipherDeclarationError::DeviceRoleMismatch {
                expected_role: Some(DeviceCustodyRole::Reader),
                actual_role: Some(DeviceCustodyRole::Root),
            },
        ),
        (
            "keyring_missing_role",
            build_at_rest_cipher_plan_params(AtRestCipherPlanParamsOverrides {
                purpose: Some(AtRestCustodyPurpose::HolderKeyring),
                device_role: Some(None),
                ..Default::default()
            }),
            AtRestCipherDeclarationError::DeviceRoleMismatch {
                expected_role: Some(DeviceCustodyRole::Root),
                actual_role: None,
            },
        ),
        (
            "lease_unexpected_role",
            build_at_rest_cipher_plan_params(AtRestCipherPlanParamsOverrides {
                purpose: Some(AtRestCustodyPurpose::InFlightLease),
                device_role: Some(Some(DeviceCustodyRole::Root)),
                ..Default::default()
            }),
            AtRestCipherDeclarationError::DeviceRoleMismatch {
                expected_role: None,
                actual_role: Some(DeviceCustodyRole::Root),
            },
        ),
    ];
    let valid_pairwise = build_at_rest_cipher_plan_params(AtRestCipherPlanParamsOverrides {
        purpose: Some(AtRestCustodyPurpose::PairwiseReaderSync),
        ..Default::default()
    });
    let seal_slots = AtRestInputSlotForms::Seal(build_at_rest_seal_input_slots(Default::default()));
    let open_slots = AtRestInputSlotForms::Open(build_at_rest_open_input_slots(Default::default()));
    let erase_slots =
        AtRestInputSlotForms::Erase(build_at_rest_erase_input_slots(Default::default()));

    // Act
    let invalid_outcomes: Vec<_> = invalid_plan_cases
        .into_iter()
        .map(|(name, params, expected)| (name, params.validate(), expected))
        .collect();
    let pairwise_ok = valid_pairwise.validate();

    // Assert
    for (case_name, outcome, expected) in invalid_outcomes {
        assert_eq!(outcome, Err(expected), "case {case_name}");
    }
    assert_eq!(pairwise_ok, Ok(valid_pairwise));
    assert_eq!(seal_slots.operation(), AtRestCipherOperation::Seal);
    assert_eq!(open_slots.operation(), AtRestCipherOperation::Open);
    assert_eq!(erase_slots.operation(), AtRestCipherOperation::Erase);
    assert_eq!(
        seal_slots.context_form(),
        AtRestContextFormDescriptor::HolderKeyringRootEvm
    );
} // plan_params_and_input_slot_forms_validate_and_project_accurately

/// Covers: CR-07@v4, IW-05@v4, BRANCH-DECLARATION-TRY-NEW-INVALID, BRANCH-DECLARATION-TRY-NEW-AND-CANONICAL-VALID@v3
/// Contract: AtRestCipherDeclaration::try_new refuses non-cohesive operations, empty context/target sets, always-memory-only targets, out-of-bounds ceilings, missing slot relations, and inconsistent finality settings while accepting any BTreeSet<AtRestInnerDependencyKind>, and canonical_for_member infallibly builds the validated Aes256Gcm declaration with {ProcessEntropy, ProcessClock}.
/// Arrange: seven invalid AtRestCipherDeclarationConstructorParams variations, valid parameter sets spanning empty, single-element, and full AtRestInnerDependencyKind sets, and canonical_for_member(AtRestCanonicalDeclarationParams { identifier: Aes256Gcm }).
/// Act: evaluate AtRestCipherDeclaration::try_new on invalid and valid inner-dependency sets and canonical_for_member on Aes256Gcm.
/// Assert: each invalid parameter set returns its exact refusal variant, try_new accepts every BTreeSet<AtRestInnerDependencyKind> subset (with default builder matching canonical_for_member), and canonical Aes256Gcm declaration exposes cohesive non-memory-only properties and {ProcessEntropy, ProcessClock} declared_inner_dependencies.
#[test]
fn declaration_try_new_and_canonical_enforce_cohesiveness_memory_only_exclusion_and_finality() {
    // Arrange
    let invalid_cases = [
        (
            "non_cohesive_operations",
            build_at_rest_cipher_declaration_constructor_params(
                AtRestCipherDeclarationConstructorParamsOverrides {
                    accepted_operations: Some(BTreeSet::from([AtRestCipherOperation::Seal])),
                    ..Default::default()
                },
            ),
            AtRestCipherDeclarationError::NonCohesiveDeclaredOperations,
        ),
        (
            "empty_context_forms",
            build_at_rest_cipher_declaration_constructor_params(
                AtRestCipherDeclarationConstructorParamsOverrides {
                    accepted_context_forms: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            AtRestCipherDeclarationError::EmptyAcceptedContextForms,
        ),
        (
            "empty_plaintext_targets",
            build_at_rest_cipher_declaration_constructor_params(
                AtRestCipherDeclarationConstructorParamsOverrides {
                    accepted_plaintext_target_kinds: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            AtRestCipherDeclarationError::EmptyAcceptedPlaintextTargets,
        ),
        (
            "memory_only_plaintext_target",
            build_at_rest_cipher_declaration_constructor_params(
                AtRestCipherDeclarationConstructorParamsOverrides {
                    accepted_plaintext_target_kinds: Some(BTreeSet::from([
                        AtRestPlaintextTargetKind::SecretBuffer,
                        AtRestPlaintextTargetKind::DecryptedCredential,
                    ])),
                    ..Default::default()
                },
            ),
            AtRestCipherDeclarationError::MemoryOnlyPlaintextPersistenceRefused {
                target_kind: AtRestPlaintextTargetKind::DecryptedCredential,
                material_kind: None,
            },
        ),
        (
            "low_pairwise_ceiling",
            build_at_rest_cipher_declaration_constructor_params(
                AtRestCipherDeclarationConstructorParamsOverrides {
                    max_plaintext_bytes: Some(MAX_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES - 1),
                    ..Default::default()
                },
            ),
            AtRestCipherDeclarationError::DeclaredPlaintextCeilingOutOfBounds {
                min_bytes: MAX_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES,
                max_bytes: MAX_AT_REST_PLAINTEXT_BYTES,
                actual_bytes: MAX_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES - 1,
            },
        ),
        (
            "missing_slot_relations",
            build_at_rest_cipher_declaration_constructor_params(
                AtRestCipherDeclarationConstructorParamsOverrides {
                    required_slot_relations: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            AtRestCipherDeclarationError::IncompleteRequiredSlotRelations,
        ),
        (
            "inconsistent_finality",
            build_at_rest_cipher_declaration_constructor_params(
                AtRestCipherDeclarationConstructorParamsOverrides {
                    performs_irreversible_side_effect: Some(false),
                    finality_mode: Some(Some(AtRestCipherFinalityMode::Compensable)),
                    ..Default::default()
                },
            ),
            AtRestCipherDeclarationError::InconsistentIrreversibleFinalityDeclaration {
                performs_irreversible_side_effect: false,
                finality_mode: Some(AtRestCipherFinalityMode::Compensable),
                can_refuse_after_irreversible_effect: false,
            },
        ),
    ];
    let default_params = build_at_rest_cipher_declaration_constructor_params(Default::default());
    let inner_dep_subsets = [
        BTreeSet::new(),
        BTreeSet::from([AtRestInnerDependencyKind::ProcessEntropy]),
        BTreeSet::from([AtRestInnerDependencyKind::ProcessClock]),
        BTreeSet::from(AtRestInnerDependencyKind::ALL),
    ];

    // Act
    let canonical = AtRestCipherDeclaration::canonical_for_member(
        build_at_rest_canonical_declaration_params(AtRestCanonicalDeclarationParamsOverrides {
            identifier: Some(AtRestCipherIdentifier::Aes256Gcm),
        }),
    );
    let built_default = AtRestCipherDeclaration::try_new(default_params);
    let built_subsets: Vec<_> = inner_dep_subsets
        .iter()
        .map(|subset| {
            AtRestCipherDeclaration::try_new(build_at_rest_cipher_declaration_constructor_params(
                AtRestCipherDeclarationConstructorParamsOverrides {
                    declared_inner_dependencies: Some(subset.clone()),
                    ..Default::default()
                },
            ))
        })
        .collect();

    // Assert
    for (case_name, params, expected_err) in invalid_cases {
        assert_eq!(
            AtRestCipherDeclaration::try_new(params),
            Err(expected_err),
            "case {case_name}"
        );
    }
    assert_eq!(built_default, Ok(canonical.clone()));
    for (built, expected_subset) in built_subsets.iter().zip(&inner_dep_subsets) {
        assert_eq!(
            built
                .as_ref()
                .map(|decl| decl.declared_inner_dependencies()),
            Ok(expected_subset)
        );
    }
    assert!(MIN_AT_REST_PLAINTEXT_BYTES <= canonical.max_plaintext_bytes());
    assert_eq!(
        canonical.member_identifier(),
        AtRestCipherIdentifier::Aes256Gcm
    );
    assert_eq!(
        canonical.supported_suite(),
        AtRestCipherIdentifier::Aes256Gcm.suite()
    );
    assert_eq!(canonical.accepted_operations().len(), 3);
    assert_eq!(canonical.accepted_context_forms().len(), 14);
    assert_eq!(canonical.accepted_plaintext_target_kinds().len(), 7);
    assert_eq!(canonical.required_slot_relations().len(), 4);
    assert_eq!(
        canonical.declared_inner_dependencies(),
        &BTreeSet::from([
            AtRestInnerDependencyKind::ProcessEntropy,
            AtRestInnerDependencyKind::ProcessClock,
        ])
    );
    assert!(!canonical.performs_irreversible_side_effect());
    assert_eq!(canonical.finality_mode(), None);
    assert_eq!(
        canonical.crash_repetition_policy(),
        AtRestCrashRepetitionPolicy::FreshNoncePerSealIdempotentErase
    );
    assert!(canonical.can_raise_runtime_refusal_or_failure());
    assert!(!canonical.can_refuse_after_irreversible_effect());
    assert!(canonical.admits_context_form(AtRestContextFormDescriptor::HolderKeyringRootEvm));
    assert!(canonical.admits_plaintext_target_kind(AtRestPlaintextTargetKind::SecretBuffer));
    assert!(
        !canonical.admits_plaintext_target_kind(AtRestPlaintextTargetKind::DecryptedCredential)
    );
} // declaration_try_new_and_canonical_enforce_cohesiveness_memory_only_exclusion_and_finality

/// Covers: CR-07@v4, IW-05@v4, BRANCH-PROPTEST-VALID-AND-MALFORMED-STRATEGIES, BRANCH-DECLARATION-CONFORMANCE-SUCCESS@v3, BRANCH-DECLARATION-CONFORMANCE-FAILURE
/// Contract: valid and malformed proptest strategies emit conformant/refused samples, run_at_rest_cipher_declaration_conformance verifies all ten checks on clean fixtures, and halts with AtRestDeclarationConformanceError on a failing regression fixture.
/// Arrange: seeded TestRunner, clean conformance runner inputs (1 case per form), and a deliberately poisoned regression fixture placing a valid context under ContextMalformedRefusal.
/// Act: draw samples from arb_at_rest_* and arb_malformed_at_rest_*, run clean conformance, invoke mock_run_at_rest_cipher_declaration_conformance, and run conformance with the poisoned regression fixture.
/// Assert: drawn valid/malformed product and custody-subject samples pass/fail receipt decoding and staging, clean conformance succeeds with positive cases_verified, function mock returns Ok, and poisoned regression fixture returns Err(InvalidSampleAccepted).
#[test]
fn proptest_strategies_and_declaration_conformance_runner_prove_valid_and_failing_paths() {
    // Arrange
    let mut runner = TestRunner::new_with_rng(
        Config::with_cases(2),
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x4D_u8; 32]),
    );
    let deps = build_at_rest_declaration_conformance_deps(Default::default());
    let params =
        build_at_rest_declaration_conformance_params(AtRestDeclarationConformanceParamsOverrides {
            proptest_cases: Some(1),
            seed: Some([0x9B_u8; 32]),
        });
    let clean_payload = build_at_rest_declaration_conformance_payload(Default::default());
    let valid_ctx: AtRestAssociatedDataContext = arb_at_rest_associated_data_context()
        .new_tree(&mut runner)
        .expect("context tree")
        .current();
    let bad_ctx = arb_malformed_at_rest_associated_data_context(
        AtRestContextFormDescriptor::HolderKeyringRootEvm,
    )
    .new_tree(&mut runner)
    .expect("malformed context tree")
    .current();
    let valid_ct = arb_at_rest_ciphertext_product()
        .new_tree(&mut runner)
        .expect("ciphertext tree")
        .current();
    let bad_ct = arb_malformed_at_rest_ciphertext_product(default_ciphertext_form())
        .new_tree(&mut runner)
        .expect("malformed ciphertext tree")
        .current();
    let valid_er = arb_at_rest_erasure_receipt_product()
        .new_tree(&mut runner)
        .expect("erasure receipt tree")
        .current();
    let bad_er = arb_malformed_at_rest_erasure_receipt_product(default_erasure_receipt_form())
        .new_tree(&mut runner)
        .expect("malformed erasure receipt tree")
        .current();
    let admitted_subj = arb_admitted_custody_subject_for_context_form(
        AtRestContextFormDescriptor::PairwiseMlKem1024ReaderEvm,
    )
    .new_tree(&mut runner)
    .expect("custody subject tree")
    .current();

    let poisoned_case = AtRestDeclarationRegressionCase {
        check: AtRestDeclarationConformanceCheck::ContextMalformedRefusal,
        sample: AtRestDeclarationProductSample::Context(valid_ctx.clone()),
    };
    let poisoned_payload = build_at_rest_declaration_conformance_payload(
        AtRestDeclarationConformancePayloadOverrides {
            regression_cases: Some(vec![poisoned_case.clone()]),
        },
    );

    // Act
    let valid_ctx_decode = valid_ctx.decode_receipt(AtRestContextReceiptParams {
        accepted_form: valid_ctx.form_descriptor(),
    });
    let bad_ctx_decode = bad_ctx.decode_receipt(AtRestContextReceiptParams {
        accepted_form: AtRestContextFormDescriptor::HolderKeyringRootEvm,
    });
    let valid_ct_decode = valid_ct.decode_receipt(super::AtRestCiphertextReceiptParams {
        accepted_form: valid_ct.form_descriptor(),
    });
    let bad_ct_decode = bad_ct.decode_receipt(super::AtRestCiphertextReceiptParams {
        accepted_form: default_ciphertext_form(),
    });
    let valid_er_decode = valid_er.decode_receipt(super::AtRestErasureReceiptReceiptParams {
        accepted_form: valid_er.form_descriptor(),
    });
    let bad_er_decode = bad_er.decode_receipt(super::AtRestErasureReceiptReceiptParams {
        accepted_form: default_erasure_receipt_form(),
    });
    let staged_subj = admitted_subj.stage_custody_plaintext(super::StageCustodyPlaintextParams {
        expected_plaintext_form: admitted_subj.form_descriptor(),
        context_form: AtRestContextFormDescriptor::PairwiseMlKem1024ReaderEvm,
    });
    let clean_outcome = run_at_rest_cipher_declaration_conformance(&deps, params, clean_payload);
    let mock_outcome = mock_run_at_rest_cipher_declaration_conformance(
        &deps,
        params,
        build_at_rest_declaration_conformance_payload(Default::default()),
    );
    let poisoned_outcome =
        run_at_rest_cipher_declaration_conformance(&deps, params, poisoned_payload);

    // Assert
    assert!(valid_ctx_decode.is_ok());
    assert!(bad_ctx_decode.is_err());
    assert!(valid_ct_decode.is_ok());
    assert!(bad_ct_decode.is_err());
    assert!(valid_er_decode.is_ok());
    assert!(bad_er_decode.is_err());
    assert!(staged_subj.is_ok());
    assert!(clean_outcome.is_ok_and(|res| res.cases_verified >= 50));
    assert_eq!(mock_outcome.map(|r| r.cases_verified), Ok(1));
    assert_eq!(
        poisoned_outcome,
        Err(AtRestDeclarationConformanceError::InvalidSampleAccepted {
            check: AtRestDeclarationConformanceCheck::ContextMalformedRefusal,
            minimized_regression: Box::new(poisoned_case),
        })
    );
} // proptest_strategies_and_declaration_conformance_runner_prove_valid_and_failing_paths
