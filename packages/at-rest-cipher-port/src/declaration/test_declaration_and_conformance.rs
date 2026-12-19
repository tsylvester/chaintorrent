//! Unit tests for `AtRestCipherPlanParams`, `AtRestInputSlotForms`, `AtRestCipherDeclaration`, secret-free diagnostics, constant-time equality, `proptest` strategies, and `run_at_rest_cipher_declaration_conformance`.

use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, SecretWrapperError,
    build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::SingleUseWrapperError;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::capsule_and_key_forms::CapsuleAndKeyFormsError;
use protocol_products::credential_forms::CredentialFormsError;
use protocol_products::deployment_identity::DeploymentIdentityError;
use protocol_products::envelope_and_pop_forms::EnvelopeFormsError;
use protocol_products::intent_and_voucher_forms::IntentAndVoucherFormsError;
use protocol_products::key_commitment::KeyCommitmentError;
use subtle::ConstantTimeEq;

use super::mock_products::{default_ciphertext_form, default_erasure_receipt_form};
use super::{
    AT_REST_AES_256_KEY_BYTES, AtRestAssociatedDataContext,
    AtRestCanonicalDeclarationParamsOverrides, AtRestCipherDeclaration,
    AtRestCipherDeclarationConstructorParamsOverrides, AtRestCipherDeclarationError,
    AtRestCipherFinalityMode, AtRestCipherIdentifier, AtRestCipherOperation,
    AtRestCipherPlanParamsOverrides, AtRestContextFormDescriptor, AtRestContextReceiptParams,
    AtRestCrashRepetitionPolicy, AtRestCustodyPurpose, AtRestCustodySubject,
    AtRestCustodySubjectCommitErrorOverrides, AtRestDeclarationConformanceCheck,
    AtRestDeclarationConformanceError, AtRestDeclarationConformanceParamsOverrides,
    AtRestDeclarationConformancePayloadOverrides, AtRestDeclarationProductSample,
    AtRestDeclarationRegressionCase, AtRestInnerDependencyKind, AtRestInputSlotForms,
    AtRestKeyBindingMode, AtRestPlaintextTargetKind, AtRestRecoverableInputOverrides,
    AtRestRecoverableInputPartsOverrides, DeviceCustodyRole, MAX_AT_REST_PLAINTEXT_BYTES,
    MAX_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES, MIN_AT_REST_PLAINTEXT_BYTES,
    arb_admitted_custody_subject_for_context_form, arb_at_rest_associated_data_context,
    arb_at_rest_ciphertext_product, arb_at_rest_erasure_receipt_product,
    arb_malformed_at_rest_associated_data_context, arb_malformed_at_rest_ciphertext_product,
    arb_malformed_at_rest_erasure_receipt_product, build_at_rest_canonical_declaration_params,
    build_at_rest_cipher_declaration_constructor_params, build_at_rest_cipher_plan_params,
    build_at_rest_custody_subject_commit_error, build_at_rest_declaration_conformance_deps,
    build_at_rest_declaration_conformance_params, build_at_rest_declaration_conformance_payload,
    build_at_rest_erase_input_slots, build_at_rest_open_input_slots,
    build_at_rest_recoverable_input, build_at_rest_recoverable_input_parts,
    build_at_rest_seal_input_slots, mock_run_at_rest_cipher_declaration_conformance,
    run_at_rest_cipher_declaration_conformance,
};

/// Covers: CR-07@v3, IW-05@v3, BRANCH-PLAN-PARAMS-VALIDATE-INVALID, BRANCH-PLAN-PARAMS-AND-SLOTS-VALID
/// Contract: AtRestCipherPlanParams::validate refuses inconsistent key_binding_mode and device_role configurations, admits consistent parameters across all purposes, and AtRestInputSlotForms projects operation and context_form.
/// Arrange: invalid plan params (wrong key binding, PairwiseReaderSync with Root, HolderKeyring with None, InFlightLease with Some(Root)) alongside valid plan params and Seal/Open/Erase input slot envelopes.
/// Act: evaluate AtRestCipherPlanParams::validate and AtRestInputSlotForms::operation / context_form.
/// Assert: invalid configurations return InvalidPlanKeyBindingForPurpose or DeviceRoleMismatch, valid params return Ok(self), and slot envelopes project exact operations and context forms.
#[test]
fn plan_params_and_input_slot_forms_validate_and_project_accurately() {
    // Arrange
    let bad_binding = build_at_rest_cipher_plan_params(AtRestCipherPlanParamsOverrides {
        purpose: Some(AtRestCustodyPurpose::HolderKeyring),
        key_binding_mode: Some(AtRestKeyBindingMode::PairwiseSessionDerived),
        ..Default::default()
    });
    let bad_pairwise_role = build_at_rest_cipher_plan_params(AtRestCipherPlanParamsOverrides {
        purpose: Some(AtRestCustodyPurpose::PairwiseReaderSync),
        device_role: Some(Some(DeviceCustodyRole::Root)),
        ..Default::default()
    });
    let missing_keyring_role = build_at_rest_cipher_plan_params(AtRestCipherPlanParamsOverrides {
        purpose: Some(AtRestCustodyPurpose::HolderKeyring),
        device_role: Some(None),
        ..Default::default()
    });
    let unexpected_lease_role = build_at_rest_cipher_plan_params(AtRestCipherPlanParamsOverrides {
        purpose: Some(AtRestCustodyPurpose::InFlightLease),
        device_role: Some(Some(DeviceCustodyRole::Root)),
        ..Default::default()
    });
    let valid_pairwise = build_at_rest_cipher_plan_params(AtRestCipherPlanParamsOverrides {
        purpose: Some(AtRestCustodyPurpose::PairwiseReaderSync),
        ..Default::default()
    });
    let seal_slots = AtRestInputSlotForms::Seal(build_at_rest_seal_input_slots(Default::default()));
    let open_slots = AtRestInputSlotForms::Open(build_at_rest_open_input_slots(Default::default()));
    let erase_slots =
        AtRestInputSlotForms::Erase(build_at_rest_erase_input_slots(Default::default()));

    // Act
    let binding_err = bad_binding.validate();
    let pairwise_role_err = bad_pairwise_role.validate();
    let keyring_role_err = missing_keyring_role.validate();
    let lease_role_err = unexpected_lease_role.validate();
    let pairwise_ok = valid_pairwise.validate();

    // Assert
    assert_eq!(
        binding_err,
        Err(
            AtRestCipherDeclarationError::InvalidPlanKeyBindingForPurpose {
                purpose: AtRestCustodyPurpose::HolderKeyring,
                key_binding_mode: AtRestKeyBindingMode::PairwiseSessionDerived,
            }
        )
    );
    assert_eq!(
        pairwise_role_err,
        Err(AtRestCipherDeclarationError::DeviceRoleMismatch {
            expected_role: Some(DeviceCustodyRole::Reader),
            actual_role: Some(DeviceCustodyRole::Root),
        })
    );
    assert_eq!(
        keyring_role_err,
        Err(AtRestCipherDeclarationError::DeviceRoleMismatch {
            expected_role: Some(DeviceCustodyRole::Root),
            actual_role: None,
        })
    );
    assert_eq!(
        lease_role_err,
        Err(AtRestCipherDeclarationError::DeviceRoleMismatch {
            expected_role: None,
            actual_role: Some(DeviceCustodyRole::Root),
        })
    );
    assert_eq!(pairwise_ok, Ok(valid_pairwise));
    assert_eq!(seal_slots.operation(), AtRestCipherOperation::Seal);
    assert_eq!(open_slots.operation(), AtRestCipherOperation::Open);
    assert_eq!(erase_slots.operation(), AtRestCipherOperation::Erase);
    assert_eq!(
        seal_slots.context_form(),
        AtRestContextFormDescriptor::HolderKeyringRootEvm
    );
} // plan_params_and_input_slot_forms_validate_and_project_accurately

/// Covers: CR-07@v3, IW-05@v3, BRANCH-DECLARATION-TRY-NEW-INVALID, BRANCH-DECLARATION-TRY-NEW-AND-CANONICAL-VALID@v2
/// Contract: AtRestCipherDeclaration::try_new refuses non-cohesive operations, empty context/target sets, always-memory-only targets, out-of-bounds ceilings, missing slot relations, and inconsistent finality settings, while canonical_for_member infallibly builds the validated Aes256Gcm declaration.
/// Arrange: six invalid AtRestCipherDeclarationConstructorParams variations alongside canonical_for_member(AtRestCanonicalDeclarationParams { identifier: Aes256Gcm }).
/// Act: evaluate AtRestCipherDeclaration::try_new on invalid sets and canonical_for_member on Aes256Gcm.
/// Assert: each invalid parameter set returns its exact refusal variant and canonical Aes256Gcm declaration exposes cohesive non-memory-only properties.
#[test]
fn declaration_try_new_and_canonical_enforce_cohesiveness_memory_only_exclusion_and_finality() {
    // Arrange
    let non_cohesive = build_at_rest_cipher_declaration_constructor_params(
        AtRestCipherDeclarationConstructorParamsOverrides {
            accepted_operations: Some(BTreeSet::from([AtRestCipherOperation::Seal])),
            ..Default::default()
        },
    );
    let empty_ctx = build_at_rest_cipher_declaration_constructor_params(
        AtRestCipherDeclarationConstructorParamsOverrides {
            accepted_context_forms: Some(BTreeSet::new()),
            ..Default::default()
        },
    );
    let empty_targets = build_at_rest_cipher_declaration_constructor_params(
        AtRestCipherDeclarationConstructorParamsOverrides {
            accepted_plaintext_target_kinds: Some(BTreeSet::new()),
            ..Default::default()
        },
    );
    let memory_only_target = build_at_rest_cipher_declaration_constructor_params(
        AtRestCipherDeclarationConstructorParamsOverrides {
            accepted_plaintext_target_kinds: Some(BTreeSet::from([
                AtRestPlaintextTargetKind::SecretBuffer,
                AtRestPlaintextTargetKind::DecryptedCredential,
            ])),
            ..Default::default()
        },
    );
    let low_pairwise_ceiling = build_at_rest_cipher_declaration_constructor_params(
        AtRestCipherDeclarationConstructorParamsOverrides {
            max_plaintext_bytes: Some(MAX_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES - 1),
            ..Default::default()
        },
    );
    let missing_relations = build_at_rest_cipher_declaration_constructor_params(
        AtRestCipherDeclarationConstructorParamsOverrides {
            required_slot_relations: Some(BTreeSet::new()),
            ..Default::default()
        },
    );
    let bad_finality = build_at_rest_cipher_declaration_constructor_params(
        AtRestCipherDeclarationConstructorParamsOverrides {
            performs_irreversible_side_effect: Some(false),
            finality_mode: Some(Some(AtRestCipherFinalityMode::Compensable)),
            ..Default::default()
        },
    );

    // Act
    let canonical = AtRestCipherDeclaration::canonical_for_member(
        build_at_rest_canonical_declaration_params(AtRestCanonicalDeclarationParamsOverrides {
            identifier: Some(AtRestCipherIdentifier::Aes256Gcm),
        }),
    );

    // Assert
    assert_eq!(
        AtRestCipherDeclaration::try_new(non_cohesive),
        Err(AtRestCipherDeclarationError::NonCohesiveDeclaredOperations)
    );
    assert_eq!(
        AtRestCipherDeclaration::try_new(empty_ctx),
        Err(AtRestCipherDeclarationError::EmptyAcceptedContextForms)
    );
    assert_eq!(
        AtRestCipherDeclaration::try_new(empty_targets),
        Err(AtRestCipherDeclarationError::EmptyAcceptedPlaintextTargets)
    );
    assert_eq!(
        AtRestCipherDeclaration::try_new(memory_only_target),
        Err(
            AtRestCipherDeclarationError::MemoryOnlyPlaintextPersistenceRefused {
                target_kind: AtRestPlaintextTargetKind::DecryptedCredential,
                material_kind: None,
            }
        )
    );
    assert_eq!(
        AtRestCipherDeclaration::try_new(low_pairwise_ceiling),
        Err(
            AtRestCipherDeclarationError::DeclaredPlaintextCeilingOutOfBounds {
                min_bytes: MAX_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES,
                max_bytes: MAX_AT_REST_PLAINTEXT_BYTES,
                actual_bytes: MAX_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES - 1,
            }
        )
    );
    assert_eq!(
        AtRestCipherDeclaration::try_new(missing_relations),
        Err(AtRestCipherDeclarationError::IncompleteRequiredSlotRelations)
    );
    assert_eq!(
        AtRestCipherDeclaration::try_new(bad_finality),
        Err(
            AtRestCipherDeclarationError::InconsistentIrreversibleFinalityDeclaration {
                performs_irreversible_side_effect: false,
                finality_mode: Some(AtRestCipherFinalityMode::Compensable),
                can_refuse_after_irreversible_effect: false,
            }
        )
    );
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
    assert!(
        canonical
            .declared_inner_dependencies()
            .contains(&AtRestInnerDependencyKind::ProcessEntropy)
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

/// Covers: CR-07@v3, BRANCH-DEBUG-DISPLAY-SECRET-FREE-AND-ERROR-SOURCE@v2, BRANCH-TEST-CONSTANT-TIME-EQ@v2
/// Contract: Debug and Display on custody subjects, 3-arm AtRestRecoverableInput, AtRestRecoverableInputParts, and declaration/conformance errors emit zero raw secret bytes, Error::source surfaces all nine upstream error variants and AtRestCustodySubjectCommitError, and ConstantTimeEq compares wrappers in constant time.
/// Arrange: custody wrappers, 3-arm AtRestRecoverableInput, and AtRestRecoverableInputParts holding ASCII marker "NEVER_LEAK_AT_REST!!", all nine upstream error variants plus a local error variant, and matching/diverging wrappers.
/// Act: render Debug/Display strings, downcast Error::source across all nine upstream error variants, and evaluate ct_eq / PartialEq.
/// Assert: rendered strings omit "NEVER_LEAK_AT_REST", all nine upstream variants downcast via Error::source while local variants return None, and ct_eq distinguishes matching vs diverging wrappers across subjects, 3-arm recoverable inputs, and recoverable input parts.
#[test]
fn diagnostics_omit_secrets_error_sources_downcast_and_ct_eq_compares_wrappers() {
    // Arrange
    let marker = b"NEVER_LEAK_AT_REST!!";
    let secret_a = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::WrappingKey {
            declared_byte_length: marker.len(),
        }),
        secret_bytes: Some(marker.to_vec()),
    });
    let secret_b = secret_a.clone();
    let secret_diff = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::WrappingKey {
            declared_byte_length: marker.len(),
        }),
        secret_bytes: Some(vec![0x11_u8; marker.len()]),
    });
    let subj_a = AtRestCustodySubject::SecretBuffer(secret_a);
    let subj_b = AtRestCustodySubject::SecretBuffer(secret_b);
    let subj_diff = AtRestCustodySubject::SecretBuffer(secret_diff);
    let debug_subj = format!("{subj_a:?}");
    let display_subj = format!("{subj_a}");
    let commit_err_a =
        build_at_rest_custody_subject_commit_error(AtRestCustodySubjectCommitErrorOverrides {
            reason: None,
            unconsumed: Some(subj_a),
        });
    let commit_err_b =
        build_at_rest_custody_subject_commit_error(AtRestCustodySubjectCommitErrorOverrides {
            reason: None,
            unconsumed: Some(subj_b),
        });
    let rec_key_marker = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: AT_REST_AES_256_KEY_BYTES,
        }),
        secret_bytes: Some(b"NEVER_LEAK_AT_REST!!_PAIRWISE_32".to_vec()),
    });
    let rec_a = build_at_rest_recoverable_input(AtRestRecoverableInputOverrides {
        recoverable_input: None,
        subject: Some(subj_diff),
        pairwise_session_key: Some(rec_key_marker.clone()),
    });
    let rec_b = build_at_rest_recoverable_input(Default::default());
    let rec_key_only = build_at_rest_recoverable_input(AtRestRecoverableInputOverrides {
        recoverable_input: None,
        subject: None,
        pairwise_session_key: Some(rec_key_marker.clone()),
    });
    let parts_a = build_at_rest_recoverable_input_parts(AtRestRecoverableInputPartsOverrides {
        subject: Some(Some(AtRestCustodySubject::SecretBuffer(
            build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::WrappingKey {
                    declared_byte_length: marker.len(),
                }),
                secret_bytes: Some(marker.to_vec()),
            }),
        ))),
        pairwise_session_key: Some(Some(rec_key_marker.clone())),
    });
    let parts_a_same =
        build_at_rest_recoverable_input_parts(AtRestRecoverableInputPartsOverrides {
            subject: Some(Some(AtRestCustodySubject::SecretBuffer(
                build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::WrappingKey {
                        declared_byte_length: marker.len(),
                    }),
                    secret_bytes: Some(marker.to_vec()),
                }),
            ))),
            pairwise_session_key: Some(Some(rec_key_marker)),
        });
    let parts_diff =
        build_at_rest_recoverable_input_parts(AtRestRecoverableInputPartsOverrides::default());
    let sample_reg = super::build_at_rest_declaration_regression_case(Default::default());
    let conf_valid_err = AtRestDeclarationConformanceError::ValidSampleRejected {
        check: AtRestDeclarationConformanceCheck::ContextValidRoundTrip,
        minimized_regression: Box::new(sample_reg),
        error: Box::new(AtRestCipherDeclarationError::ZeroNonceBytes),
    };

    let upstream_errors = (
        AtRestCipherDeclarationError::SecretWrapper(SecretWrapperError::EmptyDigestKey),
        AtRestCipherDeclarationError::SingleUseWrapper(
            SingleUseWrapperError::ZeroDeclaredByteLength,
        ),
        AtRestCipherDeclarationError::IdempotencyPrimitive(
            IdempotencyPrimitiveError::ZeroCorrelationId,
        ),
        AtRestCipherDeclarationError::DeploymentIdentity(
            DeploymentIdentityError::EmptyProductEncoding,
        ),
        AtRestCipherDeclarationError::KeyCommitment(KeyCommitmentError::EmptyProductEncoding),
        AtRestCipherDeclarationError::CredentialForms(CredentialFormsError::EmptyProductEncoding),
        AtRestCipherDeclarationError::CapsuleAndKeyForms(
            CapsuleAndKeyFormsError::EmptyProductEncoding,
        ),
        AtRestCipherDeclarationError::EnvelopeForms(EnvelopeFormsError::EmptyProductEncoding),
        AtRestCipherDeclarationError::IntentAndVoucherForms(
            IntentAndVoucherFormsError::EmptyProductEncoding,
        ),
    );
    let local_err = AtRestCipherDeclarationError::ZeroNonceBytes;

    // Act
    let debug_commit = format!("{commit_err_a:?}");
    let display_commit = format!("{commit_err_a}");
    let debug_rec = format!("{rec_a:?} | {rec_key_only:?} | {parts_a:?}");
    let display_rec = format!("{rec_a} | {rec_key_only} | {parts_a}");
    let commit_ct_same = bool::from(commit_err_a.ct_eq(&commit_err_b));
    let rec_ct_diff = bool::from(rec_a.ct_eq(&rec_b));
    let parts_ct_same = bool::from(parts_a.ct_eq(&parts_a_same));
    let parts_ct_diff = bool::from(parts_a.ct_eq(&parts_diff));

    // Assert
    assert!(!debug_subj.contains("NEVER_LEAK_AT_REST"));
    assert!(!display_subj.contains("NEVER_LEAK_AT_REST"));
    assert!(!debug_commit.contains("NEVER_LEAK_AT_REST"));
    assert!(!display_commit.contains("NEVER_LEAK_AT_REST"));
    assert!(!debug_rec.contains("NEVER_LEAK_AT_REST"));
    assert!(!display_rec.contains("NEVER_LEAK_AT_REST"));
    assert!(format!("{conf_valid_err}").contains("context_valid_round_trip"));
    assert_eq!(
        conf_valid_err
            .source()
            .and_then(|s| s.downcast_ref::<AtRestCipherDeclarationError>()),
        Some(&AtRestCipherDeclarationError::ZeroNonceBytes)
    );
    assert!(commit_ct_same);
    assert_eq!(commit_err_a, commit_err_b);
    assert!(!rec_ct_diff);
    assert_ne!(rec_a, rec_b);
    assert_ne!(rec_a, rec_key_only);
    assert!(parts_ct_same);
    assert_eq!(parts_a, parts_a_same);
    assert!(!parts_ct_diff);
    assert_ne!(parts_a, parts_diff);
    assert!(commit_err_a.source().is_some());
    assert_eq!(
        upstream_errors
            .0
            .source()
            .and_then(|s| s.downcast_ref::<SecretWrapperError>()),
        Some(&SecretWrapperError::EmptyDigestKey)
    );
    assert_eq!(
        upstream_errors
            .1
            .source()
            .and_then(|s| s.downcast_ref::<SingleUseWrapperError>()),
        Some(&SingleUseWrapperError::ZeroDeclaredByteLength)
    );
    assert_eq!(
        upstream_errors
            .2
            .source()
            .and_then(|s| s.downcast_ref::<IdempotencyPrimitiveError>()),
        Some(&IdempotencyPrimitiveError::ZeroCorrelationId)
    );
    assert_eq!(
        upstream_errors
            .3
            .source()
            .and_then(|s| s.downcast_ref::<DeploymentIdentityError>()),
        Some(&DeploymentIdentityError::EmptyProductEncoding)
    );
    assert_eq!(
        upstream_errors
            .4
            .source()
            .and_then(|s| s.downcast_ref::<KeyCommitmentError>()),
        Some(&KeyCommitmentError::EmptyProductEncoding)
    );
    assert_eq!(
        upstream_errors
            .5
            .source()
            .and_then(|s| s.downcast_ref::<CredentialFormsError>()),
        Some(&CredentialFormsError::EmptyProductEncoding)
    );
    assert_eq!(
        upstream_errors
            .6
            .source()
            .and_then(|s| s.downcast_ref::<CapsuleAndKeyFormsError>()),
        Some(&CapsuleAndKeyFormsError::EmptyProductEncoding)
    );
    assert_eq!(
        upstream_errors
            .7
            .source()
            .and_then(|s| s.downcast_ref::<EnvelopeFormsError>()),
        Some(&EnvelopeFormsError::EmptyProductEncoding)
    );
    assert_eq!(
        upstream_errors
            .8
            .source()
            .and_then(|s| s.downcast_ref::<IntentAndVoucherFormsError>()),
        Some(&IntentAndVoucherFormsError::EmptyProductEncoding)
    );
    assert!(local_err.source().is_none());
} // diagnostics_omit_secrets_error_sources_downcast_and_ct_eq_compares_wrappers

/// Covers: CR-07@v3, IW-05@v3, BRANCH-PROPTEST-VALID-AND-MALFORMED-STRATEGIES, BRANCH-DECLARATION-CONFORMANCE-SUCCESS@v2, BRANCH-DECLARATION-CONFORMANCE-FAILURE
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
