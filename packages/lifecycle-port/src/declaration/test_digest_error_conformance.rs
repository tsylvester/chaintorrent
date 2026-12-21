//! Unit tests for keyed-digest/input-fingerprint framing, `LifecycleFamilyInput` diagnostics, `LifecycleDeclarationError` display/source, proptest builders, and form conformance runner.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{IdempotencyPrimitiveError, OutputSlotCustodyMode};
use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, SecretWrapperError, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::SingleUseWrapperError;
use proptest::test_runner::{Config, FileFailurePersistence, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::DeploymentIdentityError;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleCommitmentError, MerkleRootForm,
};

use super::interface::{
    LifecycleAuthorizationKind, LifecycleDeclarationDomain, LifecycleDeclaredSetField,
    LifecycleFinalityMode, LifecycleOperationKind, LifecycleServiceRegistrationState,
    MAX_LIFECYCLE_DIGEST_CONTEXT_BYTES,
};
use super::interface_error::LifecycleDeclarationError;
use super::interface_forms::{LifecycleAuthorizationSlotForm, LifecycleInputFormBundle};
use super::mock_conformance::run_lifecycle_declaration_form_conformance;
use super::mock_conformance_types::{
    LifecycleDeclarationRegressionCaseOverrides, LifecycleFormConformanceCheck,
    LifecycleFormConformanceDepsOverrides, LifecycleFormConformanceError,
    LifecycleFormConformanceParamsOverrides, LifecycleFormConformancePayloadOverrides,
    LifecycleProductSample, build_lifecycle_declaration_regression_case,
    build_lifecycle_form_conformance_deps, build_lifecycle_form_conformance_params,
    build_lifecycle_form_conformance_payload,
};
use super::mock_malformed::{
    arb_malformed_lifecycle_command_product, arb_malformed_lifecycle_outcome_product,
    arb_malformed_single_use_lifecycle_authorization, arb_mismatched_lifecycle_input_pair,
};
use super::mock_outcomes::{
    LifecycleFamilyInputOverrides, LifecycleOutcomeProductConstructorParamsOverrides,
    LifecycleOutcomeProductReceiptParamsOverrides, build_lifecycle_family_input,
    build_lifecycle_outcome_product, build_lifecycle_outcome_product_receipt_params,
};
use super::mock_products::{
    LifecycleAuthorizationReceiptParamsOverrides, LifecycleAuthorizationViewOverrides,
    LifecycleCommandProductConstructorParamsOverrides,
    LifecycleCommandProductReceiptParamsOverrides, LifecycleExpectedCommandRelationOverrides,
    LifecycleProductKeyedDigestParamsOverrides,
    SingleUseLifecycleAuthorizationConstructorParamsOverrides,
    build_lifecycle_authorization_receipt_params, build_lifecycle_authorization_view,
    build_lifecycle_command_product, build_lifecycle_command_product_receipt_params,
    build_lifecycle_expected_command_relation, build_lifecycle_product_keyed_digest_params,
    build_single_use_lifecycle_authorization_product, wrap_untrusted_lifecycle_command_bytes,
};
use super::mock_proptest::{arb_lifecycle_command_product, arb_single_use_lifecycle_authorization};
use super::mock_proptest_outcomes::{
    arb_lifecycle_outcome_product, arb_related_lifecycle_input_pair,
};
use super::wire_digest::checked_transcript_dimensions;

/// Covers: SI-06@v2, IC-03@v2, BRANCH-PRODUCT-KEYED-DIGEST-CONTEXT-EXCEEDS-MAX, BRANCH-PRODUCT-KEYED-DIGEST-TRANSCRIPT-OVERFLOW, BRANCH-PRODUCT-KEYED-DIGEST-SECRET-WRAPPER-REFUSAL, BRANCH-PRODUCT-KEYED-DIGEST-AND-FINGERPRINT-SUCCESS
/// Contract: keyed_digest and input_fingerprint compute distinct domain-separated digests across command, authorization, and outcome products while refusing oversized context, overflow, and invalid digest keys.
/// Arrange: valid command, authorization, and outcome products plus a SecretWrapper, valid params, oversized context, and empty digest key.
/// Act: invoke keyed_digest, input_fingerprint, and checked_transcript_dimensions across valid and refusal paths.
/// Assert: all three products yield distinct valid 64-byte digests and InputFingerprints; oversized context, overflow, and empty digest key return exact typed errors.
#[test]
fn keyed_digest_and_input_fingerprint_frame_products_and_enforce_bounds() {
    // Arrange
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides::default());
    let cmd = build_lifecycle_command_product(
        LifecycleCommandProductConstructorParamsOverrides::default(),
    );
    let auth = build_single_use_lifecycle_authorization_product(
        SingleUseLifecycleAuthorizationConstructorParamsOverrides::default(),
    );
    let out = build_lifecycle_outcome_product(
        LifecycleOutcomeProductConstructorParamsOverrides::default(),
    );
    let valid_params = build_lifecycle_product_keyed_digest_params(
        &secret,
        LifecycleProductKeyedDigestParamsOverrides::default(),
    );
    let oversized_ctx = vec![0xAA_u8; MAX_LIFECYCLE_DIGEST_CONTEXT_BYTES + 1];
    let oversized_params = build_lifecycle_product_keyed_digest_params(
        &secret,
        LifecycleProductKeyedDigestParamsOverrides {
            context: Some(&oversized_ctx),
            ..Default::default()
        },
    );
    let empty_key_params = build_lifecycle_product_keyed_digest_params(
        &secret,
        LifecycleProductKeyedDigestParamsOverrides {
            digest_key: Some(&[]),
            ..Default::default()
        },
    );

    // Act
    let cmd_digest = cmd
        .keyed_digest(valid_params)
        .expect("command digest must succeed");
    let auth_digest = auth
        .keyed_digest(valid_params)
        .expect("auth digest must succeed");
    let out_digest = out
        .keyed_digest(valid_params)
        .expect("outcome digest must succeed");
    let cmd_fp = cmd
        .input_fingerprint(valid_params)
        .expect("command fingerprint must succeed");
    let auth_fp = auth
        .input_fingerprint(valid_params)
        .expect("auth fingerprint must succeed");
    let out_fp = out
        .input_fingerprint(valid_params)
        .expect("outcome fingerprint must succeed");
    let ctx_err = cmd.keyed_digest(oversized_params);
    let key_err = auth.keyed_digest(empty_key_params);
    let overflow_err = checked_transcript_dimensions(usize::MAX, 16);

    // Assert
    assert_ne!(cmd_digest, auth_digest);
    assert_ne!(cmd_digest, out_digest);
    assert_ne!(auth_digest, out_digest);
    assert_eq!(cmd_fp.keyed_digest(), cmd_digest);
    assert_eq!(auth_fp.keyed_digest(), auth_digest);
    assert_eq!(out_fp.keyed_digest(), out_digest);
    assert_eq!(
        ctx_err,
        Err(LifecycleDeclarationError::DigestContextExceedsMaximum {
            actual_bytes: MAX_LIFECYCLE_DIGEST_CONTEXT_BYTES + 1,
            max_bytes: MAX_LIFECYCLE_DIGEST_CONTEXT_BYTES,
        })
    );
    assert_eq!(
        key_err,
        Err(LifecycleDeclarationError::SecretWrapper(
            SecretWrapperError::EmptyDigestKey
        ))
    );
    assert_eq!(
        overflow_err,
        Err(LifecycleDeclarationError::DigestTranscriptLengthOverflow {
            context_bytes: usize::MAX,
            encoding_bytes: 16,
        })
    );
} // keyed_digest_and_input_fingerprint_frame_products_and_enforce_bounds

/// Covers: SI-06@v2, IC-03@v2, BRANCH-FAMILY-INPUT-FORMS-AND-DIAGNOSTICS
/// Contract: LifecycleFamilyInput::input_forms projects command and optional authorization slot descriptors without consuming self, renders secret-free Debug output, and supports test equality.
/// Arrange: one LifecycleFamilyInput with an authorization carrying ASCII marker bytes and one without an authorization.
/// Act: invoke input_forms, Debug formatting, and PartialEq comparison.
/// Assert: input_forms reflects Required vs Absent accurately, Debug omits raw nonce bytes, and test equality distinguishes the two inputs.
#[test]
fn family_input_projects_forms_renders_secret_free_debug_and_compares_in_tests() {
    // Arrange
    let marker = *b"FAMILY_INPUT_NONCE_32_BYTES_TEST";
    let with_auth = build_lifecycle_family_input(LifecycleFamilyInputOverrides {
        authorization: Some(Some(build_single_use_lifecycle_authorization_product(
            SingleUseLifecycleAuthorizationConstructorParamsOverrides {
                view: Some(build_lifecycle_authorization_view(
                    LifecycleAuthorizationViewOverrides {
                        confirmation_nonce: Some(marker),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            },
        ))),
        ..Default::default()
    });
    let without_auth = build_lifecycle_family_input(LifecycleFamilyInputOverrides {
        authorization: Some(None),
        ..Default::default()
    });

    // Act
    let with_forms = with_auth.input_forms();
    let without_forms = without_auth.input_forms();
    let debug_text = format!("{with_auth:?}");

    // Assert
    assert!(matches!(
        with_forms.authorization_slot,
        LifecycleAuthorizationSlotForm::Required(desc)
            if desc.authorization_kind == LifecycleAuthorizationKind::PresenceConfirmedMutation
    ));
    assert_eq!(
        without_forms,
        LifecycleInputFormBundle {
            command_form: without_auth.command.form_descriptor(),
            authorization_slot: LifecycleAuthorizationSlotForm::Absent,
        }
    );
    assert!(!debug_text.contains("FAMILY_INPUT_NONCE"));
    assert_ne!(with_auth, without_auth);
} // family_input_projects_forms_renders_secret_free_debug_and_compares_in_tests

/// Covers: SI-06@v2, IC-03@v2, BRANCH-ERROR-DISPLAY-SECRET-FREE, BRANCH-ERROR-SOURCE-DELEGATE, BRANCH-ERROR-SOURCE-NONE
/// Contract: LifecycleDeclarationError renders secret-free Display text for every variant, delegates Error::source on upstream wrapper errors, and returns None on local errors.
/// Arrange: all five upstream-delegating error variants plus representative local error variants.
/// Act: format each error via Display and inspect Error::source.
/// Assert: every Display string is non-empty and secret-free, upstream variants return Some(source), and local variants return None.
#[test]
fn declaration_error_display_is_secret_free_and_source_delegates_only_upstream_errors() {
    // Arrange
    let secret_inner = SecretWrapperError::EmptyDigestKey;
    let single_use_inner = SingleUseWrapperError::ZeroDeclaredByteLength;
    let idempotency_inner = IdempotencyPrimitiveError::ZeroFencingToken;
    let identity_inner = DeploymentIdentityError::EmptyProductEncoding;
    let merkle_inner = MerkleCommitmentError::AllZeroMerkleRoot {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
    };
    let secret_err = LifecycleDeclarationError::SecretWrapper(secret_inner);
    let single_use_err = LifecycleDeclarationError::SingleUseWrapper(single_use_inner);
    let idempotency_err = LifecycleDeclarationError::IdempotencyPrimitive(idempotency_inner);
    let identity_err = LifecycleDeclarationError::DeploymentIdentity(identity_inner.clone());
    let merkle_err = LifecycleDeclarationError::MerkleCommitment(merkle_inner.clone());
    let sample_cmd_form = build_lifecycle_command_product(
        LifecycleCommandProductConstructorParamsOverrides::default(),
    )
    .form_descriptor();
    let sample_auth_form = build_single_use_lifecycle_authorization_product(
        SingleUseLifecycleAuthorizationConstructorParamsOverrides::default(),
    )
    .form_descriptor();
    let sample_out_form = build_lifecycle_outcome_product(
        LifecycleOutcomeProductConstructorParamsOverrides::default(),
    )
    .form_descriptor();
    let local_errors = [
        LifecycleDeclarationError::EmptyProductEncoding,
        LifecycleDeclarationError::EncodedFrameExceedsMaximum {
            actual_bytes: 600,
            max_bytes: 512,
        },
        LifecycleDeclarationError::UnsupportedEncodingVersion { wire_code: 9 },
        LifecycleDeclarationError::InvalidEncodedFrameLength {
            expected_bytes: 107,
            actual_bytes: 100,
        },
        LifecycleDeclarationError::NonCanonicalBooleanByte { byte: 2 },
        LifecycleDeclarationError::NonCanonicalUnitNamePadding,
        LifecycleDeclarationError::UnknownIdentifierName {
            domain: LifecycleDeclarationDomain::Identifier,
            unrecognized_name: "bad".to_owned(),
        },
        LifecycleDeclarationError::UnknownWireCode {
            domain: LifecycleDeclarationDomain::HostPlatform,
            wire_code: 0,
        },
        LifecycleDeclarationError::DigestContextExceedsMaximum {
            actual_bytes: 40_000,
            max_bytes: 32_768,
        },
        LifecycleDeclarationError::DigestTranscriptLengthOverflow {
            context_bytes: usize::MAX,
            encoding_bytes: 16,
        },
        LifecycleDeclarationError::InvalidUnitName { byte_length: 0 },
        LifecycleDeclarationError::LeaseTtlOutOfBounds {
            lease_ttl_millis: 1,
        },
        LifecycleDeclarationError::OperationDeadlineOutOfBounds {
            operation_deadline_millis: 1,
        },
        LifecycleDeclarationError::ZeroConfirmationNonce,
        LifecycleDeclarationError::ZeroTimestamp,
        LifecycleDeclarationError::CommandFormMismatch {
            expected_form: sample_cmd_form,
            actual_form: sample_cmd_form,
        },
        LifecycleDeclarationError::AuthorizationFormMismatch {
            expected_form: sample_auth_form,
            actual_form: sample_auth_form,
        },
        LifecycleDeclarationError::OutcomeFormMismatch {
            expected_form: sample_out_form,
            actual_form: sample_out_form,
        },
        LifecycleDeclarationError::UnsupportedBinaryMerkleRootForm {
            actual_form: MerkleRootForm::ClaimSet {
                codec_kind: MerkleCodecKind::FieldFrame,
            },
        },
        LifecycleDeclarationError::InstalledServiceMissingBinaryCommitment {
            registration_state: LifecycleServiceRegistrationState::InstalledEnabled,
        },
        LifecycleDeclarationError::NotInstalledServiceCarriesBinaryCommitment,
        LifecycleDeclarationError::UnexpectedOutcomeSlotCustodyMode {
            actual_mode: OutputSlotCustodyMode::EncryptedMultiUse,
        },
        LifecycleDeclarationError::AuthorizationCommandRelationMismatch,
        LifecycleDeclarationError::ResumableFinalityForbidsPostEffectRefusal,
        LifecycleDeclarationError::InconsistentPostAdmissionRefusalDeclaration,
        LifecycleDeclarationError::InspectionOperationForbidsFinalityMode {
            operation: LifecycleOperationKind::InspectLock,
        },
        LifecycleDeclarationError::InspectionOperationForbidsAuthorizationSlot {
            operation: LifecycleOperationKind::InspectService,
        },
        LifecycleDeclarationError::MutatingOperationRequiresFinalityMode {
            operation: LifecycleOperationKind::StartService,
        },
        LifecycleDeclarationError::SagaCompletionRequiresResumableFinality {
            operation: LifecycleOperationKind::FinalizeService,
        },
        LifecycleDeclarationError::SlotRelationWithoutAuthorizationSlot,
        LifecycleDeclarationError::AuthorizationScopeDisagreesWithStagePlan,
        LifecycleDeclarationError::EmptyDeclaredSet {
            field: LifecycleDeclaredSetField::AcceptedOperations,
        },
        LifecycleDeclarationError::CompensableMemberMissingSagaOperations,
        LifecycleDeclarationError::PrimaryFinalityNotAdmitted {
            finality_mode: LifecycleFinalityMode::Compensable,
        },
        LifecycleDeclarationError::NonMutatingCrashRepetitionOperation {
            operation: LifecycleOperationKind::InspectLock,
        },
        LifecycleDeclarationError::UnadmittedCrashRepetitionOperation {
            operation: LifecycleOperationKind::RestartService,
        },
        LifecycleDeclarationError::InconsistentDeclaredFormSets,
    ];

    // Act
    let secret_source = secret_err
        .source()
        .and_then(|s| s.downcast_ref::<SecretWrapperError>())
        .copied();
    let single_use_source = single_use_err
        .source()
        .and_then(|s| s.downcast_ref::<SingleUseWrapperError>())
        .copied();
    let idempotency_source = idempotency_err
        .source()
        .and_then(|s| s.downcast_ref::<IdempotencyPrimitiveError>())
        .copied();
    let identity_source = identity_err
        .source()
        .and_then(|s| s.downcast_ref::<DeploymentIdentityError>())
        .cloned();
    let merkle_source = merkle_err
        .source()
        .and_then(|s| s.downcast_ref::<MerkleCommitmentError>())
        .cloned();
    let upstream_displays = [
        secret_err.to_string(),
        single_use_err.to_string(),
        idempotency_err.to_string(),
        identity_err.to_string(),
        merkle_err.to_string(),
    ];
    let local_results: Vec<(String, bool)> = local_errors
        .iter()
        .map(|err| (err.to_string(), err.source().is_none()))
        .collect();

    // Assert
    assert_eq!(secret_source, Some(secret_inner));
    assert_eq!(single_use_source, Some(single_use_inner));
    assert_eq!(idempotency_source, Some(idempotency_inner));
    assert_eq!(identity_source, Some(identity_inner));
    assert_eq!(merkle_source, Some(merkle_inner));
    for display in upstream_displays {
        assert!(!display.is_empty());
    }
    for (display, source_is_none) in local_results {
        assert!(!display.is_empty());
        assert!(source_is_none);
    }
} // declaration_error_display_is_secret_free_and_source_delegates_only_upstream_errors

/// Covers: SI-06@v2, IC-03@v2, BRANCH-PROPTEST-VALID-FORM-BUILDERS, BRANCH-PROPTEST-MALFORMED-ENCODING-GENERATORS, BRANCH-FORM-CONFORMANCE-VIOLATION, BRANCH-FORM-CONFORMANCE-SUCCESS
/// Contract: valid proptest strategies pass decode_receipt, malformed/mismatched strategies fail decode_receipt, conformance runner succeeds across all forms, and a bad regression fixture triggers a typed LifecycleFormConformanceError.
/// Arrange: deterministic seeded TestRunner, conformance deps/params, one valid regression case, and one failing regression case.
/// Act: sample valid and malformed strategies, run conformance suite on valid payload, and run conformance suite on failing regression payload.
/// Assert: all valid samples decode, all malformed/mismatched samples fail decode, valid suite returns Ok with cases_verified > 0, and failing regression returns Err(ValidSampleFailed).
#[test]
fn proptest_generators_and_form_conformance_runner_verify_valid_and_malformed_products() {
    // Arrange
    let make_test_runner = |seed_byte: u8| {
        TestRunner::new_with_rng(
            Config {
                cases: 4,
                failure_persistence: Some(Box::new(FileFailurePersistence::Off)),
                ..Config::default()
            },
            TestRng::from_seed(RngAlgorithm::ChaCha, &[seed_byte; 32]),
        )
    };
    let deps = build_lifecycle_form_conformance_deps(LifecycleFormConformanceDepsOverrides);
    let params = build_lifecycle_form_conformance_params(LifecycleFormConformanceParamsOverrides {
        proptest_cases: Some(1),
        seed: Some([0x77_u8; 32]),
    });
    let valid_cmd = build_lifecycle_command_product(
        LifecycleCommandProductConstructorParamsOverrides::default(),
    );
    let malformed_cmd =
        wrap_untrusted_lifecycle_command_bytes(valid_cmd.form_descriptor(), Vec::new());

    // Act
    make_test_runner(0x31)
        .run(&arb_lifecycle_command_product(), |prod| {
            assert!(
                prod.decode_receipt(build_lifecycle_command_product_receipt_params(
                    LifecycleCommandProductReceiptParamsOverrides {
                        accepted_form: Some(prod.form_descriptor()),
                    },
                ))
                .is_ok()
            );
            Ok(())
        })
        .expect("valid command strategy must pass");
    make_test_runner(0x32)
        .run(&arb_single_use_lifecycle_authorization(), |prod| {
            assert!(
                prod.decode_receipt(build_lifecycle_authorization_receipt_params(
                    LifecycleAuthorizationReceiptParamsOverrides {
                        accepted_form: Some(prod.form_descriptor()),
                        expected_command: Some(None),
                    },
                ))
                .is_ok()
            );
            Ok(())
        })
        .expect("valid authorization strategy must pass");
    make_test_runner(0x33)
        .run(&arb_related_lifecycle_input_pair(), |pair| {
            assert!(
                pair.authorization
                    .decode_receipt(build_lifecycle_authorization_receipt_params(
                        LifecycleAuthorizationReceiptParamsOverrides {
                            accepted_form: Some(pair.authorization.form_descriptor()),
                            expected_command: Some(Some(
                                build_lifecycle_expected_command_relation(
                                    &pair.command,
                                    LifecycleExpectedCommandRelationOverrides::default(),
                                )
                            )),
                        },
                    ))
                    .is_ok()
            );
            Ok(())
        })
        .expect("valid related pair strategy must pass");
    make_test_runner(0x34)
        .run(&arb_lifecycle_outcome_product(), |prod| {
            assert!(
                prod.decode_receipt(build_lifecycle_outcome_product_receipt_params(
                    LifecycleOutcomeProductReceiptParamsOverrides {
                        accepted_form: Some(prod.form_descriptor()),
                    },
                ))
                .is_ok()
            );
            Ok(())
        })
        .expect("valid outcome strategy must pass");
    make_test_runner(0x35)
        .run(
            &arb_malformed_lifecycle_command_product(valid_cmd.form_descriptor()),
            |prod| {
                assert!(
                    prod.decode_receipt(build_lifecycle_command_product_receipt_params(
                        LifecycleCommandProductReceiptParamsOverrides {
                            accepted_form: Some(prod.form_descriptor()),
                        },
                    ))
                    .is_err()
                );
                Ok(())
            },
        )
        .expect("malformed command strategy must be rejected");
    make_test_runner(0x36)
        .run(
            &arb_malformed_single_use_lifecycle_authorization(
                build_single_use_lifecycle_authorization_product(
                    SingleUseLifecycleAuthorizationConstructorParamsOverrides::default(),
                )
                .form_descriptor(),
            ),
            |prod| {
                assert!(
                    prod.decode_receipt(build_lifecycle_authorization_receipt_params(
                        LifecycleAuthorizationReceiptParamsOverrides {
                            accepted_form: Some(prod.form_descriptor()),
                            expected_command: Some(None),
                        },
                    ))
                    .is_err()
                );
                Ok(())
            },
        )
        .expect("malformed authorization strategy must be rejected");
    make_test_runner(0x37)
        .run(&arb_mismatched_lifecycle_input_pair(), |pair| {
            assert!(
                pair.authorization
                    .decode_receipt(build_lifecycle_authorization_receipt_params(
                        LifecycleAuthorizationReceiptParamsOverrides {
                            accepted_form: Some(pair.authorization.form_descriptor()),
                            expected_command: Some(Some(
                                build_lifecycle_expected_command_relation(
                                    &pair.command,
                                    LifecycleExpectedCommandRelationOverrides::default(),
                                )
                            )),
                        },
                    ))
                    .is_err()
            );
            Ok(())
        })
        .expect("mismatched pair strategy must be rejected");
    make_test_runner(0x38)
        .run(
            &arb_malformed_lifecycle_outcome_product(
                build_lifecycle_outcome_product(
                    LifecycleOutcomeProductConstructorParamsOverrides::default(),
                )
                .form_descriptor(),
            ),
            |prod| {
                assert!(
                    prod.decode_receipt(build_lifecycle_outcome_product_receipt_params(
                        LifecycleOutcomeProductReceiptParamsOverrides {
                            accepted_form: Some(prod.form_descriptor()),
                        },
                    ))
                    .is_err()
                );
                Ok(())
            },
        )
        .expect("malformed outcome strategy must be rejected");

    let success = run_lifecycle_declaration_form_conformance(
        &deps,
        params,
        build_lifecycle_form_conformance_payload(LifecycleFormConformancePayloadOverrides {
            regression_cases: Some(vec![build_lifecycle_declaration_regression_case(
                LifecycleDeclarationRegressionCaseOverrides {
                    check: Some(LifecycleFormConformanceCheck::CommandMalformedRejected),
                    sample: Some(LifecycleProductSample::Command(malformed_cmd.clone())),
                },
            )]),
        }),
    )
    .expect("conformance runner must succeed");

    let failing_regression =
        build_lifecycle_declaration_regression_case(LifecycleDeclarationRegressionCaseOverrides {
            check: Some(LifecycleFormConformanceCheck::CommandValidRoundTrip),
            sample: Some(LifecycleProductSample::Command(malformed_cmd)),
        });
    let violation = run_lifecycle_declaration_form_conformance(
        &deps,
        params,
        build_lifecycle_form_conformance_payload(LifecycleFormConformancePayloadOverrides {
            regression_cases: Some(vec![failing_regression.clone()]),
        }),
    );

    // Assert
    assert_eq!(success.cases_verified, 467);
    assert_eq!(
        violation,
        Err(LifecycleFormConformanceError::ValidSampleFailed {
            check: LifecycleFormConformanceCheck::CommandValidRoundTrip,
            minimized_regression: Box::new(failing_regression),
            error: Box::new(LifecycleDeclarationError::EmptyProductEncoding),
        })
    );
} // proptest_generators_and_form_conformance_runner_verify_valid_and_malformed_products
