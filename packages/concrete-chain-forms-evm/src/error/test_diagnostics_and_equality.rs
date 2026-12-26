//! Unit tests for secret-free `Debug`/`Display`, `std::error::Error::source`, and `test-support` equality across [`super::EvmChainFormsFailureClassification`], [`super::EvmChainFormsErrorParams`], [`super::EvmChainFormsErrorParts`], and [`super::EvmChainFormsError`] (`CR-09`, `LC-13`, `BS33`, `X33`).

use std::error::Error;

use boundary_wrappers::idempotency_primitives::build_stage_idempotency_key;
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapperConstructorParamsOverrides,
    SecretWrapperError, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUsePayloadKind,
    SingleUseWrapperConstructorParamsOverrides, SingleUseWrapperError,
    build_public_single_use_wrapper, build_single_use_wrapper,
};
use chain_forms_port::acceptance::{ChainFormsAcceptanceSlot, ChainFormsCompositionRefusal};
use chain_forms_port::declaration::{
    ChainFormsDeclarationError, ChainFormsIdentifier, ChainFormsOperationKind, EVM_WORD_BYTES,
};
use chain_forms_port::error::{
    ChainFormsDisposition, ChainFormsInputSlot, ChainFormsPreEffectDisposition,
    ChainFormsSingleUseInput, ChainFormsStageKeyContext,
};
use protocol_products::intent_and_voucher_forms::{
    EvmSignedIntentViewOverrides, SignedIntentConstructorParamsOverrides,
    SignedIntentFormDescriptor, SignedIntentView, build_evm_signed_intent_view,
    build_signed_intent_product,
};

use crate::declaration::{
    EvmChainFormsDeclarationError, EvmDeliveryTranscriptFamily, EvmIntentSignerAuthorityClass,
    EvmPopTranscriptFamily,
};

use super::{
    EvmCanonicalFramingDefect, EvmChainFormsErrorContextOverrides, EvmChainFormsErrorDetail,
    EvmChainFormsErrorParamsOverrides, EvmChainFormsErrorPartsOverrides,
    EvmChainFormsFailureClassification, EvmCodecStage, EvmIntentFieldDefect,
    build_evm_chain_forms_error, build_evm_chain_forms_error_context,
    build_evm_chain_forms_error_params, build_evm_chain_forms_error_parts,
};

/// Covers: CR-09@v2, LC-13, BS33, X33, BRANCH-ERROR-SECRET-FREE-DEBUG-AND-DISPLAY
/// Contract: Debug and Display on EvmChainFormsError emit canonical member, disposition, operation, stage_key, kind, detail, and form-descriptor-only single-use summaries while never exposing private secret or single-use payload bytes.
/// Arrange: one PreEffectRecovered error carrying a secret-backed BoundaryWrapper ("TOP_SECRET_EVM_KEY") and a SignedIntent ("RAW_INTENT_PAYLOAD_MARKER") under a Bound stage key, plus one WithoutInputRecovery error under Absent stage key.
/// Act: format both errors via Debug and Display.
/// Assert: formatted outputs contain canonical spellings ("evm", "value_refusal", "assemble_signed_intent", "eip712_intent_violation", "word_alignment_violation", "bound", "absent", "boundary_single_use_wrapper", "signed_intent_product") and omit both raw payload sentinels.
#[test]
fn error_debug_and_display_emit_canonical_metadata_without_raw_payload_bytes() {
    // Arrange
    let bound_key = build_stage_idempotency_key(Default::default());
    let secret_form = SecretFormDescriptor::WrappingKey {
        declared_byte_length: 18,
    };
    let secret_wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::AssetScoped { secret_form }),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(b"TOP_SECRET_EVM_KEY".to_vec()),
            },
        ))),
    });
    let signed_intent = build_signed_intent_product(SignedIntentConstructorParamsOverrides {
        form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
        view: Some(SignedIntentView::EvmEip712(build_evm_signed_intent_view(
            EvmSignedIntentViewOverrides {
                call_payload: Some(b"RAW_INTENT_PAYLOAD_MARKER".to_vec()),
                ..EvmSignedIntentViewOverrides::default()
            },
        ))),
    });
    let error_with_inputs = build_evm_chain_forms_error(EvmChainFormsErrorParamsOverrides {
        context: Some(build_evm_chain_forms_error_context(
            EvmChainFormsErrorContextOverrides {
                operation: Some(ChainFormsOperationKind::AssembleSignedIntent),
                stage_key: Some(ChainFormsStageKeyContext::Bound(bound_key)),
            },
        )),
        classification: Some(EvmChainFormsFailureClassification::PreEffectRecovered {
            disposition: ChainFormsPreEffectDisposition::ValueRefusal,
            detail: EvmChainFormsErrorDetail::Eip712Intent {
                slot: ChainFormsInputSlot::SignedIntent,
                defect: EvmIntentFieldDefect::InvalidExpiryTimestamp,
            },
            unconsumed_inputs: vec![
                ChainFormsSingleUseInput::BoundaryWrapper(secret_wrapper),
                ChainFormsSingleUseInput::SignedIntent(signed_intent),
            ],
        }),
    });
    let error_without_inputs =
        build_evm_chain_forms_error(EvmChainFormsErrorParamsOverrides::default());

    // Act
    let debug_with = format!("{error_with_inputs:?}");
    let display_with = format!("{error_with_inputs}");
    let debug_without = format!("{error_without_inputs:?}");
    let display_without = format!("{error_without_inputs}");

    // Assert
    for rendered in [&debug_with, &display_with] {
        assert!(rendered.contains("evm"));
        assert!(rendered.contains("value_refusal"));
        assert!(rendered.contains("assemble_signed_intent"));
        assert!(rendered.contains("eip712_intent_violation"));
        assert!(rendered.contains("boundary_single_use_wrapper"));
        assert!(rendered.contains("signed_intent_product"));
        assert!(!rendered.contains("TOP_SECRET_EVM_KEY"));
        assert!(!rendered.contains("RAW_INTENT_PAYLOAD_MARKER"));
    }
    assert!(display_with.contains("stage_key=bound"));
    assert!(display_without.contains("stage_key=absent"));
    assert!(debug_without.contains("word_alignment_violation"));
    assert!(display_without.contains("word_alignment_violation"));
} // error_debug_and_display_emit_canonical_metadata_without_raw_payload_bytes

/// Covers: CR-09@v2, LC-13, BS33, X33, BRANCH-ERROR-TRAIT-SOURCE-UPSTREAM
/// Contract: std::error::Error::source on EvmChainFormsError surfaces all five upstream error variants intact for downcasting.
/// Arrange: five EvmChainFormsError instances wrapping Declaration, PortDeclaration, ReceiptAcceptance, SingleUseCustody, and SecretDigest errors.
/// Act: call Error::source() and downcast_ref::<T>() on each error.
/// Assert: every downcast recovers Some(&expected_upstream_error).
#[test]
fn error_trait_source_surfaces_all_five_upstream_errors_intact() {
    // Arrange
    let expected_declaration = EvmChainFormsDeclarationError::NonEvmPlanParams {
        actual: ChainFormsIdentifier::Pq,
    };
    let expected_port = ChainFormsDeclarationError::InconsistentPlanParams {
        identifier: ChainFormsIdentifier::Evm,
    };
    let expected_acceptance = ChainFormsCompositionRefusal::PlanExpectationViolated {
        slot: ChainFormsAcceptanceSlot::ContentTerms,
    };
    let expected_single_use = SingleUseWrapperError::PayloadKindMismatch {
        expected_kind: SingleUsePayloadKind::Public,
        actual_kind: SingleUsePayloadKind::Secret,
    };
    let expected_secret = SecretWrapperError::MemoryOnlySecretPersistenceRefused {
        material_kind: SecretMaterialKind::PieceGroupKey,
    };
    let declaration_err = build_evm_chain_forms_error(EvmChainFormsErrorParamsOverrides {
        classification: Some(EvmChainFormsFailureClassification::WithoutInputRecovery {
            disposition: ChainFormsDisposition::ValueRefusal,
            detail: EvmChainFormsErrorDetail::Declaration(expected_declaration.clone()),
        }),
        ..Default::default()
    });
    let port_err = build_evm_chain_forms_error(EvmChainFormsErrorParamsOverrides {
        classification: Some(EvmChainFormsFailureClassification::WithoutInputRecovery {
            disposition: ChainFormsDisposition::ValueRefusal,
            detail: EvmChainFormsErrorDetail::PortDeclaration(expected_port.clone()),
        }),
        ..Default::default()
    });
    let acceptance_err = build_evm_chain_forms_error(EvmChainFormsErrorParamsOverrides {
        classification: Some(EvmChainFormsFailureClassification::WithoutInputRecovery {
            disposition: ChainFormsDisposition::ValueRefusal,
            detail: EvmChainFormsErrorDetail::ReceiptAcceptance {
                slot: ChainFormsAcceptanceSlot::ContentTerms,
                source: expected_acceptance.clone(),
            },
        }),
        ..Default::default()
    });
    let single_use_err = build_evm_chain_forms_error(EvmChainFormsErrorParamsOverrides {
        classification: Some(EvmChainFormsFailureClassification::WithoutInputRecovery {
            disposition: ChainFormsDisposition::ValueRefusal,
            detail: EvmChainFormsErrorDetail::SingleUseCustody {
                slot: ChainFormsInputSlot::ClaimVoucher,
                source: expected_single_use,
            },
        }),
        ..Default::default()
    });
    let secret_err = build_evm_chain_forms_error(EvmChainFormsErrorParamsOverrides {
        classification: Some(EvmChainFormsFailureClassification::WithoutInputRecovery {
            disposition: ChainFormsDisposition::ValueRefusal,
            detail: EvmChainFormsErrorDetail::SecretDigest {
                slot: ChainFormsInputSlot::HandshakeKeyCommitment,
                source: expected_secret,
            },
        }),
        ..Default::default()
    });

    // Act
    let recovered_declaration = declaration_err
        .source()
        .and_then(|source| source.downcast_ref::<EvmChainFormsDeclarationError>());
    let recovered_port = port_err
        .source()
        .and_then(|source| source.downcast_ref::<ChainFormsDeclarationError>());
    let recovered_acceptance = acceptance_err
        .source()
        .and_then(|source| source.downcast_ref::<ChainFormsCompositionRefusal>());
    let recovered_single_use = single_use_err
        .source()
        .and_then(|source| source.downcast_ref::<SingleUseWrapperError>());
    let recovered_secret = secret_err
        .source()
        .and_then(|source| source.downcast_ref::<SecretWrapperError>());

    // Assert
    assert_eq!(recovered_declaration, Some(&expected_declaration));
    assert_eq!(recovered_port, Some(&expected_port));
    assert_eq!(recovered_acceptance, Some(&expected_acceptance));
    assert_eq!(recovered_single_use, Some(&expected_single_use));
    assert_eq!(recovered_secret, Some(&expected_secret));
} // error_trait_source_surfaces_all_five_upstream_errors_intact

/// Covers: CR-09@v2, LC-13, BS33, X33, BRANCH-ERROR-TRAIT-SOURCE-NONE
/// Contract: std::error::Error::source on EvmChainFormsError returns None for all eight member-local refusal variants.
/// Arrange: eight EvmChainFormsError instances spanning every member-local EvmChainFormsErrorDetail variant.
/// Act: evaluate Error::source().is_none() on all eight errors.
/// Assert: every member-local error returns None from Error::source().
#[test]
fn error_trait_source_is_none_for_all_eight_member_local_variants() {
    // Arrange
    let member_local_details = [
        EvmChainFormsErrorDetail::WordAlignment {
            slot: ChainFormsInputSlot::StatementTranscript,
            defect: EvmCanonicalFramingDefect::UnalignedWordBoundary,
            actual_byte_length: 33,
            word_bytes: EVM_WORD_BYTES,
        },
        EvmChainFormsErrorDetail::WireLengthOutOfBounds {
            slot: ChainFormsInputSlot::IntentCallPayload,
            actual_byte_length: 1,
            min_byte_length: 64,
            max_byte_length: 524_288,
        },
        EvmChainFormsErrorDetail::PrincipalDerivation {
            slot: ChainFormsInputSlot::ActingIdentity,
            expected_byte_length: 20,
            actual_byte_length: 32,
        },
        EvmChainFormsErrorDetail::DeliveryTranscript {
            family: EvmDeliveryTranscriptFamily::UnchainedLnp22,
            slot: ChainFormsInputSlot::DeliveryStatement,
            defect: EvmCanonicalFramingDefect::NonCanonicalPadding,
        },
        EvmChainFormsErrorDetail::PopTranscript {
            family: EvmPopTranscriptFamily::AlternativeDDual,
            slot: ChainFormsInputSlot::PopStatement,
            defect: EvmCanonicalFramingDefect::TrailingBytesPresent,
        },
        EvmChainFormsErrorDetail::Eip712Intent {
            slot: ChainFormsInputSlot::IntentNonce,
            defect: EvmIntentFieldDefect::ZeroOrInvalidIntentNonce,
        },
        EvmChainFormsErrorDetail::SignerAuthority {
            authority_class: EvmIntentSignerAuthorityClass::DeviceRegistryAccount,
            slot: ChainFormsInputSlot::SignerKeyCommitment,
            defect: EvmIntentFieldDefect::UnauthorizedRotationSigner,
        },
        EvmChainFormsErrorDetail::PrivateCodec {
            stage: EvmCodecStage::SignedIntentAssembly,
            slot: ChainFormsInputSlot::SignedIntent,
            defect: EvmCanonicalFramingDefect::MalformedDynamicOffset,
        },
    ];

    // Act
    let sources_are_none: Vec<bool> = member_local_details
        .into_iter()
        .map(|detail| {
            let error = build_evm_chain_forms_error(EvmChainFormsErrorParamsOverrides {
                context: None,
                classification: Some(EvmChainFormsFailureClassification::WithoutInputRecovery {
                    disposition: ChainFormsDisposition::ValueRefusal,
                    detail,
                }),
            });
            error.source().is_none()
        })
        .collect();

    // Assert
    assert_eq!(sources_are_none, vec![true; 8]);
} // error_trait_source_is_none_for_all_eight_member_local_variants

/// Covers: CR-09@v2, LC-13, BS33, X33, BRANCH-ERROR-TEST-EQ-MATCH
/// Contract: test-configuration PartialEq and Eq return true for matching EvmChainFormsFailureClassification, EvmChainFormsErrorParams, EvmChainFormsErrorParts, and EvmChainFormsError across WithoutInputRecovery and PreEffectRecovered with constant-time equal single-use wrappers.
/// Arrange: pairs of identical WithoutInputRecovery and PreEffectRecovered classifications, params, parts, and errors built through mock builders.
/// Act: compare each matching pair with ==.
/// Assert: every pair compares equal across all four types.
#[test]
fn test_support_equality_matches_for_identical_classifications_params_parts_and_errors() {
    // Arrange
    let params_a = build_evm_chain_forms_error_params(EvmChainFormsErrorParamsOverrides::default());
    let params_b = build_evm_chain_forms_error_params(EvmChainFormsErrorParamsOverrides::default());
    let error_a = build_evm_chain_forms_error(EvmChainFormsErrorParamsOverrides::default());
    let error_b = build_evm_chain_forms_error(EvmChainFormsErrorParamsOverrides::default());
    let parts_a = build_evm_chain_forms_error_parts(EvmChainFormsErrorPartsOverrides::default());
    let parts_b = build_evm_chain_forms_error_parts(EvmChainFormsErrorPartsOverrides::default());

    let pre_effect_detail = EvmChainFormsErrorDetail::Eip712Intent {
        slot: ChainFormsInputSlot::SignedIntent,
        defect: EvmIntentFieldDefect::TranscriptBindingMismatch,
    };
    let class_a = EvmChainFormsFailureClassification::PreEffectRecovered {
        disposition: ChainFormsPreEffectDisposition::ValueRefusal,
        detail: pre_effect_detail.clone(),
        unconsumed_inputs: vec![ChainFormsSingleUseInput::BoundaryWrapper(
            build_public_single_use_wrapper(Default::default()),
        )],
    };
    let class_b = EvmChainFormsFailureClassification::PreEffectRecovered {
        disposition: ChainFormsPreEffectDisposition::ValueRefusal,
        detail: pre_effect_detail.clone(),
        unconsumed_inputs: vec![ChainFormsSingleUseInput::BoundaryWrapper(
            build_public_single_use_wrapper(Default::default()),
        )],
    };
    let pre_error_a = build_evm_chain_forms_error(EvmChainFormsErrorParamsOverrides {
        classification: Some(EvmChainFormsFailureClassification::PreEffectRecovered {
            disposition: ChainFormsPreEffectDisposition::ValueRefusal,
            detail: pre_effect_detail.clone(),
            unconsumed_inputs: vec![ChainFormsSingleUseInput::BoundaryWrapper(
                build_public_single_use_wrapper(Default::default()),
            )],
        }),
        ..Default::default()
    });
    let pre_error_b = build_evm_chain_forms_error(EvmChainFormsErrorParamsOverrides {
        classification: Some(EvmChainFormsFailureClassification::PreEffectRecovered {
            disposition: ChainFormsPreEffectDisposition::ValueRefusal,
            detail: pre_effect_detail,
            unconsumed_inputs: vec![ChainFormsSingleUseInput::BoundaryWrapper(
                build_public_single_use_wrapper(Default::default()),
            )],
        }),
        ..Default::default()
    });

    // Act
    let params_match = params_a == params_b;
    let errors_match = error_a == error_b;
    let parts_match = parts_a == parts_b;
    let classifications_match = class_a == class_b;
    let pre_errors_match = pre_error_a == pre_error_b;

    // Assert
    assert!(params_match);
    assert!(errors_match);
    assert!(parts_match);
    assert!(classifications_match);
    assert!(pre_errors_match);
} // test_support_equality_matches_for_identical_classifications_params_parts_and_errors

/// Covers: CR-09@v2, LC-13, BS33, X33, BRANCH-ERROR-TEST-EQ-MISMATCH
/// Contract: test-configuration PartialEq returns false when classification arm, disposition, context, detail, unconsumed_inputs length, or unconsumed_inputs payload bytes differ.
/// Arrange: baseline WithoutInputRecovery and PreEffectRecovered values paired with single-field mutations across arm, disposition, context, detail, input length, and input byte content.
/// Act: evaluate != across every mismatched pair on classification, params, parts, and EvmChainFormsError.
/// Assert: every single-field mismatch evaluates unequal.
#[test]
fn test_support_equality_detects_mismatches_across_arm_disposition_context_detail_and_inputs() {
    // Arrange
    let base_detail = EvmChainFormsErrorDetail::WordAlignment {
        slot: ChainFormsInputSlot::StatementTranscript,
        defect: EvmCanonicalFramingDefect::UnalignedWordBoundary,
        actual_byte_length: 33,
        word_bytes: EVM_WORD_BYTES,
    };
    let other_detail = EvmChainFormsErrorDetail::WordAlignment {
        slot: ChainFormsInputSlot::StatementTranscript,
        defect: EvmCanonicalFramingDefect::NonCanonicalPadding,
        actual_byte_length: 33,
        word_bytes: EVM_WORD_BYTES,
    };
    let base_without = build_evm_chain_forms_error(EvmChainFormsErrorParamsOverrides::default());
    let arm_mismatch = build_evm_chain_forms_error(EvmChainFormsErrorParamsOverrides {
        context: None,
        classification: Some(EvmChainFormsFailureClassification::PreEffectRecovered {
            disposition: ChainFormsPreEffectDisposition::ValueRefusal,
            detail: base_detail.clone(),
            unconsumed_inputs: Vec::new(),
        }),
    });
    let disposition_mismatch = build_evm_chain_forms_error(EvmChainFormsErrorParamsOverrides {
        context: None,
        classification: Some(EvmChainFormsFailureClassification::WithoutInputRecovery {
            disposition: ChainFormsDisposition::PreEffectFailure,
            detail: base_detail.clone(),
        }),
    });
    let context_mismatch = build_evm_chain_forms_error(EvmChainFormsErrorParamsOverrides {
        context: Some(build_evm_chain_forms_error_context(
            EvmChainFormsErrorContextOverrides {
                operation: Some(ChainFormsOperationKind::AssembleSignedIntent),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let detail_mismatch = build_evm_chain_forms_error(EvmChainFormsErrorParamsOverrides {
        classification: Some(EvmChainFormsFailureClassification::WithoutInputRecovery {
            disposition: ChainFormsDisposition::ValueRefusal,
            detail: other_detail.clone(),
        }),
        ..Default::default()
    });
    let base_pre = build_evm_chain_forms_error(EvmChainFormsErrorParamsOverrides {
        classification: Some(EvmChainFormsFailureClassification::PreEffectRecovered {
            disposition: ChainFormsPreEffectDisposition::ValueRefusal,
            detail: base_detail.clone(),
            unconsumed_inputs: vec![ChainFormsSingleUseInput::BoundaryWrapper(
                build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Public(vec![0x01, 0x02, 0x03, 0x04])),
                    ..Default::default()
                }),
            )],
        }),
        ..Default::default()
    });
    let pre_disposition_mismatch = build_evm_chain_forms_error(EvmChainFormsErrorParamsOverrides {
        classification: Some(EvmChainFormsFailureClassification::PreEffectRecovered {
            disposition: ChainFormsPreEffectDisposition::PreEffectFailure,
            detail: base_detail.clone(),
            unconsumed_inputs: vec![ChainFormsSingleUseInput::BoundaryWrapper(
                build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Public(vec![0x01, 0x02, 0x03, 0x04])),
                    ..Default::default()
                }),
            )],
        }),
        ..Default::default()
    });
    let input_len_mismatch = build_evm_chain_forms_error(EvmChainFormsErrorParamsOverrides {
        classification: Some(EvmChainFormsFailureClassification::PreEffectRecovered {
            disposition: ChainFormsPreEffectDisposition::ValueRefusal,
            detail: base_detail.clone(),
            unconsumed_inputs: Vec::new(),
        }),
        ..Default::default()
    });
    let input_bytes_mismatch = build_evm_chain_forms_error(EvmChainFormsErrorParamsOverrides {
        classification: Some(EvmChainFormsFailureClassification::PreEffectRecovered {
            disposition: ChainFormsPreEffectDisposition::ValueRefusal,
            detail: base_detail.clone(),
            unconsumed_inputs: vec![ChainFormsSingleUseInput::BoundaryWrapper(
                build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Public(vec![0x01, 0x02, 0x03, 0xFF])),
                    ..Default::default()
                }),
            )],
        }),
        ..Default::default()
    });
    let class_without = EvmChainFormsFailureClassification::WithoutInputRecovery {
        disposition: ChainFormsDisposition::ValueRefusal,
        detail: base_detail.clone(),
    };
    let class_pre = EvmChainFormsFailureClassification::PreEffectRecovered {
        disposition: ChainFormsPreEffectDisposition::ValueRefusal,
        detail: base_detail,
        unconsumed_inputs: Vec::new(),
    };
    let base_parts = build_evm_chain_forms_error_parts(EvmChainFormsErrorPartsOverrides::default());
    let parts_disposition_mismatch =
        build_evm_chain_forms_error_parts(EvmChainFormsErrorPartsOverrides {
            disposition: Some(ChainFormsDisposition::PreEffectFailure),
            ..Default::default()
        });
    let parts_context_mismatch =
        build_evm_chain_forms_error_parts(EvmChainFormsErrorPartsOverrides {
            context: Some(build_evm_chain_forms_error_context(
                EvmChainFormsErrorContextOverrides {
                    operation: Some(ChainFormsOperationKind::ExtractSignedIntentTranscript),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let parts_detail_mismatch =
        build_evm_chain_forms_error_parts(EvmChainFormsErrorPartsOverrides {
            detail: Some(other_detail.clone()),
            ..Default::default()
        });
    let parts_inputs_mismatch =
        build_evm_chain_forms_error_parts(EvmChainFormsErrorPartsOverrides {
            unconsumed_inputs: Some(vec![ChainFormsSingleUseInput::BoundaryWrapper(
                build_public_single_use_wrapper(Default::default()),
            )]),
            ..Default::default()
        });
    let base_params =
        build_evm_chain_forms_error_params(EvmChainFormsErrorParamsOverrides::default());
    let params_context_mismatch =
        build_evm_chain_forms_error_params(EvmChainFormsErrorParamsOverrides {
            context: Some(build_evm_chain_forms_error_context(
                EvmChainFormsErrorContextOverrides {
                    operation: Some(ChainFormsOperationKind::ExtractSignedIntentTranscript),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let params_classification_mismatch =
        build_evm_chain_forms_error_params(EvmChainFormsErrorParamsOverrides {
            classification: Some(EvmChainFormsFailureClassification::WithoutInputRecovery {
                disposition: ChainFormsDisposition::ValueRefusal,
                detail: other_detail,
            }),
            ..Default::default()
        });

    // Act
    let inequalities = [
        class_without != class_pre,
        class_pre != class_without,
        base_without != arm_mismatch,
        arm_mismatch != base_without,
        base_without != disposition_mismatch,
        base_without != context_mismatch,
        base_without != detail_mismatch,
        base_pre != pre_disposition_mismatch,
        base_pre != input_len_mismatch,
        base_pre != input_bytes_mismatch,
        base_parts != parts_disposition_mismatch,
        base_parts != parts_context_mismatch,
        base_parts != parts_detail_mismatch,
        base_parts != parts_inputs_mismatch,
        base_params != params_context_mismatch,
        base_params != params_classification_mismatch,
    ];

    // Assert
    assert_eq!(inequalities, [true; 16]);
} // test_support_equality_detects_mismatches_across_arm_disposition_context_detail_and_inputs
