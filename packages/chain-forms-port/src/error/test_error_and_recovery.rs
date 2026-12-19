//! Unit tests for [`super::ChainFormsError`] construction, context/cause inspection, opaque-source downcasting, by-move single-use recovery, secret-free diagnostics, and outer `test-support` equality (`CR-09@v2`, `LC-13@v2`).

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    SettlementOutcomeEnvelopeConstructorParamsOverrides,
    StageIdempotencyKeyConstructorParamsOverrides, build_settlement_outcome_envelope,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_public_single_use_wrapper, build_single_use_wrapper,
};
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherConstructorParamsOverrides, EvmSignedIntentViewOverrides,
    SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor,
    SignedIntentReceiptParamsOverrides, SignedIntentView, build_claim_voucher_product,
    build_evm_signed_intent_view, build_signed_intent_product, build_signed_intent_receipt_params,
};

use crate::declaration::{ChainFormsIdentifier, ChainFormsOperationKind};

use super::{
    ChainFormsDisposition, ChainFormsError, ChainFormsErrorCause, ChainFormsErrorContextOverrides,
    ChainFormsErrorDomain, ChainFormsErrorIdentifierError, ChainFormsErrorParamsOverrides,
    ChainFormsErrorPartsOverrides, ChainFormsFailureClassification, ChainFormsInputSlot,
    ChainFormsMemberContext, ChainFormsPreEffectCause, ChainFormsPreEffectDisposition,
    ChainFormsRefusalDetail, ChainFormsSingleUseInput, ChainFormsSingleUseInputKind,
    ChainFormsStageKeyContext, SampleChainFormsMemberError, SampleChainFormsMemberErrorOverrides,
    build_chain_forms_error, build_chain_forms_error_context, build_chain_forms_error_params,
    build_chain_forms_error_parts, build_sample_chain_forms_member_error,
};

/// Covers: CR-09@v2, BRANCH-ERROR-NEW-WITHOUT-INPUT-RECOVERY@v2, BRANCH-ERROR-INSPECT-CONTEXT-AND-INPUTS@v2, BRANCH-ERROR-CAUSE-INSPECT-REFUSAL-DETAIL@v2, BRANCH-ERROR-DOWNCAST-MEMBER-SOURCE-MISMATCH-OR-REFUSAL@v2, BRANCH-ERROR-TRAIT-SOURCE-NONE
/// Contract: ChainFormsError::new over WithoutInputRecovery boxes disposition, context, refusal detail, and empty unconsumed_inputs inside a pointer-sized (< 128 bytes) ChainFormsError, returning Some(detail) from refusal_detail() and None from member_source(), downcast_member_source(), and Error::source().
/// Arrange: a bound StageIdempotencyKey, Selected(Pq) EncodeStatementTranscript context, and ReplayedFailure refusal detail under SettledPostEffectFailure.
/// Act: construct ChainFormsError via ChainFormsError::new and inspect size_of::<ChainFormsError>(), all non-consuming accessors, downcast_member_source, and Error::source.
/// Assert: size_of::<ChainFormsError>() equals size_of::<usize>() and is < 128 bytes, whole error equals expected outer error, disposition/context/refusal_detail match, unconsumed_single_use_inputs is empty, and member_source / downcast_member_source / Error::source are None.
#[test]
fn chain_forms_error_new_without_input_recovery_exposes_context_refusal_detail_and_none_source() {
    // Arrange
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let outcome = build_settlement_outcome_envelope(
        SettlementOutcomeEnvelopeConstructorParamsOverrides::default(),
    );
    let expected_detail = ChainFormsRefusalDetail::ReplayedFailure { outcome };
    let context = build_chain_forms_error_context(ChainFormsErrorContextOverrides {
        member: Some(ChainFormsMemberContext::Selected(ChainFormsIdentifier::Pq)),
        operation: Some(ChainFormsOperationKind::EncodeStatementTranscript),
        stage_key: Some(ChainFormsStageKeyContext::Bound(stage_key)),
    });
    let expected_error = build_chain_forms_error(ChainFormsErrorParamsOverrides {
        context: Some(context),
        classification: Some(ChainFormsFailureClassification::WithoutInputRecovery {
            disposition: ChainFormsDisposition::SettledPostEffectFailure,
            cause: ChainFormsErrorCause::RefusalDetail(expected_detail.clone()),
        }),
    });

    // Act
    let error = ChainFormsError::new(build_chain_forms_error_params(
        ChainFormsErrorParamsOverrides {
            context: Some(context),
            classification: Some(ChainFormsFailureClassification::WithoutInputRecovery {
                disposition: ChainFormsDisposition::SettledPostEffectFailure,
                cause: ChainFormsErrorCause::RefusalDetail(expected_detail.clone()),
            }),
        },
    ));
    let error_size = std::mem::size_of::<ChainFormsError>();

    // Assert
    assert_eq!(error_size, std::mem::size_of::<usize>());
    assert!(error_size < 128);
    assert_eq!(error, expected_error);
    assert_eq!(
        error.disposition(),
        ChainFormsDisposition::SettledPostEffectFailure
    );
    assert_eq!(error.context(), context);
    assert_eq!(
        error.member(),
        ChainFormsMemberContext::Selected(ChainFormsIdentifier::Pq)
    );
    assert_eq!(
        error.operation(),
        ChainFormsOperationKind::EncodeStatementTranscript
    );
    assert_eq!(
        error.stage_key(),
        ChainFormsStageKeyContext::Bound(stage_key)
    );
    assert!(error.unconsumed_single_use_inputs().is_empty());
    assert_eq!(error.refusal_detail(), Some(&expected_detail));
    assert!(error.member_source().is_none());
    assert_eq!(
        error.downcast_member_source::<SampleChainFormsMemberError>(),
        None
    );
    assert!(error.source().is_none());
} // chain_forms_error_new_without_input_recovery_exposes_context_refusal_detail_and_none_source

/// Covers: CR-09@v2, LC-13@v2, BRANCH-ERROR-NEW-PRE-EFFECT-RECOVERED@v2, BRANCH-ERROR-INSPECT-CONTEXT-AND-INPUTS@v2, BRANCH-ERROR-CAUSE-INSPECT-MEMBER-SOURCE@v2, BRANCH-ERROR-DOWNCAST-MEMBER-SOURCE-MATCH@v2, BRANCH-ERROR-DOWNCAST-MEMBER-SOURCE-MISMATCH-OR-REFUSAL@v2, BRANCH-ERROR-TRAIT-SOURCE-MEMBER
/// Contract: ChainFormsError::new over PreEffectRecovered boxes the projected pre-effect disposition, context, opaque cause, and unconsumed move-only inputs inside a pointer-sized (< 128 bytes) Send + Sync + 'static ChainFormsError, surfaces the concrete member error via member_source(), downcast_member_source::<E>(), and Error::source(), and returns None when downcasting to an unrelated error type.
/// Arrange: SampleChainFormsMemberError (code 4_777), an unconsumed EvmEip712 SignedIntent input, and AssembleSignedIntent context.
/// Act: construct ChainFormsError under PreEffectRecovered (PreEffectFailure) and inspect size_of_val, outer equality, member_source, downcast_member_source for matching and non-matching types, Error::source, and unconsumed_single_use_inputs.
/// Assert: ChainFormsError satisfies Send + Sync + 'static with size_of_val equal to size_of::<usize>() (< 128 bytes), whole error equals expected outer error, matching downcast and Error::source recover SampleChainFormsMemberError intact, mismatched downcast returns None, refusal_detail is None, and unconsumed_single_use_inputs borrows the SignedIntent input.
#[test]
fn chain_forms_error_new_pre_effect_recovered_preserves_opaque_member_source_and_downcasting() {
    fn assert_send_sync_static<T: Send + Sync + 'static>() {}

    // Arrange
    assert_send_sync_static::<ChainFormsError>();
    let member_err = build_sample_chain_forms_member_error(SampleChainFormsMemberErrorOverrides {
        code: Some(4_777),
        detail: Some("signer commitment verification refused"),
    });
    let context = build_chain_forms_error_context(ChainFormsErrorContextOverrides {
        member: Some(ChainFormsMemberContext::Selected(ChainFormsIdentifier::Evm)),
        operation: Some(ChainFormsOperationKind::AssembleSignedIntent),
        stage_key: Some(ChainFormsStageKeyContext::Absent),
    });
    let expected_intent = ChainFormsSingleUseInput::SignedIntent(build_signed_intent_product(
        SignedIntentConstructorParamsOverrides::default(),
    ));
    let actual_intent = ChainFormsSingleUseInput::SignedIntent(build_signed_intent_product(
        SignedIntentConstructorParamsOverrides::default(),
    ));
    let expected_error = build_chain_forms_error(ChainFormsErrorParamsOverrides {
        context: Some(context),
        classification: Some(ChainFormsFailureClassification::PreEffectRecovered {
            disposition: ChainFormsPreEffectDisposition::PreEffectFailure,
            cause: ChainFormsPreEffectCause::from_member_error(member_err.clone()),
            unconsumed_inputs: vec![expected_intent],
        }),
    });

    // Act
    let error = ChainFormsError::new(build_chain_forms_error_params(
        ChainFormsErrorParamsOverrides {
            context: Some(context),
            classification: Some(ChainFormsFailureClassification::PreEffectRecovered {
                disposition: ChainFormsPreEffectDisposition::PreEffectFailure,
                cause: ChainFormsPreEffectCause::from_member_error(member_err.clone()),
                unconsumed_inputs: vec![actual_intent],
            }),
        },
    ));
    let matching_downcast = error.downcast_member_source::<SampleChainFormsMemberError>();
    let mismatched_downcast = error.downcast_member_source::<ChainFormsErrorIdentifierError>();
    let std_source_downcast = error
        .source()
        .and_then(|source| source.downcast_ref::<SampleChainFormsMemberError>());
    let error_size = std::mem::size_of_val(&error);

    // Assert
    assert_eq!(error_size, std::mem::size_of::<usize>());
    assert!(error_size < 128);
    assert_eq!(error, expected_error);
    assert_eq!(error.disposition(), ChainFormsDisposition::PreEffectFailure);
    assert!(error.member_source().is_some());
    assert_eq!(error.refusal_detail(), None);
    assert_eq!(matching_downcast, Some(&member_err));
    assert_eq!(mismatched_downcast, None);
    assert_eq!(std_source_downcast, Some(&member_err));
    assert_eq!(error.unconsumed_single_use_inputs().len(), 1);
    assert_eq!(
        error.unconsumed_single_use_inputs()[0].kind(),
        ChainFormsSingleUseInputKind::SignedIntent
    );
} // chain_forms_error_new_pre_effect_recovered_preserves_opaque_member_source_and_downcasting

/// Covers: CR-09@v2, LC-13@v2, BRANCH-ERROR-EXTRACT-UNCONSUMED-INPUTS-BY-MOVE@v2, BRANCH-ERROR-INTO-PARTS-BY-MOVE@v2
/// Contract: into_unconsumed_single_use_inputs moves every unconsumed single-use wrapper/product out intact, and into_parts decomposes ChainFormsError by move into ChainFormsErrorParts preserving disposition, context, opaque cause, and unconsumed inputs.
/// Arrange: two PreEffectRecovered ChainFormsError values carrying BoundaryWrapper, EvmEip712 SignedIntent (with call_payload [0x91, 0x92, 0x93, 0x94]), and ClaimVoucher alongside SampleChainFormsMemberError.
/// Act: extract Vec<ChainFormsSingleUseInput> from the first error via into_unconsumed_single_use_inputs(), decode the recovered SignedIntent receipt, and decompose the second error via into_parts().
/// Assert: extracted vector equals the three expected single-use inputs, decoded SignedIntent view preserves call_payload [0x91, 0x92, 0x93, 0x94], and decomposed ChainFormsErrorParts equals expected parts with intact downcastable MemberSource.
#[test]
fn chain_forms_error_extracts_unconsumed_single_use_inputs_and_parts_by_move() {
    // Arrange
    let custom_view =
        SignedIntentView::EvmEip712(build_evm_signed_intent_view(EvmSignedIntentViewOverrides {
            call_payload: Some(vec![0x91, 0x92, 0x93, 0x94]),
            ..EvmSignedIntentViewOverrides::default()
        }));
    let member_err = build_sample_chain_forms_member_error(SampleChainFormsMemberErrorOverrides {
        code: Some(4_888),
        detail: Some("recoverable pre-effect refusal"),
    });
    let context = build_chain_forms_error_context(ChainFormsErrorContextOverrides {
        member: Some(ChainFormsMemberContext::Selected(ChainFormsIdentifier::Evm)),
        operation: Some(ChainFormsOperationKind::ExtractSignedIntentTranscript),
        stage_key: Some(ChainFormsStageKeyContext::Absent),
    });
    let first_error = build_chain_forms_error(ChainFormsErrorParamsOverrides {
        context: Some(context),
        classification: Some(ChainFormsFailureClassification::PreEffectRecovered {
            disposition: ChainFormsPreEffectDisposition::ValueRefusal,
            cause: ChainFormsPreEffectCause::ReceiptFormRefusal {
                expected_slot: ChainFormsInputSlot::SignedIntent,
            },
            unconsumed_inputs: vec![
                ChainFormsSingleUseInput::BoundaryWrapper(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides::default(),
                )),
                ChainFormsSingleUseInput::SignedIntent(build_signed_intent_product(
                    SignedIntentConstructorParamsOverrides {
                        form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
                        view: Some(custom_view.clone()),
                    },
                )),
                ChainFormsSingleUseInput::ClaimVoucher(build_claim_voucher_product(
                    ClaimVoucherConstructorParamsOverrides::default(),
                )),
            ],
        }),
    });
    let second_error = build_chain_forms_error(ChainFormsErrorParamsOverrides {
        context: Some(context),
        classification: Some(ChainFormsFailureClassification::PreEffectRecovered {
            disposition: ChainFormsPreEffectDisposition::PreEffectFailure,
            cause: ChainFormsPreEffectCause::from_member_error(member_err.clone()),
            unconsumed_inputs: vec![ChainFormsSingleUseInput::SignedIntent(
                build_signed_intent_product(SignedIntentConstructorParamsOverrides {
                    form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
                    view: Some(custom_view.clone()),
                }),
            )],
        }),
    });
    let expected_extracted = vec![
        ChainFormsSingleUseInput::BoundaryWrapper(build_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides::default(),
        )),
        ChainFormsSingleUseInput::SignedIntent(build_signed_intent_product(
            SignedIntentConstructorParamsOverrides {
                form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
                view: Some(custom_view.clone()),
            },
        )),
        ChainFormsSingleUseInput::ClaimVoucher(build_claim_voucher_product(
            ClaimVoucherConstructorParamsOverrides::default(),
        )),
    ];
    let expected_parts = build_chain_forms_error_parts(ChainFormsErrorPartsOverrides {
        disposition: Some(ChainFormsDisposition::PreEffectFailure),
        context: Some(context),
        cause: Some(ChainFormsErrorCause::from_member_error(member_err.clone())),
        unconsumed_inputs: Some(vec![ChainFormsSingleUseInput::SignedIntent(
            build_signed_intent_product(SignedIntentConstructorParamsOverrides {
                form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
                view: Some(custom_view.clone()),
            }),
        )]),
    });

    // Act
    let extracted = first_error.into_unconsumed_single_use_inputs();
    let parts = second_error.into_parts();

    // Assert
    assert_eq!(extracted, expected_extracted);
    let mut extracted_iter = extracted.into_iter();
    let _first = extracted_iter.next();
    let second_item = extracted_iter.next();
    let decoded_intent = match second_item {
        Some(ChainFormsSingleUseInput::SignedIntent(product)) => product
            .decode_receipt(build_signed_intent_receipt_params(
                SignedIntentReceiptParamsOverrides::default(),
            ))
            .ok(),
        Some(
            ChainFormsSingleUseInput::BoundaryWrapper(_)
            | ChainFormsSingleUseInput::ClaimVoucher(_),
        )
        | None => None,
    };
    assert_eq!(decoded_intent, Some(custom_view));
    assert_eq!(parts, expected_parts);
    let recovered_from_parts = match &parts.cause {
        ChainFormsErrorCause::MemberSource(source) => {
            source.downcast_ref::<SampleChainFormsMemberError>()
        }
        ChainFormsErrorCause::RefusalDetail(_) => None,
    };
    assert_eq!(recovered_from_parts, Some(&member_err));
} // chain_forms_error_extracts_unconsumed_single_use_inputs_and_parts_by_move

/// Covers: CR-09@v2, LC-13@v2, BRANCH-ERROR-SECRET-FREE-DEBUG-AND-DISPLAY
/// Contract: Debug and Display on ChainFormsError format disposition, member, operation, stage-key state, cause, and form-descriptor-only single-use summaries without reading or emitting private secret bytes.
/// Arrange: one PreEffectRecovered ChainFormsError with a bound StageIdempotencyKey, SampleChainFormsMemberError, and secret-backed BoundaryWrapper carrying "TOP_SECRET_KEY_BYTES", plus one Unbound WithoutInputRecovery ChainFormsError.
/// Act: format both ChainFormsError instances via Debug and Display.
/// Assert: formatted outputs include canonical disposition, member, operation, and input-kind spellings while omitting "TOP_SECRET_KEY_BYTES".
#[test]
fn chain_forms_error_debug_and_display_render_secret_free_context_and_descriptors() {
    // Arrange
    let secret_form = SecretFormDescriptor::IdentitySigningKey {
        declared_byte_length: 20,
    };
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(secret_form),
        secret_bytes: Some(b"TOP_SECRET_KEY_BYTES".to_vec()),
    });
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let recovered_err = build_chain_forms_error(ChainFormsErrorParamsOverrides {
        context: Some(build_chain_forms_error_context(
            ChainFormsErrorContextOverrides {
                member: Some(ChainFormsMemberContext::Selected(ChainFormsIdentifier::Evm)),
                operation: Some(ChainFormsOperationKind::AssembleSignedIntent),
                stage_key: Some(ChainFormsStageKeyContext::Bound(stage_key)),
            },
        )),
        classification: Some(ChainFormsFailureClassification::PreEffectRecovered {
            disposition: ChainFormsPreEffectDisposition::ValueRefusal,
            cause: ChainFormsPreEffectCause::from_member_error(
                build_sample_chain_forms_member_error(SampleChainFormsMemberErrorOverrides {
                    code: Some(4_901),
                    detail: Some("bad signature frame"),
                }),
            ),
            unconsumed_inputs: vec![ChainFormsSingleUseInput::BoundaryWrapper(
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SingleUseFormDescriptor::AssetScoped { secret_form }),
                    material: Some(SingleUseMaterial::Secret(secret)),
                }),
            )],
        }),
    });
    let unbound_err = build_chain_forms_error(ChainFormsErrorParamsOverrides {
        context: Some(build_chain_forms_error_context(
            ChainFormsErrorContextOverrides {
                member: Some(ChainFormsMemberContext::Unbound),
                operation: Some(ChainFormsOperationKind::DerivePrincipal),
                stage_key: Some(ChainFormsStageKeyContext::Absent),
            },
        )),
        classification: Some(ChainFormsFailureClassification::WithoutInputRecovery {
            disposition: ChainFormsDisposition::ValueRefusal,
            cause: ChainFormsErrorCause::RefusalDetail(
                ChainFormsRefusalDetail::UnselectedIdentifier {
                    identifier: ChainFormsIdentifier::Pq,
                },
            ),
        }),
    });

    // Act
    let recovered_debug = format!("{recovered_err:?}");
    let recovered_display = format!("{recovered_err}");
    let unbound_display = format!("{unbound_err}");

    // Assert
    assert!(recovered_display.contains("value_refusal"));
    assert!(recovered_display.contains("evm"));
    assert!(recovered_display.contains("assemble_signed_intent"));
    assert!(recovered_display.contains("boundary_single_use_wrapper"));
    assert!(!recovered_debug.contains("TOP_SECRET_KEY_BYTES"));
    assert!(!recovered_display.contains("TOP_SECRET_KEY_BYTES"));
    assert!(unbound_display.contains("unbound"));
    assert!(unbound_display.contains("derive_principal"));
    assert!(unbound_display.contains("pq"));
} // chain_forms_error_debug_and_display_render_secret_free_context_and_descriptors

/// Covers: CR-09@v2, LC-13@v2, BRANCH-ERROR-TEST-OUTER-EQ-MATCH, BRANCH-ERROR-TEST-OUTER-EQ-MISMATCH
/// Contract: under test-support, PartialEq across ChainFormsErrorCause, ChainFormsPreEffectCause, ChainFormsFailureClassification, ChainFormsErrorParams, ChainFormsErrorParts, and ChainFormsError matches equal outer metadata and constant-time-equal unconsumed inputs regardless of opaque MemberSource payload, and rejects every disposition, context, cause-arm, or single-use input mismatch.
/// Arrange: matching MemberSource pairs holding distinct concrete error types, matching RefusalDetail pairs, and counterfactuals differing in disposition, context, cause arm, refusal variant, unconsumed_inputs length, and wrapper content.
/// Act: compare pairs with == and != across all six outer-equality types.
/// Assert: matching structures compare equal even across distinct opaque boxed member errors, while every metadata, cause, or wrapper-payload difference compares unequal.
#[test]
fn outer_equality_matches_equivalent_structures_ignoring_opaque_payloads_and_detects_mismatches() {
    // Arrange
    let first_member =
        build_sample_chain_forms_member_error(SampleChainFormsMemberErrorOverrides {
            code: Some(100),
            detail: Some("first opaque payload"),
        });
    let second_member = ChainFormsErrorIdentifierError::InvalidWireCode {
        domain: ChainFormsErrorDomain::ErrorDomain,
        wire_code: 0,
    };
    let cause_member_a = ChainFormsErrorCause::from_member_error(first_member.clone());
    let cause_member_b = ChainFormsErrorCause::from_member_error(second_member.clone());
    let cause_refusal_lease =
        ChainFormsErrorCause::RefusalDetail(ChainFormsRefusalDetail::LiveLeaseConflict);
    let pre_cause_a = ChainFormsPreEffectCause::from_member_error(first_member);
    let pre_cause_b = ChainFormsPreEffectCause::from_member_error(second_member);
    let pre_cause_mismatch = ChainFormsPreEffectCause::KeyPayloadMismatch;
    let pre_cause_slot_a = ChainFormsPreEffectCause::ReceiptFormRefusal {
        expected_slot: ChainFormsInputSlot::IntentNonce,
    };
    let pre_cause_slot_b = ChainFormsPreEffectCause::ReceiptFormRefusal {
        expected_slot: ChainFormsInputSlot::IntentSignature,
    };
    let params_a = build_chain_forms_error_params(ChainFormsErrorParamsOverrides {
        context: None,
        classification: Some(ChainFormsFailureClassification::PreEffectRecovered {
            disposition: ChainFormsPreEffectDisposition::ValueRefusal,
            cause: pre_cause_a,
            unconsumed_inputs: vec![ChainFormsSingleUseInput::BoundaryWrapper(
                build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Public(vec![0x01, 0x02])),
                    ..SingleUseWrapperConstructorParamsOverrides::default()
                }),
            )],
        }),
    });
    let params_b = build_chain_forms_error_params(ChainFormsErrorParamsOverrides {
        context: None,
        classification: Some(ChainFormsFailureClassification::PreEffectRecovered {
            disposition: ChainFormsPreEffectDisposition::ValueRefusal,
            cause: pre_cause_b,
            unconsumed_inputs: vec![ChainFormsSingleUseInput::BoundaryWrapper(
                build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Public(vec![0x01, 0x02])),
                    ..SingleUseWrapperConstructorParamsOverrides::default()
                }),
            )],
        }),
    });
    let params_diff_payload = build_chain_forms_error_params(ChainFormsErrorParamsOverrides {
        context: None,
        classification: Some(ChainFormsFailureClassification::PreEffectRecovered {
            disposition: ChainFormsPreEffectDisposition::ValueRefusal,
            cause: ChainFormsPreEffectCause::from_member_error(
                build_sample_chain_forms_member_error(
                    SampleChainFormsMemberErrorOverrides::default(),
                ),
            ),
            unconsumed_inputs: vec![ChainFormsSingleUseInput::BoundaryWrapper(
                build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Public(vec![0x01, 0xFF])),
                    ..SingleUseWrapperConstructorParamsOverrides::default()
                }),
            )],
        }),
    });
    let params_without_recovery =
        build_chain_forms_error_params(ChainFormsErrorParamsOverrides::default());
    let parts_a = build_chain_forms_error_parts(ChainFormsErrorPartsOverrides {
        cause: Some(ChainFormsErrorCause::from_member_error(
            build_sample_chain_forms_member_error(SampleChainFormsMemberErrorOverrides {
                code: Some(11),
                detail: Some("alpha"),
            }),
        )),
        ..ChainFormsErrorPartsOverrides::default()
    });
    let parts_b = build_chain_forms_error_parts(ChainFormsErrorPartsOverrides {
        cause: Some(ChainFormsErrorCause::from_member_error(
            build_sample_chain_forms_member_error(SampleChainFormsMemberErrorOverrides {
                code: Some(22),
                detail: Some("beta"),
            }),
        )),
        ..ChainFormsErrorPartsOverrides::default()
    });
    let parts_diff_disposition = build_chain_forms_error_parts(ChainFormsErrorPartsOverrides {
        disposition: Some(ChainFormsDisposition::AmbiguousInFlightFailure),
        ..ChainFormsErrorPartsOverrides::default()
    });
    let parts_diff_inputs_len = build_chain_forms_error_parts(ChainFormsErrorPartsOverrides {
        unconsumed_inputs: Some(vec![ChainFormsSingleUseInput::BoundaryWrapper(
            build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default()),
        )]),
        ..ChainFormsErrorPartsOverrides::default()
    });
    let err_diff_context = build_chain_forms_error(ChainFormsErrorParamsOverrides {
        context: Some(build_chain_forms_error_context(
            ChainFormsErrorContextOverrides {
                operation: Some(ChainFormsOperationKind::EncodeUnsignedIntentTranscript),
                ..ChainFormsErrorContextOverrides::default()
            },
        )),
        ..ChainFormsErrorParamsOverrides::default()
    });
    let err_default = build_chain_forms_error(ChainFormsErrorParamsOverrides::default());

    // Act
    let cause_members_match = cause_member_a == cause_member_b;
    let cause_arms_differ = cause_member_a != cause_refusal_lease;
    let pre_cause_lease_matches =
        ChainFormsPreEffectCause::LiveLeaseConflict == ChainFormsPreEffectCause::LiveLeaseConflict;
    let pre_cause_variants_differ =
        ChainFormsPreEffectCause::LiveLeaseConflict != pre_cause_mismatch;
    let pre_cause_slots_differ = pre_cause_slot_a != pre_cause_slot_b;
    let classifications_match = params_a.classification == params_b.classification;
    let classifications_differ = params_a.classification != params_without_recovery.classification;
    let params_match = params_a == params_b;
    let params_payload_differs = params_a != params_diff_payload;
    let params_recovery_differs = params_a != params_without_recovery;
    let parts_match = parts_a == parts_b;
    let parts_disposition_differs = parts_a != parts_diff_disposition;
    let parts_inputs_len_differs = parts_a != parts_diff_inputs_len;
    let err_a = ChainFormsError::new(params_a);
    let err_b = ChainFormsError::new(params_b);
    let err_diff_payload = ChainFormsError::new(params_diff_payload);
    let errors_match = err_a == err_b;
    let error_payload_differs = err_a != err_diff_payload;
    let error_context_differs = err_default != err_diff_context;

    // Assert
    assert!(cause_members_match);
    assert!(cause_arms_differ);
    assert!(pre_cause_lease_matches);
    assert!(pre_cause_variants_differ);
    assert!(pre_cause_slots_differ);
    assert!(classifications_match);
    assert!(classifications_differ);
    assert!(params_match);
    assert!(params_payload_differs);
    assert!(params_recovery_differs);
    assert!(parts_match);
    assert!(parts_disposition_differs);
    assert!(parts_inputs_len_differs);
    assert!(errors_match);
    assert!(error_payload_differs);
    assert!(error_context_differs);
} // outer_equality_matches_equivalent_structures_ignoring_opaque_payloads_and_detects_mismatches
