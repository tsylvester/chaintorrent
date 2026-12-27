//! Unit tests covering [`super::RelayerSubmissionError`] construction, accessors, recovery extraction, conversion, source chain, diagnostics, and equality.

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use chain_forms_port::declaration::ChainFormsOperationKind;
use chain_forms_port::error::{ChainFormsErrorParamsOverrides, build_chain_forms_error};
use chain_port::declaration::ChainOperation;
use chain_port::error::{ChainErrorOverrides, build_chain_error};
use clock_port::declaration::ClockOperationKind;
use clock_port::error::{ClockErrorConstructorParamsOverrides, build_clock_error};
use idempotency_store_port::declaration::IdempotencyStoreOperationKind;
use idempotency_store_port::error::{
    IdempotencyStoreErrorOverrides, build_idempotency_store_error,
};
use protocol_products::deployment_identity::PaymentAssetIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor, build_signed_intent_product,
};
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;
use signature_port::declaration::SignatureOperationKind;
use signature_port::error::{SignatureErrorConstructorParamsOverrides, build_signature_error};
use submission_port::declaration::{
    SubmissionFinalityMode, SubmissionIdentifier, SubmissionOperationKind,
    signed_intent_single_use_form_descriptor,
};
use submission_port::error::{
    AmbiguousInFlightRecoveryAction, NonzeroPaidPaymentClassForm, PreEffectRecoveryAction,
    SettledPostEffectRecoveryAction, SubmissionDisposition, SubmissionRecoveryAction,
    ValueRefusalRecoveryAction,
};

use crate::declaration::RelayerDeclarationError;

use super::{
    RelayerFailureCategory, RelayerSubmissionCause, RelayerSubmissionError,
    RelayerSubmissionErrorOutcome, RelayerSubmissionErrorParams,
    RelayerSubmissionErrorParamsOverrides, RelayerSubmissionErrorRecoverySplitOverrides,
    RelayerTransportStage, RelayerWireResponseRejection, build_relayer_submission_error,
    build_relayer_submission_error_params, build_relayer_submission_error_recovery_split,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: RO-01, RO-02, XA-04, X33, BRANCH-RELAYER-ERROR-NEW-PRE-EFFECT, BRANCH-RELAYER-ERROR-NEW-POST-EFFECT-OR-AMBIGUOUS, BRANCH-RELAYER-ERROR-METADATA-ACCESSORS, BRANCH-RELAYER-ERROR-SINGLE-USE-FORM-INSPECTION, BRANCH-RELAYER-ERROR-SINGLE-USE-EXTRACTION, BRANCH-RELAYER-ERROR-INTO-SUBMISSION-ERROR
/// Contract: RelayerSubmissionError is pointer-sized and thread-safe, preserves unconsumed SignedIntentProduct by move solely on pre-effect outcomes, exposes metadata and form descriptors, and converts infallibly into SubmissionError with whole-error typed downcast recovery.
/// Arrange: Build a StageIdempotencyKey, a SignedIntentProduct plus an equal reference copy, and expected pre-effect, settled, and ambiguous RelayerSubmissionError values without single-use payloads.
/// Act: Construct ValueRefusal, PreEffectFailure, SettledPostEffectFailure, and AmbiguousInFlightFailure RelayerSubmissionError instances, split/extract unconsumed SignedIntentProduct, and convert into SubmissionError.
/// Assert: Size equals usize, all types are Send + Sync + 'static, metadata and single-use form accessors match, extracted SignedIntentProduct equals the original, and downcast_member_source::<RelayerSubmissionError>() equals the expected whole error for every disposition.
#[test]
fn pointer_sized_pre_effect_and_post_effect_construction_accessors_and_recovery() {
    // Arrange
    assert_eq!(
        std::mem::size_of::<RelayerSubmissionError>(),
        std::mem::size_of::<usize>()
    );
    assert_send_sync_static::<RelayerSubmissionError>();
    assert_send_sync_static::<RelayerSubmissionCause>();
    assert_send_sync_static::<RelayerSubmissionErrorOutcome>();
    assert_send_sync_static::<RelayerSubmissionErrorParams>();

    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let signed_intent =
        build_signed_intent_product(SignedIntentConstructorParamsOverrides::default());
    let expected_intent =
        build_signed_intent_product(SignedIntentConstructorParamsOverrides::default());
    let expected_intent_form: SignedIntentFormDescriptor = signed_intent.form_descriptor();
    let expected_single_use_form = signed_intent_single_use_form_descriptor(expected_intent_form);

    let expected_pre_effect_without_input =
        RelayerSubmissionError::new(RelayerSubmissionErrorParams {
            operation: SubmissionOperationKind::SubmitIntent,
            stage_idempotency_key: Some(stage_key),
            cause: RelayerSubmissionCause::TransportFault {
                stage: RelayerTransportStage::HttpResponseRead,
                http_status_code: Some(502_u16),
                retry_after_seconds: None,
                attempts_made: 2_u8,
            },
            outcome: RelayerSubmissionErrorOutcome::PreEffectFailure {
                recovery_action: PreEffectRecoveryAction::InspectMemberDiagnostics,
                unconsumed_signed_intent: None,
            },
        });
    let expected_settled = RelayerSubmissionError::new(RelayerSubmissionErrorParams {
        operation: SubmissionOperationKind::FinalizeProvisional,
        stage_idempotency_key: None,
        cause: RelayerSubmissionCause::WireResponseRejected {
            rejection: RelayerWireResponseRejection::HttpStatusFailure,
            http_status_code: Some(500_u16),
            observed_body_bytes: 0,
        },
        outcome: RelayerSubmissionErrorOutcome::SettledPostEffectFailure {
            recovery_action: SettledPostEffectRecoveryAction::InspectObservedSettlement,
        },
    });
    let expected_ambiguous = RelayerSubmissionError::new(RelayerSubmissionErrorParams {
        operation: SubmissionOperationKind::SubmitIntent,
        stage_idempotency_key: Some(stage_key),
        cause: RelayerSubmissionCause::TransportFault {
            stage: RelayerTransportStage::HttpResponseRead,
            http_status_code: None,
            retry_after_seconds: None,
            attempts_made: 1_u8,
        },
        outcome: RelayerSubmissionErrorOutcome::AmbiguousInFlightFailure {
            recovery_action: AmbiguousInFlightRecoveryAction::ReconcileInFlightSubmission,
        },
    });

    // Act
    let value_refusal = RelayerSubmissionError::new(RelayerSubmissionErrorParams {
        operation: SubmissionOperationKind::SubmitIntent,
        stage_idempotency_key: Some(stage_key),
        cause: RelayerSubmissionCause::NonzeroPaidIntentRefused {
            payment_class: NonzeroPaidPaymentClassForm::Native,
        },
        outcome: RelayerSubmissionErrorOutcome::ValueRefusal {
            recovery_action: ValueRefusalRecoveryAction::FundSelfFundedRoute,
            unconsumed_signed_intent: Some(signed_intent),
        },
    });
    let vr_operation = value_refusal.operation();
    let vr_disposition = value_refusal.disposition();
    let vr_recovery_action = value_refusal.recovery_action();
    let vr_category = value_refusal.category();
    let vr_stage_key = value_refusal.stage_idempotency_key().copied();
    let vr_inner_family = value_refusal.inner_port_family();
    let vr_payment_asset = value_refusal.required_payment_asset_form();
    let vr_has_intent = value_refusal.has_unconsumed_signed_intent();
    let vr_intent_form = value_refusal.unconsumed_signed_intent_form();
    let vr_single_use_form = value_refusal.unconsumed_single_use_form();

    let split = value_refusal.into_recovery_split();
    let recovered = split
        .unconsumed_signed_intent
        .expect("unconsumed intent must be moved out");

    let pre_effect = RelayerSubmissionError::new(RelayerSubmissionErrorParams {
        operation: SubmissionOperationKind::SubmitIntent,
        stage_idempotency_key: Some(stage_key),
        cause: RelayerSubmissionCause::TransportFault {
            stage: RelayerTransportStage::HttpResponseRead,
            http_status_code: Some(502_u16),
            retry_after_seconds: None,
            attempts_made: 2_u8,
        },
        outcome: RelayerSubmissionErrorOutcome::PreEffectFailure {
            recovery_action: PreEffectRecoveryAction::InspectMemberDiagnostics,
            unconsumed_signed_intent: Some(recovered),
        },
    });
    let submission_err = pre_effect.into_submission_error();

    let settled = RelayerSubmissionError::new(RelayerSubmissionErrorParams {
        operation: SubmissionOperationKind::FinalizeProvisional,
        stage_idempotency_key: None,
        cause: RelayerSubmissionCause::WireResponseRejected {
            rejection: RelayerWireResponseRejection::HttpStatusFailure,
            http_status_code: Some(500_u16),
            observed_body_bytes: 0,
        },
        outcome: RelayerSubmissionErrorOutcome::SettledPostEffectFailure {
            recovery_action: SettledPostEffectRecoveryAction::InspectObservedSettlement,
        },
    });
    let settled_disposition = settled.disposition();
    let settled_has_intent = settled.has_unconsumed_signed_intent();
    let settled_sub = settled.into_submission_error();

    let ambiguous = RelayerSubmissionError::new(RelayerSubmissionErrorParams {
        operation: SubmissionOperationKind::SubmitIntent,
        stage_idempotency_key: Some(stage_key),
        cause: RelayerSubmissionCause::TransportFault {
            stage: RelayerTransportStage::HttpResponseRead,
            http_status_code: None,
            retry_after_seconds: None,
            attempts_made: 1_u8,
        },
        outcome: RelayerSubmissionErrorOutcome::AmbiguousInFlightFailure {
            recovery_action: AmbiguousInFlightRecoveryAction::ReconcileInFlightSubmission,
        },
    });
    let ambiguous_disposition = ambiguous.disposition();
    let ambiguous_has_intent = ambiguous.has_unconsumed_signed_intent();
    let ambiguous_sub = ambiguous.into_submission_error();

    // Assert
    assert_eq!(vr_operation, SubmissionOperationKind::SubmitIntent);
    assert_eq!(vr_disposition, SubmissionDisposition::ValueRefusal);
    assert_eq!(
        vr_recovery_action,
        SubmissionRecoveryAction::FundSelfFundedRoute
    );
    assert_eq!(
        vr_category,
        RelayerFailureCategory::SponsorshipPolicyRefusal
    );
    assert_eq!(vr_stage_key, Some(stage_key));
    assert_eq!(vr_inner_family, None);
    assert_eq!(
        vr_payment_asset,
        Some(PaymentAssetIdFormDescriptor::Caip19Native)
    );
    assert!(vr_has_intent);
    assert_eq!(vr_intent_form, Some(expected_intent_form));
    assert_eq!(vr_single_use_form, Some(expected_single_use_form));

    assert!(!split.error_without_input.has_unconsumed_signed_intent());
    assert_eq!(
        split.error_without_input.unconsumed_signed_intent_form(),
        None
    );
    assert_eq!(split.error_without_input.unconsumed_single_use_form(), None);

    assert_eq!(
        submission_err.disposition(),
        SubmissionDisposition::PreEffectFailure
    );
    assert_eq!(
        submission_err.identifier(),
        Some(SubmissionIdentifier::Relayer)
    );
    assert_eq!(
        submission_err.recovery_action(),
        SubmissionRecoveryAction::InspectMemberDiagnostics
    );
    assert_eq!(
        submission_err.downcast_member_source::<RelayerSubmissionError>(),
        Some(&expected_pre_effect_without_input)
    );
    let recovered_again = submission_err
        .into_unconsumed_signed_intent()
        .expect("SubmissionError must preserve moved SignedIntentProduct");
    assert_eq!(recovered_again, expected_intent);
    assert_eq!(recovered_again.form_descriptor(), expected_intent_form);

    let direct_extract = build_relayer_submission_error(RelayerSubmissionErrorParamsOverrides {
        outcome: Some(RelayerSubmissionErrorOutcome::PreEffectFailure {
            recovery_action: PreEffectRecoveryAction::CorrectInputAndRetry,
            unconsumed_signed_intent: Some(recovered_again),
        }),
        ..RelayerSubmissionErrorParamsOverrides::default()
    });
    assert_eq!(
        direct_extract.into_unconsumed_signed_intent(),
        Some(expected_intent)
    );

    assert_eq!(
        settled_disposition,
        SubmissionDisposition::SettledPostEffectFailure
    );
    assert!(!settled_has_intent);
    assert_eq!(
        settled_sub.disposition(),
        SubmissionDisposition::SettledPostEffectFailure
    );
    assert!(!settled_sub.has_unconsumed_signed_intent());
    assert_eq!(
        settled_sub.downcast_member_source::<RelayerSubmissionError>(),
        Some(&expected_settled)
    );

    assert_eq!(
        ambiguous_disposition,
        SubmissionDisposition::AmbiguousInFlightFailure
    );
    assert!(!ambiguous_has_intent);
    assert_eq!(
        ambiguous_sub.disposition(),
        SubmissionDisposition::AmbiguousInFlightFailure
    );
    assert_eq!(
        ambiguous_sub.recovery_action(),
        SubmissionRecoveryAction::ReconcileInFlightSubmission
    );
    assert_eq!(
        ambiguous_sub.downcast_member_source::<RelayerSubmissionError>(),
        Some(&expected_ambiguous)
    );
}

/// Covers: LC-13, RO-01, XA-04, BRANCH-RELAYER-ERROR-PRESERVED-INNER-ACCESSORS, BRANCH-RELAYER-ERROR-SOURCE-CHAIN
/// Contract: Typed inner-error accessors and std::error::Error::source expose DeclarationMismatch and all five *Port errors unchanged while returning None for local causes.
/// Arrange: Build expected instances of RelayerDeclarationError, ClockError, IdempotencyStoreError, SignatureError, ChainFormsError, and ChainError alongside RelayerSubmissionError wrappers for each and a local TransportFault error.
/// Act: Inspect all six typed inner-error accessors and downcast std::error::Error::source() on each RelayerSubmissionError.
/// Assert: Each matching accessor and downcast source() equals the exact expected inner error, non-matching accessors return None, and local causes return None from all accessors and source().
#[test]
fn preserved_inner_error_accessors_and_error_source_chain() {
    // Arrange
    let expected_decl = RelayerDeclarationError::UnsupportedFinalityMode {
        finality_mode: SubmissionFinalityMode::Terminal,
    };
    let expected_clock = build_clock_error(ClockErrorConstructorParamsOverrides::default());
    let expected_store = build_idempotency_store_error(IdempotencyStoreErrorOverrides::default());
    let expected_sig = build_signature_error(SignatureErrorConstructorParamsOverrides::default());
    let expected_forms = build_chain_forms_error(ChainFormsErrorParamsOverrides::default());
    let expected_chain = build_chain_error(ChainErrorOverrides::default());

    let decl_err = build_relayer_submission_error(RelayerSubmissionErrorParamsOverrides {
        cause: Some(RelayerSubmissionCause::DeclarationMismatch(
            RelayerDeclarationError::UnsupportedFinalityMode {
                finality_mode: SubmissionFinalityMode::Terminal,
            },
        )),
        ..RelayerSubmissionErrorParamsOverrides::default()
    });
    let clock_err = build_relayer_submission_error(RelayerSubmissionErrorParamsOverrides {
        cause: Some(RelayerSubmissionCause::ClockPort {
            operation: ClockOperationKind::WallClockSample,
            source: Box::new(build_clock_error(
                ClockErrorConstructorParamsOverrides::default(),
            )),
        }),
        ..RelayerSubmissionErrorParamsOverrides::default()
    });
    let store_err = build_relayer_submission_error(RelayerSubmissionErrorParamsOverrides {
        cause: Some(RelayerSubmissionCause::IdempotencyStorePort {
            operation: IdempotencyStoreOperationKind::AcquireStageLease,
            source: Box::new(build_idempotency_store_error(
                IdempotencyStoreErrorOverrides::default(),
            )),
        }),
        ..RelayerSubmissionErrorParamsOverrides::default()
    });
    let sig_err = build_relayer_submission_error(RelayerSubmissionErrorParamsOverrides {
        cause: Some(RelayerSubmissionCause::SignaturePort {
            operation: SignatureOperationKind::Verify,
            source: Box::new(build_signature_error(
                SignatureErrorConstructorParamsOverrides::default(),
            )),
        }),
        ..RelayerSubmissionErrorParamsOverrides::default()
    });
    let forms_err = build_relayer_submission_error(RelayerSubmissionErrorParamsOverrides {
        cause: Some(RelayerSubmissionCause::ChainFormsPort {
            operation: ChainFormsOperationKind::DerivePrincipal,
            source: Box::new(build_chain_forms_error(
                ChainFormsErrorParamsOverrides::default(),
            )),
        }),
        ..RelayerSubmissionErrorParamsOverrides::default()
    });
    let chain_err = build_relayer_submission_error(RelayerSubmissionErrorParamsOverrides {
        cause: Some(RelayerSubmissionCause::ChainPort {
            operation: ChainOperation::CurrentSettlementReference,
            source: Box::new(build_chain_error(ChainErrorOverrides::default())),
        }),
        ..RelayerSubmissionErrorParamsOverrides::default()
    });
    let local_err =
        build_relayer_submission_error(RelayerSubmissionErrorParamsOverrides::default());

    // Act
    let decl_source = decl_err
        .source()
        .and_then(|s| s.downcast_ref::<RelayerDeclarationError>());
    let clock_source = clock_err
        .source()
        .and_then(|s| s.downcast_ref::<clock_port::error::ClockError>());
    let store_source = store_err
        .source()
        .and_then(|s| s.downcast_ref::<idempotency_store_port::error::IdempotencyStoreError>());
    let sig_source = sig_err
        .source()
        .and_then(|s| s.downcast_ref::<signature_port::error::SignatureError>());
    let forms_source = forms_err
        .source()
        .and_then(|s| s.downcast_ref::<chain_forms_port::error::ChainFormsError>());
    let chain_source = chain_err
        .source()
        .and_then(|s| s.downcast_ref::<chain_port::error::ChainError>());

    // Assert
    assert_eq!(decl_err.declaration_error(), Some(&expected_decl));
    assert!(decl_err.clock_error().is_none());
    assert!(decl_err.idempotency_store_error().is_none());
    assert!(decl_err.signature_error().is_none());
    assert!(decl_err.chain_forms_error().is_none());
    assert!(decl_err.chain_error().is_none());
    assert_eq!(decl_source, Some(&expected_decl));

    assert_eq!(clock_err.clock_error(), Some(&expected_clock));
    assert!(clock_err.declaration_error().is_none());
    assert_eq!(clock_source, Some(&expected_clock));

    assert_eq!(store_err.idempotency_store_error(), Some(&expected_store));
    assert_eq!(store_source, Some(&expected_store));

    assert_eq!(sig_err.signature_error(), Some(&expected_sig));
    assert_eq!(sig_source, Some(&expected_sig));

    assert_eq!(forms_err.chain_forms_error(), Some(&expected_forms));
    assert_eq!(forms_source, Some(&expected_forms));

    assert_eq!(chain_err.chain_error(), Some(&expected_chain));
    assert_eq!(chain_source, Some(&expected_chain));

    assert!(local_err.declaration_error().is_none());
    assert!(local_err.clock_error().is_none());
    assert!(local_err.idempotency_store_error().is_none());
    assert!(local_err.signature_error().is_none());
    assert!(local_err.chain_forms_error().is_none());
    assert!(local_err.chain_error().is_none());
    assert!(local_err.source().is_none());
}

/// Covers: LC-13, XA-04, XA-11, X33, BRANCH-RELAYER-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE, BRANCH-RELAYER-ERROR-EQUALITY
/// Contract: Debug and Display render only closed identifiers, bounded metadata, and SignedIntentFormDescriptor without raw bytes; PartialEq/Eq compares all structured fields and single-use intent payloads.
/// Arrange: Build equal pairs of RelayerSubmissionErrorParams, RelayerSubmissionError (including ChainFormsPort), and RelayerSubmissionErrorRecoverySplit, plus a distinct TlsChannelRejected RelayerSubmissionError.
/// Act: Format Debug and Display strings and evaluate equality/inequality across params, errors, ChainFormsPort errors, and recovery splits.
/// Assert: Equal pairs compare equal, distinct causes compare unequal, and Debug/Display outputs contain closed identifier names and form descriptors without raw signature bytes.
#[test]
fn secret_free_debug_display_equality_and_mock_builders() {
    // Arrange
    let intent_a = build_signed_intent_product(SignedIntentConstructorParamsOverrides::default());
    let intent_b = build_signed_intent_product(SignedIntentConstructorParamsOverrides::default());

    let params_a = build_relayer_submission_error_params(RelayerSubmissionErrorParamsOverrides {
        outcome: Some(RelayerSubmissionErrorOutcome::ValueRefusal {
            recovery_action: ValueRefusalRecoveryAction::CorrectInputAndRetry,
            unconsumed_signed_intent: Some(intent_a),
        }),
        ..RelayerSubmissionErrorParamsOverrides::default()
    });
    let params_b = build_relayer_submission_error_params(RelayerSubmissionErrorParamsOverrides {
        outcome: Some(RelayerSubmissionErrorOutcome::ValueRefusal {
            recovery_action: ValueRefusalRecoveryAction::CorrectInputAndRetry,
            unconsumed_signed_intent: Some(intent_b),
        }),
        ..RelayerSubmissionErrorParamsOverrides::default()
    });
    let err_other = build_relayer_submission_error(RelayerSubmissionErrorParamsOverrides {
        cause: Some(RelayerSubmissionCause::TlsChannelRejected {
            stage: RelayerTransportStage::ZeroRttProbe,
            profile_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
        }),
        ..RelayerSubmissionErrorParamsOverrides::default()
    });
    let forms_a = build_relayer_submission_error(RelayerSubmissionErrorParamsOverrides {
        cause: Some(RelayerSubmissionCause::ChainFormsPort {
            operation: ChainFormsOperationKind::DerivePrincipal,
            source: Box::new(build_chain_forms_error(
                ChainFormsErrorParamsOverrides::default(),
            )),
        }),
        ..RelayerSubmissionErrorParamsOverrides::default()
    });
    let forms_b = build_relayer_submission_error(RelayerSubmissionErrorParamsOverrides {
        cause: Some(RelayerSubmissionCause::ChainFormsPort {
            operation: ChainFormsOperationKind::DerivePrincipal,
            source: Box::new(build_chain_forms_error(
                ChainFormsErrorParamsOverrides::default(),
            )),
        }),
        ..RelayerSubmissionErrorParamsOverrides::default()
    });
    let split_a = build_relayer_submission_error_recovery_split(
        RelayerSubmissionErrorRecoverySplitOverrides::default(),
    );
    let split_b = build_relayer_submission_error_recovery_split(
        RelayerSubmissionErrorRecoverySplitOverrides::default(),
    );

    // Act
    let params_equal = params_a == params_b;
    let params_dbg = format!("{params_a:?}");
    let err_a = RelayerSubmissionError::new(params_a);
    let err_b = RelayerSubmissionError::new(params_b);
    let err_display = err_a.to_string();
    let err_debug = format!("{err_a:?}");
    let split_debug = format!("{split_a:?}");

    // Assert
    assert!(params_equal);
    assert!(params_dbg.contains("EvmEip712") || params_dbg.contains("PqNativeMlDsa87"));
    assert!(!params_dbg.contains("signature_bytes"));
    assert_eq!(err_a, err_b);
    assert!(err_display.contains("submit_intent"));
    assert!(err_display.contains("value_refusal"));
    assert!(err_display.contains("transport_exchange"));
    assert!(err_debug.contains("unconsumed_signed_intent_form"));
    assert_ne!(err_a, err_other);
    assert_eq!(forms_a, forms_b);
    assert_eq!(split_a, split_b);
    assert!(split_debug.contains("unconsumed_signed_intent_form"));
}
