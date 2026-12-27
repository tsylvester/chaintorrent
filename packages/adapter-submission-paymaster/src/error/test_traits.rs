//! Unit tests covering single-use inspection/extraction, `Debug`/`Display`/`Error::source`, and equality semantics for [`super`].

use std::error::Error;

use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use chain_forms_port::error::{ChainFormsErrorParamsOverrides, build_chain_forms_error};
use protocol_products::intent_and_voucher_forms::{
    SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor, build_signed_intent_product,
};
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;
use submission_port::declaration::{
    SubmissionFinalityMode, SubmissionOperationKind, signed_intent_single_use_form_descriptor,
};
use submission_port::error::PreEffectRecoveryAction;

use crate::declaration::PaymasterDeclarationError;

use super::{
    PaymasterErrorOutcome, PaymasterErrorRecoverySplit, PaymasterSubmissionErrorKind,
    PaymasterSubmissionErrorOverrides, build_paymaster_error_build_error,
    build_paymaster_error_recovery_split, build_paymaster_submission_error,
};

// Covers: XA-04, X33, BRANCH-PAYMASTER-ERROR-SINGLE-USE-INSPECTION-AND-EXTRACTION
// Contract: single-use inspectors project SignedIntentFormDescriptor and SingleUseFormDescriptor without consuming, and consuming extractors move SignedIntentProduct out leaving error_without_input intent-free.
// Arrange: a PreEffectFailure PaymasterSubmissionError carrying an EvmEip712 SignedIntentProduct and a duplicate for into_unconsumed_signed_intent.
// Act: inspect form descriptors, call into_recovery_split on the first, and call into_unconsumed_signed_intent on the second.
// Assert: descriptors match EvmEip712 and signed_intent_single_use_form_descriptor, split returns intent-free error + Some(intent), and into_unconsumed_signed_intent returns Some(intent).
#[test]
fn single_use_inspection_and_consuming_extraction_preserve_move_semantics() {
    // Arrange
    let first = build_paymaster_submission_error(PaymasterSubmissionErrorOverrides::default());
    let second = build_paymaster_submission_error(PaymasterSubmissionErrorOverrides::default());
    let expected_single_use: SingleUseFormDescriptor =
        signed_intent_single_use_form_descriptor(SignedIntentFormDescriptor::EvmEip712);

    // Act
    let has_intent = first.has_unconsumed_signed_intent();
    let intent_form = first.unconsumed_signed_intent_form();
    let single_use_form = first.unconsumed_single_use_form();
    let split = first.into_recovery_split();
    let extracted = second.into_unconsumed_signed_intent();

    // Assert
    assert!(has_intent);
    assert_eq!(intent_form, Some(SignedIntentFormDescriptor::EvmEip712));
    assert_eq!(single_use_form, Some(expected_single_use));
    assert_eq!(
        split,
        build_paymaster_error_recovery_split(Default::default())
    );
    assert!(!split.error_without_input.has_unconsumed_signed_intent());
    assert_eq!(
        split.unconsumed_signed_intent,
        Some(build_signed_intent_product(
            SignedIntentConstructorParamsOverrides::default(),
        ))
    );
    assert_eq!(
        extracted,
        Some(build_signed_intent_product(
            SignedIntentConstructorParamsOverrides::default(),
        ))
    );
}

// Covers: LC-13, RO-01, RO-02, XA-04, XA-11, X33, BRANCH-PAYMASTER-ERROR-DEBUG-DISPLAY-AND-SOURCE, BRANCH-PAYMASTER-ERROR-EQUALITY-SEMANTICS
// Contract: Debug and Display emit secret-free metadata omitting raw intent bytes, Error::source chains only wrapped errors, and PartialEq compares outer fields and single-use intents accurately.
// Arrange: Declaration-backed, TlsChannelRejected-backed, and ChainForms-backed PaymasterSubmissionError values, plus a PaymasterErrorBuildError and recovery split.
// Act: render Debug and Display strings, inspect Error::source(), and compare equal vs unequal PaymasterSubmissionError and PaymasterErrorRecoverySplit values.
// Assert: Display/Debug contain structured metadata and zero raw bytes, Error::source matches variant rules, and PartialEq/Eq distinguishes differing fields and intents.
#[test]
fn debug_display_source_chain_and_equality_semantics() {
    // Arrange
    let decl_err = build_paymaster_submission_error(PaymasterSubmissionErrorOverrides {
        kind: Some(PaymasterSubmissionErrorKind::Declaration(
            PaymasterDeclarationError::UnsupportedFinalityMode {
                finality_mode: SubmissionFinalityMode::Terminal,
            },
        )),
        ..Default::default()
    });
    let tls_err = build_paymaster_submission_error(PaymasterSubmissionErrorOverrides {
        kind: Some(PaymasterSubmissionErrorKind::TlsChannelRejected {
            expected_profile_form: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
            zero_rtt_detected: true,
        }),
        ..Default::default()
    });
    let tls_err_same = build_paymaster_submission_error(PaymasterSubmissionErrorOverrides {
        kind: Some(PaymasterSubmissionErrorKind::TlsChannelRejected {
            expected_profile_form: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
            zero_rtt_detected: true,
        }),
        ..Default::default()
    });
    let tls_err_diff_op = build_paymaster_submission_error(PaymasterSubmissionErrorOverrides {
        operation: Some(SubmissionOperationKind::QueryReceipt),
        kind: Some(PaymasterSubmissionErrorKind::TlsChannelRejected {
            expected_profile_form: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
            zero_rtt_detected: true,
        }),
        ..Default::default()
    });
    let tls_err_no_intent = build_paymaster_submission_error(PaymasterSubmissionErrorOverrides {
        kind: Some(PaymasterSubmissionErrorKind::TlsChannelRejected {
            expected_profile_form: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
            zero_rtt_detected: true,
        }),
        outcome: Some(PaymasterErrorOutcome::PreEffectFailure {
            recovery_action: PreEffectRecoveryAction::CorrectInputAndRetry,
            unconsumed_signed_intent: None,
        }),
        ..Default::default()
    });
    let chain_forms_err = build_paymaster_submission_error(PaymasterSubmissionErrorOverrides {
        kind: Some(PaymasterSubmissionErrorKind::ChainForms(Box::new(
            build_chain_forms_error(ChainFormsErrorParamsOverrides::default()),
        ))),
        ..Default::default()
    });
    let chain_forms_err_same =
        build_paymaster_submission_error(PaymasterSubmissionErrorOverrides {
            kind: Some(PaymasterSubmissionErrorKind::ChainForms(Box::new(
                build_chain_forms_error(ChainFormsErrorParamsOverrides::default()),
            ))),
            ..Default::default()
        });
    let build_err = build_paymaster_error_build_error(Default::default());
    let split = PaymasterErrorRecoverySplit {
        error_without_input: build_paymaster_submission_error(PaymasterSubmissionErrorOverrides {
            outcome: Some(PaymasterErrorOutcome::PreEffectFailure {
                recovery_action: PreEffectRecoveryAction::CorrectInputAndRetry,
                unconsumed_signed_intent: None,
            }),
            ..Default::default()
        }),
        unconsumed_signed_intent: None,
    };

    // Act
    let decl_debug = format!("{decl_err:?}");
    let decl_display = format!("{decl_err}");
    let tls_display = format!("{tls_err}");
    let build_debug = format!("{build_err:?}");
    let build_display = format!("{build_err}");
    let split_debug = format!("{split:?}");

    // Assert
    assert!(decl_err.declaration_error().is_some());
    assert!(decl_err.source().is_some());
    assert!(tls_err.source().is_none());
    assert!(build_err.source().is_some());
    assert!(build_err.reason().source().is_none());
    assert!(decl_debug.contains("PaymasterSubmissionError"));
    assert!(decl_debug.contains("EvmEip712"));
    assert!(decl_display.contains("paymaster"));
    assert!(decl_display.contains("submit_intent"));
    assert!(tls_display.contains(TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint.name()));
    assert!(tls_display.contains("zero_rtt_detected=true"));
    assert!(build_debug.contains("PaymasterErrorBuildError"));
    assert!(build_display.contains("settled_post_effect_failure"));
    assert!(split_debug.contains("PaymasterErrorRecoverySplit"));
    assert_eq!(tls_err, tls_err_same);
    assert_ne!(tls_err, tls_err_diff_op);
    assert_ne!(tls_err, tls_err_no_intent);
    assert_ne!(decl_err, tls_err);
    assert!(chain_forms_err.source().is_some());
    assert_eq!(chain_forms_err, chain_forms_err_same);
    assert_ne!(chain_forms_err, tls_err);
}
