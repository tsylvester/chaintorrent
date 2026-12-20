//! Unit tests for secret-free diagnostics, error source downcasting, and constant-time equality in [`super`].

use std::error::Error;

use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, SecretWrapperError,
    build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::SingleUseWrapperError;
use protocol_products::capsule_and_key_forms::CapsuleAndKeyFormsError;
use protocol_products::credential_forms::CredentialFormsError;
use protocol_products::deployment_identity::DeploymentIdentityError;
use protocol_products::envelope_and_pop_forms::EnvelopeFormsError;
use protocol_products::intent_and_voucher_forms::IntentAndVoucherFormsError;
use protocol_products::key_commitment::KeyCommitmentError;
use subtle::ConstantTimeEq;

use super::{
    AT_REST_AES_256_KEY_BYTES, AtRestCipherDeclarationError, AtRestCustodySubject,
    AtRestCustodySubjectCommitErrorOverrides, AtRestDeclarationConformanceCheck,
    AtRestDeclarationConformanceError, AtRestRecoverableInputOverrides,
    AtRestRecoverableInputPartsOverrides, build_at_rest_custody_subject_commit_error,
    build_at_rest_declaration_regression_case, build_at_rest_recoverable_input,
    build_at_rest_recoverable_input_parts,
};

fn assert_downcast_source<E: Error + PartialEq + std::fmt::Debug + 'static>(
    err: &AtRestCipherDeclarationError,
    expected: &E,
) {
    assert_eq!(
        err.source().and_then(|s| s.downcast_ref::<E>()),
        Some(expected)
    );
}

/// Covers: CR-07@v4, BRANCH-DEBUG-DISPLAY-SECRET-FREE-AND-ERROR-SOURCE@v2, BRANCH-TEST-CONSTANT-TIME-EQ@v2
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
    let parts_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::WrappingKey {
            declared_byte_length: marker.len(),
        }),
        secret_bytes: Some(marker.to_vec()),
    });
    let parts_a = build_at_rest_recoverable_input_parts(AtRestRecoverableInputPartsOverrides {
        subject: Some(Some(AtRestCustodySubject::SecretBuffer(
            parts_secret.clone(),
        ))),
        pairwise_session_key: Some(Some(rec_key_marker.clone())),
    });
    let parts_a_same =
        build_at_rest_recoverable_input_parts(AtRestRecoverableInputPartsOverrides {
            subject: Some(Some(AtRestCustodySubject::SecretBuffer(parts_secret))),
            pairwise_session_key: Some(Some(rec_key_marker)),
        });
    let parts_diff =
        build_at_rest_recoverable_input_parts(AtRestRecoverableInputPartsOverrides::default());
    let sample_reg = build_at_rest_declaration_regression_case(Default::default());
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
    assert_downcast_source(&upstream_errors.0, &SecretWrapperError::EmptyDigestKey);
    assert_downcast_source(
        &upstream_errors.1,
        &SingleUseWrapperError::ZeroDeclaredByteLength,
    );
    assert_downcast_source(
        &upstream_errors.2,
        &IdempotencyPrimitiveError::ZeroCorrelationId,
    );
    assert_downcast_source(
        &upstream_errors.3,
        &DeploymentIdentityError::EmptyProductEncoding,
    );
    assert_downcast_source(
        &upstream_errors.4,
        &KeyCommitmentError::EmptyProductEncoding,
    );
    assert_downcast_source(
        &upstream_errors.5,
        &CredentialFormsError::EmptyProductEncoding,
    );
    assert_downcast_source(
        &upstream_errors.6,
        &CapsuleAndKeyFormsError::EmptyProductEncoding,
    );
    assert_downcast_source(
        &upstream_errors.7,
        &EnvelopeFormsError::EmptyProductEncoding,
    );
    assert_downcast_source(
        &upstream_errors.8,
        &IntentAndVoucherFormsError::EmptyProductEncoding,
    );
    assert!(local_err.source().is_none());
} // diagnostics_omit_secrets_error_sources_downcast_and_ct_eq_compares_wrappers
