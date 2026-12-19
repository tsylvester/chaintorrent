//! Unit tests for [`super`] total infallible `into_recoverable_input` conversions and [`super::AtRestCipherOutput::completed_at_unix_millis`] projection.

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};

use crate::declaration::{
    AT_REST_AES_256_KEY_BYTES, AtRestContextConstructorParamsOverrides,
    AtRestContextFormDescriptor, AtRestRecoverableInput, build_at_rest_associated_data_context,
};

use super::{
    AtRestCipherInput, AtRestCipherInvocationEnvelope, AtRestCipherOutput,
    AtRestCipherPayloadOverrides, AtRestEraseInputOverrides, AtRestEraseOutputOverrides,
    AtRestOpenInputOverrides, AtRestOpenOutputOverrides, AtRestSealInputOverrides,
    AtRestSealOutputOverrides, build_at_rest_cipher_payload, build_at_rest_erase_input,
    build_at_rest_erase_output, build_at_rest_open_input, build_at_rest_open_output,
    build_at_rest_seal_input, build_at_rest_seal_output,
};

/// Covers: CR-07@v2, IW-05@v2, BRANCH-PORT-INTO-RECOVERABLE-INPUT
/// Contract: into_recoverable_input maps AtRestSealInput (None and Some(key)), AtRestOpenInput (None and Some(key)), AtRestCipherInput (Seal, Open, Erase), AtRestCipherInvocationEnvelope (Fresh and ResumeByKey), and AtRestCipherPayload infallibly into their exact 3-arm AtRestRecoverableInput or Option<AtRestRecoverableInput>.
/// Arrange: AtRestSealInput with None and Some(session_key), AtRestOpenInput with None and Some(session_key), AtRestCipherInput across Seal/Open/Erase, AtRestCipherInvocationEnvelope::ResumeByKey, and AtRestCipherPayload wrapping Fresh(Seal) and ResumeByKey.
/// Act: invoke into_recoverable_input across each boundary input, envelope, and payload variant.
/// Assert: Seal maps to CustodySubject and SubjectWithPairwise, Open maps to None and Some(PairwiseSessionKey), Erase and ResumeByKey map to None, and AtRestCipherInput::Seal, AtRestCipherInput::Open, and AtRestCipherPayload delegate to their inner arms matching whole constant-time equality.
#[test]
fn into_recoverable_input_converts_seal_open_input_envelope_and_payload_without_exposing_secrets() {
    // Arrange
    let pairwise_ctx =
        build_at_rest_associated_data_context(AtRestContextConstructorParamsOverrides {
            form_descriptor: Some(AtRestContextFormDescriptor::PairwiseMlKem1024ReaderEvm),
            view: None,
        });
    let key_form = SecretFormDescriptor::DerivedKeyMaterial {
        declared_byte_length: AT_REST_AES_256_KEY_BYTES,
    };
    let seal_without_key = build_at_rest_seal_input(AtRestSealInputOverrides::default());
    let expected_default_subject =
        build_at_rest_seal_input(AtRestSealInputOverrides::default()).subject;
    let seal_with_key = build_at_rest_seal_input(AtRestSealInputOverrides {
        context: Some(pairwise_ctx.clone()),
        pairwise_session_key: Some(Some(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(key_form),
                secret_bytes: Some(vec![0xAB_u8; AT_REST_AES_256_KEY_BYTES]),
            },
        ))),
        ..Default::default()
    });
    let expected_pairwise_subject = build_at_rest_seal_input(AtRestSealInputOverrides {
        context: Some(pairwise_ctx.clone()),
        pairwise_session_key: Some(Some(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(key_form),
                secret_bytes: Some(vec![0xAB_u8; AT_REST_AES_256_KEY_BYTES]),
            },
        ))),
        ..Default::default()
    })
    .subject;
    let open_without_key = build_at_rest_open_input(AtRestOpenInputOverrides::default());
    let open_with_key = build_at_rest_open_input(AtRestOpenInputOverrides {
        context: Some(pairwise_ctx),
        pairwise_session_key: Some(Some(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(key_form),
                secret_bytes: Some(vec![0xAB_u8; AT_REST_AES_256_KEY_BYTES]),
            },
        ))),
        ..Default::default()
    });
    let cipher_seal =
        AtRestCipherInput::Seal(build_at_rest_seal_input(AtRestSealInputOverrides::default()));
    let expected_cipher_seal_subject =
        build_at_rest_seal_input(AtRestSealInputOverrides::default()).subject;
    let cipher_open = AtRestCipherInput::Open(open_with_key.clone());
    let cipher_erase = AtRestCipherInput::Erase(build_at_rest_erase_input(
        AtRestEraseInputOverrides::default(),
    ));
    let env_resume = AtRestCipherInvocationEnvelope::ResumeByKey;
    let payload_fresh = build_at_rest_cipher_payload(AtRestCipherPayloadOverrides::default());
    let expected_payload_fresh_subject =
        build_at_rest_seal_input(AtRestSealInputOverrides::default()).subject;
    let payload_resume = build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
        envelope: Some(AtRestCipherInvocationEnvelope::ResumeByKey),
        ..Default::default()
    });

    // Act
    let rec_seal_no_key = seal_without_key.into_recoverable_input();
    let rec_seal_key = seal_with_key.into_recoverable_input();
    let rec_open_no_key = open_without_key.into_recoverable_input();
    let rec_open_key = open_with_key.into_recoverable_input();
    let rec_cipher_seal = cipher_seal.into_recoverable_input();
    let rec_cipher_open = cipher_open.into_recoverable_input();
    let rec_cipher_erase = cipher_erase.into_recoverable_input();
    let rec_env_resume = env_resume.into_recoverable_input();
    let rec_payload_fresh = payload_fresh.into_recoverable_input();
    let rec_payload_resume = payload_resume.into_recoverable_input();

    // Assert
    assert_eq!(
        rec_seal_no_key,
        AtRestRecoverableInput::CustodySubject(expected_default_subject)
    );
    assert_eq!(
        rec_seal_key,
        AtRestRecoverableInput::SubjectWithPairwise {
            subject: expected_pairwise_subject,
            pairwise_session_key: build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(key_form),
                secret_bytes: Some(vec![0xAB_u8; AT_REST_AES_256_KEY_BYTES]),
            }),
        }
    );
    assert_eq!(rec_open_no_key, None);
    assert_eq!(
        rec_open_key,
        Some(AtRestRecoverableInput::PairwiseSessionKey(
            build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(key_form),
                secret_bytes: Some(vec![0xAB_u8; AT_REST_AES_256_KEY_BYTES]),
            })
        ))
    );
    assert_eq!(
        rec_cipher_seal,
        Some(AtRestRecoverableInput::CustodySubject(
            expected_cipher_seal_subject
        ))
    );
    assert_eq!(
        rec_cipher_open,
        Some(AtRestRecoverableInput::PairwiseSessionKey(
            build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(key_form),
                secret_bytes: Some(vec![0xAB_u8; AT_REST_AES_256_KEY_BYTES]),
            })
        ))
    );
    assert_eq!(rec_cipher_erase, None);
    assert_eq!(rec_env_resume, None);
    assert_eq!(
        rec_payload_fresh,
        Some(AtRestRecoverableInput::CustodySubject(
            expected_payload_fresh_subject
        ))
    );
    assert_eq!(rec_payload_resume, None);
} // into_recoverable_input_converts_seal_open_input_envelope_and_payload_without_exposing_secrets

/// Covers: CR-07@v2, IW-05@v2, BRANCH-PORT-OUTPUT-COMPLETED-TIMESTAMP
/// Contract: AtRestCipherOutput::completed_at_unix_millis projects the carried variant's clock-port completion timestamp by shared reference across SealedCiphertext, move-only OpenedPlaintext, and ErasureConfirmed without consuming or cloning OpenedPlaintext.
/// Arrange: SealedCiphertext (1_700_000_111_000), OpenedPlaintext (1_700_000_222_000), and ErasureConfirmed (1_700_000_333_000) output variants.
/// Act: evaluate completed_at_unix_millis(&self) on all three variants and retain ownership of move-only OpenedPlaintext afterward.
/// Assert: each variant returns its exact configured u64 completion timestamp and OpenedPlaintext remains unmoved and equal to an independently built counterpart.
#[test]
fn cipher_output_projects_completed_timestamp_across_sealed_opened_and_erased_variants() {
    // Arrange
    let sealed = AtRestCipherOutput::SealedCiphertext(build_at_rest_seal_output(
        AtRestSealOutputOverrides {
            completed_at_unix_millis: Some(1_700_000_111_000),
            ..Default::default()
        },
    ));
    let opened =
        AtRestCipherOutput::OpenedPlaintext(build_at_rest_open_output(AtRestOpenOutputOverrides {
            completed_at_unix_millis: Some(1_700_000_222_000),
            ..Default::default()
        }));
    let expected_opened =
        AtRestCipherOutput::OpenedPlaintext(build_at_rest_open_output(AtRestOpenOutputOverrides {
            completed_at_unix_millis: Some(1_700_000_222_000),
            ..Default::default()
        }));
    let erased = AtRestCipherOutput::ErasureConfirmed(build_at_rest_erase_output(
        AtRestEraseOutputOverrides {
            completed_at_unix_millis: Some(1_700_000_333_000),
            ..Default::default()
        },
    ));

    // Act
    let sealed_ts = sealed.completed_at_unix_millis();
    let opened_ts = opened.completed_at_unix_millis();
    let erased_ts = erased.completed_at_unix_millis();

    // Assert
    assert_eq!(sealed_ts, 1_700_000_111_000);
    assert_eq!(opened_ts, 1_700_000_222_000);
    assert_eq!(erased_ts, 1_700_000_333_000);
    assert_eq!(opened, expected_opened);
} // cipher_output_projects_completed_timestamp_across_sealed_opened_and_erased_variants
