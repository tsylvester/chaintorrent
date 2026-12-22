//! Unit tests covering `SubmissionDeduplicationKey` validation, signature-byte-independent derivation, canonical encoding/decoding, and `InputFingerprint` derivation (`LC-13`, `X33`).

use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, PrincipalId, PrincipalIdConstructorParamsOverrides,
    PrincipalIdFormDescriptor, build_principal_id,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, EIP712_HASH_BYTES, EvmSignedIntentViewOverrides, IntentActionKind,
    IntentAndVoucherFormsError, IntentNonce, IntentNonceConstructorParamsOverrides,
    MAX_SECP256K1_SIGNATURE_BYTES, PqSignedIntentViewOverrides, SignedIntentView,
    build_evm_signed_intent_view, build_intent_nonce, build_intent_nonce_constructor_params,
    build_pq_signed_intent_view,
};
use protocol_products::key_commitment::ReplayKeyingModeIdentifier;

use super::interface::{
    BASE_DEDUP_KEY_ENCODED_BYTES, PQ_DEDUP_KEY_ENCODED_BYTES, SubmissionDeclarationError,
    SubmissionDeduplicationKey,
};
use super::mock::{
    SubmissionDeduplicationKeyConstructorParamsOverrides, SubmissionFingerprintParamsOverrides,
    build_submission_deduplication_key, build_submission_deduplication_key_constructor_params,
    build_submission_fingerprint_params,
};

/// Covers: LC-13, X33, BRANCH-DEDUP-KEY-PRINCIPAL-MISMATCH, BRANCH-DEDUP-KEY-ZERO-EXPIRY-OR-COMMITMENT, BRANCH-DEDUP-KEY-INVALID-REPLAY-MODE
/// Contract: SubmissionDeduplicationKey::try_new refuses mismatched principal forms, zero expiry, zero unsigned commitment, and upstream IntentNonce enforces IntentCounter mode.
/// Arrange: Base Caip2ChainId paired with ProtocolBytes64 principal, zero expiry, zero commitment, and a non-IntentCounter IntentNonce construction attempt.
/// Act: invoke SubmissionDeduplicationKey::try_new on each invalid input and IntentNonce::try_new with VoucherIdentifier.
/// Assert: each invalid input returns its exact typed error variant.
#[test]
fn deduplication_key_try_new_refuses_invalid_principals_zero_fields_and_replay_mode() {
    // Arrange
    let pq_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        view: None,
    });

    // Act
    let bad_acting =
        SubmissionDeduplicationKey::try_new(build_submission_deduplication_key_constructor_params(
            SubmissionDeduplicationKeyConstructorParamsOverrides {
                acting_identity: Some(pq_principal.clone()),
                ..Default::default()
            },
        ));
    let bad_target =
        SubmissionDeduplicationKey::try_new(build_submission_deduplication_key_constructor_params(
            SubmissionDeduplicationKeyConstructorParamsOverrides {
                target_contract: Some(pq_principal),
                ..Default::default()
            },
        ));
    let zero_expiry =
        SubmissionDeduplicationKey::try_new(build_submission_deduplication_key_constructor_params(
            SubmissionDeduplicationKeyConstructorParamsOverrides {
                expires_at_unix_seconds: Some(0),
                ..Default::default()
            },
        ));
    let zero_commitment =
        SubmissionDeduplicationKey::try_new(build_submission_deduplication_key_constructor_params(
            SubmissionDeduplicationKeyConstructorParamsOverrides {
                unsigned_intent_commitment: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
                ..Default::default()
            },
        ));
    let bad_nonce_mode = IntentNonce::try_new(build_intent_nonce_constructor_params(
        IntentNonceConstructorParamsOverrides {
            replay_mode: Some(ReplayKeyingModeIdentifier::VoucherIdentifier),
            ..Default::default()
        },
    ))
    .map_err(SubmissionDeclarationError::IntentAndVoucherForms);

    // Assert
    assert_eq!(
        bad_acting,
        Err(SubmissionDeclarationError::PrincipalFormNamespaceMismatch {
            expected_form: PrincipalIdFormDescriptor::EvmBytes20,
            actual_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        })
    );
    assert_eq!(
        bad_target,
        Err(SubmissionDeclarationError::PrincipalFormNamespaceMismatch {
            expected_form: PrincipalIdFormDescriptor::EvmBytes20,
            actual_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        })
    );
    assert_eq!(
        zero_expiry,
        Err(SubmissionDeclarationError::ZeroExpiryTimestamp)
    );
    assert_eq!(
        zero_commitment,
        Err(SubmissionDeclarationError::ZeroUnsignedIntentCommitment)
    );
    assert_eq!(
        bad_nonce_mode,
        Err(SubmissionDeclarationError::IntentAndVoucherForms(
            IntentAndVoucherFormsError::InvalidIntentReplayKeyingMode {
                actual_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
            }
        ))
    );
} // deduplication_key_try_new_refuses_invalid_principals_zero_fields_and_replay_mode

/// Covers: LC-13, X33, BRANCH-DEDUP-KEY-VALID, BRANCH-DEDUP-KEY-ENCODE-CANONICAL, BRANCH-DEDUP-KEY-DECODE-VALID, BRANCH-DEDUP-KEY-DECODE-MALFORMED, BRANCH-DEDUP-KEY-FINGERPRINT
/// Contract: SubmissionDeduplicationKey derives signature-invariant keys on Base and Chain_PQ, round-trips canonically at 132/220 bytes, rejects malformed encodings, and derives keyed InputFingerprints.
/// Arrange: Base and Chain_PQ SignedIntentView pairs with distinct signatures, plus empty/truncated/trailing/bad-code byte buffers and empty digest key.
/// Act: derive keys, inspect accessors, encode_canonical, decode_canonical, compute input_fingerprint, and decode malformed frames.
/// Assert: signature changes leave keys and fingerprints equal; Base encodes to 132B and PQ to 220B; malformed buffers and empty digest_key fail closed with exact errors.
#[test]
fn deduplication_key_from_view_roundtrips_fingerprints_and_rejects_malformed() {
    // Arrange
    let nonce = build_intent_nonce(IntentNonceConstructorParamsOverrides {
        counter: Some(9),
        ..Default::default()
    });
    let evm_a = build_evm_signed_intent_view(EvmSignedIntentViewOverrides {
        chain_id: Some(8_453),
        action_kind: Some(IntentActionKind::Grant),
        intent_nonce: Some(nonce),
        expires_at_unix_seconds: Some(1_900_000_600),
        eip712_domain_separator: Some([0x33_u8; EIP712_HASH_BYTES]),
        eip712_struct_hash: Some([0x44_u8; EIP712_HASH_BYTES]),
        signature_bytes: Some(vec![0x66_u8; MAX_SECP256K1_SIGNATURE_BYTES]),
        ..Default::default()
    });
    let evm_b = build_evm_signed_intent_view(EvmSignedIntentViewOverrides {
        chain_id: Some(8_453),
        action_kind: Some(IntentActionKind::Grant),
        intent_nonce: Some(nonce),
        expires_at_unix_seconds: Some(1_900_000_600),
        eip712_domain_separator: Some([0x33_u8; EIP712_HASH_BYTES]),
        eip712_struct_hash: Some([0x44_u8; EIP712_HASH_BYTES]),
        signature_bytes: Some(vec![0x77_u8; MAX_SECP256K1_SIGNATURE_BYTES]),
        ..Default::default()
    });
    let pq_view = build_pq_signed_intent_view(PqSignedIntentViewOverrides {
        chain_id: Some(512_001),
        intent_nonce: Some(nonce),
        ..Default::default()
    });

    // Act
    let base_a =
        SubmissionDeduplicationKey::from_signed_intent_view(&SignedIntentView::EvmEip712(evm_a))
            .expect("base view valid");
    let base_b =
        SubmissionDeduplicationKey::from_signed_intent_view(&SignedIntentView::EvmEip712(evm_b))
            .expect("mutated-signature base view valid");
    let pq_key = SubmissionDeduplicationKey::from_signed_intent_view(
        &SignedIntentView::PqNativeMlDsa87(pq_view),
    )
    .expect("pq view valid");
    let base_bytes = base_a.encode_canonical().expect("encode base");
    let pq_bytes = pq_key.encode_canonical().expect("encode pq");
    let decoded_base =
        SubmissionDeduplicationKey::decode_canonical(&base_bytes).expect("decode base");
    let decoded_pq = SubmissionDeduplicationKey::decode_canonical(&pq_bytes).expect("decode pq");
    let mut with_trailing = base_bytes.clone();
    with_trailing.push(0xFF);
    let fp_a = base_a
        .input_fingerprint(build_submission_fingerprint_params(
            SubmissionFingerprintParamsOverrides {
                digest_key: Some(b"dedup-test-key"),
            },
        ))
        .expect("fp a");
    let fp_b = base_b
        .input_fingerprint(build_submission_fingerprint_params(
            SubmissionFingerprintParamsOverrides {
                digest_key: Some(b"dedup-test-key"),
            },
        ))
        .expect("fp b");
    let bad_fp = base_a.input_fingerprint(build_submission_fingerprint_params(
        SubmissionFingerprintParamsOverrides {
            digest_key: Some(b""),
        },
    ));
    let built = build_submission_deduplication_key(
        SubmissionDeduplicationKeyConstructorParamsOverrides::default(),
    );

    // Assert
    assert_eq!(base_a, base_b);
    assert_eq!(base_a.chain_id().chain_id(), 8_453);
    assert_eq!(base_a.action_kind(), IntentActionKind::Grant);
    assert_eq!(base_a.intent_nonce(), nonce);
    assert_eq!(base_a.expires_at_unix_seconds(), 1_900_000_600);
    assert_eq!(&base_a.unsigned_intent_commitment()[..32], &[0x33_u8; 32]);
    assert_eq!(&base_a.unsigned_intent_commitment()[32..], &[0x44_u8; 32]);
    assert_eq!(
        base_a.acting_identity().form_descriptor(),
        PrincipalIdFormDescriptor::EvmBytes20
    );
    assert_eq!(
        base_a.target_contract().form_descriptor(),
        PrincipalIdFormDescriptor::EvmBytes20
    );
    assert_eq!(base_bytes.len(), BASE_DEDUP_KEY_ENCODED_BYTES);
    assert_eq!(pq_bytes.len(), PQ_DEDUP_KEY_ENCODED_BYTES);
    assert_eq!(decoded_base, base_a);
    assert_eq!(decoded_pq, pq_key);
    assert_eq!(fp_a, fp_b);
    assert_ne!(built, pq_key);
    assert_eq!(
        SubmissionDeduplicationKey::decode_canonical(&[]),
        Err(SubmissionDeclarationError::EmptyCanonicalEncoding)
    );
    assert_eq!(
        SubmissionDeduplicationKey::decode_canonical(&base_bytes[..10]),
        Err(SubmissionDeclarationError::TruncatedCanonicalFrame {
            expected_min_bytes: 30,
            actual_bytes: 10,
        })
    );
    assert_eq!(
        SubmissionDeduplicationKey::decode_canonical(&with_trailing),
        Err(SubmissionDeclarationError::TrailingCanonicalBytes {
            consumed_bytes: BASE_DEDUP_KEY_ENCODED_BYTES,
            actual_bytes: BASE_DEDUP_KEY_ENCODED_BYTES + 1,
        })
    );
    assert_eq!(
        bad_fp,
        Err(SubmissionDeclarationError::IdempotencyPrimitive(
            IdempotencyPrimitiveError::EmptyFingerprintDigestKey
        ))
    );
    let _: (&Caip2ChainId, &PrincipalId) = (pq_key.chain_id(), pq_key.acting_identity());
} // deduplication_key_from_view_roundtrips_fingerprints_and_rejects_malformed
