//! Unit tests for [`SyncedEnvelopeSecretSlotKey`] and [`PairingTranscriptContext`] in [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    IdempotencyPrimitiveError, build_execution_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, SecretWrapperError, build_secret_wrapper,
};
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use super::interface::{
    PAIRING_COMMITMENT_BYTES, PairingStageDeclarationError, PairingTranscriptContext,
    RecipientDeliverySecretForm, SyncedEnvelopeSecretSlotKey, VerifiedAdmissionSettlementTier,
};
use super::mock::{
    PairingTranscriptContextConstructorParamsOverrides,
    PairingTranscriptFingerprintParamsOverrides,
    SyncedEnvelopeSecretSlotKeyConstructorParamsOverrides, build_pairing_transcript_context,
    build_pairing_transcript_context_constructor_params,
    build_pairing_transcript_fingerprint_params, build_synced_envelope_secret_slot_key,
    build_synced_envelope_secret_slot_key_constructor_params,
};

/// Covers: IW-05, BRANCH-SECRET-SLOT-KEY-TRY-NEW-ZERO-DIGEST
/// Contract: SyncedEnvelopeSecretSlotKey::try_new refuses all-zero parameter_set_digest_bytes with ZeroParameterSetDigest.
/// Arrange: constructor params carrying [0_u8; 64].
/// Act: call SyncedEnvelopeSecretSlotKey::try_new.
/// Assert: returns Err(PairingStageDeclarationError::ZeroParameterSetDigest).
#[test]
fn synced_envelope_secret_slot_key_refuses_zero_parameter_set_digest() {
    // Arrange
    let params = build_synced_envelope_secret_slot_key_constructor_params(
        SyncedEnvelopeSecretSlotKeyConstructorParamsOverrides {
            parameter_set_digest_bytes: Some([0_u8; PAIRING_COMMITMENT_BYTES]),
            ..Default::default()
        },
    );

    // Act
    let result = SyncedEnvelopeSecretSlotKey::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(PairingStageDeclarationError::ZeroParameterSetDigest)
    );
} // synced_envelope_secret_slot_key_refuses_zero_parameter_set_digest

/// Covers: IW-05, BRANCH-SECRET-SLOT-KEY-TRY-NEW-VALID
/// Contract: SyncedEnvelopeSecretSlotKey::try_new admits non-zero parameter_set_digest_bytes and exposes deterministic getters and BTreeSet ordering.
/// Arrange: valid constructor params for ModuleLweCat5 and ModuleLweCat3 with non-zero digests.
/// Act: construct both keys via try_new and inspect getters.
/// Assert: getters match supplied inputs and ModuleLweCat5 orders ahead of ModuleLweCat3.
#[test]
fn synced_envelope_secret_slot_key_admits_non_zero_digest() {
    // Arrange
    let digest_a = [0x11_u8; PAIRING_COMMITMENT_BYTES];
    let params_a = build_synced_envelope_secret_slot_key_constructor_params(
        SyncedEnvelopeSecretSlotKeyConstructorParamsOverrides {
            secret_form: Some(RecipientDeliverySecretForm::ModuleLweCat5),
            parameter_set_digest_bytes: Some(digest_a),
        },
    );
    let key_b = build_synced_envelope_secret_slot_key(
        SyncedEnvelopeSecretSlotKeyConstructorParamsOverrides {
            secret_form: Some(RecipientDeliverySecretForm::ModuleLweCat3),
            parameter_set_digest_bytes: Some([0x22_u8; PAIRING_COMMITMENT_BYTES]),
        },
    );

    // Act
    let key_a = SyncedEnvelopeSecretSlotKey::try_new(params_a)
        .expect("non-zero parameter_set_digest_bytes constructs a valid slot key");

    // Assert
    assert_eq!(
        key_a.secret_form(),
        RecipientDeliverySecretForm::ModuleLweCat5
    );
    assert_eq!(key_a.parameter_set_digest_bytes(), &digest_a);
    assert!(key_a < key_b);
} // synced_envelope_secret_slot_key_admits_non_zero_digest

/// Covers: X33, BRANCH-TRANSCRIPT-CONTEXT-ZERO-ADMISSION-TX
/// Contract: PairingTranscriptContext::try_new refuses all-zero admission_tx_digest with ZeroAdmissionTransactionDigest.
/// Arrange: constructor params with [0_u8; 64] admission_tx_digest.
/// Act: call PairingTranscriptContext::try_new.
/// Assert: returns Err(PairingStageDeclarationError::ZeroAdmissionTransactionDigest).
#[test]
fn transcript_context_refuses_zero_admission_tx_digest() {
    // Arrange
    let params = build_pairing_transcript_context_constructor_params(
        PairingTranscriptContextConstructorParamsOverrides {
            admission_tx_digest: Some([0_u8; PAIRING_COMMITMENT_BYTES]),
            ..Default::default()
        },
    );

    // Act
    let result = PairingTranscriptContext::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(PairingStageDeclarationError::ZeroAdmissionTransactionDigest)
    );
} // transcript_context_refuses_zero_admission_tx_digest

/// Covers: X33, BRANCH-TRANSCRIPT-CONTEXT-ZERO-SESSION-NONCE
/// Contract: PairingTranscriptContext::try_new refuses explicit_session_nonce == 0 with ZeroExplicitSessionNonce.
/// Arrange: constructor params with non-zero admission_tx_digest and explicit_session_nonce == 0_u64.
/// Act: call PairingTranscriptContext::try_new.
/// Assert: returns Err(PairingStageDeclarationError::ZeroExplicitSessionNonce).
#[test]
fn transcript_context_refuses_zero_explicit_session_nonce() {
    // Arrange
    let params = build_pairing_transcript_context_constructor_params(
        PairingTranscriptContextConstructorParamsOverrides {
            explicit_session_nonce: Some(0_u64),
            ..Default::default()
        },
    );

    // Act
    let result = PairingTranscriptContext::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(PairingStageDeclarationError::ZeroExplicitSessionNonce)
    );
} // transcript_context_refuses_zero_explicit_session_nonce

/// Covers: X33, BRANCH-TRANSCRIPT-CONTEXT-VALID
/// Contract: PairingTranscriptContext::try_new admits non-zero admission_tx_digest and explicit_session_nonce >= 1 and projects principal_form from chain_forms.
/// Arrange: valid constructor params with ChainPq, Settled tier, and nonce 7.
/// Act: construct PairingTranscriptContext via try_new and inspect getters.
/// Assert: all stored fields and projected principal_form match supplied inputs.
#[test]
fn transcript_context_admits_valid_binding_and_projects_principal_form() {
    // Arrange
    let digest = [0x42_u8; PAIRING_COMMITMENT_BYTES];
    let params = build_pairing_transcript_context_constructor_params(
        PairingTranscriptContextConstructorParamsOverrides {
            chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
            admission_tx_digest: Some(digest),
            observed_admission_tier: Some(VerifiedAdmissionSettlementTier::Settled),
            explicit_session_nonce: Some(7_u64),
            ..Default::default()
        },
    );
    let expected_key = params.execution_key;

    // Act
    let ctx = PairingTranscriptContext::try_new(params)
        .expect("non-zero digest and nonce >= 1 construct a valid PairingTranscriptContext");

    // Assert
    assert_eq!(ctx.execution_key(), expected_key);
    assert_eq!(ctx.chain_forms(), SuiteChainFormsIdentifier::ChainPq);
    assert_eq!(
        ctx.principal_form(),
        PrincipalIdFormDescriptor::ProtocolBytes64
    );
    assert_eq!(ctx.admission_tx_digest(), &digest);
    assert_eq!(
        ctx.observed_admission_tier(),
        VerifiedAdmissionSettlementTier::Settled
    );
    assert_eq!(ctx.explicit_session_nonce(), 7_u64);
} // transcript_context_admits_valid_binding_and_projects_principal_form

/// Covers: X33, BRANCH-TRANSCRIPT-FINGERPRINT-IDEMPOTENCY-ERROR
/// Contract: transcript_fingerprint surfaces IdempotencyPrimitiveError intact when digest_key is empty.
/// Arrange: valid PairingTranscriptContext, valid SecretWrapper, and empty digest_key slice.
/// Act: call transcript_fingerprint with empty digest_key.
/// Assert: returns Err(IdempotencyPrimitives(IdempotencyPrimitiveError::SecretWrapper(SecretWrapperError::EmptyDigestKey))).
#[test]
fn transcript_fingerprint_surfaces_idempotency_error_on_empty_digest_key() {
    // Arrange
    let ctx = build_pairing_transcript_context(
        PairingTranscriptContextConstructorParamsOverrides::default(),
    );
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides::default());
    let params = build_pairing_transcript_fingerprint_params(
        &secret,
        b"",
        PairingTranscriptFingerprintParamsOverrides,
    );

    // Act
    let result = ctx.transcript_fingerprint(params);

    // Assert
    assert_eq!(
        result,
        Err(PairingStageDeclarationError::IdempotencyPrimitives(
            IdempotencyPrimitiveError::SecretWrapper(SecretWrapperError::EmptyDigestKey)
        ))
    );
} // transcript_fingerprint_surfaces_idempotency_error_on_empty_digest_key

/// Covers: X33, BRANCH-TRANSCRIPT-FINGERPRINT-SUCCESS
/// Contract: transcript_fingerprint deterministically binds all transcript context fields and discriminates execution_key, chain_forms, admission_tx_digest, observed_admission_tier, and explicit_session_nonce changes.
/// Arrange: baseline PairingTranscriptContext plus single-field variations across execution_key (scope, correlation, stage digest, timestamp), chain_forms, admission_tx_digest, observed_admission_tier, and explicit_session_nonce, with a SecretWrapper and valid digest_key.
/// Act: compute transcript_fingerprint twice on the baseline context and once on each single-field variation.
/// Assert: repeated baseline calls match identically, while every single-field variation produces a distinct InputFingerprint.
#[test]
fn transcript_fingerprint_is_deterministic_and_binds_context_fields() {
    // Arrange
    let ctx_base = build_pairing_transcript_context(
        PairingTranscriptContextConstructorParamsOverrides::default(),
    );
    let variations = [
        build_pairing_transcript_context(PairingTranscriptContextConstructorParamsOverrides {
            execution_key: Some(build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                    scope_kind: Some(ExecutionIdempotencyScopeKind::InnerFamilyCall),
                    ..Default::default()
                },
            )),
            ..Default::default()
        }),
        build_pairing_transcript_context(PairingTranscriptContextConstructorParamsOverrides {
            execution_key: Some(build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                    correlation_id: Some([0x91_u8; 32]),
                    ..Default::default()
                },
            )),
            ..Default::default()
        }),
        build_pairing_transcript_context(PairingTranscriptContextConstructorParamsOverrides {
            execution_key: Some(build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                    stage_identity_digest: Some([0x92_u8; 64]),
                    ..Default::default()
                },
            )),
            ..Default::default()
        }),
        build_pairing_transcript_context(PairingTranscriptContextConstructorParamsOverrides {
            execution_key: Some(build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                    issued_at_unix_millis: Some(9_999_u64),
                    ..Default::default()
                },
            )),
            ..Default::default()
        }),
        build_pairing_transcript_context(PairingTranscriptContextConstructorParamsOverrides {
            chain_forms: Some(SuiteChainFormsIdentifier::Evm),
            ..Default::default()
        }),
        build_pairing_transcript_context(PairingTranscriptContextConstructorParamsOverrides {
            admission_tx_digest: Some([0x93_u8; PAIRING_COMMITMENT_BYTES]),
            ..Default::default()
        }),
        build_pairing_transcript_context(PairingTranscriptContextConstructorParamsOverrides {
            observed_admission_tier: Some(VerifiedAdmissionSettlementTier::Settled),
            ..Default::default()
        }),
        build_pairing_transcript_context(PairingTranscriptContextConstructorParamsOverrides {
            explicit_session_nonce: Some(2_u64),
            ..Default::default()
        }),
    ];
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides::default());
    let digest_key = b"pairing-stage-transcript-digest-key-01";
    let params = build_pairing_transcript_fingerprint_params(
        &secret,
        digest_key,
        PairingTranscriptFingerprintParamsOverrides,
    );

    // Act
    let fp_base_1 = ctx_base
        .transcript_fingerprint(params)
        .expect("valid digest_key produces deterministic transcript fingerprint");
    let fp_base_2 = ctx_base
        .transcript_fingerprint(params)
        .expect("repeated call produces identical transcript fingerprint");
    let varied_fingerprints: Vec<_> = variations
        .iter()
        .map(|ctx| {
            ctx.transcript_fingerprint(params)
                .expect("single-field transcript variation produces valid InputFingerprint")
        })
        .collect();

    // Assert
    assert_eq!(fp_base_1, fp_base_2);
    for fp_varied in varied_fingerprints {
        assert_ne!(fp_base_1, fp_varied);
    }
} // transcript_fingerprint_is_deterministic_and_binds_context_fields
